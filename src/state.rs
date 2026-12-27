//! Shared application state handed to every handler.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::SqlitePool;

use crate::auth::{CODE_TTL, IDLE_TTL, SESSION_TTL, SessionManager, TOUCH_EVERY};
use crate::config::{
    AppConfig, BAD_KEY_RATE_LIMIT_PER_MINUTE, CODE_RATE_LIMIT_PER_MINUTE,
    LOGIN_RATE_LIMIT_PER_MINUTE, TEST_RATE_LIMIT_PER_MINUTE,
};
use crate::models::{ApiKey, FileMeta, Form, Session};
use crate::notify::email::EmailChannel;
use crate::notify::telegram::TelegramChannel;
use crate::notify::{Channel, Notifier, no_channels};
use crate::pattern;
use crate::rate_limit::RateLimiter;
use crate::repository;
use crate::storage::{ObjectStore, S3Store, StagedFiles};
use crate::totp::{self, TwoFactor};
use crate::util::{now, now_minus, now_plus, split_list, truncate};
use crate::web::builder::FormInput;

/// Rate-limit scope for public form submissions.
pub const SUBMIT_SCOPE: &str = "submit";

/// Rate-limit scope for login attempts.
pub const LOGIN_SCOPE: &str = "login";

/// Attempts made to find an unused id for a new form.
const ID_ATTEMPTS: usize = 3;

/// Rate-limit scope for the "send a test message" forms.
pub const TEST_SCOPE: &str = "test";

/// Rate-limit scope for second-factor codes, wherever they are tried.
pub const CODE_SCOPE: &str = "code";

/// Rate-limit scope for requests made with a recognised API key.
pub const API_SCOPE: &str = "api";

/// Rate-limit scope for requests presenting an API key that is not recognised.
pub const BAD_KEY_SCOPE: &str = "bad-key";

/// How long an ordinary request may take before it is cut off.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the admin area and a submission may take: an upload of the
/// largest allowed size on a slow line, or a form with many files deleted.
pub const LONG_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Most submissions in flight at once. Each may hold a whole request body,
/// so this bounds what they take together: the limit times the upload limit.
pub const MAX_CONCURRENT_SUBMISSIONS: usize = 8;

/// Most background notification deliveries in flight at once.
pub const MAX_CONCURRENT_NOTIFICATIONS: usize = 8;

/// Everything the handlers need, shared cheaply through the router.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<AppConfig>,
    pub sessions: Arc<SessionManager>,
    pub limiter: Arc<RateLimiter>,
    /// The validation patterns of the forms, kept compiled between submissions.
    pub patterns: Arc<pattern::Cache>,
    /// How long a public or sign-in request may take before it is cut off.
    pub request_timeout: Duration,
    /// The same for the admin area and for submissions.
    pub long_request_timeout: Duration,
    /// `None` while S3 is not configured; file fields are then disabled.
    pub storage: Option<Arc<dyn ObjectStore>>,
    pub notifier: Notifier,
    /// Bounds concurrent background notification tasks.
    pub notify_semaphore: Arc<tokio::sync::Semaphore>,
    pub services: Services,
}

/// How the optional integrations ended up, for the settings page.
#[derive(Debug, Clone)]
pub struct Services {
    pub s3: ServiceInfo,
    pub smtp: ServiceInfo,
    pub telegram: ServiceInfo,
}

/// Whether an optional service is usable, and how it is set up.
#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub configured: bool,
    pub detail: String,
}

/// A short, URL-safe id for a form: the first 16 hex digits of a UUID.
fn new_form_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_owned()
}

impl AppState {
    /// Connects the database and enables every fully configured integration.
    pub async fn init(config: AppConfig) -> anyhow::Result<Self> {
        for note in &config.notes {
            tracing::warn!("{note}");
        }
        let db = crate::db::connect(&config.database_url).await?;
        let mut state = Self::bare(Arc::new(config), db);
        state.connect_services().await;
        Ok(state)
    }

    /// State with a database but no integration, ready for
    /// [`AppState::connect_services`].
    pub fn bare(config: Arc<AppConfig>, db: SqlitePool) -> Self {
        let sessions = SessionManager::new(
            config.admin_username.clone(),
            config.admin_password.clone(),
            config.session_secret.clone(),
        );
        Self {
            db,
            services: Services::describe(&config, false, false, false),
            sessions: Arc::new(sessions),
            limiter: Arc::new(RateLimiter::new()),
            patterns: Arc::new(pattern::Cache::new()),
            request_timeout: REQUEST_TIMEOUT,
            long_request_timeout: LONG_REQUEST_TIMEOUT,
            config,
            storage: None,
            notifier: no_channels(),
            notify_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_NOTIFICATIONS)),
        }
    }

    /// Builds the storage and notification clients the configuration asks for.
    ///
    /// An integration that fails to start is logged and switched off rather
    /// than taking the whole app down.
    pub async fn connect_services(&mut self) {
        let config = Arc::clone(&self.config);

        let s3 = match &config.s3 {
            Some(s3) => match S3Store::new(s3).await {
                Ok(store) => {
                    tracing::info!(
                        bucket = %s3.bucket,
                        endpoint = %s3.endpoint_url,
                        "S3 storage enabled"
                    );
                    Some(Arc::new(store) as Arc<dyn ObjectStore>)
                }
                Err(error) => {
                    tracing::error!(%error, "S3 storage is configured but could not start");
                    None
                }
            },
            None => None,
        };

        let email = match &config.smtp {
            Some(smtp) => match EmailChannel::new(smtp, &config.app_name) {
                Ok(channel) => {
                    tracing::info!(
                        host = %smtp.host,
                        port = smtp.port,
                        "email notifications enabled"
                    );
                    Some(Arc::new(channel) as Arc<dyn Channel>)
                }
                Err(error) => {
                    tracing::error!(%error, "SMTP is configured but could not start");
                    None
                }
            },
            None => None,
        };

        let telegram = match &config.telegram_bot_token {
            Some(token) => match TelegramChannel::new(token, &config.app_name) {
                Ok(channel) => {
                    tracing::info!("Telegram notifications enabled");
                    Some(Arc::new(channel) as Arc<dyn Channel>)
                }
                Err(error) => {
                    tracing::error!(%error, "Telegram is configured but could not start");
                    None
                }
            },
            None => None,
        };

        self.services =
            Services::describe(&config, s3.is_some(), email.is_some(), telegram.is_some());
        self.storage = s3;
        self.notifier = Notifier { email, telegram };
    }

    /// Replaces object storage. Tests and embedders use this to inject a store.
    pub fn set_storage(&mut self, store: Option<Arc<dyn ObjectStore>>) {
        self.services.s3.configured = store.is_some();
        self.storage = store;
    }

    /// Origins allowed to embed forms, as saved on the settings page.
    pub async fn allowed_origins(&self) -> Vec<String> {
        match repository::get_setting(&self.db, repository::ALLOWED_ORIGINS_KEY).await {
            Ok(Some(saved)) => split_list(&saved),
            Ok(None) => Vec::new(),
            Err(error) => {
                tracing::error!(%error, "cannot read the allowed origins");
                Vec::new()
            }
        }
    }

    /// Whether a client at `ip` may still submit a form this minute.
    pub fn submission_allowed(&self, ip: IpAddr) -> Result<(), Duration> {
        self.limiter
            .check(SUBMIT_SCOPE, ip, self.config.rate_limit_per_minute)
    }

    /// Whether a login attempt from `ip` is still within budget.
    pub fn login_allowed(&self, ip: IpAddr) -> Result<(), Duration> {
        self.limiter
            .check(LOGIN_SCOPE, ip, LOGIN_RATE_LIMIT_PER_MINUTE)
    }

    /// Whether a test message from `ip` is still within budget.
    pub fn test_allowed(&self, ip: IpAddr) -> Result<(), Duration> {
        self.limiter
            .check(TEST_SCOPE, ip, TEST_RATE_LIMIT_PER_MINUTE)
    }

    /// Whether a second-factor code from `ip` is still within budget.
    pub fn code_allowed(&self, ip: IpAddr) -> Result<(), Duration> {
        self.limiter
            .check(CODE_SCOPE, ip, CODE_RATE_LIMIT_PER_MINUTE)
    }

    /// Whether the API key stored as `key` may still make requests this minute.
    pub fn api_allowed(&self, key: &str) -> Result<(), Duration> {
        self.limiter
            .check_key(API_SCOPE, key, self.config.api_rate_limit_per_minute)
    }

    /// Whether an address may still try an API key this minute.
    pub fn bad_key_allowed(&self, ip: IpAddr) -> Result<(), Duration> {
        self.limiter
            .check(BAD_KEY_SCOPE, ip, BAD_KEY_RATE_LIMIT_PER_MINUTE)
    }

    /// The API key behind a presented key, if there is one: looked up by the
    /// hash of it, as a session is. Its use is written down, at most hourly.
    pub async fn api_key(&self, presented: &str) -> anyhow::Result<Option<ApiKey>> {
        let id = SessionManager::token_hash(presented);
        let Some(key) = repository::get_api_key(&self.db, &id).await? else {
            return Ok(None);
        };
        let cut_off = now_minus(TOUCH_EVERY);
        if key
            .last_seen_at
            .as_deref()
            .is_none_or(|seen| seen < cut_off.as_str())
            && let Err(error) = repository::touch_api_key(&self.db, &key.id, &now()).await
        {
            tracing::error!(%error, "cannot record the API key's use");
        }
        Ok(Some(key))
    }

    /// Checks a second factor against `code`: the authenticator's code of the
    /// moment, or one of the backup codes. A TOTP code's time step is recorded
    /// so it cannot be replayed within the skew window; a backup code that
    /// matches is spent on the spot.
    pub async fn check_second_factor(&self, code: &str) -> anyhow::Result<SecondFactor> {
        let (secret, mut backup) = match repository::get_two_factor(&self.db).await? {
            TwoFactor::On { secret, backup } => (secret, backup),
            // Off, or waiting to be confirmed: no code is good for anything.
            _ => return Ok(SecondFactor::Wrong),
        };
        let last_step = repository::get_totp_last_step(&self.db).await?;
        if let Some(step) = totp::matching_step_after(&secret, code, totp::now(), last_step) {
            repository::set_totp_last_step(&self.db, step).await?;
            return Ok(SecondFactor::Code);
        }
        let hash = totp::backup_hash(code);
        let Some(spent) = backup
            .iter()
            .position(|saved| crate::auth::constant_time_eq(saved.as_bytes(), hash.as_bytes()))
        else {
            return Ok(SecondFactor::Wrong);
        };
        backup.remove(spent);
        repository::save_two_factor_backup(&self.db, &backup).await?;
        Ok(SecondFactor::BackupCode)
    }

    /// Delivers submission notifications in the background, bounded by
    /// `notify_semaphore`, and records the outcome on the submission row.
    pub fn spawn_notification(
        &self,
        form: Form,
        submission_id: String,
        data: std::collections::BTreeMap<String, String>,
        files: Vec<FileMeta>,
    ) {
        let state = self.clone();
        tokio::spawn(async move {
            let Ok(_permit) = state.notify_semaphore.clone().acquire_owned().await else {
                return;
            };
            let link = state.config.submission_url(&submission_id);
            let status = state
                .notifier
                .deliver(&crate::notify::Notification {
                    form: &form,
                    data: &data,
                    files: &files,
                    link: &link,
                })
                .await;
            if let Err(error) = repository::set_delivery_status(
                &state.db,
                &submission_id,
                &status.email,
                &status.telegram,
            )
            .await
            {
                tracing::error!(%error, submission = %submission_id, "cannot record delivery statuses");
            }
            tracing::info!(
                form = %form.id,
                submission = %submission_id,
                email = %status.email,
                telegram = %status.telegram,
                "notifications delivered"
            );
        });
    }

    /// Removes the uploaded files of submissions whose rows are gone.
    ///
    /// Returns how many the storage would not give up; they are logged.
    pub async fn discard_files(&self, files: &[FileMeta]) -> usize {
        match self.storage.clone() {
            Some(store) => StagedFiles::to_remove(store, files).remove_all().await,
            None => 0,
        }
    }

    /// Stores a new form under a fresh short id, and returns that id. The
    /// editor and the API both come through here.
    pub async fn create_form(&self, input: FormInput) -> anyhow::Result<String> {
        let timestamp = now();
        // Ids are random; the very unlikely collision is retried, not surfaced.
        for _ in 0..ID_ATTEMPTS {
            let form = Form {
                id: new_form_id(),
                name: input.name.clone(),
                fields: input.fields.clone(),
                success_message: input.success_message.clone(),
                notify_emails: input.notify_emails.clone(),
                notify_telegram_ids: input.notify_telegram_ids.clone(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
            };
            if repository::insert_form(&self.db, &form).await? {
                self.patterns.clear();
                return Ok(form.id);
            }
        }
        Err(anyhow::anyhow!("could not allocate an unused form id"))
    }

    /// Deletes a form with its submissions, which go with it through the
    /// database's own cascade, and the files they uploaded. `false` when there
    /// was no such form left to delete.
    pub async fn delete_form(&self, form_id: &str) -> anyhow::Result<bool> {
        // Read before the cascade removes them: these are the files to delete.
        let files: Vec<FileMeta> = repository::all_submissions(&self.db, form_id)
            .await?
            .iter()
            .flat_map(|submission| submission.files.iter().cloned())
            .collect();
        let deleted = repository::delete_form(&self.db, form_id).await?;
        if deleted {
            self.patterns.clear();
            let left = self.discard_files(&files).await;
            tracing::info!(form = %form_id, files = files.len(), left, "form deleted");
        }
        Ok(deleted)
    }

    /// Deletes a submission with the files it uploaded, so that deleted data
    /// is really gone. `false` when there was none left to delete.
    pub async fn delete_submission(&self, submission_id: &str) -> anyhow::Result<bool> {
        let Some(submission) = repository::get_submission(&self.db, submission_id).await? else {
            return Ok(false);
        };
        repository::delete_submission(&self.db, submission_id).await?;
        let left = self.discard_files(&submission.files).await;
        tracing::info!(
            submission = %submission_id,
            files = submission.files.len(),
            left,
            "submission deleted"
        );
        Ok(true)
    }

    /// The live session behind `token`, if there is one: stored, not run out,
    /// not idle for too long, and opened under the current credentials.
    ///
    /// A session that has not been written down for an hour has its use
    /// recorded.
    pub async fn current_session(&self, token: &str) -> Option<Session> {
        let id = SessionManager::token_hash(token);
        let credential = self.sessions.credential();
        let session = match repository::get_session(&self.db, &id, &credential).await {
            Ok(session) => session?,
            Err(error) => {
                tracing::error!(%error, "cannot load the session");
                return None;
            }
        };
        if session.expires_at <= now() || session.last_seen_at <= now_minus(IDLE_TTL) {
            // A session that is over goes as soon as it is seen again.
            if let Err(error) = repository::delete_session(&self.db, &id).await {
                tracing::warn!(%error, "cannot remove the ended session");
            }
            return None;
        }
        if session.last_seen_at <= now_minus(TOUCH_EVERY)
            && let Err(error) = repository::touch_session(&self.db, &id, &now()).await
        {
            tracing::warn!(%error, "cannot record the session's use");
        }
        Some(session)
    }

    /// Opens a session for the fresh `token`, already through its second
    /// factor when `verified`, which it is as long as two-factor authentication
    /// is off. Sessions that are over are removed on the way, which keeps the
    /// table small without a job of its own: that includes logins that waited
    /// for a code longer than [`CODE_TTL`].
    pub async fn open_session(
        &self,
        token: &str,
        ip: Option<IpAddr>,
        user_agent: Option<&str>,
        verified: bool,
    ) -> anyhow::Result<()> {
        if let Err(error) = repository::delete_expired_sessions(
            &self.db,
            &now(),
            &now_minus(IDLE_TTL),
            &now_minus(CODE_TTL),
        )
        .await
        {
            tracing::warn!(%error, "cannot remove ended sessions");
        }
        let timestamp = now();
        let session = Session {
            id: SessionManager::token_hash(token),
            created_at: timestamp.clone(),
            last_seen_at: timestamp,
            expires_at: now_plus(SESSION_TTL),
            ip: ip
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| ip.to_string()),
            user_agent: user_agent.map(|agent| truncate(agent, MAX_USER_AGENT_CHARS).into_owned()),
            totp_verified: verified,
        };
        repository::insert_session(&self.db, &session, &self.sessions.credential()).await
    }

    /// Ends the session behind `token`. `false` when there was none.
    pub async fn end_session(&self, token: &str) -> anyhow::Result<bool> {
        repository::delete_session(&self.db, &SessionManager::token_hash(token)).await
    }

    /// Whether two-factor authentication is on. When that cannot be read the
    /// answer is yes: a login then waits for a code that cannot be checked,
    /// which keeps everybody out, rather than letting everybody in.
    pub async fn second_factor_enabled(&self) -> bool {
        match repository::get_two_factor(&self.db).await {
            Ok(two_factor) => matches!(two_factor, TwoFactor::On { .. }),
            Err(error) => {
                tracing::error!(%error, "cannot read the two-factor settings");
                true
            }
        }
    }

    /// Whether `session` owes a second factor before it may go further: only
    /// when two-factor authentication is on and the session has not given it.
    pub async fn needs_second_factor(&self, session: &Session) -> anyhow::Result<bool> {
        if session.totp_verified {
            return Ok(false);
        }
        Ok(matches!(
            repository::get_two_factor(&self.db).await?,
            TwoFactor::On { .. }
        ))
    }
}

/// Most characters of a user agent worth keeping.
const MAX_USER_AGENT_CHARS: usize = 200;

/// What became of a second-factor attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
    /// Neither the authenticator's code nor a backup code.
    Wrong,
    /// The authenticator's code of the moment.
    Code,
    /// A backup code, now spent.
    BackupCode,
}

impl Services {
    /// Describes the integrations given which of them actually started.
    fn describe(config: &AppConfig, s3: bool, smtp: bool, telegram: bool) -> Self {
        Self {
            s3: ServiceInfo {
                configured: s3,
                detail: match (s3, &config.s3) {
                    (true, Some(s3)) => format!(
                        "Uploads go to bucket {} at {} ({} addressing).",
                        s3.bucket,
                        s3.endpoint_url,
                        if s3.force_path_style {
                            "path-style"
                        } else {
                            "virtual-hosted"
                        }
                    ),
                    _ => off_detail(
                        config,
                        "S3 storage is off",
                        "File uploads are disabled. Set S3_ENDPOINT_URL, S3_BUCKET_NAME, \
                         S3_ACCESS_KEY and S3_SECRET_KEY to enable them.",
                    ),
                },
            },
            smtp: ServiceInfo {
                configured: smtp,
                detail: match (smtp, &config.smtp) {
                    (true, Some(smtp)) => format!(
                        "{} sends through {}:{} via {}.",
                        smtp.from_address,
                        smtp.host,
                        smtp.port,
                        if smtp.secure { "TLS" } else { "STARTTLS" }
                    ),
                    _ => off_detail(
                        config,
                        "email notifications are off",
                        "Email notifications are off. Set SMTP_HOST and MAIL_FROM to enable them.",
                    ),
                },
            },
            telegram: ServiceInfo {
                configured: telegram,
                detail: if telegram {
                    "The bot token is set; messages go to the chat IDs configured per form."
                        .to_owned()
                } else {
                    "Telegram notifications are off. Set TELEGRAM_BOT_TOKEN to enable them."
                        .to_owned()
                },
            },
        }
    }
}

/// The saved warning for a partially configured service, or a generic hint.
fn off_detail(config: &AppConfig, note_prefix: &str, fallback: &str) -> String {
    config
        .note_starting_with(note_prefix)
        .map(capitalize)
        .unwrap_or_else(|| fallback.to_owned())
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}
