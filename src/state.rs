//! Shared application state handed to every handler.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::SqlitePool;

use crate::auth::SessionManager;
use crate::config::{AppConfig, LOGIN_RATE_LIMIT_PER_MINUTE};
use crate::notify::email::EmailChannel;
use crate::notify::telegram::TelegramChannel;
use crate::notify::{Channel, Notifier, no_channels};
use crate::rate_limit::RateLimiter;
use crate::repository;
use crate::storage::{ObjectStore, S3Store};
use crate::util::split_list;

/// Rate-limit scope for public form submissions.
pub const SUBMIT_SCOPE: &str = "submit";

/// Rate-limit scope for login attempts.
pub const LOGIN_SCOPE: &str = "login";

/// Everything the handlers need, shared cheaply through the router.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<AppConfig>,
    pub sessions: Arc<SessionManager>,
    pub limiter: Arc<RateLimiter>,
    /// `None` while S3 is not configured; file fields are then disabled.
    pub storage: Option<Arc<dyn ObjectStore>>,
    pub notifier: Notifier,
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
            config,
            storage: None,
            notifier: no_channels(),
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
            Some(smtp) => match EmailChannel::new(smtp) {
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
            Some(token) => match TelegramChannel::new(token) {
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
