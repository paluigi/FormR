//! Askama view structs, one per HTML page or fragment.

use askama::Template;

use crate::AppState;
use crate::models::Form;
use crate::repository::FormSummary;
use crate::web::builder::{FieldDraft, FieldTypeOption, FormDraft};
use crate::web::respond::Csrf;

/// Everything the admin layout needs to draw the navigation.
#[derive(Debug, Clone)]
pub struct AdminContext<'a> {
    /// Navigation item to highlight: `forms` or `settings`.
    pub active: &'a str,
    pub flash: Option<Flash>,
    /// Name of the site, shown in the navigation and in the title.
    pub app_name: String,
    /// CSRF token of the session, for htmx and for every form on the page.
    pub csrf: String,
}

impl AdminContext<'_> {
    /// Context of an admin page served to the session behind `csrf`.
    pub fn new(
        active: &'static str,
        flash: Option<Flash>,
        state: &AppState,
        csrf: &Csrf,
    ) -> AdminContext<'static> {
        AdminContext {
            active,
            flash,
            app_name: state.config.app_name.clone(),
            csrf: csrf.0.clone(),
        }
    }
}

/// One-off message shown after a redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashKind {
    Success,
    Error,
}

impl FlashKind {
    /// CSS modifier of the flash box.
    pub fn css_class(self) -> &'static str {
        match self {
            FlashKind::Success => "ok",
            FlashKind::Error => "err",
        }
    }

    /// ARIA role that makes assistive technology announce the message.
    pub fn role(self) -> &'static str {
        match self {
            FlashKind::Success => "status",
            FlashKind::Error => "alert",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Flash {
    pub kind: FlashKind,
    pub message: String,
    /// A line under the message that says what to do with what follows it.
    note: Option<String>,
    /// One-time codes handed out with the message. The layout lists them
    /// under it, the once they are issued.
    codes: Vec<String>,
    /// A secret handed out with the message, the once it is made, in a field
    /// that copies it.
    secret: Option<String>,
}

impl Flash {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Success,
            message: message.into(),
            note: None,
            codes: Vec::new(),
            secret: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Error,
            message: message.into(),
            note: None,
            codes: Vec::new(),
            secret: None,
        }
    }

    /// The same message with one-time codes under it, at the top of the page
    /// where nothing has to be scrolled to see them.
    pub fn with_codes(mut self, codes: Vec<String>) -> Self {
        self.note = Some(
            "Keep these one-time codes somewhere safe: each one lets you sign in once \
             without the app. They are not shown again."
                .to_owned(),
        );
        self.codes = codes;
        self
    }

    /// The same message with a secret under it, at the top of the page, in a
    /// field that copies it. It is not shown a second time.
    pub fn with_secret(mut self, secret: String, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self.secret = Some(secret);
        self
    }
}

/// Status pill: CSS modifier plus the text to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    pub class: &'static str,
    pub text: String,
    /// The complete status when `text` only summarises it.
    detail: Option<String>,
}

impl Badge {
    /// Shows the complete status; a missing one reads as "not attempted yet".
    pub fn delivery(status: Option<&str>) -> Self {
        use crate::models::DeliveryState;

        let state = DeliveryState::of(status);
        Self {
            class: state.badge_class(),
            text: status.unwrap_or("pending").to_owned(),
            detail: None,
        }
    }

    /// One word for a crowded table; the complete status becomes the tooltip.
    pub fn compact(status: Option<&str>) -> Self {
        use crate::models::DeliveryState;

        let state = DeliveryState::of(status);
        Self {
            class: state.badge_class(),
            text: state.label().to_owned(),
            detail: Some(status.unwrap_or("pending").to_owned()),
        }
    }

    /// What a tooltip should say.
    pub fn title(&self) -> &str {
        self.detail.as_deref().unwrap_or(&self.text)
    }
}

/// Login form.
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginView {
    pub error: Option<String>,
    /// Path to continue to after logging in.
    pub next: String,
    /// Name of the site.
    pub app_name: String,
}

/// Second step of the sign-in, when two-factor authentication is on: the code
/// of an authenticator app, or a backup code.
#[derive(Template)]
#[template(path = "login_code.html")]
pub struct LoginCodeView {
    pub error: Option<String>,
    /// Path to continue to once the code is accepted.
    pub next: String,
    /// Name of the site.
    pub app_name: String,
}

/// Standalone page for a form that is shared by link.
#[derive(Template)]
#[template(path = "standalone.html")]
pub struct StandaloneView {
    pub form_name: String,
    /// Rendered `embed/form.html`.
    pub markup: String,
    /// Rendered `embed/script.js`.
    pub script: String,
    /// Name of the site, for the title.
    pub app_name: String,
}

/// Error page for failed HTML requests.
#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorView {
    pub status: axum::http::StatusCode,
    pub message: String,
}

/// Overview of every form.
#[derive(Template)]
#[template(path = "admin/forms_list.html")]
pub struct FormsListView<'a> {
    pub ctx: AdminContext<'a>,
    pub forms: Vec<FormSummary>,
}

/// Form editor; also carries the embed panel once the form exists.
#[derive(Template)]
#[template(path = "admin/form_edit.html")]
pub struct FormEditView<'a> {
    pub ctx: AdminContext<'a>,
    /// `None` while the form is being created.
    pub form_id: Option<String>,
    /// URL the editor posts to.
    pub action: String,
    pub draft: FormDraft,
    pub errors: Vec<String>,
    pub field_types: Vec<FieldTypeOption>,
    /// Markup plus script, shown in a copyable text area.
    pub embed: Option<String>,
    pub standalone_url: String,
    pub submission_count: i64,
    pub app_origin: String,
    pub email_enabled: bool,
    pub telegram_enabled: bool,
}

/// One row of the field editor, also served on its own when a row is added.
#[derive(Template)]
#[template(path = "admin/field_row.html")]
pub struct FieldRowView {
    pub field: FieldDraft,
    pub field_types: Vec<FieldTypeOption>,
}

/// The inputs that depend on a field's type, swapped in when the type changes.
#[derive(Template)]
#[template(path = "admin/field_extra.html")]
pub struct FieldExtraView {
    pub field: FieldDraft,
}

/// One row of a submissions table.
#[derive(Debug, Clone)]
pub struct SubmissionRow {
    pub submission: crate::models::Submission,
    pub preview: String,
    pub email: Badge,
    pub telegram: Badge,
}

/// Paginated submissions of one form.
#[derive(Template)]
#[template(path = "admin/submissions.html")]
pub struct SubmissionsView<'a> {
    pub ctx: AdminContext<'a>,
    pub form: Form,
    pub rows: Vec<SubmissionRow>,
    /// 1-based page number.
    pub page: i64,
    pub pages: i64,
    pub total: i64,
}

/// A submitted value, in form order.
#[derive(Debug, Clone)]
pub struct ValueRow {
    pub label: String,
    pub name: String,
    pub value: String,
}

/// An uploaded file and the temporary link to fetch it, if one could be made.
#[derive(Debug, Clone)]
pub struct FileLink {
    pub name: String,
    /// Human-readable size.
    pub size: String,
    pub url: Option<String>,
    pub error: Option<String>,
}

/// One submission with everything the admin knows about it.
#[derive(Template)]
#[template(path = "admin/submission_detail.html")]
pub struct SubmissionDetailView<'a> {
    pub ctx: AdminContext<'a>,
    pub form: Form,
    pub id: String,
    pub received: String,
    /// Empty when the client address is unknown.
    pub ip: String,
    pub values: Vec<ValueRow>,
    pub files: Vec<FileLink>,
    pub email: Badge,
    pub telegram: Badge,
}

/// Settings: allowed origins, the state of each optional service,
/// two-factor authentication, API keys, and the live logins.
#[derive(Template)]
#[template(path = "admin/settings.html")]
pub struct SettingsView<'a> {
    pub ctx: AdminContext<'a>,
    pub allowed_origins: String,
    pub app_origin: String,
    pub services: Vec<ServiceCard>,
    /// Two-factor authentication, as the page shows it right now.
    pub two_factor: TwoFactorCard,
    /// The API keys, as the page shows them right now.
    pub keys: KeysCard,
    /// Address the API is called at on this instance.
    pub api_base: String,
    /// Every live session, the one viewing the page included.
    pub sessions: Vec<SessionRow>,
    /// Outcome of the last "send test" request when the page re-rendered.
    pub test_result: Option<TestResult>,
}

/// The API keys card of the settings page.
#[derive(Debug, Clone, Default)]
pub struct KeysCard {
    /// Every key, newest first.
    pub keys: Vec<KeyRow>,
    /// Why the last request on this card was refused.
    pub error: Option<String>,
    /// What was typed in the form when a request on it was refused, so that
    /// it does not have to be typed again. Never the password.
    pub draft: KeyDraft,
}

/// The making of a key, as typed.
#[derive(Debug, Clone, Default)]
pub struct KeyDraft {
    pub name: String,
    /// `full` or `readonly`; anything else shows the read-only choice.
    pub access: String,
}

/// An API key as the settings page lists it: never the key itself, only the
/// characters that tell it from another.
#[derive(Debug, Clone)]
pub struct KeyRow {
    /// Hash of the key, which names it in the revoke link.
    pub id: String,
    pub name: String,
    /// The key's first characters, with an ellipsis.
    pub prefix: String,
    /// Whether the key can read, but change nothing.
    pub read_only: bool,
    pub created: DayAndTime,
    /// Empty until the key was first used.
    pub last_used: Option<DayAndTime>,
}

/// A moment as a crowded table shows it: the day, and the time under it.
#[derive(Debug, Clone)]
pub struct DayAndTime {
    pub day: String,
    pub clock: String,
}

/// The two-factor card of the settings page. What it shows depends on where
/// the set-up stands, and on what the last request on it revealed.
#[derive(Debug, Clone, Default)]
pub struct TwoFactorCard {
    /// On, once the code confirming the secret was given.
    pub enabled: bool,
    /// The QR code, as the address of an `<img>`: while a set-up waits to be
    /// confirmed, and after the admin asked to see it again.
    pub qr: Option<String>,
    /// The secret in base32, for an app that cannot scan. Shown with the code.
    pub secret: Option<String>,
    /// Why the last request on this card was refused.
    pub error: Option<String>,
}

impl TwoFactorCard {
    /// The card with nothing revealed and nothing to say.
    pub fn blank() -> Self {
        Self::default()
    }

    /// The card with the QR code and the secret on it, ready to be scanned.
    pub fn revealing(self, qr: String, secret: &str) -> Self {
        Self {
            qr: Some(qr),
            secret: Some(secret.to_owned()),
            ..self
        }
    }
}

/// A live login, as the settings page lists it.
#[derive(Debug, Clone)]
pub struct SessionRow {
    /// Hash of its token, which names it in the revoke link.
    pub id: String,
    pub started: String,
    pub last_seen: String,
    /// Empty when the address was not known.
    pub ip: String,
    /// What the browser called itself, in a word or two.
    pub browser: String,
    /// The whole `User-Agent`, for a tooltip.
    pub user_agent: Option<String>,
    /// Whether this is the session the page is viewed from.
    pub current: bool,
    /// Whether it gave its second factor; it may be waiting for one.
    pub verified: bool,
}

/// How one optional service is doing and how to probe it.
#[derive(Debug, Clone)]
pub struct ServiceCard {
    /// `s3`, `smtp` or `telegram`; used as an HTML id.
    pub id: &'static str,
    pub name: &'static str,
    pub configured: bool,
    /// One-word status shown in the badge, e.g. `Configured`.
    pub state: &'static str,
    /// CSS modifier of the status badge.
    pub badge: &'static str,
    pub detail: String,
    /// Present only for services that can be probed.
    pub test: Option<TestForm>,
}

/// The small form that sends a test message through a service.
#[derive(Debug, Clone)]
pub struct TestForm {
    pub action: &'static str,
    pub input_name: &'static str,
    pub input_type: &'static str,
    pub placeholder: &'static str,
    pub button_label: &'static str,
}

/// What became of a test message.
#[derive(Debug, Clone)]
pub struct TestResult {
    /// Service id the result belongs to.
    pub service: &'static str,
    /// `sent`, `skipped: …` or `failed: …`, exactly as the notifier reports it.
    pub status: String,
}

impl TestResult {
    pub fn new(service: &'static str, status: String) -> Self {
        Self { service, status }
    }

    /// CSS modifier of the flash box showing this result.
    pub fn class(&self) -> &'static str {
        if self.status == "sent" { "ok" } else { "err" }
    }

    /// Text to show: a plain sentence instead of the bare `sent` status.
    pub fn message(&self) -> String {
        if self.status == "sent" {
            "Sent successfully.".to_owned()
        } else {
            self.status.clone()
        }
    }
}

/// Standalone fragment with the outcome of a test message.
#[derive(Template)]
#[template(path = "admin/test_result.html")]
pub struct TestResultView {
    pub class: &'static str,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::Badge;

    #[test]
    fn a_compact_badge_summarises_and_keeps_the_reason() {
        let badge = Badge::compact(Some("failed: timed out"));
        assert_eq!(badge.class, "err");
        assert_eq!(badge.text, "Failed");
        assert_eq!(badge.title(), "failed: timed out");
    }

    #[test]
    fn a_full_badge_shows_the_status_verbatim() {
        let badge = Badge::delivery(Some("skipped: not configured"));
        assert_eq!(badge.class, "muted");
        assert_eq!(badge.text, "skipped: not configured");
        assert_eq!(badge.title(), badge.text);

        let missing = Badge::delivery(None);
        assert_eq!(missing.text, "pending");
        assert_eq!(Badge::compact(None).text, "Pending");
    }
}
