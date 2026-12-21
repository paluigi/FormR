//! Askama view structs, one per HTML page or fragment.

use askama::Template;

use crate::models::Form;
use crate::repository::FormSummary;
use crate::web::builder::{FieldDraft, FieldTypeOption, FormDraft};

/// Everything the admin layout needs to draw the navigation.
#[derive(Debug, Clone)]
pub struct AdminContext<'a> {
    /// Navigation item to highlight: `forms` or `settings`.
    pub active: &'a str,
    pub flash: Option<Flash>,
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
}

impl Flash {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Success,
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Error,
            message: message.into(),
        }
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

/// Settings: allowed origins and the state of each optional service.
#[derive(Template)]
#[template(path = "admin/settings.html")]
pub struct SettingsView<'a> {
    pub ctx: AdminContext<'a>,
    pub allowed_origins: String,
    pub app_origin: String,
    pub services: Vec<ServiceCard>,
    /// Outcome of the last "send test" request when the page re-rendered.
    pub test_result: Option<TestResult>,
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
