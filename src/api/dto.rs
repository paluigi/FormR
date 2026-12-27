//! The JSON the API speaks. Every type carries the descriptions that make up
//! its documentation, so that the OpenAPI document says what the code does.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::models::{Field, FieldType};

/// A field as the API shows it and as it takes it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldDto {
    /// Key under which the answer to the field is stored. Starts with a letter;
    /// letters, digits and underscores only; at most 64 characters.
    #[schema(example = "email")]
    pub name: String,
    /// What the visitor reads next to the input. At most 120 characters.
    #[schema(example = "Email")]
    pub label: String,
    // The kinds are spelled out here rather than referred to, so that a
    // reader sees them where the field is. The description is the enum's own:
    // one on the field would wrap the list in an `allOf` that says the kind is
    // also an object.
    #[serde(rename = "type")]
    #[schema(inline)]
    pub kind: FieldType,
    /// Whether the visitor must fill the field in. A group of checkboxes is
    /// never required.
    #[serde(default)]
    #[schema(example = true)]
    pub required: bool,
    /// Hint shown inside the input, for the kinds that are typed into.
    #[serde(default)]
    #[schema(example = "you@example.com")]
    pub placeholder: Option<String>,
    /// Choices of a dropdown, radio buttons or checkboxes: at least one, at
    /// most 100, each at most 200 characters. Empty for the other kinds.
    #[serde(default)]
    #[schema(example = json!(["Red", "Blue"]))]
    pub options: Vec<String>,
    /// Whether a file field takes several files.
    #[serde(default)]
    #[schema(example = false)]
    pub multiple: bool,
    /// Regular expression the whole answer must match, at most 200 characters.
    /// Only for `pattern` fields.
    #[serde(default)]
    #[schema(example = "B[0-9]{3}")]
    pub pattern: Option<String>,
    /// Most characters an answer may hold, from 1 to 50000. `null` leaves the
    /// default: 1000, or 20000 for `textarea`.
    #[serde(default)]
    #[schema(example = 250)]
    pub max_length: Option<u32>,
}

impl From<&Field> for FieldDto {
    fn from(field: &Field) -> Self {
        Self {
            name: field.name.clone(),
            label: field.label.clone(),
            kind: field.field_type,
            required: field.required,
            placeholder: field.placeholder.clone(),
            options: field.options.clone(),
            multiple: field.multiple,
            pattern: field.pattern.clone(),
            max_length: field.max_length,
        }
    }
}

/// A form as the API takes it: everything about it but what the server keeps.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FormIn {
    /// Name of the form, as the admin sees it. At most 120 characters.
    #[schema(example = "Contact")]
    pub name: String,
    /// The fields, in the order the visitor sees them. At least one, at most 40.
    pub fields: Vec<FieldDto>,
    /// What the visitor reads after sending the form. At most 500 characters;
    /// empty leaves the default message.
    #[serde(default)]
    #[schema(example = "Thanks! We will be in touch.")]
    pub success_message: String,
    /// Addresses a notification is sent to for every submission. At most 10.
    #[serde(default)]
    #[schema(example = json!(["jane@example.com"]))]
    pub notify_emails: Vec<String>,
    /// Telegram chat ids a notification is sent to. At most 10.
    #[serde(default)]
    #[schema(example = json!(["123456789"]))]
    pub notify_telegram_ids: Vec<String>,
}

/// What `PATCH /forms/{form_id}` changes. Fields cannot be changed this way:
/// a `PUT` replaces the whole definition.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FormPatchIn {
    /// New name of the form, at most 120 characters.
    #[schema(example = "Contact us")]
    pub name: Option<String>,
    /// New message the visitor reads after sending the form, at most 500
    /// characters; empty leaves the default message.
    #[schema(example = "Thanks! We will be in touch.")]
    pub success_message: Option<String>,
    /// New list of addresses a notification goes to for every submission. It
    /// replaces the whole list; an empty one ends the notifications.
    #[schema(example = json!(["jane@example.com"]))]
    pub notify_emails: Option<Vec<String>>,
    /// New list of Telegram chat ids, as the addresses above.
    #[schema(example = json!(["123456789"]))]
    pub notify_telegram_ids: Option<Vec<String>>,
}

/// A form as the API shows it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FormOut {
    #[schema(example = "411e7dcd3e114fd6")]
    pub id: String,
    /// Name of the form, as the admin sees it.
    #[schema(example = "Contact")]
    pub name: String,
    /// The fields, in the order the visitor sees them.
    pub fields: Vec<FieldDto>,
    /// What the visitor reads after sending the form.
    #[schema(example = "Thanks! We will be in touch.")]
    pub success_message: String,
    /// Addresses a notification is sent to for every submission.
    #[schema(example = json!(["jane@example.com"]))]
    pub notify_emails: Vec<String>,
    /// Telegram chat ids a notification is sent to.
    #[schema(example = json!(["123456789"]))]
    pub notify_telegram_ids: Vec<String>,
    /// Whether file fields can take uploads on this instance. A form with a
    /// `file` field is refused while this is false.
    #[schema(example = false)]
    pub uploads_enabled: bool,
    /// Submissions the form has received.
    #[schema(example = 3)]
    pub submission_count: i64,
    /// When the form was made.
    #[schema(example = "2026-12-24T02:08:56Z")]
    pub created_at: String,
    /// When the form was last changed.
    #[schema(example = "2026-12-24T02:08:56Z")]
    pub updated_at: String,
    /// Address of the form's own page, to share by link.
    #[schema(example = "http://localhost:8080/f/411e7dcd3e114fd6")]
    pub url: String,
    /// HTML to paste into a page to show the form there: the markup and the
    /// script that sends it. The page's site has to be in the allowed origins.
    #[schema(
        example = "<form data-formr=\"411e7dcd3e114fd6\" action=\"http://localhost:8080/api/submit/411e7dcd3e114fd6\" method=\"post\">…</form>\n<script>…</script>"
    )]
    pub embed_code: String,
}

/// Every form, most recently updated first.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FormsOut {
    /// Every form, most recently updated first.
    pub forms: Vec<FormOut>,
}

/// An uploaded file of a submission.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FileOut {
    /// Name of the field the file was uploaded to.
    #[schema(example = "cv")]
    pub field: String,
    /// Name the visitor's browser gave the file.
    #[schema(example = "cv.pdf")]
    pub name: String,
    /// Size of the file in bytes.
    #[schema(example = 12345)]
    pub size_bytes: i64,
    /// Type the browser declared for the file.
    #[schema(example = "application/pdf")]
    pub content_type: Option<String>,
    /// Link that downloads the file, valid for 15 minutes. Missing when no
    /// link could be made.
    #[schema(example = "https://storage.example.com/bucket/cv.pdf?X-Amz-Signature=…")]
    pub url: Option<String>,
}

/// One submission.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SubmissionOut {
    /// The submission's id.
    #[schema(example = "0363ab7d-dccf-4dfb-b96e-e644c64696bd")]
    pub id: String,
    /// The form it was sent through.
    #[schema(example = "411e7dcd3e114fd6")]
    pub form_id: String,
    /// When the submission arrived.
    #[schema(example = "2026-12-24T02:08:56Z")]
    pub received_at: String,
    /// The answers, by field name, exactly as the visitor typed or picked
    /// them. What was ticked in a group of checkboxes is joined with `|`.
    #[schema(example = json!({"name": "Jane Doe", "colour": "Blue", "toppings": "Ham|Cheese"}))]
    pub answers: BTreeMap<String, String>,
    /// The label of every field the visitor answered, to read the answers by.
    /// A field the form no longer has is named `<name> (removed field)`.
    #[schema(example = json!({"name": "Name", "colour": "Colour"}))]
    pub field_labels: BTreeMap<String, String>,
    /// The files uploaded with the submission.
    pub files: Vec<FileOut>,
    /// Address the submission was sent from, when it was noted.
    #[schema(example = "203.0.113.7")]
    pub sender_ip: Option<String>,
    /// `sent`, `skipped: <reason>`, `failed: <error>` or `pending`.
    #[schema(example = "skipped: not configured")]
    pub email_status: Option<String>,
    #[schema(example = "skipped: not configured")]
    pub telegram_status: Option<String>,
    /// Address of the submission's page in the admin area.
    #[schema(
        example = "http://localhost:8080/admin/submissions/0363ab7d-dccf-4dfb-b96e-e644c64696bd"
    )]
    pub url: String,
}

/// One page of a form's submissions, newest first.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SubmissionsOut {
    /// The submissions of this page, newest first.
    pub submissions: Vec<SubmissionOut>,
    /// Submissions that match, over all pages.
    #[schema(example = 57)]
    pub total: i64,
    /// How many a page holds, as asked for or 25 by default.
    #[schema(example = 25)]
    pub limit: i64,
    /// How many were skipped before this page.
    #[schema(example = 25)]
    pub offset: i64,
}

/// Paging and time span of a list of submissions.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SubmissionsQuery {
    /// Submissions to return at most: from 1 to 100, 25 by default.
    #[param(example = 25)]
    pub limit: Option<i64>,
    /// Submissions to skip before the page, to walk through them.
    #[param(example = 25)]
    pub offset: Option<i64>,
    /// Only submissions received at this moment or after it, as an RFC 3339
    /// timestamp such as `2026-12-24T00:00:00Z`.
    #[param(example = "2026-12-24T00:00:00Z")]
    pub since: Option<String>,
    /// Only submissions received before this moment.
    #[param(example = "2026-12-25T00:00:00Z")]
    pub until: Option<String>,
}

/// The websites allowed to embed forms.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OriginsOut {
    /// The app's own origin. It is always allowed, and is not in the list.
    #[schema(example = "http://localhost:8080")]
    pub app_origin: String,
    /// Every other origin allowed to embed a form.
    #[schema(example = json!(["https://www.example.com"]))]
    pub origins: Vec<String>,
}

/// One origin to add, or to put in place of another.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OriginIn {
    /// A bare origin such as `https://www.example.com`, with or without a
    /// port; no path, query or credentials.
    #[schema(example = "https://www.example.com")]
    pub origin: String,
}

/// The complete list of origins to keep.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OriginsIn {
    #[schema(example = json!(["https://www.example.com", "http://localhost:3000"]))]
    pub origins: Vec<String>,
}

/// Whether each optional integration is configured and active on this instance.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServicesOut {
    /// Whether S3-compatible file upload storage is enabled.
    #[schema(example = true)]
    pub uploads: bool,
    /// Whether SMTP email notifications are enabled.
    #[schema(example = true)]
    pub email: bool,
    /// Whether Telegram notifications are enabled.
    #[schema(example = false)]
    pub telegram: bool,
}

/// The one shape of every error the API answers with.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Stable name of the error: `bad_request`, `unauthorized`, `invalid_key`,
    /// `read_only_key`, `not_found`, `already_exists`, `too_large`,
    /// `validation_failed`, `rate_limited`, `timeout`, `method_not_allowed` or
    /// `server_error`.
    #[schema(example = "validation_failed")]
    pub error: String,
    /// What went wrong, in a sentence.
    #[schema(example = "The form could not be saved.")]
    pub message: String,
    /// The details: what could not be read, or everything wrong with what was
    /// sent, one line each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(example = json!(["Field 2 (Email): the label is required."]))]
    pub errors: Vec<String>,
}
