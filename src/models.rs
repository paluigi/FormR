//! Domain types: form definitions, field definitions and stored submissions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Success message assigned to forms that do not define one.
pub const DEFAULT_SUCCESS_MESSAGE: &str = "Thank you! Your message has been sent.";

/// Hidden field that bots tend to fill in and humans never see.
pub const HONEYPOT_FIELD: &str = "_website";

/// Longest success message accepted for a form.
pub const MAX_SUCCESS_MESSAGE_CHARS: usize = 500;

/// Most fields a single form may define.
pub const MAX_FIELDS: usize = 40;

/// Kind of input rendered for a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Email,
    Number,
    Textarea,
    Checkbox,
    Select,
    File,
}

impl FieldType {
    /// Every supported kind, in builder order.
    pub const ALL: [FieldType; 7] = [
        FieldType::Text,
        FieldType::Email,
        FieldType::Number,
        FieldType::Textarea,
        FieldType::Checkbox,
        FieldType::Select,
        FieldType::File,
    ];

    /// Identifier used in JSON and in the builder's type dropdown.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldType::Text => "text",
            FieldType::Email => "email",
            FieldType::Number => "number",
            FieldType::Textarea => "textarea",
            FieldType::Checkbox => "checkbox",
            FieldType::Select => "select",
            FieldType::File => "file",
        }
    }

    /// Parses an identifier produced by [`FieldType::as_str`].
    pub fn parse(value: &str) -> Option<FieldType> {
        FieldType::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
    }

    /// Label shown in the builder's type dropdown.
    pub fn label(self) -> &'static str {
        match self {
            FieldType::Text => "Single line text",
            FieldType::Email => "Email",
            FieldType::Number => "Number",
            FieldType::Textarea => "Multi line text",
            FieldType::Checkbox => "Checkbox",
            FieldType::Select => "Dropdown",
            FieldType::File => "File upload",
        }
    }

    /// Native `<input type>` used for single-line inputs.
    pub fn input_type(self) -> &'static str {
        match self {
            FieldType::Email => "email",
            FieldType::Number => "number",
            _ => "text",
        }
    }

    /// Whether a placeholder is meaningful for this kind of field.
    pub fn uses_placeholder(self) -> bool {
        matches!(
            self,
            FieldType::Text | FieldType::Email | FieldType::Number | FieldType::Textarea
        )
    }
}

/// A single field definition, as stored in `forms.fields_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub label: String,
    pub field_type: FieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub placeholder: Option<String>,
    /// Choices for dropdowns; empty for every other kind.
    #[serde(default)]
    pub options: Vec<String>,
    /// Whether a file field accepts several files; ignored by other kinds.
    #[serde(default)]
    pub multiple: bool,
}

impl Field {
    /// An optional field of the given kind, without placeholder or options.
    pub fn new(name: &str, label: &str, field_type: FieldType) -> Self {
        Self {
            name: name.to_owned(),
            label: label.to_owned(),
            field_type,
            required: false,
            placeholder: None,
            options: Vec::new(),
            multiple: false,
        }
    }

    /// Whether submissions must include a value for this field.
    ///
    /// File fields are exempt while storage is unavailable because the input is
    /// rendered disabled and cannot be filled in.
    pub fn is_required(&self, storage_enabled: bool) -> bool {
        self.required && (self.field_type != FieldType::File || storage_enabled)
    }
}

/// Checks that `name` is usable as a machine key: it becomes a JSON key, an
/// HTML `name` attribute and a lookup in exports. Underscore prefixes are
/// reserved for control fields such as the honeypot.
pub fn is_valid_field_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && name.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A form definition, as stored in the `forms` table.
#[derive(Debug, Clone)]
pub struct Form {
    pub id: String,
    pub name: String,
    pub fields: Vec<Field>,
    pub success_message: String,
    pub notify_emails: Vec<String>,
    pub notify_telegram_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Metadata recorded for one uploaded file, as stored in `submissions.files_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub field_name: String,
    pub original_name: String,
    pub s3_key: String,
    pub content_type: Option<String>,
    pub size_bytes: i64,
}

/// One submission, as stored in the `submissions` table.
#[derive(Debug, Clone)]
pub struct Submission {
    pub id: String,
    pub form_id: String,
    /// Submitted values keyed by field name; file fields are not included.
    pub data: BTreeMap<String, String>,
    pub files: Vec<FileMeta>,
    pub sender_ip: Option<String>,
    /// `sent`, `skipped: <reason>`, `failed: <error>` or `pending`.
    pub email_status: Option<String>,
    /// `sent`, `skipped: <reason>`, `failed: <error>` or `pending`.
    pub telegram_status: Option<String>,
    pub created_at: String,
}

/// Delivery state of a notification, derived from a status string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Sent,
    Skipped,
    Failed,
    Pending,
}

impl DeliveryState {
    /// Classifies a stored status string.
    pub fn of(status: Option<&str>) -> DeliveryState {
        match status {
            Some(status) if status.starts_with("sent") => DeliveryState::Sent,
            Some(status) if status.starts_with("skipped") => DeliveryState::Skipped,
            Some(status) if status.starts_with("failed") => DeliveryState::Failed,
            _ => DeliveryState::Pending,
        }
    }

    /// CSS modifier used for the status badge.
    pub fn badge_class(self) -> &'static str {
        match self {
            DeliveryState::Sent => "ok",
            DeliveryState::Skipped => "muted",
            DeliveryState::Failed => "err",
            DeliveryState::Pending => "muted",
        }
    }

    /// One word, for places without room for the complete status.
    pub fn label(self) -> &'static str {
        match self {
            DeliveryState::Sent => "Sent",
            DeliveryState::Skipped => "Skipped",
            DeliveryState::Failed => "Failed",
            DeliveryState::Pending => "Pending",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_type_round_trips_through_json() {
        for kind in FieldType::ALL {
            let json = serde_json::to_string(&kind).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            assert_eq!(FieldType::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(FieldType::parse("radio"), None);
    }

    #[test]
    fn field_json_omits_nothing_the_spec_requires() {
        let field = Field {
            name: "email".into(),
            label: "Email".into(),
            field_type: FieldType::Email,
            required: true,
            placeholder: None,
            options: Vec::new(),
            multiple: false,
        };
        let json: serde_json::Value = serde_json::to_value(&field).unwrap_or_default();
        for key in [
            "name",
            "label",
            "field_type",
            "required",
            "placeholder",
            "options",
            "multiple",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn field_name_rules_reject_reserved_and_awkward_keys() {
        assert!(is_valid_field_name("email"));
        assert!(is_valid_field_name("Consent_2"));
        assert!(!is_valid_field_name("_website"));
        assert!(!is_valid_field_name("2lives"));
        assert!(!is_valid_field_name("first name"));
        assert!(!is_valid_field_name(""));
    }

    #[test]
    fn file_fields_stop_being_required_without_storage() {
        let file = Field {
            name: "cv".into(),
            label: "CV".into(),
            field_type: FieldType::File,
            required: true,
            placeholder: None,
            options: Vec::new(),
            multiple: false,
        };
        assert!(file.is_required(true));
        assert!(!file.is_required(false));
    }

    #[test]
    fn delivery_state_maps_status_prefixes() {
        assert_eq!(DeliveryState::of(Some("sent")), DeliveryState::Sent);
        assert_eq!(
            DeliveryState::of(Some("skipped: no recipients")),
            DeliveryState::Skipped
        );
        assert_eq!(
            DeliveryState::of(Some("failed: timeout")),
            DeliveryState::Failed
        );
        assert_eq!(DeliveryState::of(Some("pending")), DeliveryState::Pending);
        assert_eq!(DeliveryState::of(None), DeliveryState::Pending);
    }
}
