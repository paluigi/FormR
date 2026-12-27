//! Domain types: form definitions, field definitions and stored submissions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Success message assigned to forms that do not define one.
pub const DEFAULT_SUCCESS_MESSAGE: &str = "Thank you! Your message has been sent.";

/// Hidden field that bots tend to fill in and humans never see.
pub const HONEYPOT_FIELD: &str = "_website";

/// Character that separates the ticked options of a checkbox group in a
/// stored answer, e.g. `Ham|Cheese`.
pub const CHECKBOX_SEPARATOR: char = '|';

/// Longest success message accepted for a form.
pub const MAX_SUCCESS_MESSAGE_CHARS: usize = 500;

/// Most fields a single form may define.
pub const MAX_FIELDS: usize = 40;

/// Most characters a single-line answer may hold when the admin set no
/// maximum length for its field.
pub const DEFAULT_LINE_CHARS: u32 = 1_000;

/// Most characters a multi-line answer may hold when the admin set no maximum
/// length for its field.
pub const DEFAULT_TEXTAREA_CHARS: u32 = 20_000;

/// Largest maximum length an admin can give a field.
pub const MAX_FIELD_CHARS: u32 = 50_000;

/// Most characters of text one submission may hold in total.
pub const MAX_SUBMISSION_CHARS: usize = 200_000;

/// Most parts a submitted form body may consist of, files included.
pub const MAX_PARTS: usize = 100;

/// Most files one submission may carry.
pub const MAX_FILES_PER_SUBMISSION: usize = 25;

/// Kind of input rendered for a field. `text`, `email`, `number` and
/// `textarea` are typed into; `pattern` is text that has to match a regular
/// expression in full; `checkbox` is one box; `select`, `radio` and
/// `checkboxes` pick from options; `file` uploads, where uploads are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Email,
    Number,
    /// One line of text that has to match a regular expression.
    Pattern,
    Textarea,
    Checkbox,
    Select,
    /// One choice out of several, drawn as radio buttons.
    Radio,
    /// Any number of choices out of several, drawn as checkboxes. What is
    /// ticked is stored joined with [`CHECKBOX_SEPARATOR`].
    Checkboxes,
    File,
}

impl FieldType {
    /// Every supported kind, in builder order.
    pub const ALL: [FieldType; 10] = [
        FieldType::Text,
        FieldType::Email,
        FieldType::Number,
        FieldType::Pattern,
        FieldType::Textarea,
        FieldType::Checkbox,
        FieldType::Select,
        FieldType::Radio,
        FieldType::Checkboxes,
        FieldType::File,
    ];

    /// Identifier used in JSON and in the builder's type dropdown.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldType::Text => "text",
            FieldType::Email => "email",
            FieldType::Number => "number",
            FieldType::Pattern => "pattern",
            FieldType::Textarea => "textarea",
            FieldType::Checkbox => "checkbox",
            FieldType::Select => "select",
            FieldType::Radio => "radio",
            FieldType::Checkboxes => "checkboxes",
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
            FieldType::Pattern => "Custom validation",
            FieldType::Textarea => "Multi line text",
            FieldType::Checkbox => "Checkbox",
            FieldType::Select => "Dropdown",
            FieldType::Radio => "Radio buttons",
            FieldType::Checkboxes => "Checkboxes",
            FieldType::File => "File upload",
        }
    }

    /// Native `<input type>` used for this kind of field.
    pub fn input_type(self) -> &'static str {
        match self {
            FieldType::Email => "email",
            FieldType::Number => "number",
            FieldType::Radio => "radio",
            FieldType::Checkboxes => "checkbox",
            _ => "text",
        }
    }

    /// Whether a placeholder is meaningful for this kind of field.
    pub fn uses_placeholder(self) -> bool {
        matches!(
            self,
            FieldType::Text
                | FieldType::Email
                | FieldType::Number
                | FieldType::Pattern
                | FieldType::Textarea
        )
    }

    /// Whether the admin can set a maximum length for the answers.
    pub fn uses_max_length(self) -> bool {
        matches!(
            self,
            FieldType::Text | FieldType::Email | FieldType::Pattern | FieldType::Textarea
        )
    }

    /// Whether the visitor picks from a list of options.
    pub fn uses_options(self) -> bool {
        matches!(
            self,
            FieldType::Select | FieldType::Radio | FieldType::Checkboxes
        )
    }

    /// Whether the field is drawn as several inputs under one label.
    pub fn is_group(self) -> bool {
        matches!(self, FieldType::Radio | FieldType::Checkboxes)
    }

    /// Whether the field can be mandatory. Leaving every box of a group of
    /// checkboxes unticked is an answer like any other, so it is never
    /// incomplete.
    pub fn can_be_required(self) -> bool {
        self != FieldType::Checkboxes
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
    /// Choices for dropdowns, radio buttons and checkboxes; empty otherwise.
    #[serde(default)]
    pub options: Vec<String>,
    /// Whether a file field accepts several files; ignored by other kinds.
    #[serde(default)]
    pub multiple: bool,
    /// Regular expression an answer must match in full; only for `Pattern`
    /// fields.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Most characters an answer may hold, when the admin chose a limit of
    /// their own; `None` leaves the default for the field's type.
    #[serde(default)]
    pub max_length: Option<u32>,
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
            pattern: None,
            max_length: None,
        }
    }

    /// Most characters an answer to this field may hold: what the admin set,
    /// or the usual limit for its type. `None` for answers that are picked
    /// rather than typed.
    pub fn max_length(&self) -> Option<u32> {
        if !self.field_type.uses_max_length() {
            return None;
        }
        let default = if self.field_type == FieldType::Textarea {
            DEFAULT_TEXTAREA_CHARS
        } else {
            DEFAULT_LINE_CHARS
        };
        Some(self.max_length.unwrap_or(default))
    }

    /// Whether submissions must include a value for this field.
    ///
    /// File fields are exempt while storage is unavailable because the input is
    /// rendered disabled and cannot be filled in. A group of checkboxes is
    /// never required, whatever was saved for it.
    pub fn is_required(&self, storage_enabled: bool) -> bool {
        self.required
            && self.field_type.can_be_required()
            && (self.field_type != FieldType::File || storage_enabled)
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

/// An admin session, as stored in the `sessions` table.
#[derive(Debug, Clone)]
pub struct Session {
    /// SHA-256 of the token in the cookie, in hex; the token itself is never
    /// stored.
    pub id: String,
    pub created_at: String,
    /// Last time the session was seen, written down at most once an hour.
    pub last_seen_at: String,
    /// When the session ends, however often it is used.
    pub expires_at: String,
    pub ip: Option<String>,
    /// Start of the `User-Agent` the session was opened with.
    pub user_agent: Option<String>,
    /// Whether the second factor was given. It always counts as given while
    /// two-factor authentication is off.
    pub totp_verified: bool,
}

/// An API key, as stored in the `api_keys` table. The key itself is never
/// stored: `id` is the SHA-256 of it, as for a session.
#[derive(Debug, Clone)]
pub struct ApiKey {
    /// SHA-256 of the key, in hex.
    pub id: String,
    pub name: String,
    /// The first characters of the key, to tell the keys apart in the list.
    /// Too short to sign in with.
    pub prefix: String,
    /// Whether the key may only read.
    pub read_only: bool,
    pub created_at: String,
    /// Last time the key was used, written down at most once an hour.
    pub last_seen_at: Option<String>,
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
        assert_eq!(FieldType::parse("colour"), None);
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
            pattern: None,
            max_length: Some(250),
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
            "pattern",
            "max_length",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }

        // Definitions stored before a kind existed still load.
        let stored = r#"{"name":"cv","label":"CV","field_type":"file","required":true}"#;
        let field: Field = serde_json::from_str(stored).expect("decodes");
        assert_eq!(field.field_type, FieldType::File);
        assert_eq!(field.pattern, None);
        assert_eq!(field.max_length, None, "an old definition sets no limit");
    }

    #[test]
    fn answers_are_limited_by_type_unless_the_admin_sets_a_limit() {
        let text = Field::new("name", "Name", FieldType::Text);
        let notes = Field::new("notes", "Notes", FieldType::Textarea);
        assert_eq!(text.max_length(), Some(DEFAULT_LINE_CHARS));
        assert_eq!(notes.max_length(), Some(DEFAULT_TEXTAREA_CHARS));

        let mut own = Field::new("code", "Code", FieldType::Pattern);
        own.max_length = Some(8);
        assert_eq!(own.max_length(), Some(8));

        // Answers that are picked or counted have nothing to configure, and a
        // limit stored for another kind is ignored.
        for kind in [FieldType::Number, FieldType::Checkbox] {
            let mut field = Field::new("x", "X", kind);
            field.max_length = Some(5);
            assert!(!kind.uses_max_length(), "{kind:?}");
            assert_eq!(field.max_length(), None, "{kind:?}");
        }
    }

    #[test]
    fn kinds_say_what_they_need() {
        for kind in [FieldType::Select, FieldType::Radio, FieldType::Checkboxes] {
            assert!(kind.uses_options(), "{kind:?}");
        }
        for kind in [
            FieldType::Text,
            FieldType::Email,
            FieldType::Number,
            FieldType::Pattern,
        ] {
            assert!(!kind.uses_options() && kind.uses_placeholder(), "{kind:?}");
        }
        assert!(FieldType::Radio.is_group() && FieldType::Checkboxes.is_group());
        assert!(!FieldType::Select.is_group());
        assert_eq!(FieldType::Checkboxes.input_type(), "checkbox");
        assert_eq!(FieldType::Radio.input_type(), "radio");
        assert_eq!(FieldType::Pattern.label(), "Custom validation");
        for kind in FieldType::ALL {
            assert_eq!(
                kind.can_be_required(),
                kind != FieldType::Checkboxes,
                "{kind:?}"
            );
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
            pattern: None,
            max_length: None,
        };
        assert!(file.is_required(true));
        assert!(!file.is_required(false));
    }

    #[test]
    fn checkbox_groups_are_never_required() {
        // Not even when an old definition says so.
        let mut group = Field::new("toppings", "Toppings", FieldType::Checkboxes);
        group.required = true;
        assert!(!group.is_required(true));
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
