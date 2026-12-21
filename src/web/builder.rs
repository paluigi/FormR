//! The form editor: parsing the posted rows and validating them.

use crate::models::{
    DEFAULT_SUCCESS_MESSAGE, Field, FieldType, Form, MAX_FIELDS, MAX_SUCCESS_MESSAGE_CHARS,
    is_valid_field_name,
};
use crate::util::{looks_like_email, split_list};

/// Longest accepted form name or field label.
const MAX_LABEL_CHARS: usize = 120;

/// Longest accepted placeholder or option.
const MAX_SHORT_TEXT_CHARS: usize = 200;

/// Most options a dropdown may list.
const MAX_OPTIONS: usize = 100;

/// One row of the field editor, exactly as the browser posted it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldDraft {
    pub field_type: String,
    pub label: String,
    pub name: String,
    pub required: bool,
    pub placeholder: String,
    /// Options as typed: comma- or newline-separated.
    pub options: String,
    pub multiple: bool,
}

impl FieldDraft {
    /// A row for a brand-new field of the given kind.
    pub fn new(field_type: FieldType) -> Self {
        Self {
            field_type: field_type.as_str().to_owned(),
            ..Self::default()
        }
    }

    /// The options the admin typed, as a list.
    pub fn option_list(&self) -> Vec<String> {
        split_list(&self.options)
    }

    /// Whether nothing at all was filled in.
    fn is_blank(&self) -> bool {
        self.label.is_empty()
            && self.name.is_empty()
            && self.placeholder.is_empty()
            && self.options.is_empty()
            && !self.required
            && !self.multiple
    }
}

/// A field type as the editor's dropdown lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldTypeOption {
    pub id: &'static str,
    pub label: &'static str,
    pub disabled: bool,
}

/// Lists every field type, in builder order. File uploads are disabled while
/// no storage is configured, so new forms cannot grow unusable file fields.
pub fn field_type_options(storage_enabled: bool) -> Vec<FieldTypeOption> {
    FieldType::ALL
        .into_iter()
        .map(|kind| FieldTypeOption {
            id: kind.as_str(),
            label: kind.label(),
            disabled: kind == FieldType::File && !storage_enabled,
        })
        .collect()
}

/// The editor form as posted, before validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormDraft {
    pub name: String,
    pub fields: Vec<FieldDraft>,
    pub success_message: String,
    pub notify_emails: String,
    pub notify_telegram_ids: String,
}

impl FormDraft {
    /// The editor state for an existing form.
    pub fn from_form(form: &Form) -> Self {
        Self {
            name: form.name.clone(),
            fields: form
                .fields
                .iter()
                .map(|field| FieldDraft {
                    field_type: field.field_type.as_str().to_owned(),
                    label: field.label.clone(),
                    name: field.name.clone(),
                    required: field.required,
                    placeholder: field.placeholder.clone().unwrap_or_default(),
                    options: field.options.join("\n"),
                    multiple: field.multiple,
                })
                .collect(),
            success_message: form.success_message.clone(),
            notify_emails: form.notify_emails.join("\n"),
            notify_telegram_ids: form.notify_telegram_ids.join("\n"),
        }
    }

    /// A new form with one empty row to start from.
    pub fn blank() -> Self {
        Self {
            fields: vec![FieldDraft::new(FieldType::Text)],
            ..Self::default()
        }
    }

    /// Rebuilds the rows from the posted order. Controls arrive in document
    /// order and each row starts with its label input, so a new label begins
    /// a new row however the rows were reordered, added or removed.
    pub fn from_pairs(pairs: &[(String, String)]) -> Self {
        let value = |key: &str| {
            pairs
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        };
        let mut draft = Self {
            name: value("name"),
            fields: Vec::new(),
            success_message: value("success_message"),
            notify_emails: value("notify_emails"),
            notify_telegram_ids: value("notify_telegram_ids"),
        };

        for (key, text) in pairs {
            if key == "f_label" {
                draft.fields.push(FieldDraft {
                    label: text.clone(),
                    ..FieldDraft::default()
                });
                continue;
            }
            let Some(field) = draft.fields.last_mut() else {
                continue;
            };
            match key.as_str() {
                "f_name" => field.name = text.clone(),
                "f_type" => field.field_type = text.clone(),
                "f_placeholder" => field.placeholder = text.clone(),
                "f_options" => field.options = text.clone(),
                // Checkboxes are omitted entirely when unchecked.
                "f_required" => field.required = !text.is_empty(),
                "f_multiple" => field.multiple = !text.is_empty(),
                _ => {}
            }
        }
        draft
    }
}

/// A validated form definition, ready to store.
#[derive(Debug, Clone)]
pub struct FormInput {
    pub name: String,
    pub fields: Vec<Field>,
    pub success_message: String,
    pub notify_emails: Vec<String>,
    pub notify_telegram_ids: Vec<String>,
}

/// Turns a draft into a storable definition, or lists everything wrong with it.
///
/// `existing` is the saved form when editing; its file fields may stay even
/// while storage is unavailable, whereas new ones are refused.
pub fn validate(
    draft: &FormDraft,
    existing: Option<&Form>,
    storage_enabled: bool,
) -> Result<FormInput, Vec<String>> {
    let mut errors = Vec::new();

    let name = draft.name.trim();
    if name.is_empty() {
        errors.push("Give the form a name.".to_owned());
    } else if name.chars().count() > MAX_LABEL_CHARS {
        errors.push(format!(
            "The form name must be {MAX_LABEL_CHARS} characters or fewer."
        ));
    }

    // Rows that were added but never filled in are ignored rather than rejected.
    let rows: Vec<&FieldDraft> = draft.fields.iter().filter(|row| !row.is_blank()).collect();
    if rows.is_empty() {
        errors.push("Add at least one field.".to_owned());
    } else if rows.len() > MAX_FIELDS {
        errors.push(format!("A form can have at most {MAX_FIELDS} fields."));
    }

    let mut fields = Vec::new();
    let mut names = Vec::new();
    for (position, row) in rows.iter().enumerate() {
        let number = position + 1;
        let label = row.label.trim();
        if label.is_empty() {
            errors.push(format!("Field {number}: the label is required."));
        } else if label.chars().count() > MAX_LABEL_CHARS {
            errors.push(format!(
                "Field {number}: the label must be {MAX_LABEL_CHARS} characters or fewer."
            ));
        }

        let Some(field_type) = FieldType::parse(&row.field_type) else {
            errors.push(format!("Field {number} ({label}): unknown field type."));
            continue;
        };

        if !is_valid_field_name(&row.name) {
            errors.push(format!(
                "Field {number} ({label}): the name must start with a letter and use only \
                     letters, digits and underscores."
            ));
        } else if names.contains(&row.name) {
            errors.push(format!(
                "Field {number} ({label}): the name \"{}\" is already used by another field.",
                row.name
            ));
        }
        names.push(row.name.clone());

        let options = row.option_list();
        if field_type == FieldType::Select && options.is_empty() {
            errors.push(format!(
                "Field {number} ({label}): a dropdown needs at least one option."
            ));
        }
        if row.placeholder.chars().count() > MAX_SHORT_TEXT_CHARS
            || options
                .iter()
                .any(|option| option.chars().count() > MAX_SHORT_TEXT_CHARS)
        {
            errors.push(format!(
                "Field {number} ({label}): placeholders and options must be \
                 {MAX_SHORT_TEXT_CHARS} characters or fewer."
            ));
        }
        if options.len() > MAX_OPTIONS {
            errors.push(format!(
                "Field {number} ({label}): a dropdown can have at most {MAX_OPTIONS} options."
            ));
        }
        let kept_file_field = existing.is_some_and(|form| {
            form.fields
                .iter()
                .any(|field| field.name == row.name && field.field_type == FieldType::File)
        });
        if field_type == FieldType::File && !storage_enabled && !kept_file_field {
            errors.push(format!(
                "Field {number} ({label}): file uploads need S3 storage, which is not \
                 configured. Remove the field or configure S3."
            ));
        }

        fields.push(Field {
            name: row.name.clone(),
            label: label.to_owned(),
            field_type,
            required: row.required,
            // Only text inputs can show a placeholder; do not store dead text.
            placeholder: (field_type.uses_placeholder() && !row.placeholder.trim().is_empty())
                .then(|| row.placeholder.trim().to_owned()),
            options,
            multiple: row.multiple && field_type == FieldType::File,
        });
    }

    let success_message = draft.success_message.trim();
    if success_message.chars().count() > MAX_SUCCESS_MESSAGE_CHARS {
        errors.push(format!(
            "The success message must be {MAX_SUCCESS_MESSAGE_CHARS} characters or fewer."
        ));
    }

    let notify_emails = split_list(&draft.notify_emails);
    if let Some(bad) = notify_emails.iter().find(|email| !looks_like_email(email)) {
        errors.push(format!(
            "\"{bad}\" is not a valid notification email address."
        ));
    }
    let notify_telegram_ids = split_list(&draft.notify_telegram_ids);
    if let Some(bad) = notify_telegram_ids
        .iter()
        .find(|id| id.parse::<i64>().is_err())
    {
        errors.push(format!(
            "\"{bad}\" is not a Telegram chat ID (expected a number)."
        ));
    }

    if errors.is_empty() {
        Ok(FormInput {
            name: name.to_owned(),
            fields,
            success_message: if success_message.is_empty() {
                DEFAULT_SUCCESS_MESSAGE.to_owned()
            } else {
                success_message.to_owned()
            },
            notify_emails,
            notify_telegram_ids,
        })
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn rows_are_split_on_labels_in_posted_order() {
        // The second row was moved above the first, and a trailing row is blank.
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Contact"),
            ("f_label", "Second"),
            ("f_name", "second"),
            ("f_type", "select"),
            ("f_options", "A\nB, C"),
            ("f_label", "First"),
            ("f_name", "first"),
            ("f_type", "textarea"),
            ("f_placeholder", "Hello"),
            ("f_required", "on"),
            ("f_label", ""),
            ("success_message", "Thanks"),
            ("notify_emails", "a@example.com, b@example.com"),
            ("notify_telegram_ids", "123\n-456"),
        ]));

        assert_eq!(draft.name, "Contact");
        assert_eq!(draft.fields.len(), 3, "every label starts a row");
        assert_eq!(draft.fields[0].label, "Second");
        assert_eq!(draft.fields[0].option_list(), ["A", "B", "C"]);
        assert!(
            draft.fields[1].required,
            "checkbox value marks the row required"
        );
        assert!(!draft.fields[1].multiple, "unchecked checkboxes are absent");
        assert_eq!(draft.fields[2], FieldDraft::default(), "blank trailing row");
        assert_eq!(draft.success_message, "Thanks");
    }

    #[test]
    fn existing_forms_round_trip_through_the_draft() {
        let mut field = Field::new("country", "Country", FieldType::Select);
        field.options = vec!["Italy".into(), "France".into()];
        field.required = true;
        let form = Form {
            id: "abc123".into(),
            name: "Contact".into(),
            fields: vec![Field::new("name", "Name", FieldType::Text), field],
            success_message: "Thanks!".into(),
            notify_emails: vec!["a@example.com".into()],
            notify_telegram_ids: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let draft = FormDraft::from_form(&form);
        assert_eq!(draft.fields[1].options, "Italy\nFrance");
        assert_eq!(draft.fields[1].field_type, "select");
        assert!(draft.fields[1].required);

        let input = validate(&draft, Some(&form), false).expect("round-trips");
        assert_eq!(input.name, form.name);
        assert_eq!(input.fields, form.fields, "definitions survive unchanged");
        assert_eq!(input.success_message, "Thanks!");
        assert_eq!(input.notify_emails, form.notify_emails);
    }

    #[test]
    fn blank_rows_are_dropped_and_defaults_applied() {
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "  Contact  "),
            ("f_label", "Email"),
            ("f_name", "email"),
            ("f_type", "email"),
            ("f_placeholder", "   "),
            ("f_label", ""),
        ]));
        let input = validate(&draft, None, true).expect("valid");
        assert_eq!(input.name, "Contact", "trimmed");
        assert_eq!(input.fields.len(), 1, "blank row dropped");
        assert_eq!(
            input.fields[0].placeholder, None,
            "blank placeholder cleared"
        );
        assert_eq!(input.success_message, DEFAULT_SUCCESS_MESSAGE);
    }

    #[test]
    fn problems_are_all_reported_at_once() {
        let too_long = "x".repeat(MAX_SUCCESS_MESSAGE_CHARS + 1);
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", ""),
            ("f_label", "Name"),
            ("f_name", "name"),
            ("f_type", "text"),
            ("f_label", "Colour"),
            ("f_name", "name"),
            ("f_type", "select"),
            ("f_label", "Where"),
            ("f_name", "where"),
            ("f_type", "radio"),
            ("success_message", too_long.as_str()),
            ("notify_emails", "not-an-email"),
            ("notify_telegram_ids", "abc"),
        ]));
        let errors = validate(&draft, None, true).expect_err("invalid");
        let joined = errors.join("\n");
        for expected in [
            "Give the form a name",
            "Field 2 (Colour): the name \"name\" is already used",
            "Field 2 (Colour): a dropdown needs at least one option",
            "Field 3 (Where): unknown field type",
            "success message must be 500",
            "\"not-an-email\" is not a valid notification email",
            "\"abc\" is not a Telegram chat ID",
        ] {
            assert!(
                joined.contains(expected),
                "missing {expected:?} in:\n{joined}"
            );
        }
    }

    #[test]
    fn file_fields_need_storage_unless_they_already_existed() {
        let with_file = pairs(&[
            ("name", "Apply"),
            ("f_label", "CV"),
            ("f_name", "cv"),
            ("f_type", "file"),
            ("f_multiple", "on"),
        ]);
        let draft = FormDraft::from_pairs(&with_file);

        assert!(
            validate(&draft, None, false).is_err(),
            "new file field refused"
        );
        assert!(validate(&draft, None, true).is_ok(), "allowed with storage");

        let existing = Form {
            id: "abc123".into(),
            name: "Apply".into(),
            fields: {
                let mut cv = Field::new("cv", "CV", FieldType::File);
                cv.multiple = true;
                vec![cv]
            },
            success_message: String::new(),
            notify_emails: Vec::new(),
            notify_telegram_ids: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let input = validate(&draft, Some(&existing), false).expect("kept file field is fine");
        assert!(
            input.fields[0].multiple,
            "the multiple flag survives for files"
        );

        let mut draft = draft;
        draft.fields[0].name = "photo".into();
        assert!(
            validate(&draft, Some(&existing), false).is_err(),
            "renaming makes it a new field"
        );
    }

    #[test]
    fn multiple_flag_only_applies_to_files() {
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Contact"),
            ("f_label", "Name"),
            ("f_name", "name"),
            ("f_type", "text"),
            ("f_multiple", "on"),
        ]));
        let input = validate(&draft, None, true).expect("valid");
        assert!(!input.fields[0].multiple);
    }

    #[test]
    fn file_type_is_only_offered_with_storage() {
        let option = |storage: bool| {
            field_type_options(storage)
                .into_iter()
                .find(|option| option.id == "file")
        };
        assert!(option(false).is_some_and(|option| option.disabled));
        assert!(option(true).is_some_and(|option| !option.disabled));
        assert_eq!(field_type_options(true).len(), FieldType::ALL.len());
    }
}
