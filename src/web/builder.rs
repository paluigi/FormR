//! The form editor: parsing the posted rows and validating them.

use crate::models::{
    CHECKBOX_SEPARATOR, DEFAULT_LINE_CHARS, DEFAULT_SUCCESS_MESSAGE, DEFAULT_TEXTAREA_CHARS, Field,
    FieldType, Form, MAX_FIELD_CHARS, MAX_FIELDS, MAX_SUCCESS_MESSAGE_CHARS, is_valid_field_name,
};
use crate::notify::MAX_RECIPIENTS;
use crate::pattern;
use crate::util::{has_invisible, looks_like_email, split_lines, split_list};

/// Longest accepted form name or field label.
const MAX_LABEL_CHARS: usize = 120;

/// Longest accepted placeholder or option.
const MAX_SHORT_TEXT_CHARS: usize = 200;

/// Most options a dropdown, radio buttons or checkboxes may list.
const MAX_OPTIONS: usize = 100;

/// Said of a text that cannot be shown as typed.
const INVISIBLE: &str = "has a control character or an invisible direction mark in it";

/// One row of the field editor, exactly as the browser posted it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldDraft {
    pub field_type: String,
    pub label: String,
    pub name: String,
    pub required: bool,
    pub placeholder: String,
    /// Options as typed, one per line.
    pub options: String,
    pub multiple: bool,
    /// The regular expression as typed, for custom validation.
    pub pattern: String,
    /// The maximum length as typed; empty leaves the default.
    pub max_length: String,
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
        split_lines(&self.options)
    }

    /// The kind of field this row describes, if the posted type is known.
    pub fn kind(&self) -> Option<FieldType> {
        FieldType::parse(&self.field_type)
    }

    /// Whether this kind of field lists options for the visitor to pick from.
    pub fn is_choice_list(&self) -> bool {
        self.kind().is_some_and(FieldType::uses_options)
    }

    /// Whether the admin can set a maximum length for this row's answers.
    pub fn uses_max_length(&self) -> bool {
        self.kind().is_some_and(FieldType::uses_max_length)
    }

    /// Whether this row's type has inputs of its own below the common ones.
    pub fn has_extra(&self) -> bool {
        self.is_choice_list()
            || self.uses_max_length()
            || matches!(self.field_type.as_str(), "file" | "pattern")
    }

    /// The limit that applies to this row when the admin leaves it empty.
    pub fn default_max_length(&self) -> u32 {
        if self.field_type == FieldType::Textarea.as_str() {
            DEFAULT_TEXTAREA_CHARS
        } else {
            DEFAULT_LINE_CHARS
        }
    }

    /// The maximum length the admin typed, if it is blank or a usable number.
    fn typed_max_length(&self) -> Result<Option<u32>, String> {
        let typed = self.max_length.trim();
        if typed.is_empty() {
            return Ok(None);
        }
        match typed.parse::<u32>() {
            Ok(limit) if (1..=MAX_FIELD_CHARS).contains(&limit) => Ok(Some(limit)),
            _ => Err(format!(
                "the maximum length must be a whole number between 1 and {MAX_FIELD_CHARS}"
            )),
        }
    }

    /// Whether a field of this row's kind can be mandatory.
    pub fn can_be_required(&self) -> bool {
        self.kind().is_none_or(FieldType::can_be_required)
    }

    /// Whether nothing at all was filled in.
    fn is_blank(&self) -> bool {
        self.label.is_empty()
            && self.name.is_empty()
            && self.placeholder.is_empty()
            && self.options.is_empty()
            && self.pattern.is_empty()
            && self.max_length.is_empty()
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
                    pattern: field.pattern.clone().unwrap_or_default(),
                    max_length: field
                        .max_length
                        .map(|limit| limit.to_string())
                        .unwrap_or_default(),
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
                "f_pattern" => field.pattern = text.clone(),
                "f_max_length" => field.max_length = text.clone(),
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
    } else if has_invisible(name, false) {
        errors.push(format!("The form name {INVISIBLE}."));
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
        } else if has_invisible(label, false) {
            errors.push(format!("Field {number}: the label {INVISIBLE}."));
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
        match field_type {
            FieldType::Select if options.is_empty() => errors.push(format!(
                "Field {number} ({label}): a dropdown needs at least one option."
            )),
            FieldType::Radio if options.is_empty() => errors.push(format!(
                "Field {number} ({label}): radio buttons need at least one option."
            )),
            FieldType::Checkboxes if options.is_empty() => errors.push(format!(
                "Field {number} ({label}): checkboxes need at least one option."
            )),
            // Ticked answers are stored joined with that character.
            FieldType::Checkboxes
                if options
                    .iter()
                    .any(|option| option.contains(CHECKBOX_SEPARATOR)) =>
            {
                errors.push(format!(
                    "Field {number} ({label}): an option cannot contain \"{CHECKBOX_SEPARATOR}\", \
                     the character that separates the ticked answers."
                ));
            }
            _ => {}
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
                "Field {number} ({label}): a field can list at most {MAX_OPTIONS} options."
            ));
        }
        // A placeholder or an option that carries a control or a direction mark
        // would read as something other than what is stored.
        if has_invisible(&row.placeholder, false)
            || options.iter().any(|option| has_invisible(option, false))
        {
            errors.push(format!(
                "Field {number} ({label}): a placeholder or an option {INVISIBLE}."
            ));
        }
        // Only a custom-validation field uses the pattern; the engine's limits
        // are checked here so that a stored pattern always compiles.
        let pattern = row.pattern.trim();
        if field_type == FieldType::Pattern
            && let Err(problem) = pattern::check(pattern)
        {
            errors.push(format!("Field {number} ({label}): {problem}"));
        }
        // Only fields with typed answers take a maximum length, so the number
        // is checked for those alone; a value typed for another kind is dropped.
        let max_length = if field_type.uses_max_length() {
            match row.typed_max_length() {
                Ok(limit) => limit,
                Err(problem) => {
                    errors.push(format!("Field {number} ({label}): {problem}"));
                    None
                }
            }
        } else {
            None
        };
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
            // A group of checkboxes may be left empty, so it is never required.
            required: row.required && field_type.can_be_required(),
            // Only text inputs can show a placeholder; do not store dead text.
            placeholder: (field_type.uses_placeholder() && !row.placeholder.trim().is_empty())
                .then(|| row.placeholder.trim().to_owned()),
            // Only fields that list choices keep them; do not store dead text.
            options: if field_type.uses_options() {
                options
            } else {
                Vec::new()
            },
            multiple: row.multiple && field_type == FieldType::File,
            pattern: (field_type == FieldType::Pattern).then(|| pattern.to_owned()),
            max_length,
        });
    }

    let success_message = draft.success_message.trim();
    if success_message.chars().count() > MAX_SUCCESS_MESSAGE_CHARS {
        errors.push(format!(
            "The success message must be {MAX_SUCCESS_MESSAGE_CHARS} characters or fewer."
        ));
    }
    // The one text that runs over several lines; a line feed is all it takes.
    if has_invisible(success_message, true) {
        errors.push(
            "The success message has a control character other than a line break, or an \
             invisible direction mark, in it."
                .to_owned(),
        );
    }

    let notify_emails = split_list(&draft.notify_emails);
    if notify_emails.len() > MAX_RECIPIENTS {
        errors.push(format!(
            "A form can notify at most {MAX_RECIPIENTS} email addresses."
        ));
    }
    if let Some(bad) = notify_emails
        .iter()
        .find(|email| !looks_like_email(email) || has_invisible(email, false))
    {
        errors.push(format!(
            "\"{bad}\" is not a valid notification email address."
        ));
    }
    let notify_telegram_ids = split_list(&draft.notify_telegram_ids);
    if notify_telegram_ids.len() > MAX_RECIPIENTS {
        errors.push(format!(
            "A form can notify at most {MAX_RECIPIENTS} Telegram chats."
        ));
    }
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
            ("f_max_length", "250"),
            ("f_required", "on"),
            ("f_label", ""),
            ("success_message", "Thanks"),
            ("notify_emails", "a@example.com, b@example.com"),
            ("notify_telegram_ids", "123\n-456"),
        ]));

        assert_eq!(draft.name, "Contact");
        assert_eq!(draft.fields.len(), 3, "every label starts a row");
        assert_eq!(draft.fields[0].label, "Second");
        // Options are split by line only, so a comma can be part of one.
        assert_eq!(draft.fields[0].option_list(), ["A", "B, C"]);
        assert!(
            draft.fields[1].required,
            "checkbox value marks the row required"
        );
        assert!(!draft.fields[1].multiple, "unchecked checkboxes are absent");
        assert_eq!(draft.fields[1].max_length, "250");
        assert_eq!(draft.fields[2], FieldDraft::default(), "blank trailing row");
        assert_eq!(draft.success_message, "Thanks");
    }

    #[test]
    fn existing_forms_round_trip_through_the_draft() {
        let mut field = Field::new("country", "Country", FieldType::Select);
        field.options = vec!["Italy".into(), "France".into()];
        field.required = true;
        let mut name = Field::new("name", "Name", FieldType::Text);
        name.max_length = Some(300);
        let form = Form {
            id: "abc123".into(),
            name: "Contact".into(),
            fields: vec![name, field],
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
        assert_eq!(
            draft.fields[0].max_length, "300",
            "a saved limit comes back in its box"
        );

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
    fn invisible_characters_in_the_admins_text_are_refused() {
        let cases: Vec<(&'static str, &'static str, &'static str)> = vec![
            (
                "f_label",
                "Na\u{2066}me",
                // A label starts a row, so this one is the second field.
                "Field 2: the label has a control character",
            ),
            (
                "f_placeholder",
                "Type\there",
                "a placeholder or an option has",
            ),
            (
                "f_options",
                "Red\nBlue\u{202B}",
                "a placeholder or an option has",
            ),
            (
                "f_options",
                "Red\u{0085}Blue",
                "a placeholder or an option has",
            ),
            (
                "success_message",
                "Thanks\u{202E}!",
                "The success message has a control character",
            ),
            (
                "success_message",
                "Thanks\x01!",
                "The success message has a control character",
            ),
            (
                "success_message",
                "Thanks\r\n!",
                "The success message has a control character",
            ),
            (
                "notify_emails",
                "a\u{202E}@example.com",
                "is not a valid notification email",
            ),
        ];
        for (field, value, expected) in cases {
            let draft = FormDraft::from_pairs(&pairs(&[
                ("name", "Contact"),
                ("f_label", "Name"),
                ("f_name", "name"),
                ("f_type", "select"),
                ("f_options", "Red\nBlue"),
                (field, value),
            ]));
            let errors = validate(&draft, None, true).expect_err(value);
            let joined = errors.join("\n");
            assert!(joined.contains(expected), "{field}={value:?}: {joined}");
        }

        // The form's own name. (A draft keeps the first value of a field, so
        // this one is posted on its own.)
        for name in ["Con\u{202E}tact", "Contact\x7F", "Con\ttact"] {
            let draft = FormDraft::from_pairs(&pairs(&[
                ("name", name),
                ("f_label", "Name"),
                ("f_name", "name"),
                ("f_type", "text"),
            ]));
            let errors = validate(&draft, None, true).expect_err(name);
            let joined = errors.join("\n");
            assert!(
                joined.contains("The form name has a control character"),
                "{name:?}: {joined}"
            );
        }

        // A line feed is fine in a success message, and text from anywhere
        // in the world is fine everywhere.
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Formulaire — フォーム 🦀"),
            ("f_label", "Nome"),
            ("f_name", "nome"),
            ("f_type", "text"),
            ("f_placeholder", "Scrivi qui — اكتب هنا"),
            ("success_message", "Grazie!\nMerci!"),
        ]));
        let input = validate(&draft, None, true).expect("nothing invisible here");
        assert_eq!(input.success_message, "Grazie!\nMerci!");
    }

    #[test]
    fn a_form_notifies_at_most_ten_recipients_per_channel() {
        let many: Vec<String> = (0..MAX_RECIPIENTS)
            .map(|i| format!("e{i}@example.com"))
            .collect();
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Contact"),
            ("f_label", "Name"),
            ("f_name", "name"),
            ("f_type", "text"),
            ("notify_emails", &many.join(", ")),
            ("notify_telegram_ids", "1, 2, 3, 4, 5, 6, 7, 8, 9, 10"),
        ]));
        let input = validate(&draft, None, true).expect("ten is the limit, and fine");
        assert_eq!(input.notify_emails.len(), MAX_RECIPIENTS);
        assert_eq!(input.notify_telegram_ids.len(), MAX_RECIPIENTS);

        let one_more = format!("{}, e10@example.com", many.join(", "));
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Contact"),
            ("f_label", "Name"),
            ("f_name", "name"),
            ("f_type", "text"),
            ("notify_emails", one_more.as_str()),
            ("notify_telegram_ids", "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11"),
        ]));
        let errors = validate(&draft, None, true).expect_err("eleven is too many");
        let joined = errors.join("\n");
        assert!(joined.contains("at most 10 email addresses"), "{joined}");
        assert!(joined.contains("at most 10 Telegram chats"), "{joined}");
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
            ("f_type", "signature"),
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
    fn choice_lists_need_options_and_custom_validation_a_usable_pattern() {
        let draft = |kind: &str, options: &str, pattern: &str| {
            FormDraft::from_pairs(&pairs(&[
                ("name", "Survey"),
                ("f_label", "Pick"),
                ("f_name", "pick"),
                ("f_type", kind),
                ("f_options", options),
                ("f_pattern", pattern),
            ]))
        };

        for kind in ["select", "radio", "checkboxes"] {
            let errors = match validate(&draft(kind, "", ""), None, true) {
                Err(errors) => errors,
                Ok(_) => panic!("{kind}: accepted without options"),
            };
            assert_eq!(errors.len(), 1, "{kind}: {}", errors.join("\n"));
            assert!(
                errors[0].contains("at least one option"),
                "{kind}: {}",
                errors[0]
            );

            let input = validate(&draft(kind, "Red\nBlue, Green", "(a"), None, true).expect(kind);
            assert_eq!(input.fields[0].options, ["Red", "Blue, Green"], "{kind}");
            assert_eq!(
                input.fields[0].pattern, None,
                "{kind}: a pattern typed for another kind is not kept"
            );
        }

        for (pattern, complaint) in [
            ("", "custom validation needs a regular expression"),
            ("(a", "is not a regular expression this app can use"),
            ("(?=a)b", "is not a regular expression this app can use"),
        ] {
            let errors = validate(&draft("pattern", "", pattern), None, true).expect_err(pattern);
            assert_eq!(errors.len(), 1, "{pattern}: {}", errors.join("\n"));
            assert!(errors[0].contains(complaint), "{pattern}: {}", errors[0]);
        }

        let input = validate(
            &draft("pattern", "unused", "  [A-Z]{2}-\\d{4} "),
            None,
            true,
        )
        .expect("usable pattern");
        assert_eq!(input.fields[0].field_type, FieldType::Pattern);
        assert_eq!(input.fields[0].pattern.as_deref(), Some(r"[A-Z]{2}-\d{4}"));
        assert!(
            input.fields[0].options.is_empty(),
            "options not kept either"
        );
    }

    #[test]
    fn checkbox_groups_are_never_required_and_keep_pipes_out_of_their_options() {
        let draft = FormDraft::from_pairs(&pairs(&[
            ("name", "Survey"),
            ("f_label", "Cities"),
            ("f_name", "cities"),
            ("f_type", "checkboxes"),
            ("f_required", "on"),
            ("f_options", "Rome, Italy\nParis, France"),
            ("f_label", "Route"),
            ("f_name", "route"),
            ("f_type", "radio"),
            ("f_required", "on"),
            ("f_options", "Yes|No\nNo"),
        ]));
        let input = validate(&draft, None, true).expect("valid");

        let cities = &input.fields[0];
        assert!(!cities.required, "the required flag is dropped for a group");
        assert_eq!(cities.options, ["Rome, Italy", "Paris, France"]);

        // A single-choice field stores one option as it is, pipe or not.
        let route = &input.fields[1];
        assert!(route.required);
        assert_eq!(route.options, ["Yes|No", "No"]);

        // Inside a checkbox group a pipe would blur into the separator of a
        // stored answer.
        let mut draft = draft;
        draft.fields[0].options = "Ham|Cheese".into();
        let errors = validate(&draft, None, true).expect_err("pipe in an option");
        assert_eq!(errors.len(), 1, "{}", errors.join("\n"));
        assert!(errors[0].contains("cannot contain \"|\""), "{}", errors[0]);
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
    fn maximum_lengths_are_optional_bounded_and_kept_only_for_typed_answers() {
        let draft = |kind: &str, max_length: &str| {
            FormDraft::from_pairs(&pairs(&[
                ("name", "Contact"),
                ("f_label", "Answer"),
                ("f_name", "answer"),
                ("f_type", kind),
                ("f_options", "A\nB"),
                ("f_max_length", max_length),
            ]))
        };

        // Blank leaves the default to the field's type; a number is kept.
        let input = validate(&draft("text", "  "), None, true).expect("blank is fine");
        assert_eq!(input.fields[0].max_length, None);
        let input = validate(&draft("textarea", "5000"), None, true).expect("valid");
        assert_eq!(input.fields[0].max_length, Some(5000));
        let ceiling = MAX_FIELD_CHARS.to_string();
        let input = validate(&draft("text", &ceiling), None, true).expect("at the ceiling");
        assert_eq!(input.fields[0].max_length, Some(MAX_FIELD_CHARS));

        // A custom-validation field keeps its regular expression and its
        // maximum length side by side.
        let mut row = draft("pattern", "12");
        row.fields[0].pattern = r"\d{6}".into();
        let input = validate(&row, None, true).expect("code field");
        assert_eq!(input.fields[0].max_length, Some(12));
        assert_eq!(input.fields[0].pattern.as_deref(), Some(r"\d{6}"));

        // The editor shows a default that depends on the kind of field.
        let mut row = draft("textarea", "");
        assert!(row.fields[0].uses_max_length());
        assert_eq!(row.fields[0].default_max_length(), DEFAULT_TEXTAREA_CHARS);
        row.fields[0].field_type = "text".into();
        assert_eq!(row.fields[0].default_max_length(), DEFAULT_LINE_CHARS);

        // Zero, negatives, fractions, anything past the ceiling and text are
        // all refused in one word.
        let over = (MAX_FIELD_CHARS + 1).to_string();
        for bad in ["0", "-5", "2.5", over.as_str(), "many", "٥"] {
            let errors = validate(&draft("text", bad), None, true)
                .expect_err("refused")
                .join("\n");
            assert!(
                errors.contains(&format!(
                    "maximum length must be a whole number between 1 and {MAX_FIELD_CHARS}"
                )),
                "{bad:?}: {errors}"
            );
        }

        // A limit typed for a field whose answers are picked or counted is
        // dropped, like a placeholder typed for a dropdown.
        for kind in ["number", "checkbox", "select"] {
            let input = validate(&draft(kind, "50"), None, true).expect(kind);
            assert_eq!(input.fields[0].max_length, None, "{kind}");
        }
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
