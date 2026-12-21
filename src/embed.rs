//! Generates the embeddable markup and helper script for a form.
//!
//! Both are plain askama templates so that labels, placeholders and options
//! coming from the form definition are escaped exactly like in any other page.
//! The same markup powers the standalone page, so what visitors see there is
//! what the embed snippet produces.

use askama::Template;

use crate::models::Form;

/// Native HTML for the form, carrying no styling of its own.
#[derive(Template)]
#[template(path = "embed/form.html")]
struct FormMarkup<'a> {
    app_url: &'a str,
    form: &'a Form,
    storage_enabled: bool,
}

/// Small script that submits the form with `fetch()` and reports back inline.
#[derive(Template)]
#[template(path = "embed/script.js", escape = "none")]
struct FormScript<'a> {
    form_id: &'a str,
}

/// Renders the `<form>` element for `form`.
///
/// File inputs are rendered disabled while `storage_enabled` is false, so the
/// field stays visible but cannot be used.
pub fn form_markup(
    form: &Form,
    app_url: &str,
    storage_enabled: bool,
) -> Result<String, askama::Error> {
    FormMarkup {
        app_url,
        form,
        storage_enabled,
    }
    .render()
}

/// Renders the JavaScript body that turns the form into an inline submission.
pub fn script(form_id: &str) -> Result<String, askama::Error> {
    FormScript { form_id }.render()
}

/// Markup plus script, ready to paste into a host page.
pub fn snippet(form: &Form, app_url: &str, storage_enabled: bool) -> Result<String, askama::Error> {
    Ok(format!(
        "{}\n<script>\n{}</script>\n",
        form_markup(form, app_url, storage_enabled)?,
        script(&form.id)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Field, FieldType};

    fn sample() -> Form {
        let mut name = Field::new("name", "Your name", FieldType::Text);
        name.required = true;
        name.placeholder = Some("Jane & Joe".into());

        let mut country = Field::new("country", "Country", FieldType::Select);
        country.required = true;
        country.options = vec!["Italy <north>".into(), "France".into()];

        let mut cv = Field::new("cv", "CV", FieldType::File);
        cv.multiple = true;

        let topic = Field::new("topic", "Topic", FieldType::Select);

        Form {
            id: "abc123".into(),
            name: "Contact".into(),
            fields: vec![
                name,
                Field::new("email", "Email", FieldType::Email),
                Field::new("age", "Age", FieldType::Number),
                Field::new("message", "Message", FieldType::Textarea),
                Field::new("consent", "I agree", FieldType::Checkbox),
                country,
                topic,
                cv,
            ],
            success_message: String::new(),
            notify_emails: Vec::new(),
            notify_telegram_ids: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn markup_is_clean_native_html_with_escaping() {
        let html = form_markup(&sample(), "https://forms.example.com", true).expect("renders");
        assert_eq!(
            html,
            r#"<form data-formr="abc123" action="https://forms.example.com/api/submit/abc123" method="post" enctype="multipart/form-data">
<!-- Honeypot field: must stay empty -->
<input type="text" name="_website" style="display:none" tabindex="-1" autocomplete="off" aria-hidden="true">
<p>
<label>Your name<br><input type="text" name="name" required placeholder="Jane &#38; Joe"></label>
</p>
<p>
<label>Email<br><input type="email" name="email"></label>
</p>
<p>
<label>Age<br><input type="number" name="age"></label>
</p>
<p>
<label>Message<br><textarea name="message" rows="5"></textarea></label>
</p>
<p>
<label><input type="checkbox" name="consent"> I agree</label>
</p>
<p>
<label>Country<br><select name="country" required>
  <option value="" disabled selected>Choose an option…</option>
  <option value="Italy &#60;north&#62;">Italy &#60;north&#62;</option>
  <option value="France">France</option>
</select></label>
</p>
<p>
<label>Topic<br><select name="topic"></select></label>
</p>
<p>
<label>CV<br><input type="file" name="cv" multiple></label>
</p>
<button type="submit">Send</button>
<div data-formr-status role="status" aria-live="polite"></div>
</form>"#
        );
    }

    #[test]
    fn file_inputs_are_disabled_without_storage() {
        let html = form_markup(&sample(), "https://x.example", false).expect("renders");
        assert!(
            html.contains(r#"<input type="file" name="cv" multiple disabled>"#),
            "{html}"
        );

        // A required file stops being required while nobody can upload to it.
        let mut form = sample();
        form.fields[7].required = true;
        let html = form_markup(&form, "https://x.example", false).expect("renders");
        assert!(
            html.contains(r#"<input type="file" name="cv" multiple disabled>"#),
            "{html}"
        );
    }

    #[test]
    fn required_file_fields_keep_their_requirement() {
        let mut form = sample();
        form.fields[7].required = true;
        let html = form_markup(&form, "https://x.example", true).expect("renders");
        assert!(html.contains(r#"<input type="file" name="cv" multiple required>"#));
    }

    #[test]
    fn script_targets_the_form_and_needs_nothing_else() {
        let js = script("abc123").expect("renders");
        assert!(js.starts_with("(function () {"));
        assert!(js.contains(r#"form[data-formr="abc123"]"#), "{js}");
        assert!(js.contains("new FormData(form)"));
        assert!(!js.contains("=>"), "stays ES5 for old browsers");

        let snippet = snippet(&sample(), "https://forms.example.com", true).expect("renders");
        assert!(snippet.ends_with(&format!("<script>\n{js}</script>\n")));
    }
}
