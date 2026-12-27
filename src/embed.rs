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
    /// Whether any field is required, for the line that explains the mark.
    has_required: bool,
}

impl FormMarkup<'_> {
    /// Whether `field` must be filled in, which the markup shows with a mark.
    fn required(&self, field: &crate::models::Field) -> bool {
        field.is_required(self.storage_enabled)
    }
}

/// Small script that submits the form with `fetch()` and reports back inline.
#[derive(Template)]
#[template(path = "embed/script.js", escape = "none")]
struct FormScript<'a> {
    form_id: &'a str,
}

/// Renders the `<form>` element for `form`.
///
/// Every mandatory field carries a mark next to its label, so that visitors
/// see what is required before they submit. File inputs are rendered disabled
/// while `storage_enabled` is false, so the field stays visible but cannot be
/// used.
pub fn form_markup(
    form: &Form,
    app_url: &str,
    storage_enabled: bool,
) -> Result<String, askama::Error> {
    FormMarkup {
        app_url,
        form,
        storage_enabled,
        has_required: form
            .fields
            .iter()
            .any(|field| field.is_required(storage_enabled)),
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

    /// Position of the file field and of the checkbox group in [`sample`].
    const CV: usize = 10;
    const TOPPINGS: usize = 9;

    fn sample() -> Form {
        let mut name = Field::new("name", "Your name", FieldType::Text);
        name.required = true;
        name.placeholder = Some("Jane & Joe".into());

        let mut code = Field::new("code", "Code", FieldType::Pattern);
        code.required = true;
        code.pattern = Some(r"[A-Z]{2}-\d{4}".into());
        code.placeholder = Some("AB-1234".into());

        let mut country = Field::new("country", "Country", FieldType::Select);
        country.required = true;
        country.options = vec!["Italy <north>".into(), "France".into()];

        let topic = Field::new("topic", "Topic", FieldType::Select);

        let mut colour = Field::new("colour", "Colour", FieldType::Radio);
        colour.required = true;
        colour.options = vec!["Red".into(), "Blue & green".into()];

        let mut toppings = Field::new("toppings", "Toppings", FieldType::Checkboxes);
        toppings.options = vec!["Cheese".into(), "Ham".into()];

        let mut cv = Field::new("cv", "CV", FieldType::File);
        cv.multiple = true;

        Form {
            id: "abc123".into(),
            name: "Contact".into(),
            fields: vec![
                name,
                Field::new("email", "Email", FieldType::Email),
                Field::new("age", "Age", FieldType::Number),
                code,
                Field::new("message", "Message", FieldType::Textarea),
                Field::new("consent", "I agree", FieldType::Checkbox),
                country,
                topic,
                colour,
                toppings,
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
<input type="text" name="_website" hidden tabindex="-1" autocomplete="off" aria-hidden="true">
<p class="formr-hint" aria-hidden="true">* Required field</p>
<p>
<label>Your name <span class="formr-required" aria-hidden="true">*</span><br><input type="text" name="name" required maxlength="1000" placeholder="Jane &#38; Joe"></label>
</p>
<p>
<label>Email<br><input type="email" name="email" maxlength="1000"></label>
</p>
<p>
<label>Age<br><input type="number" name="age"></label>
</p>
<p>
<label>Code <span class="formr-required" aria-hidden="true">*</span><br><input type="text" name="code" required maxlength="1000" pattern="[A-Z]{2}-\d{4}" title="Expected format: [A-Z]{2}-\d{4}" placeholder="AB-1234"></label>
</p>
<p>
<label>Message<br><textarea name="message" rows="5" maxlength="20000"></textarea></label>
</p>
<p>
<label><input type="checkbox" name="consent"> I agree</label>
</p>
<p>
<label>Country <span class="formr-required" aria-hidden="true">*</span><br><select name="country" required>
  <option value="" disabled selected>Choose an option…</option>
  <option value="Italy &#60;north&#62;">Italy &#60;north&#62;</option>
  <option value="France">France</option>
</select></label>
</p>
<p>
<label>Topic<br><select name="topic"></select></label>
</p>
<fieldset>
<legend>Colour <span class="formr-required" aria-hidden="true">*</span></legend>
<label><input type="radio" name="colour" value="Red" required> Red</label>
<label><input type="radio" name="colour" value="Blue &#38; green" required> Blue &#38; green</label>
</fieldset>
<fieldset>
<legend>Toppings</legend>
<label><input type="checkbox" name="toppings" value="Cheese"> Cheese</label>
<label><input type="checkbox" name="toppings" value="Ham"> Ham</label>
</fieldset>
<p>
<label>CV<br><input type="file" name="cv" multiple></label>
</p>
<button type="submit">Send</button>
<div data-formr-status role="status" aria-live="polite"></div>
</form>"#
        );
    }

    #[test]
    fn mandatory_fields_are_marked_before_anything_is_submitted() {
        let html = form_markup(&sample(), "https://x.example", true).expect("renders");
        assert_eq!(
            html.matches(r#"class="formr-required""#).count(),
            4,
            "{html}"
        );
        assert!(html.contains(r#"<p class="formr-hint" aria-hidden="true">* Required field</p>"#));

        // A group of checkboxes is never marked as mandatory, not even when
        // an old definition says it is: leaving every box unticked is an
        // answer like any other.
        let mut form = sample();
        form.fields[TOPPINGS].required = true;
        let html = form_markup(&form, "https://x.example", true).expect("renders");
        assert!(html.contains("<legend>Toppings</legend>"), "{html}");
        assert!(!html.contains("aria-required"), "{html}");
        assert_eq!(
            html.matches(r#"class="formr-required""#).count(),
            4,
            "the other mandatory fields keep their mark: {html}"
        );

        // With nothing mandatory, there is no mark and nothing to explain.
        let mut form = sample();
        for field in &mut form.fields {
            field.required = false;
        }
        let html = form_markup(&form, "https://x.example", true).expect("renders");
        assert!(
            !html.contains("formr-required") && !html.contains("formr-hint"),
            "{html}"
        );
    }

    #[test]
    fn a_maximum_length_set_for_a_field_reaches_its_input() {
        let mut form = sample();
        form.fields[0].max_length = Some(40);
        form.fields[4].max_length = Some(600);
        let html = form_markup(&form, "https://x.example", true).expect("renders");
        assert!(
            html.contains(
                r#"<input type="text" name="name" required maxlength="40" placeholder="Jane &#38; Joe">"#
            ),
            "{html}"
        );
        assert!(
            html.contains(r#"<textarea name="message" rows="5" maxlength="600"></textarea>"#),
            "{html}"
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
        form.fields[CV].required = true;
        let html = form_markup(&form, "https://x.example", false).expect("renders");
        assert!(
            html.contains(r#"<input type="file" name="cv" multiple disabled>"#),
            "{html}"
        );
        assert!(
            !html.contains(r#"<label>CV <span"#),
            "no mark either: {html}"
        );
    }

    #[test]
    fn required_file_fields_keep_their_requirement() {
        let mut form = sample();
        form.fields[CV].required = true;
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

        // A field the server refused is marked and explained in place, scoped
        // to this form's id so two embedded forms never collide.
        for needle in [
            "body.fields",
            "aria-invalid",
            "aria-describedby",
            "formr-error-abc123-",
            "formr-invalid",
            ".focus()",
        ] {
            assert!(js.contains(needle), "the script lacks {needle}");
        }

        let snippet = snippet(&sample(), "https://forms.example.com", true).expect("renders");
        assert!(snippet.ends_with(&format!("<script>\n{js}</script>\n")));
    }
}
