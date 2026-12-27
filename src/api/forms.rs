//! Forms as the API lists, creates, changes and deletes them.
//!
//! A form sent to the API is checked by the editor's own rules, so what is
//! refused there is refused here, with the same messages.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::dto::{ErrorBody, FieldDto, FormIn, FormOut, FormPatchIn, FormsOut};
use super::{ApiError, BASE, Body};
use crate::AppState;
use crate::embed;
use crate::models::Form;
use crate::repository;
use crate::util::now;
use crate::web::builder::{self, FieldDraft, FormDraft, FormInput};

/// `GET /api/v1/forms`
#[utoipa::path(
    get,
    path = "/api/v1/forms",
    tag = "forms",
    operation_id = "listForms",
    summary = "List every form",
    description = "Every form with its fields, the address of its page and its embed code, most recently updated first.",
    responses((status = OK, body = FormsOut, description = "Every form, most recently updated first.")),
)]
pub async fn list(State(state): State<AppState>) -> Result<Json<FormsOut>, ApiError> {
    let forms = repository::list_forms(&state.db)
        .await?
        .iter()
        .map(|summary| FormOut::new(&state, &summary.form, summary.submissions))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(FormsOut { forms }))
}

/// `POST /api/v1/forms`
#[utoipa::path(
    post,
    path = "/api/v1/forms",
    tag = "forms",
    operation_id = "createForm",
    summary = "Create a form",
    description = "Creates a form and hands it back with the address of its page and the code that embeds it.",
    request_body = FormIn,
    responses(
        (status = CREATED, body = FormOut, description = "The form as it stands, with its id, its page and its embed code."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "The definition is not acceptable: `errors` lists everything wrong, as the editor would."),
    ),
)]
pub async fn create(
    State(state): State<AppState>,
    Body(input): Body<FormIn>,
) -> Result<Response, ApiError> {
    let input = checked(&state, None, &draft(&input))?;
    let id = state.create_form(input).await?;
    tracing::info!(form = %id, "form created through the API");
    let form = load(&state, &id).await?;
    let shown = FormOut::new(&state, &form, 0)?;
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, format!("{BASE}/forms/{}", form.id))],
        Json(shown),
    )
        .into_response())
}

/// `GET /api/v1/forms/{form_id}`
#[utoipa::path(
    get,
    path = "/api/v1/forms/{form_id}",
    tag = "forms",
    operation_id = "getForm",
    summary = "Read one form",
    description = "One form with its fields, the address of its page and its embed code.",
    params(("form_id" = String, Path, description = "The form's id, as `listForms` gives it.")),
    responses(
        (status = OK, body = FormOut, description = "The form as it stands."),
        (status = NOT_FOUND, body = ErrorBody, description = "No form has this id."),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
) -> Result<Json<FormOut>, ApiError> {
    let form = load(&state, &form_id).await?;
    Ok(Json(out(&state, form).await?))
}

/// `PUT /api/v1/forms/{form_id}`
#[utoipa::path(
    put,
    path = "/api/v1/forms/{form_id}",
    tag = "forms",
    operation_id = "replaceForm",
    summary = "Replace the definition of a form",
    description = "Everything about the form becomes what is sent: its name, all of its fields, its message and who is notified. A field left out is gone, and so is nothing else: answers already received stay stored, under the field name they were given. To change the name or the message alone, `patchForm` leaves the fields as they are.",
    params(("form_id" = String, Path, description = "The form's id.")),
    request_body = FormIn,
    responses(
        (status = OK, body = FormOut, description = "The form as it stands now."),
        (status = NOT_FOUND, body = ErrorBody, description = "No form has this id."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "The definition is not acceptable: `errors` lists everything wrong."),
    ),
)]
pub async fn replace(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    Body(input): Body<FormIn>,
) -> Result<Json<FormOut>, ApiError> {
    let existing = load(&state, &form_id).await?;
    let draft = draft(&input);
    save(&state, &existing, &draft).await.map(Json)
}

/// `PATCH /api/v1/forms/{form_id}`
#[utoipa::path(
    patch,
    path = "/api/v1/forms/{form_id}",
    tag = "forms",
    operation_id = "patchForm",
    summary = "Change a form's name, message or recipients",
    description = "Changes only what is sent. The fields are left exactly as they are, so renaming a form can never lose one. A key that is not sent keeps its value. To change fields, use `replaceForm`.",
    params(("form_id" = String, Path, description = "The form's id.")),
    request_body = FormPatchIn,
    responses(
        (status = OK, body = FormOut, description = "The form as it stands now."),
        (status = NOT_FOUND, body = ErrorBody, description = "No form has this id."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "What was sent is not acceptable: `errors` lists everything wrong."),
    ),
)]
pub async fn patch(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    Body(input): Body<FormPatchIn>,
) -> Result<Json<FormOut>, ApiError> {
    let existing = load(&state, &form_id).await?;
    // The editor's draft of the form as it stands, with what was sent put in.
    let mut draft = FormDraft::from_form(&existing);
    if let Some(name) = &input.name {
        draft.name = name.clone();
    }
    if let Some(message) = &input.success_message {
        draft.success_message = message.clone();
    }
    if let Some(emails) = &input.notify_emails {
        draft.notify_emails = emails.join(", ");
    }
    if let Some(ids) = &input.notify_telegram_ids {
        draft.notify_telegram_ids = ids.join(", ");
    }
    save(&state, &existing, &draft).await.map(Json)
}

/// `DELETE /api/v1/forms/{form_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/forms/{form_id}",
    tag = "forms",
    operation_id = "deleteForm",
    summary = "Delete a form for good",
    description = "Deletes the form together with every submission it received and every file uploaded with them. There is no getting any of it back.",
    params(("form_id" = String, Path, description = "The form's id.")),
    responses(
        (status = NO_CONTENT, description = "The form is gone."),
        (status = NOT_FOUND, body = ErrorBody, description = "No form has this id: nothing was deleted."),
    ),
)]
pub async fn delete(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !state.delete_form(&form_id).await? {
        return Err(missing(&form_id));
    }
    Ok(StatusCode::NO_CONTENT)
}

impl FormOut {
    /// The form as the API shows it. The embed code is drawn here, as the
    /// editor draws it.
    fn new(state: &AppState, form: &Form, submission_count: i64) -> Result<Self, ApiError> {
        Ok(Self {
            id: form.id.clone(),
            name: form.name.clone(),
            fields: form.fields.iter().map(FieldDto::from).collect(),
            success_message: form.success_message.clone(),
            notify_emails: form.notify_emails.clone(),
            notify_telegram_ids: form.notify_telegram_ids.clone(),
            uploads_enabled: state.storage.is_some(),
            submission_count,
            created_at: form.created_at.clone(),
            updated_at: form.updated_at.clone(),
            url: format!("{}/f/{}", state.config.base_url(), form.id),
            embed_code: embed::snippet(form, state.config.base_url(), state.storage.is_some())?,
        })
    }
}

/// The form as the API shows it, with its count of submissions.
async fn out(state: &AppState, form: Form) -> Result<FormOut, ApiError> {
    let count = repository::count_submissions(&state.db, &form.id).await?;
    FormOut::new(state, &form, count)
}

async fn load(state: &AppState, form_id: &str) -> Result<Form, ApiError> {
    repository::get_form(&state.db, form_id)
        .await?
        .ok_or_else(|| missing(form_id))
}

fn missing(form_id: &str) -> ApiError {
    ApiError::not_found(format!("There is no form with the id {form_id}."))
}

/// Saves what `draft` describes in the place of `existing`, after the
/// editor's rules have had a look at it.
async fn save(state: &AppState, existing: &Form, draft: &FormDraft) -> Result<FormOut, ApiError> {
    let input = checked(state, Some(existing), draft)?;
    let form = Form {
        id: existing.id.clone(),
        name: input.name,
        fields: input.fields,
        success_message: input.success_message,
        notify_emails: input.notify_emails,
        notify_telegram_ids: input.notify_telegram_ids,
        created_at: existing.created_at.clone(),
        updated_at: now(),
    };
    if !repository::update_form(&state.db, &form).await? {
        return Err(missing(&form.id));
    }
    state.patterns.clear();
    tracing::info!(form = %form.id, "form updated through the API");
    out(state, form).await
}

/// `draft` as a storable definition, after the editor's rules; everything
/// wrong is listed at once, as the editor would list it.
fn checked(
    state: &AppState,
    existing: Option<&Form>,
    draft: &FormDraft,
) -> Result<FormInput, ApiError> {
    // The editor drops a row in which nothing was ever typed. A field sent
    // here is meant, so one with neither a name nor a label is refused.
    if let Some(position) = draft
        .fields
        .iter()
        .position(|field| field.label.trim().is_empty() && field.name.trim().is_empty())
    {
        return Err(ApiError::validation(
            "The form could not be saved.",
            vec![format!(
                "Field {}: a field needs a name and a label.",
                position + 1
            )],
        ));
    }
    builder::validate(draft, existing, state.storage.is_some())
        .map_err(|errors| ApiError::validation("The form could not be saved.", errors))
}

/// A form as sent, in the shape the editor validates: the same rows, with
/// their options one to a line and their limits as typed.
fn draft(input: &FormIn) -> FormDraft {
    FormDraft {
        name: input.name.clone(),
        fields: input
            .fields
            .iter()
            .map(|field| FieldDraft {
                field_type: field.kind.as_str().to_owned(),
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
        success_message: input.success_message.clone(),
        notify_emails: input.notify_emails.join(", "),
        notify_telegram_ids: input.notify_telegram_ids.join(", "),
    }
}
