//! Form list and form editor.

use axum::extract::{Path, Query, RawForm, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::embed;
use crate::error::AppError;
use crate::models::{FieldType, Form};
use crate::repository;
use crate::util::now;
use crate::web::builder::{self, FieldDraft, FormDraft, FormInput, field_type_options};
use crate::web::respond::{Html, Notice, is_htmx, redirect};
use crate::web::views::{
    AdminContext, FieldExtraView, FieldRowView, Flash, FormEditView, FormsListView,
};

/// Attempts made to find an unused form id.
const ID_ATTEMPTS: usize = 3;

/// `GET /admin/forms`
pub async fn list(
    State(state): State<AppState>,
    notice: Notice,
) -> Result<Html<FormsListView<'static>>, AppError> {
    let forms = repository::list_forms(&state.db).await?;
    Ok(Html(FormsListView {
        ctx: AdminContext {
            active: "forms",
            flash: notice.0,
        },
        forms,
    }))
}

/// `GET /admin/forms/new`
pub async fn new(
    State(state): State<AppState>,
    notice: Notice,
) -> Result<Html<FormEditView<'static>>, AppError> {
    Ok(Html(editor(
        &state,
        None,
        FormDraft::blank(),
        Vec::new(),
        0,
        notice.0,
    )?))
}

/// `POST /admin/forms`: creates a form from the editor.
pub async fn create(
    State(state): State<AppState>,
    RawForm(body): RawForm,
) -> Result<Response, AppError> {
    let draft = FormDraft::from_pairs(&decode_form(&body));
    match builder::validate(&draft, None, state.storage.is_some()) {
        Ok(input) => {
            let id = insert_new_form(&state, input).await?;
            tracing::info!(form = %id, "form created");
            Ok(redirect(&format!("/admin/forms/{id}?saved=1"), false))
        }
        Err(errors) => Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Html(editor(&state, None, draft, errors, 0, None)?),
        )
            .into_response()),
    }
}

/// `GET /admin/forms/{id}`: the editor plus the embed panel.
pub async fn edit(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    notice: Notice,
) -> Result<Response, AppError> {
    let form = load(&state, &form_id).await?;
    let count = repository::count_submissions(&state.db, &form.id).await?;
    Ok(Html(editor(
        &state,
        Some(&form),
        FormDraft::from_form(&form),
        Vec::new(),
        count,
        notice.0,
    )?)
    .into_response())
}

/// `POST /admin/forms/{id}`: saves the editor.
pub async fn update(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    RawForm(body): RawForm,
) -> Result<Response, AppError> {
    let existing = load(&state, &form_id).await?;
    let draft = FormDraft::from_pairs(&decode_form(&body));
    match builder::validate(&draft, Some(&existing), state.storage.is_some()) {
        Ok(input) => {
            let form = Form {
                id: existing.id,
                name: input.name,
                fields: input.fields,
                success_message: input.success_message,
                notify_emails: input.notify_emails,
                notify_telegram_ids: input.notify_telegram_ids,
                created_at: existing.created_at,
                updated_at: now(),
            };
            if !repository::update_form(&state.db, &form).await? {
                return Err(AppError::NotFound);
            }
            tracing::info!(form = %form.id, "form updated");
            Ok(redirect(
                &format!("/admin/forms/{}?saved=1", form.id),
                false,
            ))
        }
        Err(errors) => {
            let count = repository::count_submissions(&state.db, &existing.id).await?;
            Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                Html(editor(&state, Some(&existing), draft, errors, count, None)?),
            )
                .into_response())
        }
    }
}

/// `POST|DELETE /admin/forms/{id}/delete`: removes a form and its submissions.
pub async fn delete(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if !repository::delete_form(&state.db, &form_id).await? {
        return Err(AppError::NotFound);
    }
    tracing::info!(form = %form_id, "form deleted");
    Ok(redirect("/admin/forms?deleted=1", is_htmx(&headers)))
}

/// `GET /admin/forms/field-row`: a fresh row for the editor, fetched by htmx.
pub async fn field_row(State(state): State<AppState>) -> Html<FieldRowView> {
    Html(FieldRowView {
        field: FieldDraft::new(FieldType::Text),
        field_types: field_type_options(state.storage.is_some()),
    })
}

#[derive(Deserialize, Default)]
pub struct FieldExtraQuery {
    #[serde(default)]
    f_type: String,
    #[serde(default)]
    f_options: String,
    #[serde(default)]
    f_multiple: Option<String>,
}

/// `GET /admin/forms/field-extra`: the type-specific inputs of a row, swapped
/// in by htmx when the admin changes the field type. The row's current values
/// ride along, so text typed into an options box survives a type round-trip.
pub async fn field_extra(
    query: Result<Query<FieldExtraQuery>, axum::extract::rejection::QueryRejection>,
) -> Html<FieldExtraView> {
    let query = query.map(|query| query.0).unwrap_or_default();
    Html(FieldExtraView {
        field: FieldDraft {
            field_type: query.f_type,
            options: query.f_options,
            multiple: query.f_multiple.is_some_and(|value| !value.is_empty()),
            ..FieldDraft::default()
        },
    })
}

/// Builds the editor page. `form` is `None` while creating.
fn editor(
    state: &AppState,
    form: Option<&Form>,
    draft: FormDraft,
    errors: Vec<String>,
    submission_count: i64,
    flash: Option<Flash>,
) -> Result<FormEditView<'static>, AppError> {
    let storage_enabled = state.storage.is_some();
    let (form_id, action, embed, standalone_url) = match form {
        Some(form) => (
            Some(form.id.clone()),
            format!("/admin/forms/{}", form.id),
            Some(embed::snippet(
                form,
                state.config.base_url(),
                storage_enabled,
            )?),
            format!("{}/f/{}", state.config.base_url(), form.id),
        ),
        None => (None, "/admin/forms".to_owned(), None, String::new()),
    };

    Ok(FormEditView {
        ctx: AdminContext {
            active: "forms",
            flash,
        },
        form_id,
        action,
        draft,
        errors,
        field_types: field_type_options(storage_enabled),
        embed,
        standalone_url,
        submission_count,
        app_origin: state.config.app_url.origin().ascii_serialization(),
        email_enabled: state.notifier.email.is_some(),
        telegram_enabled: state.notifier.telegram.is_some(),
    })
}

async fn load(state: &AppState, form_id: &str) -> Result<Form, AppError> {
    repository::get_form(&state.db, form_id)
        .await?
        .ok_or(AppError::NotFound)
}

/// Stores a new form under a fresh short id.
async fn insert_new_form(state: &AppState, input: FormInput) -> Result<String, AppError> {
    let timestamp = now();
    // Ids are random; the very unlikely collision is retried, not surfaced.
    for _ in 0..ID_ATTEMPTS {
        let form = Form {
            id: new_form_id(),
            name: input.name.clone(),
            fields: input.fields.clone(),
            success_message: input.success_message.clone(),
            notify_emails: input.notify_emails.clone(),
            notify_telegram_ids: input.notify_telegram_ids.clone(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        if repository::insert_form(&state.db, &form).await? {
            return Ok(form.id);
        }
    }
    Err(AppError::Internal(anyhow::anyhow!(
        "could not allocate an unused form id"
    )))
}

/// A short, URL-safe id: the first 16 hex digits of a UUID.
fn new_form_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_owned()
}

/// Decodes a posted form body into ordered pairs.
fn decode_form(body: &[u8]) -> Vec<(String, String)> {
    serde_urlencoded::from_bytes(body).unwrap_or_default()
}
