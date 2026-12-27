//! Submissions: list, detail page and Excel export.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::error::AppError;
use crate::models::{FieldType, FileMeta, Form, Submission};
use crate::repository;
use crate::storage::PRESIGN_TTL;
use crate::util::{human_size, truncate};
use crate::web::respond::{Csrf, Html, Notice, is_htmx, redirect};
use crate::web::views::{
    AdminContext, Badge, FileLink, SubmissionDetailView, SubmissionRow, SubmissionsView, ValueRow,
};
use crate::xlsx;

/// Rows shown per page of the submissions table.
const PAGE_SIZE: i64 = 25;

/// Values joined into the preview column.
const PREVIEW_VALUES: usize = 3;

/// Most characters of the preview column.
const PREVIEW_CHARS: usize = 80;

/// Media type of `.xlsx` files.
const XLSX_MEDIA_TYPE: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

#[derive(Deserialize, Default)]
pub struct PageQuery {
    #[serde(default)]
    page: Option<i64>,
}

/// `GET /admin/forms/{id}/submissions?page=N`
pub async fn list(
    State(state): State<AppState>,
    csrf: Csrf,
    Path(form_id): Path<String>,
    query: Result<Query<PageQuery>, QueryRejection>,
    notice: Notice,
) -> Result<Response, AppError> {
    let form = load_form(&state, &form_id).await?;
    let page = page_number(query);
    let result =
        repository::list_submissions(&state.db, &form.id, PAGE_SIZE, (page - 1) * PAGE_SIZE)
            .await?;
    let pages = ((result.total + PAGE_SIZE - 1) / PAGE_SIZE).max(1);

    // A page number past the end (after deletions) lands on the last page.
    if page > pages {
        return Ok(redirect(
            &format!("/admin/forms/{}/submissions?page={pages}", form.id),
            false,
        ));
    }

    let rows = result
        .items
        .into_iter()
        .map(|submission| SubmissionRow {
            preview: preview(&form, &submission),
            email: Badge::compact(submission.email_status.as_deref()),
            telegram: Badge::compact(submission.telegram_status.as_deref()),
            submission,
        })
        .collect();

    Ok(Html(SubmissionsView {
        ctx: AdminContext::new("forms", notice.0, &state, &csrf),
        form,
        rows,
        page,
        pages,
        total: result.total,
    })
    .into_response())
}

/// `GET /admin/forms/{id}/submissions/export.xlsx`
pub async fn export(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
) -> Result<Response, AppError> {
    let form = load_form(&state, &form_id).await?;
    let submissions = repository::all_submissions(&state.db, &form.id).await?;
    let row_count = submissions.len();
    let file_name = xlsx::file_name(&form);
    let form_id = form.id.clone();
    let bytes = tokio::task::spawn_blocking(move || xlsx::export(&form, &submissions))
        .await
        .map_err(|error| AppError::Internal(error.into()))??;
    tracing::info!(form = %form_id, rows = row_count, "submissions exported");
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(XLSX_MEDIA_TYPE),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `GET /admin/submissions/{id}`
pub async fn detail(
    State(state): State<AppState>,
    csrf: Csrf,
    Path(submission_id): Path<String>,
    notice: Notice,
) -> Result<Response, AppError> {
    let submission = repository::get_submission(&state.db, &submission_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let form = load_form(&state, &submission.form_id).await?;
    let values = value_rows(&form, &submission);
    let files = file_links(&state, &submission.files).await;
    let email = Badge::delivery(submission.email_status.as_deref());
    let telegram = Badge::delivery(submission.telegram_status.as_deref());

    Ok(Html(SubmissionDetailView {
        ctx: AdminContext::new("forms", notice.0, &state, &csrf),
        form,
        id: submission.id,
        received: submission.created_at,
        ip: submission.sender_ip.unwrap_or_default(),
        email,
        telegram,
        values,
        files,
    })
    .into_response())
}

/// `POST|DELETE /admin/submissions/{id}/delete`. The files leave storage with
/// the submission, so that deleted data is really gone.
pub async fn delete(
    State(state): State<AppState>,
    Path(submission_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let Some(submission) = repository::get_submission(&state.db, &submission_id).await? else {
        return Err(AppError::NotFound);
    };
    state.delete_submission(&submission_id).await?;
    Ok(redirect(
        &format!("/admin/forms/{}/submissions?deleted=1", submission.form_id),
        is_htmx(&headers),
    ))
}

/// Temporary download links for every stored file.
async fn file_links(state: &AppState, files: &[FileMeta]) -> Vec<FileLink> {
    let mut links = Vec::with_capacity(files.len());
    for meta in files {
        let (url, error) = match state.storage.as_deref() {
            None => (None, Some("file storage is not configured".to_owned())),
            Some(store) => match store
                .presign_get(&meta.s3_key, &meta.original_name, PRESIGN_TTL)
                .await
            {
                Ok(url) => (Some(url), None),
                Err(error) => {
                    tracing::warn!(%error, key = %meta.s3_key, "cannot presign a download");
                    (None, Some(error.to_string()))
                }
            },
        };
        links.push(FileLink {
            name: meta.original_name.clone(),
            size: human_size(meta.size_bytes),
            url,
            error,
        });
    }
    links
}

async fn load_form(state: &AppState, form_id: &str) -> Result<Form, AppError> {
    repository::get_form(&state.db, form_id)
        .await?
        .ok_or(AppError::NotFound)
}

fn page_number(query: Result<Query<PageQuery>, QueryRejection>) -> i64 {
    query
        .ok()
        .and_then(|query| query.0.page)
        .unwrap_or(1)
        .max(1)
}

/// First few submitted values, joined and shortened for the table.
fn preview(form: &Form, submission: &Submission) -> String {
    let parts: Vec<String> = form
        .fields
        .iter()
        .filter(|field| field.field_type != FieldType::File)
        .filter_map(|field| submission.data.get(&field.name))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .take(PREVIEW_VALUES)
        .map(str::to_owned)
        .collect();
    truncate(&parts.join(" · "), PREVIEW_CHARS).into_owned()
}

/// Submitted values in form order, followed by any whose field was since
/// removed from the form, so no stored data goes unnoticed.
fn value_rows(form: &Form, submission: &Submission) -> Vec<ValueRow> {
    let defined = form
        .fields
        .iter()
        .filter(|field| field.field_type != FieldType::File)
        .map(|field| ValueRow {
            label: field.label.clone(),
            name: field.name.clone(),
            value: empty_dash(submission, &field.name),
        });
    let orphaned = submission
        .data
        .iter()
        .filter(|(name, _)| !form.fields.iter().any(|field| &field.name == *name))
        .map(|(name, value)| ValueRow {
            label: format!("{name} (removed field)"),
            name: name.clone(),
            value: value.clone(),
        });
    defined.chain(orphaned).collect()
}

/// The submitted value, or a dash when the field was left out.
fn empty_dash(submission: &Submission, name: &str) -> String {
    submission
        .data
        .get(name)
        .filter(|value| !value.is_empty())
        .cloned()
        .unwrap_or_else(|| "—".to_owned())
}
