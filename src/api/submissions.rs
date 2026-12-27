//! A form's submissions as the API lists, reads and deletes them.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::dto::{ErrorBody, FileOut, SubmissionOut, SubmissionsOut, SubmissionsQuery};
use super::{ApiError, Q};
use crate::AppState;
use crate::models::{FileMeta, Form, Submission};
use crate::repository;
use crate::storage::PRESIGN_TTL;
use crate::util::timestamp;

/// Submissions in a page when none is asked for.
const DEFAULT_LIMIT: i64 = 25;

/// Most submissions in a page.
const MAX_LIMIT: i64 = 100;

/// `GET /api/v1/forms/{form_id}/submissions`
#[utoipa::path(
    get,
    path = "/api/v1/forms/{form_id}/submissions",
    tag = "submissions",
    operation_id = "listSubmissions",
    summary = "Page through what a form received",
    description = "The submissions of one form, newest first, with everything the visitor sent. Walk through them with `offset`; cut the list down to a span of time with `since` and `until`.",
    params(
        ("form_id" = String, Path, description = "The form's id."),
        SubmissionsQuery,
    ),
    responses(
        (status = OK, body = SubmissionsOut, description = "One page. `total` counts everything that matches, over all pages."),
        (status = NOT_FOUND, body = ErrorBody, description = "No form has this id."),
    ),
)]
pub async fn list(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
    Q(query): Q<SubmissionsQuery>,
) -> Result<Json<SubmissionsOut>, ApiError> {
    let form = load_form(&state, &form_id).await?;
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::bad_request(format!(
            "`limit` must be from 1 to {MAX_LIMIT}: {limit} was sent."
        )));
    }
    let offset = query.offset.unwrap_or(0);
    if offset < 0 {
        return Err(ApiError::bad_request(format!(
            "`offset` must be 0 or more: {offset} was sent."
        )));
    }
    let since = moment(query.since, "since")?;
    let until = moment(query.until, "until")?;

    let page = repository::search_submissions(
        &state.db,
        &form.id,
        since.as_deref(),
        until.as_deref(),
        limit,
        offset,
    )
    .await?;
    let mut submissions = Vec::with_capacity(page.items.len());
    for submission in &page.items {
        let files = files_out(&state, &submission.files).await;
        submissions.push(out(&state, Some(&form), submission, files));
    }
    Ok(Json(SubmissionsOut {
        submissions,
        total: page.total,
        limit,
        offset,
    }))
}

/// `GET /api/v1/submissions/{submission_id}`
#[utoipa::path(
    get,
    path = "/api/v1/submissions/{submission_id}",
    tag = "submissions",
    operation_id = "getSubmission",
    summary = "Read one submission",
    description = "One submission with every answer and a link for every file uploaded with it.",
    params(("submission_id" = String, Path, description = "The submission's id, as `listSubmissions` gives it.")),
    responses(
        (status = OK, body = SubmissionOut, description = "The submission, with every answer and a link for every file."),
        (status = NOT_FOUND, body = ErrorBody, description = "No submission has this id."),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    Path(submission_id): Path<String>,
) -> Result<Json<SubmissionOut>, ApiError> {
    let submission = repository::get_submission(&state.db, &submission_id)
        .await?
        .ok_or_else(|| missing(&submission_id))?;
    let form = repository::get_form(&state.db, &submission.form_id).await?;
    let files = files_out(&state, &submission.files).await;
    Ok(Json(out(&state, form.as_ref(), &submission, files)))
}

/// `DELETE /api/v1/submissions/{submission_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/submissions/{submission_id}",
    tag = "submissions",
    operation_id = "deleteSubmission",
    summary = "Delete a submission for good",
    description = "Deletes the submission together with every file uploaded with it. There is no getting it back.",
    params(("submission_id" = String, Path, description = "The submission's id.")),
    responses(
        (status = NO_CONTENT, description = "The submission is gone."),
        (status = NOT_FOUND, body = ErrorBody, description = "No submission has this id: nothing was deleted."),
    ),
)]
pub async fn delete(
    State(state): State<AppState>,
    Path(submission_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !state.delete_submission(&submission_id).await? {
        return Err(missing(&submission_id));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn load_form(state: &AppState, form_id: &str) -> Result<Form, ApiError> {
    repository::get_form(&state.db, form_id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("There is no form with the id {form_id}.")))
}

fn missing(submission_id: &str) -> ApiError {
    ApiError::not_found(format!(
        "There is no submission with the id {submission_id}."
    ))
}

/// A moment as sent, in the form moments are stored in, so that it compares
/// with them. Any offset is accepted and taken to UTC.
fn moment(raw: Option<String>, name: &str) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    OffsetDateTime::parse(&raw, &Rfc3339)
        .map(timestamp)
        .map(Some)
        .map_err(|error| {
            ApiError::bad_request(format!(
                "`{name}` is not a moment in RFC 3339 form, such as 2026-12-24T00:00:00Z: \
                 \"{raw}\" ({error})."
            ))
        })
}

fn out(
    state: &AppState,
    form: Option<&Form>,
    submission: &Submission,
    files: Vec<FileOut>,
) -> SubmissionOut {
    SubmissionOut {
        id: submission.id.clone(),
        form_id: submission.form_id.clone(),
        received_at: submission.created_at.clone(),
        answers: submission.data.clone(),
        field_labels: labels(form, submission),
        files,
        sender_ip: submission.sender_ip.clone(),
        email_status: submission.email_status.clone(),
        telegram_status: submission.telegram_status.clone(),
        url: state.config.submission_url(&submission.id),
    }
}

/// The label of every field the visitor answered, to read the answers by. A
/// field the form no longer has is named as the admin page names it.
fn labels(
    form: Option<&Form>,
    submission: &Submission,
) -> std::collections::BTreeMap<String, String> {
    submission
        .data
        .keys()
        .map(|name| {
            let label = form
                .and_then(|form| form.fields.iter().find(|field| &field.name == name))
                .map_or_else(
                    || format!("{name} (removed field)"),
                    |field| field.label.clone(),
                );
            (name.clone(), label)
        })
        .collect()
}

/// A link for every file, valid for a quarter of an hour. Where none can be
/// made the file is still listed, without a link.
async fn files_out(state: &AppState, files: &[FileMeta]) -> Vec<FileOut> {
    let mut shown = Vec::with_capacity(files.len());
    for meta in files {
        let url = match state.storage.as_deref() {
            None => None,
            Some(store) => match store
                .presign_get(&meta.s3_key, &meta.original_name, PRESIGN_TTL)
                .await
            {
                Ok(url) => Some(url),
                Err(error) => {
                    tracing::warn!(%error, key = %meta.s3_key, "cannot presign a download");
                    None
                }
            },
        };
        shown.push(FileOut {
            field: meta.field_name.clone(),
            name: meta.original_name.clone(),
            size_bytes: meta.size_bytes,
            content_type: meta.content_type.clone(),
            url,
        });
    }
    shown
}
