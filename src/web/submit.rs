//! The public submission endpoint: `POST /api/submit/{form_id}`.
//!
//! The order of the steps matters. The submission is written to SQLite before
//! any notification is attempted, so a mail or Telegram outage can never cost
//! a visitor's data; only the delivery status records what happened.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::multipart::{Multipart, MultipartRejection};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::AppState;
use crate::models::{FieldType, FileMeta, Form, HONEYPOT_FIELD, Submission};
use crate::notify::{Notification, PENDING};
use crate::repository;
use crate::storage::{ObjectStore, StoreError, object_key};
use crate::util::{looks_like_email, now};
use crate::web::respond::{is_app_origin, request_ip, same_origin};

/// Message given when the server, not the visitor, is at fault.
const SERVER_ERROR: &str = "Something went wrong on our side. Please try again later.";

/// Per-field message for a missing mandatory value.
const REQUIRED: &str = "This field is required.";

/// An uploaded file held in memory until it has been stored.
struct UploadedFile {
    field_name: String,
    original_name: String,
    content_type: Option<String>,
    data: Bytes,
}

/// Body of every JSON answer: `{ ok, message }`, plus per-field problems.
#[derive(Serialize)]
struct Reply {
    ok: bool,
    message: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<String, String>,
}

impl Reply {
    fn success(message: &str) -> Self {
        Self {
            ok: true,
            message: message.to_owned(),
            fields: BTreeMap::new(),
        }
    }

    fn error(message: &str) -> Self {
        Self {
            ok: false,
            message: message.to_owned(),
            fields: BTreeMap::new(),
        }
    }

    fn invalid(message: String, problems: Vec<(String, String)>) -> Self {
        Self {
            ok: false,
            message,
            fields: problems.into_iter().collect(),
        }
    }
}

/// What came out of reading the request body.
enum Parts {
    /// The honeypot was filled in: a bot, to be ignored quietly.
    Honeypot,
    Values {
        values: Vec<(String, String)>,
        files: Vec<UploadedFile>,
    },
}

/// Receives one submission for a form.
///
/// The body limit set on the route bounds how much is read into memory.
pub async fn submit(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    Path(form_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Multipart, MultipartRejection>,
) -> Response {
    let ip = request_ip(&headers, Some(connect_info.0));

    // The origin is settled first, so that every later answer (including
    // errors) carries the header the browser needs to read it.
    let origin = match check_origin(&headers, &state).await {
        Ok(origin) => origin,
        Err(response) => return response,
    };
    let reply = |status: StatusCode, body: &Reply| {
        with_origin((status, Json(body)).into_response(), origin.as_ref())
    };

    let form = match repository::get_form(&state.db, &form_id).await {
        Ok(Some(form)) => form,
        Ok(None) => {
            return reply(
                StatusCode::NOT_FOUND,
                &Reply::error("This form does not exist."),
            );
        }
        Err(error) => {
            tracing::error!(%error, form = %form_id, "cannot load the form");
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                &Reply::error(SERVER_ERROR),
            );
        }
    };

    if let Err(wait) = state.submission_allowed(ip) {
        let mut response = reply(
            StatusCode::TOO_MANY_REQUESTS,
            &Reply::error(
                "Too many submissions from your network. Please wait a minute and try again.",
            ),
        );
        response.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from_str(&wait.as_secs().max(1).to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("60")),
        );
        return response;
    }

    let (values, files) = match payload {
        Ok(mut multipart) => match read_parts(&mut multipart, &form).await {
            Ok(Parts::Honeypot) => {
                return reply(StatusCode::OK, &Reply::success(&form.success_message));
            }
            Ok(Parts::Values { values, files }) => (values, files),
            Err(status) => {
                return reply(
                    status,
                    &Reply::error("The submission could not be read. Are the files too large?"),
                );
            }
        },
        Err(_) => {
            return reply(
                StatusCode::BAD_REQUEST,
                &Reply::error("The form data is malformed."),
            );
        }
    };

    // Without storage, file inputs are rendered disabled, so a browser can
    // never send files here; a crafted request that does is refused.
    if state.storage.is_none() && !files.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            &Reply::error("File uploads are not available on this form."),
        );
    }

    let storage_enabled = state.storage.is_some();
    let problems = validate(&form, &values, &files, storage_enabled);
    if !problems.is_empty() {
        let message = if problems.iter().any(|(_, text)| text == REQUIRED) {
            "Please fill in all required fields.".to_owned()
        } else {
            problems
                .first()
                .map_or_else(|| SERVER_ERROR.to_owned(), |(_, text)| text.clone())
        };
        return reply(StatusCode::BAD_REQUEST, &Reply::invalid(message, problems));
    }

    let submission_id = uuid::Uuid::new_v4().to_string();
    let uploaded = match state.storage.as_deref() {
        Some(store) => match upload(store, &form.id, &submission_id, files).await {
            Ok(uploaded) => uploaded,
            Err(error) => {
                tracing::error!(%error, form = %form.id, "uploading the files failed");
                return reply(
                    StatusCode::BAD_GATEWAY,
                    &Reply::error("Your files could not be uploaded. Please try again later."),
                );
            }
        },
        None => Vec::new(),
    };

    let data = collect_data(&form, &values);
    let submission = Submission {
        id: submission_id.clone(),
        form_id: form.id.clone(),
        data: data.clone(),
        files: uploaded.clone(),
        sender_ip: (!ip.is_unspecified()).then(|| ip.to_string()),
        email_status: Some(PENDING.to_owned()),
        telegram_status: Some(PENDING.to_owned()),
        created_at: now(),
    };
    if let Err(error) = repository::insert_submission(&state.db, &submission).await {
        tracing::error!(%error, form = %form.id, "cannot save the submission");
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            &Reply::error("Your submission could not be saved. Please try again later."),
        );
    }

    let link = state.config.submission_url(&submission_id);
    let status = state
        .notifier
        .deliver(&Notification {
            form: &form,
            data: &data,
            files: &uploaded,
            link: &link,
        })
        .await;
    if let Err(error) =
        repository::set_delivery_status(&state.db, &submission_id, &status.email, &status.telegram)
            .await
    {
        tracing::error!(%error, submission = %submission_id, "cannot record delivery statuses");
    }

    tracing::info!(
        form = %form.id,
        submission = %submission_id,
        files = uploaded.len(),
        email = %status.email,
        telegram = %status.telegram,
        "submission received"
    );
    reply(StatusCode::OK, &Reply::success(&form.success_message))
}

/// `OPTIONS /api/submit/{form_id}`: answers CORS preflight requests.
pub async fn preflight(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match check_origin(&headers, &state).await {
        Ok(origin) => preflight_response(origin.as_ref()),
        Err(response) => response,
    }
}

/// Decides whether the request's origin may use the submission endpoint.
///
/// Requests without an `Origin` header do not come from a browser page and
/// are not subject to CORS. Otherwise the origin must be this app itself
/// (the standalone page) or be listed in the settings.
async fn check_origin(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Option<HeaderValue>, Response> {
    let Some(raw) = headers.get(header::ORIGIN) else {
        return Ok(None);
    };
    let Ok(origin) = raw.to_str() else {
        return Err(forbidden());
    };

    let allowed = is_app_origin(origin, headers, &state.config)
        || state
            .allowed_origins()
            .await
            .iter()
            .any(|allowed| same_origin(allowed, origin));
    if allowed {
        return Ok(Some(raw.clone()));
    }

    tracing::warn!(%origin, "refused a request from an origin that is not allowed");
    Err(forbidden())
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(Reply::error(
            "This website is not allowed to use this form.",
        )),
    )
        .into_response()
}

async fn read_parts(multipart: &mut Multipart, form: &Form) -> Result<Parts, StatusCode> {
    let file_fields: HashSet<&str> = form
        .fields
        .iter()
        .filter(|field| field.field_type == FieldType::File)
        .map(|field| field.name.as_str())
        .collect();
    let mut values = Vec::new();
    let mut files = Vec::new();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|error| error.status())?
    {
        let Some(name) = field.name().map(str::to_owned) else {
            continue;
        };

        if name == HONEYPOT_FIELD {
            let filled = field.text().await.is_ok_and(|text| !text.trim().is_empty());
            if filled {
                return Ok(Parts::Honeypot);
            }
            continue;
        }

        // Browsers send an empty part for a file input nobody touched.
        let file_name = field
            .file_name()
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        if let Some(file_name) = file_name {
            if !file_fields.contains(name.as_str()) {
                continue;
            }
            let content_type = field.content_type().map(str::to_owned);
            let data = field.bytes().await.map_err(|error| error.status())?;
            files.push(UploadedFile {
                field_name: name,
                original_name: file_name,
                content_type,
                data,
            });
            continue;
        }

        let text = field.text().await.map_err(|error| error.status())?;
        values.push((name, text));
    }

    Ok(Parts::Values { values, files })
}

/// Checks every field against the form definition and names what is wrong.
fn validate(
    form: &Form,
    values: &[(String, String)],
    files: &[UploadedFile],
    storage_enabled: bool,
) -> Vec<(String, String)> {
    let mut problems = Vec::new();

    for field in &form.fields {
        if field.field_type == FieldType::File {
            // Without storage the input is disabled, so nothing can be required.
            let count = files
                .iter()
                .filter(|file| file.field_name == field.name)
                .count();
            if storage_enabled && field.required && count == 0 {
                problems.push((field.name.clone(), REQUIRED.to_owned()));
            } else if !field.multiple && count > 1 {
                problems.push((
                    field.name.clone(),
                    "Only one file can be uploaded here.".to_owned(),
                ));
            }
            continue;
        }

        let value = value_of(values, &field.name).unwrap_or_default();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            if field.required {
                problems.push((field.name.clone(), REQUIRED.to_owned()));
            }
            continue;
        }

        let problem = match field.field_type {
            FieldType::Email if !looks_like_email(trimmed) => {
                Some("Please enter a valid email address.".to_owned())
            }
            FieldType::Number if trimmed.parse::<f64>().is_err() => {
                Some("Please enter a valid number.".to_owned())
            }
            FieldType::Select
                if !field.options.is_empty()
                    && !field.options.iter().any(|option| option == trimmed) =>
            {
                Some("Please choose one of the listed options.".to_owned())
            }
            _ => None,
        };
        if let Some(problem) = problem {
            problems.push((field.name.clone(), problem));
        }
    }

    problems
}

/// The value posted for `name`; repeated values are joined.
fn value_of(values: &[(String, String)], name: &str) -> Option<String> {
    let mut joined: Option<String> = None;
    for (key, value) in values {
        if key != name {
            continue;
        }
        match &mut joined {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(value);
            }
            None => joined = Some(value.clone()),
        }
    }
    joined
}

/// Stores the non-file values, keyed by field name.
fn collect_data(form: &Form, values: &[(String, String)]) -> BTreeMap<String, String> {
    let file_fields: HashSet<&str> = form
        .fields
        .iter()
        .filter(|field| field.field_type == FieldType::File)
        .map(|field| field.name.as_str())
        .collect();
    values
        .iter()
        .filter(|(name, _)| !file_fields.contains(name.as_str()))
        .filter_map(|(name, _)| value_of(values, name).map(|value| (name.clone(), value)))
        .collect()
}

/// Uploads every file; the key embeds the form, the submission and the name.
async fn upload(
    store: &dyn ObjectStore,
    form_id: &str,
    submission_id: &str,
    files: Vec<UploadedFile>,
) -> Result<Vec<FileMeta>, StoreError> {
    let mut stored: Vec<FileMeta> = Vec::with_capacity(files.len());
    for file in files {
        let key = object_key(form_id, submission_id, &file.original_name);
        let size_bytes = file.data.len() as i64;
        if let Err(error) = store
            .put(&key, file.data.to_vec(), file.content_type.as_deref())
            .await
        {
            if !stored.is_empty() {
                let orphans: Vec<String> = stored.iter().map(|meta| meta.s3_key.clone()).collect();
                tracing::warn!(?orphans, "files of an abandoned upload remain in storage");
            }
            return Err(error);
        }
        stored.push(FileMeta {
            field_name: file.field_name,
            original_name: file.original_name,
            s3_key: key,
            content_type: file.content_type,
            size_bytes,
        });
    }
    Ok(stored)
}

fn preflight_response(origin: Option<&HeaderValue>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    response
}

/// Echoes the validated origin, as the CORS protocol requires.
fn with_origin(mut response: Response, origin: Option<&HeaderValue>) -> Response {
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Field;

    fn file(field_name: &str) -> UploadedFile {
        UploadedFile {
            field_name: field_name.to_owned(),
            original_name: "a.txt".to_owned(),
            content_type: None,
            data: Bytes::new(),
        }
    }

    fn form() -> Form {
        let mut email = Field::new("email", "Email", FieldType::Email);
        email.required = true;
        let mut size = Field::new("size", "Size", FieldType::Number);
        size.required = true;
        let mut colour = Field::new("colour", "Colour", FieldType::Select);
        colour.options = vec!["Red".into(), "Blue".into()];
        let mut cv = Field::new("cv", "CV", FieldType::File);
        cv.required = true;
        Form {
            id: "abc123".into(),
            name: "Contact".into(),
            fields: vec![
                Field::new("name", "Name", FieldType::Text),
                email,
                size,
                colour,
                cv,
            ],
            success_message: String::new(),
            notify_emails: Vec::new(),
            notify_telegram_ids: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn valid_values_pass_and_bad_ones_are_named() {
        let form = form();
        let values = pairs(&[
            ("email", "jane@example.com"),
            ("size", "42"),
            ("colour", "Red"),
        ]);
        assert!(validate(&form, &values, &[file("cv")], true).is_empty());

        let values = pairs(&[("email", "nope"), ("size", "big"), ("colour", "Green")]);
        let problems = validate(&form, &values, &[file("cv")], true);
        assert_eq!(
            problems,
            vec![
                (
                    "email".to_owned(),
                    "Please enter a valid email address.".to_owned()
                ),
                ("size".to_owned(), "Please enter a valid number.".to_owned()),
                (
                    "colour".to_owned(),
                    "Please choose one of the listed options.".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn missing_required_fields_are_reported_together() {
        let problems = validate(&form(), &[], &[], true);
        let names: Vec<&str> = problems.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["email", "size", "cv"]);
        assert!(problems.iter().all(|(_, text)| text == REQUIRED));
    }

    #[test]
    fn file_rules_follow_storage_availability_and_the_multiple_flag() {
        let mut form = form();
        let valid_rest = pairs(&[("email", "j@x.io"), ("size", "1")]);

        // Required file, no storage: exempt.
        assert!(validate(&form, &valid_rest, &[], false).is_empty());

        // Required file, storage on: required, and single-file fields reject two.
        form.fields[4].multiple = false;
        let two = vec![file("cv"), file("cv")];
        let problems = validate(&form, &valid_rest, &two, true);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].1.starts_with("Only one file"));

        form.fields[4].multiple = true;
        assert!(validate(&form, &valid_rest, &two, true).is_empty());
    }

    #[test]
    fn repeated_values_are_joined_and_file_fields_excluded() {
        let values = pairs(&[
            ("email", "a@b.io"),
            ("name", "first"),
            ("name", "second"),
            ("cv", "stray text"),
        ]);
        assert_eq!(value_of(&values, "name").as_deref(), Some("first, second"));
        assert_eq!(value_of(&values, "missing"), None);

        let data = collect_data(&form(), &values);
        assert_eq!(data.get("name").map(String::as_str), Some("first, second"));
        assert!(
            !data.contains_key("cv"),
            "file fields keep their data out of data_json"
        );
    }

    #[test]
    fn success_reply_has_exactly_the_documented_shape() {
        let json = serde_json::to_string(&Reply::success("Thanks!")).unwrap_or_default();
        assert_eq!(json, r#"{"ok":true,"message":"Thanks!"}"#);

        let reply = Reply::invalid(
            "Please fill in all required fields.".to_owned(),
            vec![("email".to_owned(), REQUIRED.to_owned())],
        );
        let json = serde_json::to_string(&reply).unwrap_or_default();
        assert_eq!(
            json,
            r#"{"ok":false,"message":"Please fill in all required fields.","fields":{"email":"This field is required."}}"#
        );
    }
}
