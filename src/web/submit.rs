//! The public submission endpoint: `POST /api/submit/{form_id}`.
//!
//! The order of the steps matters. The submission is written to SQLite before
//! any notification is attempted, so a mail or Telegram outage can never cost
//! a visitor's data; only the delivery status records what happened.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::multipart::{Multipart, MultipartRejection};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::AppState;
use crate::models::{
    CHECKBOX_SEPARATOR, Field, FieldType, FileMeta, Form, HONEYPOT_FIELD, MAX_FILES_PER_SUBMISSION,
    MAX_PARTS, MAX_SUBMISSION_CHARS, Submission,
};
use crate::notify::{Notification, PENDING};
use crate::pattern;
use crate::repository;
use crate::storage::{ObjectStore, StagedFiles, StoreError, object_key};
use crate::util::{looks_like_email, now};
use crate::web::respond::{is_app_origin, request_ip, same_origin};

/// Message given when the server, not the visitor, is at fault.
const SERVER_ERROR: &str = "Something went wrong on our side. Please try again later.";

/// Per-field message for a missing mandatory value.
const REQUIRED: &str = "This field is required.";

/// Most characters a number may be written with; anything longer is not one.
const MAX_NUMBER_CHARS: usize = 100;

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

/// Why a request body was not read to the end.
#[derive(Debug)]
enum ReadError {
    /// The multipart reader refused it; a body over the route's size limit
    /// ends here too.
    Multipart(StatusCode),
    /// More parts, or more files, than one submission may consist of.
    TooMany,
    /// More text than one submission may hold.
    TooLong,
}

impl ReadError {
    fn message(&self) -> &'static str {
        match self {
            ReadError::Multipart(_) => "The submission could not be read. Are the files too large?",
            ReadError::TooMany => "The submission has too many files or fields.",
            ReadError::TooLong => "Your answers are too long. Please shorten them.",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            ReadError::Multipart(status) => *status,
            ReadError::TooMany => StatusCode::UNPROCESSABLE_ENTITY,
            ReadError::TooLong => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }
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
    let peer = Some(connect_info.0);
    let ip = request_ip(&headers, peer, &state.config.trusted_proxies);

    // The origin is settled first, so that every later answer (including
    // errors) carries the header the browser needs to read it.
    let origin = match check_origin(&headers, peer, &state).await {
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
            Err(error) => {
                tracing::debug!(form = %form.id, ?error, "submission body given up on");
                let status = error.status();
                return reply(status, &Reply::error(error.message()));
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
    let problems = validate(&form, &values, &files, storage_enabled, &state.patterns);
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
    // The files stay staged until the submission is saved: if it is not, or
    // if the request stops here for any other reason, they go again.
    let mut staged = match state.storage.as_ref() {
        Some(store) => match upload(store, &form.id, &submission_id, files).await {
            Ok(staged) => Some(staged),
            Err(error) => {
                tracing::error!(%error, form = %form.id, "uploading the files failed");
                return reply(
                    StatusCode::BAD_GATEWAY,
                    &Reply::error("Your files could not be uploaded. Please try again later."),
                );
            }
        },
        None => None,
    };
    let uploaded: Vec<FileMeta> = staged
        .as_ref()
        .map(|staged| staged.files().to_vec())
        .unwrap_or_default();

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
        // Files of a submission that does not exist are nobody's.
        if let Some(staged) = staged.as_mut() {
            staged.remove_all().await;
        }
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            &Reply::error("Your submission could not be saved. Please try again later."),
        );
    }

    // Saved: the files belong to the submission from here on.
    if let Some(staged) = staged.as_mut() {
        staged.settle();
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
pub async fn preflight(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    match check_origin(&headers, Some(connect_info.0), &state).await {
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
    peer: Option<SocketAddr>,
    state: &AppState,
) -> Result<Option<HeaderValue>, Response> {
    let Some(raw) = headers.get(header::ORIGIN) else {
        return Ok(None);
    };
    let Ok(origin) = raw.to_str() else {
        return Err(forbidden());
    };

    let allowed = is_app_origin(origin, headers, peer, &state.config)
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

/// Reads the body part by part, keeping only what the form asks for.
///
/// The route's body limit bounds the whole request; this bounds what a request
/// inside that limit may do. Reading stops as soon as a budget is used up, so
/// nothing further is buffered.
async fn read_parts(multipart: &mut Multipart, form: &Form) -> Result<Parts, ReadError> {
    let mut file_fields = HashSet::new();
    let mut text_fields = HashSet::new();
    for field in &form.fields {
        if field.field_type == FieldType::File {
            file_fields.insert(field.name.as_str());
        } else {
            text_fields.insert(field.name.as_str());
        }
    }
    let mut values = Vec::new();
    let mut files = Vec::new();
    let mut parts = 0usize;
    let mut text_chars = 0usize;

    while let Some(field) = multipart.next_field().await.map_err(multipart_error)? {
        parts += 1;
        if parts > MAX_PARTS {
            return Err(ReadError::TooMany);
        }

        let Some(name) = field.name() else {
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
        let file_name = field.file_name().filter(|name| !name.is_empty());
        if let Some(file_name) = file_name {
            if !file_fields.contains(name) {
                continue;
            }
            if files.len() >= MAX_FILES_PER_SUBMISSION {
                return Err(ReadError::TooMany);
            }
            let (name, file_name) = (name.to_owned(), file_name.to_owned());
            let content_type = field.content_type().map(str::to_owned);
            let data = field.bytes().await.map_err(multipart_error)?;
            files.push(UploadedFile {
                field_name: name,
                original_name: file_name,
                content_type,
                data,
            });
            continue;
        }

        // An answer is kept only for a field the form defines; anything else
        // a crafted request sends is dropped rather than stored.
        if !text_fields.contains(name) {
            continue;
        }
        let name = name.to_owned();
        let text = field.text().await.map_err(multipart_error)?;
        text_chars += text.chars().count();
        if text_chars > MAX_SUBMISSION_CHARS {
            return Err(ReadError::TooLong);
        }
        values.push((name.to_owned(), text));
    }

    Ok(Parts::Values { values, files })
}

/// The multipart reader's own verdict, which is a 413 for a body over the
/// route's size limit.
fn multipart_error(error: axum::extract::multipart::MultipartError) -> ReadError {
    ReadError::Multipart(error.status())
}

/// Checks every field against the form definition and names what is wrong.
///
/// `patterns` has the forms' patterns compiled, so that a submission spends
/// no time compiling.
fn validate(
    form: &Form,
    values: &[(String, String)],
    files: &[UploadedFile],
    storage_enabled: bool,
    patterns: &pattern::Cache,
) -> Vec<(String, String)> {
    let mut problems = Vec::new();

    for field in &form.fields {
        if field.field_type == FieldType::File {
            // Without storage the input is disabled, so nothing can be required.
            let count = files
                .iter()
                .filter(|file| file.field_name == field.name)
                .count();
            if field.is_required(storage_enabled) && count == 0 {
                problems.push((field.name.clone(), REQUIRED.to_owned()));
            } else if !field.multiple && count > 1 {
                problems.push((
                    field.name.clone(),
                    "Only one file can be uploaded here.".to_owned(),
                ));
            }
            continue;
        }

        let picked = values_of(values, &field.name);
        let value = value_of(values, &field.name).unwrap_or_default();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            if field.is_required(storage_enabled) {
                problems.push((field.name.clone(), REQUIRED.to_owned()));
            }
            continue;
        }

        // Nothing is stored that is longer than its field allows or holds
        // characters no answer needs.
        if let Some(problem) = text_problem(field, trimmed) {
            problems.push((field.name.clone(), problem));
            continue;
        }

        let outside_options = |picked: &str| {
            !field.options.is_empty() && !field.options.iter().any(|option| option == picked)
        };
        let problem = match field.field_type {
            FieldType::Email if !looks_like_email(trimmed) => {
                Some("Please enter a valid email address.".to_owned())
            }
            FieldType::Number
                if trimmed.chars().count() > MAX_NUMBER_CHARS
                    || trimmed.parse::<f64>().is_err() =>
            {
                Some("Please enter a valid number.".to_owned())
            }
            // Exactly one answer, and one of the options: two posted answers
            // must not add up to an option that happens to read the same.
            FieldType::Select | FieldType::Radio => match picked.as_slice() {
                [one] if !outside_options(one.trim()) => None,
                _ => Some("Please choose one of the listed options.".to_owned()),
            },
            // Every ticked box has to be an option; ticking none is an answer.
            FieldType::Checkboxes if picked.iter().any(|picked| outside_options(picked)) => {
                Some("Please choose only the listed options.".to_owned())
            }
            // A stored pattern always compiles; were it not to, `None` lets the
            // answer through rather than refusing every submission.
            FieldType::Pattern => match field
                .pattern
                .as_deref()
                .and_then(|p| pattern::matches(patterns, p, trimmed))
            {
                Some(false) => Some("Please enter the value in the requested format.".to_owned()),
                _ => None,
            },
            _ => None,
        };
        if let Some(problem) = problem {
            problems.push((field.name.clone(), problem));
        }
    }

    problems
}

/// Why `value` cannot be an answer to `field`: it holds control characters, or
/// more characters than the field allows.
fn text_problem(field: &Field, value: &str) -> Option<String> {
    let multi_line = field.field_type == FieldType::Textarea;
    if value.chars().any(|c| !answer_char_allowed(c, multi_line)) {
        return Some("This answer contains characters that are not allowed.".to_owned());
    }
    field
        .max_length()
        .filter(|limit| value.chars().count() > *limit as usize)
        .map(|limit| format!("Use at most {limit} characters."))
}

/// Control characters never belong in an answer, apart from the ones that
/// break a line of multi-line text.
fn answer_char_allowed(c: char, multi_line: bool) -> bool {
    !c.is_control() || (multi_line && matches!(c, '\n' | '\r' | '\t'))
}

/// Every value posted for `name`, in the order they arrived.
fn values_of<'a>(values: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    values
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

/// The value posted for `name`. Several values, as a group of checkboxes
/// sends, are joined with [`CHECKBOX_SEPARATOR`].
fn value_of(values: &[(String, String)], name: &str) -> Option<String> {
    let mut joined: Option<String> = None;
    for (key, value) in values {
        if key != name {
            continue;
        }
        match &mut joined {
            Some(existing) => {
                existing.push(CHECKBOX_SEPARATOR);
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
///
/// They come back [`StagedFiles`]: until the caller settles them, dropping
/// the set removes them from storage again. That covers a file that cannot be
/// stored, a submission that cannot be saved, and a request that is cut off
/// while storing, so that an abandoned upload leaves nothing behind.
async fn upload(
    store: &Arc<dyn ObjectStore>,
    form_id: &str,
    submission_id: &str,
    files: Vec<UploadedFile>,
) -> Result<StagedFiles, StoreError> {
    let mut staged = StagedFiles::new(Arc::clone(store));
    for file in files {
        let key = object_key(form_id, submission_id, &file.original_name);
        let size_bytes = file.data.len() as i64;
        if let Err(error) = store.put(&key, file.data.to_vec()).await {
            staged.remove_all().await;
            return Err(error);
        }
        staged.push(FileMeta {
            field_name: file.field_name,
            original_name: file.original_name,
            s3_key: key,
            content_type: file.content_type,
            size_bytes,
        });
    }
    Ok(staged)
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

    /// [`validate`] with an empty pattern cache, as the tests need it.
    fn validate(
        form: &Form,
        values: &[(String, String)],
        files: &[UploadedFile],
        storage_enabled: bool,
    ) -> Vec<(String, String)> {
        super::validate(form, values, files, storage_enabled, &pattern::Cache::new())
    }
    use crate::models::{DEFAULT_TEXTAREA_CHARS, Field};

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

    /// `form()` with `fields` appended.
    fn form_plus(fields: Vec<Field>) -> Form {
        let mut form = form();
        form.fields.extend(fields);
        form
    }

    /// Validates `values` as if the required file had been uploaded, giving
    /// each problem as `name: message`.
    fn problems_of(form: &Form, values: &[(&str, &str)]) -> Vec<String> {
        validate(form, &pairs(values), &[file("cv")], true)
            .into_iter()
            .map(|(name, text)| format!("{name}: {text}"))
            .collect()
    }

    #[test]
    fn radio_buttons_take_exactly_one_listed_option() {
        let mut flavour = Field::new("flavour", "Flavour", FieldType::Radio);
        flavour.required = true;
        flavour.options = vec!["Vanilla".into(), "Chocolate".into()];
        let form = form_plus(vec![flavour]);
        let (email, size) = (("email", "j@x.io"), ("size", "1"));
        let unlisted = "flavour: Please choose one of the listed options.";

        assert!(problems_of(&form, &[email, size, ("flavour", "Vanilla")]).is_empty());
        assert_eq!(
            problems_of(&form, &[email, size]),
            [format!("flavour: {REQUIRED}")]
        );
        assert_eq!(
            problems_of(&form, &[email, size, ("flavour", "Strawberry")]),
            [unlisted]
        );
        // A crafted request cannot sneak two answers into one question, not
        // even two that read like a single option.
        let mut either = Field::new("either", "Either", FieldType::Radio);
        either.options = vec!["A|B".into(), "A".into(), "B".into()];
        let form = form_plus(vec![either]);
        assert_eq!(
            problems_of(&form, &[email, size, ("either", "A"), ("either", "B")]),
            ["either: Please choose one of the listed options."]
        );
        assert!(problems_of(&form, &[email, size, ("either", "A|B")]).is_empty());
    }

    #[test]
    fn checkbox_groups_take_zero_or_more_listed_options() {
        let mut toppings = Field::new("toppings", "Toppings", FieldType::Checkboxes);
        toppings.options = vec!["Cheese, aged".into(), "Ham".into(), "Olives".into()];
        let form = form_plus(vec![toppings]);
        let (email, size) = (("email", "j@x.io"), ("size", "1"));
        let unlisted = "toppings: Please choose only the listed options.";

        // From none of them to all of them.
        assert!(problems_of(&form, &[email, size]).is_empty());
        assert!(problems_of(&form, &[email, size, ("toppings", "Ham")]).is_empty());
        assert!(
            problems_of(
                &form,
                &[
                    email,
                    size,
                    ("toppings", "Ham"),
                    ("toppings", "Cheese, aged"),
                    ("toppings", "Olives")
                ]
            )
            .is_empty()
        );

        // A box that is not offered is refused, alone or next to good ones.
        assert_eq!(
            problems_of(&form, &[email, size, ("toppings", "Pineapple")]),
            [unlisted]
        );
        assert_eq!(
            problems_of(
                &form,
                &[
                    email,
                    size,
                    ("toppings", "Cheese, aged"),
                    ("toppings", "Pineapple")
                ]
            ),
            [unlisted]
        );

        // What is ticked is stored together in the order it arrived, joined
        // with a pipe so that an option may contain commas.
        let values = pairs(&[
            email,
            size,
            ("toppings", "Olives"),
            ("toppings", "Cheese, aged"),
        ]);
        let data = collect_data(&form, &values);
        assert_eq!(
            data.get("toppings").map(String::as_str),
            Some("Olives|Cheese, aged")
        );

        // A group is never mandatory, not even when an old definition says so.
        let mut flagged = Field::new("toppings", "Toppings", FieldType::Checkboxes);
        flagged.required = true;
        flagged.options = vec!["Cheese".into()];
        let form = form_plus(vec![flagged]);
        assert!(problems_of(&form, &[email, size]).is_empty());
    }

    #[test]
    fn custom_validation_must_match_the_whole_answer() {
        let mut code = Field::new("code", "Code", FieldType::Pattern);
        code.required = true;
        code.pattern = Some(r"[A-Z]{2}-\d{4}".into());
        let form = form_plus(vec![code]);
        let (email, size) = (("email", "j@x.io"), ("size", "1"));
        let off_format = "code: Please enter the value in the requested format.";

        assert!(problems_of(&form, &[email, size, ("code", "AB-1234")]).is_empty());
        assert!(problems_of(&form, &[email, size, ("code", "  AB-1234 ")]).is_empty());
        assert_eq!(
            problems_of(&form, &[email, size]),
            [format!("code: {REQUIRED}")]
        );
        // A matching part of the answer is not enough.
        assert_eq!(
            problems_of(&form, &[email, size, ("code", "XAB-1234")]),
            [off_format]
        );
        assert_eq!(
            problems_of(&form, &[email, size, ("code", "ab-1234")]),
            [off_format]
        );

        // A stored pattern that no longer compiles never locks visitors out.
        let mut broken = Field::new("code", "Code", FieldType::Pattern);
        broken.required = true;
        broken.pattern = Some("(a".into());
        let form = form_plus(vec![broken]);
        assert!(problems_of(&form, &[email, size, ("code", "anything")]).is_empty());
    }

    #[test]
    fn answers_are_bounded_and_carry_no_control_characters() {
        let mut notes = Field::new("notes", "Notes", FieldType::Textarea);
        notes.max_length = Some(10);
        let mut code = Field::new("code", "Code", FieldType::Text);
        code.max_length = Some(5);
        let form = form_plus(vec![notes, code]);
        let (email, size) = (("email", "j@x.io"), ("size", "1"));

        // A multi-line answer may break lines and hold tabs.
        assert!(
            problems_of(
                &form,
                &[email, size, ("notes", "one\n\ttwo\r\n"), ("code", "abcde")]
            )
            .is_empty()
        );
        assert_eq!(
            problems_of(&form, &[email, size, ("code", "abcdef")]),
            ["code: Use at most 5 characters."]
        );
        // Counted in characters, not bytes.
        assert!(problems_of(&form, &[email, size, ("code", "ééééé")]).is_empty());

        // Without a limit of its own, a field takes the default for its type.
        let form = form_plus(vec![Field::new("about", "About", FieldType::Textarea)]);
        let long = "x".repeat(DEFAULT_TEXTAREA_CHARS as usize + 1);
        assert_eq!(
            problems_of(&form, &[email, size, ("about", long.as_str())]),
            [format!(
                "about: Use at most {DEFAULT_TEXTAREA_CHARS} characters."
            )]
        );

        let mut about = Field::new("about", "About", FieldType::Textarea);
        about.max_length = Some(100);
        let form = form_plus(vec![about, Field::new("line", "Line", FieldType::Text)]);
        let not_allowed = "This answer contains characters that are not allowed.";
        for control in ["a\u{0}b", "a\u{7f}b", "a\u{85}b"] {
            assert_eq!(
                problems_of(&form, &[email, size, ("about", control)]),
                [format!("about: {not_allowed}")],
                "{control:?}"
            );
        }
        // A single-line answer may not break a line or hold a tab either.
        for control in ["two\nlines", "two\r\nlines", "tab\there"] {
            assert_eq!(
                problems_of(&form, &[email, size, ("line", control)]),
                [format!("line: {not_allowed}")],
                "{control:?}"
            );
        }

        // A number written with more digits than any number needs is not one.
        let huge = "1".repeat(MAX_NUMBER_CHARS + 1);
        assert_eq!(
            problems_of(
                &form_plus(Vec::new()),
                &[
                    ("email", "j@x.io"),
                    ("size", huge.as_str()),
                    ("colour", "Red")
                ]
            ),
            ["size: Please enter a valid number."]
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
        assert_eq!(value_of(&values, "name").as_deref(), Some("first|second"));
        assert_eq!(value_of(&values, "missing"), None);

        let data = collect_data(&form(), &values);
        assert_eq!(data.get("name").map(String::as_str), Some("first|second"));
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
