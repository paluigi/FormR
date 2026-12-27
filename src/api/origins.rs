//! The websites allowed to embed forms, as the API reads and changes them.
//!
//! The origins are one list, stored as the settings page stores it; the two
//! cannot disagree. The app's own origin is always allowed and is not part of
//! the list.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::dto::{ErrorBody, OriginIn, OriginsIn, OriginsOut};
use super::{ApiError, BASE, Body};
use crate::AppState;
use crate::repository;
use crate::util::split_list;
use crate::web::admin::settings::is_valid_origin;
use crate::web::respond::same_origin;

/// Most characters of an origin: more than any real one has, but not endless.
const MAX_ORIGIN_CHARS: usize = 300;

/// `GET /api/v1/origins`
#[utoipa::path(
    get,
    path = "/api/v1/origins",
    tag = "origins",
    operation_id = "listOrigins",
    summary = "List the allowed origins",
    description = "Every website allowed to embed a form, and the app's own origin, which is always allowed and is not in the list.",
    responses((status = OK, body = OriginsOut, description = "The allowed origins.")),
)]
pub async fn list(State(state): State<AppState>) -> Result<Json<OriginsOut>, ApiError> {
    let origins = load(&state).await?;
    Ok(Json(view(&state, origins)))
}

/// `PUT /api/v1/origins`
#[utoipa::path(
    put,
    path = "/api/v1/origins",
    tag = "origins",
    operation_id = "replaceOrigins",
    summary = "Replace the whole list",
    description = "The allowed origins become exactly these. Whatever was allowed before and is not in the list no longer is.",
    request_body = OriginsIn,
    responses(
        (status = OK, body = OriginsOut, description = "The list as it stands now."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "An origin is not a bare http(s) origin."),
    ),
)]
pub async fn replace(
    State(state): State<AppState>,
    Body(input): Body<OriginsIn>,
) -> Result<Json<OriginsOut>, ApiError> {
    check_all(&input.origins)?;
    let origins = deduplicated(input.origins);
    save(&state, &origins).await?;
    Ok(Json(view(&state, origins)))
}

/// `POST /api/v1/origins`
#[utoipa::path(
    post,
    path = "/api/v1/origins",
    tag = "origins",
    operation_id = "addOrigin",
    summary = "Allow one more website",
    description = "Adds an origin to the list. An origin that means the same as one already allowed, give or take the case of its host, is already there: answer 409.",
    request_body = OriginIn,
    responses(
        (status = CREATED, body = OriginsOut, description = "The list as it stands now."),
        (status = CONFLICT, body = ErrorBody, description = "The origin is already allowed."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "Not a bare http(s) origin."),
    ),
)]
pub async fn add(
    State(state): State<AppState>,
    Body(input): Body<OriginIn>,
) -> Result<Response, ApiError> {
    let origin = checked(input.origin)?;
    let mut origins = load(&state).await?;
    if position(&origins, &origin).is_some() {
        return Err(ApiError::already_exists(format!(
            "{origin} is already allowed."
        )));
    }
    let added = origin.clone();
    origins.push(origin);
    save(&state, &origins).await?;
    let shown = view(&state, origins);
    Ok((
        StatusCode::CREATED,
        [(
            header::LOCATION,
            format!("{BASE}/origins/{}", in_path(&added)),
        )],
        Json(shown),
    )
        .into_response())
}

/// `PUT /api/v1/origins/{origin}`
#[utoipa::path(
    put,
    path = "/api/v1/origins/{*origin}",
    tag = "origins",
    operation_id = "changeOrigin",
    summary = "Change one entry",
    description = "Puts another origin in the place of the one in the path: the old one stops being allowed and the new one starts.",
    params(("origin" = String, Path, description = "The origin to replace, percent-encoded: `https%3A%2F%2Fwww.example.com`. It is also taken as written, `https://www.example.com`.")),
    request_body = OriginIn,
    responses(
        (status = OK, body = OriginsOut, description = "The list as it stands now."),
        (status = NOT_FOUND, body = ErrorBody, description = "The origin is not in the list."),
        (status = CONFLICT, body = ErrorBody, description = "The new origin is already allowed."),
        (status = UNPROCESSABLE_ENTITY, body = ErrorBody, description = "Not a bare http(s) origin."),
    ),
)]
pub async fn change(
    State(state): State<AppState>,
    Path(raw): Path<String>,
    Body(input): Body<OriginIn>,
) -> Result<Json<OriginsOut>, ApiError> {
    let old = from_path(raw);
    let new = checked(input.origin)?;
    let mut origins = load(&state).await?;
    let at = position(&origins, &old).ok_or_else(|| {
        ApiError::not_found(format!(
            "{old} is not in the list, so there is nothing to change."
        ))
    })?;
    if let Some(other) = position(&origins, &new)
        && other != at
    {
        return Err(ApiError::already_exists(format!(
            "{new} is already allowed."
        )));
    }
    origins[at] = new;
    save(&state, &origins).await?;
    Ok(Json(view(&state, origins)))
}

/// `DELETE /api/v1/origins/{origin}`
#[utoipa::path(
    delete,
    path = "/api/v1/origins/{*origin}",
    tag = "origins",
    operation_id = "deleteOrigin",
    summary = "Stop allowing one website",
    description = "Removes an origin from the list. From then on a form embedded on that website is refused.",
    params(("origin" = String, Path, description = "The origin to delete, percent-encoded: `https%3A%2F%2Fwww.example.com`. It is also taken as written, `https://www.example.com`.")),
    responses(
        (status = OK, body = OriginsOut, description = "The list as it stands now."),
        (status = NOT_FOUND, body = ErrorBody, description = "The origin is not in the list."),
    ),
)]
pub async fn delete(
    State(state): State<AppState>,
    Path(raw): Path<String>,
) -> Result<Json<OriginsOut>, ApiError> {
    let origin = from_path(raw);
    let mut origins = load(&state).await?;
    let at = position(&origins, &origin).ok_or_else(|| {
        ApiError::not_found(format!(
            "{origin} is not in the list, so there is nothing to delete."
        ))
    })?;
    origins.remove(at);
    save(&state, &origins).await?;
    Ok(Json(view(&state, origins)))
}

async fn load(state: &AppState) -> Result<Vec<String>, ApiError> {
    let saved = repository::get_setting(&state.db, repository::ALLOWED_ORIGINS_KEY)
        .await?
        .unwrap_or_default();
    Ok(split_list(&saved))
}

async fn save(state: &AppState, origins: &[String]) -> Result<(), ApiError> {
    repository::set_setting(
        &state.db,
        repository::ALLOWED_ORIGINS_KEY,
        &origins.join("\n"),
    )
    .await?;
    Ok(())
}

fn view(state: &AppState, origins: Vec<String>) -> OriginsOut {
    OriginsOut {
        app_origin: state.config.app_url.origin().ascii_serialization(),
        origins,
    }
}

/// Position of the entry that means the same origin, compared the way browsers
/// compare origins, so that a host typed in another case is found.
fn position(origins: &[String], origin: &str) -> Option<usize> {
    origins.iter().position(|saved| same_origin(saved, origin))
}

fn not_an_origin(origin: &str) -> String {
    format!("\"{origin}\" is not an origin. Use the form https://www.example.com, without a path.")
}

/// One origin sent on its own: as it is, or refused.
fn checked(origin: String) -> Result<String, ApiError> {
    let origin = origin.trim();
    if origin.is_empty() || origin.chars().count() > MAX_ORIGIN_CHARS || !is_valid_origin(origin) {
        return Err(ApiError::validation(
            "The origin could not be saved.",
            vec![not_an_origin(origin)],
        ));
    }
    Ok(origin.to_owned())
}

/// A whole list sent at once: every wrong entry is named.
fn check_all(origins: &[String]) -> Result<(), ApiError> {
    let wrong: Vec<String> = origins
        .iter()
        .map(|origin| origin.trim())
        .filter(|origin| {
            origin.is_empty()
                || origin.chars().count() > MAX_ORIGIN_CHARS
                || !is_valid_origin(origin)
        })
        .map(not_an_origin)
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(
            "The origins could not be saved.",
            wrong,
        ))
    }
}

/// The same origin twice in the list counts once.
fn deduplicated(origins: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::with_capacity(origins.len());
    for origin in origins {
        let origin = origin.trim().to_owned();
        if position(&kept, &origin).is_none() {
            kept.push(origin);
        }
    }
    kept
}

/// An origin for a path, percent-encoded as a path segment should be:
/// `https%3A%2F%2Fwww.example.com`.
fn in_path(origin: &str) -> String {
    let mut encoded = String::with_capacity(origin.len() + 8);
    for byte in origin.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// An origin out of a path, where it should be percent-encoded. It is also
/// taken as written, slashes and all; a proxy that merges slashes leaves
/// `https:/site.example`, which is read back as `https://`.
fn from_path(raw: String) -> String {
    if raw.contains("://") {
        raw
    } else {
        raw.replacen(":/", "://", 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_in_a_path_keeps_its_marks() {
        let encoded = in_path("https://www.example.com:8443");
        assert_eq!(encoded, "https%3A%2F%2Fwww.example.com%3A8443");
        // As written, and as a proxy that merges slashes leaves it.
        assert_eq!(from_path(encoded), "https%3A%2F%2Fwww.example.com%3A8443");
        assert_eq!(
            from_path("https://www.example.com:8443".to_owned()),
            "https://www.example.com:8443"
        );
        assert_eq!(
            from_path("https:/www.example.com".to_owned()),
            "https://www.example.com"
        );
    }
}
