//! API keys on the settings page: making one and revoking it. What a key may
//! do is the business of [`crate::api`]; here is only who holds one.
//!
//! A key is shown when it is made and never again: only its hash is stored.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::password;
use super::settings::{Cards, On, client_ip, moment, refused, settings_view};
use crate::auth::{self, SessionManager};
use crate::error::AppError;
use crate::models::ApiKey;
use crate::repository;
use crate::state::AppState;
use crate::util::{has_invisible, now};
use crate::web::respond::{Csrf, CurrentSession, Html, redirect};
use crate::web::views::{DayAndTime, Flash, KeyDraft, KeyRow, KeysCard};

/// Most keys at once: more than a handful of programs and agents need.
const MAX_KEYS: usize = 20;

/// Most characters in a key's name.
const MAX_NAME_CHARS: usize = 60;

#[derive(Deserialize)]
pub struct KeyForm {
    #[serde(default)]
    name: String,
    /// `full` or `readonly`.
    #[serde(default)]
    access: String,
    #[serde(default)]
    password: String,
}

impl KeyDraft {
    /// What the form holds, as the page shows it again: the name as typed,
    /// which the form's own limit keeps short.
    fn of(form: &KeyForm) -> Self {
        Self {
            name: form.name.clone(),
            access: form.access.clone(),
        }
    }
}

/// `POST /admin/settings/keys`: makes a key and shows it, the once.
pub async fn create(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<KeyForm>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    // Whatever refuses the request, the form shows again what was typed.
    let on = || On::Keys(KeyDraft::of(&form));
    let name = form.name.trim();
    if let Some(message) = name_problem(name) {
        return refused(
            &state,
            &csrf,
            &current,
            StatusCode::UNPROCESSABLE_ENTITY,
            &message,
            on(),
        )
        .await;
    }
    let read_only = match form.access.as_str() {
        "full" => false,
        "readonly" => true,
        _ => {
            return refused(
                &state,
                &csrf,
                &current,
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose what the key may do: full access, or read-only.",
                on(),
            )
            .await;
        }
    };
    if repository::list_api_keys(&state.db).await?.len() >= MAX_KEYS {
        let message = format!(
            "There are already {MAX_KEYS} keys, which is the most. Revoke one to make another."
        );
        return refused(
            &state,
            &csrf,
            &current,
            StatusCode::UNPROCESSABLE_ENTITY,
            &message,
            on(),
        )
        .await;
    }
    if let Some(response) = password::check(
        &state,
        &csrf,
        &current,
        ip,
        &form.password,
        "making an API key",
        on(),
    )
    .await?
    {
        return Ok(response);
    }

    let key = auth::new_api_key();
    let record = ApiKey {
        id: SessionManager::token_hash(&key),
        name: name.to_owned(),
        prefix: auth::api_key_shown(&key),
        read_only,
        created_at: now(),
        last_seen_at: None,
    };
    if !repository::insert_api_key(&state.db, &record).await? {
        return Err(AppError::Internal(anyhow::anyhow!(
            "a new API key collides with a stored one"
        )));
    }
    tracing::info!(
        session = %current.0,
        ip = %ip,
        key = %record.prefix,
        name,
        read_only,
        "an API key was made"
    );

    // The key goes in the message at the top of the page, the once.
    let access = if read_only { "read-only" } else { "full" };
    let flash = Flash::success(format!(
        "The {access} API key \u{201c}{name}\u{201d} was made."
    ))
    .with_secret(
        key,
        "This is the only time the key is shown. Copy it now and keep it \
         somewhere safe: whoever has it can do what the key may do.",
    );
    let cards = Cards::as_stored(&state).await?;
    Ok(Html(settings_view(&state, &csrf, &current, Some(flash), cards).await?).into_response())
}

/// `POST /admin/settings/keys/{id}/revoke`: ends a key. A request signed
/// with it is refused from the next one on.
pub async fn revoke(
    State(state): State<AppState>,
    _csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    if let Some(key) = repository::get_api_key(&state.db, &id).await? {
        repository::delete_api_key(&state.db, &id).await?;
        tracing::info!(
            session = %current.0,
            ip = %ip,
            key = %key.prefix,
            name = %key.name,
            "an API key was revoked"
        );
    }
    Ok(redirect("/admin/settings?key-revoked=1", false))
}

/// The card as a plain visit to the page shows it: every key there is.
pub(super) async fn card(state: &AppState) -> Result<KeysCard, AppError> {
    let keys = repository::list_api_keys(&state.db)
        .await?
        .into_iter()
        .map(|key| KeyRow {
            id: key.id,
            name: key.name,
            prefix: format!("{}\u{2026}", key.prefix),
            read_only: key.read_only,
            created: split(moment(&key.created_at)),
            last_used: key.last_seen_at.as_deref().map(|seen| split(moment(seen))),
        })
        .collect();
    Ok(KeysCard {
        keys,
        ..KeysCard::default()
    })
}

/// The moment the settings page writes, as the day and the time it holds.
fn split(moment: String) -> DayAndTime {
    let (day, clock) = moment.split_once(", ").unwrap_or((moment.as_str(), ""));
    DayAndTime {
        day: day.to_owned(),
        clock: clock.to_owned(),
    }
}

/// Why a name, as trimmed, cannot be given to a key, if it cannot.
fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("Give the key a name, to tell it by.".to_owned())
    } else if name.chars().count() > MAX_NAME_CHARS {
        Some(format!(
            "The name may have at most {MAX_NAME_CHARS} characters."
        ))
    } else if has_invisible(name, false) {
        Some(
            "The name has a character in it that does not show as itself. Use plain letters and digits."
                .to_owned(),
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_named_by_something_plain_and_short() {
        assert_eq!(name_problem("Deployment script"), None);
        assert_eq!(name_problem(&"x".repeat(MAX_NAME_CHARS)), None);
        // The name arrives trimmed, as the handler passes it on.
        assert!(name_problem("").is_some());
        assert!(name_problem(&"x".repeat(MAX_NAME_CHARS + 1)).is_some());
        assert!(name_problem("agent\u{202E}").is_some());
        assert!(name_problem("two\nlines").is_some());
    }
}
