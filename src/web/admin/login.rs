//! Login and logout for the single admin account, in one step or two: with
//! two-factor authentication on, the password opens a session that only gets
//! as far as `/login/code` until the code is given.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth;
use crate::repository;
use crate::state::SecondFactor;
use crate::totp::MAX_CODE_CHARS;
use crate::web::respond::{CSRF_HEADER, csrf_refusal, login_response, request_ip, see_other};
use crate::web::views::{LoginCodeView, LoginView};

/// Where a login ends up when no `next` was requested.
const DEFAULT_TARGET: &str = "/admin/forms";

/// Most bytes a username or a password may have.
const MAX_CREDENTIAL_CHARS: usize = 300;

const WRONG_CODE: &str =
    "Wrong code. Codes change every 30 seconds, so try the one the app shows now.";

const TOO_MANY_MINUTE: &str = "Too many attempts. Wait a minute and try again.";

const TOO_MANY_LOCKED: &str = "Too many failed attempts. Try again in a few minutes.";

const CANNOT_SIGN_IN: &str = "The sign-in could not be completed. Please try again.";

#[derive(Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct NextParam {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct LogoutForm {
    #[serde(default)]
    _csrf: String,
}

/// `GET /login`: the sign-in form.
pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NextParam>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let next = safe_target(query.ok().and_then(|query| query.0.next));
    if let Some(token) = auth::session_token(&headers)
        && let Some(session) = state.current_session(&token).await
    {
        // A session that still owes its second factor is sent on to give it.
        let target = match state.needs_second_factor(&session).await {
            Ok(true) => code_page_target(&next),
            _ => next,
        };
        return see_other(&target);
    }
    login_response(
        LoginView {
            error: None,
            next,
            app_name: site_name(&state),
        },
        StatusCode::OK,
    )
}

/// `POST /login`: checks the credentials and starts a session.
pub async fn login_submit(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Form<LoginForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let ip = request_ip(
        &headers,
        Some(connect_info.0),
        &state.config.trusted_proxies,
    );
    let next = safe_target(payload.as_ref().ok().and_then(|form| form.next.clone()));

    // The budget is settled before any credential is looked at, so that a
    // client which has used it up costs nothing further. It learns nothing
    // from the timing either: every refused attempt is refused alike.
    if let Err(wait) = state.login_allowed(ip) {
        tracing::warn!(ip = %ip, "login attempts exhausted");
        return login_refused(
            &state,
            "Too many attempts. Wait a minute and try again.",
            next,
            wait,
        );
    }
    if let Some(wait) = state.limiter.locked_for() {
        tracing::warn!(ip = %ip, wait_secs = wait.as_secs(), "login is locked after repeated failures");
        return login_refused(
            &state,
            "Too many failed attempts. Try again in a few minutes.",
            next,
            wait,
        );
    }

    // An over-long username or password is not the admin's; it is not worth
    // hashing either.
    let (username, password) = match &payload {
        Ok(form)
            if form.username.len() <= MAX_CREDENTIAL_CHARS
                && form.password.len() <= MAX_CREDENTIAL_CHARS =>
        {
            (form.username.as_str(), form.password.as_str())
        }
        _ => ("", ""),
    };
    if !state
        .sessions
        .verify_login_async(username.to_owned(), password.to_owned())
        .await
    {
        if let Some(lock) = state.limiter.note_failure() {
            tracing::error!(
                ip = %ip,
                lock_secs = lock.as_secs(),
                "repeated failed admin logins; the login is locked"
            );
        } else {
            tracing::warn!(ip = %ip, "failed admin login");
        }
        return login_failed(
            &state,
            "Wrong username or password.",
            next,
            StatusCode::UNAUTHORIZED,
        );
    }

    // With two-factor authentication on, the password is half the login. The
    // session opens without its second factor, and the failures counted
    // toward the lockout are not forgotten until the code is given: a password
    // that is known could not otherwise be used to wash them out.
    let second_factor = state.second_factor_enabled().await;

    // The session is a row in the database; the cookie holds a random token,
    // of which only a hash is stored.
    let token = state.sessions.new_token();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = state
        .open_session(&token, Some(ip), user_agent, !second_factor)
        .await
    {
        tracing::error!(%error, "cannot open a session");
        return login_failed(
            &state,
            "The session could not be started. Please try again.",
            next,
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    let cookie = auth::login_cookie(&token, state.config.secure_cookies());
    let cookies = [(header::SET_COOKIE, cookie)];
    if second_factor {
        tracing::info!(ip = %ip, "admin password accepted; the second factor is next");
        return (cookies, see_other(&code_page_target(&next))).into_response();
    }
    state.limiter.note_success();
    tracing::info!(ip = %ip, "admin signed in");
    (cookies, see_other(&next)).into_response()
}

/// A refused attempt, with how long the client should wait before another.
fn login_refused(state: &AppState, message: &str, next: String, wait: Duration) -> Response {
    let mut response = login_failed(state, message, next, StatusCode::TOO_MANY_REQUESTS);
    retry_after(&mut response, wait);
    response
}

/// `GET /login/code`: asks for the second factor of a sign-in.
pub async fn code_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NextParam>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let next = safe_target(query.ok().and_then(|query| query.0.next));
    let Some(token) = auth::session_token(&headers) else {
        return see_other("/login");
    };
    let Some(session) = state.current_session(&token).await else {
        return see_other("/login");
    };
    match state.needs_second_factor(&session).await {
        Ok(true) => {}
        // Through already, or two-factor authentication was turned off since:
        // there is nothing left to ask for.
        _ => return see_other(&next),
    }
    login_response(
        LoginCodeView {
            error: None,
            next,
            app_name: site_name(&state),
        },
        StatusCode::OK,
    )
}

/// `POST /login/code`: checks the code and lets the session through.
///
/// A session that the password did not open, or that owes nothing, is sent
/// back the same way whatever the code was: the page says nothing about
/// whether a code would have been right for anybody.
pub async fn code_submit(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Form<CodeForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let ip = request_ip(
        &headers,
        Some(connect_info.0),
        &state.config.trusted_proxies,
    );
    let next = safe_target(payload.as_ref().ok().and_then(|form| form.next.clone()));

    // The budget is settled before anything is looked at, as at the login.
    if let Err(wait) = state.code_allowed(ip) {
        tracing::warn!(ip = %ip, "second-factor attempts exhausted");
        return code_refused(&state, TOO_MANY_MINUTE, next, wait);
    }
    if let Some(wait) = state.limiter.locked_for() {
        tracing::warn!(ip = %ip, wait_secs = wait.as_secs(), "the login is locked after repeated failures");
        return code_refused(&state, TOO_MANY_LOCKED, next, wait);
    }

    let session = match auth::session_token(&headers) {
        Some(token) => state.current_session(&token).await,
        None => None,
    };
    let Some(session) = session else {
        return see_other("/login");
    };
    if !state.needs_second_factor(&session).await.unwrap_or(false) {
        return see_other(&next);
    }

    // A code longer than any that could be right is not worth a comparison.
    let code = payload
        .as_ref()
        .map(|form| form.code.trim())
        .unwrap_or_default();
    if code.chars().count() > MAX_CODE_CHARS {
        return wrong_code(&state, &ip, next);
    }
    let outcome = match state.check_second_factor(code).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::error!(%error, "cannot check the second factor");
            return code_failed(
                &state,
                CANNOT_SIGN_IN,
                next,
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    };
    if outcome == SecondFactor::Wrong {
        return wrong_code(&state, &ip, next);
    }
    state.limiter.note_success();
    if let Err(error) = repository::verify_session(&state.db, &session.id).await {
        tracing::error!(%error, "cannot record the second factor");
        return code_failed(
            &state,
            CANNOT_SIGN_IN,
            next,
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    tracing::info!(
        ip = %ip,
        backup = outcome == SecondFactor::BackupCode,
        "admin gave the second factor"
    );
    see_other(&next)
}

/// A wrong code, counted toward the lockout like a wrong password.
fn wrong_code(state: &AppState, ip: &std::net::IpAddr, next: String) -> Response {
    if let Some(lock) = state.limiter.note_failure() {
        tracing::error!(
            ip = %ip,
            lock_secs = lock.as_secs(),
            "repeated wrong codes; the login is locked"
        );
    } else {
        tracing::warn!(ip = %ip, "wrong second factor");
    }
    code_failed(state, WRONG_CODE, next, StatusCode::UNAUTHORIZED)
}

fn code_failed(state: &AppState, message: &str, next: String, status: StatusCode) -> Response {
    login_response(
        LoginCodeView {
            error: Some(message.to_owned()),
            next,
            app_name: site_name(state),
        },
        status,
    )
}

/// A refused attempt, with how long the client should wait before another.
fn code_refused(state: &AppState, message: &str, next: String, wait: Duration) -> Response {
    let mut response = code_failed(state, message, next, StatusCode::TOO_MANY_REQUESTS);
    retry_after(&mut response, wait);
    response
}

fn retry_after(response: &mut Response, wait: Duration) {
    if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
}

/// `/login/code`, carrying the sign-in's target on to the page that asks for
/// the code, so that it can be continued to afterwards.
fn code_page_target(next: &str) -> String {
    let query = serde_urlencoded::to_string([("next", next)]).unwrap_or_default();
    format!("/login/code?{query}")
}

/// `POST /logout`: ends the session and clears the cookie.
///
/// Only the session itself may end itself: the request carries the session's
/// CSRF token, like any other change made in the admin area. Without a live
/// session there is nothing to end, and the cookie is cleared all the same.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Form<LogoutForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let clear = || {
        let cookies: [(HeaderName, HeaderValue); 2] = std::array::from_fn(|index| {
            let value = auth::logout_cookies(state.config.secure_cookies())[index].clone();
            // ASCII only, so this cannot fail; an empty value would clear nothing.
            let value =
                HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""));
            (header::SET_COOKIE, value)
        });
        (cookies, see_other("/login")).into_response()
    };
    let live = match auth::session_token(&headers) {
        Some(token) if state.current_session(&token).await.is_some() => Some(token),
        _ => None,
    };
    let Some(token) = live else {
        return clear();
    };
    // The header comes first; a form post that carries the token in its hidden
    // field has no header, and an empty field counts as none.
    let given = csrf_header(&headers).or_else(|| {
        payload
            .ok()
            .map(|payload| payload.0._csrf)
            .filter(|token| !token.is_empty())
    });
    if !state
        .sessions
        .csrf_matches(&token, given.as_deref().unwrap_or_default())
    {
        tracing::warn!("refused a logout request without a valid CSRF token");
        return csrf_refusal();
    }
    if let Err(error) = state.end_session(&token).await {
        tracing::error!(%error, "cannot end the session");
    }
    clear()
}

fn csrf_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn site_name(state: &AppState) -> String {
    state.config.app_name.clone()
}

fn login_failed(state: &AppState, message: &str, next: String, status: StatusCode) -> Response {
    login_response(
        LoginView {
            error: Some(message.to_owned()),
            next,
            app_name: site_name(state),
        },
        status,
    )
}

/// Keeps a `next` target on this site; anything else falls back to the default.
fn safe_target(next: Option<String>) -> String {
    match next {
        Some(target) if is_local_path(&target) => target,
        _ => DEFAULT_TARGET.to_owned(),
    }
}

/// `/some/path` is fine; `//host`, `/\host`, absolute URLs and control
/// characters are not, since they could send the admin to another site.
fn is_local_path(target: &str) -> bool {
    target.starts_with('/')
        && !target.starts_with("//")
        && !target.contains(['\\', ':'])
        && !target.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_page_carries_the_target_along() {
        let target = code_page_target("/admin/forms/abc?saved=1");
        assert_eq!(
            target,
            "/login/code?next=%2Fadmin%2Fforms%2Fabc%3Fsaved%3D1"
        );
        assert_eq!(
            code_page_target("/admin/forms"),
            "/login/code?next=%2Fadmin%2Fforms"
        );
        // `next` still goes through the same sieve when it comes back.
        let back = NextParam {
            next: Some("/admin/forms".to_owned()),
        };
        assert_eq!(safe_target(back.next), "/admin/forms");
    }

    #[test]
    fn only_local_paths_are_followed() {
        assert_eq!(safe_target(Some("/admin/forms".into())), "/admin/forms");
        assert_eq!(safe_target(None), DEFAULT_TARGET);
        assert_eq!(safe_target(Some(String::new())), DEFAULT_TARGET);
        for hostile in [
            "//evil.example.com",
            "/\\evil.example.com",
            "https://evil.example.com",
            "/a\nb",
        ] {
            assert_eq!(
                safe_target(Some(hostile.into())),
                DEFAULT_TARGET,
                "{hostile:?}"
            );
        }
    }
}
