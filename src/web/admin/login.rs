//! Login and logout for the single admin account.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth;
use crate::web::respond::{Html, request_ip, see_other};
use crate::web::views::LoginView;

/// Where a login ends up when no `next` was requested.
const DEFAULT_TARGET: &str = "/admin/forms";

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

/// `GET /login`: the sign-in form.
pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NextParam>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let next = safe_target(query.ok().and_then(|query| query.0.next));
    if auth::session_token(&headers).is_some_and(|token| state.sessions.verify(&token)) {
        return see_other(&next);
    }
    (StatusCode::OK, Html(LoginView { error: None, next })).into_response()
}

/// `POST /login`: checks the credentials and starts a session.
pub async fn login_submit(
    State(state): State<AppState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Form<LoginForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let ip = request_ip(&headers, Some(connect_info.0));
    let next = safe_target(payload.as_ref().ok().and_then(|form| form.next.clone()));
    let (username, password) = match &payload {
        Ok(form) => (form.username.as_str(), form.password.as_str()),
        Err(_) => ("", ""),
    };

    // Credentials are always verified so that a wrong username and a wrong
    // password take the same time, whatever the rate limiter decides.
    let correct = state.sessions.verify_login(username, password);
    if state.login_allowed(ip).is_err() {
        tracing::warn!(ip = %ip, "login attempts exhausted");
        return login_failed(
            "Too many attempts. Wait a minute and try again.",
            next,
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    if !correct {
        tracing::warn!(ip = %ip, "failed admin login");
        return login_failed(
            "Wrong username or password.",
            next,
            StatusCode::UNAUTHORIZED,
        );
    }

    tracing::info!(ip = %ip, "admin signed in");
    let token = state.sessions.issue();
    let cookie = state
        .sessions
        .login_cookie(&token, state.config.secure_cookies());
    ([(header::SET_COOKIE, cookie)], see_other(&next)).into_response()
}

/// `POST /logout`: clears the session.
pub async fn logout(State(state): State<AppState>) -> Response {
    let cookie = auth::logout_cookie(state.config.secure_cookies());
    ([(header::SET_COOKIE, cookie)], see_other("/login")).into_response()
}

fn login_failed(message: &str, next: String, status: StatusCode) -> Response {
    (
        status,
        Html(LoginView {
            error: Some(message.to_owned()),
            next,
        }),
    )
        .into_response()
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
