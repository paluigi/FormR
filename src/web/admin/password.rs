//! Asking for the admin's password again, for a change that hands out a
//! secret: an API key, the two-factor QR code.
//!
//! Each attempt is counted under the budget and the lockout of the login: a
//! session left open on a machine should not be worth the password, which is
//! what such a change hands out.

use std::net::IpAddr;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::Response;

use super::settings::{On, held, refused};
use crate::AppState;
use crate::error::AppError;
use crate::web::respond::{Csrf, CurrentSession};

/// Most bytes a password or a code may have here, as at the login.
const MAX_INPUT_CHARS: usize = 300;

const WRONG_PASSWORD: &str = "Wrong password.";

/// Checks the password sent with a request on the settings page, for the
/// change that says it is `what`. `Some` is the page itself, refusing the
/// request with the reason on the card `on`.
pub(super) async fn check(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    ip: IpAddr,
    supplied: &str,
    what: &'static str,
    on: On,
) -> Result<Option<Response>, AppError> {
    if let Err(wait) = password_budget(state, ip) {
        return Ok(Some(held(state, csrf, current, wait, on).await?));
    }
    if !state
        .sessions
        .verify_password_async(within_limit(supplied).to_owned())
        .await
    {
        note_failure(state, ip, what);
        return Ok(Some(
            refused(
                state,
                csrf,
                current,
                StatusCode::UNAUTHORIZED,
                WRONG_PASSWORD,
                on,
            )
            .await?,
        ));
    }
    Ok(None)
}

/// A password or a code too long to be the admin's is taken as empty.
pub(super) fn within_limit(supplied: &str) -> &str {
    if supplied.len() <= MAX_INPUT_CHARS {
        supplied
    } else {
        ""
    }
}

/// The client's budget of password attempts, which it shares with the login.
fn password_budget(state: &AppState, ip: IpAddr) -> Result<(), Duration> {
    state.login_allowed(ip)?;
    state.limiter.locked_for().map_or(Ok(()), Err)
}

/// Counts a failed attempt toward the lockout of the login. `what` says
/// which change was asked for, for the log.
pub(super) fn note_failure(state: &AppState, ip: IpAddr, what: &'static str) {
    if let Some(lock) = state.limiter.note_failure() {
        tracing::error!(
            ip = %ip,
            lock_secs = lock.as_secs(),
            "repeated failed attempts; the login is locked"
        );
    } else {
        tracing::warn!(ip = %ip, what, "wrong password or code");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_input_too_long_to_be_the_admin_is_taken_as_empty() {
        assert_eq!(within_limit("hunter2"), "hunter2");
        assert_eq!(within_limit(""), "");
        let longest = "x".repeat(MAX_INPUT_CHARS);
        assert_eq!(within_limit(&longest), longest.as_str());
        let too_long = format!("{longest}x");
        assert_eq!(within_limit(&too_long), "");
    }
}
