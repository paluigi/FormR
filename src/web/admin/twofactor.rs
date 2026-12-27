//! Two-factor authentication on the settings page: starting a set-up with a
//! QR code, confirming it with a code, giving a set-up up, showing the code
//! again, and turning it all off.
//!
//! Each change asks for the password again, under the budget and the lockout
//! of the login: a session left open on a machine should not be worth the
//! password, which is what "show the QR code again" would hand out. The
//! asking itself is [`super::password`]'s.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{ConnectInfo, Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::password::{self, note_failure, within_limit};
use super::settings::{Cards, On, client_ip, held, refused, settings_view};
use crate::error::AppError;
use crate::repository;
use crate::state::{AppState, SecondFactor};
use crate::totp::{self, TwoFactor};
use crate::web::respond::{Csrf, CurrentSession, Html, redirect};
use crate::web::views::{Flash, TwoFactorCard};

const WRONG_CODE: &str =
    "Wrong code. Codes change every 30 seconds, so try the one the app shows now.";

#[derive(Deserialize)]
pub struct PasswordForm {
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
pub struct DisableForm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

/// `POST /admin/settings/totp/setup`: takes the password and starts a set-up.
/// The page that follows shows the QR code and asks for a code to confirm.
pub async fn setup(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    // On already, or waiting to be confirmed: there is nothing to start over.
    if repository::get_two_factor(&state.db).await? != TwoFactor::Off {
        return Ok(redirect("/admin/settings", false));
    }
    if let Some(response) = password::check(
        &state,
        &csrf,
        &current,
        ip,
        &form.password,
        "a two-factor set-up",
        On::TwoFactor,
    )
    .await?
    {
        return Ok(response);
    }

    let secret = totp::base32_encode(&totp::generate_secret());
    repository::set_two_factor_pending(&state.db, &secret).await?;
    tracing::info!(session = %current.0, ip = %ip, "a two-factor set-up was started");
    Ok(redirect("/admin/settings", false))
}

/// `POST /admin/settings/totp/confirm`: takes the code the app shows for the
/// QR code that was scanned, and switches two-factor authentication on. The
/// answer shows the backup codes, which are never shown again.
pub async fn confirm(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    let TwoFactor::Pending { secret } = repository::get_two_factor(&state.db).await? else {
        return Ok(redirect("/admin/settings", false));
    };
    if let Err(wait) = code_budget(&state, ip) {
        return held(&state, &csrf, &current, wait, On::TwoFactor).await;
    }
    let Some(step) = totp::matching_step(&secret, within_limit(&form.code), totp::now()) else {
        note_failure(&state, ip, "a two-factor set-up");
        return refused(
            &state,
            &csrf,
            &current,
            StatusCode::UNAUTHORIZED,
            WRONG_CODE,
            On::TwoFactor,
        )
        .await;
    };
    state.limiter.note_success();

    let backup = totp::generate_backup_codes();
    let hashes: Vec<String> = backup.iter().map(|code| totp::backup_hash(code)).collect();
    repository::enable_two_factor(&state.db, &secret, &hashes).await?;
    repository::set_totp_last_step(&state.db, step).await?;
    // This session is through. Every other is asked for a code the next time
    // it is used: none was opened with more than the password.
    repository::verify_session(&state.db, &current.0).await?;
    let demoted = repository::unverify_other_sessions(&state.db, &current.0).await?;
    tracing::info!(session = %current.0, ip = %ip, demoted, "two-factor authentication was switched on");

    // The backup codes go in the message at the top of the page: on the card,
    // far down, they were easy to miss.
    let cards = Cards::as_stored(&state).await?;
    let flash = Flash::success("Two-factor authentication is on.").with_codes(backup);
    Ok(Html(settings_view(&state, &csrf, &current, Some(flash), cards).await?).into_response())
}

/// `POST /admin/settings/totp/reveal`: takes the password and shows the QR
/// code and the secret again, for a new phone.
pub async fn reveal(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    let TwoFactor::On { secret, .. } = repository::get_two_factor(&state.db).await? else {
        return Ok(redirect("/admin/settings", false));
    };
    if let Some(response) = password::check(
        &state,
        &csrf,
        &current,
        ip,
        &form.password,
        "showing the two-factor QR code",
        On::TwoFactor,
    )
    .await?
    {
        return Ok(response);
    }
    tracing::info!(session = %current.0, ip = %ip, "the two-factor QR code was shown again");

    let card = revealed(
        &state,
        TwoFactorCard {
            enabled: true,
            ..TwoFactorCard::blank()
        },
        &secret,
    )?;
    let cards = Cards {
        two_factor: card,
        ..Cards::as_stored(&state).await?
    };
    Ok(Html(settings_view(&state, &csrf, &current, None, cards).await?).into_response())
}

/// `POST /admin/settings/totp/disable`: takes the password and a code, the
/// app's or a backup code, and switches two-factor authentication off.
pub async fn disable(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<DisableForm>,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    if !matches!(
        repository::get_two_factor(&state.db).await?,
        TwoFactor::On { .. }
    ) {
        return Ok(redirect("/admin/settings", false));
    }
    // The code's budget is spent before the password is asked, so that a code
    // cannot be tried more often than the login allows, whoever's password
    // is sent along.
    if let Err(wait) = code_budget(&state, ip) {
        return held(&state, &csrf, &current, wait, On::TwoFactor).await;
    }
    if let Some(response) = password::check(
        &state,
        &csrf,
        &current,
        ip,
        &form.password,
        "turning two-factor authentication off",
        On::TwoFactor,
    )
    .await?
    {
        return Ok(response);
    }
    if state.check_second_factor(within_limit(&form.code)).await? == SecondFactor::Wrong {
        note_failure(&state, ip, "turning two-factor authentication off");
        return refused(
            &state,
            &csrf,
            &current,
            StatusCode::UNAUTHORIZED,
            WRONG_CODE,
            On::TwoFactor,
        )
        .await;
    }

    repository::clear_two_factor(&state.db).await?;
    // The sessions that were asked for a code owe nothing any more.
    repository::verify_all_sessions(&state.db).await?;
    tracing::info!(session = %current.0, ip = %ip, "two-factor authentication was switched off");
    Ok(redirect("/admin/settings?twofactor-off=1", false))
}

/// `POST /admin/settings/totp/cancel`: forgets a set-up that was started and
/// not confirmed. No password is asked: a secret that was never confirmed is
/// not in use, so giving it up gives nothing up.
pub async fn cancel(
    State(state): State<AppState>,
    _csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let ip = client_ip(&state, &connect_info, &headers);
    // On, or off already: there is no set-up to give up.
    if !matches!(
        repository::get_two_factor(&state.db).await?,
        TwoFactor::Pending { .. }
    ) {
        return Ok(redirect("/admin/settings", false));
    }
    repository::clear_two_factor(&state.db).await?;
    tracing::info!(session = %current.0, ip = %ip, "a two-factor set-up was given up");
    Ok(redirect("/admin/settings", false))
}

/// The card as a plain visit to the page shows it: whatever the database has.
/// A set-up that waits to be confirmed keeps its QR code on the page, since
/// nothing else can confirm it.
pub(super) async fn card(state: &AppState) -> Result<TwoFactorCard, AppError> {
    let card = TwoFactorCard::blank();
    match repository::get_two_factor(&state.db).await? {
        TwoFactor::Off => Ok(card),
        TwoFactor::Pending { secret } => revealed(state, card, &secret),
        TwoFactor::On { .. } => Ok(TwoFactorCard {
            enabled: true,
            ..card
        }),
    }
}

/// `card` with the QR code and the secret on it. The picture is drawn here,
/// from the secret, so that no other server is ever told the secret.
fn revealed(
    state: &AppState,
    card: TwoFactorCard,
    secret: &str,
) -> Result<TwoFactorCard, AppError> {
    let uri = totp::uri(&state.config.app_name, &state.config.admin_username, secret);
    let qr = totp::qr_data_url(&uri).map_err(|error| AppError::Internal(error.into()))?;
    Ok(card.revealing(qr, secret))
}

/// The client's budget of code attempts, under the same lockout.
fn code_budget(state: &AppState, ip: IpAddr) -> Result<(), Duration> {
    state.code_allowed(ip)?;
    state.limiter.locked_for().map_or(Ok(()), Err)
}
