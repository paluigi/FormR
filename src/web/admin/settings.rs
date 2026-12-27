//! Global settings: allowed origins, the state of each optional service, and
//! the live logins. Two-factor authentication and API keys have modules of
//! their own, [`super::twofactor`] and [`super::keys`], which render through
//! the same page.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{ConnectInfo, Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::FormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use url::Url;

use super::{keys, twofactor};
use crate::error::AppError;
use crate::notify::Target;
use crate::repository;
use crate::state::AppState;
use crate::util::{has_invisible, looks_like_email, split_list};
use crate::web::respond::{Csrf, CurrentSession, Html, Notice, is_htmx, redirect, request_ip};
use crate::web::views::{
    AdminContext, Flash, KeyDraft, KeysCard, ServiceCard, SessionRow, SettingsView, TestForm,
    TestResult, TestResultView, TwoFactorCard,
};

/// Most seconds a client is told to wait: a budget refills within a minute.
const TOO_MANY: &str = "Too many attempts. Wait a minute and try again.";

/// A card of the settings page that a request can be refused on. For the
/// keys card, with what was typed, which the form then shows again.
#[derive(Debug, Clone)]
pub(super) enum On {
    TwoFactor,
    Keys(KeyDraft),
}

/// What one visit of the settings page shows beyond what is stored: the
/// outcome of a test message, and the two cards that change with a request.
#[derive(Default)]
pub(super) struct Cards {
    pub test_result: Option<TestResult>,
    pub two_factor: TwoFactorCard,
    pub keys: KeysCard,
}

impl Cards {
    /// The cards as the database has them, with nothing refused and no test
    /// message sent.
    pub(super) async fn as_stored(state: &AppState) -> Result<Self, AppError> {
        Ok(Self {
            test_result: None,
            two_factor: twofactor::card(state).await?,
            keys: keys::card(state).await?,
        })
    }
}

impl On {
    /// Writes on the card why the request on it was refused.
    fn refused(self, cards: &mut Cards, message: &str) {
        match self {
            On::TwoFactor => cards.two_factor.error = Some(message.to_owned()),
            On::Keys(draft) => {
                cards.keys.error = Some(message.to_owned());
                cards.keys.draft = draft;
            }
        }
    }
}

/// The settings page with `message` on a card, saying why the last request
/// on it was refused.
pub(super) async fn refused(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    status: StatusCode,
    message: &str,
    on: On,
) -> Result<Response, AppError> {
    let mut cards = Cards::as_stored(state).await?;
    on.refused(&mut cards, message);
    Ok((
        status,
        Html(settings_view(state, csrf, current, None, cards).await?),
    )
        .into_response())
}

/// The settings page telling the client to come back in `wait`.
pub(super) async fn held(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    wait: Duration,
    on: On,
) -> Result<Response, AppError> {
    let mut response = refused(
        state,
        csrf,
        current,
        StatusCode::TOO_MANY_REQUESTS,
        TOO_MANY,
        on,
    )
    .await?;
    if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    Ok(response)
}

/// Best client IP for a request on the settings page, as far as the app can
/// tell.
pub(super) fn client_ip(
    state: &AppState,
    connect_info: &ConnectInfo<SocketAddr>,
    headers: &HeaderMap,
) -> IpAddr {
    request_ip(headers, Some(connect_info.0), &state.config.trusted_proxies)
}

/// Service ids, also used as HTML ids on the page.
const S3: &str = "s3";
const SMTP: &str = "smtp";
const TELEGRAM: &str = "telegram";

#[derive(Deserialize, Default)]
pub struct SettingsForm {
    #[serde(default)]
    allowed_origins: String,
}

#[derive(Deserialize, Default)]
pub struct TestRequest {
    #[serde(default)]
    to: String,
}

/// `GET /admin/settings`
pub async fn page(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    notice: Notice,
) -> Result<Html<SettingsView<'static>>, AppError> {
    Ok(Html(
        settings_view(
            &state,
            &csrf,
            &current,
            notice.0,
            Cards::as_stored(&state).await?,
        )
        .await?,
    ))
}

/// `POST /admin/settings`: saves the allowed origins.
pub async fn save(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    Form(form): Form<SettingsForm>,
) -> Result<Response, AppError> {
    let origins = split_list(&form.allowed_origins);
    if let Some(bad) = origins.iter().find(|origin| !is_valid_origin(origin)) {
        let message = format!(
            "\"{bad}\" is not an origin. Use the form https://www.example.com, without a path."
        );
        let cards = Cards::as_stored(&state).await?;
        let view =
            settings_view(&state, &csrf, &current, Some(Flash::error(message)), cards).await?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Html(view)).into_response());
    }

    repository::set_setting(
        &state.db,
        repository::ALLOWED_ORIGINS_KEY,
        &origins.join("\n"),
    )
    .await?;
    Ok(redirect("/admin/settings?saved=1", false))
}

/// `POST /admin/settings/sessions/{id}/revoke`: ends one login. It may be the
/// current one, in which case the next request leads to the login page.
pub async fn revoke_session(
    State(state): State<AppState>,
    _csrf: Csrf,
    current: CurrentSession,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    repository::delete_session(&state.db, &id).await?;
    tracing::info!(session = %id, own = id == current.0, "a session was ended by the admin");
    Ok(redirect("/admin/settings?revoked=1", false))
}

/// `POST /admin/settings/sessions/revoke-all`: ends every login but this one.
pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    _csrf: Csrf,
    current: CurrentSession,
) -> Result<Response, AppError> {
    let ended = repository::delete_sessions_except(&state.db, &current.0).await?;
    tracing::info!(ended, "every other session was ended by the admin");
    Ok(redirect("/admin/settings?signed-out=1", false))
}

/// The live logins, the one viewing the page marked as such.
async fn session_rows(
    state: &AppState,
    current: &CurrentSession,
) -> Result<Vec<SessionRow>, AppError> {
    Ok(repository::list_sessions(
        &state.db,
        &crate::util::now(),
        &crate::util::now_minus(crate::auth::IDLE_TTL),
    )
    .await?
    .into_iter()
    .map(|session| SessionRow {
        started: moment(&session.created_at),
        last_seen: moment(&session.last_seen_at),
        browser: browser(session.user_agent.as_deref()),
        current: session.id == current.0,
        verified: session.totp_verified,
        id: session.id,
        ip: session.ip.unwrap_or_default(),
        user_agent: session.user_agent,
    })
    .collect())
}

/// A timestamp as people read it, e.g. `26 Dec 2026, 10:11 UTC`; the stored
/// text itself if it cannot be read.
pub(super) fn moment(timestamp: &str) -> String {
    const SHOWN: &[FormatItem<'static>] =
        format_description!("[day] [month repr:short] [year], [hour]:[minute] UTC");
    let Ok(time) = OffsetDateTime::parse(timestamp, &Rfc3339) else {
        return timestamp.to_owned();
    };
    time.to_utc()
        .format(SHOWN)
        .unwrap_or_else(|_| timestamp.to_owned())
}

/// What a browser called itself, in a word or two.
fn browser(user_agent: Option<&str>) -> String {
    let Some(agent) = user_agent else {
        return "Unknown".to_owned();
    };
    let name = if agent.contains("Firefox") {
        "Firefox"
    } else if agent.contains("Edg/") {
        "Edge"
    } else if agent.contains("OPR/") {
        "Opera"
    } else if agent.contains("Chrome") {
        "Chrome"
    } else if agent.contains("Safari") {
        "Safari"
    } else if agent.contains("curl") {
        "curl"
    } else if agent.contains("Wget") {
        "Wget"
    } else {
        "Other"
    };
    name.to_owned()
}

/// `POST /admin/settings/test-email`
pub async fn test_email(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<TestRequest>,
) -> Result<Response, AppError> {
    if let Some(response) =
        test_budget(&state, &csrf, &current, &connect_info, &headers, SMTP).await?
    {
        return Ok(response);
    }
    let status = match test_target(&form.to, "an email address", looks_like_email) {
        Ok(to) => state.notifier.deliver_test(Target::Email, &to).await,
        Err(status) => status,
    };
    test_response(&state, &csrf, &current, &headers, SMTP, status).await
}

/// `POST /admin/settings/test-telegram`
pub async fn test_telegram(
    State(state): State<AppState>,
    csrf: Csrf,
    current: CurrentSession,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<TestRequest>,
) -> Result<Response, AppError> {
    if let Some(response) =
        test_budget(&state, &csrf, &current, &connect_info, &headers, TELEGRAM).await?
    {
        return Ok(response);
    }
    let is_chat_id = |to: &str| to.parse::<i64>().is_ok();
    let status = match test_target(&form.to, "a chat ID (expected a number)", is_chat_id) {
        Ok(to) => state.notifier.deliver_test(Target::Telegram, &to).await,
        Err(status) => status,
    };
    test_response(&state, &csrf, &current, &headers, TELEGRAM, status).await
}

/// Most characters an address or a chat ID may have; a longer one is not
/// echoed back, whatever it says.
const MAX_ADDRESS_CHARS: usize = 254;

/// Where to send a test message, or the status explaining why there is none.
/// `kind` names the target with its article, as the sentence needs it.
fn test_target(to: &str, kind: &str, valid: impl Fn(&str) -> bool) -> Result<String, String> {
    let to = to.trim();
    if to.chars().count() > MAX_ADDRESS_CHARS {
        Err(format!(
            "failed: that is longer than {MAX_ADDRESS_CHARS} characters, so it cannot be {kind}"
        ))
    } else if valid(to) {
        Ok(to.to_owned())
    } else {
        Err(format!("failed: \"{to}\" is not {kind}"))
    }
}

/// Spends one of the client's test messages; `Some` is the refusal to send
/// once the budget is used up, so that these forms cannot flood a mailbox.
async fn test_budget(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    connect_info: &ConnectInfo<SocketAddr>,
    headers: &HeaderMap,
    service: &'static str,
) -> Result<Option<Response>, AppError> {
    let ip = request_ip(headers, Some(connect_info.0), &state.config.trusted_proxies);
    let Err(wait) = state.test_allowed(ip) else {
        return Ok(None);
    };
    tracing::warn!(ip = %ip, "test messages are rate-limited for this client");
    let status = "Too many test messages. Wait a minute before trying again.".to_owned();
    let mut response = test_response(state, csrf, current, headers, service, status).await?;
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    Ok(Some(response))
}

/// htmx gets the outcome as a small fragment; a plain form post re-renders the
/// whole settings page with the outcome under the service it belongs to.
async fn test_response(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    headers: &HeaderMap,
    service: &'static str,
    status: String,
) -> Result<Response, AppError> {
    let result = TestResult::new(service, status);
    if is_htmx(headers) {
        return Ok(Html(TestResultView {
            class: result.class(),
            message: result.message(),
        })
        .into_response());
    }
    let cards = Cards {
        test_result: Some(result),
        ..Cards::as_stored(state).await?
    };
    Ok(Html(settings_view(state, csrf, current, None, cards).await?).into_response())
}

/// The settings page, given what the visit carries: a flash and the cards as
/// this request leaves them.
pub(super) async fn settings_view(
    state: &AppState,
    csrf: &Csrf,
    current: &CurrentSession,
    flash: Option<Flash>,
    cards: Cards,
) -> Result<SettingsView<'static>, AppError> {
    let allowed_origins = repository::get_setting(&state.db, repository::ALLOWED_ORIGINS_KEY)
        .await?
        .unwrap_or_default();
    Ok(SettingsView {
        ctx: AdminContext::new("settings", flash, state, csrf),
        allowed_origins,
        app_origin: state.config.app_url.origin().ascii_serialization(),
        two_factor: cards.two_factor,
        keys: cards.keys,
        api_base: format!("{}/api/v1", state.config.base_url()),
        sessions: session_rows(state, current).await?,
        services: service_cards(state),
        test_result: cards.test_result,
    })
}

/// The three optional services as the settings page lists them.
fn service_cards(state: &AppState) -> Vec<ServiceCard> {
    let services = &state.services;
    let badge = |configured: bool| {
        if configured {
            ("Configured", "ok")
        } else {
            ("Not configured", "err")
        }
    };

    let (s3_state, s3_badge) = badge(services.s3.configured);
    let (smtp_state, smtp_badge) = badge(services.smtp.configured);
    let (telegram_state, telegram_badge) = badge(services.telegram.configured);

    vec![
        ServiceCard {
            id: S3,
            name: "File storage (S3 / RustFS)",
            configured: services.s3.configured,
            state: s3_state,
            badge: s3_badge,
            detail: services.s3.detail.clone(),
            test: None,
        },
        ServiceCard {
            id: SMTP,
            name: "Email (SMTP)",
            configured: services.smtp.configured,
            state: smtp_state,
            badge: smtp_badge,
            detail: services.smtp.detail.clone(),
            test: services.smtp.configured.then_some(TestForm {
                action: "/admin/settings/test-email",
                input_name: "to",
                input_type: "email",
                placeholder: "you@example.com",
                button_label: "Send test email",
            }),
        },
        ServiceCard {
            id: TELEGRAM,
            name: "Telegram",
            configured: services.telegram.configured,
            state: telegram_state,
            badge: telegram_badge,
            detail: services.telegram.detail.clone(),
            test: services.telegram.configured.then_some(TestForm {
                action: "/admin/settings/test-telegram",
                input_name: "to",
                input_type: "text",
                placeholder: "Chat ID, e.g. 123456789",
                button_label: "Send test message",
            }),
        },
    ]
}

/// `https://site.example.com`, with or without a port, or the literal `null`
/// that browsers send from sandboxed frames and local files. Nothing invisible
/// may ride along: the URL parser drops some control characters on the way,
/// and what is stored would not be what was checked.
pub fn is_valid_origin(origin: &str) -> bool {
    origin == "null"
        || (!has_invisible(origin, false)
            && Url::parse(origin).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
            }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_must_be_bare_http_origins() {
        for valid in [
            "https://www.example.com",
            "http://localhost:3000",
            "https://site.example.com:8443",
            "null",
        ] {
            assert!(is_valid_origin(valid), "{valid} should be accepted");
        }
        for invalid in [
            "example.com",
            "https://www.example.com/contact",
            "https://user@www.example.com",
            "ftp://example.com",
            "https://example.com?x=1",
            "",
            // The URL parser would drop these and see a clean origin.
            "https://exa\tmple.com",
            "https://example.com\n",
            "https://example.com/\u{202E}",
        ] {
            assert!(!is_valid_origin(invalid), "{invalid:?} should be rejected");
        }
    }

    #[test]
    fn sessions_are_shown_by_browser_and_time() {
        assert_eq!(
            browser(Some("Mozilla/5.0 (X11; Linux) Firefox/128.0")),
            "Firefox"
        );
        assert_eq!(
            browser(Some(
                "Mozilla/5.0 (Windows) Chrome/126.0 Safari/537.36 Edg/126.0"
            )),
            "Edge"
        );
        assert_eq!(
            browser(Some("Mozilla/5.0 (Macintosh) Chrome/126.0 Safari/537.36")),
            "Chrome"
        );
        assert_eq!(
            browser(Some("Mozilla/5.0 (iPhone) Version/17.0 Safari/604.1")),
            "Safari"
        );
        assert_eq!(browser(Some("curl/8.5.0")), "curl");
        assert_eq!(browser(Some("something never seen")), "Other");
        assert_eq!(browser(None), "Unknown");

        assert_eq!(moment("2026-12-26T10:11:12Z"), "26 Dec 2026, 10:11 UTC");
        assert_eq!(moment("not a time"), "not a time");
        // A moment written with its own offset is read as the same moment.
        assert_eq!(
            moment("2026-12-26T12:11:12+02:00"),
            "26 Dec 2026, 10:11 UTC"
        );
    }
}
