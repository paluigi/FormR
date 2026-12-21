//! Global settings: allowed origins and the state of each optional service.

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use url::Url;

use crate::error::AppError;
use crate::notify::Target;
use crate::repository;
use crate::state::AppState;
use crate::util::{looks_like_email, split_list};
use crate::web::respond::{Html, Notice, is_htmx, redirect};
use crate::web::views::{
    AdminContext, Flash, ServiceCard, SettingsView, TestForm, TestResult, TestResultView,
};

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
    notice: Notice,
) -> Result<Html<SettingsView<'static>>, AppError> {
    Ok(Html(settings_view(&state, notice.0, None).await?))
}

/// `POST /admin/settings`: saves the allowed origins.
pub async fn save(
    State(state): State<AppState>,
    Form(form): Form<SettingsForm>,
) -> Result<Response, AppError> {
    let origins = split_list(&form.allowed_origins);
    if let Some(bad) = origins.iter().find(|origin| !is_valid_origin(origin)) {
        let message = format!(
            "\"{bad}\" is not an origin. Use the form https://www.example.com, without a path."
        );
        let view = settings_view(&state, Some(Flash::error(message)), None).await?;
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

/// `POST /admin/settings/test-email`
pub async fn test_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TestRequest>,
) -> Result<Response, AppError> {
    let to = form.to.trim().to_owned();
    let status = if looks_like_email(&to) {
        state.notifier.deliver_test(Target::Email, &to).await
    } else {
        format!("failed: \"{to}\" is not an email address")
    };
    test_response(&state, &headers, SMTP, status).await
}

/// `POST /admin/settings/test-telegram`
pub async fn test_telegram(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TestRequest>,
) -> Result<Response, AppError> {
    let to = form.to.trim().to_owned();
    let status = if to.parse::<i64>().is_ok() {
        state.notifier.deliver_test(Target::Telegram, &to).await
    } else {
        format!("failed: \"{to}\" is not a chat ID (expected a number)")
    };
    test_response(&state, &headers, TELEGRAM, status).await
}

/// htmx gets the outcome as a small fragment; a plain form post re-renders the
/// whole settings page with the outcome under the service it belongs to.
async fn test_response(
    state: &AppState,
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
    Ok(Html(settings_view(state, None, Some(result)).await?).into_response())
}

async fn settings_view(
    state: &AppState,
    flash: Option<Flash>,
    test_result: Option<TestResult>,
) -> Result<SettingsView<'static>, AppError> {
    let allowed_origins = repository::get_setting(&state.db, repository::ALLOWED_ORIGINS_KEY)
        .await?
        .unwrap_or_default();
    Ok(SettingsView {
        ctx: AdminContext {
            active: "settings",
            flash,
        },
        allowed_origins,
        app_origin: state.config.app_url.origin().ascii_serialization(),
        services: service_cards(state),
        test_result,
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
/// that browsers send from sandboxed frames and local files.
fn is_valid_origin(origin: &str) -> bool {
    origin == "null"
        || Url::parse(origin).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
        })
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
        ] {
            assert!(!is_valid_origin(invalid), "{invalid} should be rejected");
        }
    }
}
