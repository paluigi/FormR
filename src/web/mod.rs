//! The Axum application: routes, layers and middleware order.

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tower_http::LatencyUnit;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;

use crate::AppState;
use crate::api;
use crate::state::MAX_CONCURRENT_SUBMISSIONS;

pub mod admin;
pub mod builder;
pub mod public;
pub mod respond;
pub mod submit;
pub mod views;

use respond::{require_admin, require_same_origin};

/// Builds the complete application for `state`.
pub fn router(state: AppState) -> Router {
    // The whole request body must fit in memory; bound it to the upload limit.
    let upload_limit = DefaultBodyLimit::max(state.config.max_upload_bytes);

    // Sign-in also gets the same-origin check: it is a cookie-bearing POST.
    let auth_routes = Router::new()
        .route(
            "/login",
            get(admin::login::login_page).post(admin::login::login_submit),
        )
        .route(
            "/login/code",
            get(admin::login::code_page).post(admin::login::code_submit),
        )
        .route("/logout", post(admin::login::logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_same_origin,
        ));

    let public_routes = Router::new()
        .route("/", get(public::root))
        .route("/healthz", get(public::healthz))
        .route("/robots.txt", get(public::robots))
        .route("/static/{*path}", get(public::static_asset))
        .route("/f/{form_id}", get(public::standalone));

    let admin_routes = Router::new()
        .route("/admin", get(admin_home))
        .route(
            "/admin/forms",
            get(admin::forms::list).post(admin::forms::create),
        )
        .route("/admin/forms/new", get(admin::forms::new))
        .route("/admin/forms/field-row", get(admin::forms::field_row))
        .route("/admin/forms/field-extra", get(admin::forms::field_extra))
        .route(
            "/admin/forms/{form_id}",
            get(admin::forms::edit).post(admin::forms::update),
        )
        .route(
            "/admin/forms/{form_id}/delete",
            post(admin::forms::delete).delete(admin::forms::delete),
        )
        .route(
            "/admin/forms/{form_id}/submissions",
            get(admin::submissions::list),
        )
        .route(
            "/admin/forms/{form_id}/submissions/export.xlsx",
            get(admin::submissions::export),
        )
        .route(
            "/admin/submissions/{submission_id}",
            get(admin::submissions::detail),
        )
        .route(
            "/admin/submissions/{submission_id}/delete",
            post(admin::submissions::delete).delete(admin::submissions::delete),
        )
        .route(
            "/admin/settings",
            get(admin::settings::page).post(admin::settings::save),
        )
        .route(
            "/admin/settings/sessions/revoke-all",
            post(admin::settings::revoke_other_sessions),
        )
        .route(
            "/admin/settings/sessions/{session_id}/revoke",
            post(admin::settings::revoke_session),
        )
        .route("/admin/settings/totp/setup", post(admin::twofactor::setup))
        .route(
            "/admin/settings/totp/confirm",
            post(admin::twofactor::confirm),
        )
        .route(
            "/admin/settings/totp/reveal",
            post(admin::twofactor::reveal),
        )
        .route(
            "/admin/settings/totp/disable",
            post(admin::twofactor::disable),
        )
        .route(
            "/admin/settings/totp/cancel",
            post(admin::twofactor::cancel),
        )
        .route("/admin/settings/keys", post(admin::keys::create))
        .route(
            "/admin/settings/keys/{key_id}/revoke",
            post(admin::keys::revoke),
        )
        .route(
            "/admin/settings/test-email",
            post(admin::settings::test_email),
        )
        .route(
            "/admin/settings/test-telegram",
            post(admin::settings::test_telegram),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin))
        // Every state-changing admin request has to come from this origin:
        // the session cookie is `SameSite=Lax`, which another sub-domain of
        // the same site can still make a browser send along.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_same_origin,
        ));

    // Three groups, by how long a request may take and how many may run at
    // once. Public pages and the sign-in have nothing slow to do. The admin
    // area may have: deleting a form removes its files one by one. A
    // submission reads a whole upload before it stores it, so it gets the
    // same time, and a ceiling of its own: so many at once, no more, with
    // the rest waiting their turn until the same time runs out.
    let cut_off = |limit| middleware::from_fn_with_state(limit, respond::time_limit);

    let upload = Router::new()
        .route(
            "/api/submit/{form_id}",
            post(submit::submit).options(submit::preflight),
        )
        .layer(upload_limit)
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(
            MAX_CONCURRENT_SUBMISSIONS,
        ))
        .layer(cut_off(state.long_request_timeout));

    let admin = admin_routes.layer(cut_off(state.long_request_timeout));

    // The JSON API brings its own layers: the key check, and a cut-off.
    let api = api::router(state.clone());

    auth_routes
        .merge(public_routes)
        .layer(cut_off(state.request_timeout))
        .merge(admin)
        .merge(upload)
        .merge(api)
        // Innermost first: a panicking handler is turned into a plain 500,
        // which the trace layer can then log like any other response. The
        // hardening headers wrap all of it, so that even a 500 or an unknown
        // path carries them.
        .layer(CatchPanicLayer::custom(|_| {
            tracing::error!("request handler panicked");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; charset=utf-8",
                )],
                "Something went wrong on the server; the details are in the logs.",
            )
                .into_response()
        }))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
                .on_response(
                    DefaultOnResponse::new()
                        .level(Level::INFO)
                        .latency_unit(LatencyUnit::Millis),
                ),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            respond::security_headers,
        ))
        .with_state(state)
}

async fn admin_home() -> Response {
    respond::redirect("/admin/forms", false)
}
