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
        .route("/logout", post(admin::login::logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_same_origin,
        ));

    let public_routes = Router::new()
        .route("/", get(public::root))
        .route("/static/{*path}", get(public::static_asset))
        .route("/f/{form_id}", get(public::standalone))
        .route(
            "/api/submit/{form_id}",
            post(submit::submit)
                .options(submit::preflight)
                .layer(upload_limit),
        );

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
            "/admin/settings/test-email",
            post(admin::settings::test_email),
        )
        .route(
            "/admin/settings/test-telegram",
            post(admin::settings::test_telegram),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    auth_routes
        .merge(public_routes)
        .merge(admin_routes)
        .layer(middleware::from_fn(respond::security_headers))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
                .on_response(
                    DefaultOnResponse::new()
                        .level(Level::INFO)
                        .latency_unit(LatencyUnit::Millis),
                ),
        )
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
        .with_state(state)
}

async fn admin_home() -> Response {
    respond::redirect("/admin/forms", false)
}
