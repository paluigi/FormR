//! Public pages: static assets and the standalone form page.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::AppState;
use crate::embed;
use crate::error::AppError;
use crate::repository;
use crate::web::respond::{csp_with_inline_script, html_page, render};
use crate::web::views::StandaloneView;

/// `GET /healthz`: whether the server is up and can reach its database.
///
/// Public and unauthenticated, for the container's health check; it tells
/// nothing beyond that two-letter answer.
pub async fn healthz(State(state): State<AppState>) -> Response {
    let reachable = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .is_ok();
    let (status, body) = if reachable {
        (StatusCode::OK, "ok")
    } else {
        tracing::error!("the database cannot be reached");
        (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
    };
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

/// Assets compiled into the binary, keyed by their path under `/static/`.
/// Third-party files live under `vendor/` and never change between releases
/// of the app, so they may be cached for longer.
const ASSETS: [(&str, &[u8], &str); 4] = [
    (
        "vendor/pico.min.css",
        include_bytes!("../../static/vendor/pico.min.css"),
        "text/css; charset=utf-8",
    ),
    (
        "vendor/htmx.min.js",
        include_bytes!("../../static/vendor/htmx.min.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "app.css",
        include_bytes!("../../static/app.css"),
        "text/css; charset=utf-8",
    ),
    (
        "app.js",
        include_bytes!("../../static/app.js"),
        "text/javascript; charset=utf-8",
    ),
];

/// Sends the root to the form list, which in turn asks for a login.
pub async fn root() -> Response {
    Redirect::temporary("/admin/forms").into_response()
}

/// Keeps search engines out of the admin area, the login page and the API,
/// which is for programs.
pub async fn robots() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        "User-agent: *\nDisallow: /admin\nDisallow: /login\nDisallow: /api/\n",
    )
        .into_response()
}

/// Serves one of the embedded assets.
pub async fn static_asset(Path(path): Path<String>) -> Response {
    let Some((_, body, content_type)) = ASSETS.iter().find(|(name, _, _)| *name == path) else {
        return AppError::NotFound.into_response();
    };

    let mut response = Response::new(Body::from(*body));
    let cache = if path.starts_with("vendor/") {
        HeaderValue::from_static("public, max-age=604800")
    } else {
        HeaderValue::from_static("no-cache")
    };
    let content_type = HeaderValue::from_static(content_type);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::CACHE_CONTROL, cache);
    response
}

/// Standalone page for a form that is shared by link.
pub async fn standalone(
    State(state): State<AppState>,
    Path(form_id): Path<String>,
) -> Result<Response, AppError> {
    let form = repository::get_form(&state.db, &form_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let markup = embed::form_markup(&form, state.config.base_url(), state.storage.is_some())?;
    let script = embed::script(&form.id)?;
    let body = render(&StandaloneView {
        form_name: form.name,
        markup,
        script: script.clone(),
        app_name: state.config.app_name.clone(),
    })?;
    Ok(html_page(body, &csp_with_inline_script(&script)))
}
