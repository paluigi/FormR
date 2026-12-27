//! The JSON API, version 1: what the admin pages do with forms, their
//! submissions and the allowed origins, for programs and AI agents.
//!
//! Every request carries an API key as `Authorization: Bearer <key>`. Cookies
//! are never looked at here, and a key never opens the admin pages. The
//! OpenAPI document that describes the API is written by the annotations that
//! register its routes, so the two cannot drift: see [`docs`].

pub mod docs;
pub mod dto;
pub mod forms;
pub mod origins;
pub mod services;
pub mod submissions;

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use tower_http::catch_panic::CatchPanicLayer;
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouterExt};
use utoipa_axum::routes;

use crate::AppState;
use crate::auth;
use crate::error::AppError;
use crate::web::respond::{peer_of, request_ip};

/// Where the API lives, under the app's own origin.
pub const BASE: &str = "/api/v1";

/// Largest request body accepted by the JSON API (2 MiB).
const MAX_API_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Builds the API: its routes behind the key check, and the documents that
/// describe them, which need no key.
pub fn router(state: AppState) -> Router<AppState> {
    // `layer`, not `route_layer`: the answer to an unknown path is given
    // only to a key too.
    let (routes, document) = routes()
        .fallback(unknown_route)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ))
        .layer(middleware::from_fn_with_state(
            state.request_timeout,
            api_time_limit,
        ))
        .layer(CatchPanicLayer::custom(|_| {
            tracing::error!("API request handler panicked");
            ApiError::simple(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Something went wrong on the server; the details are in the logs.",
            )
            .into_response()
        }))
        .split_for_parts();
    let document = docs::finish(
        document,
        state.config.base_url(),
        state.config.api_rate_limit_per_minute,
    );
    routes.merge(docs::serve(document))
}

/// Cuts an API request off after `limit` and answers in the API's JSON error
/// shape rather than plain text.
async fn api_time_limit(State(limit): State<Duration>, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(%method, %path, secs = limit.as_secs(), "an API request took too long and was cut off");
            ApiError::timed_out().into_response()
        }
    }
}

/// The API's routes, each carrying the description of itself. The routes of
/// one path are made together, and answer together a method the path does
/// not take. A `routes!` of its own per path, always: one made of several
/// paths would serve every handler on every one of them.
fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::<AppState>::with_openapi(docs::base())
        .routes(routes!(services::get).map(only("GET")))
        .routes(routes!(origins::list, origins::replace, origins::add).map(only("GET, PUT, POST")))
        .routes(routes!(origins::change, origins::delete).map(only("PUT, DELETE")))
        .routes(routes!(forms::list, forms::create).map(only("GET, POST")))
        .routes(
            routes!(forms::get, forms::replace, forms::patch, forms::delete)
                .map(only("GET, PUT, PATCH, DELETE")),
        )
        .routes(routes!(submissions::list).map(only("GET")))
        .routes(routes!(submissions::get, submissions::delete).map(only("GET, DELETE")))
}

/// The path's route, set to answer any other method in the API's own shape,
/// naming the ones it does take, as a `405` has to.
fn only(
    methods: &'static str,
) -> impl FnOnce(MethodRouter<AppState, Infallible>) -> MethodRouter<AppState, Infallible> {
    move |router| router.fallback(move || async move { method_not_allowed(methods) })
}

/// The answer to a method a path does not take. It sits inside the key
/// check, like every route: what paths there are is told only to a key.
fn method_not_allowed(methods: &'static str) -> Response {
    ApiError::simple(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        format!("This path takes {methods}, and not the method that was sent."),
    )
    .with_allow(methods)
    .into_response()
}

/// Why an API request was refused. Whatever goes wrong, the answer is in the
/// one shape of the API, [`dto::ErrorBody`], with a name a program can go by.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    /// What was wrong in detail.
    errors: Vec<String>,
    /// How long the client should wait before trying again.
    retry_after: Option<Duration>,
    /// The methods the path takes, when the one sent is not among them.
    allow: Option<&'static str>,
}

impl ApiError {
    /// The request could not be read: JSON that does not parse, a key the API
    /// does not know, a query parameter that is not a number.
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::detailed(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "The request could not be read.",
            detail,
        )
    }

    /// No API key came with the request.
    pub fn unauthorized() -> Self {
        Self::simple(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Send an API key as `Authorization: Bearer <key>`. Keys are made on the Settings page.",
        )
    }

    /// A key came, but none is stored that matches it.
    pub fn invalid_key() -> Self {
        Self::simple(
            StatusCode::UNAUTHORIZED,
            "invalid_key",
            "The API key is not recognised: it was mistyped, or it was revoked.",
        )
    }

    /// A read-only key tried to change something.
    pub fn read_only() -> Self {
        Self::simple(
            StatusCode::FORBIDDEN,
            "read_only_key",
            "This API key is read-only: it can read, but not change anything.",
        )
    }

    /// Nothing with that id, name or origin.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::simple(StatusCode::NOT_FOUND, "not_found", message)
    }

    /// It is already there.
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::simple(StatusCode::CONFLICT, "already_exists", message)
    }

    /// What was sent is whole, but not acceptable; `errors` says everything
    /// wrong with it, as the admin pages would.
    pub fn validation(message: impl Into<String>, errors: Vec<String>) -> Self {
        Self {
            errors,
            ..Self::simple(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                message,
            )
        }
    }

    /// More requests than the key, or the address, may make in a minute.
    pub fn rate_limited(wait: Duration) -> Self {
        Self::simple(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests in the last minute. Wait and try again.",
        )
        .with_details(vec![format!(
            "Try again in {} seconds.",
            wait.as_secs().max(1)
        )])
        .waiting(wait)
    }

    /// The request took longer than it is given.
    pub fn timed_out() -> Self {
        Self::simple(
            StatusCode::REQUEST_TIMEOUT,
            "timeout",
            "The request took too long and was set aside. Try again.",
        )
    }

    /// The body is larger than the API reads.
    pub fn too_large() -> Self {
        Self::simple(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "The request body is too large.",
        )
    }

    /// The server failed. The cause goes to the log, never to the client.
    pub fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "API request failed");
        Self::simple(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Something went wrong on the server; the details are in the logs.",
        )
    }

    fn simple(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            errors: Vec::new(),
            retry_after: None,
            allow: None,
        }
    }

    fn detailed(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            errors: vec![detail.into()],
            ..Self::simple(status, code, message)
        }
    }

    fn with_details(mut self, errors: Vec<String>) -> Self {
        self.errors = errors;
        self
    }

    fn waiting(mut self, wait: Duration) -> Self {
        self.retry_after = Some(wait);
        self
    }

    /// With an `Allow` header naming the methods the path takes.
    fn with_allow(mut self, methods: &'static str) -> Self {
        self.allow = Some(methods);
        self
    }

    /// The JSON body of the answer.
    fn body(&self) -> dto::ErrorBody {
        dto::ErrorBody {
            error: self.code.to_owned(),
            message: self.message.clone(),
            errors: self.errors.clone(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.body())).into_response();
        let headers = response.headers_mut();
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"formr\""),
            );
        }
        if let Some(wait) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string())
        {
            headers.insert(header::RETRY_AFTER, value);
        }
        if let Some(methods) = self.allow {
            headers.insert(header::ALLOW, HeaderValue::from_static(methods));
        }
        response
    }
}

impl From<AppError> for ApiError {
    fn from(error: AppError) -> Self {
        match error {
            AppError::NotFound => Self::not_found("There is nothing here with this id."),
            AppError::Database(error) => Self::internal(error),
            AppError::Internal(error) => Self::internal(error),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self::internal(error)
    }
}

/// The embed code is drawn by a template; that it cannot be is a failure of
/// the server, not of the request.
impl From<askama::Error> for ApiError {
    fn from(error: askama::Error) -> Self {
        Self::internal(error)
    }
}

/// A JSON body that answers in the API's own error shape when it cannot be read.
pub struct Body<T>(pub T);

impl<S, T> FromRequest<S> for Body<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => ApiError::too_large(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE => ApiError::bad_request(
                    "Send the body as JSON, with `Content-Type: application/json`.",
                ),
                _ => ApiError::bad_request(reason(&rejection.body_text())),
            }),
        }
    }
}

/// Query parameters that answer in the API's own error shape when they do not
/// parse.
pub struct Q<T>(pub T);

impl<S, T> FromRequestParts<S> for Q<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(ApiError::bad_request(reason(&rejection.body_text()))),
        }
    }
}

/// Why a body or a query string could not be read, in axum's own words less
/// the words that only say where to look, which the caller knows.
fn reason(text: &str) -> String {
    const NOISE: [&str; 4] = [
        "Failed to deserialize the JSON body into the target type: ",
        "Failed to parse the JSON body: ",
        "Invalid query string: ",
        "failed to parse query string: ",
    ];
    let mut rest = text;
    for noise in NOISE {
        rest = rest.strip_prefix(noise).unwrap_or(rest);
    }
    rest.to_owned()
}

/// Lets through only what a stored API key asks for, and a read-only key only
/// what changes nothing.
///
/// The key is looked up by its hash, as a session is. Nothing is read from
/// cookies: a browser signed into the admin area is nobody to the API, and a
/// page of another site cannot make a browser send this header along.
pub async fn require_api_key(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(presented) = auth::bearer_token(request.headers()) else {
        return ApiError::unauthorized().into_response();
    };
    match state.api_key(&presented).await {
        Ok(Some(key)) => guard(&state, key, request, next).await,
        Ok(None) => {
            // Wrong keys are counted per address, never towards the lockout of
            // the login, and answered the same whether one is near or not.
            let ip = request_ip(
                request.headers(),
                peer_of(&request),
                &state.config.trusted_proxies,
            );
            if let Err(wait) = state.bad_key_allowed(ip) {
                return ApiError::rate_limited(wait).into_response();
            }
            tracing::warn!(%ip, "a request came with an API key that is not recognised");
            ApiError::invalid_key().into_response()
        }
        Err(error) => ApiError::internal(error).into_response(),
    }
}

async fn guard(
    state: &AppState,
    key: crate::models::ApiKey,
    request: Request,
    next: Next,
) -> Response {
    if key.read_only && !request.method().is_safe() {
        tracing::warn!(
            key = %key.prefix,
            method = %request.method(),
            "a read-only API key tried to change something"
        );
        return ApiError::read_only().into_response();
    }
    if let Err(wait) = state.api_allowed(&key.id) {
        return ApiError::rate_limited(wait).into_response();
    }

    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    // Nothing here is worth caching: keys are tried and files are linked.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Every change is on record, by the key that made it: never the key itself.
    if !method.is_safe() {
        tracing::info!(
            key = %key.prefix,
            name = %key.name,
            %method,
            %path,
            status = %response.status(),
            "a change was asked for through the API"
        );
    }
    response
}

/// Answer to a path under the API that does not exist.
async fn unknown_route() -> Response {
    ApiError::not_found(format!(
        "There is no such route under {BASE}. The document at {BASE}/openapi.json lists them all."
    ))
    .into_response()
}
