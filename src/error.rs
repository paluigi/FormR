//! Error type shared by the HTML handlers.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::web::respond::Html;
use crate::web::views::ErrorView;

/// Why an HTML request could not be served.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("page not found")]
    NotFound,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<askama::Error> for AppError {
    fn from(error: askama::Error) -> Self {
        Self::Internal(error.into())
    }
}

impl From<rust_xlsxwriter::XlsxError> for AppError {
    fn from(error: rust_xlsxwriter::XlsxError) -> Self {
        Self::Internal(error.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                "This page does not exist.".to_owned(),
            ),
            error @ (AppError::Database(_) | AppError::Internal(_)) => {
                tracing::error!(error = error as &dyn std::error::Error, "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong on the server; the details are in the logs.".to_owned(),
                )
            }
        };
        let mut response = Html(ErrorView { status, message }).into_response();
        // `Html` renders with 200; the error code must still reach the client
        // and caches.
        *response.status_mut() = status;
        response
    }
}
