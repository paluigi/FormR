//! Status of the optional integrations, without exposing any addresses,
//! accounts or credentials.

use axum::Json;
use axum::extract::State;

use super::dto::ServicesOut;
use crate::AppState;

/// `GET /api/v1/services`
#[utoipa::path(
    get,
    path = "/api/v1/services",
    tag = "services",
    operation_id = "getServices",
    summary = "Check which optional services are configured",
    description = "Reports whether file uploads, email notifications and Telegram notifications are enabled on this instance, without revealing any addresses, accounts or credentials.",
    responses((status = OK, body = ServicesOut, description = "Whether each optional service is enabled.")),
)]
pub async fn get(State(state): State<AppState>) -> Json<ServicesOut> {
    Json(ServicesOut {
        uploads: state.storage.is_some(),
        email: state.notifier.email.is_some(),
        telegram: state.notifier.telegram.is_some(),
    })
}
