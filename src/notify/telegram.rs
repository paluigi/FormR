//! Telegram notifications through the Bot HTTP API.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::util::escape_html;

use super::{NotifyError, Payload, telegram_html};

/// Telegram Bot API root.
const API_ROOT: &str = "https://api.telegram.org";

/// Longest wait for one API call.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Response body of `sendMessage`.
#[derive(Deserialize)]
struct ApiResponse {
    ok: bool,
    #[serde(default)]
    description: String,
}

/// Sends notification messages with a bot token.
pub struct TelegramChannel {
    client: reqwest::Client,
    token: String,
    /// Name of the site, named in the test message.
    app_name: String,
}

impl TelegramChannel {
    pub fn new(token: &str, app_name: &str) -> Result<Self, NotifyError> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("FormR/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| NotifyError::new("cannot create the HTTP client", error))?;
        Ok(Self {
            client,
            token: token.to_owned(),
            app_name: app_name.to_owned(),
        })
    }

    async fn send(&self, chat_id: &str, text: &str) -> Result<(), NotifyError> {
        let payload = serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": { "is_disabled": true },
        });
        let response = self
            .client
            .post(format!("{API_ROOT}/bot{}/sendMessage", self.token))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_string(&payload).unwrap_or_default())
            .send()
            .await
            // The request URL contains the bot token; keep it out of errors.
            .map_err(|error| {
                NotifyError::new("cannot reach the Telegram API", error.without_url())
            })?;

        let status = response.status();
        let body = response.text().await.map_err(|error| {
            NotifyError::new("cannot read the Telegram response", error.without_url())
        })?;
        let parsed: ApiResponse = serde_json::from_str(&body).map_err(|error| {
            NotifyError(format!(
                "unexpected response from Telegram ({status}): {error}"
            ))
        })?;
        if parsed.ok {
            Ok(())
        } else {
            Err(NotifyError(format!(
                "Telegram rejected the message ({status}): {}",
                parsed.description
            )))
        }
    }
}

#[async_trait]
impl super::Channel for TelegramChannel {
    async fn deliver(&self, to: &str, payload: Payload<'_>) -> Result<(), NotifyError> {
        let text = match payload {
            Payload::Test => format!(
                "{} test: Telegram notifications are configured correctly.",
                escape_html(&self.app_name)
            ),
            Payload::Submission(notification) => telegram_html(notification),
        };
        self.send(to, &text).await
    }
}
