//! Email notifications over SMTP.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use super::{NotifyError, Payload, plain_body};
use crate::config::SmtpConfig;

/// Longest wait for a single SMTP command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

/// Sends notification emails through a configured SMTP relay.
pub struct EmailChannel {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
    /// Name of the site, named in the test message.
    app_name: String,
}

impl EmailChannel {
    /// Prepares the TLS connection. No network traffic happens yet.
    ///
    /// Port 465-style implicit TLS and STARTTLS are both supported; a relay
    /// without either is refused, since credentials would travel in clear.
    pub fn new(config: &SmtpConfig, app_name: &str) -> Result<Self, NotifyError> {
        let mut builder = if config.secure {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
        }
        .map_err(|error| NotifyError::new("cannot prepare the SMTP connection", error))?
        .port(config.port)
        .timeout(Some(COMMAND_TIMEOUT));

        if let Some((username, password)) = &config.credentials {
            builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
        }

        let sender = mailbox(&config.from_address, config.from_name.as_deref())?;
        Ok(Self {
            transport: builder.build(),
            sender,
            app_name: app_name.to_owned(),
        })
    }

    fn message(&self, to: &str, subject: &str, body: String) -> Result<Message, NotifyError> {
        Message::builder()
            .from(self.sender.clone())
            .to(mailbox(to, None)?)
            .subject(subject)
            .date(SystemTime::now())
            .body(body)
            .map_err(|error| NotifyError::new("cannot build the email", error))
    }
}

#[async_trait]
impl super::Channel for EmailChannel {
    async fn deliver(&self, to: &str, payload: Payload<'_>) -> Result<(), NotifyError> {
        let message = match payload {
            Payload::Test => self.message(
                to,
                &format!("{} test email", self.app_name),
                format!(
                    "This is a test message from {}. Receiving it means SMTP is configured \
                     correctly.\n",
                    self.app_name
                ),
            )?,
            Payload::Submission(notification) => self.message(
                to,
                &format!("New submission: {}", notification.form.name),
                plain_body(notification),
            )?,
        };
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|error| NotifyError::new("SMTP delivery failed", error))
    }
}

/// Parses an address plus an optional display name into a mailbox.
fn mailbox(address: &str, name: Option<&str>) -> Result<Mailbox, NotifyError> {
    let (user, domain) = address
        .rsplit_once('@')
        .ok_or_else(|| NotifyError(format!("invalid email address {address:?}")))?;
    let parsed = Address::new(user, domain)
        .map_err(|error| NotifyError::new("invalid email address", error))?;
    Ok(Mailbox::new(name.map(str::to_owned), parsed))
}
