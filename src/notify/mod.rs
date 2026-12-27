//! Outbound notifications for new submissions, over email and Telegram.

pub mod email;
pub mod telegram;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::models::{Field, FileMeta, Form};
use crate::util::{escape_html, human_size, truncate};

/// Longest one channel may take, whatever the network is doing.
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(45);

/// Status stored on a submission while notifications are still in flight.
pub const PENDING: &str = "pending";

/// Telegram rejects messages longer than this many characters.
const TELEGRAM_LIMIT: usize = 4096;

/// Most recipients one submission is sent to over one channel, whatever a
/// form saved before the editor's limit says.
pub const MAX_RECIPIENTS: usize = 10;

/// Most characters of one field value that a notification includes.
const VALUE_CHARS: usize = 1000;

/// Most characters a whole notification may have.
const BODY_LIMIT: usize = 100_000;

/// Longest status string stored on a submission.
const MAX_STATUS_CHARS: usize = 500;

const NOT_PROVIDED: &str = "(not provided)";

/// A notification could not be delivered.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NotifyError(pub String);

impl NotifyError {
    pub fn new(context: &str, error: impl std::fmt::Display) -> Self {
        Self(format!("{context}: {error}"))
    }
}

/// What a channel should deliver.
#[derive(Debug, Clone, Copy)]
pub enum Payload<'a> {
    /// A freshly stored submission.
    Submission(&'a Notification<'a>),
    /// A message proving the channel works, sent from the settings page.
    Test,
}

/// Everything a channel needs to describe a new submission.
#[derive(Debug)]
pub struct Notification<'a> {
    pub form: &'a Form,
    pub data: &'a BTreeMap<String, String>,
    pub files: &'a [FileMeta],
    pub link: &'a str,
}

/// One way of reaching the admin.
#[async_trait]
pub trait Channel: Send + Sync {
    async fn deliver(&self, to: &str, payload: Payload<'_>) -> Result<(), NotifyError>;
}

/// Which configured channel a test message should go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Email,
    Telegram,
}

/// Delivery outcome for both channels, as stored on the submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryStatus {
    pub email: String,
    pub telegram: String,
}

/// Reaches the admin over whichever channels are configured.
#[derive(Clone)]
pub struct Notifier {
    pub email: Option<Arc<dyn Channel>>,
    pub telegram: Option<Arc<dyn Channel>>,
}

/// A notifier with no channels; every delivery is reported as skipped.
pub fn no_channels() -> Notifier {
    Notifier {
        email: None,
        telegram: None,
    }
}

impl Notifier {
    /// Notifies every configured recipient over both channels concurrently and
    /// classifies the outcome per channel.
    pub async fn deliver(&self, notification: &Notification<'_>) -> DeliveryStatus {
        let (email, telegram) = tokio::join!(
            deliver(
                self.email.as_deref(),
                first(&notification.form.notify_emails),
                Payload::Submission(notification),
            ),
            deliver(
                self.telegram.as_deref(),
                first(&notification.form.notify_telegram_ids),
                Payload::Submission(notification),
            ),
        );
        DeliveryStatus { email, telegram }
    }

    /// Sends a test message through one channel and reports the outcome.
    pub async fn deliver_test(&self, target: Target, to: &str) -> String {
        let recipients = [to.to_owned()];
        match target {
            Target::Email => deliver(self.email.as_deref(), &recipients, Payload::Test).await,
            Target::Telegram => deliver(self.telegram.as_deref(), &recipients, Payload::Test).await,
        }
    }
}

/// The first [`MAX_RECIPIENTS`] of a list, however long the list is.
fn first(recipients: &[String]) -> &[String] {
    recipients.get(..MAX_RECIPIENTS).unwrap_or(recipients)
}

/// Sends to every recipient and returns the status to store:
/// `sent`, `skipped: <reason>` or `failed: <error>`.
pub async fn deliver(
    channel: Option<&dyn Channel>,
    recipients: &[String],
    payload: Payload<'_>,
) -> String {
    let Some(channel) = channel else {
        return "skipped: not configured".to_owned();
    };
    if recipients.is_empty() {
        return "skipped: no recipients".to_owned();
    }

    let status = match tokio::time::timeout(
        DELIVERY_TIMEOUT,
        send_all(channel, recipients, payload),
    )
    .await
    {
        Err(_) => "failed: timed out".to_owned(),
        Ok(Ok(())) => "sent".to_owned(),
        Ok(Err(failures)) => format!("failed: {failures}"),
    };
    truncate(&status, MAX_STATUS_CHARS).into_owned()
}

async fn send_all(
    channel: &dyn Channel,
    recipients: &[String],
    payload: Payload<'_>,
) -> Result<(), String> {
    let mut failures = Vec::new();
    for recipient in recipients {
        if let Err(error) = channel.deliver(recipient, payload).await {
            failures.push(format!("{recipient}: {error}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Plain-text rendering used by email.
pub fn plain_body(notification: &Notification<'_>) -> String {
    let mut lines = vec![
        format!("New submission via \"{}\"", notification.form.name),
        String::new(),
    ];
    for field in &notification.form.fields {
        lines.push(format!(
            "{}: {}",
            field.label,
            truncate(&value_of(notification, field), VALUE_CHARS)
        ));
    }
    if !notification.files.is_empty() {
        lines.push(String::new());
        lines.push("Attachments:".to_owned());
        for file in notification.files {
            lines.push(format!(
                "  - {} ({})",
                truncate(&file.original_name, VALUE_CHARS),
                human_size(file.size_bytes)
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!("View submission: {}", notification.link));
    // Bounded twice over: each value on its own, and the whole together, the
    // ellipsis of a cut included in the limit.
    truncate(&lines.join("\n"), BODY_LIMIT - 1).into_owned()
}

/// HTML rendering used by Telegram, always within the API's length limit.
pub fn telegram_html(notification: &Notification<'_>) -> String {
    let mut lines = vec![
        format!(
            "<b>New submission via \"{}\"</b>",
            escape_html(&notification.form.name)
        ),
        format!(
            "<a href=\"{}\">View submission</a>",
            escape_html(notification.link)
        ),
    ];
    for field in &notification.form.fields {
        lines.push(format!(
            "{}: {}",
            escape_html(&field.label),
            escape_html(truncate(&value_of(notification, field), VALUE_CHARS).as_ref())
        ));
    }
    if !notification.files.is_empty() {
        let names: Vec<String> = notification
            .files
            .iter()
            .map(|file| escape_html(&truncate(&file.original_name, VALUE_CHARS)))
            .collect();
        lines.push(format!(
            "Attachments ({}): {}",
            notification.files.len(),
            names.join(", ")
        ));
    }
    fit_telegram(lines.join("\n"))
}

fn value_of(notification: &Notification<'_>, field: &Field) -> String {
    notification
        .data
        .get(&field.name)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(NOT_PROVIDED)
        .to_owned()
}

/// Shortens an HTML message for Telegram without leaving a cut tag or entity
/// behind, and with room to spare for the ellipsis and any tag left open.
fn fit_telegram(html: String) -> String {
    if html.chars().count() <= TELEGRAM_LIMIT {
        return html;
    }
    let mut kept = cut_chars(&html, TELEGRAM_LIMIT);
    loop {
        drop_dangling(&mut kept);
        let unclosed = kept
            .matches("<b>")
            .count()
            .saturating_sub(kept.matches("</b>").count());
        // One character for "…", four for each "</b>" that must be added.
        let reserve = 1 + 4 * unclosed;
        if kept.chars().count() + reserve <= TELEGRAM_LIMIT {
            kept.push('…');
            for _ in 0..unclosed {
                kept.push_str("</b>");
            }
            return kept;
        }
        kept = cut_chars(&kept, TELEGRAM_LIMIT.saturating_sub(reserve));
    }
}

fn cut_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Removes a tag or entity that a cut left incomplete at the very end.
fn drop_dangling(kept: &mut String) {
    if let Some(start) = kept.rfind('<')
        && !kept[start..].contains('>')
    {
        kept.truncate(start);
    }
    if let Some(start) = kept.rfind('&')
        && !kept[start..].contains(';')
    {
        kept.truncate(start);
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_support {
    //! A recording channel for tests. Available with the `test-util` feature.

    use super::*;

    /// A channel that records deliveries and fails for recipients named `fail*`.
    #[derive(Default)]
    pub struct RecordingChannel {
        pub deliveries: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl RecordingChannel {
        pub fn new() -> Self {
            Self {
                deliveries: std::sync::Mutex::new(Vec::new()),
            }
        }

        pub fn recorded(&self) -> Vec<(String, String)> {
            self.deliveries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    #[async_trait]
    impl Channel for RecordingChannel {
        async fn deliver(&self, to: &str, payload: Payload<'_>) -> Result<(), NotifyError> {
            let body = match payload {
                Payload::Test => "test".to_owned(),
                Payload::Submission(notification) => plain_body(notification),
            };
            self.deliveries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((to.to_owned(), body));
            if to.starts_with("fail") {
                Err(NotifyError("mailbox unavailable".to_owned()))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_support::RecordingChannel;

    fn notification<'a>(
        form: &'a Form,
        data: &'a BTreeMap<String, String>,
        link: &'a str,
    ) -> Notification<'a> {
        Notification {
            form,
            data,
            files: &[],
            link,
        }
    }

    fn make_form(emails: &str, chats: &str) -> Form {
        Form {
            id: "abc123".into(),
            name: "Contact <us>".into(),
            fields: vec![
                Field {
                    name: "name".into(),
                    label: "Your name".into(),
                    field_type: crate::models::FieldType::Text,
                    required: true,
                    placeholder: None,
                    options: Vec::new(),
                    multiple: false,
                    pattern: None,
                    max_length: None,
                },
                Field {
                    name: "newsletter".into(),
                    label: "Newsletter".into(),
                    field_type: crate::models::FieldType::Checkbox,
                    required: false,
                    placeholder: None,
                    options: Vec::new(),
                    multiple: false,
                    pattern: None,
                    max_length: None,
                },
            ],
            success_message: String::new(),
            notify_emails: crate::util::split_list(emails),
            notify_telegram_ids: crate::util::split_list(chats),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[tokio::test]
    async fn outcome_depends_on_channel_and_recipients() {
        let channel = Arc::new(RecordingChannel::new());
        let notifier = Notifier {
            email: Some(channel.clone()),
            telegram: None,
        };
        let form = make_form("a@example.com, fail@example.com", "123");
        let data = BTreeMap::new();
        let status = notifier
            .deliver(&notification(
                &form,
                &data,
                "https://forms.example.com/admin/submissions/s1",
            ))
            .await;

        assert_eq!(
            status.email,
            "failed: fail@example.com: mailbox unavailable"
        );
        assert_eq!(status.telegram, "skipped: not configured");
        assert_eq!(channel.recorded().len(), 2, "every recipient is attempted");

        let form = make_form("", "");
        let status = notifier.deliver(&notification(&form, &data, "x")).await;
        assert_eq!(status.email, "skipped: no recipients");

        let form = make_form("a@example.com", "");
        let status = notifier.deliver(&notification(&form, &data, "x")).await;
        assert_eq!(status.email, "sent");

        let status = no_channels()
            .deliver(&notification(&form, &data, "x"))
            .await;
        assert_eq!(status.email, "skipped: not configured");
    }

    #[tokio::test]
    async fn test_messages_use_the_selected_channel() {
        let channel = Arc::new(RecordingChannel::new());
        let notifier = Notifier {
            email: Some(channel.clone()),
            telegram: Some(channel.clone()),
        };
        assert_eq!(
            notifier.deliver_test(Target::Email, "me@example.com").await,
            "sent"
        );
        assert_eq!(
            notifier.deliver_test(Target::Telegram, "fail").await,
            "failed: fail: mailbox unavailable"
        );
        assert_eq!(
            no_channels()
                .deliver_test(Target::Email, "me@example.com")
                .await,
            "skipped: not configured"
        );
    }

    #[test]
    fn plain_body_lists_fields_attachments_and_link() {
        let form = make_form("", "");
        let data = BTreeMap::from([
            ("name".to_owned(), "Jane & Joe".to_owned()),
            ("newsletter".to_owned(), String::new()),
        ]);
        let files = [FileMeta {
            field_name: "cv".into(),
            original_name: "cv.pdf".into(),
            s3_key: "forms/abc123/s1/x_cv.pdf".into(),
            content_type: Some("application/pdf".into()),
            size_bytes: 1536,
        }];
        let body = plain_body(&Notification {
            form: &form,
            data: &data,
            files: &files,
            link: "https://forms.example.com/admin/submissions/s1",
        });

        assert_eq!(
            body,
            "New submission via \"Contact <us>\"\n\nYour name: Jane & Joe\nNewsletter: (not provided)\n\nAttachments:\n  - cv.pdf (1.5 KB)\n\nView submission: https://forms.example.com/admin/submissions/s1"
        );
    }

    #[test]
    fn the_plain_body_is_bounded_value_by_value_and_whole() {
        let form = make_form("", "");
        let long = "é".repeat(VALUE_CHARS + 500);
        let data = BTreeMap::from([
            ("name".to_owned(), long.clone()),
            ("newsletter".to_owned(), "x".repeat(10)),
        ]);
        let files = [FileMeta {
            field_name: "cv".into(),
            original_name: "f".repeat(VALUE_CHARS + 300),
            s3_key: "k".into(),
            content_type: None,
            size_bytes: 1,
        }];
        let body = plain_body(&Notification {
            form: &form,
            data: &data,
            files: &files,
            link: "https://forms.example.com/s/1",
        });
        let cut = format!("{}…", "é".repeat(VALUE_CHARS));
        assert!(body.contains(&format!("Your name: {cut}")), "{body}");
        assert!(
            body.contains(&format!("  - {}… (1 B)", "f".repeat(VALUE_CHARS))),
            "{body}"
        );
        assert!(body.contains("Newsletter: xxxxxxxxxx"));
        assert!(!body.contains(&"x".repeat(11)));

        // Forty fields of a thousand characters each are under the body's
        // limit; a form name and labels that long are not what carries it
        // over, the link is. The whole is cut all the same.
        let many: Vec<Field> = (0..40)
            .map(|index| Field::new(&format!("f{index}"), "L", crate::models::FieldType::Text))
            .collect();
        let form = Form {
            fields: many,
            name: "n".repeat(120),
            ..form
        };
        let data: BTreeMap<String, String> = (0..40)
            .map(|index| (format!("f{index}"), "v".repeat(VALUE_CHARS + 5)))
            .collect();
        let body = plain_body(&Notification {
            form: &form,
            data: &data,
            files: &[],
            link: &"l".repeat(60_000),
        });
        assert!(
            body.chars().count() <= BODY_LIMIT,
            "{}",
            body.chars().count()
        );
        assert!(body.ends_with('…'));
    }

    #[tokio::test]
    async fn no_more_than_ten_recipients_are_sent_to_per_channel() {
        let channel = Arc::new(RecordingChannel::new());
        let notifier = Notifier {
            email: Some(channel.clone()),
            telegram: Some(channel.clone()),
        };
        let emails: Vec<String> = (0..13).map(|i| format!("e{i}@example.com")).collect();
        let chats: Vec<String> = (0..12).map(|i| i.to_string()).collect();
        let form = Form {
            notify_emails: emails,
            notify_telegram_ids: chats,
            ..make_form("", "")
        };
        let status = notifier
            .deliver(&notification(&form, &BTreeMap::new(), "x"))
            .await;
        assert_eq!(
            (status.email, status.telegram),
            ("sent".into(), "sent".into())
        );
        let sent = channel.recorded();
        assert_eq!(sent.len(), 20, "ten over each channel");
        assert_eq!(sent[0].0, "e0@example.com");
        assert_eq!(sent[9].0, "e9@example.com");
        assert_eq!(sent[10].0, "0");
        assert_eq!(sent[19].0, "9");
    }

    #[test]
    fn telegram_html_escapes_user_input_and_fits_the_limit() {
        let form = make_form("", "");
        let data = BTreeMap::from([
            ("name".to_owned(), "<b>Jane</b> & co".to_owned()),
            ("newsletter".to_owned(), "x".repeat(10_000)),
        ]);
        let html = telegram_html(&Notification {
            form: &form,
            data: &data,
            files: &[],
            link: "https://forms.example.com/admin/submissions/s1?a=1&b=2",
        });

        assert!(html.starts_with("<b>New submission via \"Contact &lt;us&gt;\"</b>\n"));
        assert!(
            html.contains(
                "<a href=\"https://forms.example.com/admin/submissions/s1?a=1&amp;b=2\">"
            )
        );
        assert!(html.contains("Your name: &lt;b&gt;Jane&lt;/b&gt; &amp; co"));
        assert!(html.chars().count() <= TELEGRAM_LIMIT, "message fits");
        assert!(html.contains('…'), "long value is cut");
        assert!(!html.contains("<b>Jane"));
        assert_eq!(
            html.matches("<b>").count(),
            html.matches("</b>").count(),
            "no unclosed tags"
        );

        let tiny = Form {
            name: "x".repeat(5000),
            ..form
        };
        let cut = telegram_html(&Notification {
            form: &tiny,
            data: &BTreeMap::new(),
            files: &[],
            link: "https://forms.example.com/",
        });
        assert!(cut.chars().count() <= TELEGRAM_LIMIT);
        assert!(cut.starts_with("<b>New submission via \""));
        assert!(
            cut.ends_with("…</b>"),
            "a bold run cut open is closed again: …{cut}"
        );
    }

    #[test]
    fn a_tag_cut_in_half_is_dropped() {
        // The cut lands inside the opening link tag, leaving `<a href="https:`.
        let html = format!(
            "<b>{}</b><a href=\"https://example.com/x\">link</a>",
            "y".repeat(4070)
        );
        let fitted = fit_telegram(html);
        assert!(fitted.chars().count() <= TELEGRAM_LIMIT);
        assert!(fitted.ends_with("…"));
        assert!(!fitted.contains("<a "), "dangling tag is removed");
    }
}
