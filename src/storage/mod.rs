//! Object storage for uploaded files.
//!
//! S3-compatible backends are the only production implementation. When none is
//! configured, `AppState.storage` is `None` and file fields are disabled
//! throughout the app.

#[cfg(feature = "test-util")]
pub mod memory;
mod s3;

use std::time::Duration;

use async_trait::async_trait;

pub use s3::S3Store;

use crate::util::sanitize_filename;

/// How long presigned download links stay valid.
pub const PRESIGN_TTL: Duration = Duration::from_secs(15 * 60);

/// A storage failure, described for logs and delivery statuses.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct StoreError(pub String);

impl StoreError {
    pub fn new(context: &str, error: impl std::fmt::Display) -> Self {
        Self(format!("{context}: {error}"))
    }
}

/// Puts uploaded files somewhere they can be fetched back from later.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Uploads `body` under `key`.
    async fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), StoreError>;

    /// Creates a temporary download URL for `key`.
    async fn presign_get(&self, key: &str, expires: Duration) -> Result<String, StoreError>;
}

/// Storage key for an uploaded file:
/// `forms/{form_id}/{submission_id}/{uuid}_{sanitized_filename}`.
pub fn object_key(form_id: &str, submission_id: &str, original_name: &str) -> String {
    format!(
        "forms/{form_id}/{submission_id}/{}_{}",
        uuid::Uuid::new_v4(),
        sanitize_filename(original_name)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_key_follows_the_documented_layout() {
        let key = object_key("abc123", "sub-1", "../../etc/Report Final.pdf");

        let mut parts = key.splitn(4, '/');
        assert_eq!(parts.next(), Some("forms"));
        assert_eq!(parts.next(), Some("abc123"));
        assert_eq!(parts.next(), Some("sub-1"));
        let (id, name) = parts
            .next()
            .and_then(|file| file.split_once('_'))
            .expect("the file part is `uuid_name`");
        assert!(uuid::Uuid::parse_str(id).is_ok());
        assert_eq!(name, "Report_Final.pdf");
    }
}
