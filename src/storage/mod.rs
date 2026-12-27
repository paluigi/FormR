//! Object storage for uploaded files.
//!
//! S3-compatible backends are the only production implementation. When none is
//! configured, `AppState.storage` is `None` and file fields are disabled
//! throughout the app.

#[cfg(feature = "test-util")]
pub mod memory;
mod s3;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;

pub use s3::S3Store;

use crate::models::FileMeta;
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

/// How every upload is stored and served, so that nothing a visitor sends can
/// run in a browser: an upload is never shown, only saved. Stored with the
/// type the browser declared, a visitor's HTML or SVG would run on the storage
/// server as soon as an admin followed a download link. That declared type is
/// kept in the database for display only.
pub const STORED_CONTENT_TYPE: &str = "application/octet-stream";

/// `Content-Disposition` of every stored object.
pub const ATTACHMENT: &str = "attachment";

/// Puts uploaded files somewhere they can be fetched back from later.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Uploads `body` under `key`, as an inert download.
    async fn put(&self, key: &str, body: Bytes) -> Result<(), StoreError>;

    /// Creates a temporary URL that saves `key` to disk as `download_name`.
    async fn presign_get(
        &self,
        key: &str,
        download_name: &str,
        expires: Duration,
    ) -> Result<String, StoreError>;

    /// Removes `key`.
    async fn delete(&self, key: &str) -> Result<(), StoreError>;
}

/// Stored files in the middle of being dealt with, which must not be left
/// behind if the work stops halfway.
///
/// Dropped while files are still listed, it removes them from storage in the
/// background: that is what happens when a request is cut off while storing
/// or deleting files. Code that finishes, or hands the files over, takes them
/// out first with [`StagedFiles::settle`].
pub struct StagedFiles {
    store: Arc<dyn ObjectStore>,
    left: Vec<FileMeta>,
}

impl StagedFiles {
    /// An empty set, for files about to be stored.
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            left: Vec::new(),
        }
    }

    /// The `files` to remove, come what may.
    pub fn to_remove(store: Arc<dyn ObjectStore>, files: &[FileMeta]) -> Self {
        Self {
            store,
            left: files.to_vec(),
        }
    }

    /// The files listed so far.
    pub fn files(&self) -> &[FileMeta] {
        &self.left
    }

    /// Lists a file as stored: it goes again unless the work finishes.
    pub fn push(&mut self, file: FileMeta) {
        self.left.push(file);
    }

    /// Hands the files over to their owner, who is responsible for them from
    /// now on. Nothing is removed when this is dropped after that.
    pub fn settle(&mut self) -> Vec<FileMeta> {
        std::mem::take(&mut self.left)
    }

    /// Removes every listed file, and returns how many the store would not
    /// give up; they are logged.
    pub async fn remove_all(&mut self) -> usize {
        let mut left = 0;
        while let Some(file) = self.left.pop() {
            if let Err(error) = self.store.delete(&file.s3_key).await {
                tracing::warn!(
                    %error,
                    key = %file.s3_key,
                    "a file that should be gone is still in storage"
                );
                left += 1;
            }
        }
        left
    }
}

impl Drop for StagedFiles {
    fn drop(&mut self) {
        if self.left.is_empty() {
            return;
        }
        let mut rest = Self {
            store: Arc::clone(&self.store),
            left: std::mem::take(&mut self.left),
        };
        let listed = rest.left.len();
        match tokio::runtime::Handle::try_current() {
            // The request is over, a cut-off one in particular; the files are
            // not its host's to keep, so the rest of the work runs on its own.
            Ok(runtime) => {
                runtime.spawn(async move {
                    let left = rest.remove_all().await;
                    tracing::info!(
                        files = listed - left,
                        left,
                        "removed the files an interrupted request left behind"
                    );
                });
            }
            Err(_) => {
                for file in &rest.left {
                    tracing::error!(
                        key = %file.s3_key,
                        "no runtime to remove a file in; it is left in storage"
                    );
                }
            }
        }
    }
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

/// `Content-Disposition` that saves `name` to disk instead of showing it, as
/// RFC 6266 has it: the name reduced to ASCII for old browsers, and as typed,
/// percent-encoded, for the rest.
///
/// The ASCII fallback goes through [`sanitize_filename`], where nothing but
/// word characters survive: no quote, so a name cannot close the fallback and
/// add a header of its own.
pub fn download_disposition(name: &str) -> String {
    let encoded: String = name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!(
        "{ATTACHMENT}; filename=\"{}\"; filename*=UTF-8''{encoded}",
        sanitize_filename(name)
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

    #[test]
    fn downloads_are_saved_under_a_safe_name() {
        // The ASCII fallback replaces whatever is not a word character; the
        // extended form carries the name as typed, percent-encoded.
        assert_eq!(
            download_disposition("résumé final.pdf"),
            "attachment; filename=\"r_sum__final.pdf\"; \
             filename*=UTF-8''r%C3%A9sum%C3%A9%20final.pdf"
        );
        assert_eq!(
            download_disposition("Report-1_final.pdf"),
            "attachment; filename=\"Report-1_final.pdf\"; filename*=UTF-8''Report-1_final.pdf"
        );

        // A name cannot break out of the quoted fallback: quotes, slashes and
        // line breaks are not word characters, so they never reach it.
        let hostile = download_disposition("a\"; filename=\"x\r\n.pdf");
        assert_eq!(hostile.matches('"').count(), 2, "{hostile}");
        assert!(!hostile.contains(['\r', '\n']), "{hostile}");
        assert!(
            hostile.contains("filename=\"a___filename__x__.pdf\""),
            "{hostile}"
        );

        // A name with nothing usable still gives the browser a filename.
        assert!(download_disposition("...").contains("filename=\"file\""));
    }
}

#[cfg(all(test, feature = "test-util"))]
mod staged_tests {
    use super::*;
    use crate::storage::memory::MemoryStore;

    fn meta(key: &str) -> FileMeta {
        FileMeta {
            field_name: "cv".into(),
            original_name: "a.txt".into(),
            s3_key: key.into(),
            content_type: None,
            size_bytes: 1,
        }
    }

    /// Gives the background task a moment, then says whether `keys` are gone.
    async fn gone(store: &MemoryStore, keys: &[&str]) -> bool {
        for _ in 0..200 {
            if keys.iter().all(|key| store.get(key).is_none()) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        false
    }

    #[tokio::test]
    async fn staged_files_go_when_the_work_is_abandoned() {
        let store = Arc::new(MemoryStore::new());
        for key in ["a", "b"] {
            store
                .put(key, Bytes::from_static(b"x"))
                .await
                .expect("stored");
        }

        // Settled files are somebody's now, and stay.
        let mut staged = StagedFiles::new(store.clone());
        staged.push(meta("a"));
        assert_eq!(staged.files().len(), 1);
        assert_eq!(staged.settle().len(), 1);
        drop(staged);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(store.get("a").is_some(), "a settled file stays");

        // Dropped with a file still listed, the file goes, in the background.
        let mut staged = StagedFiles::new(store.clone());
        staged.push(meta("a"));
        assert_eq!(staged.files().len(), 1);
        drop(staged);
        assert!(
            gone(&store, &["a"]).await,
            "the file left behind is removed"
        );
        assert!(
            !gone(&store, &["b"]).await,
            "and only the one that was listed"
        );

        // Files to remove go when asked, and the rest of them when abandoned.
        store
            .put("a", Bytes::from_static(b"x"))
            .await
            .expect("stored");
        let mut removal = StagedFiles::to_remove(store.clone(), &[meta("a"), meta("b")]);
        assert_eq!(removal.remove_all().await, 0);
        assert!(gone(&store, &["a", "b"]).await);

        store
            .put("a", Bytes::from_static(b"x"))
            .await
            .expect("stored");
        store
            .put("b", Bytes::from_static(b"x"))
            .await
            .expect("stored");
        drop(StagedFiles::to_remove(
            store.clone(),
            &[meta("a"), meta("b")],
        ));
        assert!(gone(&store, &["a", "b"]).await);
    }
}
