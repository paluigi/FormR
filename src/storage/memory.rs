//! In-memory object store for tests. Available with the `test-util` feature.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use super::{ObjectStore, StoreError};

type Objects = HashMap<String, (Vec<u8>, Option<String>)>;

/// Keeps objects in process memory and can be told to reject uploads.
#[derive(Default)]
pub struct MemoryStore {
    objects: Mutex<Objects>,
    reject_uploads: AtomicBool,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every subsequent [`ObjectStore::put`] fail.
    pub fn reject_uploads(&self, reject: bool) {
        self.reject_uploads.store(reject, Ordering::SeqCst);
    }

    /// Contents and content type stored under `key`.
    pub fn get(&self, key: &str) -> Option<(Vec<u8>, Option<String>)> {
        self.with(|objects| objects.get(key).cloned())
    }

    /// Keys stored so far, in no particular order.
    pub fn keys(&self) -> Vec<String> {
        self.with(|objects| objects.keys().cloned().collect())
    }

    fn with<R>(&self, read: impl FnOnce(&Objects) -> R) -> R {
        let objects = self.objects.lock().unwrap_or_else(PoisonError::into_inner);
        read(&objects)
    }
}

#[async_trait]
impl ObjectStore for MemoryStore {
    async fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), StoreError> {
        if self.reject_uploads.load(Ordering::SeqCst) {
            return Err(StoreError("uploads are rejected by the test".to_owned()));
        }
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), (body, content_type.map(str::to_owned)));
        Ok(())
    }

    async fn presign_get(&self, key: &str, _expires: Duration) -> Result<String, StoreError> {
        Ok(format!("https://memory.invalid/{key}"))
    }
}
