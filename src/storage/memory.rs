//! In-memory object store for tests. Available with the `test-util` feature.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;

use super::{ObjectStore, StoreError, download_disposition};

type Objects = HashMap<String, Vec<u8>>;

/// Keeps objects in process memory and can be told to reject uploads.
pub struct MemoryStore {
    objects: Mutex<Objects>,
    /// Uploads still accepted; `usize::MAX` when untold.
    budget: Mutex<usize>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            objects: Mutex::new(HashMap::new()),
            budget: Mutex::new(usize::MAX),
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every subsequent [`ObjectStore::put`] fail, or succeed again.
    pub fn reject_uploads(&self, reject: bool) {
        self.set_budget(if reject { 0 } else { usize::MAX });
    }

    /// Lets the next `count` uploads through and makes every one after fail,
    /// the way a bucket runs out of room half-way through a submission.
    pub fn accept_uploads(&self, count: usize) {
        self.set_budget(count);
    }

    fn set_budget(&self, budget: usize) {
        *self.budget.lock().unwrap_or_else(PoisonError::into_inner) = budget;
    }

    /// Contents stored under `key`.
    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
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
    async fn put(&self, key: &str, body: Bytes) -> Result<(), StoreError> {
        let mut budget = self.budget.lock().unwrap_or_else(PoisonError::into_inner);
        if *budget == 0 {
            return Err(StoreError("uploads are rejected by the test".to_owned()));
        }
        *budget -= 1;
        drop(budget);
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), body.to_vec());
        Ok(())
    }

    /// The link spells out what the admin asked the browser to do with it.
    async fn presign_get(
        &self,
        key: &str,
        download_name: &str,
        expires: Duration,
    ) -> Result<String, StoreError> {
        Ok(format!(
            "https://memory.invalid/{key}?disposition={}&expires={}",
            download_disposition(download_name).replace(' ', "%20"),
            expires.as_secs()
        ))
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| StoreError(format!("{key} is not stored")))
    }
}
