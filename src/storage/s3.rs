//! S3-compatible object storage (RustFS, MinIO, AWS S3, ...).

use std::time::Duration;

use async_trait::async_trait;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use axum::body::Bytes;

use super::{ATTACHMENT, ObjectStore, STORED_CONTENT_TYPE, StoreError, download_disposition};
use crate::config::S3Config;

/// Gives up on a single storage operation after this long, so a slow or
/// unreachable bucket cannot hang a visitor's submission indefinitely.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

/// Stores uploaded files in a bucket and presigns download links for them.
pub struct S3Store {
    client: aws_sdk_s3::Client,
    bucket: String,
}

impl S3Store {
    /// Builds a client for a custom endpoint. Nothing is contacted yet.
    pub async fn new(config: &S3Config) -> Result<Self, StoreError> {
        let credentials = aws_sdk_s3::config::Credentials::new(
            config.access_key.clone(),
            config.secret_key.clone(),
            None,
            None,
            "FormR",
        );
        let timeouts = aws_sdk_s3::config::timeout::TimeoutConfig::builder()
            .operation_timeout(OPERATION_TIMEOUT)
            .build();
        let shared = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .endpoint_url(config.endpoint_url.clone())
            .region(aws_config::Region::new(config.region.clone()))
            .credentials_provider(credentials)
            .timeout_config(timeouts)
            .load()
            .await;
        let s3_config = aws_sdk_s3::config::Builder::from(&shared)
            .force_path_style(config.force_path_style)
            .build();

        Ok(Self {
            client: aws_sdk_s3::Client::from_conf(s3_config),
            bucket: config.bucket.clone(),
        })
    }
}

#[async_trait]
impl ObjectStore for S3Store {
    async fn put(&self, key: &str, body: Bytes) -> Result<(), StoreError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(body))
            // Whatever the visitor's browser said the file was, it is stored
            // as something no browser will ever show.
            .content_type(STORED_CONTENT_TYPE)
            .content_disposition(ATTACHMENT)
            .cache_control("private, no-store")
            .send()
            .await
            .map(|_| ())
            .map_err(|err| StoreError::new(&format!("cannot upload {key}"), err))
    }

    async fn presign_get(
        &self,
        key: &str,
        download_name: &str,
        expires: Duration,
    ) -> Result<String, StoreError> {
        let config = PresigningConfig::expires_in(expires)
            .map_err(|err| StoreError::new("invalid presign expiry", err))?;
        let request = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            // Said again on the link, so that an object stored by an older
            // version of the app, with its original type, is saved too.
            .response_content_type(STORED_CONTENT_TYPE)
            .response_content_disposition(download_disposition(download_name))
            .presigned(config)
            .await
            .map_err(|err| StoreError::new(&format!("cannot presign {key}"), err))?;
        Ok(request.uri().to_owned())
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map(|_| ())
            .map_err(|err| StoreError::new(&format!("cannot delete {key}"), err))
    }
}
