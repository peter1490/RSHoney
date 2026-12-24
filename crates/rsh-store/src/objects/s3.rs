//! [`ObjectStoreExt`] over any S3-compatible service.
//!
//! Client choice: `rusty-s3` (BSD-2-Clause) is a sans-IO crate that only builds presigned
//! SigV4 URLs and parses S3's XML; the requests go through the crate's own `reqwest` + rustls
//! client, so there is no second HTTP or TLS stack, no OpenSSL and no async runtime coupling.
//! `aws-sdk-s3` pulls in the whole Smithy runtime (hundreds of crates), and `object_store`
//! cannot set bucket configuration (lifecycle, object lock).
//!
//! Signing time comes from [`Env::now`], so the environment's clock must be close to the
//! server's (SigV4 allows 15 minutes of skew).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use md5::Md5;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ports::{ObjectStore, PortError, StoredObject};
use rusty_s3::{Bucket, Method, UrlStyle};
use sha2::{Digest, Sha256};
use url::Url;

use super::lifecycle::{
    CAPTURES_EXPIRY_RULE, LifecycleRule, lifecycle_differences, lifecycle_rules,
    parse_lifecycle_xml, render_lifecycle_xml,
};
use super::{
    ByteStream, MAX_VERSIONS, OBJECTS_DIR, ObjectInfo, ObjectKind, ObjectStoreExt, ObjectVersion,
    PutOptions, SEEN_SUFFIX, STAGING_DIR, collect_bounded, digest_from_key, len_u64, object_key,
    verifying,
};
use crate::config::{ObjectLockMode, S3Config, SseConfig};
use crate::error::{StoreError, StoreResult};
use crate::health::HealthReport;
use crate::http::{bounded_text, client, transport_error};
use crate::observer::{Backend, NoopObserver, StoreObserver};
use crate::retention::RetentionPolicy;

/// Attempts for idempotent requests that fail transiently.
const MAX_ATTEMPTS: u32 = 3;
/// S3 allows at most this many parts.
const MAX_PARTS: u16 = 10_000;
/// Largest object a single `CopyObject` can copy (5 GiB); above, `UploadPartCopy`.
const COPY_LIMIT: u64 = 5 << 30;
/// Preferred part size of a multipart copy (1 GiB: few requests, well inside S3's 5 MiB to
/// 5 GiB part limits).
const COPY_PART: u64 = 1 << 30;
/// Smallest part S3 accepts (except the last).
const MIN_PART: u64 = 5 << 20;
/// Largest error or XML response read.
const MAX_XML: usize = 8 << 20;
/// How old a re-offer mark may be and still do.
const MARKED_LATELY: Duration = Duration::from_secs(86_400);
/// Most versions one multi-object delete names (the S3 limit).
const DELETE_BATCH: usize = 1_000;
/// Listings of one object a purge goes through before it gives up (10 million versions at the
/// default listing size).
const MAX_PURGE_ROUNDS: usize = 1_000;

/// Object store over the S3 API, bound to the bucket of one [`ObjectKind`].
/// Cloning is cheap; [`S3ObjectStore::for_kind`] shares the HTTP client.
#[derive(Clone)]
pub struct S3ObjectStore {
    shared: Arc<Shared>,
    kind: ObjectKind,
    bucket: Bucket,
    observer: Arc<dyn StoreObserver>,
    /// Most versions of one object listed at a time.
    listing: usize,
}

struct Shared {
    cfg: S3Config,
    endpoint: Url,
    client: reqwest::Client,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for S3ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ObjectStore")
            .field("endpoint", &self.shared.endpoint.as_str())
            .field("bucket", &self.bucket.name())
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// One request, re-signed on every attempt.
struct Request {
    op: &'static str,
    method: Method,
    url: Url,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Option<Bytes>,
    retry: bool,
}

impl Request {
    fn new(op: &'static str, method: Method, url: Url) -> Self {
        Self {
            op,
            method,
            url,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            retry: true,
        }
    }
    fn query(mut self, k: &str, v: impl Into<String>) -> Self {
        self.query.push((k.to_owned(), v.into()));
        self
    }
    fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_owned(), v.into()));
        self
    }
    fn headers(mut self, h: Vec<(String, String)>) -> Self {
        self.headers.extend(h);
        self
    }
    fn body(mut self, b: Bytes) -> Self {
        self.body = Some(b);
        self
    }
    fn no_retry(mut self) -> Self {
        self.retry = false;
        self
    }
}

/// An S3 error response, read.
struct S3Failure {
    status: u16,
    code: String,
    error: StoreError,
}

impl S3ObjectStore {
    /// A store for the bucket of `kind`. Validates the configuration; connects lazily.
    pub fn new(cfg: &S3Config, kind: ObjectKind, env: Arc<dyn Env>) -> StoreResult<Self> {
        let endpoint = Url::parse(&cfg.endpoint)
            .map_err(|e| StoreError::invalid(format!("s3.endpoint: {e}")))?;
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            return Err(StoreError::invalid(
                "s3.endpoint must be an http:// or https:// URL with a host",
            ));
        }
        if !(5 << 20..=5 << 30).contains(&cfg.part_size) || usize::try_from(cfg.part_size).is_err()
        {
            return Err(StoreError::invalid("s3.part_size must be in 5 MiB..=5 GiB"));
        }
        if cfg.key_prefix.len() > 512 || cfg.key_prefix.chars().any(char::is_control) {
            return Err(StoreError::invalid(
                "s3.key_prefix must be at most 512 bytes without control characters",
            ));
        }
        if let SseConfig::Kms { key_id: Some(k) } = &cfg.sse
            && (k.is_empty() || k.len() > 2048 || !k.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(StoreError::invalid("s3.sse.key_id must be printable ASCII"));
        }
        if cfg.region.is_empty() || !cfg.region.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(StoreError::invalid("s3.region must be printable ASCII"));
        }
        let client = client(
            cfg.ca_pem.as_deref(),
            Duration::from_millis(cfg.connect_timeout_ms),
            8,
        )?;
        let shared = Arc::new(Shared {
            cfg: cfg.clone(),
            endpoint,
            client,
            env,
        });
        Self::build(shared, kind, Arc::new(NoopObserver))
    }

    fn build(
        shared: Arc<Shared>,
        kind: ObjectKind,
        observer: Arc<dyn StoreObserver>,
    ) -> StoreResult<Self> {
        let b = &shared.cfg.buckets;
        let name = match kind {
            ObjectKind::Capture => &b.captures,
            ObjectKind::Artifact => &b.artifacts,
            ObjectKind::Sample => &b.samples,
            ObjectKind::Profile => &b.profiles,
        };
        if !is_bucket_name(name) {
            return Err(StoreError::invalid(format!(
                "bucket name for {kind} must be 3-63 characters of a-z, 0-9, '.' and '-'"
            )));
        }
        let style = if shared.cfg.path_style {
            UrlStyle::Path
        } else {
            UrlStyle::VirtualHost
        };
        let bucket = Bucket::new(
            shared.endpoint.clone(),
            style,
            name.clone(),
            shared.cfg.region.clone(),
        )
        .map_err(|e| StoreError::invalid(format!("s3 bucket: {e}")))?;
        Ok(Self {
            shared,
            kind,
            bucket,
            observer,
            listing: MAX_VERSIONS,
        })
    }

    /// The same store reporting to `observer`.
    pub fn with_observer(mut self, observer: Arc<dyn StoreObserver>) -> Self {
        self.observer = observer;
        self
    }

    /// A store for another bucket, sharing the HTTP client and observer.
    pub fn for_kind(&self, kind: ObjectKind) -> StoreResult<Self> {
        let other = Self::build(self.shared.clone(), kind, self.observer.clone())?;
        Ok(other.with_versions_per_listing(self.listing))
    }

    /// The same store listing at most `max` versions of an object at a time (1 to
    /// [`MAX_VERSIONS`], the default). A purge goes on round after round, so a smaller number
    /// only bounds what one round holds.
    pub fn with_versions_per_listing(mut self, max: usize) -> Self {
        self.listing = max.clamp(1, MAX_VERSIONS);
        self
    }

    /// Bucket name.
    pub fn bucket_name(&self) -> &str {
        self.bucket.name()
    }

    /// Object class of the bucket.
    pub fn kind(&self) -> ObjectKind {
        self.kind
    }

    /// The key of the object with digest `sha256`.
    pub fn key(&self, sha256: &Sha256Digest) -> String {
        object_key(&self.shared.cfg.key_prefix, sha256)
    }

    /// Creates the bucket (with object lock when [`S3Config::object_lock`] is set). Returns
    /// whether it was created; an existing bucket of ours is not an error.
    pub async fn ensure_bucket(&self) -> StoreResult<bool> {
        // Some services (and AWS in us-east-1) answer 200 to re-creating an owned bucket, so
        // look first.
        let head = Request::new("head_bucket", Method::Head, self.bucket.base_url().clone());
        let resp = self.call(head).await?;
        if resp.status().is_success() {
            return Ok(false);
        }
        if resp.status() != 404 {
            return Err(read_failure("head_bucket", resp).await.error);
        }
        let mut req = Request::new("create_bucket", Method::Put, self.bucket.base_url().clone());
        if self.shared.cfg.object_lock.is_some() {
            req = req.header("x-amz-bucket-object-lock-enabled", "true");
        }
        if self.shared.cfg.region != "us-east-1" {
            req = req.body(Bytes::from(format!(
                "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
                super::lifecycle::xml_escape(&self.shared.cfg.region)
            )));
        }
        let resp = self.call(req).await?;
        if resp.status().is_success() {
            return Ok(true);
        }
        let f = read_failure("create_bucket", resp).await;
        if f.status == 409 && f.code == "BucketAlreadyOwnedByYou" {
            Ok(false)
        } else {
            Err(f.error)
        }
    }

    /// Replaces the bucket's lifecycle configuration with the rules derived from `policy`
    /// (see [`lifecycle_rules`]).
    pub async fn apply_lifecycle(&self, policy: &RetentionPolicy) -> StoreResult<()> {
        self.put_lifecycle(&lifecycle_rules(
            policy,
            self.kind,
            &self.shared.cfg.key_prefix,
        ))
        .await
    }

    async fn put_lifecycle(&self, rules: &[LifecycleRule]) -> StoreResult<()> {
        let xml = Bytes::from(render_lifecycle_xml(rules));
        let req = Request::new("lifecycle", Method::Put, self.bucket.base_url().clone())
            .query("lifecycle", "")
            .header("content-md5", md5_b64(&xml))
            .body(xml);
        self.expect_success(req).await.map(drop)
    }

    /// [`ObjectStoreExt::remove_delete_rules`]: the rules of `policy`, when the bucket holds
    /// the one an older version set to expire captures.
    async fn drop_expiry(&self, policy: &RetentionPolicy) -> StoreResult<()> {
        let held = self.lifecycle_xml().await?;
        let expires = held.as_deref().is_some_and(|xml| {
            parse_lifecycle_xml(xml)
                .iter()
                .any(|r| r.id == CAPTURES_EXPIRY_RULE)
        });
        if !expires {
            return Ok(());
        }
        self.apply_lifecycle(policy).await
    }

    /// The bucket's lifecycle configuration document, if any.
    pub async fn lifecycle_xml(&self) -> StoreResult<Option<String>> {
        let req = Request::new("lifecycle", Method::Get, self.bucket.base_url().clone())
            .query("lifecycle", "");
        let resp = self.call(req).await?;
        if resp.status().is_success() {
            return Ok(Some(bounded_text(resp, MAX_XML).await));
        }
        let f = read_failure("lifecycle", resp).await;
        if f.status == 404 {
            Ok(None)
        } else {
            Err(f.error)
        }
    }

    fn sign(&self, req: &Request) -> Url {
        let mut query: Vec<(&str, &str)> = req
            .query
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        query.sort_unstable();
        let mut headers: Vec<(&str, &str)> = req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        headers.sort_unstable();
        let cfg = &self.shared.cfg;
        let now = Timestamp::now(self.shared.env.as_ref()).unix_nanos();
        let date = jiff::Timestamp::from_nanosecond(now).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        rusty_s3::signing::sign(
            &date,
            req.method,
            req.url.clone(),
            &cfg.access_key_id,
            cfg.secret_access_key.expose(),
            None,
            &cfg.region,
            cfg.presign_seconds.clamp(1, 604_800),
            query.into_iter(),
            headers.into_iter(),
        )
    }

    async fn send(&self, req: &Request) -> StoreResult<reqwest::Response> {
        let attempts = if req.retry { MAX_ATTEMPTS } else { 1 };
        let timeout = Duration::from_millis(self.shared.cfg.request_timeout_ms.max(1));
        let mut attempt = 0u32;
        loop {
            attempt = attempt.saturating_add(1);
            let method = match req.method {
                Method::Head => reqwest::Method::HEAD,
                Method::Get => reqwest::Method::GET,
                Method::Post => reqwest::Method::POST,
                Method::Put => reqwest::Method::PUT,
                Method::Delete => reqwest::Method::DELETE,
            };
            let mut rb = self
                .shared
                .client
                .request(method, self.sign(req))
                .timeout(timeout);
            for (k, v) in &req.headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            if matches!(req.method, Method::Put | Method::Post) {
                rb = rb.body(req.body.clone().unwrap_or_default());
            }
            let outcome = rb.send().await;
            let transient = match &outcome {
                Ok(r) => matches!(r.status().as_u16(), 408 | 429 | 500 | 502 | 503 | 504),
                Err(e) => transport_error(e).is_retryable(),
            };
            if transient && attempt < attempts {
                self.observer.retry(Backend::S3, req.op, attempt);
                tokio::time::sleep(Duration::from_millis(100u64 << attempt.min(6))).await;
                continue;
            }
            return outcome.map_err(|e| transport_error(&e));
        }
    }

    async fn call(&self, req: Request) -> StoreResult<reqwest::Response> {
        let start = self.shared.env.monotonic();
        let r = self.send(&req).await;
        let ok = matches!(&r, Ok(resp) if resp.status().is_success() || resp.status() == 404);
        let elapsed = self.shared.env.monotonic().saturating_sub(start);
        self.observer.operation(Backend::S3, req.op, elapsed, ok);
        r
    }

    async fn expect_success(&self, req: Request) -> StoreResult<reqwest::Response> {
        let op = req.op;
        let resp = self.call(req).await?;
        if resp.status().is_success() {
            Ok(resp)
        } else {
            Err(read_failure(op, resp).await.error)
        }
    }

    /// Headers of every object write.
    fn write_headers(&self) -> Vec<(String, String)> {
        let cfg = &self.shared.cfg;
        let mut h = vec![(
            "content-type".to_owned(),
            "application/octet-stream".to_owned(),
        )];
        match &cfg.sse {
            SseConfig::None => {}
            SseConfig::S3 => h.push(("x-amz-server-side-encryption".into(), "AES256".into())),
            SseConfig::Kms { key_id } => {
                h.push(("x-amz-server-side-encryption".into(), "aws:kms".into()));
                if let Some(k) = key_id {
                    h.push((
                        "x-amz-server-side-encryption-aws-kms-key-id".into(),
                        k.clone(),
                    ));
                }
            }
        }
        if let Some(lock) = cfg.object_lock {
            let mode = match lock.mode {
                ObjectLockMode::Governance => "GOVERNANCE",
                ObjectLockMode::Compliance => "COMPLIANCE",
            };
            let now_s = Timestamp::now(self.shared.env.as_ref())
                .unix_millis()
                .div_euclid(1000);
            let until_s = now_s.saturating_add(i64::from(lock.retain_days).saturating_mul(86_400));
            let until = jiff::Timestamp::from_second(until_s)
                .unwrap_or(jiff::Timestamp::MAX)
                .to_string();
            h.push(("x-amz-object-lock-mode".into(), mode.into()));
            h.push(("x-amz-object-lock-retain-until-date".into(), until));
        }
        h
    }

    /// Size and modification time of `key`, or `None`.
    async fn head_key(&self, key: &str) -> StoreResult<Option<(u64, Option<Timestamp>)>> {
        let req = Request::new("head", Method::Head, self.bucket.object_url(key));
        let resp = self.call(req).await?;
        match resp.status().as_u16() {
            404 => Ok(None),
            s if (200..300).contains(&s) => {
                let size = header(&resp, "content-length")
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(|| StoreError::Rejected("S3 head: no Content-Length".into()))?;
                let modified = header(&resp, "last-modified").and_then(|v| {
                    jiff::fmt::rfc2822::DateTimeParser::new()
                        .parse_timestamp(v)
                        .ok()
                        .and_then(|t| Timestamp::from_unix_nanos(t.as_nanosecond()))
                });
                Ok(Some((size, modified)))
            }
            _ => Err(read_failure("head", resp).await.error),
        }
    }

    /// The key of the marker of [`ObjectStoreExt::seen_again`].
    fn seen_key(&self, sha256: &Sha256Digest) -> String {
        format!("{}{SEEN_SUFFIX}", self.key(sha256))
    }

    /// Called when a capture is offered that the store already holds. Says so before the
    /// caller is told it is stored, then looks that it is still there: retention may have been
    /// about to take it. `false` when it has to be written: it is gone, or the mark cannot be
    /// written (writing the object again renews its date, which retention reads as well).
    ///
    /// A mark of the last day is left as it is: retention reads marks over a week, and on a
    /// versioned bucket each writing is one more version.
    async fn found_again(&self, sha256: &Sha256Digest) -> StoreResult<bool> {
        if self.kind != ObjectKind::Capture {
            return Ok(true);
        }
        let day_ago = Timestamp::now(self.shared.env.as_ref()).checked_sub(MARKED_LATELY);
        let lately = matches!(
            self.head_key(&self.seen_key(sha256)).await,
            Ok(Some((_, Some(at)))) if day_ago.is_some_and(|d| at > d)
        );
        if !lately {
            let marker = Bytes::from_static(b"seen");
            let digest = Sha256Digest::of(&marker);
            if let Err(e) = self
                .put_single(&self.seen_key(sha256), marker, &digest)
                .await
            {
                tracing::warn!(error = %e, "the re-offer mark is refused: the object is written again");
                return Ok(false);
            }
        }
        Ok(self.head_key(&self.key(sha256)).await?.is_some())
    }

    /// Removes every version of the mark of a purged object. A mark that stays is harmless.
    async fn purge_mark(&self, sha256: &Sha256Digest) {
        let key = self.seen_key(sha256);
        let removed = async {
            for v in self.versions_of(&key).await? {
                match &v.version_id {
                    Some(id) => self.delete_version(&key, id).await?,
                    None => self.delete_key(&key).await?,
                }
            }
            StoreResult::Ok(())
        };
        if let Err(e) = removed.await {
            tracing::warn!(error = %e, "the re-offer marker of a purged object stays");
        }
    }

    async fn require(&self, sha256: &Sha256Digest) -> StoreResult<String> {
        let key = self.key(sha256);
        if self.head_key(&key).await?.is_none() {
            return Err(StoreError::NotFound {
                kind: "object",
                id: sha256.to_hex(),
            });
        }
        Ok(key)
    }

    async fn put_single(&self, key: &str, data: Bytes, sha: &Sha256Digest) -> StoreResult<()> {
        let mut headers = self.write_headers();
        if self.shared.cfg.send_checksum {
            headers.push((
                "x-amz-checksum-sha256".into(),
                base64::engine::general_purpose::STANDARD.encode(sha.0),
            ));
        } else if self.shared.cfg.object_lock.is_some() {
            headers.push(("content-md5".into(), md5_b64(&data)));
        }
        let req = Request::new("put", Method::Put, self.bucket.object_url(key))
            .headers(headers)
            .body(data);
        self.expect_success(req).await.map(drop)
    }

    async fn create_multipart(&self, key: &str) -> StoreResult<String> {
        let req = Request::new(
            "create_multipart",
            Method::Post,
            self.bucket.object_url(key),
        )
        .query("uploads", "")
        .headers(self.write_headers());
        let resp = self.expect_success(req).await?;
        let text = bounded_text(resp, MAX_XML).await;
        let parsed = rusty_s3::actions::CreateMultipartUpload::parse_response(&text)
            .map_err(|e| StoreError::Rejected(format!("S3 create_multipart: {e}")))?;
        let id = parsed.upload_id();
        if id.is_empty() || id.len() > 1024 {
            return Err(StoreError::Rejected(
                "S3 create_multipart: bad upload id".into(),
            ));
        }
        Ok(id.to_owned())
    }

    async fn abort_multipart(&self, key: &str, upload_id: &str) {
        let req = Request::new(
            "abort_multipart",
            Method::Delete,
            self.bucket.object_url(key),
        )
        .query("uploadId", upload_id);
        if let Err(e) = self.expect_success(req).await {
            // The lifecycle rule removes abandoned uploads.
            tracing::warn!(error = %e, "abort of a multipart upload failed");
        }
    }

    async fn upload_parts(
        &self,
        key: &str,
        upload_id: &str,
        parts: &mut Parts,
    ) -> StoreResult<Vec<String>> {
        let mut etags = Vec::new();
        let mut number: u16 = 0;
        while let Some(part) = parts.next().await? {
            number = number.checked_add(1).filter(|n| *n <= MAX_PARTS).ok_or(
                StoreError::LimitExceeded {
                    what: "multipart parts",
                    limit: u64::from(MAX_PARTS),
                },
            )?;
            let mut req = Request::new("upload_part", Method::Put, self.bucket.object_url(key))
                .query("partNumber", number.to_string())
                .query("uploadId", upload_id);
            if self.shared.cfg.send_checksum {
                req = req.header("content-md5", md5_b64(&part));
            }
            let resp = self.expect_success(req.body(part)).await?;
            let etag = header(&resp, "etag")
                .filter(|e| !e.is_empty() && e.len() <= 256)
                .ok_or_else(|| StoreError::Rejected("S3 upload_part: no ETag".into()))?;
            etags.push(etag.to_owned());
        }
        Ok(etags)
    }

    async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        etags: &[String],
    ) -> StoreResult<()> {
        let body = rusty_s3::actions::CompleteMultipartUpload::new(
            &self.bucket,
            None,
            key,
            upload_id,
            etags.iter().map(String::as_str),
        )
        .body();
        let req = Request::new(
            "complete_multipart",
            Method::Post,
            self.bucket.object_url(key),
        )
        .query("uploadId", upload_id)
        .body(Bytes::from(body))
        .no_retry();
        let resp = self.expect_success(req).await?;
        error_in_body("complete_multipart", resp).await
    }

    /// Uploads `parts` to `key` in parts. Aborts (and stores nothing) on any failure or when
    /// the digest differs from `expected`.
    async fn multipart(
        &self,
        key: &str,
        parts: &mut Parts,
        opts: PutOptions,
    ) -> StoreResult<(Sha256Digest, u64)> {
        let upload_id = self.create_multipart(key).await?;
        let result = async {
            let etags = self.upload_parts(key, &upload_id, parts).await?;
            let (digest, size) = parts.finish();
            if etags.is_empty() {
                return Err(StoreError::invalid("multipart upload without parts"));
            }
            if let Some(expected) = opts.expected
                && expected != digest
            {
                return Err(StoreError::Integrity(format!(
                    "expected digest {expected}, received bytes with digest {digest}"
                )));
            }
            self.complete_multipart(key, &upload_id, &etags).await?;
            Ok((digest, size))
        }
        .await;
        if result.is_err() {
            self.abort_multipart(key, &upload_id).await;
        }
        result
    }

    async fn copy(&self, from: &str, to: &str) -> StoreResult<()> {
        let headers = self
            .write_headers()
            .into_iter()
            .filter(|(k, _)| k != "content-type")
            .collect();
        let source = format!("/{}/{}", self.bucket.name(), encode_key(from));
        let req = Request::new("copy", Method::Put, self.bucket.object_url(to))
            .headers(headers)
            .header("x-amz-copy-source", source);
        let resp = self.expect_success(req).await?;
        error_in_body("copy", resp).await
    }

    /// Copies `from` (of `size` bytes) to `to` with a multipart upload of `UploadPartCopy`
    /// parts (objects above the 5 GiB `CopyObject` limit). The new object gets this store's
    /// write headers (encryption, object lock). Aborts on any failure.
    async fn copy_multipart(&self, from: &str, to: &str, size: u64) -> StoreResult<()> {
        if size == 0 {
            return Err(StoreError::invalid("multipart copy of an empty object"));
        }
        let part = COPY_PART
            .max(size.div_ceil(u64::from(MAX_PARTS)))
            .max(MIN_PART);
        self.copy_in_parts(from, to, size, part).await
    }

    /// The multipart copy of [`Self::copy_multipart`] in parts of `part` bytes.
    async fn copy_in_parts(&self, from: &str, to: &str, size: u64, part: u64) -> StoreResult<()> {
        if part > COPY_LIMIT {
            return Err(StoreError::LimitExceeded {
                what: "multipart copy size",
                limit: COPY_LIMIT.saturating_mul(u64::from(MAX_PARTS)),
            });
        }
        let source = format!("/{}/{}", self.bucket.name(), encode_key(from));
        let upload_id = self.create_multipart(to).await?;
        let result = async {
            let mut etags = Vec::new();
            let mut start = 0u64;
            let mut number: u16 = 0;
            while start < size {
                number = number.checked_add(1).filter(|n| *n <= MAX_PARTS).ok_or(
                    StoreError::LimitExceeded {
                        what: "multipart parts",
                        limit: u64::from(MAX_PARTS),
                    },
                )?;
                let end = start.saturating_add(part).min(size);
                let req = Request::new("upload_part_copy", Method::Put, self.bucket.object_url(to))
                    .query("partNumber", number.to_string())
                    .query("uploadId", upload_id.clone())
                    .header("x-amz-copy-source", source.clone())
                    .header(
                        "x-amz-copy-source-range",
                        format!("bytes={start}-{}", end.saturating_sub(1)),
                    );
                let resp = self.expect_success(req).await?;
                let body = bounded_text(resp, 64 << 10).await;
                if body.contains("<Error>") {
                    let code = xml_text(&body, "Code").unwrap_or_default();
                    let msg = format!("S3 upload_part_copy: {code}");
                    return Err(if matches!(code.as_str(), "InternalError" | "SlowDown") {
                        StoreError::Unavailable(msg)
                    } else {
                        StoreError::Rejected(msg)
                    });
                }
                let etag = xml_text(&body, "ETag")
                    .map(|e| e.replace("&quot;", "\""))
                    .filter(|e| !e.is_empty() && e.len() <= 256)
                    .ok_or_else(|| StoreError::Rejected("S3 upload_part_copy: no ETag".into()))?;
                etags.push(etag);
                start = end;
            }
            self.complete_multipart(to, &upload_id, &etags).await
        }
        .await;
        if result.is_err() {
            self.abort_multipart(to, &upload_id).await;
        }
        result
    }

    async fn delete_key(&self, key: &str) -> StoreResult<()> {
        let req = Request::new("delete", Method::Delete, self.bucket.object_url(key));
        let resp = self.call(req).await?;
        if resp.status().is_success() || resp.status() == 404 {
            Ok(())
        } else {
            Err(read_failure("delete", resp).await.error)
        }
    }

    fn staging_key(&self) -> String {
        let nonce: [u8; 16] = rsh_base::random_array(self.shared.env.as_ref());
        format!(
            "{}{STAGING_DIR}{}",
            self.shared.cfg.key_prefix,
            hex::encode(nonce)
        )
    }

    /// GET of `key`: announced length and raw body, or `None`.
    async fn get_raw(&self, key: &str) -> StoreResult<Option<(Option<u64>, ByteStream)>> {
        let req = Request::new("get", Method::Get, self.bucket.object_url(key));
        let resp = self.call(req).await?;
        if resp.status() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(read_failure("get", resp).await.error);
        }
        let len = header(&resp, "content-length").and_then(|v| v.parse::<u64>().ok());
        let stream = resp
            .bytes_stream()
            .map(|r| r.map_err(|e| transport_error(&e)))
            .boxed();
        Ok(Some((len, stream)))
    }

    async fn get_bytes(&self, sha256: &Sha256Digest) -> StoreResult<Option<Bytes>> {
        let Some((len, raw)) = self.get_raw(&self.key(sha256)).await? else {
            return Ok(None);
        };
        let max = self.shared.cfg.max_in_memory_bytes;
        if len.is_some_and(|l| l > max) {
            return Err(StoreError::LimitExceeded {
                what: "in-memory object size (use get_stream)",
                limit: max,
            });
        }
        collect_bounded(verifying(raw, *sha256, len, max), max)
            .await
            .map(Some)
    }

    async fn put_bytes(&self, data: Bytes, opts: PutOptions) -> StoreResult<StoredObject> {
        let cfg = &self.shared.cfg;
        let size = len_u64(&data);
        if size > cfg.max_object_bytes {
            return Err(StoreError::LimitExceeded {
                what: "object size",
                limit: cfg.max_object_bytes,
            });
        }
        let sha256 = Sha256Digest::of(&data);
        if let Some(expected) = opts.expected
            && expected != sha256
        {
            return Err(StoreError::Integrity(format!(
                "expected digest {expected}, received bytes with digest {sha256}"
            )));
        }
        let key = self.key(&sha256);
        // Content addressing: an object of the right size under the key is this object (a
        // corrupted one is caught on read). Not rewriting it keeps object-lock versions few.
        if self.head_key(&key).await?.is_some_and(|(s, _)| s == size)
            && self.found_again(&sha256).await?
        {
            return Ok(StoredObject { sha256, size });
        }
        if size >= cfg.multipart_threshold.max(1) && size > cfg.part_size {
            let mut parts = Parts::new(data, futures::stream::empty().boxed(), cfg);
            let opts = PutOptions {
                expected: Some(sha256),
                ..opts
            };
            self.multipart(&key, &mut parts, opts).await?;
        } else {
            self.put_single(&key, data, &sha256).await?;
        }
        Ok(StoredObject { sha256, size })
    }

    async fn put_body(&self, mut body: ByteStream, opts: PutOptions) -> StoreResult<StoredObject> {
        let cfg = &self.shared.cfg;
        let threshold = cfg.multipart_threshold.max(1);
        let mut head = BytesMut::new();
        let mut ended = false;
        while len_u64(&head) < threshold {
            match body.next().await {
                Some(Ok(chunk)) => {
                    if len_u64(&head).saturating_add(len_u64(&chunk)) > cfg.max_object_bytes {
                        return Err(StoreError::LimitExceeded {
                            what: "object size",
                            limit: cfg.max_object_bytes,
                        });
                    }
                    head.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return Err(e),
                None => {
                    ended = true;
                    break;
                }
            }
        }
        if ended {
            return self.put_bytes(head.freeze(), opts).await;
        }
        let mut parts = Parts::new(head.freeze(), body, cfg);
        if let Some(expected) = opts.expected {
            let key = self.key(&expected);
            if self.head_key(&key).await?.is_some() && self.found_again(&expected).await? {
                // Stored already: read the body anyway to check the caller's claim.
                let (digest, size) = parts.drain().await?;
                if digest != expected {
                    return Err(StoreError::Integrity(format!(
                        "expected digest {expected}, received bytes with digest {digest}"
                    )));
                }
                return Ok(StoredObject {
                    sha256: expected,
                    size,
                });
            }
            let (sha256, size) = self.multipart(&key, &mut parts, opts).await?;
            return Ok(StoredObject { sha256, size });
        }
        // Digest unknown until the end: upload to a staging key, then copy into place (one
        // `CopyObject` up to 5 GiB, `UploadPartCopy` parts above).
        let staging = self.staging_key();
        let (sha256, size) = self.multipart(&staging, &mut parts, opts).await?;
        let key = self.key(&sha256);
        let placed = async {
            if self.head_key(&key).await?.is_some_and(|(s, _)| s == size)
                && self.found_again(&sha256).await?
            {
                return Ok(());
            }
            if size > COPY_LIMIT {
                return self.copy_multipart(&staging, &key, size).await;
            }
            self.copy(&staging, &key).await
        }
        .await;
        if let Err(e) = self.delete_key(&staging).await {
            tracing::warn!(error = %e, "staging object not deleted; the lifecycle rule will");
        }
        placed.map(|()| StoredObject { sha256, size })
    }

    async fn list_page(
        &self,
        after: Option<Sha256Digest>,
        limit: usize,
    ) -> StoreResult<Vec<ObjectInfo>> {
        let prefix = &self.shared.cfg.key_prefix;
        let dir = format!("{prefix}{OBJECTS_DIR}");
        let start_after = after.map(|d| object_key(prefix, &d));
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        while out.len() < limit {
            let page = limit.saturating_sub(out.len()).min(1000);
            let mut req = Request::new("list", Method::Get, self.bucket.base_url().clone())
                .query("list-type", "2")
                .query("prefix", dir.clone())
                .query("max-keys", page.to_string());
            if let Some(s) = &start_after {
                req = req.query("start-after", s.clone());
            }
            if let Some(t) = &token {
                req = req.query("continuation-token", t.clone());
            }
            let resp = self.expect_success(req).await?;
            let text = bounded_text(resp, MAX_XML).await;
            let parsed = rusty_s3::actions::ListObjectsV2::parse_response(&text)
                .map_err(|e| StoreError::Rejected(format!("S3 list: {e}")))?;
            for c in parsed.contents {
                if out.len() >= limit {
                    break;
                }
                if let Some(sha256) = digest_from_key(prefix, &c.key) {
                    out.push(ObjectInfo {
                        sha256,
                        size: c.size.unwrap_or(0),
                        last_modified: c.last_modified.as_deref().and_then(|s| {
                            s.parse::<jiff::Timestamp>()
                                .ok()
                                .and_then(|t| Timestamp::from_unix_nanos(t.as_nanosecond()))
                        }),
                    });
                }
            }
            match parsed.next_continuation_token {
                Some(t) if !t.is_empty() && t.len() <= 4096 => token = Some(t),
                _ => break,
            }
        }
        Ok(out)
    }

    /// `ListObjectVersions` restricted to `key`: its versions and delete markers, newest
    /// first, at most [`MAX_VERSIONS`] (or [`S3ObjectStore::with_versions_per_listing`]).
    async fn versions_of(&self, key: &str) -> StoreResult<Vec<ObjectVersion>> {
        let mut out = Vec::new();
        let mut markers: Option<(String, String)> = None;
        loop {
            let mut req =
                Request::new("list_versions", Method::Get, self.bucket.base_url().clone())
                    .query("versions", "")
                    .query("prefix", key)
                    .query("max-keys", "1000");
            if let Some((k, v)) = &markers {
                req = req.query("key-marker", k.clone());
                req = req.query("version-id-marker", v.clone());
            }
            let resp = self.expect_success(req).await?;
            let text = bounded_text(resp, MAX_XML).await;
            for (tag, block) in xml_blocks(&text, &["Version", "DeleteMarker"]) {
                if out.len() >= self.listing {
                    return Ok(out);
                }
                if xml_text(block, "Key").map(|k| xml_unescape(&k)).as_deref() != Some(key) {
                    continue;
                }
                out.push(ObjectVersion {
                    version_id: xml_text(block, "VersionId")
                        .filter(|v| !v.is_empty() && v.len() <= 1024),
                    size: xml_text(block, "Size")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0),
                    last_modified: xml_text(block, "LastModified").and_then(|s| {
                        s.parse::<jiff::Timestamp>()
                            .ok()
                            .and_then(|t| Timestamp::from_unix_nanos(t.as_nanosecond()))
                    }),
                    is_latest: xml_text(block, "IsLatest").as_deref() == Some("true"),
                    delete_marker: tag == "DeleteMarker",
                });
            }
            let truncated = xml_text(&text, "IsTruncated").as_deref() == Some("true");
            let next = (
                xml_text(&text, "NextKeyMarker").map(|k| xml_unescape(&k)),
                xml_text(&text, "NextVersionIdMarker"),
            );
            match next {
                (Some(k), Some(v)) if truncated && k == key && !v.is_empty() && v.len() <= 1024 => {
                    if markers.as_ref().is_some_and(|(_, last)| *last == v) {
                        // No progress: refuse to loop.
                        return Ok(out);
                    }
                    markers = Some((k, v));
                }
                _ => return Ok(out),
            }
        }
    }

    /// Deletes versions and delete markers of `key` in one request, at most [`DELETE_BATCH`]
    /// of them. A server that keeps every version of an object in one record rewrites it once
    /// for the request, not once for each. A version the server refuses fails the call (the
    /// others of the request may be gone).
    async fn delete_versions(&self, key: &str, version_ids: &[&str]) -> StoreResult<()> {
        let escape = super::lifecycle::xml_escape;
        let key = escape(key);
        let entries: String = version_ids
            .iter()
            .map(|id| {
                format!(
                    "<Object><Key>{key}</Key><VersionId>{}</VersionId></Object>",
                    escape(id)
                )
            })
            .collect();
        let body = Bytes::from(format!(
            "<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Quiet>true</Quiet>\
             {entries}</Delete>"
        ));
        let req = Request::new(
            "delete_versions",
            Method::Post,
            self.bucket.base_url().clone(),
        )
        .query("delete", "")
        .header("content-md5", md5_b64(&body))
        .body(body);
        let resp = self.expect_success(req).await?;
        delete_result(&bounded_text(resp, MAX_XML).await)
    }

    /// Deletes one version (or delete marker) of `key`.
    async fn delete_version(&self, key: &str, version_id: &str) -> StoreResult<()> {
        let req = Request::new(
            "delete_version",
            Method::Delete,
            self.bucket.object_url(key),
        )
        .query("versionId", version_id);
        let resp = self.call(req).await?;
        if resp.status().is_success() || resp.status() == 404 {
            Ok(())
        } else {
            Err(read_failure("delete_version", resp).await.error)
        }
    }

    async fn legal_hold_of(&self, key: &str) -> StoreResult<bool> {
        let req = Request::new("legal_hold", Method::Get, self.bucket.object_url(key))
            .query("legal-hold", "");
        let resp = self.call(req).await?;
        if resp.status().is_success() {
            let text = squeeze(&bounded_text(resp, 64 << 10).await);
            return Ok(text.contains("<Status>ON</Status>"));
        }
        let f = read_failure("legal_hold", resp).await;
        match (f.status, f.code.as_str()) {
            (404, "NoSuchKey") => Err(f.error),
            // No lock configuration on the bucket or object: no hold.
            (404, _) | (400, "InvalidRequest") | (400, "ObjectLockConfigurationNotFoundError") => {
                Ok(false)
            }
            _ => Err(f.error),
        }
    }
}

impl ObjectStore for S3ObjectStore {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        Box::pin(async move { Ok(self.put_bytes(data, PutOptions::default()).await?) })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move { Ok(self.get_bytes(sha256).await?) })
    }

    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { Ok(self.head_key(&self.key(sha256)).await?.is_some()) })
    }
}

impl ObjectStoreExt for S3ObjectStore {
    fn apply_retention<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            policy.validate().map_err(StoreError::invalid)?;
            self.apply_lifecycle(policy).await
        })
    }

    fn remove_delete_rules<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.drop_expiry(policy))
    }

    fn retention_drift<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move {
            let expected = lifecycle_rules(policy, self.kind, &self.shared.cfg.key_prefix);
            Ok(match self.lifecycle_xml().await? {
                Some(xml) => {
                    lifecycle_differences(self.bucket_name(), &expected, &parse_lifecycle_xml(&xml))
                }
                None => vec![format!(
                    "{}: the bucket has no lifecycle configuration",
                    self.bucket_name()
                )],
            })
        })
    }

    fn put_with<'a>(
        &'a self,
        data: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>> {
        Box::pin(self.put_bytes(data, opts))
    }

    fn put_stream<'a>(
        &'a self,
        body: ByteStream,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>> {
        Box::pin(self.put_body(body, opts))
    }

    fn get_stream<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ByteStream>>> {
        Box::pin(async move {
            let max = self.shared.cfg.max_object_bytes;
            Ok(self
                .get_raw(&self.key(sha256))
                .await?
                .map(|(len, raw)| verifying(raw, *sha256, len, max)))
        })
    }

    fn head<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ObjectInfo>>> {
        Box::pin(async move {
            Ok(self
                .head_key(&self.key(sha256))
                .await?
                .map(|(size, last_modified)| ObjectInfo {
                    sha256: *sha256,
                    size,
                    last_modified,
                }))
        })
    }

    fn seen_again<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<Timestamp>>> {
        Box::pin(async move {
            Ok(self
                .head_key(&self.seen_key(sha256))
                .await?
                .and_then(|(_, at)| at))
        })
    }

    fn delete<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move {
            let key = self.key(sha256);
            if self.head_key(&key).await?.is_none() {
                return Ok(false);
            }
            if self.shared.cfg.object_lock.is_some() && self.legal_hold_of(&key).await? {
                return Err(StoreError::Forbidden(format!(
                    "object {sha256} is under legal hold"
                )));
            }
            self.delete_key(&key).await?;
            if self.kind == ObjectKind::Capture
                && let Err(e) = self.delete_key(&self.seen_key(sha256)).await
            {
                tracing::warn!(error = %e, "the re-offer marker of a deleted object stays");
            }
            Ok(true)
        })
    }

    fn versions<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Vec<ObjectVersion>>> {
        Box::pin(async move { self.versions_of(&self.key(sha256)).await })
    }

    fn purge_versions<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let key = self.key(sha256);
            let versions = self.versions_of(&key).await?;
            if versions.is_empty() {
                return Ok(0);
            }
            let live = versions.iter().any(|v| v.is_latest && !v.delete_marker);
            if live && self.shared.cfg.object_lock.is_some() && self.legal_hold_of(&key).await? {
                return Err(StoreError::Forbidden(format!(
                    "object {sha256} is under legal hold"
                )));
            }
            let mut removed = 0u64;
            let mut versions = versions;
            // A listing gives at most `listing` versions of a key: delete what is listed and
            // list again until nothing is left.
            for round in 1.. {
                let gone: HashSet<Option<String>> =
                    versions.into_iter().map(|v| v.version_id).collect();
                let ids: Vec<&str> = gone.iter().flatten().map(String::as_str).collect();
                for batch in ids.chunks(DELETE_BATCH) {
                    self.delete_versions(&key, batch).await?;
                    removed = removed.saturating_add(batch.len() as u64);
                }
                // A listing without version identifiers: the object itself.
                if gone.contains(&None) {
                    self.delete_key(&key).await?;
                    removed = removed.saturating_add(1);
                }
                versions = self.versions_of(&key).await?;
                if versions.is_empty() {
                    break;
                }
                if versions.iter().any(|v| gone.contains(&v.version_id)) {
                    return Err(StoreError::Unavailable(format!(
                        "object {sha256}: the store still lists versions it said it deleted"
                    )));
                }
                if round >= MAX_PURGE_ROUNDS {
                    return Err(StoreError::LimitExceeded {
                        what: "versions purged in one call",
                        limit: removed,
                    });
                }
            }
            if self.kind == ObjectKind::Capture {
                self.purge_mark(sha256).await;
            }
            Ok(removed)
        })
    }

    fn list<'a>(
        &'a self,
        after: Option<Sha256Digest>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ObjectInfo>>> {
        Box::pin(self.list_page(after, limit))
    }

    fn set_legal_hold<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
        on: bool,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let key = self.require(sha256).await?;
            let body = Bytes::from(format!(
                "<LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{}</Status>\
                 </LegalHold>",
                if on { "ON" } else { "OFF" }
            ));
            let req = Request::new("legal_hold", Method::Put, self.bucket.object_url(&key))
                .query("legal-hold", "")
                .header("content-md5", md5_b64(&body))
                .body(body);
            self.expect_success(req).await.map(drop)
        })
    }

    fn legal_hold<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move {
            let key = self.require(sha256).await?;
            self.legal_hold_of(&key).await
        })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let start = self.shared.env.monotonic();
            let req = Request::new("head_bucket", Method::Head, self.bucket.base_url().clone());
            let outcome = self.call(req).await;
            let elapsed = self.shared.env.monotonic().saturating_sub(start);
            let mut r = HealthReport::new(Backend::S3, elapsed);
            match outcome {
                Ok(resp) => {
                    r.reachable = true;
                    match resp.status().as_u16() {
                        s if (200..300).contains(&s) => r.schema_current = true,
                        404 => {
                            r.detail = Some(format!("bucket {} does not exist", self.bucket.name()))
                        }
                        s => r.detail = Some(format!("HEAD bucket answered HTTP {s}")),
                    }
                }
                Err(e) => r.detail = Some(e.to_string()),
            }
            r
        })
    }
}

/// Splits a body into parts of exactly `part_size` bytes (the last one shorter), hashing and
/// counting them, with at most one part buffered.
struct Parts {
    carry: Bytes,
    stream: ByteStream,
    ended: bool,
    part_size: usize,
    max: u64,
    received: u64,
    emitted: u64,
    hasher: Sha256,
}

impl Parts {
    fn new(head: Bytes, stream: ByteStream, cfg: &S3Config) -> Self {
        Self {
            received: len_u64(&head),
            carry: head,
            stream,
            ended: false,
            part_size: usize::try_from(cfg.part_size).unwrap_or(5 << 20),
            max: cfg.max_object_bytes,
            emitted: 0,
            hasher: Sha256::new(),
        }
    }

    async fn next(&mut self) -> StoreResult<Option<Bytes>> {
        let mut acc = BytesMut::new();
        loop {
            if !self.carry.is_empty() {
                if acc.is_empty() && self.carry.len() >= self.part_size {
                    let part = self.carry.split_to(self.part_size);
                    return Ok(Some(self.emit(part)));
                }
                let take = self
                    .part_size
                    .saturating_sub(acc.len())
                    .min(self.carry.len());
                acc.extend_from_slice(&self.carry.split_to(take));
                if acc.len() >= self.part_size {
                    return Ok(Some(self.emit(acc.freeze())));
                }
                continue;
            }
            if self.ended {
                return Ok((!acc.is_empty()).then(|| self.emit(acc.freeze())));
            }
            match self.stream.next().await {
                Some(Ok(chunk)) => {
                    self.received = self.received.saturating_add(len_u64(&chunk));
                    if self.received > self.max {
                        return Err(StoreError::LimitExceeded {
                            what: "object size",
                            limit: self.max,
                        });
                    }
                    self.carry = chunk;
                }
                Some(Err(e)) => return Err(e),
                None => self.ended = true,
            }
        }
    }

    fn emit(&mut self, part: Bytes) -> Bytes {
        self.hasher.update(&part);
        self.emitted = self.emitted.saturating_add(len_u64(&part));
        part
    }

    fn finish(&mut self) -> (Sha256Digest, u64) {
        let d = Sha256Digest(std::mem::take(&mut self.hasher).finalize().into());
        (d, self.emitted)
    }

    async fn drain(&mut self) -> StoreResult<(Sha256Digest, u64)> {
        while self.next().await?.is_some() {}
        Ok(self.finish())
    }
}

async fn read_failure(op: &'static str, resp: reqwest::Response) -> S3Failure {
    let status = resp.status().as_u16();
    let body = bounded_text(resp, 4096).await;
    let code = xml_text(&body, "Code").unwrap_or_default();
    let message = xml_text(&body, "Message").unwrap_or_default();
    let msg = format!("S3 {op}: HTTP {status} {code} {message}");
    let msg = msg.trim_end().to_owned();
    let error = match status {
        401 | 403 => StoreError::Forbidden(msg),
        408 | 429 | 500..=599 => StoreError::Unavailable(msg),
        409 => StoreError::Constraint(msg),
        _ => StoreError::Rejected(msg),
    };
    S3Failure {
        status,
        code,
        error,
    }
}

/// `CompleteMultipartUpload` and `CopyObject` can answer 200 with an error document.
async fn error_in_body(op: &'static str, resp: reqwest::Response) -> StoreResult<()> {
    let body = bounded_text(resp, 64 << 10).await;
    if body.contains("<Error>") {
        let code = xml_text(&body, "Code").unwrap_or_default();
        let msg = format!("S3 {op}: {code}");
        return Err(if matches!(code.as_str(), "InternalError" | "SlowDown") {
            StoreError::Unavailable(msg)
        } else {
            StoreError::Rejected(msg)
        });
    }
    Ok(())
}

/// What a multi-object delete answered. Every entry not reported as an error is gone, and an
/// entry that was not there counts as gone.
fn delete_result(body: &str) -> StoreResult<()> {
    let codes: Vec<String> = xml_blocks(body, &["Error"])
        .into_iter()
        .map(|(_, e)| xml_text(e, "Code").unwrap_or_default())
        .filter(|c| c != "NoSuchVersion" && c != "NoSuchKey")
        .collect();
    // A retention or a hold is the answer that matters, whatever else failed.
    let refused = codes.iter().find(|c| *c == "AccessDenied");
    if let Some(code) = refused.or_else(|| codes.first()) {
        let msg = format!("S3 delete_versions: {code}");
        return Err(match code.as_str() {
            "AccessDenied" => StoreError::Forbidden(msg),
            "InternalError" | "SlowDown" | "ServiceUnavailable" => StoreError::Unavailable(msg),
            _ => StoreError::Rejected(msg),
        });
    }
    let body = body.trim_end();
    let whole = body.ends_with("</DeleteResult>")
        || (body.contains("<DeleteResult") && body.ends_with("/>"));
    if whole {
        Ok(())
    } else {
        Err(StoreError::Unavailable(
            "S3 delete_versions: the answer is not a whole DeleteResult".into(),
        ))
    }
}

/// The `<tag>…</tag>` blocks of `body` whose tag is one of `tags`, in document order.
fn xml_blocks<'b>(body: &'b str, tags: &[&'static str]) -> Vec<(&'static str, &'b str)> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let next = tags
            .iter()
            .filter_map(|t| rest.find(&format!("<{t}>")).map(|i| (i, *t)))
            .min_by_key(|(i, _)| *i);
        let Some((i, tag)) = next else {
            return out;
        };
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let Some(after) = rest.get(i.saturating_add(open.len())..) else {
            return out;
        };
        let Some(end) = after.find(&close) else {
            return out;
        };
        if let Some(block) = after.get(..end) {
            out.push((tag, block));
        }
        match after.get(end.saturating_add(close.len())..) {
            Some(r) => rest = r,
            None => return out,
        }
    }
}

/// The five predefined XML entities.
fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Text of the first `<tag>` element, bounded and without control characters.
fn xml_text(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)?.checked_add(open.len())?;
    let rest = body.get(start..)?;
    let end = rest.find(&close)?;
    let text: String = rest
        .get(..end)?
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Some(text)
}

/// The XML with whitespace between elements removed.
fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn header<'r>(resp: &'r reqwest::Response, name: &str) -> Option<&'r str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

fn md5_b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(Md5::digest(data))
}

/// Percent-encodes a key for `x-amz-copy-source` (unreserved characters and `/` kept).
fn encode_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// S3 bucket naming rules (the subset that is also a valid DNS label sequence).
fn is_bucket_name(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
        && !s.contains("..")
}

#[cfg(test)]
mod copy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn store(cfg: S3Config) -> StoreResult<S3ObjectStore> {
        S3ObjectStore::new(&cfg, ObjectKind::Capture, Arc::new(TestEnv::default()))
    }

    #[test]
    fn a_multi_object_delete_answer_is_read() {
        let ns = r#"xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;
        // As RustFS 1.0.7 answered for a version under retention (HTTP 200).
        let refused = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult {ns}><Error><Code>AccessDenied\
             </Code><Key>l</Key><Message>Access Denied.</Message><VersionId>ba2d9c17</VersionId>\
             </Error></DeleteResult>"
        );
        assert!(matches!(
            delete_result(&refused),
            Err(StoreError::Forbidden(_))
        ));
        let errors = |codes: &[&str]| {
            let list: String = codes
                .iter()
                .map(|c| format!("<Error><Key>k</Key><Code>{c}</Code></Error>"))
                .collect();
            delete_result(&format!("<DeleteResult {ns}>{list}</DeleteResult>"))
        };
        assert!(errors(&[]).is_ok());
        assert!(errors(&["NoSuchVersion", "NoSuchKey"]).is_ok());
        assert!(matches!(
            errors(&["SlowDown", "AccessDenied"]),
            Err(StoreError::Forbidden(_))
        ));
        assert!(matches!(
            errors(&["InternalError"]),
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            errors(&["MalformedXML"]),
            Err(StoreError::Rejected(_))
        ));
        assert!(delete_result(&format!("<DeleteResult {ns}/>")).is_ok());
        // A request refused as a whole, and answers that are cut or are something else.
        assert!(matches!(
            delete_result("<Error><Code>SlowDown</Code></Error>"),
            Err(StoreError::Unavailable(_))
        ));
        for partial in [
            "",
            "<DeleteResult><Deleted><Key>k</Key></Deleted>",
            "<html/>",
        ] {
            assert!(
                matches!(delete_result(partial), Err(StoreError::Unavailable(_))),
                "{partial:?}"
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn a_multi_object_delete_answer_of_any_bytes_does_not_panic(body in ".{0,300}") {
            let _ = delete_result(&body);
        }
    }

    #[test]
    fn validates_configuration() {
        assert!(store(S3Config::default()).is_ok());
        for bad in [
            S3Config {
                endpoint: "ftp://x".into(),
                ..S3Config::default()
            },
            S3Config {
                part_size: 1 << 20,
                ..S3Config::default()
            },
            S3Config {
                key_prefix: "a\nb".into(),
                ..S3Config::default()
            },
            S3Config {
                sse: SseConfig::Kms {
                    key_id: Some("k\r\ny".into()),
                },
                ..S3Config::default()
            },
        ] {
            assert!(store(bad).is_err());
        }
        let mut cfg = S3Config::default();
        cfg.buckets.captures = "Bad_Name".into();
        assert!(store(cfg).is_err());
    }

    #[test]
    fn debug_hides_secrets() {
        let cfg = S3Config {
            secret_access_key: crate::config::Secret::new("very-secret"),
            ..S3Config::default()
        };
        let s = store(cfg).unwrap();
        assert!(!format!("{s:?}").contains("very-secret"));
    }

    #[test]
    fn helpers() {
        assert_eq!(encode_key("a/b c+d"), "a/b%20c%2Bd");
        assert!(is_bucket_name("rsh-captures"));
        assert!(!is_bucket_name("-x-"));
        assert!(!is_bucket_name("a..b"));
        assert_eq!(
            xml_text("<Error><Code>NoSuchKey</Code></Error>", "Code").as_deref(),
            Some("NoSuchKey")
        );
        assert_eq!(xml_text("<Code>unterminated", "Code"), None);
        assert_eq!(squeeze("<a>\n  <b>x</b>\n</a>"), "<a><b>x</b></a>");
    }

    #[test]
    fn write_headers_follow_config() {
        let cfg = S3Config {
            sse: SseConfig::Kms {
                key_id: Some("key-1".into()),
            },
            object_lock: Some(crate::config::ObjectLockConfig {
                mode: ObjectLockMode::Compliance,
                retain_days: 1,
            }),
            ..S3Config::default()
        };
        let s = store(cfg).unwrap();
        let h = s.write_headers();
        let get = |k: &str| h.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("x-amz-server-side-encryption"), Some("aws:kms"));
        assert_eq!(
            get("x-amz-server-side-encryption-aws-kms-key-id"),
            Some("key-1")
        );
        assert_eq!(get("x-amz-object-lock-mode"), Some("COMPLIANCE"));
        // TestEnv starts at 2026-01-01T00:00:00Z; one day later.
        assert_eq!(
            get("x-amz-object-lock-retain-until-date"),
            Some("2026-01-02T00:00:00Z")
        );
        assert_eq!(
            get("x-amz-tagging"),
            None,
            "nothing marks an object to expire"
        );
    }

    #[tokio::test]
    async fn parts_split_exactly() {
        let cfg = S3Config::default();
        let part = usize::try_from(cfg.part_size).unwrap();
        let head = Bytes::from(vec![1u8; part / 2]);
        let rest: Vec<StoreResult<Bytes>> = vec![
            Ok(Bytes::from(vec![2u8; part])),
            Ok(Bytes::new()),
            Ok(Bytes::from(vec![3u8; part + 7])),
        ];
        let mut p = Parts::new(head, futures::stream::iter(rest).boxed(), &cfg);
        let mut sizes = Vec::new();
        let mut all = Vec::new();
        while let Some(x) = p.next().await.unwrap() {
            sizes.push(x.len());
            all.extend_from_slice(&x);
        }
        let total = part / 2 + part + part + 7;
        assert_eq!(sizes, vec![part, part, total - 2 * part]);
        let (d, n) = p.finish();
        assert_eq!(n, u64::try_from(total).unwrap());
        assert_eq!(d, Sha256Digest::of(&all));
    }
}
