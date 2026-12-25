//! JetStream key-value buckets behind [`KvStore`].

use std::collections::BTreeSet;
use std::time::Duration;

use async_nats::jetstream;
use async_nats::jetstream::consumer::{DeliverPolicy, ReplayPolicy, push};
use async_nats::jetstream::kv::{Operation, Store};
use async_nats::jetstream::message::PublishMessage;
use async_nats::{HeaderMap, HeaderValue, header};
use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;

use super::{map_publish_error, server_limit};
use crate::error::BusError;
use crate::subject::{validate_key, validate_key_pattern, validate_name};
use crate::traits::{KeyListing, KvEntry, KvEvent, KvStore, ttl_secs};

/// A JetStream key-value bucket.
///
/// Writes are published directly (instead of through `async_nats`' helpers) so that every
/// write can carry a per-key TTL. Requires NATS server 2.11 or later for TTLs.
pub struct JetStreamKv {
    js: jetstream::Context,
    store: Store,
    bucket: String,
    per_key_ttl: bool,
    max_value: usize,
    /// Prepended to write subjects when the bucket is reached through a JetStream domain or
    /// API prefix (as `async_nats`' own writes do).
    write_prefix: Option<String>,
}

impl JetStreamKv {
    /// Opens an existing bucket through the default JetStream API (`$JS.API`).
    pub async fn open(js: &jetstream::Context, bucket: &str) -> Result<Self, BusError> {
        Self::open_with_prefix(js, bucket, None).await
    }

    /// Opens an existing bucket through a context built with the JetStream API prefix
    /// `api_prefix` (`$JS.<domain>.API` for a domain; `None` for `$JS.API`). Must name the
    /// prefix `js` was built with.
    pub async fn open_with_prefix(
        js: &jetstream::Context,
        bucket: &str,
        api_prefix: Option<&str>,
    ) -> Result<Self, BusError> {
        validate_name(bucket)?;
        let store = js.get_key_value(bucket).await.map_err(|e| {
            let text = e.to_string();
            if text.contains("not found") {
                BusError::BucketNotFound(bucket.to_owned())
            } else {
                BusError::Backend(format!("open bucket {bucket}: {text}"))
            }
        })?;
        let cfg = &store.stream.cached_info().config;
        let per_key_ttl = cfg.allow_message_ttl;
        let max_value = usize::try_from(cfg.max_message_size).unwrap_or(0);
        let write_prefix = match api_prefix {
            Some(p) if store.use_jetstream_prefix && p != "$JS.API" => Some(p.to_owned()),
            _ => None,
        };
        Ok(Self {
            js: js.clone(),
            store,
            bucket: bucket.to_owned(),
            per_key_ttl,
            max_value,
            write_prefix,
        })
    }

    fn subject(&self, key: &str) -> String {
        let prefix = self.store.put_prefix.as_ref().unwrap_or(&self.store.prefix);
        match &self.write_prefix {
            Some(api) => format!("{api}.{prefix}{key}"),
            None => format!("{prefix}{key}"),
        }
    }

    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        expected: Option<u64>,
    ) -> Result<u64, BusError> {
        validate_key(key)?;
        if ttl.is_some() && !self.per_key_ttl {
            return Err(BusError::TtlNotEnabled(self.bucket.clone()));
        }
        if self.max_value > 0 && value.len() > self.max_value {
            return Err(BusError::TooLarge {
                size: value.len(),
                limit: self.max_value,
            });
        }
        let mut headers = HeaderMap::new();
        if let Some(rev) = expected {
            headers.insert(
                header::NATS_EXPECTED_LAST_SUBJECT_SEQUENCE,
                HeaderValue::from(rev),
            );
        }
        if let Some(ttl) = ttl {
            headers.insert(header::NATS_MESSAGE_TTL, HeaderValue::from(ttl_secs(ttl)));
        }
        let subject = self.subject(key);
        let size = value.len();
        let limit = if self.max_value > 0 {
            self.max_value
        } else {
            server_limit(&self.js)
        };
        let fut = self
            .js
            .send_publish(
                subject.clone(),
                PublishMessage::build().payload(value).headers(headers),
            )
            .await
            .map_err(|e| map_publish_error(&e, &subject, size, limit))?;
        let ack = fut
            .await
            .map_err(|e| match map_publish_error(&e, &subject, size, limit) {
                BusError::KvConflict(_) => BusError::KvConflict(key.to_owned()),
                other => other,
            })?;
        Ok(ack.sequence)
    }
}

#[async_trait]
impl KvStore for JetStreamKv {
    async fn get(&self, key: &str) -> Result<Option<KvEntry>, BusError> {
        validate_key(key)?;
        let entry = self
            .store
            .entry(key)
            .await
            .map_err(|e| BusError::Backend(format!("kv get: {e}")))?;
        Ok(entry
            .filter(|e| e.operation == Operation::Put)
            .map(|e| KvEntry {
                key: e.key,
                value: e.value,
                revision: e.revision,
            }))
    }

    async fn put(&self, key: &str, value: Bytes, ttl: Option<Duration>) -> Result<u64, BusError> {
        self.write(key, value, ttl, None).await
    }

    async fn compare_and_set(
        &self,
        key: &str,
        value: Bytes,
        expected_revision: Option<u64>,
        ttl: Option<Duration>,
    ) -> Result<u64, BusError> {
        match expected_revision {
            Some(rev) => self.write(key, value, ttl, Some(rev)).await,
            None => match self.write(key, value.clone(), ttl, Some(0)).await {
                Err(BusError::KvConflict(_)) => {
                    // The key may only hold a delete or expiry marker: creating is allowed.
                    let last = self
                        .store
                        .entry(key)
                        .await
                        .map_err(|e| BusError::Backend(format!("kv get: {e}")))?;
                    match last {
                        Some(e) if e.operation != Operation::Put => {
                            self.write(key, value, ttl, Some(e.revision)).await
                        }
                        _ => Err(BusError::KvConflict(key.to_owned())),
                    }
                }
                other => other,
            },
        }
    }

    async fn delete(&self, key: &str) -> Result<(), BusError> {
        validate_key(key)?;
        self.store
            .delete(key)
            .await
            .map_err(|e| BusError::Backend(format!("kv delete: {e}")))
    }

    async fn watch(
        &self,
        pattern: &str,
    ) -> Result<BoxStream<'static, Result<KvEvent, BusError>>, BusError> {
        validate_key_pattern(pattern)?;
        let watch = self
            .store
            .watch(pattern)
            .await
            .map_err(|e| BusError::Backend(format!("kv watch: {e}")))?;
        Ok(watch
            .map(|item| match item {
                Ok(e) if e.operation == Operation::Put => Ok(KvEvent::Put(KvEntry {
                    key: e.key,
                    value: e.value,
                    revision: e.revision,
                })),
                Ok(e) => Ok(KvEvent::Delete {
                    key: e.key,
                    revision: e.revision,
                }),
                Err(e) => Err(BusError::Backend(format!("kv watch: {e}"))),
            })
            .boxed())
    }

    async fn keys(&self, prefix: &str, limit: usize) -> Result<KeyListing, BusError> {
        let mut keys = self.listing(prefix).await?;
        let mut out = KeyListing::default();
        while let Some(k) = keys.next().await? {
            if !k.starts_with(prefix) {
                continue;
            }
            if out.keys.len() >= limit {
                out.truncated = true;
                break;
            }
            out.keys.push(k);
        }
        Ok(out)
    }

    async fn keys_after(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<KeyListing, BusError> {
        let mut keys = self.listing(prefix).await?;
        // The server has no cursor: read every key under the prefix and keep the `limit`
        // smallest after it.
        let mut smallest = BTreeSet::new();
        let mut truncated = false;
        while let Some(k) = keys.next().await? {
            if !k.starts_with(prefix) || after.is_some_and(|a| k.as_str() <= a) {
                continue;
            }
            smallest.insert(k);
            if smallest.len() > limit {
                smallest.pop_last();
                truncated = true;
            }
        }
        Ok(KeyListing {
            keys: smallest.into_iter().collect(),
            truncated,
        })
    }
}

/// Longest the server may stay silent while it lists keys.
const LISTING_IDLE: Duration = Duration::from_secs(10);

/// The keys the server is asked for when a listing wants those starting with `prefix`: the
/// whole tokens of the prefix, then anything. `None` when no key can start with it.
fn filter_of(prefix: &str) -> Option<String> {
    let whole = match prefix.rfind('.') {
        Some(dot) => prefix.get(..=dot)?,
        None => "",
    };
    if let Some(tokens) = whole.strip_suffix('.') {
        validate_key(tokens).ok()?;
    }
    Some(format!("{whole}>"))
}

/// The live keys of a bucket under a filter, one at a time. Only the last entry of each key
/// is read, without its value.
struct Listing {
    messages: Option<push::Ordered>,
    prefix: String,
}

impl JetStreamKv {
    async fn listing(&self, prefix: &str) -> Result<Listing, BusError> {
        let failed = |e: String| BusError::Backend(format!("kv keys: {e}"));
        let mut listing = Listing {
            messages: None,
            prefix: self.store.prefix.clone(),
        };
        let Some(filter) = filter_of(prefix) else {
            return Ok(listing);
        };
        let consumer = self
            .store
            .stream
            .create_consumer(push::OrderedConfig {
                deliver_subject: self.client().new_inbox(),
                filter_subject: format!("{}{filter}", self.store.prefix),
                headers_only: true,
                replay_policy: ReplayPolicy::Instant,
                deliver_policy: DeliverPolicy::LastPerSubject,
                ..Default::default()
            })
            .await
            .map_err(|e| failed(e.to_string()))?;
        if consumer.cached_info().num_pending > 0 {
            listing.messages = Some(
                consumer
                    .messages()
                    .await
                    .map_err(|e| failed(e.to_string()))?,
            );
        }
        Ok(listing)
    }

    fn client(&self) -> async_nats::Client {
        self.js.client()
    }
}

impl Listing {
    async fn next(&mut self) -> Result<Option<String>, BusError> {
        let failed = |e: String| BusError::Backend(format!("kv keys: {e}"));
        loop {
            let Some(messages) = self.messages.as_mut() else {
                return Ok(None);
            };
            let message = tokio::time::timeout(LISTING_IDLE, messages.next())
                .await
                .map_err(|_| BusError::Timeout("kv keys".to_owned()))?;
            let Some(message) = message else {
                return Err(failed("the server ended the listing".to_owned()));
            };
            let message = message.map_err(|e| failed(e.to_string()))?;
            if message.info().map_err(|e| failed(e.to_string()))?.pending == 0 {
                self.messages = None;
            }
            // A deleted, purged or expired key leaves a marker.
            let gone = message.headers.as_ref().is_some_and(|h| {
                h.get("KV-Operation")
                    .is_some_and(|op| matches!(op.as_str(), "DEL" | "PURGE"))
                    || h.get(header::NATS_MARKER_REASON).is_some()
            });
            if gone {
                continue;
            }
            if let Some(key) = message.subject.strip_prefix(&self.prefix) {
                return Ok(Some(key.to_owned()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::filter_of;

    #[test]
    fn the_server_is_asked_for_the_whole_tokens_of_a_prefix() {
        for (prefix, filter) in [
            ("", Some(">")),
            ("actor", Some(">")),
            ("actor.", Some("actor.>")),
            ("actor.42", Some("actor.>")),
            ("a.b.c", Some("a.b.>")),
            ("a..b", None),
            (".a", None),
            ("a b.c", None),
            ("*.x", None),
            (">.x", None),
        ] {
            assert_eq!(filter_of(prefix).as_deref(), filter, "{prefix:?}");
        }
    }
}
