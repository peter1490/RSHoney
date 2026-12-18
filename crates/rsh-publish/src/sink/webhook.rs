//! Generic HTTPS webhook with an HMAC-SHA256 signature, a timestamp and an idempotency key.
//!
//! Body: `{"batch_id": "...", "items": [...], "sent_at": "..."}` where each item is the item body
//! or the configured JSON template rendered for it.
//!
//! Headers (names configurable):
//! * `X-RSH-Timestamp`: Unix seconds at sending time;
//! * `X-RSH-Signature`: `sha256=` + hex HMAC-SHA256 over `"{timestamp}.{body}"` with the signing
//!   secret;
//! * `X-RSH-Idempotency-Key`: the batch id, stable across retries.
//!
//! Receivers verify with [`verify_signature`], which also bounds the timestamp's age to stop
//! replays.

use std::collections::BTreeMap;
use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use super::http::{HeaderSpec, HttpConfig, HttpTarget, header};
use super::{
    Batch, DeliveryError, Receipt, ResponseClass, Sink, SinkConfigError, template_context,
};
use crate::destination::{ConfigUrl, UrlPolicy};
use crate::secret::{SecretRef, SecretResolver};
use crate::template::{JsonTemplate, RenderContext};
use crate::timestamp::Timestamp;

fn h_sig() -> String {
    "X-RSH-Signature".to_owned()
}
fn h_ts() -> String {
    "X-RSH-Timestamp".to_owned()
}
fn h_idem() -> String {
    "X-RSH-Idempotency-Key".to_owned()
}

/// Webhook configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Destination name.
    pub name: String,
    /// URL.
    pub url: ConfigUrl,
    /// Secret holding the URL's credential part: replaces `{secret}` in `url`, or, when `url`
    /// has no placeholder, is the whole URL (same scheme, host and port as `url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_secret: Option<SecretRef>,
    /// URL rules.
    #[serde(default)]
    pub url_policy: UrlPolicy,
    /// Signing secret. Strongly recommended.
    #[serde(default)]
    pub signing_secret: Option<SecretRef>,
    /// Extra headers.
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderSpec>,
    /// Signature header name.
    #[serde(default = "h_sig")]
    pub signature_header: String,
    /// Timestamp header name.
    #[serde(default = "h_ts")]
    pub timestamp_header: String,
    /// Idempotency header name.
    #[serde(default = "h_idem")]
    pub idempotency_header: String,
    /// Per-item JSON template; the item body is sent as-is when absent.
    #[serde(default)]
    pub item_template: Option<Value>,
    /// HTTP settings.
    #[serde(default)]
    pub http: HttpConfig,
}

/// The webhook sink.
#[derive(Debug)]
pub struct WebhookSink {
    target: HttpTarget,
    cfg: WebhookConfig,
    template: Option<JsonTemplate>,
}

/// `sha256=<hex>` over `"{timestamp}.{body}"`.
pub fn sign(secret: &[u8], timestamp: &str, body: &[u8]) -> String {
    let mut mac = match <Hmac<Sha256> as KeyInit>::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Verifies a signature header in constant time and checks that the timestamp is within
/// `tolerance_secs` of `now_secs`.
pub fn verify_signature(
    secret: &[u8],
    timestamp: &str,
    body: &[u8],
    signature_header: &str,
    now_secs: i64,
    tolerance_secs: i64,
) -> bool {
    let Ok(ts) = timestamp.parse::<i64>() else {
        return false;
    };
    if now_secs.abs_diff(ts) > tolerance_secs.unsigned_abs() {
        return false;
    }
    let Some(hex_sig) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret) else {
        return false;
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

impl WebhookSink {
    /// Validates and builds.
    pub fn new(
        cfg: WebhookConfig,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        for h in [
            &cfg.signature_header,
            &cfg.timestamp_header,
            &cfg.idempotency_header,
        ] {
            if header(h, "x").is_none() {
                return Err(SinkConfigError::Header(crate::escape::visible(h, 80)));
            }
        }
        let template = cfg
            .item_template
            .as_ref()
            .map(JsonTemplate::compile)
            .transpose()?;
        let target = HttpTarget::new_with_url_secret(
            &cfg.name,
            cfg.url.as_str(),
            cfg.url_secret.as_ref(),
            &cfg.url_policy,
            &cfg.http,
            &cfg.headers,
            resolver,
            env,
        )?;
        Ok(Self {
            target,
            cfg,
            template,
        })
    }

    /// The request body for a batch.
    pub fn body(&self, batch: &Batch, now: Timestamp) -> Vec<u8> {
        let items: Vec<Value> = batch
            .items
            .iter()
            .map(|it| match &self.template {
                Some(t) => {
                    let ctx = template_context(batch, it, &BTreeMap::new());
                    t.render(&RenderContext::new(&ctx))
                }
                None => it.body.clone(),
            })
            .collect();
        let v = json!({ "batch_id": batch.id, "items": items, "sent_at": now.to_rfc3339() });
        crate::escape::json_line_safe(serde_json::to_string(&v).unwrap_or_default()).into_bytes()
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let now = Timestamp::now(self.target.env().as_ref());
        let body = self.body(batch, now);
        let ts = now.unix_secs().to_string();
        let mut extra = Vec::new();
        if let Some(r) = &self.cfg.signing_secret {
            let secret = self.target.secret(r).await?;
            let sig = sign(secret.expose().as_bytes(), &ts, &body);
            extra.extend(header(&self.cfg.signature_header, &sig));
        }
        extra.extend(header(&self.cfg.timestamp_header, &ts));
        let idem = header(&self.cfg.idempotency_header, &batch.id).ok_or_else(|| {
            DeliveryError::permanent(ResponseClass::Local, "batch id is not a valid header value")
        })?;
        extra.push(idem);
        let bytes = body.len();
        let ok = self.target.post(body, "application/json", extra).await?;
        Ok(Receipt::new(Some(ok.status), 1, batch.items.len(), bytes))
    }
}

impl Sink for WebhookSink {
    fn name(&self) -> &str {
        self.target.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_round_trip_and_tamper() {
        let sig = sign(b"k3y", "1700000000", b"{\"a\":1}");
        assert!(sig.starts_with("sha256="));
        assert!(verify_signature(
            b"k3y",
            "1700000000",
            b"{\"a\":1}",
            &sig,
            1_700_000_010,
            300
        ));
        assert!(!verify_signature(
            b"k3y",
            "1700000000",
            b"{\"a\":2}",
            &sig,
            1_700_000_010,
            300
        ));
        assert!(!verify_signature(
            b"other",
            "1700000000",
            b"{\"a\":1}",
            &sig,
            1_700_000_010,
            300
        ));
        assert!(!verify_signature(
            b"k3y",
            "1700000000",
            b"{\"a\":1}",
            &sig,
            1_700_009_999,
            300
        ));
        assert!(!verify_signature(
            b"k3y",
            "nope",
            b"{\"a\":1}",
            &sig,
            0,
            300
        ));
        assert!(!verify_signature(
            b"k3y",
            "1700000000",
            b"{\"a\":1}",
            "md5=00",
            1_700_000_000,
            300
        ));
    }
}
