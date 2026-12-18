//! Paging through a generic events API.
//!
//! The request body is a JSON template, so any paging product's event shape can be expressed
//! by configuration ("field mapping"). The template sees the item under `item.`, the mapped
//! severity under `mapped.severity`, and the routing key under `secret.routing_key` when one is
//! configured. Items below `min_severity` are not sent.
//!
//! [`PagingConfig::generic_body`] is a neutral example, not any product's documented shape.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::http::{HeaderSpec, HttpConfig, HttpTarget};
use super::{Batch, DeliveryError, Progress, Receipt, Sink, SinkConfigError, template_context};
use crate::alert::Severity;
use crate::destination::{ConfigUrl, UrlPolicy};
use crate::secret::{SecretRef, SecretResolver};
use crate::template::{JsonTemplate, RenderContext};

fn default_min() -> Severity {
    Severity::High
}

/// Paging configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagingConfig {
    /// Destination name.
    pub name: String,
    /// Events API URL.
    pub url: ConfigUrl,
    /// Secret holding the URL's credential part: replaces `{secret}` in `url`, or, when `url`
    /// has no placeholder, is the whole URL (same scheme, host and port as `url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_secret: Option<SecretRef>,
    /// URL rules.
    #[serde(default)]
    pub url_policy: UrlPolicy,
    /// Headers.
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderSpec>,
    /// Routing or integration key, exposed to the template as `secret.routing_key`.
    #[serde(default)]
    pub routing_key: Option<SecretRef>,
    /// Body template.
    pub body: Value,
    /// Severity → product severity label (exposed as `mapped.severity`).
    #[serde(default)]
    pub severity_map: BTreeMap<Severity, String>,
    /// Lowest severity paged.
    #[serde(default = "default_min")]
    pub min_severity: Severity,
    /// HTTP settings.
    #[serde(default)]
    pub http: HttpConfig,
}

impl PagingConfig {
    /// A neutral body template.
    pub fn generic_body() -> Value {
        json!({
            "routing_key": "{{ secret.routing_key }}",
            "action": "trigger",
            "dedup_key": "{{ item_id }}",
            "summary": "{{ item.title | truncate(1000) }}",
            "severity": "{{ mapped.severity | default('error') }}",
            "source": "rshoney",
            "link": "{{ item.link }}"
        })
    }
}

/// The paging sink.
#[derive(Debug)]
pub struct PagingSink {
    target: HttpTarget,
    cfg: PagingConfig,
    body: JsonTemplate,
    progress: Progress,
}

impl PagingSink {
    /// Validates and builds.
    pub fn new(
        cfg: PagingConfig,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        let body = JsonTemplate::compile(&cfg.body)?;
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
            body,
            progress: Progress::default(),
        })
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let mut secrets = BTreeMap::new();
        if let Some(r) = &self.cfg.routing_key {
            secrets.insert("routing_key".to_owned(), self.target.secret(r).await?);
        }
        let mut status = None;
        let mut bytes = 0usize;
        let mut requests = 0usize;
        let mut filtered = 0usize;
        // Items already accepted by an earlier attempt of this batch are not paged again.
        let start = self.progress.get(&batch.id);
        for (i, item) in batch.items.iter().enumerate() {
            if item.severity.is_none_or(|s| s < self.cfg.min_severity) {
                filtered = filtered.saturating_add(1);
                continue;
            }
            if i < start {
                continue;
            }
            let mut extra = BTreeMap::new();
            let mapped = item
                .severity
                .and_then(|s| self.cfg.severity_map.get(&s).cloned())
                .map(Value::String)
                .unwrap_or(Value::Null);
            extra.insert("mapped".to_owned(), json!({ "severity": mapped }));
            let ctx = template_context(batch, item, &extra);
            let doc = self.body.render(&RenderContext {
                data: &ctx,
                secrets: Some(&secrets),
            });
            let body =
                crate::escape::json_line_safe(serde_json::to_string(&doc).unwrap_or_default())
                    .into_bytes();
            bytes = bytes.saturating_add(body.len());
            let ok = self
                .target
                .post(body, "application/json", Vec::new())
                .await?;
            status = Some(ok.status);
            requests = requests.saturating_add(1);
            self.progress.set(&batch.id, i.saturating_add(1));
        }
        self.progress.clear(&batch.id);
        let mut r = Receipt::new(status, requests, batch.items.len(), bytes);
        r.filtered = filtered;
        Ok(r)
    }
}

impl Sink for PagingSink {
    fn name(&self) -> &str {
        self.target.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}
