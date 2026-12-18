//! HTTP event intake for SIEMs: configurable URL, headers, request size and body shape.
//!
//! A batch is split into requests of at most `max_items_per_request` items. Each request
//! carries an idempotency header `{batch id}-{request index}`; requests already accepted are not
//! re-sent when the batch is retried.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::http::{HeaderSpec, HttpConfig, HttpTarget, header};
use super::{
    Batch, DeliveryError, Progress, Receipt, ResponseClass, Sink, SinkConfigError, template_context,
};
use crate::destination::{ConfigUrl, UrlPolicy};
use crate::escape::json_line_safe;
use crate::secret::{SecretRef, SecretResolver};
use crate::template::{JsonTemplate, RenderContext};

/// Body shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeBody {
    /// `[item, item, ...]` (or `{"<array_field>": [...]}` when `array_field` is set).
    #[default]
    JsonArray,
    /// One JSON document per line.
    JsonLines,
    /// One request per item.
    SingleObject,
}

fn default_items() -> usize {
    100
}
fn default_idem() -> String {
    "X-RSH-Idempotency-Key".to_owned()
}

/// Intake configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeConfig {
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
    /// Headers (authentication through secrets).
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderSpec>,
    /// Body shape.
    #[serde(default)]
    pub body: IntakeBody,
    /// For `json_array`: wrap the array in an object under this key.
    #[serde(default)]
    pub array_field: Option<String>,
    /// Content type; defaults to `application/json`, or `application/x-ndjson` for JSON lines.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Most items per request.
    #[serde(default = "default_items")]
    pub max_items_per_request: usize,
    /// Per-item JSON template; the item body is sent as-is when absent.
    #[serde(default)]
    pub item_template: Option<Value>,
    /// Idempotency header name.
    #[serde(default = "default_idem")]
    pub idempotency_header: String,
    /// HTTP settings.
    #[serde(default)]
    pub http: HttpConfig,
}

/// The intake sink.
#[derive(Debug)]
pub struct IntakeSink {
    target: HttpTarget,
    cfg: IntakeConfig,
    template: Option<JsonTemplate>,
    progress: Progress,
}

impl IntakeSink {
    /// Validates and builds.
    pub fn new(
        cfg: IntakeConfig,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        if cfg.max_items_per_request == 0 {
            return Err(SinkConfigError::Invalid(
                "max_items_per_request must be positive".into(),
            ));
        }
        if header(&cfg.idempotency_header, "x").is_none() {
            return Err(SinkConfigError::Header(crate::escape::visible(
                &cfg.idempotency_header,
                80,
            )));
        }
        if let Some(ct) = &cfg.content_type
            && header("content-type", ct).is_none()
        {
            return Err(SinkConfigError::Header("content-type".into()));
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
            progress: Progress::default(),
        })
    }

    /// Request bodies for a batch, in order.
    pub fn bodies(&self, batch: &Batch) -> Vec<Vec<u8>> {
        let rendered: Vec<Value> = batch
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
        let to_line = |v: &Value| json_line_safe(serde_json::to_string(v).unwrap_or_default());
        match self.cfg.body {
            IntakeBody::SingleObject => rendered.iter().map(|v| to_line(v).into_bytes()).collect(),
            IntakeBody::JsonLines => rendered
                .chunks(self.cfg.max_items_per_request)
                .map(|c| {
                    let mut s = String::new();
                    for v in c {
                        s.push_str(&to_line(v));
                        s.push('\n');
                    }
                    s.into_bytes()
                })
                .collect(),
            IntakeBody::JsonArray => rendered
                .chunks(self.cfg.max_items_per_request)
                .map(|c| {
                    let arr = Value::Array(c.to_vec());
                    let doc = match &self.cfg.array_field {
                        Some(f) => {
                            let mut m = serde_json::Map::new();
                            m.insert(f.clone(), arr);
                            Value::Object(m)
                        }
                        None => arr,
                    };
                    to_line(&doc).into_bytes()
                })
                .collect(),
        }
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let bodies = self.bodies(batch);
        let ct = self.cfg.content_type.clone().unwrap_or_else(|| {
            match self.cfg.body {
                IntakeBody::JsonLines => "application/x-ndjson",
                _ => "application/json",
            }
            .to_owned()
        });
        let start = self.progress.get(&batch.id);
        let mut last_status = None;
        let mut bytes = 0usize;
        let total = bodies.len();
        for (i, body) in bodies.into_iter().enumerate().skip(start) {
            let key = format!("{}-{i}", batch.id);
            let idem = header(&self.cfg.idempotency_header, &key).ok_or_else(|| {
                DeliveryError::permanent(ResponseClass::Local, "invalid idempotency key")
            })?;
            bytes = bytes.saturating_add(body.len());
            let ok = self.target.post(body, &ct, vec![idem]).await?;
            last_status = Some(ok.status);
            self.progress.set(&batch.id, i.saturating_add(1));
        }
        self.progress.clear(&batch.id);
        Ok(Receipt::new(
            last_status,
            total.saturating_sub(start),
            batch.items.len(),
            bytes,
        ))
    }
}

impl Sink for IntakeSink {
    fn name(&self) -> &str {
        self.target.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}
