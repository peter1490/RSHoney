//! Chat webhook with a templated message.
//!
//! Each item becomes one message rendered from a [`Template`] with the escaper of the chat's
//! markup: attacker strings cannot add formatting, links, mentions (`@everyone`, `<!channel>`) or
//! lines. URLs and addresses can be defanged in the template with the `defang` filter. The
//! message is posted as `{"<text_field>": "..."}`, merged into an optional JSON template for
//! extra fields.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::http::{HeaderSpec, HttpConfig, HttpTarget};
use super::{Batch, DeliveryError, Progress, Receipt, Sink, SinkConfigError, template_context};
use crate::destination::{ConfigUrl, UrlPolicy};
use crate::secret::{SecretRef, SecretResolver};
use crate::template::{Escaper, JsonTemplate, RenderContext, Template};

/// Markup of the chat product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Markup {
    /// Markdown.
    Markdown,
    /// Slack-style markup (`<...>` links and mentions, `&` entities).
    Slack,
    /// HTML.
    Html,
    /// Plain text.
    Plain,
}

impl Markup {
    fn escaper(self) -> Escaper {
        match self {
            Markup::Markdown => Escaper::Markdown,
            Markup::Slack => Escaper::Slack,
            Markup::Html => Escaper::Html,
            Markup::Plain => Escaper::Text,
        }
    }
}

fn default_field() -> String {
    "text".to_owned()
}
fn default_max() -> usize {
    3500
}

/// Chat configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatConfig {
    /// Destination name.
    pub name: String,
    /// Webhook URL. Chat webhook URLs usually carry their credential in the path: put that
    /// part in `url_secret` and write `{secret}` in its place here.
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
    /// Markup.
    pub markup: Markup,
    /// Message template (see [`crate::template`]); fields under `item.`.
    pub template: String,
    /// JSON field that carries the message.
    #[serde(default = "default_field")]
    pub text_field: String,
    /// Extra JSON fields, as a JSON template (for example a username or a channel).
    #[serde(default)]
    pub extra: Option<Value>,
    /// Longest message, bytes (cut with a visible marker).
    #[serde(default = "default_max")]
    pub max_message_bytes: usize,
    /// HTTP settings.
    #[serde(default)]
    pub http: HttpConfig,
}

/// The chat sink.
#[derive(Debug)]
pub struct ChatSink {
    target: HttpTarget,
    cfg: ChatConfig,
    template: Template,
    extra: Option<JsonTemplate>,
    progress: Progress,
}

impl ChatSink {
    /// Validates and builds.
    pub fn new(
        cfg: ChatConfig,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        if cfg.text_field.is_empty() {
            return Err(SinkConfigError::Invalid("text_field is empty".into()));
        }
        let template = Template::parse(&cfg.template)?;
        let extra = cfg.extra.as_ref().map(JsonTemplate::compile).transpose()?;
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
            extra,
            progress: Progress::default(),
        })
    }

    /// The JSON body for one item.
    pub fn message(&self, batch: &Batch, index: usize) -> Option<Vec<u8>> {
        let item = batch.items.get(index)?;
        let ctx = template_context(batch, item, &BTreeMap::new());
        let rctx = RenderContext::new(&ctx);
        let text = self.template.render(&rctx, self.cfg.markup.escaper());
        let text = crate::escape::truncate(&text, self.cfg.max_message_bytes).into_owned();
        let mut doc = match &self.extra {
            Some(t) => match t.render(&rctx) {
                Value::Object(m) => m,
                _ => serde_json::Map::new(),
            },
            None => serde_json::Map::new(),
        };
        doc.insert(self.cfg.text_field.clone(), Value::String(text));
        let s = serde_json::to_string(&Value::Object(doc)).unwrap_or_default();
        Some(crate::escape::json_line_safe(s).into_bytes())
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let mut status = None;
        let mut bytes = 0usize;
        let mut requests = 0usize;
        // Messages already accepted by an earlier attempt of this batch are not posted again.
        let start = self.progress.get(&batch.id);
        for i in start..batch.items.len() {
            let Some(body) = self.message(batch, i) else {
                continue;
            };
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
        Ok(Receipt::new(status, requests, batch.items.len(), bytes))
    }
}

impl Sink for ChatSink {
    fn name(&self) -> &str {
        self.target.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}
