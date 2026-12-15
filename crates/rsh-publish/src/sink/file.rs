//! File sink for air-gapped export: one file per batch in an operator-configured directory.
//!
//! Files are named `{prefix}-{batch id}.jsonl` (or `.txt` for templates) and written atomically
//! (temporary file, then rename). The name is built only from configuration and the batch id,
//! which is validated; nothing in an item influences the path. A batch whose file already exists
//! is treated as delivered (idempotent retry).

use std::collections::BTreeMap;
use std::path::PathBuf;

use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::{
    Batch, DeliveryError, Receipt, ResponseClass, Sink, SinkConfigError, template_context,
};
use crate::escape::json_line_safe;
use crate::template::{Escaper, RenderContext, Template};

/// Line format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileFormat {
    /// One item body per line, JSON.
    JsonLines,
    /// One rendered template per line (dangerous characters made visible).
    Template {
        /// The template.
        template: String,
    },
}

/// File sink configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Destination name.
    pub name: String,
    /// Existing directory to write into.
    pub directory: PathBuf,
    /// File name prefix (`[a-z0-9_-]`, 1–32).
    pub prefix: String,
    /// Line format.
    pub format: FileFormat,
    /// Call `fsync` before the rename.
    #[serde(default)]
    pub fsync: bool,
}

/// The file sink.
#[derive(Debug)]
pub struct FileSink {
    cfg: FileConfig,
    template: Option<Template>,
}

fn valid_component(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl FileSink {
    /// Validates and builds. The directory must exist.
    pub fn new(cfg: FileConfig) -> Result<Self, SinkConfigError> {
        if !valid_component(&cfg.prefix, 32) {
            return Err(SinkConfigError::Invalid(
                "prefix must match [a-z0-9_-]{1,32}".into(),
            ));
        }
        if !cfg.directory.is_dir() {
            return Err(SinkConfigError::Invalid("directory does not exist".into()));
        }
        let template = match &cfg.format {
            FileFormat::JsonLines => None,
            FileFormat::Template { template } => Some(Template::parse(template)?),
        };
        Ok(Self { cfg, template })
    }

    /// The bytes written for a batch.
    pub fn content(&self, batch: &Batch) -> Vec<u8> {
        let mut out = String::new();
        for item in &batch.items {
            match &self.template {
                None => out.push_str(&json_line_safe(
                    serde_json::to_string(&item.body).unwrap_or_default(),
                )),
                Some(t) => {
                    let ctx = template_context(batch, item, &BTreeMap::new());
                    // Text escaping: no raw line breaks from item content.
                    out.push_str(&t.render(&RenderContext::new(&ctx), Escaper::Text));
                }
            }
            out.push('\n');
        }
        out.into_bytes()
    }

    async fn send(&self, batch: &Batch) -> Result<Receipt, DeliveryError> {
        let id = batch.id.to_ascii_lowercase();
        if !valid_component(&id, 64) {
            return Err(DeliveryError::permanent(
                ResponseClass::Local,
                "batch id unusable in a file name",
            ));
        }
        let ext = if self.template.is_some() {
            "txt"
        } else {
            "jsonl"
        };
        let name = format!("{}-{id}.{ext}", self.cfg.prefix);
        let path = self.cfg.directory.join(&name);
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(Receipt::new(None, 0, batch.items.len(), 0));
        }
        let tmp = self.cfg.directory.join(format!(".{name}.tmp"));
        let content = self.content(batch);
        let io_err = |_| DeliveryError::transient(ResponseClass::Protocol, "file write failed");
        let mut f = tokio::fs::File::create(&tmp).await.map_err(io_err)?;
        f.write_all(&content).await.map_err(io_err)?;
        if self.cfg.fsync {
            f.sync_all().await.map_err(io_err)?;
        }
        drop(f);
        tokio::fs::rename(&tmp, &path).await.map_err(io_err)?;
        Ok(Receipt::new(None, 1, batch.items.len(), content.len()))
    }
}

impl Sink for FileSink {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(self.send(batch))
    }
}
