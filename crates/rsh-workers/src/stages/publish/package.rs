//! Signed evidence packages of air-gapped exports.
//!
//! A `file` destination with `package: true` writes, next to each export file
//! `{prefix}-{batch}.{jsonl|txt}`, an rsh-publish evidence package
//! `{prefix}-{batch}.package.tar`: the export file, a custody record, the SHA-256 manifest and
//! `manifest.sig`, an Ed25519 signature by the key of `stages.publish.packages`. The receiving
//! side verifies it with `rsh_publish::package::verify_signed_package` and the public key the
//! stage logs at start. The package is built after the export file is written, from that file
//! (read back, bounded by `max_file_bytes`), and written atomically (temporary file, then
//! rename); a retry of a batch whose package exists does nothing. Paths come from the
//! destination's configuration and the validated batch id only.
//!
//! A batch whose export would be larger than `max_file_bytes` is written as several exports,
//! `{prefix}-{batch}-1of3`, `-2of3`, …, each with its package. The number and the total are in
//! the signed names of the package (case and export file), so a receiver sees which part is
//! missing, also after a delivery that stopped half way: its retry may be another batch, with
//! parts of its own. When one item alone is over the limit the delivery fails for good and
//! nothing is written. An export whose package could not be made is removed, so that a later
//! batch of the same items does not leave unsigned copies.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use rsh_publish::package::{EvidencePackageBuilder, PackageSigner};
use rsh_publish::sink::file::{FileConfig, FileFormat, FileSink};
use rsh_publish::sink::{ResponseClass, SinkConfigError};
use rsh_publish::{Batch, DeliveryError, DeliveryItem, Receipt, SecretString, Sink, Timestamp};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

/// Largest signing key file read, bytes.
const MAX_KEY_FILE: u64 = 4096;

/// `stages.publish.packages`: the signing key of the packages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageConfig {
    /// File holding the Ed25519 seed, 64 hex digits or base64 of 32 bytes (secret: protect
    /// the file). Read once at start.
    pub signing_key_file: PathBuf,
    /// Key identifier written in each signature (`[A-Za-z0-9._:/-]`).
    pub key_id: String,
    /// `created_by` of the packages and actor of their custody entry.
    #[serde(default = "default_created_by")]
    pub created_by: String,
    /// Largest export file packaged, bytes.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
}

fn default_created_by() -> String {
    "rsh-workers".to_owned()
}

fn default_max_file_bytes() -> u64 {
    64 * 1024 * 1024
}

impl PackageConfig {
    /// Loads the signing key. Errors never contain key material.
    pub fn load_signer(&self) -> Result<PackageSigner, String> {
        load_signer(&self.signing_key_file, &self.key_id)
    }

    /// Checks the bounds.
    pub fn validate(&self) -> Result<(), String> {
        let n = self.created_by.len();
        if n == 0 || n > 128 || self.created_by.chars().any(char::is_control) {
            return Err("packages.created_by must be 1 to 128 visible characters".to_owned());
        }
        let max = u64::try_from(rsh_publish::package::MAX_FILE_BYTES).unwrap_or(u64::MAX);
        if self.max_file_bytes == 0 || self.max_file_bytes > max {
            return Err(format!("packages.max_file_bytes must be in 1..={max}"));
        }
        Ok(())
    }
}

/// Loads an Ed25519 package signing key from `path` (64 hex digits or base64 of 32 bytes,
/// surrounding whitespace ignored). The text is wiped from memory after use; errors name the
/// file, never its content.
pub fn load_signer(path: &Path, key_id: &str) -> Result<PackageSigner, String> {
    let shown = path.display();
    let meta = std::fs::metadata(path).map_err(|e| format!("signing_key_file {shown}: {e}"))?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE {
        return Err(format!(
            "signing_key_file {shown}: not a file of at most {MAX_KEY_FILE} bytes"
        ));
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| format!("signing_key_file {shown}: {e}"))?,
    );
    let secret = SecretString::new(text.trim().to_owned());
    PackageSigner::from_secret(&secret, key_id)
        .map_err(|e| format!("signing_key_file {shown}: {e}"))
}

/// A file sink that also writes a signed package of every export file.
pub(super) struct PackagedFileSink {
    inner: Arc<dyn Sink>,
    /// Renders a batch as the file sink does, to size its export before anything is written.
    render: FileSink,
    directory: PathBuf,
    prefix: String,
    ext: &'static str,
    media_type: &'static str,
    fsync: bool,
    signer: PackageSigner,
    created_by: String,
    max_file_bytes: u64,
    env: Arc<dyn Env>,
}

/// The batch id as the file sink uses it in a file name, when usable.
fn file_id(batch: &Batch) -> Option<String> {
    let id = batch.id.to_ascii_lowercase();
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    ok.then_some(id)
}

fn local(msg: &'static str) -> DeliveryError {
    DeliveryError::permanent(ResponseClass::Local, msg)
}

fn io_failed(_: std::io::Error) -> DeliveryError {
    DeliveryError::transient(ResponseClass::Protocol, "package write failed")
}

impl PackagedFileSink {
    /// Wraps `inner`, the file sink built from `file`.
    pub(super) fn new(
        inner: Arc<dyn Sink>,
        file: &FileConfig,
        cfg: &PackageConfig,
        signer: PackageSigner,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        let (ext, media_type) = match file.format {
            FileFormat::JsonLines => ("jsonl", "application/x-ndjson"),
            FileFormat::Template { .. } => ("txt", "text/plain; charset=utf-8"),
        };
        Ok(Self {
            inner,
            render: FileSink::new(file.clone())?,
            directory: file.directory.clone(),
            prefix: file.prefix.clone(),
            ext,
            media_type,
            fsync: file.fsync,
            signer,
            created_by: cfg.created_by.clone(),
            max_file_bytes: cfg.max_file_bytes,
            env,
        })
    }

    fn fits(&self, batch: &Batch) -> bool {
        u64::try_from(self.render.content(batch).len()).unwrap_or(u64::MAX) <= self.max_file_bytes
    }

    /// `batch` itself, or, when its export would be larger than `max_file_bytes`, its items in
    /// smaller batches (`{id}-1of{n}`, `{id}-2of{n}`, …) whose exports are each within the
    /// limit. The split depends on the items alone, so a retry finds the files it wrote.
    fn parts(&self, batch: &Batch) -> Result<Vec<Batch>, DeliveryError> {
        if self.fits(batch) {
            return Ok(vec![batch.clone()]);
        }
        let part = |id: String, items: &[DeliveryItem]| Batch {
            id,
            destination: batch.destination.clone(),
            attempt: batch.attempt,
            items: items.to_vec(),
        };
        let mut parts: Vec<&[DeliveryItem]> = Vec::new();
        let mut todo = vec![batch.items.as_slice()];
        while let Some(items) = todo.pop() {
            // A template may name the batch id: size with the longest numbers a part can get.
            let most = batch.items.len();
            if self.fits(&part(format!("{}-{most}of{most}", batch.id), items)) {
                parts.push(items);
            } else if items.len() > 1 {
                let (first, second) = items.split_at(items.len() / 2);
                todo.push(second);
                todo.push(first);
            } else {
                return Err(local("an item alone exceeds packages.max_file_bytes"));
            }
        }
        let total = parts.len();
        Ok((1..)
            .zip(parts)
            .map(|(n, items): (usize, _)| part(format!("{}-{n}of{total}", batch.id), items))
            .collect())
    }

    /// Removes what a batch without a package left: its export and a half-written package.
    async fn discard(&self, batch: &Batch) {
        let Some(id) = file_id(batch) else {
            return;
        };
        let name = format!("{}-{id}.package.tar", self.prefix);
        if tokio::fs::try_exists(self.directory.join(&name))
            .await
            .unwrap_or(true)
        {
            return;
        }
        for file in [
            format!("{}-{id}.{}", self.prefix, self.ext),
            format!(".{name}.tmp"),
        ] {
            let path = self.directory.join(file);
            if let Err(e) = tokio::fs::remove_file(&path).await
                && e.kind() != std::io::ErrorKind::NotFound
                && tokio::fs::metadata(&path).await.is_ok_and(|m| m.is_file())
            {
                tracing::warn!(error = %e.kind(), "an export without its package could not be removed");
            }
        }
    }

    async fn package(&self, batch: &Batch) -> Result<(), DeliveryError> {
        let id = file_id(batch).ok_or_else(|| local("batch id unusable in a file name"))?;
        let export = format!("{}-{id}.{}", self.prefix, self.ext);
        let name = format!("{}-{id}.package.tar", self.prefix);
        let path = self.directory.join(&name);
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(());
        }
        let source = self.directory.join(&export);
        let meta = tokio::fs::metadata(&source).await.map_err(io_failed)?;
        if meta.len() > self.max_file_bytes {
            return Err(local("export file larger than packages.max_file_bytes"));
        }
        let content = tokio::fs::read(&source).await.map_err(io_failed)?;
        if u64::try_from(content.len()).unwrap_or(u64::MAX) > self.max_file_bytes {
            return Err(local("export file larger than packages.max_file_bytes"));
        }
        let now = Timestamp::now(self.env.as_ref());
        let signer = self.signer.clone();
        let created_by = self.created_by.clone();
        let media_type = self.media_type;
        let case = format!("{}-{id}", self.prefix);
        let note = format!("batch {id}, {} item(s)", batch.items.len());
        let built = tokio::task::spawn_blocking(move || {
            let mut b = EvidencePackageBuilder::new(&case, &created_by, now);
            b.sign_with(signer);
            b.add_file(&export, media_type, content)?;
            b.custody(now, &created_by, "export", &note);
            let mut out = Vec::new();
            b.write_to(&mut out)?;
            Ok::<_, rsh_publish::package::PackageError>(out)
        })
        .await
        .map_err(|_| local("package build task failed"))?
        .map_err(|_| local("package could not be built"))?;
        let tmp = self.directory.join(format!(".{name}.tmp"));
        let mut f = tokio::fs::File::create(&tmp).await.map_err(io_failed)?;
        f.write_all(&built).await.map_err(io_failed)?;
        if self.fsync {
            f.sync_all().await.map_err(io_failed)?;
        }
        drop(f);
        tokio::fs::rename(&tmp, &path).await.map_err(io_failed)?;
        Ok(())
    }
}

impl Sink for PackagedFileSink {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(async move {
            let mut total = Receipt::new(None, 0, 0, 0);
            for part in self.parts(batch)? {
                let receipt = self.inner.deliver(&part).await?;
                if let Err(e) = self.package(&part).await {
                    self.discard(&part).await;
                    return Err(e);
                }
                total.requests = total.requests.saturating_add(receipt.requests);
                total.items = total.items.saturating_add(receipt.items);
                total.filtered = total.filtered.saturating_add(receipt.filtered);
                total.bytes = total.bytes.saturating_add(receipt.bytes);
            }
            Ok(total)
        })
    }
}

#[cfg(test)]
mod tests;
