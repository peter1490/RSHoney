//! Disclosure packages built by `rsh-publish` ([`rsh_publish::package::build_disclosure`]):
//! a tar archive holding `report.md`, `request.txt` (lossless), `details.json`,
//! `custody.json`, `manifest.json` and `manifest.sha256`, written to an object store and
//! indexed by package reference, so the files stay readable after a restart.
//!
//! Every text, and the request, is scrubbed with the API's operational-security filter before
//! `rsh-publish` sees it (the API's filter knows the fleet: decoy and sensor networks, names,
//! identifiers and internal suffixes); `rsh-publish`'s own policy is then `none`. The request
//! is scrubbed in its lossless text form and decoded back to bytes, so `details.json`'s
//! `request_sha256` is the digest of the request as packaged.

use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_core::{Sha256Digest, Timestamp};
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::package::{DisclosureInput, DisclosureOptions, build_disclosure, read_archive};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::model::{ManifestFile, PackageManifest};
use super::opsec::OpsecFilter;
use super::ports::{BuiltPackage, DisclosureContent, DisclosurePackager, lossless_text};
use crate::store::{Repository, StoreError};

/// Largest package archive, bytes.
pub const MAX_PACKAGE_BYTES: usize = 64 << 20;

/// Where a package's archive is stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageArchive {
    /// Package reference.
    pub reference: String,
    /// Digest of the archive in the object store.
    pub sha256: Sha256Digest,
    /// Archive size, bytes.
    pub size: u64,
    /// When it was built.
    pub built_at: Timestamp,
}

/// [`DisclosurePackager`] over `rsh-publish`.
pub struct PublishDisclosurePackager {
    objects: Arc<dyn ObjectStore>,
    index: Arc<dyn Repository<PackageArchive>>,
}

impl PublishDisclosurePackager {
    /// A packager writing archives to `objects` and their index to `index`.
    pub fn new(objects: Arc<dyn ObjectStore>, index: Arc<dyn Repository<PackageArchive>>) -> Self {
        Self { objects, index }
    }
}

/// The bytes of the API's lossless text form (`\\` and `\xNN` decoded, anything else kept).
fn lossless_decode(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    let hex = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            match (b.get(i + 1), b.get(i + 2), b.get(i + 3)) {
                (Some(b'\\'), _, _) => {
                    out.push(b'\\');
                    i = i.saturating_add(2);
                    continue;
                }
                (Some(b'x'), Some(&h), Some(&l)) => {
                    if let (Some(h), Some(l)) = (hex(h), hex(l)) {
                        out.push((h << 4) | l);
                        i = i.saturating_add(4);
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(c);
        i = i.saturating_add(1);
    }
    out
}

/// A writer that refuses to grow past a bound.
pub(crate) struct Bounded {
    pub(crate) buf: Vec<u8>,
    pub(crate) max: usize,
}

impl Write for Bounded {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max {
            return Err(std::io::Error::other("package larger than the bound"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn publish_time(t: Timestamp) -> rsh_publish::timestamp::Timestamp {
    rsh_publish::timestamp::Timestamp::from_unix_millis(t.unix_millis())
}

fn store_err(e: StoreError) -> String {
    e.to_string()
}

impl DisclosurePackager for PublishDisclosurePackager {
    fn build<'a>(
        &'a self,
        c: &'a DisclosureContent,
        opsec: Option<&'a OpsecFilter>,
        actor: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<BuiltPackage, String>> {
        Box::pin(async move {
            let content = c.clone();
            let filter = opsec.cloned();
            let actor_owned = actor.to_owned();
            let built_at = publish_time(now);
            // Reading every field for what must not leave, and archiving, take processor time.
            let (manifest, archive, redactions, title, product) =
                tokio::task::spawn_blocking(move || {
                    let c = content;
                    // One document: what reading it may cost is counted over all its fields.
                    let mut session = filter.as_ref().map(OpsecFilter::session);
                    let mut redactions = 0u32;
                    let mut t = |s: &str| match &mut session {
                        Some(f) => {
                            let (out, n) = f.scrub(s);
                            redactions = redactions.saturating_add(n);
                            out
                        }
                        None => s.to_owned(),
                    };
                    let title = t(&c.title);
                    let product = t(&c.product);
                    let request = if filter.is_some() {
                        lossless_decode(&t(&lossless_text(&c.request)))
                    } else {
                        c.request.clone()
                    };
                    let input = DisclosureInput {
                        reference: c.reference.clone(),
                        title: title.clone(),
                        summary: t(&c.summary),
                        product: product.clone(),
                        affected_builds: c.affected_builds.iter().map(|b| t(b)).collect(),
                        unaffected_builds: c.unaffected_builds.iter().map(|b| t(b)).collect(),
                        protocol: c.protocol.clone(),
                        request,
                        lab_result: t(&c.lab_result),
                        first_seen: publish_time(c.first_seen),
                        sources: c.sources,
                        related: c.related.iter().map(|b| t(b)).collect(),
                        contact: t(&c.contact),
                    };
                    let opts = DisclosureOptions {
                        opsec: OpsecPolicy::none(),
                        include_raw_request: false,
                    };
                    let mut w = Bounded {
                        buf: Vec::new(),
                        max: MAX_PACKAGE_BYTES,
                    };
                    let manifest = build_disclosure(&input, &opts, &actor_owned, built_at, &mut w)
                        .map_err(|e| format!("disclosure package: {e}"))?;
                    Ok::<_, String>((manifest, w.buf, redactions, title, product))
                })
                .await
                .map_err(|_| "the packager stopped".to_owned())??;
            let size = u64::try_from(archive.len()).unwrap_or(u64::MAX);
            let stored = self
                .objects
                .put(Bytes::from(archive))
                .await
                .map_err(|e| format!("package archive not stored: {e}"))?;
            let entry = PackageArchive {
                reference: c.reference.clone(),
                sha256: stored.sha256,
                size,
                built_at: now,
            };
            let key = c.reference.as_str();
            match self.index.get(key).await.map_err(store_err)? {
                Some(cur) => {
                    self.index
                        .update(key, cur.revision, entry)
                        .await
                        .map_err(store_err)?;
                }
                None => {
                    self.index.insert(key, entry).await.map_err(store_err)?;
                }
            }
            let redacted = opsec.is_some();
            let mut m = PackageManifest {
                format: manifest.format,
                reference: c.reference.clone(),
                created: now,
                created_by: actor.to_owned(),
                files: manifest
                    .files
                    .into_iter()
                    .map(|f| ManifestFile {
                        redacted: f.redacted || (redacted && f.name != "custody.json"),
                        name: f.name,
                        media_type: f.media_type,
                        size: f.size,
                        sha256: f.sha256,
                    })
                    .collect(),
                manifest_sha256: String::new(),
            };
            let canonical = serde_json::to_vec(&m).unwrap_or_default();
            m.manifest_sha256 = hex::encode(Sha256::digest(canonical));
            Ok(BuiltPackage {
                manifest: m,
                redactions,
                title,
                product,
            })
        })
    }

    fn file<'a>(
        &'a self,
        reference: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
        Box::pin(async move {
            let Some(entry) = self.index.get(reference).await.map_err(store_err)? else {
                return Ok(None);
            };
            if usize::try_from(entry.value.size).map_or(true, |s| s > MAX_PACKAGE_BYTES) {
                return Err("package archive larger than the bound".to_owned());
            }
            let Some(bytes) = self
                .objects
                .get(&entry.value.sha256)
                .await
                .map_err(|e| format!("package archive not read: {e}"))?
            else {
                return Ok(None);
            };
            let files = read_archive(&bytes).map_err(|e| format!("package archive: {e}"))?;
            Ok(files.into_iter().find(|(n, _)| n == name).map(|(_, b)| b))
        })
    }
}
