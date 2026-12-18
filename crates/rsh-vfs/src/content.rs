//! Lazily generated content: templated configuration files and files that embed
//! honeytokens, possibly different for every actor.

use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

/// What a [`ContentProvider`] is asked to produce.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GenerateRequest {
    /// Filesystem identifier.
    pub fs_id: String,
    /// Overlay key the content is generated for: one actor in private mode, the shared world
    /// otherwise. Content is generated once per world and path, then kept.
    pub world: String,
    /// Actor whose operation triggered generation.
    pub actor: String,
    /// Canonical path of the file in the flavour's syntax.
    pub path: String,
    /// Provider name from the manifest.
    pub provider: String,
    /// Free-form parameters from the manifest.
    pub params: serde_json::Value,
}

/// A secret a provider embedded in generated content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedToken {
    /// Identifier under which the honeytoken manager tracks this secret.
    pub token_id: String,
    /// For example `password`, `api_key`, `session_cookie`, `aws_access_key`.
    pub kind: String,
    /// The secret as planted, so later use can be traced to this actor.
    pub value: String,
    /// Byte range of the secret inside the content, if the provider knows it.
    pub offset: Option<u64>,
    /// Length in bytes of the secret inside the content, if the provider knows it.
    pub len: Option<u64>,
}

/// Output of a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Generated {
    /// The file content. Its length becomes the file size.
    pub content: Bytes,
    /// Secrets minted for this world, reported once through the observer.
    pub minted: Vec<MintedToken>,
}

/// Failure of a provider. Reading the file then fails with [`crate::VfsError::Io`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("content provider failed: {0}")]
pub struct ProviderError(pub String);

/// Produces file content on first access. Registered by name on the filesystem; the manifest
/// refers to the name.
///
/// The filesystem caches the result per world, so a provider does not need to be
/// deterministic for an actor to see the same content twice. It should still be deterministic
/// for a given world if overlays may be lost (cache capacity, store failure).
pub trait ContentProvider: Send + Sync + 'static {
    /// Produces the content of one file for one world.
    fn generate<'a>(
        &'a self,
        request: &'a GenerateRequest,
    ) -> BoxFuture<'a, Result<Generated, ProviderError>>;
}

/// A provider that returns fixed content with `{{world}}`, `{{actor}}` and `{{path}}`
/// substituted. Useful in tests and for simple templated files.
#[derive(Clone, Debug)]
pub struct TemplateProvider {
    template: String,
}

impl TemplateProvider {
    /// A provider that substitutes `{{world}}`, `{{actor}}` and `{{path}}` in `template`.
    pub fn new(template: impl Into<String>) -> Self {
        Self {
            template: template.into(),
        }
    }
}

impl ContentProvider for TemplateProvider {
    fn generate<'a>(
        &'a self,
        request: &'a GenerateRequest,
    ) -> BoxFuture<'a, Result<Generated, ProviderError>> {
        let text = self
            .template
            .replace("{{world}}", &request.world)
            .replace("{{actor}}", &request.actor)
            .replace("{{path}}", &request.path);
        Box::pin(async move {
            Ok(Generated {
                content: Bytes::from(text),
                minted: Vec::new(),
            })
        })
    }
}
