//! Helpers of the key-value and SQL Server services (`redis`, `tds`): their event bounds,
//! descriptor loading with messages that name the document, persona facts
//! (`${fact:<name>}`), and the anomaly, outbound and file events they emit. The generic pieces
//! (the event pump that also stores captured content, the password guard, facts) are
//! re-exported from the shared modules.
//!
//! Nothing here is visible to the client (rule R1): every byte a client sees comes from an
//! engine persona named by a descriptor.

use std::collections::BTreeMap;

use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, Endpoint, Event, File, FileArtifact, Hashes,
    OutboundAttempt, OutboundDetail, OutboundVerdict, Payload,
};
use rsh_recorder::{BodyMeta, BodyRole};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::services::{DecoyContext, SessionCtx};
use crate::shared::facts::MissingFact;

pub use crate::shared::auth::REDACTED;
pub use crate::shared::credentials::SecretGuard as CredentialGuard;
pub use crate::shared::descriptor::{load_text, parse_yaml_as_json as parse_yaml};
pub use crate::shared::facts::{
    BasisName, FactSource, decoy_fact, fact_path_allowed, persona_with_facts,
    substitute_fact as substitute,
};
pub use crate::shared::pump::{AfterStore, EventPump, PumpTask, StoredObject};

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 2048;

/// Loads and parses descriptor `kind`/`name` (through a JSON value: enums are single-key
/// maps).
pub fn load_descriptor<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = load_text(ctx, kind, name)?;
    parse_yaml(&format!("{kind}/{name}"), &text)
}

/// Resolves the facts a descriptor names. A decoy fact that is missing is an error: the
/// persona never falls back to a value of its own.
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
) -> Result<BTreeMap<String, String>, String> {
    crate::shared::facts::resolve_facts(ctx, kept_kind, facts, MissingFact::Error)
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The `rshoney.anomaly` event `code` of `protocol`, with extra fields.
pub fn anomaly_event(
    ctx: &SessionCtx,
    protocol: &str,
    code: &str,
    detail: &str,
    extra: &[(&str, Value)],
) -> Event {
    let mut a = AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped(detail)),
        ..AnomalyDetail::default()
    };
    for (k, v) in extra {
        a.extra.insert((*k).to_owned(), v.clone());
    }
    ctx.emitter.event(Payload::Anomaly(a))
}

/// The `rshoney.outbound` event of a connection the client asked the decoy to open (a
/// replication master, a migration target, a linked server): it is never opened, the verdict
/// is `denied`. `host` and `port` are as the client wrote them.
pub fn outbound_event(ctx: &SessionCtx, rule: &str, host: &str, port: Option<u16>) -> Event {
    let host = capped(host);
    let mut target = Endpoint {
        address: Some(host.clone()),
        port,
        ..Endpoint::default()
    };
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => target.ip = Some(ip),
        Err(_) if !host.is_empty() => target.domain = Some(host.clone()),
        Err(_) => {}
    }
    // The emitter keeps the target as the ECS `destination` of an outbound event.
    ctx.emitter.event(Payload::Outbound(OutboundAttempt {
        target,
        url: None,
        detail: OutboundDetail {
            verdict: Some(OutboundVerdict::Denied),
            policy_rule: Some(rule.to_owned()),
            ..OutboundDetail::default()
        },
    }))
}

/// What a captured file is.
#[derive(Clone, Debug, Default)]
pub struct FileInfo {
    /// Path as the client named it.
    pub path: Option<String>,
    /// MIME type.
    pub mime_type: Option<String>,
    /// Protocol it came through.
    pub via: String,
    /// Size of the whole content (when only a prefix was kept).
    pub size: Option<u64>,
    /// SHA-256 of the whole content (when only a prefix was kept).
    pub sha256: Option<String>,
    /// Extra `rshoney.artifact` fields.
    pub extra: Vec<(String, Value)>,
}

/// The `rshoney.file` event of a captured file.
pub fn file_event(ctx: &SessionCtx, info: &FileInfo, stored: Option<&StoredObject>) -> Event {
    let name = info.path.as_deref().map(|p| {
        p.rsplit(['/', '\\'])
            .next()
            .unwrap_or(p)
            .chars()
            .take(255)
            .collect::<String>()
    });
    let sha256 = info
        .sha256
        .clone()
        .or_else(|| stored.map(|s| s.sha256.clone()));
    let mut artifact = ArtifactDetail {
        origin: Some(ArtifactOrigin::Upload),
        names: info.path.clone().map(|p| vec![capped(&p)]),
        via: Some(info.via.clone()),
        object: stored.map(StoredObject::object_ref),
        ..ArtifactDetail::default()
    };
    for (k, v) in &info.extra {
        artifact.extra.insert(k.clone(), v.clone());
    }
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name: name.filter(|n| !n.is_empty()),
            path: info.path.as_deref().map(capped),
            size: info.size.or_else(|| stored.map(|s| s.size)),
            mime_type: info.mime_type.clone(),
            hash: sha256.map(|h| Hashes {
                sha256: Some(h),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact,
    }))
}

/// Body metadata for captured content.
pub fn body_meta(label: &str, media_type: &str) -> BodyMeta {
    let mut meta = BodyMeta::new(BodyRole::Upload);
    meta.label = Some(label.to_owned());
    meta.media_type = Some(media_type.to_owned());
    meta
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// At most [`MAX_EVENT_TEXT`] characters of `s`.
pub fn capped(s: &str) -> String {
    crate::shared::text::cap(s, MAX_EVENT_TEXT)
}

/// Bytes as text (non-UTF-8 replaced), at most [`MAX_EVENT_TEXT`] characters.
pub fn lossy_capped(b: &[u8]) -> String {
    crate::shared::text::lossy(b, MAX_EVENT_TEXT)
}

/// The snake-case label of a serde unit enum value, or of the `tag` field of a tagged one.
pub fn label<T: serde::Serialize>(v: &T, tag: &str) -> String {
    crate::shared::text::label(v, &[tag])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        [("os".to_owned(), "Linux 6.1".to_owned())]
            .into_iter()
            .collect()
    }

    #[test]
    fn fact_sources_parse_as_maps() {
        let m: BTreeMap<String, FactSource> = parse_yaml(
            "facts",
            "a: { value: x }\nb: { decoy_fact: os.name }\nc: { kept: { octets: 8 } }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.get("c"), Some(&FactSource::Kept { octets: 8 }));
        assert!(fact_path_allowed("os.name"));
        assert!(!fact_path_allowed("accounts.0.password"));
        assert!(!fact_path_allowed(".certificates"));
        assert_eq!(
            decoy_fact(&serde_json::json!({"os": {"name": "L", "n": 3}}), "os.n").as_deref(),
            Some("3")
        );
    }

    proptest::proptest! {
        #[test]
        fn substitution_never_panics(s in ".{0,256}") {
            let _ = substitute(&s, &facts());
            let _ = lossy_capped(s.as_bytes());
        }
    }
}
