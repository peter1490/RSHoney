//! Sends a shared artifact to a partner's TAXII 2.1 collection or MISP instance.
//!
//! What leaves is what the partner is allowed and nothing that names the deployment:
//!
//! * the marking of the share, refused above the partner's `max_tlp`;
//! * the sample's digests, size and type; its names, family and the addresses, domains and
//!   URLs found in it only when the outbound guard of the sharing module (decoys, sensors,
//!   internal and reserved ranges, internal names, the allow-list) lets them through. A
//!   withheld value is left out whole, never cut;
//! * not who shared it, why, or for which case;
//! * the sample itself only when the partner accepts samples **and** the connector is told
//!   to (`send_samples`), as the encrypted archive the platform built.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_base::BoxFuture;
use rsh_publish::format::stix::pattern_for;
use rsh_publish::indicator::{HashAlgorithm as PublishHash, IndicatorValue};
use serde_json::{Value, json};
use uuid::Uuid;

use super::http::{ConnectorError, ConnectorHttp};
use crate::modules::artifacts::model::{CONVENTIONAL_PASSWORD, CtiBundle, CtiError, CtiSink, Tlp};
use crate::modules::sharing::guard::{Canon, GuardPolicy, allow_match, canonicalize, protection};
use crate::modules::sharing::model::{AllowEntry, HashAlgorithm, IndicatorKind};
use crate::modules::sharing::opsec::{OpsecFilter, OpsecInventory};
use crate::modules::sharing::ports::MAX_ALLOW_ENTRIES;
use crate::modules::sharing::publish::publish_time;
use crate::store::Repository;

/// Media type of TAXII 2.1.
const TAXII: &str = "application/taxii+json;version=2.1";
/// Longest answer read.
const MAX_ANSWER: usize = 1 << 20;
/// Most indicators of one share.
const MAX_INDICATORS: usize = 2_000;

/// The TLP 1.0 marking definitions of the STIX 2.1 specification (§7.2.1.4).
const TLP_WHITE: (&str, &str) = ("613f2e26-407d-48c7-9eca-b8e91df99dc9", "white");
const TLP_GREEN: (&str, &str) = ("34098fce-860f-48ae-8e50-ebd3cc5e41da", "green");
const TLP_AMBER: (&str, &str) = ("f88d31f6-486f-44da-b317-01333bde0b82", "amber");
const TLP_RED: (&str, &str) = ("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red");
const TLP_CREATED: &str = "2017-01-20T00:00:00.000Z";

/// What a destination speaks.
#[derive(Clone, Debug)]
pub enum Protocol {
    /// TAXII 2.1: objects are added to a collection.
    Taxii {
        /// `…/collections/{id}/objects/`.
        objects_url: String,
        /// Marking definition used for TLP:AMBER+STRICT, which the specification's four do
        /// not express. Without it, such a share is refused.
        amber_strict_marking: Option<String>,
    },
    /// MISP: an event is added.
    Misp {
        /// `…/events/add`.
        events_url: String,
        /// Event distribution level (0: the receiving organisation only).
        distribution: u8,
    },
}

/// How to reach one partner.
pub struct CtiTarget {
    /// Protocol and address.
    pub protocol: Protocol,
    /// Client, with the partner's credential.
    pub client: ConnectorHttp,
    /// Whether samples may be sent. The archive carries the platform's custody record (who
    /// asked for it, the reason and the case).
    pub send_samples: bool,
}

struct Guard {
    opsec: Arc<dyn OpsecInventory>,
    allow: Arc<dyn Repository<AllowEntry>>,
}

/// The [`CtiSink`] over the configured partners.
pub struct CtiPush {
    targets: BTreeMap<String, CtiTarget>,
    producer: String,
    namespace: Uuid,
    guard: OnceLock<Guard>,
}

/// What of one share the guard let through.
struct Cleared {
    hashes: Vec<(HashAlgorithm, String)>,
    names: Vec<String>,
    family: Option<String>,
    capabilities: Vec<String>,
    indicators: Vec<Canon>,
    withheld: usize,
}

fn hash_algorithm(name: &str) -> Option<HashAlgorithm> {
    match name.to_ascii_lowercase().replace('-', "").as_str() {
        "md5" => Some(HashAlgorithm::Md5),
        "sha1" => Some(HashAlgorithm::Sha1),
        "sha256" => Some(HashAlgorithm::Sha256),
        "sha512" => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

/// What of `bundle` may leave. The values of one bundle share one reading budget: what is
/// left once it is used up is withheld. Reading them is processor work, for a blocking thread.
fn clear(
    bundle: &CtiBundle,
    filter: &OpsecFilter,
    allow: &[AllowEntry],
) -> Result<Cleared, CtiError> {
    let policy = GuardPolicy::default();
    let a = &bundle.artifact;
    let may = |c: &Canon| protection(c, filter).is_none() && allow_match(c, allow).is_none();
    let session = RefCell::new(filter.session());
    let clean = |s: &str| session.borrow_mut().scrub(s).1 == 0;
    let text = |s: &str| !s.is_empty() && clean(s);
    let mut hashes = Vec::new();
    for (algorithm, value) in [
        (HashAlgorithm::Sha256, a.sha256.to_hex()),
        (HashAlgorithm::Sha1, a.sha1.clone()),
        (HashAlgorithm::Md5, a.md5.clone()),
    ] {
        match canonicalize(
            IndicatorKind::FileHash,
            &value,
            Some(algorithm),
            None,
            &policy,
        ) {
            Ok(Canon::FileHash(alg, v)) if may(&Canon::FileHash(alg, v.clone())) => {
                hashes.push((alg, v))
            }
            _ => {
                return Err(CtiError::Refused(
                    "the artifact's own digest is allow-listed or protected".into(),
                ));
            }
        }
    }
    let mut withheld = 0usize;
    let mut seen = BTreeSet::new();
    let mut indicators = Vec::new();
    for i in &bundle.indicators {
        let (kind, algorithm) = match i.kind.as_str() {
            "ipv4" | "ipv6" => (IndicatorKind::Address, None),
            "domain" => (IndicatorKind::Domain, None),
            "url" => (IndicatorKind::Url, None),
            "payload_hash" => (IndicatorKind::FileHash, Some(HashAlgorithm::Sha256)),
            // A digest written in a file is not known to be a file's (password hashes are
            // written the same way); addresses of people, paths and keys are not sent.
            _ => {
                withheld = withheld.saturating_add(1);
                continue;
            }
        };
        let algorithm = algorithm.or_else(|| {
            (kind == IndicatorKind::FileHash)
                .then(|| i.qualifier.as_deref().and_then(hash_algorithm))
                .flatten()
        });
        match canonicalize(kind, &i.value, algorithm, None, &policy) {
            Ok(c) if may(&c) && clean(&c.value()) => {
                if indicators.len() < MAX_INDICATORS && seen.insert(c.key()) {
                    indicators.push(c);
                }
            }
            _ => withheld = withheld.saturating_add(1),
        }
    }
    let kept = |v: &[String], withheld: &mut usize| -> Vec<String> {
        v.iter()
            .filter(|s| {
                let ok = text(s);
                if !ok {
                    *withheld = withheld.saturating_add(1);
                }
                ok
            })
            .take(64)
            .cloned()
            .collect()
    };
    let names = kept(&a.names, &mut withheld);
    let capabilities = kept(&a.capabilities, &mut withheld);
    Ok(Cleared {
        hashes,
        names,
        family: a.family.clone().filter(|f| text(f)),
        capabilities,
        indicators,
        withheld,
    })
}

fn stix_hash(a: HashAlgorithm) -> (&'static str, PublishHash) {
    match a {
        HashAlgorithm::Md5 => ("MD5", PublishHash::Md5),
        HashAlgorithm::Sha1 => ("SHA-1", PublishHash::Sha1),
        HashAlgorithm::Sha256 => ("SHA-256", PublishHash::Sha256),
        HashAlgorithm::Sha512 => ("SHA-512", PublishHash::Sha512),
    }
}

fn publish_value(c: &Canon) -> Option<IndicatorValue> {
    Some(match c {
        Canon::Address(a) => IndicatorValue::Address { value: *a },
        Canon::Domain(d) => IndicatorValue::Domain { value: d.clone() },
        Canon::Url { url, .. } => IndicatorValue::Url { value: url.clone() },
        Canon::FileHash(a, v) => IndicatorValue::FileHash {
            algorithm: stix_hash(*a).1,
            value: v.clone(),
        },
        Canon::Network(_) | Canon::Fingerprint(..) => return None,
    })
}

fn misp_type(c: &Canon) -> Option<(&'static str, &'static str)> {
    Some(match c {
        Canon::Address(_) => ("ip-dst", "Network activity"),
        Canon::Domain(_) => ("domain", "Network activity"),
        Canon::Url { .. } => ("url", "Network activity"),
        Canon::FileHash(HashAlgorithm::Sha256, _) => ("sha256", "Payload delivery"),
        Canon::FileHash(HashAlgorithm::Sha1, _) => ("sha1", "Payload delivery"),
        Canon::FileHash(HashAlgorithm::Md5, _) => ("md5", "Payload delivery"),
        Canon::FileHash(HashAlgorithm::Sha512, _) => ("sha512", "Payload delivery"),
        Canon::Network(_) | Canon::Fingerprint(..) => return None,
    })
}

impl CtiPush {
    /// A sink over `targets`, by partner identifier. `producer` names this side in what is
    /// sent and seeds the object identifiers, so keep it stable.
    pub fn new(targets: BTreeMap<String, CtiTarget>, producer: String) -> Self {
        let namespace = Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("cti|{producer}").as_bytes());
        Self {
            targets,
            producer,
            namespace,
            guard: OnceLock::new(),
        }
    }

    /// Gives the sink the outbound guard. Until then nothing is sent.
    pub fn protect(&self, opsec: Arc<dyn OpsecInventory>, allow: Arc<dyn Repository<AllowEntry>>) {
        let _ = self.guard.set(Guard { opsec, allow });
    }

    async fn cleared(&self, bundle: &CtiBundle) -> Result<Cleared, CtiError> {
        let guard = self
            .guard
            .get()
            .ok_or_else(|| CtiError::Unavailable("the outbound guard is not set up".into()))?;
        let snapshot = guard
            .opsec
            .snapshot()
            .await
            .map_err(CtiError::Unavailable)?;
        let allow: Vec<AllowEntry> = guard
            .allow
            .scan(MAX_ALLOW_ENTRIES)
            .await
            .map_err(|e| CtiError::Unavailable(e.to_string()))?
            .into_iter()
            .map(|(_, v)| v.value)
            .collect();
        let bundle = bundle.clone();
        tokio::task::spawn_blocking(move || clear(&bundle, &OpsecFilter::new(&snapshot), &allow))
            .await
            .map_err(|_| CtiError::Unavailable("the outbound guard did not finish".into()))?
    }

    fn id(&self, kind: &str, key: &str) -> String {
        format!("{kind}--{}", Uuid::new_v5(&self.namespace, key.as_bytes()))
    }

    /// The STIX 2.1 objects of one share.
    fn stix(
        &self,
        bundle: &CtiBundle,
        cleared: &Cleared,
        amber_strict: Option<&str>,
    ) -> Result<Vec<Value>, CtiError> {
        let a = &bundle.artifact;
        let tlp = match bundle.tlp {
            Tlp::Clear => Some(TLP_WHITE),
            Tlp::Green => Some(TLP_GREEN),
            Tlp::Amber => Some(TLP_AMBER),
            Tlp::Red => Some(TLP_RED),
            Tlp::AmberStrict => None,
        };
        let mut objects = Vec::new();
        let marking = match tlp {
            Some((uuid, level)) => {
                let id = format!("marking-definition--{uuid}");
                objects.push(json!({
                    "type": "marking-definition", "spec_version": "2.1", "id": id,
                    "created": TLP_CREATED, "definition_type": "tlp",
                    "name": format!("TLP:{}", level.to_ascii_uppercase()),
                    "definition": {"tlp": level},
                }));
                id
            }
            None => amber_strict
                .ok_or_else(|| {
                    CtiError::Refused(
                        "no marking definition is configured for TLP:AMBER+STRICT".into(),
                    )
                })?
                .to_owned(),
        };
        let marks = json!([marking]);
        let identity = self.id("identity", "identity");
        objects.push(json!({
            "type": "identity", "spec_version": "2.1", "id": identity,
            "created": "1970-01-01T00:00:00.000Z", "modified": "1970-01-01T00:00:00.000Z",
            "name": self.producer, "identity_class": "organization",
            "object_marking_refs": marks,
        }));
        let sha256 = a.sha256.to_hex();
        let file = self.id("file", &format!("file|{sha256}"));
        let mut hashes = serde_json::Map::new();
        for (algorithm, value) in &cleared.hashes {
            hashes.insert(stix_hash(*algorithm).0.to_owned(), json!(value));
        }
        let mut object = json!({
            "type": "file", "spec_version": "2.1", "id": file,
            "hashes": hashes, "size": a.size, "object_marking_refs": marks,
        });
        if let Some(name) = cleared.names.first() {
            object["name"] = json!(name);
        }
        if let Some(mime) = &a.mime {
            object["mime_type"] = json!(mime);
        }
        objects.push(object);
        let created = publish_time(a.first_seen).to_rfc3339();
        let modified = publish_time(bundle.shared_at.max(a.first_seen)).to_rfc3339();
        let mut refs = vec![file];
        let indicator = |value: IndicatorValue, key: &str, kind: &str, name: String| {
            let id = self.id("indicator", &format!("indicator|{sha256}|{key}"));
            json!({
                "type": "indicator", "spec_version": "2.1", "id": id,
                "created_by_ref": identity, "created": created, "modified": modified,
                "name": name, "indicator_types": [kind],
                "pattern": pattern_for(&value), "pattern_type": "stix",
                "valid_from": created, "object_marking_refs": marks,
            })
        };
        let mut push = |o: Value, refs: &mut Vec<String>| {
            if let Some(id) = o["id"].as_str() {
                refs.push(id.to_owned());
            }
            objects.push(o);
        };
        let mut sample = indicator(
            IndicatorValue::FileHash {
                algorithm: PublishHash::Sha256,
                value: sha256.clone(),
            },
            "sample",
            "malicious-activity",
            format!("{} sample", a.file_type),
        );
        let mut labels = cleared.capabilities.clone();
        labels.extend(cleared.family.clone());
        if !labels.is_empty() {
            sample["labels"] = json!(labels);
        }
        push(sample, &mut refs);
        for c in &cleared.indicators {
            if let Some(v) = publish_value(c) {
                // Found in the sample by static analysis: nothing says what it is for.
                let o = indicator(v, &c.key(), "unknown", "seen in the sample".to_owned());
                push(o, &mut refs);
            }
        }
        if let Some(archive) = &bundle.archive {
            let id = self.id("artifact", &format!("archive|{sha256}"));
            push(
                json!({
                    "type": "artifact", "spec_version": "2.1", "id": id,
                    "mime_type": "application/zip",
                    "payload_bin": STANDARD.encode(archive),
                    "encryption_algorithm": "mime-type-indicated",
                    "decryption_key": CONVENTIONAL_PASSWORD,
                    "object_marking_refs": marks,
                }),
                &mut refs,
            );
        }
        objects.push(json!({
            "type": "grouping", "spec_version": "2.1",
            "id": self.id("grouping", &format!("grouping|{sha256}")),
            "created_by_ref": identity, "created": created, "modified": modified,
            "name": format!("Artifact {sha256}"), "context": "malware-analysis",
            "object_refs": refs, "object_marking_refs": marks,
        }));
        Ok(objects)
    }

    /// The MISP event of one share.
    fn misp(&self, bundle: &CtiBundle, cleared: &Cleared, distribution: u8) -> Value {
        let a = &bundle.artifact;
        let tlp = match bundle.tlp {
            Tlp::Clear => "tlp:clear",
            Tlp::Green => "tlp:green",
            Tlp::Amber => "tlp:amber",
            Tlp::AmberStrict => "tlp:amber+strict",
            Tlp::Red => "tlp:red",
        };
        let attribute = |kind: &str, category: &str, value: &str, to_ids: bool| json!({"type": kind, "category": category, "value": value, "to_ids": to_ids});
        let mut attributes = Vec::new();
        for (algorithm, value) in &cleared.hashes {
            let kind = match algorithm {
                HashAlgorithm::Md5 => "md5",
                HashAlgorithm::Sha1 => "sha1",
                HashAlgorithm::Sha256 => "sha256",
                HashAlgorithm::Sha512 => "sha512",
            };
            attributes.push(attribute(kind, "Payload delivery", value, true));
        }
        for name in &cleared.names {
            attributes.push(attribute("filename", "Payload delivery", name, false));
        }
        for c in &cleared.indicators {
            if let Some((kind, category)) = misp_type(c) {
                // Found in the sample: not for automatic blocking.
                attributes.push(attribute(kind, category, &c.value(), false));
            }
        }
        if let Some(archive) = &bundle.archive {
            let mut o = attribute(
                "attachment",
                "Payload delivery",
                &format!("{}.zip", a.sha256.to_hex()),
                false,
            );
            o["data"] = json!(STANDARD.encode(archive));
            o["comment"] = json!(format!("password: {CONVENTIONAL_PASSWORD}"));
            attributes.push(o);
        }
        let mut tags = vec![json!({"name": tlp})];
        tags.extend(cleared.family.iter().map(|f| json!({"name": f})));
        let date: String = bundle.shared_at.to_string().chars().take(10).collect();
        json!({"Event": {
            "uuid": Uuid::new_v5(
                &self.namespace,
                format!("share|{}", bundle.share_id).as_bytes(),
            ),
            "info": format!("{}: {} sample {}", self.producer, a.file_type, a.sha256.to_hex()),
            "date": date,
            "distribution": distribution.to_string(),
            // Not assessed here.
            "threat_level_id": "4",
            "analysis": "0",
            "published": false,
            "Tag": tags,
            "Attribute": attributes,
        }})
    }

    async fn push_taxii(
        &self,
        target: &CtiTarget,
        url: &str,
        objects: Vec<Value>,
    ) -> Result<String, CtiError> {
        let body = serde_json::to_vec(&json!({"objects": objects}))
            .map_err(|e| CtiError::Unavailable(e.to_string()))?;
        let answer = target
            .client
            .send(
                reqwest::Method::POST,
                url,
                &[("accept", TAXII), ("content-type", TAXII)],
                Some(body),
                MAX_ANSWER,
            )
            .await
            .map_err(failed)?;
        let status: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
        let count = |k: &str| status[k].as_u64();
        let (Some(id), Some(failures), Some(pending)) = (
            status["id"].as_str(),
            count("failure_count"),
            count("pending_count"),
        ) else {
            return Err(CtiError::Refused(
                "the server did not answer with a TAXII status".into(),
            ));
        };
        if failures > 0 {
            return Err(CtiError::Refused(format!(
                "{failures} objects were refused"
            )));
        }
        let pending = if pending > 0 { " (pending)" } else { "" };
        Ok(format!("taxii:{id}{pending}"))
    }

    async fn push_misp(
        &self,
        target: &CtiTarget,
        url: &str,
        event: Value,
    ) -> Result<String, CtiError> {
        let body = serde_json::to_vec(&event).map_err(|e| CtiError::Unavailable(e.to_string()))?;
        let answer = target
            .client
            .send(
                reqwest::Method::POST,
                url,
                &[("content-type", "application/json")],
                Some(body),
                // The answer echoes the event, the attachment included.
                64 << 20,
            )
            .await
            .map_err(failed)?;
        let answer: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
        let id = answer["Event"]["uuid"]
            .as_str()
            .ok_or_else(|| CtiError::Refused("MISP did not answer with the event".into()))?;
        Ok(format!("misp:{id}"))
    }
}

fn failed(e: ConnectorError) -> CtiError {
    match e {
        ConnectorError::Status(s) if (400..500).contains(&s) && s != 429 => {
            CtiError::Refused(e.to_string())
        }
        other => CtiError::Unavailable(other.to_string()),
    }
}

impl CtiSink for CtiPush {
    fn send<'a>(&'a self, bundle: &'a CtiBundle) -> BoxFuture<'a, Result<String, CtiError>> {
        Box::pin(async move {
            let target = self
                .targets
                .get(&bundle.destination.id)
                .ok_or(CtiError::Disabled)?;
            if bundle.tlp > bundle.destination.max_tlp {
                return Err(CtiError::Refused(
                    "marked above what the partner may get".into(),
                ));
            }
            if bundle.archive.is_some() && !target.send_samples {
                return Err(CtiError::Refused(
                    "this connector does not send samples (send_samples)".into(),
                ));
            }
            let cleared = self.cleared(bundle).await?;
            if cleared.withheld > 0 {
                tracing::info!(
                    share = %bundle.share_id,
                    withheld = cleared.withheld,
                    "values withheld from a shared artifact"
                );
            }
            match &target.protocol {
                Protocol::Taxii {
                    objects_url,
                    amber_strict_marking,
                } => {
                    let objects = self.stix(bundle, &cleared, amber_strict_marking.as_deref())?;
                    self.push_taxii(target, objects_url, objects).await
                }
                Protocol::Misp {
                    events_url,
                    distribution,
                } => {
                    let event = self.misp(bundle, &cleared, *distribution);
                    self.push_misp(target, events_url, event).await
                }
            }
        })
    }
}
