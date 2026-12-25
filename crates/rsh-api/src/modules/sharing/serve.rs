//! What a feed serves **now**: the plain list a firewall polls and the STIX objects of its
//! TAXII collection.
//!
//! Every read applies the rules again, so that a withdrawal takes effect at the next poll:
//! entries past their expiry, of a kind or a confidence the feed no longer carries, on the
//! allow-list as it is now, or touching a protected or decoy address or name are not served.
//! Over TAXII, where a client that polls with `added_after` would not notice an absence, a
//! withdrawn or allow-listed entry is served once more as a revoked indicator.
//!
//! Entries that stop being served for another reason (the feed's rules changed, an address
//! became a decoy's) are not announced; consumers drop them at their `valid_until`.

use std::collections::BTreeSet;

use rsh_core::Timestamp;
use rsh_publish::escape::stix_string;
use rsh_publish::format::stix::pattern_for;
use rsh_publish::indicator::{HashAlgorithm as PublishHash, IndicatorValue};
use serde_json::{Value, json};
use uuid::Uuid;

use super::guard::{GuardPolicy, allow_match, canonicalize, protection};
use super::model::{AllowEntry, Audience, Feed, HashAlgorithm, IndicatorKind, PublishedEntry, Tlp};
use super::opsec::{OpsecFilter, filter_for};
use super::ports::{MAX_ALLOW_ENTRIES, Tombstone};
use crate::app::Ctx;
use crate::error::ApiError;
use crate::store::Repository;

/// Most entries of one feed that are served. A feed with more is refused rather than cut: a
/// block list missing entries without saying so would unblock them.
pub const MAX_SERVED: usize = 100_000;

/// Namespace of the object identifiers of feeds.
const STIX_NAMESPACE: Uuid = Uuid::from_u128(0x6f1c_2a58_9b1e_4d0a_8c37_51d2_7a90_4e3b);

/// Why an entry is not served, whatever the feed says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suppressed {
    /// The stored value is not a well-formed indicator (a pipeline row).
    Invalid,
    /// It touches a protected range or name, or a decoy or sensor address.
    Protected,
    /// It is on the allow-list since this time.
    AllowListed {
        /// When the allow-list entry that matches it was last written.
        since: Timestamp,
    },
}

/// The allow-list and the protections as they are now.
pub struct Suppression {
    allow: Vec<AllowEntry>,
    opsec: OpsecFilter,
    policy: GuardPolicy,
}

impl Suppression {
    /// Over `allow` and `opsec`.
    pub fn new(allow: Vec<AllowEntry>, opsec: OpsecFilter) -> Self {
        Self {
            allow,
            opsec,
            policy: GuardPolicy::default(),
        }
    }

    /// The current allow-list and opsec inventory. Failing to read either fails the request:
    /// nothing is served unfiltered.
    pub(crate) async fn load(ctx: &Ctx) -> Result<Self, ApiError> {
        let allow = ctx
            .port::<dyn Repository<AllowEntry>>()?
            .scan(MAX_ALLOW_ENTRIES)
            .await?
            .into_iter()
            .map(|(_, v)| v.value)
            .collect();
        Ok(Self::new(allow, filter_for(ctx).await?))
    }

    /// Why `e` is suppressed, if it is.
    pub fn of(&self, e: &PublishedEntry) -> Option<Suppressed> {
        let Ok(canon) = canonicalize(
            e.kind,
            &e.value,
            e.algorithm,
            e.method.as_deref(),
            &self.policy,
        ) else {
            return Some(Suppressed::Invalid);
        };
        if protection(&canon, &self.opsec).is_some() {
            return Some(Suppressed::Protected);
        }
        allow_match(&canon, &self.allow).map(|a| Suppressed::AllowListed {
            since: a.updated_at.unwrap_or(a.created_at),
        })
    }
}

/// Whether the feed's own rules still carry `e` at `now`.
pub fn current(feed: &Feed, e: &PublishedEntry, now: Timestamp) -> bool {
    e.expires > now && feed.kinds.contains(&e.kind) && e.confidence >= feed.min_confidence
}

/// Whether `value` can be a line of a plain list: printable, one word, not a comment.
fn line_safe(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(['#', ';'])
        && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// The plain list: one value per line, sorted, each once. Only the kinds in `kinds` (all the
/// feed carries when empty).
pub fn plain_list(
    feed: &Feed,
    entries: &[PublishedEntry],
    kinds: &BTreeSet<IndicatorKind>,
    suppression: &Suppression,
    now: Timestamp,
) -> String {
    let mut lines: BTreeSet<&str> = BTreeSet::new();
    for e in entries {
        if (kinds.is_empty() || kinds.contains(&e.kind))
            && current(feed, e, now)
            && line_safe(&e.value)
            && suppression.of(e).is_none()
        {
            lines.insert(&e.value);
        }
    }
    let mut out = String::new();
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn indicator_value(e: &PublishedEntry) -> Option<IndicatorValue> {
    Some(match e.kind {
        IndicatorKind::Address => IndicatorValue::Address {
            value: e.value.parse().ok()?,
        },
        IndicatorKind::Network => IndicatorValue::Network {
            value: rsh_publish::net::Cidr::parse(&e.value).ok()?,
        },
        IndicatorKind::Url => IndicatorValue::Url {
            value: e.value.clone(),
        },
        IndicatorKind::Domain => IndicatorValue::Domain {
            value: e.value.clone(),
        },
        IndicatorKind::FileHash => IndicatorValue::FileHash {
            algorithm: match e.algorithm? {
                HashAlgorithm::Md5 => PublishHash::Md5,
                HashAlgorithm::Sha1 => PublishHash::Sha1,
                HashAlgorithm::Sha256 => PublishHash::Sha256,
                HashAlgorithm::Sha512 => PublishHash::Sha512,
            },
            value: e.value.clone(),
        },
        IndicatorKind::ClientFingerprint => IndicatorValue::ClientFingerprint {
            method: e.method.clone()?,
            value: e.value.clone(),
        },
    })
}

/// How a feed's objects are written for whoever reads them.
#[derive(Clone, Copy, Debug)]
pub struct Rendering<'a> {
    /// Name of the producing identity.
    pub producer: &'a str,
    /// Custom STIX object type of client fingerprints ([`super::names`]).
    pub fingerprint_type: &'a str,
    /// Marking definition of TLP:AMBER+STRICT, which the specification's four do not have;
    /// without one such an entry is marked TLP:RED, never less strictly than asked.
    pub amber_strict_marking: Option<&'a str>,
    /// The marking of an entry when neither it nor its feed says one: every indicator
    /// leaves marked.
    pub default_tlp: Tlp,
}

/// A TLP marking definition of the STIX 2.1 specification (§7.2.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StandardMarking {
    uuid: &'static str,
    level: &'static str,
}

const TLP_WHITE: StandardMarking = StandardMarking {
    uuid: "613f2e26-407d-48c7-9eca-b8e91df99dc9",
    level: "white",
};
const TLP_GREEN: StandardMarking = StandardMarking {
    uuid: "34098fce-860f-48ae-8e50-ebd3cc5e41da",
    level: "green",
};
const TLP_AMBER: StandardMarking = StandardMarking {
    uuid: "f88d31f6-486f-44da-b317-01333bde0b82",
    level: "amber",
};
const TLP_RED: StandardMarking = StandardMarking {
    uuid: "5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
    level: "red",
};
const TLP_CREATED: &str = "2017-01-20T00:00:00.000Z";

impl StandardMarking {
    fn id(self) -> String {
        format!("marking-definition--{}", self.uuid)
    }

    fn object(self) -> Value {
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": self.id(),
            "created": TLP_CREATED,
            "definition_type": "tlp",
            "name": format!("TLP:{}", self.level.to_ascii_uppercase()),
            "definition": {"tlp": self.level},
        })
    }
}

/// The marking of `tlp`: the identifier to refer to and, for a standard one, its definition
/// (a configured AMBER+STRICT definition is the reader's to know).
fn marking_of(tlp: Tlp, rendering: &Rendering<'_>) -> (String, Option<StandardMarking>) {
    let standard = match tlp {
        Tlp::Clear => TLP_WHITE,
        Tlp::Green => TLP_GREEN,
        Tlp::Amber => TLP_AMBER,
        Tlp::Red => TLP_RED,
        Tlp::AmberStrict => match rendering.amber_strict_marking {
            Some(id) => return (id.to_owned(), None),
            None => TLP_RED,
        },
    };
    (standard.id(), Some(standard))
}

/// The pattern of `value`; a client fingerprint under the installation's own object type.
fn pattern(value: &IndicatorValue, rendering: &Rendering<'_>) -> String {
    match value {
        IndicatorValue::ClientFingerprint { method, value } => {
            let t = rendering.fingerprint_type;
            format!(
                "[{t}:method = {} AND {t}:value = {}]",
                stix_string(method),
                stix_string(value)
            )
        }
        other => pattern_for(other),
    }
}

fn identity_id(producer: &str) -> String {
    format!(
        "identity--{}",
        Uuid::new_v5(&STIX_NAMESPACE, producer.as_bytes())
    )
}

/// The indicator of one entry. Its identifier names the feed, the value and the publication, so
/// that a value published again after a withdrawal is a new object (a revoked one is never
/// versioned again).
fn indicator(
    feed: &Feed,
    e: &PublishedEntry,
    rendering: &Rendering<'_>,
    used: &mut BTreeSet<StandardMarking>,
    revoked_at: Option<Timestamp>,
) -> Option<Value> {
    let producer = rendering.producer;
    let value = indicator_value(e)?;
    let id = Uuid::new_v5(
        &STIX_NAMESPACE,
        format!("{}|{}|{}", feed.id, e.key, e.published_at.unix_millis()).as_bytes(),
    );
    let mut labels: Vec<String> = e.tags.iter().cloned().collect();
    let tlp = e.tlp.or(feed.tlp).unwrap_or(rendering.default_tlp);
    labels.push(format!("tlp:{}", tlp_name(tlp)));
    let (marking, standard) = marking_of(tlp, rendering);
    used.extend(standard);
    let modified = revoked_at.unwrap_or_else(|| e.updated_at.max(e.published_at));
    let mut o = json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": format!("indicator--{id}"),
        "created_by_ref": identity_id(producer),
        "created": e.published_at,
        "modified": modified,
        "name": crate::error::clip(&format!("{} {}", e.kind.as_str(), e.value), 512),
        "indicator_types": ["malicious-activity"],
        "pattern": pattern(&value, rendering),
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": e.first_seen.min(e.published_at),
        "valid_until": e.expires,
        "confidence": e.confidence.min(100),
    });
    if let Some(map) = o.as_object_mut() {
        map.insert("object_marking_refs".into(), json!([marking]));
        map.insert("labels".into(), json!(labels));
        // Session identifiers are internal: they are not given to an external recipient.
        if feed.audience == Audience::Internal && !e.sessions.is_empty() {
            let refs: Vec<Value> = e
                .sessions
                .iter()
                .map(|s| json!({"source_name": "rshoney-session", "external_id": s}))
                .collect();
            map.insert("external_references".into(), json!(refs));
        }
        if revoked_at.is_some() {
            map.insert("revoked".into(), json!(true));
        }
    }
    Some(o)
}

fn tlp_name(t: Tlp) -> &'static str {
    match t {
        Tlp::Clear => "clear",
        Tlp::Green => "green",
        Tlp::Amber => "amber",
        Tlp::AmberStrict => "amber+strict",
        Tlp::Red => "red",
    }
}

/// The STIX objects of a feed, each with the time it was added or changed (what TAXII's
/// `added_after` compares): the producer's identity, one indicator per entry served now, a
/// revoked one per entry withdrawn or since allow-listed, and the TLP marking definitions the
/// indicators refer to.
pub fn stix_objects(
    feed: &Feed,
    rendering: &Rendering<'_>,
    entries: &[PublishedEntry],
    tombstones: &[Tombstone],
    suppression: &Suppression,
    now: Timestamp,
) -> Vec<(Timestamp, Value)> {
    let producer = rendering.producer;
    let mut used = BTreeSet::new();
    let mut out = vec![(
        feed.created_at,
        json!({
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id(producer),
            "created": feed.created_at,
            "modified": feed.created_at,
            "name": producer,
            "identity_class": "system",
        }),
    )];
    let mut live = BTreeSet::new();
    for e in entries {
        live.insert((e.key.as_str(), e.published_at.unix_millis()));
        if !current(feed, e, now) {
            continue;
        }
        let (at, revoked) = match suppression.of(e) {
            None => (e.updated_at.max(e.published_at), None),
            Some(Suppressed::AllowListed { since }) => {
                // After the entry's last change, so that the revocation is the newer version.
                let after = e
                    .updated_at
                    .checked_add(std::time::Duration::from_millis(1))
                    .unwrap_or(e.updated_at);
                let at = since.max(after);
                (at, Some(at))
            }
            Some(Suppressed::Invalid | Suppressed::Protected) => continue,
        };
        if let Some(o) = indicator(feed, e, rendering, &mut used, revoked) {
            out.push((at, o));
        }
    }
    for t in tombstones {
        let e = &t.entry;
        if e.expires <= now || live.contains(&(e.key.as_str(), e.published_at.unix_millis())) {
            continue;
        }
        if let Some(o) = indicator(feed, e, rendering, &mut used, Some(t.withdrawn_at)) {
            out.push((t.withdrawn_at, o));
        }
    }
    out.extend(used.into_iter().map(|m| (feed.created_at, m.object())));
    out
}
