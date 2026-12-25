//! The keyed documents (table `actor_state`, in the state database): what the pipeline keeps of
//! every session, visit, finding, honeytoken trip, credential record, enrichment, link and
//! alert (`rsh-workers/<kind>/<shard>`, 400 days by default, credentials 90), its working
//! state and the platform's own documents.
//!
//! * The record of the erased source is **removed**: a pipeline record of a session, visit,
//!   finding, trip, enrichment, credential or refused event whose every source address is in
//!   the network (one of a session that a case under legal hold names is kept, and listed),
//!   and a link with an end there, under a legal hold too.
//! * Alert records are **rewritten**, as the alert rows and their history are.
//! * Everything else that names the network is **listed** for a person: the working state a
//!   program reads, records of other sources that mention the address, the platform's own
//!   documents. Values that are not JSON are looked at as text; what is compressed or encoded in
//!   them is not read.

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Jobs;
use super::documents::{Found, ListedReference, ListedWhy, Listing, short_path};
use super::names::Names;
use super::notation::{MAX_JSON_DEPTH, names_network, redact_addresses, redact_string};
use crate::actor_state::{CasActorStateStore, ScannedEntry};
use crate::error::{StoreError, StoreResult};
use crate::events::RefKind;

/// The table the keyed documents are listed under.
const TABLE: &str = "actor_state";
/// Where the pipeline keeps its records: `rsh-workers/<kind>/<shard>`.
const PIPELINE: &str = "rsh-workers/";
/// Kinds of pipeline records that are about one source and go with it.
const SOURCE_RECORDS: [&str; 7] = [
    "session",
    "visit",
    "finding",
    "token_trip",
    "enrichment_update",
    "credential",
    "rejected_event",
];
/// Entries read in one page: a value is at most 1 MiB by default.
const PAGE: usize = 64;
/// Attempts at one entry under concurrent changes.
const ATTEMPTS: usize = 8;

/// Where the pass over the keyed documents stands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyedPosition {
    /// The last entry examined, namespace and key in hexadecimal: a report holds no readable
    /// address.
    pub after: Option<(String, String)>,
    /// The pass reached the end.
    pub done: bool,
}

/// What the pass did in one run.
#[derive(Debug, Default)]
pub(super) struct KeyedErasure {
    pub deleted: u64,
    pub rewritten: u64,
    /// Records of the source kept for a legal hold.
    pub held: u64,
    pub more: bool,
}

/// One entry, read.
struct Read {
    at: ScannedEntry,
    /// The value, when it is JSON.
    json: Option<Value>,
    /// Sessions it names.
    sessions: BTreeSet<String>,
    /// Events it is the record of.
    events: BTreeSet<String>,
}

/// What is done with an entry that names the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Remove,
    Rewrite,
    List(ListedWhy),
    /// A record of the source that a legal hold keeps.
    Held,
}

/// The pipeline's kind of a record, from its namespace.
fn pipeline_kind(namespace: &str) -> Option<&str> {
    namespace
        .strip_prefix(PIPELINE)
        .and_then(|rest| rest.split('/').next())
}

/// The record inside the pipeline's envelope, else the value itself.
fn record(v: &Value) -> &Value {
    v.get("record").unwrap_or(v)
}

fn strings(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) => {
            out.insert(s.clone());
        }
        Value::Array(a) => a.iter().for_each(|x| {
            if let Value::String(s) = x {
                out.insert(s.clone());
            }
        }),
        Value::Object(o) => {
            if let Some(Value::String(id)) = o.get("id") {
                out.insert(id.clone());
            }
        }
        _ => {}
    }
}

/// The sessions a document names: under `session_id`, `session` and `sessions`, and as
/// `session:<id>`.
fn sessions_in(v: &Value, depth: usize, out: &mut BTreeSet<String>) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match v {
        Value::String(s) => {
            if let Some(id) = s.strip_prefix("session:") {
                out.insert(id.to_owned());
            }
        }
        Value::Array(a) => a.iter().for_each(|x| sessions_in(x, depth + 1, out)),
        Value::Object(o) => {
            for (k, x) in o {
                if matches!(k.as_str(), "session_id" | "session" | "sessions") {
                    strings(x, out);
                }
                sessions_in(x, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// The source addresses a record states for itself: `source_ip` and `source.ip`.
fn sources_in<'a>(v: &'a Value, depth: usize, out: &mut Vec<&'a str>) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match v {
        Value::Array(a) => a.iter().for_each(|x| sources_in(x, depth + 1, out)),
        Value::Object(o) => {
            if let Some(Value::String(ip)) = o.get("source_ip") {
                out.push(ip);
            }
            if let Some(Value::String(ip)) = o.get("source").and_then(|s| s.get("ip")) {
                out.push(ip);
            }
            o.values().for_each(|x| sources_in(x, depth + 1, out));
        }
        _ => {}
    }
}

/// Whether the record states sources, and each lies in `net`.
fn of_source(v: &Value, net: &IpNet) -> bool {
    let mut sources = Vec::new();
    sources_in(v, 0, &mut sources);
    !sources.is_empty() && sources.iter().all(|s| names_network(net, s))
}

fn read(at: ScannedEntry) -> Read {
    let json: Option<Value> = serde_json::from_slice(&at.entry.value).ok();
    let mut sessions = BTreeSet::new();
    let mut events = BTreeSet::new();
    if let Some(v) = &json {
        sessions_in(v, 0, &mut sessions);
        if pipeline_kind(&at.namespace) == Some("rejected_event")
            && let Some(Value::String(id)) = record(v).pointer("/event/event/id")
        {
            events.insert(id.clone());
        }
    }
    Read {
        at,
        json,
        sessions,
        events,
    }
}

/// Whether anything of the entry names the network: its namespace, key or value.
fn names(read: &Read, net: &IpNet) -> bool {
    let (places, over) = places(read, net);
    !places.is_empty() || over > 0
}

/// Replaces the addresses of `net` in the texts of `v` and drops the list items that are one,
/// keeping every field and its type: the record stays one its readers decode. Says whether
/// anything changed.
fn rewrite_texts(v: &mut Value, net: &IpNet, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match v {
        Value::String(s) => redact_string(s, net),
        Value::Array(a) => {
            let before = a.len();
            a.retain(|x| !matches!(x, Value::String(s) if names_network(net, s)));
            let mut changed = a.len() != before;
            for x in a {
                changed |= rewrite_texts(x, net, depth + 1);
            }
            changed
        }
        Value::Object(o) => {
            let mut changed = false;
            for x in o.values_mut() {
                changed |= rewrite_texts(x, net, depth + 1);
            }
            changed
        }
        _ => false,
    }
}

fn verdict(read: &Read, net: &IpNet, held: bool) -> Verdict {
    let listed = Verdict::List(if held {
        ListedWhy::LegalHold
    } else {
        ListedWhy::Value
    });
    let (Some(kind), Some(v)) = (pipeline_kind(&read.at.namespace), &read.json) else {
        return listed;
    };
    let record = record(v);
    if SOURCE_RECORDS.contains(&kind) && of_source(record, net) {
        return if held { Verdict::Held } else { Verdict::Remove };
    }
    // A link names its ends `source:<address>`; the row of it is removed too.
    let end = |name: &str| {
        record
            .pointer(&format!("/body/{name}"))
            .and_then(Value::as_str)
            .is_some_and(|s| names_network(net, s))
    };
    match kind {
        "link" if end("from") || end("to") => Verdict::Remove,
        "alert" => Verdict::Rewrite,
        _ => listed,
    }
}

/// Where in the entry the network is named.
fn places(read: &Read, net: &IpNet) -> (Vec<String>, u64) {
    let text = |s: &str| names_network(net, s) || redact_addresses(s, net).is_some();
    let mut found = Found::default();
    match &read.json {
        Some(v) => found.program("value", v, net),
        None => {
            if text(&String::from_utf8_lossy(&read.at.entry.value)) {
                found.listed.push(("value".to_owned(), ListedWhy::Value));
            }
        }
    }
    let mut places: Vec<String> = found.listed.into_iter().map(|(place, _)| place).collect();
    if text(&read.at.namespace) || text(&read.at.key) {
        places.push("key".to_owned());
    }
    (places, found.listed_over)
}

fn list(read: &Read, net: &IpNet, why: ListedWhy, listing: &mut Listing) {
    let id = format!("{}/{}", read.at.namespace, read.at.key);
    let id = short_path(redact_addresses(&id, net).as_deref().unwrap_or(&id));
    let (places, over) = places(read, net);
    for field in places {
        listing.add(ListedReference {
            table: TABLE.to_owned(),
            id: id.clone(),
            field,
            why,
        });
    }
    listing.count(over);
}

/// What the changes of one entry came to.
enum Done {
    Removed,
    Rewritten,
    /// Listed, or nothing to do any more.
    Left,
}

fn position(p: &KeyedPosition) -> StoreResult<Option<(String, String)>> {
    let text = |h: &str| {
        hex::decode(h)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| StoreError::invalid("unreadable keyed position"))
    };
    p.after
        .as_ref()
        .map(|(ns, key)| Ok((text(ns)?, text(key)?)))
        .transpose()
}

impl Jobs<'_> {
    /// Removes, rewrites or lists what the keyed documents keep of `net`, going on from `at`
    /// and examining about `bound` entries. `held` names the sessions and events that cases
    /// under legal hold keep.
    pub(super) async fn erase_keyed(
        &self,
        store: &dyn CasActorStateStore,
        net: &IpNet,
        held: &Names<'_>,
        request: &str,
        (at, bound, listing): (&mut KeyedPosition, usize, &mut Listing),
    ) -> StoreResult<KeyedErasure> {
        let mut out = KeyedErasure::default();
        if at.done {
            return Ok(out);
        }
        // What has expired is read by no one and still stored: it goes first.
        while store.purge_expired(1_000).await? >= 1_000 {}
        let mut after = position(at)?;
        let mut examined = 0usize;
        loop {
            if examined >= bound {
                out.more = true;
                return Ok(out);
            }
            let limit = PAGE.min(bound - examined);
            let cursor = after.as_ref().map(|(ns, k)| (ns.as_str(), k.as_str()));
            let page = store.scan_after(cursor, limit).await?;
            examined = examined.saturating_add(page.len());
            let last = page.last().map(|e| (e.namespace.clone(), e.key.clone()));
            let full = page.len() >= limit;
            let named: Vec<Read> = page
                .into_iter()
                .map(read)
                .filter(|r| names(r, net))
                .collect();
            let sessions = named.iter().flat_map(|r| r.sessions.iter().cloned());
            let sessions = held.among(RefKind::Session, sessions.collect()).await?;
            let events = named.iter().flat_map(|r| r.events.iter().cloned());
            let events = held.among(RefKind::EventId, events.collect()).await?;
            let (mut removed, mut rewritten) = (0u64, 0u64);
            for entry in named {
                let kept =
                    !entry.sessions.is_disjoint(&sessions) || !entry.events.is_disjoint(&events);
                match self.erase_entry(store, entry, net, kept, listing).await? {
                    (Done::Removed, _) => removed += 1,
                    (Done::Rewritten, _) => rewritten += 1,
                    (Done::Left, held_back) => out.held += u64::from(held_back),
                }
            }
            if removed + rewritten > 0 {
                self.audit(
                    "actor_state.erase",
                    "ErasureRequest",
                    request,
                    &serde_json::json!({ "removed": removed, "rewritten": rewritten }),
                )
                .await?;
                out.deleted += removed;
                out.rewritten += rewritten;
            }
            match last {
                Some((ns, key)) if full => {
                    at.after = Some((hex::encode(&ns), hex::encode(&key)));
                    after = Some((ns, key));
                }
                _ => {
                    *at = KeyedPosition {
                        after: None,
                        done: true,
                    };
                    return Ok(out);
                }
            }
        }
    }

    /// One entry that names the network, retried while others write it. Says what was done,
    /// and whether a legal hold kept it.
    async fn erase_entry(
        &self,
        store: &dyn CasActorStateStore,
        mut entry: Read,
        net: &IpNet,
        kept: bool,
        listing: &mut Listing,
    ) -> StoreResult<(Done, bool)> {
        for _ in 0..ATTEMPTS {
            let (ns, key) = (entry.at.namespace.clone(), entry.at.key.clone());
            let revision = entry.at.entry.revision;
            let outcome = match verdict(&entry, net, kept) {
                Verdict::Held => {
                    list(&entry, net, ListedWhy::LegalHold, listing);
                    return Ok((Done::Left, true));
                }
                Verdict::List(why) => {
                    list(&entry, net, why, listing);
                    return Ok((Done::Left, false));
                }
                Verdict::Remove => {
                    let done = store.compare_and_delete(&ns, &key, revision).await?;
                    done.is_applied().then_some(Done::Removed)
                }
                Verdict::Rewrite => {
                    let mut value = entry.json.clone().unwrap_or(Value::Null);
                    if !rewrite_texts(&mut value, net, 0) {
                        // Only a name of it says it.
                        list(&entry, net, ListedWhy::Value, listing);
                        return Ok((Done::Left, false));
                    }
                    let bytes = serde_json::to_vec(&value)
                        .map_err(|e| StoreError::Integrity(format!("keyed document: {e}")))?;
                    let ttl: Option<Duration> = entry.at.entry.expires_at.map(|t| {
                        t.unix_nanos()
                            .saturating_sub(self.state.now().unix_nanos())
                            .try_into()
                            .map_or(Duration::ZERO, Duration::from_nanos)
                    });
                    match store
                        .compare_and_set(&ns, &key, Some(revision), Bytes::from(bytes), ttl)
                        .await
                    {
                        Ok(done) => {
                            if done.is_applied() {
                                // What a name or a key still says is left for a person.
                                entry.json = Some(value);
                                list(&entry, net, ListedWhy::Value, listing);
                            }
                            done.is_applied().then_some(Done::Rewritten)
                        }
                        // No room left for the longer text.
                        Err(StoreError::LimitExceeded { .. }) => {
                            list(&entry, net, ListedWhy::Value, listing);
                            return Ok((Done::Left, false));
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            if let Some(done) = outcome {
                return Ok((done, false));
            }
            // Written meanwhile: read it again.
            match store.get_entry(&ns, &key).await? {
                Some(now) => {
                    entry = read(ScannedEntry {
                        namespace: ns,
                        key,
                        entry: now,
                    });
                    if !names(&entry, net) {
                        return Ok((Done::Left, false));
                    }
                }
                None => return Ok((Done::Left, false)),
            }
        }
        Err(StoreError::Unavailable(
            "a keyed document kept changing during the erasure".into(),
        ))
    }
}
