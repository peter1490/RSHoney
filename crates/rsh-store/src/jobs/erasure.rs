//! The parts of [`super::Jobs::erase_source`] that work on the state store: the pipeline and
//! intake tables (purged), the cluster's source memberships (purged), and the alert rows and
//! their history snapshots (rewritten so they no longer name an erased address).
//!
//! An address is "erased" when it lies inside the request's network. Text is scanned for
//! address tokens (IPv4, IPv6, IPv4-mapped IPv6, `address:port`), also with zero-padded IPv4
//! numbers (read as decimal), percent-encoded (once or twice) and behind a label that reads as
//! hexadecimal (`source:2001:db8::5`), so any address of the network is found whatever the
//! network's size; tokens are replaced by [`ERASED`].
//!
//! A pass that has to examine rows rather than delete them all goes on where the last run of
//! the request stopped ([`Resume`]), so a request ends however many rows its probes list.
//! Rows written behind a position after it was passed are not looked at again by that request.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::Jobs;
use crate::error::{StoreError, StoreResult};
use crate::state::model::{ActorLink, Alert};
use crate::state::table::snapshot;
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, Entity, ListQuery, Op, RowCursor, RowFilter,
    RowQuery, SourceLinkRow, SqlValue, StateStoreExt, StoredRow, TextOp, Versioned,
};

/// What replaces an erased address inside text.
pub const ERASED: &str = "[erased]";

/// Most addresses enumerated to probe text columns by exact value (a network above this size
/// is scanned instead).
const MAX_PROBED_ADDRESSES: u64 = 4_096;
/// Addresses per probing query of a text array column (one filter node each).
const ALERT_PROBE_CHUNK: usize = 100;
/// Fragment sets per probing query of the text columns (each costs up to ten filter nodes).
const FRAGMENT_PROBE_CHUNK: usize = 40;
/// Percent-decoding rounds tried on a text.
const DECODE_ROUNDS: usize = 2;
/// Attempts of a read-rewrite of one row under concurrent changes.
const REWRITE_ATTEMPTS: usize = 8;
/// Deepest JSON level a snapshot rewrite visits.
const MAX_JSON_DEPTH: usize = 64;
/// Longest address notation looked for inside a longer run of address characters.
const MAX_NOTATION_BYTES: usize = 64;

/// Where one pass of an erasure stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassPosition {
    /// The probe (query) of the pass in progress; past the last one, the pass is done.
    pub probe: usize,
    /// The last row examined by that probe.
    pub after: Option<Uuid>,
}

/// Where the passes that examine rows stopped, kept in an unfinished request's report. It
/// holds row identifiers only, never an address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resume {
    /// `source_links`.
    pub source_links: PassPosition,
    /// `actor_links`.
    pub actor_links: PassPosition,
    /// `alerts`.
    pub alerts: PassPosition,
    /// `alert_details`.
    pub alert_details: PassPosition,
    /// `sessions`.
    pub sessions: RowPosition,
    /// `visits`.
    pub visits: RowPosition,
    /// `findings`.
    pub findings: RowPosition,
    /// `credential_records`.
    pub credential_records: RowPosition,
    /// `enrichment_updates`.
    pub enrichment_updates: RowPosition,
}

/// Where the pass over the rows of one table stands. A later run goes on behind the last row
/// examined, so rows a legal hold keeps are not listed again, however many there are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RowPosition {
    /// The last row examined.
    pub after: Option<Uuid>,
    /// Rows a legal hold kept, over all the runs.
    pub kept: u64,
}

/// The address as the network sees it: IPv4-mapped IPv6 addresses as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A network of IPv4-mapped IPv6 addresses as the IPv4 network it names.
pub(super) fn canonical_network(net: IpNet) -> IpNet {
    match (net, canonical(net.addr())) {
        (IpNet::V6(v6), IpAddr::V4(a)) if v6.prefix_len() >= 96 => {
            IpNet::new(IpAddr::V4(a), v6.prefix_len().saturating_sub(96)).map_or(net, |n| n.trunc())
        }
        _ => net.trunc(),
    }
}

/// Whether `ip` lies inside `net`.
pub fn in_network(net: &IpNet, ip: IpAddr) -> bool {
    net.contains(&canonical(ip))
}

/// Whether `s`, as a whole, names an address or a network inside `net` (also as a cluster
/// reference `source:<address>`).
pub fn names_network(net: &IpNet, s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix("source:").unwrap_or(t);
    let mut tokens = tokens_of(t);
    for _ in 0..DECODE_ROUNDS {
        match percent_decode(&tokens) {
            Some(d) => tokens = d,
            None => break,
        }
    }
    let decoded = tokens
        .iter()
        .map(|k| char::from(k.byte))
        .collect::<String>();
    let plain = decoded.strip_prefix("source:").unwrap_or(&decoded);
    if let Some(ip) = parse_address(t).or_else(|| parse_address(plain)) {
        return in_network(net, ip);
    }
    if let Ok(n) = t.parse::<IpNet>() {
        return net.contains(&canonical_network(n));
    }
    false
}

/// An IPv4 address whose numbers may carry leading zeros, read as decimal (`010` is ten).
fn parse_padded_v4(s: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut octets {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 12 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let digits = p.trim_start_matches('0');
        *o = if digits.is_empty() {
            0
        } else {
            digits.parse().ok()?
        };
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

fn parse_address(s: &str) -> Option<IpAddr> {
    s.parse()
        .ok()
        .or_else(|| parse_padded_v4(s).map(IpAddr::V4))
}

/// A byte of a text as read, with the range of the original it stands for.
#[derive(Clone, Copy)]
struct Token {
    byte: u8,
    from: usize,
    to: usize,
}

fn tokens_of(s: &str) -> Vec<Token> {
    s.bytes()
        .enumerate()
        .map(|(i, byte)| Token {
            byte,
            from: i,
            to: i.saturating_add(1),
        })
        .collect()
}

/// One round of percent-decoding; `None` when there was nothing to decode.
fn percent_decode(t: &[Token]) -> Option<Vec<Token>> {
    let hex = |k: &Token| char::from(k.byte).to_digit(16);
    let mut out = Vec::with_capacity(t.len());
    let mut changed = false;
    let mut i = 0usize;
    while let Some(k) = t.get(i) {
        if k.byte == b'%'
            && let Some(hi) = t.get(i + 1).and_then(hex)
            && let Some(low) = t.get(i + 2)
            && let Some(lo) = hex(low)
            && let Ok(byte) = u8::try_from(hi * 16 + lo)
        {
            out.push(Token {
                byte,
                from: k.from,
                to: low.to,
            });
            changed = true;
            i += 3;
        } else {
            out.push(*k);
            i += 1;
        }
    }
    changed.then_some(out)
}

fn is_addr_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

/// What stands at the start of a piece of text.
enum Seen {
    /// An address of the network, of this many bytes.
    Inside(usize),
    /// An address of another network.
    Outside,
    /// Not an address.
    Nothing,
}

/// `c` read as an address, an `address:port` or an IPv6 `address.port`.
fn read_address(net: &IpNet, c: &str) -> Seen {
    let port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let found = parse_address(c)
        .map(|ip| (ip, c.len()))
        .or_else(|| {
            let (host, p) = c.rsplit_once(':')?;
            let ip = parse_padded_v4(host).filter(|_| port(p))?;
            Some((IpAddr::V4(ip), host.len()))
        })
        .or_else(|| {
            let (host, p) = c.rsplit_once('.')?;
            let ip = host
                .parse::<std::net::Ipv6Addr>()
                .ok()
                .filter(|_| port(p))?;
            Some((IpAddr::V6(ip), host.len()))
        });
    match found {
        Some((ip, len)) if in_network(net, ip) => Seen::Inside(len),
        Some(_) => Seen::Outside,
        None => Seen::Nothing,
    }
}

/// The byte ranges inside `run` (a maximal run of address characters) of addresses in `net`.
/// `word_before`: a letter, a digit, `_` or `-` stands right before the run.
fn addresses_in_run(net: &IpNet, run: &str, word_before: bool, out: &mut Vec<(usize, usize)>) {
    let core = run.trim_end_matches(['.', ':']);
    let whole = read_address(net, core);
    match whole {
        Seen::Inside(len) => return out.push((0, len)),
        // A whole address of another network, unless its start may be the end of a label
        // (`src:2001:db8::5` reads as `c:2001:db8::5`; `feed:` is all hexadecimal).
        Seen::Outside => {
            let label = core.split(':').next().unwrap_or("");
            let letters = !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphabetic());
            if !(word_before || letters) {
                return;
            }
        }
        Seen::Nothing => {}
    }
    // What follows each colon, longest first.
    let shortest = core.len().saturating_sub(MAX_NOTATION_BYTES);
    for (i, _) in core.match_indices(':') {
        // `::` belongs to the address behind a label, a single colon does not.
        for start in [i, i.saturating_add(1)] {
            let Some(rest) = core.get(start..).filter(|_| start >= shortest.max(1)) else {
                continue;
            };
            if start == i && !rest.starts_with("::") {
                continue;
            }
            if let Seen::Inside(len) = read_address(net, rest) {
                return out.push((start, start.saturating_add(len)));
            }
        }
    }
    if matches!(whole, Seen::Outside) {
        return;
    }
    // Not one address: an IPv4 address may still stand between hex letters and colons
    // (`cafe203.0.113.5`).
    let mut at = 0usize;
    for part in run.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let trimmed = part.trim_start_matches('.');
        let start = at + (part.len() - trimmed.len());
        let trimmed = trimmed.trim_end_matches('.');
        if let Some(ip) = parse_padded_v4(trimmed)
            && in_network(net, IpAddr::V4(ip))
        {
            out.push((start, start + trimmed.len()));
        }
        at += part.len() + 1;
    }
}

/// The ranges of the original text that name an address of `net` in this reading of it.
fn find_addresses(net: &IpNet, tokens: &[Token], out: &mut Vec<(usize, usize)>) {
    let mut found = Vec::new();
    let mut word_before = false;
    for run in tokens.split_inclusive(|k| !is_addr_byte(k.byte)) {
        // The run and, except at the end of the text, the byte that ends it.
        let (run, end) = match run.split_last() {
            Some((last, head)) if !is_addr_byte(last.byte) => (head, Some(last.byte)),
            _ => (run, None),
        };
        let joined = word_before;
        word_before = end.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if run.len() < 2 {
            continue;
        }
        let text: String = run.iter().map(|k| char::from(k.byte)).collect();
        found.clear();
        addresses_in_run(net, &text, joined, &mut found);
        for (a, b) in &found {
            if let Some(first) = run.get(*a)
                && let Some(last) = b.checked_sub(1).and_then(|i| run.get(i))
            {
                out.push((first.from, last.to));
            }
        }
    }
}

/// `s` with every address of `net` replaced by [`ERASED`]; `None` when there is none.
pub fn redact_addresses(s: &str, net: &IpNet) -> Option<String> {
    let mut ranges = Vec::new();
    let mut tokens = tokens_of(s);
    find_addresses(net, &tokens, &mut ranges);
    for _ in 0..DECODE_ROUNDS {
        let Some(decoded) = percent_decode(&tokens) else {
            break;
        };
        tokens = decoded;
        find_addresses(net, &tokens, &mut ranges);
    }
    if ranges.is_empty() {
        return None;
    }
    // Readings overlap: merge.
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last) if a < last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for (a, b) in merged {
        out.push_str(s.get(last..a).unwrap_or(""));
        out.push_str(ERASED);
        last = b;
    }
    out.push_str(s.get(last..).unwrap_or(""));
    Some(out)
}

/// Substrings a text naming `address` (canonical form) holds, one list per family of
/// notations: every string of one list occurs in it, ignoring case. Networks share lists.
fn fragments(address: &str) -> Vec<Vec<String>> {
    /// The two longest distinct values.
    fn longest(mut parts: Vec<String>) -> Vec<String> {
        parts.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        parts.dedup();
        parts.truncate(2);
        parts
    }
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            vec![
                // Dotted, padded or with encoded dots.
                longest(o.iter().take(3).map(u8::to_string).collect()),
                // IPv4-mapped, written in hexadecimal.
                vec![
                    "ffff".to_owned(),
                    format!("{:x}", u16::from_be_bytes([o[0], o[1]])),
                ],
            ]
        }
        Ok(IpAddr::V6(v6)) => {
            let groups = v6
                .segments()
                .iter()
                .filter(|g| **g != 0)
                .map(|g| format!("{g:x}"))
                .collect();
            vec![longest(groups)]
        }
        Err(_) => vec![vec![address.to_lowercase()]],
    }
}

/// The fragment lists that find, in a text column, any notation of one of `addresses`.
fn text_probes(addresses: &[String]) -> Vec<Vec<String>> {
    let mut out: BTreeSet<Vec<String>> = addresses
        .iter()
        .flat_map(|a| fragments(a))
        .filter(|f| !f.is_empty())
        .collect();
    if !addresses.is_empty() {
        // Characters of the address that are themselves percent-encoded: digits (`%32`),
        // colons, hexadecimal letters (`%41`, `%66`), and an encoding encoded again.
        out.insert(vec!["%".to_owned()]);
    }
    out.into_iter().collect()
}

/// Removes every mention of an address of `net` from `v`: a string naming such an address
/// becomes `null` in an object and is dropped from an array; addresses inside other strings
/// are replaced by [`ERASED`]. Returns whether anything changed.
pub fn redact_json(v: &mut Value, net: &IpNet) -> bool {
    redact_json_at(v, net, 0)
}

fn redact_json_at(v: &mut Value, net: &IpNet, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match v {
        Value::String(s) => match redact_addresses(s, net) {
            Some(r) => {
                *s = r;
                true
            }
            None => false,
        },
        Value::Array(a) => {
            let before = a.len();
            a.retain(|x| !matches!(x, Value::String(s) if names_network(net, s)));
            let mut changed = a.len() != before;
            for x in a.iter_mut() {
                changed |= redact_json_at(x, net, depth + 1);
            }
            changed
        }
        Value::Object(o) => {
            let mut changed = redact_keys(o, net);
            for (_, x) in o.iter_mut() {
                if matches!(x, Value::String(s) if names_network(net, s)) {
                    *x = Value::Null;
                    changed = true;
                } else {
                    changed |= redact_json_at(x, net, depth + 1);
                }
            }
            changed
        }
        _ => false,
    }
}

/// Replaces the addresses of `net` in the object's keys; entries whose keys become equal are
/// told apart by their place.
fn redact_keys(o: &mut serde_json::Map<String, Value>, net: &IpNet) -> bool {
    if !o.keys().any(|k| redact_addresses(k, net).is_some()) {
        return false;
    }
    for (i, (key, value)) in std::mem::take(o).into_iter().enumerate() {
        let mut key = redact_addresses(&key, net).unwrap_or(key);
        while o.contains_key(&key) {
            key = format!("{key} {i}");
        }
        o.insert(key, value);
    }
    true
}

fn redact_opt(s: &mut Option<String>, net: &IpNet) -> bool {
    match s.as_deref().and_then(|x| redact_addresses(x, net)) {
        Some(r) => {
            *s = Some(r);
            true
        }
        None => false,
    }
}

fn redact_string(s: &mut String, net: &IpNet) -> bool {
    match redact_addresses(s, net) {
        Some(r) => {
            *s = r;
            true
        }
        None => false,
    }
}

/// An alert row without the erased addresses; whether it changed.
fn redact_alert(a: &mut Alert, net: &IpNet) -> bool {
    let mut changed = false;
    if a.source_ip.is_some_and(|n| net.contains(&n.trunc())) {
        a.source_ip = None;
        changed = true;
    }
    changed |= redact_string(&mut a.title, net);
    changed |= redact_opt(&mut a.summary, net);
    changed
}

/// An alert-details row without the erased addresses; whether it changed.
fn redact_details(d: &mut AlertDetails, net: &IpNet) -> bool {
    let mut changed = false;
    if d.source_ip.is_some_and(|ip| in_network(net, ip)) {
        d.source_ip = None;
        changed = true;
    }
    let before = d.sources.len();
    d.sources.retain(|s| !names_network(net, s));
    changed |= d.sources.len() != before;
    changed |= redact_string(&mut d.title, net);
    changed |= redact_opt(&mut d.summary, net);
    changed |= redact_opt(&mut d.close_comment, net);
    changed |= redact_opt(&mut d.close_reason, net);
    for r in &mut d.reasons {
        changed |= redact_string(r, net);
    }
    if let Some(x) = d.exposure_correlation.as_mut() {
        changed |= redact_json(x, net);
    }
    changed
}

/// Counts of the state-store part of an erasure.
#[derive(Debug, Default)]
pub(super) struct StateErasure {
    pub deleted: u64,
    pub kept: u64,
    pub more: bool,
}

/// Counts of the alert rewrite.
#[derive(Debug, Default)]
pub(super) struct AlertRewrite {
    pub rows: u64,
    pub history: u64,
    pub more: bool,
}

/// Addresses known to belong to the erased network (probes of text columns).
#[derive(Debug, Default)]
pub(super) struct Known {
    pub addresses: BTreeSet<String>,
    pub truncated: bool,
}

impl Known {
    pub(super) fn add(&mut self, ip: IpAddr, cap: usize) {
        if self.addresses.len() >= cap {
            self.truncated = true;
            return;
        }
        self.addresses.insert(canonical(ip).to_string());
    }
}

/// The textual forms the probes look for: every address of a small network, or the known
/// addresses of a larger one (`exact` tells which).
pub(super) fn probe_addresses(net: &IpNet, known: &Known) -> (Vec<String>, bool) {
    match crate::events::enumerate_network(*net, MAX_PROBED_ADDRESSES) {
        Some(all) => (all, true),
        None => (known.addresses.iter().cloned().collect(), false),
    }
}

impl Jobs<'_> {
    /// Purges the rows of `E` matching `conditions` except those `keep` spares, page by page:
    /// one change set and one audit record per page. Goes on from `at` and examines about
    /// `bound` rows; `kept` counts every row spared since `at` was new. Addresses of the
    /// purged rows go into `known` (for the alert probes).
    pub(super) async fn erase_rows<E: Entity>(
        &self,
        conditions: Vec<Cond>,
        (verb, subject_kind, subject): (&str, &str, &str),
        keep: &(dyn Fn(&E) -> bool + Sync),
        address: &(dyn Fn(&E) -> Option<IpAddr> + Sync),
        known: &mut Known,
        (at, bound): (&mut RowPosition, usize),
    ) -> StoreResult<StateErasure> {
        let mut out = StateErasure::default();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut q = ListQuery::new(page_size.min(u32::try_from(bound).unwrap_or(u32::MAX).max(1)));
        q.conditions = conditions;
        q.after = at.after;
        let mut listed = 0usize;
        loop {
            let page = self.state.list::<E>(&q).await?;
            let mut cs = ChangeSet::new(self.actor);
            for v in &page.items {
                listed = listed.saturating_add(1);
                at.after = Some(v.record.id().uuid());
                if keep(&v.record) {
                    at.kept += 1;
                    continue;
                }
                if let Some(ip) = address(&v.record) {
                    known.add(ip, super::MAX_ERASURE_ADDRESSES as usize);
                }
                cs = cs.op(Op::Purge {
                    table: E::TABLE,
                    id: v.record.id().uuid(),
                });
            }
            let n = cs.ops.len() as u64;
            if n > 0 {
                cs = cs.audit(
                    AuditInput::new(format!("{}.{verb}", E::TABLE.name), subject_kind, subject)
                        .with_details(serde_json::json!({ "rows": n })),
                );
                self.state.apply(&cs).await?;
                out.deleted += n;
            }
            match page.next {
                Some(next) if listed < bound => q.after = Some(next),
                Some(_) => {
                    out.more = true;
                    break;
                }
                None => break,
            }
        }
        out.kept = at.kept;
        Ok(out)
    }

    /// Purges the rows the probes list and `gone` confirms, going on from `at`.
    async fn purge_listed<E: Entity>(
        &self,
        probes: &[RowFilter],
        gone: &(dyn Fn(&E) -> bool + Sync),
        request: &str,
        (at, bound): (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let mut out = StateErasure::default();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut listed = 0usize;
        while let Some(probe) = probes.get(at.probe) {
            if listed >= bound {
                out.more = true;
                break;
            }
            let mut q = RowQuery::new(page_size);
            q.filter = probe.clone();
            q.after = at.after.map(|id| RowCursor {
                values: Vec::new(),
                id,
            });
            let page = self.state.query_records::<E>(&q).await?;
            let mut cs = ChangeSet::new(self.actor);
            for v in &page.items {
                listed = listed.saturating_add(1);
                if gone(&v.record) {
                    cs = cs.op(Op::Purge {
                        table: E::TABLE,
                        id: v.record.id().uuid(),
                    });
                }
            }
            let n = cs.ops.len() as u64;
            if n > 0 {
                cs = cs.audit(
                    AuditInput::new(
                        format!("{}.erase", E::TABLE.name),
                        "ErasureRequest",
                        request,
                    )
                    .with_details(serde_json::json!({ "rows": n })),
                );
                self.state.apply(&cs).await?;
                out.deleted += n;
            }
            match page.next {
                Some(next) => at.after = Some(next.id),
                None => {
                    *at = PassPosition {
                        probe: at.probe.saturating_add(1),
                        after: None,
                    }
                }
            }
        }
        Ok(out)
    }

    /// Purges the `source_links` rows one end of which names an address of `net`.
    pub(super) async fn erase_source_links(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        position: (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let probes: Vec<RowFilter> = if exact {
            let forms: Vec<SqlValue> = addresses
                .iter()
                .flat_map(|a| [a.clone(), format!("source:{a}")])
                .map(SqlValue::Text)
                .collect();
            forms
                .chunks(max_in)
                .flat_map(|chunk| {
                    ["from_ref", "to_ref"]
                        .map(|col| RowFilter::Cond(Cond::In(col.into(), chunk.to_vec())))
                })
                .collect()
        } else {
            // A large network: every link with a source end, checked one by one.
            vec![RowFilter::Or(vec![
                RowFilter::text("from_ref", TextOp::Prefix, "source:"),
                RowFilter::text("to_ref", TextOp::Prefix, "source:"),
            ])]
        };
        self.purge_listed::<SourceLinkRow>(
            &probes,
            &|r| names_network(net, &r.from_ref) || names_network(net, &r.to_ref),
            request,
            position,
        )
        .await
    }

    /// Purges the cluster's memberships of erased sources (`actor_links` of target kind
    /// `source`).
    pub(super) async fn erase_actor_links(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        position: (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let source = RowFilter::Cond(Cond::Eq(
            "target_kind".into(),
            SqlValue::Text("source".into()),
        ));
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let probes: Vec<RowFilter> = if exact {
            addresses
                .chunks(max_in)
                .map(|chunk| {
                    let targets = chunk.iter().map(|a| SqlValue::Text(a.clone())).collect();
                    RowFilter::And(vec![
                        source.clone(),
                        RowFilter::Cond(Cond::In("target".into(), targets)),
                    ])
                })
                .collect()
        } else {
            vec![source]
        };
        self.purge_listed::<ActorLink>(
            &probes,
            &|l| names_network(net, &l.target),
            request,
            position,
        )
        .await
    }

    /// Rewrites the `alerts` and `alert_details` rows that name an erased address, and the
    /// history snapshots of those rows.
    pub(super) async fn rewrite_alerts(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        resume: &mut Resume,
        bound: usize,
    ) -> StoreResult<(AlertRewrite, AlertRewrite)> {
        let (addresses, exact) = probe_addresses(net, known);
        let within = |col: &str| RowFilter::Cond(Cond::Within(col.into(), *net));
        // Probes: the address column, then in every text column the parts any notation of an
        // address of the network has. They find more rows than they should; `redact` decides.
        // The addresses of a large network are not all known: its every row is examined.
        let (mut alert_filters, mut detail_filters) = if exact {
            (vec![within("source_ip")], vec![within("source_ip")])
        } else {
            (vec![RowFilter::All], vec![RowFilter::All])
        };
        let addresses = if exact { addresses } else { Vec::new() };
        for chunk in addresses.chunks(ALERT_PROBE_CHUNK) {
            let listed = chunk
                .iter()
                .map(|a| RowFilter::Cond(Cond::Contains("sources".into(), a.clone())))
                .collect();
            detail_filters.push(RowFilter::Or(listed));
        }
        let holds = |col: &str, fragments: &[String]| {
            RowFilter::And(
                fragments
                    .iter()
                    .map(|f| RowFilter::text(col, TextOp::Contains, f.clone()))
                    .collect(),
            )
        };
        for chunk in text_probes(&addresses).chunks(FRAGMENT_PROBE_CHUNK) {
            let over = |cols: &[&str]| {
                RowFilter::Or(
                    chunk
                        .iter()
                        .flat_map(|f| cols.iter().map(|c| holds(c, f)))
                        .collect(),
                )
            };
            alert_filters.push(over(&["title", "summary"]));
            detail_filters.push(over(&["title", "summary", "reasons"]));
        }
        let alerts = self
            .rewrite_table::<Alert>(
                &alert_filters,
                net,
                request,
                &redact_alert,
                (&mut resume.alerts, bound),
            )
            .await?;
        let details = self
            .rewrite_table::<AlertDetails>(
                &detail_filters,
                net,
                request,
                &redact_details,
                (&mut resume.alert_details, bound),
            )
            .await?;
        Ok((alerts, details))
    }

    async fn rewrite_table<E: Entity>(
        &self,
        filters: &[RowFilter],
        net: &IpNet,
        request: &str,
        redact: &(dyn Fn(&mut E, &IpNet) -> bool + Sync),
        (at, bound): (&mut PassPosition, usize),
    ) -> StoreResult<AlertRewrite> {
        let mut out = AlertRewrite::default();
        let mut seen = BTreeSet::new();
        let page_size = self.state.limits().max_list_rows.clamp(1, 200);
        let mut listed = 0usize;
        while let Some(filter) = filters.get(at.probe) {
            if listed >= bound {
                out.more = true;
                break;
            }
            let mut q = RowQuery::new(page_size);
            q.filter = filter.clone();
            q.include_deleted = true;
            q.after = at.after.map(|id| RowCursor {
                values: Vec::new(),
                id,
            });
            let page = self.state.query_records::<E>(&q).await?;
            for v in page.items {
                listed = listed.saturating_add(1);
                if !seen.insert(v.record.id().uuid()) {
                    continue;
                }
                let (row, history) = self.rewrite_row(v, net, request, redact).await?;
                out.rows += u64::from(row);
                out.history += history;
            }
            match page.next {
                Some(next) => at.after = Some(next.id),
                None => {
                    *at = PassPosition {
                        probe: at.probe.saturating_add(1),
                        after: None,
                    }
                }
            }
        }
        Ok(out)
    }

    /// Rewrites one row and its history in one change set (retried when an analyst changes
    /// the row meanwhile). Returns whether the row changed and how many snapshots did.
    async fn rewrite_row<E: Entity>(
        &self,
        first: Versioned<E>,
        net: &IpNet,
        request: &str,
        redact: &(dyn Fn(&mut E, &IpNet) -> bool + Sync),
    ) -> StoreResult<(bool, u64)> {
        let mut current = first;
        for _ in 0..REWRITE_ATTEMPTS {
            let id = current.record.id();
            let mut record = current.record.clone();
            let row_changed = redact(&mut record, net);
            let mut cs = ChangeSet::new(self.actor);
            // A soft-deleted row keeps its content until purged; only its history and the
            // live columns of a live row are rewritten.
            let live = current.meta.deleted_at.is_none();
            if row_changed && live {
                cs = cs.op(Op::Update {
                    table: E::TABLE,
                    id: id.uuid(),
                    expected_revision: current.meta.revision,
                    values: record.to_row(),
                });
            }
            let mut snapshots = 0u64;
            // A row at revision 1 has one snapshot, its present content: when that names no
            // erased address there is nothing to ask the store for.
            if E::TABLE.history
                && (row_changed || current.meta.revision > 1 || snapshot_names(&current, net))
            {
                for h in self.state.history(E::TABLE, id.uuid()).await? {
                    let mut snap = h.snapshot;
                    if redact_json(&mut snap, net) {
                        cs = cs.op(Op::RewriteHistory {
                            table: E::TABLE,
                            id: id.uuid(),
                            revision: h.revision,
                            snapshot: snap,
                        });
                        snapshots += 1;
                    }
                }
            }
            if cs.ops.is_empty() {
                return Ok((false, 0));
            }
            cs = cs.audit(
                AuditInput::new(
                    format!("{}.erase", E::TABLE.name),
                    "ErasureRequest",
                    request,
                )
                .with_details(serde_json::json!({
                    "row": id.to_string(),
                    "rewritten": row_changed && live,
                    "history_snapshots": snapshots,
                })),
            );
            match self.state.apply(&cs).await {
                Ok(_) => return Ok((row_changed && live, snapshots)),
                Err(StoreError::Conflict { .. }) => match self.state.get_any::<E>(id).await? {
                    Some(v) => current = v,
                    None => return Ok((false, 0)),
                },
                Err(e) => return Err(e),
            }
        }
        Err(StoreError::Unavailable(format!(
            "{}: row kept changing during the erasure",
            E::TABLE.name
        )))
    }
}

/// Whether the row's present content, as a history snapshot, names an address of `net`.
fn snapshot_names<E: Entity>(row: &Versioned<E>, net: &IpNet) -> bool {
    let stored = StoredRow {
        id: row.record.id().uuid(),
        meta: row.meta,
        values: row.record.to_row(),
    };
    redact_json(&mut snapshot(E::TABLE, &stored), net)
}

/// The host address of a network column, when it is one address.
pub(super) fn host_of_net(n: Option<IpNet>) -> Option<IpAddr> {
    n.filter(|n| n.prefix_len() == n.max_prefix_len())
        .map(|n| canonical(n.addr()))
}

#[cfg(test)]
mod tests;
