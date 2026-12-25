//! Turns an observation into an [`H2Persona`]: every value is read from a named probe, and
//! the provenance records which. Values that no probe can show are marked `assumed`.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use bytes::Bytes;
use rsh_http2::frame::{self, Frame, FrameHeader, PREFACE, SettingId};
use rsh_http2::hpack::{
    FieldRule, HpackEncoderPolicy, HuffmanPolicy, LiteralKind, SizeUpdatePolicy, TablePreference,
};
use rsh_http2::hpack::{huffman, table};
use rsh_http2::persona::{
    ByteSet, CleartextPolicy, ClientGoawayReaction, ConnectPolicy, DataPolicy, DecoderPolicy,
    EmptyBodyPolicy, EndStreamPlacement, ErrorPolicy, FlowControlPolicy, FlushPolicy, GoawayPolicy,
    Http1Reaction, LastStreamPolicy, Limits, NameCase, PingPolicy, PrefaceFrame, PrefacePolicy,
    PrefaceTiming, PriorityMode, PriorityShare, PseudoPlacement, RateLimit, Reaction,
    ReactionOverride, ReadBuffers, RequestChecks, ResponseHeaderPolicy, Scheduling,
    SettingsAckPolicy, Timeouts, Violation, WindowUpdatePolicy,
};
use rsh_http2::{ErrorCode, H2Persona, SettingEntry};

use super::model::{Act, Event, FrameRec, Observation, ProbeRecord, unpack_hex};
use super::probes::{CONNECT_AUTHORITY_HOSTS, CONTROL_BYTES, single_fields};

/// Why a value is not derived from a probe.
const ASSUMED: &str = "assumed";

/// A compiled persona and where each of its fields comes from.
pub struct Compiled {
    pub persona: H2Persona,
    pub provenance: BTreeMap<String, String>,
}

struct Ctx<'a> {
    obs: &'a Observation,
    provenance: BTreeMap<String, String>,
}

/// What the server did after the action under test.
#[derive(Clone, Debug, PartialEq)]
enum Seen {
    Goaway {
        code: ErrorCode,
        last: u32,
        debug: String,
        /// The code of a second GOAWAY.
        followed_by: Option<ErrorCode>,
    },
    Reset {
        code: ErrorCode,
    },
    /// A response with status 400 or above.
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    /// Closed without GOAWAY or RST_STREAM.
    Closed,
    /// Nothing against the client; `status` of a response, if one came.
    Served {
        status: Option<u16>,
    },
}

impl Seen {
    /// Whether two outcomes are the same kind of answer (for limit brackets).
    fn key(&self) -> (u8, u32) {
        match self {
            Seen::Goaway { code, .. } => (0, code.0),
            Seen::Reset { code } => (1, code.0),
            Seen::Response { status, .. } => (2, u32::from(*status)),
            Seen::Closed => (3, 0),
            Seen::Served { status } => (4, status.map_or(0, u32::from)),
        }
    }

    fn describe(&self) -> String {
        match self {
            Seen::Goaway {
                code,
                last,
                debug,
                followed_by,
            } => {
                let second = followed_by
                    .map(|c| format!(", then GOAWAY {c}"))
                    .unwrap_or_default();
                format!("GOAWAY {code} last_stream {last} \"{debug}\"{second}")
            }
            Seen::Reset { code } => format!("RST_STREAM {code}"),
            Seen::Response { status, body, .. } => {
                format!("response {status}, {} body bytes", body.len())
            }
            Seen::Closed => "connection closed without GOAWAY".into(),
            Seen::Served { status: Some(s) } => format!("served, status {s}"),
            Seen::Served { status: None } => "ignored (connection stays)".into(),
        }
    }
}

fn frames(events: &[Event]) -> impl Iterator<Item = &FrameRec> {
    events.iter().filter_map(|e| match e {
        Event::Frame(f) => Some(f.as_ref()),
        _ => None,
    })
}

fn field<'a>(f: &'a FrameRec, name: &str) -> Option<&'a str> {
    f.fields
        .as_ref()?
        .iter()
        .find(|x| x.name == name)
        .map(|x| x.value.as_str())
}

fn status(f: &FrameRec) -> Option<u16> {
    field(f, ":status").and_then(|s| s.parse().ok())
}

fn code_of(f: &FrameRec) -> ErrorCode {
    let name = f.code.as_deref().unwrap_or_default();
    ErrorCode::from_name(name)
        .or_else(|| {
            name.strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .map(ErrorCode)
        })
        .unwrap_or(ErrorCode::INTERNAL_ERROR)
}

/// The body of the response on `stream`, as text.
fn body_of(events: &[Event], stream: u32) -> String {
    let engine = base64::engine::general_purpose::STANDARD;
    let mut out = Vec::new();
    for f in frames(events).filter(|f| f.kind == "DATA" && f.stream == stream) {
        if let Some(b) = f.body.as_deref().and_then(|b| engine.decode(b).ok()) {
            out.extend(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn goaway_in(events: &[Event]) -> Option<Seen> {
    let mut goaways = frames(events).filter(|f| f.kind == "GOAWAY");
    let g = goaways.next()?;
    Some(Seen::Goaway {
        code: code_of(g),
        last: g.last_stream.unwrap_or(0),
        debug: g.debug.clone().unwrap_or_default(),
        followed_by: goaways.next().map(code_of),
    })
}

fn seen_in(events: &[Event]) -> Seen {
    if let Some(g) = goaway_in(events) {
        return g;
    }
    if let Some(r) =
        frames(events).find(|f| f.kind == "RST_STREAM" && f.code.as_deref() != Some("NO_ERROR"))
    {
        return Seen::Reset { code: code_of(r) };
    }
    // A compact probe counts its RST_STREAM frames.
    let counted = events.iter().find_map(|e| match e {
        Event::Count {
            frame,
            code: Some(code),
            ..
        } if frame == "RST_STREAM" && code != "NO_ERROR" => ErrorCode::from_name(code),
        _ => None,
    });
    if let Some(code) = counted {
        return Seen::Reset { code };
    }
    let headers = frames(events).find(|f| f.kind == "HEADERS" && status(f).is_some());
    if let Some(h) = headers
        && let Some(s) = status(h).filter(|s| *s >= 400)
    {
        let fields = h
            .fields
            .iter()
            .flatten()
            .filter(|x| x.name != ":status")
            .map(|x| {
                let value = if x.name == "date" {
                    "{date}".to_string()
                } else {
                    x.value.clone()
                };
                (x.name.clone(), value)
            })
            .collect();
        return Seen::Response {
            status: s,
            headers: fields,
            body: body_of(events, h.stream),
        };
    }
    if events.iter().any(|e| matches!(e, Event::Closed { .. })) && headers.is_none() {
        return Seen::Closed;
    }
    Seen::Served {
        status: headers.and_then(status),
    }
}

/// The events after the last client action that is not the liveness PING.
fn after_trigger(p: &ProbeRecord) -> &[Event] {
    let at = p.events.iter().rposition(
        |e| matches!(e, Event::Sent { label } if label != "PING" && label != "SETTINGS ack"),
    );
    match at {
        Some(i) => p.events.get(i + 1..).unwrap_or_default(),
        None => &p.events,
    }
}

impl<'a> Ctx<'a> {
    fn probe(&self, id: &str) -> Option<&'a ProbeRecord> {
        self.obs.probes.iter().find(|p| p.id == id)
    }

    fn need(&self, id: &str) -> Result<&'a ProbeRecord, String> {
        self.probe(id)
            .ok_or_else(|| format!("the observation has no probe `{id}`"))
    }

    fn seen(&self, id: &str) -> Option<Seen> {
        self.probe(id).map(|p| seen_in(after_trigger(p)))
    }

    /// What the server did first: the events up to its first RST_STREAM or GOAWAY.
    fn first_seen(&self, id: &str) -> Option<Seen> {
        self.probe(id).map(|p| {
            let run = after_trigger(p);
            let end = run
                .iter()
                .position(|e| {
                    matches!(e, Event::Frame(f) if f.kind == "RST_STREAM" || f.kind == "GOAWAY")
                })
                .map_or(run.len(), |i| i + 1);
            seen_in(run.get(..end).unwrap_or(run))
        })
    }

    fn note(&mut self, field: &str, text: impl Into<String>) {
        self.provenance.insert(field.to_string(), text.into());
    }

    fn assume(&mut self, field: &str, why: &str) {
        self.note(field, format!("{ASSUMED}: {why}"));
    }

    /// All runs of all probes.
    fn runs(&self) -> impl Iterator<Item = (&'a ProbeRecord, &'a [Event])> {
        self.obs.probes.iter().flat_map(|p| {
            std::iter::once(&p.events)
                .chain(p.variants.iter())
                .map(move |v| (p, v.as_slice()))
        })
    }

    /// The frames of a probe's most common run.
    fn frames_of(&self, id: &str) -> Vec<&'a FrameRec> {
        self.probe(id)
            .map(|p| frames(&p.events).collect())
            .unwrap_or_default()
    }

    /// Seconds after the connection began at which the first frame matching `want` came in a
    /// slow probe.
    fn at(&self, id: &str, want: impl Fn(&FrameRec) -> bool) -> Option<u64> {
        self.frames_of(id)
            .into_iter()
            .find(|f| want(f))
            .and_then(|f| f.after_s)
    }

    fn closed_at(&self, id: &str) -> Option<u64> {
        self.probe(id)?.events.iter().find_map(|e| match e {
            Event::Closed { after_s, .. } => *after_s,
            _ => None,
        })
    }
}

/// The preface, the settings acknowledgement and PING.
fn preface(c: &mut Ctx) -> Result<PrefacePolicy, String> {
    let silent = c.need("connect-silent")?;
    let server: Vec<&FrameRec> = frames(&silent.events).collect();
    let is_settings = |f: &&FrameRec| f.kind == "SETTINGS" && f.flags & 1 == 0;
    let (timing, source): (PrefaceTiming, Vec<&FrameRec>) = if server.iter().any(is_settings) {
        c.note(
            "preface.timing",
            "connect-silent: the server's SETTINGS come before the client says anything",
        );
        (PrefaceTiming::OnConnect, server)
    } else {
        let p = c.need("preface-then-settings")?;
        let sent = p
            .events
            .iter()
            .position(|e| matches!(e, Event::Sent { label } if label == "SETTINGS"));
        let early = sent.is_some_and(|i| {
            frames(p.events.get(..i).unwrap_or_default()).any(|f| is_settings(&f))
        });
        c.note("preface.timing", "preface-then-settings");
        let timing = if early {
            PrefaceTiming::AfterClientPreface
        } else {
            PrefaceTiming::AfterClientSettings
        };
        (timing, frames(&p.events).collect())
    };
    let first = source
        .iter()
        .position(is_settings)
        .ok_or("no server SETTINGS in the connection-start probes")?;
    let settings: Vec<SettingEntry> = source
        .get(first)
        .and_then(|f| f.settings.as_ref())
        .into_iter()
        .flatten()
        .map(|(name, value)| {
            let id: SettingId = serde_json::from_value(serde_json::Value::String(name.clone()))
                .or_else(|_| {
                    name.parse::<u16>()
                        .map(SettingId)
                        .map_err(|e| e.to_string())
                })
                .map_err(|e: String| format!("setting {name}: {e}"))?;
            Ok(SettingEntry { id, value: *value })
        })
        .collect::<Result<_, String>>()?;
    c.note(
        "preface.settings",
        "connect-silent: the server's first SETTINGS frame",
    );
    let mut then = Vec::new();
    for f in source.iter().skip(first + 1) {
        match f.kind.as_str() {
            "WINDOW_UPDATE" if f.stream == 0 => then.push(PrefaceFrame::WindowUpdate {
                increment: f.increment.unwrap_or(0),
            }),
            _ => break,
        }
    }
    c.note(
        "preface.then",
        "connect-silent: the frames after that SETTINGS frame",
    );
    // Joined writes: any run where the ACK of the client's SETTINGS shares the first record.
    let joined = c.runs().any(|(_, events)| {
        let mut settings_record = None;
        frames(events).any(|f| {
            if f.kind == "SETTINGS" && f.flags & 1 == 0 {
                settings_record.get_or_insert(f.record);
            }
            f.kind == "SETTINGS" && f.flags & 1 == 1 && Some(f.record) == settings_record
        })
    });
    c.note(
        "preface.join_pending_input",
        if joined {
            "a run of some probe has the SETTINGS acknowledgement in the TLS record of the server preface"
        } else {
            "no run of any probe has the SETTINGS acknowledgement in the TLS record of the server preface"
        },
    );
    let reject_mismatch = c
        .probe("preface-garbage")
        .is_some_and(|p| frames(&p.events).any(|f| f.kind == "GOAWAY"));
    c.note(
        "preface.reject_mismatch",
        "preface-garbage: 24 bytes that are no preface and no HTTP/1 line are answered at once (that the first differing byte is enough is assumed)",
    );
    // Whether HEADERS and DATA of `GET /` share a record, pipelined and not.
    let shared = |id: &str| {
        let frames = c.frames_of(id);
        let of = |kind: &str| {
            frames
                .iter()
                .find(|f| f.kind == kind && f.stream == 1)
                .map(|f| f.record)
        };
        of("HEADERS").zip(of("DATA")).map(|(h, d)| h == d)
    };
    let split_early_response =
        shared("get-root") == Some(true) && shared("get-pipelined") == Some(false);
    c.note(
        "preface.split_early_response",
        "get-pipelined against get-root: whether HEADERS and DATA share a TLS record when the request came with the preface",
    );
    Ok(PrefacePolicy {
        timing,
        settings,
        then,
        join_pending_input: joined && timing == PrefaceTiming::OnConnect,
        split_early_response,
        reject_mismatch,
    })
}

/// A response field as one run showed it.
struct Shown<'a> {
    /// The probe the response answered.
    probe: &'a str,
    /// The dynamic table the server may use for that client (RFC 7541 default: 4096).
    table: usize,
    name: String,
    value: String,
    literal: Option<LiteralKind>,
    name_index: Option<u32>,
    indexed: Option<u32>,
    huff_name: bool,
    huff_value: bool,
}

/// The smallest dynamic table the client of a probe allowed: the default of 4096, or
/// less where one of its SETTINGS says so.
fn client_table(p: &ProbeRecord) -> usize {
    let mut table = 4096;
    for act in &p.script {
        let Act::Send { hex, .. } = act else {
            continue;
        };
        let Ok(data) = unpack_hex(hex) else {
            continue;
        };
        let mut rest = data.strip_prefix(PREFACE.as_slice()).unwrap_or(&data);
        while let Some(h) = FrameHeader::parse(rest) {
            let end = 9 + h.length as usize;
            let Some(payload) = rest.get(9..end) else {
                break;
            };
            if let Ok(Frame::Settings { ack: false, params }) =
                frame::decode_payload(&h, Bytes::copy_from_slice(payload))
            {
                for s in params {
                    if s.id == SettingId::HEADER_TABLE_SIZE {
                        table = table.min(s.value as usize);
                    }
                }
            }
            rest = rest.get(end..).unwrap_or_default();
        }
    }
    table
}

fn shown<'a>(c: &Ctx<'a>) -> Vec<Shown<'a>> {
    let mut out = Vec::new();
    for (probe, events) in c.runs() {
        let table = client_table(probe);
        for f in frames(events).filter(|f| f.kind == "HEADERS") {
            for x in f.fields.iter().flatten() {
                let literal = match x.repr.as_str() {
                    "incremental_indexing" => Some(LiteralKind::IncrementalIndexing),
                    "without_indexing" => Some(LiteralKind::WithoutIndexing),
                    "never_indexed" => Some(LiteralKind::NeverIndexed),
                    _ => None,
                };
                out.push(Shown {
                    probe: &probe.id,
                    table,
                    name: x.name.clone(),
                    value: x.value.clone(),
                    literal,
                    name_index: literal.and(x.index),
                    indexed: if literal.is_none() { x.index } else { None },
                    huff_name: x.huff_name,
                    huff_value: x.huff_value,
                });
            }
        }
    }
    out
}

/// Whether a string sent as `huffman` fits the policy that compresses only what gets shorter.
fn fits_shorter(s: &str, huffman_used: bool) -> bool {
    huffman_used == (huffman::encoded_len(s.as_bytes()) < s.len())
}

/// The size a field takes in a dynamic table (RFC 7541 §4.1).
fn entry_size(f: &Shown) -> usize {
    f.name.len() + f.value.len() + 32
}

/// The share of the table, in percent, above which a server adds no field to it, from the
/// probes of large fields. Absent: none of those fields was added, or every one was.
fn entry_percent(fields: &[Shown]) -> Result<Option<u8>, String> {
    let (mut least, mut most) = (0, usize::MAX);
    let (mut added, mut left_out) = (false, false);
    // The fields those probes are about: the others have representations of their own.
    for f in fields.iter().filter(|f| {
        f.probe.starts_with("fields-large")
            && (f.name.starts_with("x-fill-") || f.name.starts_with("x-small-"))
            && f.literal.is_some()
    }) {
        let (entry, table) = (entry_size(f), f.table.max(1));
        if f.literal == Some(LiteralKind::IncrementalIndexing) {
            added = true;
            least = least.max((entry * 100).div_ceil(table));
        } else {
            left_out = true;
            most = most.min((entry * 100 - 1) / table);
        }
    }
    if !(added && left_out) {
        return Ok(None);
    }
    if least > most {
        return Err("fields-large: no one share of the table says which fields are added".into());
    }
    u8::try_from(least)
        .map(Some)
        .map_err(|_| "fields-large: a field above the table is added to it".into())
}

fn hpack(c: &mut Ctx) -> Result<HpackEncoderPolicy, String> {
    let fields = shown(c);
    let in_static = |n: &str| table::static_name(n.as_bytes()).is_some();
    let new_name_of_static = fields
        .iter()
        .any(|f| f.literal.is_some() && f.name_index.is_none() && in_static(&f.name));
    let static_name = !new_name_of_static;
    let dynamic = fields.iter().any(|f| f.indexed.is_some_and(|i| i >= 62));
    let static_exact = fields.iter().any(|f| f.indexed.is_some_and(|i| i < 62));
    c.note(
        "hpack.static_name",
        if static_name {
            "no response field whose name is in the static table was sent with a literal name"
        } else {
            "response fields in the static table were sent with a literal name (etag, accept-ranges, content-range)"
        },
    );
    c.note(
        "hpack.static_exact",
        "get-root: `:status 200` as an indexed field",
    );
    c.note(
        "hpack.dynamic_exact",
        if dynamic {
            "get-three: later responses refer to dynamic table entries"
        } else {
            "get-three and every other probe: no response ever refers to a dynamic table entry"
        },
    );

    let percent = entry_percent(&fields)?;
    // Too large for the table it was sent under: what the field's name gets is not seen.
    let over = |f: &Shown| percent.is_some_and(|p| entry_size(f) * 100 > f.table * usize::from(p));

    // The default representation: what a server does with a field it has no rule for. It
    // is the usual one of most names (then of most fields): how often a probe happens to
    // bring one field says nothing about the others.
    let mut usual_of: BTreeMap<&str, (LiteralKind, usize)> = BTreeMap::new();
    for f in fields.iter().filter(|f| !over(f)) {
        let Some(kind) = f.literal else { continue };
        if static_name || f.name_index.is_none() {
            let entry = usual_of.entry(f.name.as_str()).or_insert((kind, 0));
            // Several representations happen when the table is too small.
            if kind == LiteralKind::IncrementalIndexing {
                entry.0 = kind;
            }
            entry.1 += 1;
        }
    }
    let mut counts: BTreeMap<u8, (usize, usize)> = BTreeMap::new();
    for (kind, fields) in usual_of.values() {
        let entry = counts.entry(*kind as u8).or_default();
        entry.0 += 1;
        entry.1 += fields;
    }
    let default_literal = match counts.iter().max_by_key(|(_, n)| **n).map(|(k, _)| *k) {
        Some(k) if k == LiteralKind::IncrementalIndexing as u8 => LiteralKind::IncrementalIndexing,
        Some(k) if k == LiteralKind::NeverIndexed as u8 => LiteralKind::NeverIndexed,
        _ => LiteralKind::WithoutIndexing,
    };
    c.note(
        "hpack.default_literal",
        "the usual representation of most names of the response fields (with literal names, where the server has such); for a field name that no probe's response brought it is assumed",
    );

    // Huffman: the string rule that fits, then fields that are always raw although shorter.
    let mut longer = false;
    let mut equal = false;
    for f in &fields {
        if f.literal.is_none() {
            continue;
        }
        let strings = [
            (f.name_index.is_none()).then_some((f.name.as_str(), f.huff_name)),
            (f.name != "date").then_some((f.value.as_str(), f.huff_value)),
        ];
        for (s, used) in strings.into_iter().flatten() {
            let h = huffman::encoded_len(s.as_bytes());
            if used && h > s.len() {
                longer = true;
            } else if used && h == s.len() {
                equal = true;
            }
        }
    }
    let huffman_policy = if longer {
        HuffmanPolicy::Always
    } else if equal {
        HuffmanPolicy::ShorterOrEqual
    } else {
        HuffmanPolicy::Shorter
    };
    c.note(
        "hpack.huffman",
        "every literal string of every response: which were Huffman-coded",
    );
    c.note(
        "hpack.rules",
        "the fields of every response of every probe: the representation and name of each",
    );

    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.extend(fields.iter().map(|f| f.name.as_str()));
    let mut rules = Vec::new();
    for name in names {
        let of: Vec<&Shown> = fields
            .iter()
            .filter(|f| f.name == name && f.literal.is_some() && !over(f))
            .collect();
        if of.is_empty() {
            continue;
        }
        // A name whose values are never indexed up to a length and not beyond it.
        let never = |f: &&&Shown| f.literal == Some(LiteralKind::NeverIndexed);
        let longest_never = of.iter().filter(never).map(|f| f.value.len()).max();
        let shortest_other = of.iter().filter(|f| !never(f)).map(|f| f.value.len()).min();
        let never_indexed_below = match (longest_never, shortest_other) {
            (Some(never), Some(other)) if never < other => u32::try_from(other).ok(),
            _ => None,
        };
        let long: Vec<&Shown> = of
            .iter()
            .copied()
            .filter(|f| never_indexed_below.is_none_or(|n| f.value.len() >= n as usize))
            .collect();
        let kinds: BTreeSet<u8> = of
            .iter()
            .filter_map(|f| f.literal)
            .map(|k| k as u8)
            .collect();
        // Several representations happen when the table is too small: take the usual one.
        let usual = long
            .iter()
            .filter_map(|f| f.literal)
            .find(|k| *k == LiteralKind::IncrementalIndexing)
            .or_else(|| long.first().and_then(|f| f.literal));
        let referenced = of.iter().any(|f| f.name_index.is_some());
        let never_huffman = name != "date"
            && of.iter().any(|f| !f.huff_value)
            && of.iter().all(|f| !f.huff_value)
            && of.iter().any(|f| !fits_shorter(&f.value, f.huff_value));
        let literal = usual.filter(|k| *k != default_literal);
        let name_ref = (in_static(name) && referenced != static_name).then_some(referenced);
        let huffman = never_huffman.then_some(HuffmanPolicy::Never);
        if literal.is_some()
            || name_ref.is_some()
            || huffman.is_some()
            || never_indexed_below.is_some()
        {
            c.note(
                &format!("hpack.rules.{name}"),
                format!(
                    "{} literal occurrences in responses ({} representation(s))",
                    of.len(),
                    kinds.len()
                ),
            );
            rules.push(FieldRule {
                name: name.to_string(),
                literal,
                huffman,
                indexed: None,
                name_ref,
                never_indexed_below,
            });
        }
    }

    // Behaviour with the table sizes the client announces.
    let has_update = |id: &str| {
        c.frames_of(id)
            .iter()
            .any(|f| f.size_updates.as_ref().is_some_and(|u| !u.is_empty()))
    };
    let size_update = if has_update("get-table-4096") {
        SizeUpdatePolicy::OnPeerSetting
    } else if has_update("table-size-change") {
        SizeUpdatePolicy::OnChange
    } else {
        SizeUpdatePolicy::Never
    };
    c.note(
        "hpack.size_update",
        "get-table-4096 (an unchanged size announced) and table-size-change",
    );
    let repr_in = |id: &str, name: &str| {
        c.frames_of(id)
            .iter()
            .filter(|f| f.kind == "HEADERS")
            .find_map(|f| {
                f.fields
                    .iter()
                    .flatten()
                    .find(|x| x.name == name)
                    .map(|x| x.repr.clone())
            })
    };
    let unindexed_when_too_large = dynamic
        && repr_in("get-root", "server").as_deref() == Some("incremental_indexing")
        && repr_in("get-table-0", "server").as_deref() == Some("without_indexing");
    c.note(
        "hpack.unindexed_when_too_large",
        "get-root against get-table-0: what an entry that cannot fit becomes",
    );
    c.note(
        "hpack.max_table_size",
        if dynamic {
            "get-three: entries are reused; 4096 is the protocol default (the largest a client of these probes announced to it was honoured up to it)"
        } else {
            "no entry is ever reused, so the engine keeps no table"
        },
    );
    c.note(
        "hpack.max_entry_percent",
        match percent {
            Some(p) => format!(
                "fields-large, fields-large-table-1000, fields-large-table-65536: entries of up to {p}% of the table in use are added to it, larger ones are not"
            ),
            None => "fields-large, fields-large-table-1000: no field of theirs is treated differently for its size".to_string(),
        },
    );
    // An entry larger than a whole table that is still sent for indexing.
    let large_indexed = fields.iter().any(|f| {
        f.literal == Some(LiteralKind::IncrementalIndexing) && f.name.len() + f.value.len() > 4064
    });
    c.note(
        "hpack.max_entry_size",
        if percent.is_some() {
            "no bound of its own beside hpack.max_entry_percent"
        } else if large_indexed {
            "redirect-long-query: a field larger than 4096 bytes is sent with incremental indexing: no bound"
        } else {
            "assumed: no response field larger than a table is sent with incremental indexing"
        },
    );
    c.assume(
        "hpack.prefer",
        "static entries are never also in the dynamic table here",
    );
    c.assume("hpack.dynamic_name", "follows dynamic_exact");
    Ok(HpackEncoderPolicy {
        max_table_size: if dynamic { 4096 } else { 0 },
        size_update,
        huffman: huffman_policy,
        default_literal,
        static_exact,
        static_name,
        dynamic_exact: dynamic,
        dynamic_name: dynamic,
        prefer: TablePreference::Static,
        max_entry_size: if large_indexed || percent.is_some() {
            u32::MAX
        } else {
            4096
        },
        unindexed_when_too_large,
        max_entry_percent: percent,
        rules,
    })
}

fn response_headers(c: &mut Ctx, refused: &BTreeSet<String>) -> ResponseHeaderPolicy {
    let mut blocks = 0usize;
    let mut date_server_last = true;
    // The answers to refused requests keep their own order (they are `respond` reactions),
    // and those of a proxied location the order of the application behind it.
    for (_, events) in c
        .runs()
        .filter(|(p, _)| !refused.contains(p.id.as_str()) && !p.id.starts_with("post-proxied"))
    {
        for f in frames(events).filter(|f| f.kind == "HEADERS") {
            let names: Vec<&str> = f.fields.iter().flatten().map(|x| x.name.as_str()).collect();
            if names.contains(&"date") && names.contains(&"server") {
                blocks += 1;
                date_server_last &= names.ends_with(&["date", "server"]);
            }
        }
    }
    let last_fields = if blocks > 0 && date_server_last {
        vec!["date".to_string(), "server".to_string()]
    } else {
        Vec::new()
    };
    c.note(
        "response_headers.last_fields",
        format!(
            "{blocks} response blocks with both date and server, the answers to refused requests aside: where those two stand"
        ),
    );
    c.note(
        "response_headers.pseudo_placement",
        "every response: :status first",
    );
    c.note(
        "response_headers.name_case",
        "every response: lowercase names",
    );
    c.assume(
        "response_headers.max_fragment_size",
        "no response header block of the probes exceeds one frame",
    );
    ResponseHeaderPolicy {
        pseudo_placement: PseudoPlacement::First,
        name_case: NameCase::Lowercase,
        last_fields,
        max_fragment_size: 16_384,
    }
}

/// A step of a flow-control probe: window increments for the connection and the stream.
struct Window {
    connection: u64,
    stream: u64,
}

/// How a server cuts a body into DATA frames.
#[derive(Clone, Copy)]
enum Cut {
    /// In advance; a frame split by the window is completed by a frame of its own.
    Planned,
    /// As written, from where the last frame ended.
    AsWritten,
    /// From read buffers of this size and number (`data.read_buffers`).
    Buffers(u64, u64),
}

/// The DATA lengths a server cutting by `cut` writes for a body of `len` bytes when the
/// windows open as in `steps`; it mirrors the engine.
fn simulate(len: u64, max: u64, steps: &[Window], cut: Cut) -> Vec<u64> {
    let mut out = Vec::new();
    let (mut offset, mut end, mut refill) = (0u64, 0u64, true);
    let (mut conn, mut stream) = (0u64, 0u64);
    // What is left of the planned frame being written.
    let mut planned = 0u64;
    for w in steps {
        conn += w.connection;
        stream += w.stream;
        while offset < len {
            let full = match cut {
                Cut::Planned => {
                    if planned == 0 {
                        planned = (len - offset).min(max);
                    }
                    planned
                }
                Cut::AsWritten => (len - offset).min(max),
                Cut::Buffers(size, count) => {
                    if refill || offset >= end {
                        end = (offset / size + count) * size;
                        refill = false;
                    }
                    (len - offset).min(max).min(end - offset)
                }
            };
            let window = conn.min(stream);
            if window == 0 {
                refill = true;
                break;
            }
            let n = full.min(window);
            out.push(n);
            offset += n;
            planned = planned.saturating_sub(n);
            conn -= n;
            stream -= n;
        }
    }
    out
}

/// A flow-control probe: its id, stream and body length, and how its windows open.
type Case = (&'static str, u32, u64, Vec<Window>);

/// Which way of cutting reproduces the DATA frame lengths of the flow-control probes:
/// `(cut_as_written, read_buffers)`.
fn cutting(c: &mut Ctx, max: u32) -> (bool, Option<ReadBuffers>) {
    const BIG: u64 = 1 << 30;
    let w = |connection, stream| Window { connection, stream };
    let cases: [Case; 5] = [
        ("data-large", 1, 200_000, vec![w(BIG, BIG)]),
        ("data-medium-small", 1, 40_000, vec![w(BIG, BIG)]),
        ("data-medium-small", 3, 20_000, vec![w(BIG, BIG)]),
        (
            "window-connection",
            1,
            200_000,
            vec![w(65_535, BIG), w(100_000, 0), w(100_000, 0)],
        ),
        (
            "window-default",
            1,
            200_000,
            vec![w(65_535, 65_535), w(70_000, 70_000), w(100_000, 100_000)],
        ),
    ];
    let observed: Vec<(Vec<u64>, &Case)> = cases
        .iter()
        .map(|case| {
            let lengths = c
                .frames_of(case.0)
                .iter()
                .filter(|f| f.kind == "DATA" && f.stream == case.1)
                .map(|f| u64::from(f.length))
                .collect();
            (lengths, case)
        })
        .collect();
    let matches = |cut: Cut| {
        observed
            .iter()
            .all(|(seen, (_, _, len, steps))| simulate(*len, u64::from(max), steps, cut) == *seen)
    };
    const FROM: &str = "the DATA lengths of the data-* and window-* probes";
    if matches(Cut::Planned) {
        c.note(
            "data.cut_as_written",
            format!("{FROM}: frames cut in advance reproduce all of them"),
        );
        c.note("data.read_buffers", "none needed (data.cut_as_written)");
        return (false, None);
    }
    if matches(Cut::AsWritten) {
        c.note(
            "data.cut_as_written",
            format!("{FROM}: frames cut as written reproduce all of them"),
        );
        c.note("data.read_buffers", "none needed (data.cut_as_written)");
        return (true, None);
    }
    let mut fits = Vec::new();
    for size in [4096u64, 8192, 16_384, 32_768, 65_536] {
        for count in 1u64..=4 {
            if matches(Cut::Buffers(size, count)) {
                fits.push((size, count));
            }
        }
    }
    match fits.iter().copied().min_by_key(|(s, n)| s * n) {
        Some((size, count)) => {
            c.note(
                "data.read_buffers",
                format!(
                    "fitted to {FROM}; candidates (buffer, count) that reproduce all of them: {fits:?}"
                ),
            );
            c.note(
                "data.cut_as_written",
                "read_buffers implies it; neither way of cutting from the whole body fits",
            );
            let buffers = ReadBuffers {
                buffer: u32::try_from(size).unwrap_or(u32::MAX),
                count: u32::try_from(count).unwrap_or(u32::MAX),
            };
            (false, Some(buffers))
        }
        None => {
            c.assume(
                "data.read_buffers",
                &format!("no way of cutting modelled here reproduces {FROM}; none set"),
            );
            c.assume(
                "data.cut_as_written",
                "no way of cutting modelled here fits",
            );
            (false, None)
        }
    }
}

fn data(c: &mut Ctx) -> Result<DataPolicy, String> {
    let max = c
        .frames_of("data-large-max-frame")
        .iter()
        .filter(|f| f.kind == "DATA")
        .map(|f| f.length)
        .max()
        .ok_or("data-large-max-frame has no DATA")?;
    c.note(
        "data.max_frame_size",
        "data-large-max-frame: the largest DATA frame although the client allows 1 MiB",
    );
    let large = c.frames_of("data-large");
    let last = large.iter().rfind(|f| f.kind == "DATA");
    let end_stream = if last.is_some_and(|f| f.length == 0) {
        EndStreamPlacement::SeparateEmptyFrame
    } else {
        EndStreamPlacement::OnLastData
    };
    c.note(
        "data.end_stream",
        "data-large: the frame that ends the stream",
    );
    let empty_body = if c
        .frames_of("head-root")
        .iter()
        .any(|f| f.kind == "HEADERS" && f.flags & 1 == 1)
    {
        EmptyBodyPolicy::EndStreamOnHeaders
    } else {
        EmptyBodyPolicy::EmptyDataFrame
    };
    c.note("data.empty_body", "head-root and conditional-etag");
    let padded = c
        .runs()
        .any(|(_, e)| frames(e).any(|f| f.kind == "DATA" && f.flags & 8 != 0));
    let padding = u8::from(padded);
    c.note("data.padding", "no DATA frame of any probe is padded");
    let split = c
        .frames_of("window-stream-small")
        .iter()
        .any(|f| f.kind == "DATA" && f.length == 100);
    c.note(
        "data.split_to_window",
        "window-stream-small: a 100-byte window",
    );
    let joined = c.frames_of("get-root");
    let headers_record = joined
        .iter()
        .find(|f| f.kind == "HEADERS")
        .map(|f| f.record);
    let data_record = joined.iter().find(|f| f.kind == "DATA").map(|f| f.record);
    let flush = if headers_record == data_record {
        FlushPolicy::Batch
    } else {
        FlushPolicy::AfterHeaders
    };
    c.note("data.flush", "get-root: TLS records of HEADERS and DATA");
    let respond_inline = c.frames_of_count("limit-concurrent-complete", "HEADERS") == 129;
    c.note(
        "data.respond_inline",
        "limit-concurrent-complete: whether 129 requests in one record are all served",
    );
    let reset = c
        .frames_of("post-body")
        .iter()
        .find(|f| f.kind == "RST_STREAM")
        .map(|f| code_of(f));
    c.note(
        "data.reset_unfinished_request",
        "post-body: a response sent before the request body ends",
    );
    let post = c.frames_of("post-body");
    let record = |kind: &str| post.iter().find(|f| f.kind == kind).map(|f| f.record);
    let reset_joins_response = reset.is_some() && record("RST_STREAM") == record("DATA");
    c.note(
        "data.reset_joins_response",
        "post-body (most common run): TLS records of the last DATA and of RST_STREAM",
    );
    let (cut_as_written, read_buffers) = cutting(c, max);
    let download: Vec<&FrameRec> = frames(&c.need("download-ping")?.events).collect();
    let answered = download.iter().position(|f| f.kind == "PING");
    let ended = download
        .iter()
        .position(|f| f.kind == "DATA" && f.flags & 1 != 0);
    let read_while_writing = answered
        .zip(ended)
        .map(|(answered, ended)| answered < ended)
        .ok_or("download-ping has no PING ACK or no end of the download")?;
    c.note(
        "data.read_while_writing",
        "download-ping: whether a PING sent during a 7 MB download is answered before it ends",
    );
    c.assume(
        "data.scheduling",
        "the interleaving of concurrent responses changes from run to run",
    );
    c.assume(
        "data.priority",
        "the order of concurrent responses changes from run to run",
    );
    c.assume("data.priority_share", "no effect while priority is ignore");
    Ok(DataPolicy {
        max_frame_size: max,
        end_stream,
        empty_body,
        padding,
        split_to_window: split,
        scheduling: Scheduling::Sequential,
        flush,
        priority: PriorityMode::Ignore,
        priority_share: PriorityShare::Order,
        respond_inline,
        read_buffers,
        cut_as_written,
        reset_unfinished_request: reset,
        reset_joins_response,
        read_while_writing,
    })
}

impl Ctx<'_> {
    /// Frames of one kind in a compact probe's most common run.
    fn frames_of_count(&self, id: &str, kind: &str) -> u32 {
        self.probe(id)
            .map(|p| {
                p.events
                    .iter()
                    .map(|e| match e {
                        Event::Count { frame, count, .. } if frame == kind => *count,
                        _ => 0,
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
}

fn goaway(c: &mut Ctx, max_concurrent: u32) -> GoawayPolicy {
    let last_of = |id: &str| match c.seen(id) {
        Some(Seen::Goaway { last, .. }) => Some(last),
        _ => None,
    };
    let limit_probe = c
        .frames_of("limit-open-streams")
        .iter()
        .chain(c.frames_of("limit-blocked-258").iter())
        .find(|f| f.kind == "GOAWAY")
        .and_then(|f| f.last_stream);
    let last_stream = match last_of("hpack-index-0") {
        Some(0) => LastStreamPolicy::HighestProcessed,
        _ if limit_probe.is_some_and(|l| l == max_concurrent.saturating_mul(2) - 1) => {
            LastStreamPolicy::HighestWithinLimit
        }
        _ => LastStreamPolicy::HighestOpened,
    };
    c.note(
        "goaway.last_stream",
        "hpack-index-0 (a stream whose block fails), limit-open-streams and limit-blocked-258",
    );
    let after = c.probe("goaway-after-response");
    let replied = after.is_some_and(|p| {
        let sent = p
            .events
            .iter()
            .position(|e| matches!(e, Event::Sent { label } if label == "GOAWAY"));
        sent.is_some_and(|i| {
            frames(p.events.get(i..).unwrap_or_default()).any(|f| f.kind == "GOAWAY")
        })
    });
    let closed = after.is_some_and(|p| p.events.iter().any(|e| matches!(e, Event::Closed { .. })));
    let with_request = c.frames_of("goaway-with-request");
    let answered = with_request.iter().any(|f| f.kind == "HEADERS");
    let reply_code = after
        .into_iter()
        .flat_map(|p| frames(&p.events))
        .find(|f| f.kind == "GOAWAY")
        .map(code_of)
        .unwrap_or(ErrorCode::NO_ERROR);
    let on_client_goaway = match (closed, replied, answered) {
        (false, _, _) => ClientGoawayReaction::Ignore,
        (true, true, false) => ClientGoawayReaction::ReplyWhenIdle {
            code: reply_code,
            debug: String::new(),
        },
        (true, true, true) => ClientGoawayReaction::Reply {
            code: reply_code,
            debug: String::new(),
        },
        (true, false, false) => ClientGoawayReaction::Close,
        (true, false, true) => ClientGoawayReaction::FinishStreams,
    };
    c.note(
        "goaway.on_client_goaway",
        "goaway-after-response, goaway-with-request",
    );
    let close_write = c.probe("close-write");
    let on_peer_close = close_write
        .into_iter()
        .flat_map(|p| frames(&p.events))
        .find(|f| f.kind == "GOAWAY")
        .map(code_of);
    c.note(
        "goaway.on_peer_close",
        "close-write: what follows the client's close",
    );
    let notified = close_write.is_some_and(|p| {
        p.events.iter().any(|e| {
            matches!(
                e,
                Event::Closed {
                    close_notify: true,
                    ..
                }
            )
        })
    });
    c.note(
        "goaway.shutdown_on_peer_close",
        "close-write: whether a close_notify comes",
    );
    let after_streams = c
        .frames_of("limit-requests-per-connection")
        .iter()
        .find(|f| f.kind == "GOAWAY")
        .and_then(|f| f.last_stream)
        .map(|l| l.div_ceil(2));
    c.note(
        "goaway.after_streams",
        "limit-requests-per-connection: the GOAWAY among 1100 requests (absent: none came)",
    );
    c.assume("goaway.linger_ms", "not observable from a client");
    // The shutdown a server starts on its own, after a request it refused without
    // processing: does the GOAWAY name that stream?
    let shutdown_last_stream = match c.seen("timeout-idle-after-refused") {
        Some(Seen::Goaway { last: 0, .. }) => {
            c.note(
                "goaway.shutdown_last_stream",
                "timeout-idle-after-refused: the idle GOAWAY does not name a reset request",
            );
            Some(LastStreamPolicy::HighestAnswered)
        }
        _ => None,
    };
    GoawayPolicy {
        last_stream,
        shutdown_last_stream,
        linger_ms: 50,
        on_client_goaway,
        after_streams,
        shutdown_on_peer_close: notified,
        on_peer_close,
    }
}

/// Probes that show each violation: probe, the frame type it sends and the setting.
type Source = (&'static str, Option<u8>, Option<u16>);

const fn any(id: &'static str) -> Source {
    (id, None, None)
}

fn sources() -> Vec<(Violation, Vec<Source>)> {
    use Violation::*;
    let f = |id: &'static str, frame: u8| (id, Some(frame), None);
    vec![
        (BadPreface, vec![any("preface-wrong-end")]),
        (FirstFrameNotSettings, vec![any("first-frame-ping")]),
        (
            InvalidFrameLength,
            vec![
                f("ping-short", 6),
                f("settings-length-5", 4),
                f("settings-ack-payload", 4),
                f("wu-short", 8),
                f("goaway-short", 7),
            ],
        ),
        (InvalidPriorityFrame, vec![f("priority-short", 2)]),
        (
            StreamIdRequired,
            vec![
                f("data-stream-0", 0),
                f("headers-stream-0", 1),
                f("priority-stream-0", 2),
                f("rst-stream-0", 3),
            ],
        ),
        (
            StreamIdForbidden,
            vec![
                f("ping-stream-1", 6),
                f("settings-stream-1", 4),
                f("goaway-stream-1", 7),
            ],
        ),
        (
            InvalidPadding,
            vec![f("headers-bad-padding", 1), f("data-bad-padding", 0)],
        ),
        (EvenStreamId, vec![any("headers-even-stream")]),
        (
            StreamIdRegression,
            vec![any("headers-reuse-stream"), any("headers-lower-stream")],
        ),
        (
            FrameOnIdleStream,
            vec![f("data-idle", 0), f("rst-idle", 3), f("wu-idle", 8)],
        ),
        (StreamClosed, vec![any("data-closed-stream")]),
        (DataAfterEndStream, vec![any("data-half-closed-blocked")]),
        (HeadersAfterEndStream, vec![any("headers-half-closed")]),
        (
            SelfDependency,
            vec![
                f("headers-self-dependency", 1),
                f("priority-self-dependency", 2),
            ],
        ),
        (PushPromiseReceived, vec![any("push-promise-client")]),
        (
            InvalidSettingValue,
            vec![
                ("settings-push-2", None, Some(2)),
                ("settings-frame-low", None, Some(5)),
                ("settings-frame-high", None, Some(5)),
                ("settings-connect-protocol-2", None, Some(8)),
                ("settings-no-rfc7540-2", None, Some(9)),
            ],
        ),
        (
            EmptyPseudoHeader,
            vec![
                any("method-empty-last"),
                any("path-empty-last"),
                any("scheme-empty"),
                any("authority-empty"),
                any("method-empty-then-indexed-name"),
            ],
        ),
        (
            RequestTrailers,
            vec![any("post-proxied-trailers"), any("trailers-at-once")],
        ),
        (SettingsAckFirst, vec![any("first-frame-settings-ack")]),
        (EmptyHeadersFragment, vec![any("headers-empty-continued")]),
        (InitialWindowTooLarge, vec![any("settings-window-2g")]),
        (ZeroWindowIncrement, vec![f("wu-zero-connection", 8)]),
        (ZeroIncrementOnClosedStream, vec![any("wu-zero-stream")]),
        (WindowOverflow, vec![any("wu-overflow-connection")]),
        (
            CompressionError,
            vec![
                any("hpack-index-0"),
                any("hpack-index-range"),
                any("hpack-huffman-eos"),
                any("hpack-size-update-large"),
            ],
        ),
        (HeaderBlockTruncated, vec![any("hpack-truncated")]),
        (EmptyHeaderBlock, vec![any("hpack-empty-block")]),
        (
            ContinuationExpected,
            vec![
                any("continuation-interrupted"),
                any("continuation-other-stream"),
            ],
        ),
        (UnexpectedContinuation, vec![any("continuation-alone")]),
        (UnknownFrameType, vec![any("unknown-frame")]),
        (ReservedBitSet, vec![any("reserved-bit")]),
        (HeadersAfterReset, vec![any("trailers-ok")]),
        (PseudoHeaderAfterRegular, vec![any("pseudo-after-field")]),
        (
            UnknownPseudoHeader,
            vec![any("pseudo-unknown"), any("pseudo-status")],
        ),
        (
            DuplicatePseudoHeader,
            vec![
                any("pseudo-duplicate-method"),
                any("pseudo-duplicate-path"),
                any("pseudo-duplicate-scheme"),
            ],
        ),
        (
            MissingPseudoHeader,
            vec![
                any("missing-method"),
                any("missing-scheme"),
                any("missing-path"),
                any("path-empty"),
            ],
        ),
        (UppercaseHeaderName, vec![any("name-uppercase")]),
        (
            InvalidHeaderName,
            vec![any("name-space"), any("name-colon")],
        ),
        (EmptyHeaderName, vec![any("name-empty")]),
        (
            InvalidHeaderValue,
            vec![
                any("value-crlf"),
                any("value-nul"),
                any("content-length-junk"),
                any("content-length-twice"),
            ],
        ),
        (HeaderValueWhitespace, vec![any("value-leading-space")]),
        (
            ConnectionSpecificHeader,
            vec![
                any("connection-close"),
                any("connection-keep-alive-field"),
                any("transfer-encoding"),
                any("upgrade-field"),
                any("te-gzip"),
            ],
        ),
        (ContentLengthMismatch, vec![any("content-length-no-body")]),
        (ConnectRequest, vec![any("connect")]),
        (
            ConnectAuthorityForm,
            vec![any("connect-port"), any("connect-port-ipv6")],
        ),
        (ConnectWithTarget, vec![any("connect-scheme-path")]),
        (
            ConnectWithPartialTarget,
            vec![any("connect-scheme"), any("connect-path")],
        ),
        (ProtocolNotEnabled, vec![any("connect-protocol")]),
        (InvalidMethod, vec![any("method-empty")]),
        (InvalidPath, vec![any("path-relative"), any("path-space")]),
        (MissingAuthority, vec![any("missing-authority")]),
        (InvalidAuthority, vec![any("authority-bad")]),
        (HostMismatch, vec![any("host-differs")]),
        (InvalidScheme, vec![any("scheme-ftp")]),
        (MalformedScheme, vec![any("scheme-malformed")]),
        (ConcurrentStreamsExceeded, vec![any("limit-blocked-200")]),
        (SendStall, vec![any("timeout-send-stall")]),
        (IdleTimeout, vec![any("timeout-idle-new")]),
        (
            IncompleteFrameTimeout,
            vec![any("timeout-partial-frame"), any("timeout-preface-only")],
        ),
        (PrefaceTimeout, vec![any("timeout-silent")]),
        (HeaderBlockTimeout, vec![any("timeout-header-block")]),
    ]
}

/// The reaction that shows `seen`, for violation `v`.
fn reaction_for(v: Violation, seen: &Seen) -> Reaction {
    match seen {
        Seen::Goaway {
            code,
            debug,
            followed_by,
            ..
        } => Reaction::Goaway {
            code: *code,
            debug: debug.clone(),
            followed_by: *followed_by,
        },
        Seen::Reset { code } => Reaction::RstStream { code: *code },
        Seen::Response {
            status,
            headers,
            body,
        } if v.is_request_level() => Reaction::Respond {
            status: *status,
            headers: headers.clone(),
            body: body.clone(),
            goaway_on_later_literal_names: None,
        },
        // A response already under way when the violation came.
        Seen::Response { .. } => Reaction::Ignore,
        Seen::Closed => Reaction::Close,
        Seen::Served { status: Some(_) } if v.is_request_level() => Reaction::Deliver,
        Seen::Served { .. } => Reaction::Ignore,
    }
}

/// The answer on `stream`: a response of status 400 or above, an RST_STREAM that is not
/// NO_ERROR, or served.
fn on_stream(events: &[Event], stream: u32) -> Seen {
    let own: Vec<Event> = events
        .iter()
        .filter(|e| matches!(e, Event::Frame(f) if f.stream == stream))
        .cloned()
        .collect();
    seen_in(&own)
}

/// Whether a request was refused: an error response or a stream reset.
fn is_refusal(seen: &Seen) -> bool {
    !matches!(seen, Seen::Served { .. })
}

/// `reaction` with the host and port of the probe's authority in the body made
/// placeholders, and the content length too.
fn templated(reaction: Reaction, id: &str) -> Reaction {
    let Some((_, host, port)) = CONNECT_AUTHORITY_HOSTS.iter().find(|(p, ..)| *p == id) else {
        return reaction;
    };
    let Reaction::Respond {
        status,
        mut headers,
        body,
        goaway_on_later_literal_names,
    } = reaction
    else {
        return reaction;
    };
    let template = body
        .replace(port, "{authority_port}")
        .replace(host, "{authority_host}");
    if template != body {
        for (name, value) in &mut headers {
            if name == "content-length" && *value == body.len().to_string() {
                *value = "{body_length}".to_string();
            }
        }
    }
    Reaction::Respond {
        status,
        headers,
        body: template,
        goaway_on_later_literal_names,
    }
}

/// The names of the `single-value-*` probes whose second field is refused as a second
/// `host` is, and that answer.
fn single_value_fields(c: &Ctx) -> Option<(Vec<String>, Seen)> {
    let (expect, others): (Vec<_>, Vec<_>) = single_fields(&c.obs.authority)
        .into_iter()
        .partition(|(n, _)| *n == "expect");
    // In each probe a name is sent once on stream 1 + 4i and twice on stream 3 + 4i.
    let outcomes: Vec<(&str, Seen, Seen)> = [
        ("single-value-fields", others),
        ("single-value-expect", expect),
    ]
    .into_iter()
    .filter_map(|(id, fields)| Some((c.probe(id)?, fields)))
    .flat_map(|(probe, fields)| {
        fields.into_iter().enumerate().map(|(i, (name, _))| {
            let once = 1 + 4 * i as u32;
            (
                name,
                on_stream(&probe.events, once),
                on_stream(&probe.events, once + 2),
            )
        })
    })
    .collect();
    let (_, once, refusal) = outcomes.iter().find(|(n, ..)| *n == "host")?;
    if is_refusal(once) || !is_refusal(refusal) {
        return None;
    }
    let refusal = refusal.clone();
    let names = outcomes
        .iter()
        .filter(|(_, once, twice)| !is_refusal(once) && twice.key() == refusal.key())
        .map(|(name, ..)| (*name).to_string())
        .collect();
    Some((names, refusal))
}

/// Whether the reference wrote nothing that was queued before a connection error: no PING
/// answer and no SETTINGS acknowledgement.
fn discards(c: &Ctx) -> Option<bool> {
    let pong = c
        .probe("error-after-ping")
        .map(|p| frames(after_trigger(p)).any(|f| f.kind == "PING" && f.flags & 1 == 1))?;
    let ack = c
        .probe("error-after-settings")
        .map(|p| frames(&p.events).any(|f| f.kind == "SETTINGS" && f.flags & 1 == 1))?;
    Some(!pong && !ack)
}

/// Whether the GOAWAY came in another TLS record than the last frame of the response
/// before it.
fn goaway_apart(c: &Ctx) -> bool {
    let apart = |id: &str| {
        c.probe(id).is_some_and(|p| {
            let sent: Vec<&FrameRec> = frames(after_trigger(p))
                .filter(|f| f.kind == "DATA" || f.kind == "GOAWAY")
                .collect();
            matches!(sent.as_slice(), [.., d, g] if d.kind == "DATA" && g.kind == "GOAWAY" && d.record != g.record)
        })
    };
    apart("error-after-request") && apart("error-after-bad-request")
}

/// The count of RST_STREAM REFUSED_STREAM frames in a compact probe.
fn refused(c: &Ctx, id: &str) -> u32 {
    c.probe(id)
        .map(|p| {
            p.events
                .iter()
                .map(|e| match e {
                    Event::Count {
                        frame, code, count, ..
                    } if frame == "RST_STREAM" && code.as_deref() == Some("REFUSED_STREAM") => {
                        *count
                    }
                    _ => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

/// How many streams of one write the server took before it refused the rest: fewer than were
/// sent, more than it lets be open, and with no end of the connection. Absent: no such limit.
fn stream_batch(c: &Ctx, max_concurrent: u32) -> Option<u32> {
    let id = "burst-requests-300";
    let taken = c.frames_of_count(id, "HEADERS");
    let throttled = refused(c, id) > 0
        && matches!(flood_seen(c, id), Some(Seen::Served { .. }))
        && taken > max_concurrent;
    throttled.then_some(taken)
}

/// Whether any run of the compact probe `id` got `count` frames of `kind`.
fn all_answered(c: &Ctx, id: &str, kind: &str, count: u32) -> bool {
    c.probe(id).is_some_and(|p| {
        std::iter::once(&p.events)
            .chain(p.variants.iter())
            .any(|run| {
                run.iter()
                    .map(|e| match e {
                        Event::Count {
                            frame, count: n, ..
                        } if frame == kind => *n,
                        _ => 0,
                    })
                    .sum::<u32>()
                    >= count
            })
    })
}

/// The GOAWAY or close of a compact probe.
fn flood_seen(c: &Ctx, id: &str) -> Option<Seen> {
    let p = c.probe(id)?;
    if let Some(g) = goaway_in(&p.events) {
        return Some(g);
    }
    if p.events.iter().any(|e| matches!(e, Event::Closed { .. })) {
        return Some(Seen::Closed);
    }
    Some(Seen::Served { status: None })
}

/// Whether the run of probe `id` ended without a TLS `close_notify`.
fn abrupt(c: &Ctx, id: &str) -> bool {
    c.probe(id).is_some_and(|p| {
        p.events.iter().any(|e| {
            matches!(
                e,
                Event::Closed {
                    close_notify: false,
                    ..
                }
            )
        })
    })
}

/// Whether nothing answered the DATA sent behind the END_STREAM of a body.
fn late_data_ignored(c: &Ctx) -> bool {
    c.probe("data-after-body").is_some_and(|p| {
        !after_trigger(p)
            .iter()
            .any(|e| matches!(e, Event::Frame(f) if f.kind == "RST_STREAM" || f.kind == "GOAWAY"))
    })
}

/// The error policy, and the probes whose answer is a `respond` reaction.
fn errors(c: &mut Ctx, max_frame: u32, batch: Option<u32>) -> (ErrorPolicy, BTreeSet<String>) {
    let abrupt_close_when_held =
        abrupt(c, "error-while-blocked") && abrupt(c, "reset-blocked-then-error");
    let discard_queued_frames = discards(c).unwrap_or(false);
    let goaway_apart_from_response = goaway_apart(c);
    let ignore_data_after_body = late_data_ignored(c);
    let mut refused_by = BTreeSet::new();
    let mut reactions: BTreeMap<Violation, Reaction> = BTreeMap::new();
    let mut overrides = Vec::new();
    let mut abrupt_close = BTreeSet::new();
    let mut violations = sources();
    // Only where the server's own limit is below the probe's frame.
    if max_frame <= 16_384 {
        violations.push((Violation::FrameTooLarge, vec![any("frame-over-16k")]));
    }
    for (v, list) in violations {
        let name = rsh_http2::violation_name(v);
        let mut base: Option<Reaction> = None;
        let mut said = Vec::new();
        for (id, frame, setting) in list {
            // A server that resets a stream when its header block times out closes the
            // connection much later, for want of anything else to do.
            let seen = if v == Violation::HeaderBlockTimeout {
                c.first_seen(id)
            } else {
                c.seen(id)
            };
            let Some(seen) = seen else { continue };
            // A probe with a response held back is covered by `abrupt_close_when_held`.
            let held = abrupt_close_when_held && id == "headers-half-closed";
            if matches!(seen, Seen::Goaway { .. } | Seen::Closed) && abrupt(c, id) && !held {
                abrupt_close.insert(v);
            }
            // A limit that the server does not have leaves nothing to react to.
            let reaction = templated(reaction_for(v, &seen), id);
            if matches!(reaction, Reaction::Respond { .. }) {
                refused_by.insert(id.to_string());
            }
            said.push(format!("{id}: {}", seen.describe()));
            match &base {
                None => base = Some(reaction),
                Some(b) if *b != reaction => {
                    let o = ReactionOverride {
                        violation: v,
                        frame,
                        setting,
                        reaction,
                    };
                    if !overrides.contains(&o) {
                        overrides.push(o);
                    }
                }
                Some(_) => {}
            }
        }
        let optional = matches!(
            v,
            Violation::RequestTrailers
                | Violation::SettingsAckFirst
                | Violation::EmptyHeadersFragment
                | Violation::ConnectAuthorityForm
                | Violation::ConnectWithTarget
                | Violation::ConnectWithPartialTarget
                | Violation::MalformedScheme
                | Violation::HeadersAfterEndStream
        );
        // A form of CONNECT answered as any CONNECT is needs no reaction of its own.
        if matches!(
            v,
            Violation::ConnectAuthorityForm
                | Violation::ConnectWithTarget
                | Violation::ConnectWithPartialTarget
        ) && base.as_ref() == reactions.get(&Violation::ConnectRequest)
        {
            c.note(
                &format!("errors.reactions.{name}"),
                format!("not listed, as connect_request: {}", said.join("; ")),
            );
            continue;
        }
        match base {
            Some(Reaction::Ignore | Reaction::Deliver) if optional => {
                c.note(
                    &format!("errors.reactions.{name}"),
                    format!("not listed, accepted: {}", said.join("; ")),
                );
            }
            Some(r) => {
                c.note(&format!("errors.reactions.{name}"), said.join("; "));
                reactions.insert(v, r);
            }
            None => {}
        }
    }

    // The GOAWAY that follows the response when the field at fault has an empty value and
    // the server cannot go on reading the block.
    let later_probes: [(Violation, &str); 6] = [
        (
            Violation::EmptyPseudoHeader,
            "method-empty-then-literal-name",
        ),
        (
            Violation::UppercaseHeaderName,
            "uppercase-empty-then-literal",
        ),
        (
            Violation::InvalidHeaderName,
            "name-space-empty-then-literal",
        ),
        (
            Violation::UnknownPseudoHeader,
            "pseudo-unknown-empty-then-literal",
        ),
        (Violation::InvalidAuthority, "host-empty-then-literal"),
        (Violation::HostMismatch, "host-empty-then-literal"),
    ];
    for (v, id) in later_probes {
        let later = c
            .probe(id)
            .map(after_trigger)
            .filter(|run| frames(run).any(|f| status(f).is_some_and(|s| s >= 400)))
            .and_then(goaway_in);
        if let Some(Seen::Goaway { code, .. }) = later
            && let Some(Reaction::Respond {
                goaway_on_later_literal_names,
                ..
            }) = reactions.get_mut(&v)
        {
            *goaway_on_later_literal_names = Some(code);
            let name = rsh_http2::violation_name(v);
            c.note(
                &format!("errors.reactions.{name}.goaway_on_later_literal_names"),
                format!("{id} (none after content-length-empty-then-literal, a name added to the table or an earlier fault)"),
            );
        }
    }
    if let Some((_, seen)) = single_value_fields(c) {
        let v = Violation::DuplicateSingleField;
        let reaction = reaction_for(v, &seen);
        if matches!(reaction, Reaction::Respond { .. }) {
            refused_by.insert("single-value-fields".to_string());
        }
        // A second `expect` is refused one way or another: its answer says nothing of the
        // order in which a server writes the fields of what it serves.
        refused_by.insert("single-value-expect".to_string());
        c.note(
            "errors.reactions.duplicate_single_field",
            format!("single-value-fields, a second host: {}", seen.describe()),
        );
        reactions.insert(v, reaction);
    }
    c.note(
        "errors.discard_queued_frames",
        "error-after-ping and error-after-settings: whether the PING answer and the SETTINGS acknowledgement are written before the GOAWAY",
    );
    c.note(
        "errors.goaway_apart_from_response",
        "error-after-request, error-after-bad-request: whether the GOAWAY is in another TLS record than the response",
    );
    c.note(
        "errors.ignore_data_after_body",
        "data-after-body: whether DATA behind the END_STREAM of a request body draws a reply while the response waits",
    );
    c.note(
        "errors.abrupt_close_when_held",
        "error-while-blocked, reset-blocked-then-error: whether the close came with a close_notify",
    );
    if let Some(taken) = batch {
        reactions.insert(
            Violation::NewStreamsExceeded,
            Reaction::RstStream {
                code: ErrorCode::REFUSED_STREAM,
            },
        );
        c.note(
            "errors.reactions.new_streams_exceeded",
            format!(
                "burst-requests-300: {taken} streams answered, the rest RST_STREAM REFUSED_STREAM"
            ),
        );
    }

    // Violations raised by limits: only where a bracket shows the server has the limit.
    let mut bracket = |c: &mut Ctx, v: Violation, ids: &[(&str, &str)]| {
        for (below, above) in ids {
            let (Some(a), Some(b)) = (c.seen(below), c.seen(above)) else {
                continue;
            };
            if a.key() != b.key() {
                let name = rsh_http2::violation_name(v);
                c.note(
                    &format!("errors.reactions.{name}"),
                    format!("{above}: {} ({below}: {})", b.describe(), a.describe()),
                );
                let reaction = reaction_for(v, &b);
                if matches!(reaction, Reaction::Respond { .. }) {
                    // Every probe that got the same page.
                    let page = b.clone();
                    refused_by.extend(
                        c.obs
                            .probes
                            .iter()
                            .filter(|p| seen_in(after_trigger(p)) == page)
                            .map(|p| p.id.clone()),
                    );
                }
                reactions.insert(v, reaction);
                return;
            }
        }
    };
    use Violation::*;
    bracket(
        c,
        HeaderFieldTooLarge,
        &[
            ("header-line-8190", "header-line-8191"),
            ("header-value-8192", "header-value-8193"),
        ],
    );
    bracket(
        c,
        HeaderFieldExcessive,
        &[("header-value-65536", "header-value-65537")],
    );
    bracket(
        c,
        HeaderListTooLarge,
        &[("header-total-32768", "header-total-32769")],
    );
    bracket(
        c,
        TooManyHeaderFields,
        &[
            ("headers-count-100", "headers-count-101"),
            ("headers-count-1000", "headers-count-1001"),
        ],
    );
    bracket(
        c,
        HeaderFieldsExcessive,
        &[("headers-count-200", "headers-count-201")],
    );
    bracket(c, PathTooLong, &[("path-8190", "path-8191")]);
    bracket(
        c,
        ContinuationFlood,
        &[("continuation-frames-8", "continuation-frames-9")],
    );

    // Floods: the reaction of the first flood probe that ended the connection.
    for (v, id) in [
        (RapidReset, "flood-rapid-reset-1001"),
        (PriorityFlood, "flood-priority-128"),
    ] {
        // A server that throttles by batch has no rate of cancellations to react to.
        if v == RapidReset && batch.is_some() {
            continue;
        }
        if let Some(seen) = flood_seen(c, id).filter(|s| !matches!(s, Seen::Served { .. })) {
            let name = rsh_http2::violation_name(v);
            c.note(
                &format!("errors.reactions.{name}"),
                format!("{id} and its neighbours: {}", seen.describe()),
            );
            reactions.insert(v, reaction_for(v, &seen));
            if abrupt(c, id) && v == RapidReset {
                abrupt_close.insert(v);
            }
        }
    }
    if let Some(seen) = flood_seen(c, "limit-blocked-258")
        && !matches!(seen, Seen::Served { .. })
        && refused(c, "limit-blocked-258") > 0
    {
        c.note(
            "errors.reactions.refused_streams_exceeded",
            format!("limit-blocked-258: {}", seen.describe()),
        );
        reactions.insert(
            RefusedStreamsExceeded,
            reaction_for(RefusedStreamsExceeded, &seen),
        );
        if abrupt(c, "limit-blocked-258") {
            abrupt_close.insert(RefusedStreamsExceeded);
        }
    }
    c.assume(
        "errors.fallback",
        "for violations no probe raises (lifetime, control floods): GOAWAY ENHANCE_YOUR_CALM",
    );
    c.note(
        "errors.overrides",
        "the probes of errors.reactions: where a frame type or setting is answered differently",
    );
    c.note(
        "errors.abrupt_close",
        "the same probes: whether the server's close came with a close_notify",
    );
    let policy = ErrorPolicy {
        fallback: Reaction::Goaway {
            code: ErrorCode::ENHANCE_YOUR_CALM,
            debug: String::new(),
            followed_by: None,
        },
        reactions,
        overrides,
        abrupt_close: abrupt_close.into_iter().collect(),
        abrupt_close_when_held,
        discard_queued_frames,
        goaway_apart_from_response,
        ignore_data_after_body,
    };
    (policy, refused_by)
}

fn request_checks(c: &mut Ctx) -> RequestChecks {
    let name_bytes = name_bytes(c);
    let refused = |id: &str| !matches!(c.seen(id), None | Some(Seen::Served { .. }));
    let status_of = |id: &str| match c.seen(id) {
        Some(Seen::Response { status, .. }) => Some(status),
        _ => None,
    };
    // Per byte of `value-control-bytes`: whether the value was served.
    let value_no_controls = c.probe("value-control-bytes").is_some_and(|p| {
        CONTROL_BYTES.iter().enumerate().all(|(i, &b)| {
            let served = !is_refusal(&on_stream(&p.events, 1 + 2 * i as u32));
            served != (b < 0x20 && b != b'\t' || b == 0x7f)
        })
    });
    let checks = RequestChecks {
        value_no_controls,
        authority_no_userinfo: refused("authority-userinfo"),
        // Refused for its case, not as any unknown method is.
        method_uppercase: status_of("method-lowercase").is_some()
            && status_of("method-lowercase") != status_of("unknown-method"),
        method_token: refused("method-empty"),
        path_origin_form: refused("path-relative"),
        options_asterisk: !refused("options-star"),
        require_authority: refused("missing-authority"),
        authority_token: refused("authority-bad"),
        host_matches_authority: refused("host-differs"),
        scheme_http_or_https: refused("scheme-ftp"),
        name_bytes,
        connect_path_parsed: status_of("connect-path-percent").is_some()
            && status_of("connect-path-percent") != status_of("connect-scheme-path"),
    };
    c.note(
        "request_checks.method_uppercase",
        "method-lowercase against unknown-method",
    );
    c.note("request_checks.method_token", "method-empty");
    c.note("request_checks.path_origin_form", "path-relative");
    c.note("request_checks.options_asterisk", "options-star");
    c.note("request_checks.require_authority", "missing-authority");
    c.note("request_checks.authority_token", "authority-bad");
    c.note("request_checks.host_matches_authority", "host-differs");
    c.note("request_checks.scheme_http_or_https", "scheme-ftp");
    c.note("request_checks.value_no_controls", "value-control-bytes");
    c.note("request_checks.authority_no_userinfo", "authority-userinfo");
    c.note(
        "request_checks.connect_path_parsed",
        "connect-path-percent against connect-scheme-path (where both are reset, a path that is not one shows nothing)",
    );
    checks
}

/// The bytes a field name may hold, where the server takes more than the token characters.
fn name_bytes(c: &mut Ctx) -> Option<ByteSet> {
    let probe = c.probe("field-name-bytes")?;
    let served: ByteSet = (0..=u8::MAX)
        .filter(|&b| {
            // One HEAD request for each byte, on streams 1, 3, 5, ...
            let stream = 1 + 2 * u32::from(b);
            frames(&probe.events).any(|f| f.stream == stream && status(f).is_some_and(|s| s < 400))
        })
        .collect();
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let beyond = (0..=u8::MAX).any(|b| served.contains(b) && !token(b));
    c.note(
        "request_checks.name_bytes",
        if beyond {
            "field-name-bytes: the bytes x?y was served with"
        } else {
            "field-name-bytes: no byte beyond the token characters is served"
        },
    );
    beyond.then_some(served)
}

fn limits(
    c: &mut Ctx,
    max_concurrent: u32,
    after_streams: Option<u32>,
    batch: Option<u32>,
) -> Limits {
    let differs = |c: &Ctx, a: &str, b: &str| match (c.seen(a), c.seen(b)) {
        (Some(x), Some(y)) => x.key() != y.key(),
        _ => false,
    };
    let limit = |c: &mut Ctx, field: &str, below: &str, above: &str, value: u32| {
        let has = differs(c, below, above);
        c.note(
            &format!("limits.{field}"),
            format!(
                "{below} against {above}: {}",
                if has { "they differ" } else { "no difference" }
            ),
        );
        has.then_some(value)
    };
    let max_header_field_bytes = limit(
        c,
        "max_header_field_bytes",
        "header-value-8192",
        "header-value-8193",
        8192,
    );
    let max_header_line_bytes = limit(
        c,
        "max_header_line_bytes",
        "header-line-8190",
        "header-line-8191",
        8190,
    );
    let max_header_field_bytes_hard = limit(
        c,
        "max_header_field_bytes_hard",
        "header-value-65536",
        "header-value-65537",
        65_536,
    );
    let max_header_bytes = limit(
        c,
        "max_header_bytes",
        "header-total-32768",
        "header-total-32769",
        32_768,
    );
    let small = limit(
        c,
        "max_header_fields",
        "headers-count-100",
        "headers-count-101",
        100,
    );
    let large = match small {
        Some(_) => None,
        None => limit(
            c,
            "max_header_fields",
            "headers-count-1000",
            "headers-count-1001",
            1000,
        ),
    };
    let max_header_fields = small.or(large);
    let max_header_fields_hard = limit(
        c,
        "max_header_fields_hard",
        "headers-count-200",
        "headers-count-201",
        200,
    );
    let max_path_bytes = limit(c, "max_path_bytes", "path-8190", "path-8191", 8190);
    // A server that limits each line also shows the per-value bracket: keep the line.
    let max_header_field_bytes = max_header_field_bytes.filter(|_| max_header_line_bytes.is_none());
    let continuations = differs(c, "continuation-frames-8", "continuation-frames-9");
    let max_continuation_frames = if continuations { 8 } else { 100_000 };
    c.note(
        "limits.max_continuation_frames",
        "continuation-frames-8 against continuation-frames-9 (no limit: flood-empty-continuation, 20000 frames, is tolerated)",
    );

    let held = c.frames_of_count("limit-blocked-200", "HEADERS");
    let max_concurrent_streams = if held > 0 { held } else { max_concurrent };
    c.note(
        "limits.max_concurrent_streams",
        "limit-blocked-200: streams served (the advertised setting where the connection ends at once)",
    );
    let refusals = refused(c, "limit-blocked-258");
    let max_refused_streams = (refusals > 0
        && matches!(
            flood_seen(c, "limit-blocked-258"),
            Some(Seen::Goaway { .. })
        ))
    .then_some(refusals);
    c.note(
        "limits.max_refused_streams",
        "limit-blocked-258: refusals before the connection ends",
    );

    // Priority frames: the allowance alone and after one request.
    let priority_ok = |c: &Ctx, id: &str| matches!(flood_seen(c, id), Some(Seen::Served { .. }));
    let (priority_max, per_stream) =
        if priority_ok(c, "flood-priority-127") && !priority_ok(c, "flood-priority-128") {
            let per = if priority_ok(c, "priority-after-request-255")
                && !priority_ok(c, "priority-after-request-256")
            {
                128
            } else {
                0
            };
            (127, per)
        } else {
            (100_000, 0)
        };
    c.note(
        "limits.priority_flood",
        "flood-priority-127/128 and priority-after-request-255/256 (tolerated 10000 where no limit)",
    );
    c.note(
        "limits.priority_flood_per_stream",
        "priority-after-request-255/256",
    );

    // Rapid reset: a server that throttles by batch has no rate of cancellations; else
    // what ended a burst of them.
    let reset_end = |id: &str| !matches!(flood_seen(c, id), Some(Seen::Served { .. }) | None);
    let paced = c.frames_of_count("cancel-paced", "HEADERS");
    let (rapid_reset, note) = if batch.is_some() {
        (
            None,
            format!(
                "cancel-paced: {paced} requests cancelled one at a time were all answered; a burst is bounded by max_new_streams_per_batch"
            ),
        )
    } else {
        let max = if reset_end("flood-rapid-reset") || reset_end("flood-rapid-reset-1001") {
            1000
        } else {
            100_000
        };
        (
            Some(RateLimit {
                max,
                window_ms: 30_000,
            }),
            format!(
                "flood-rapid-reset tolerated 1000, -1001 did not (where the server ends it); {paced} paced cancellations answered; {ASSUMED}: the window"
            ),
        )
    };
    c.note("limits.rapid_reset", note);
    if batch.is_some() {
        c.note(
            "limits.max_new_streams_per_batch",
            "burst-requests-300: the streams answered of 300 sent in one write",
        );
    }
    let max_streams = after_streams.map_or(1 << 30, |n| n.saturating_add(1000));
    c.assume(
        "limits.max_streams_per_connection",
        "no other limit was observed (goaway.after_streams ends the connection where the server does)",
    );
    for (field, why) in [
        (
            "limits.max_header_list_size",
            "a bound of the engine; the server's own limits are the fields above",
        ),
        (
            "limits.max_header_block_bytes",
            "a bound of the engine above the largest block any probe sent",
        ),
        (
            "limits.max_request_body_bytes",
            "bodies are never large in the probes",
        ),
        ("limits.max_http1_head_bytes", "h2c is not used over TLS"),
        (
            "limits.window_update_flood",
            "10000 tolerated (flood-window-update); the limit is not found",
        ),
        (
            "limits.empty_frame_flood",
            "10000 empty DATA tolerated (flood-empty-data); the limit is not found",
        ),
        (
            "limits.reset_flood",
            "no probe makes the server reset that often",
        ),
        ("limits.max_pending_control_frames", "no PING delay"),
        ("limits.max_telemetry_items", "the engine's own bound"),
        (
            "limits.max_anomaly_events_per_kind",
            "the engine's own bound",
        ),
        ("limits.max_queued_response_bytes", "the engine's own bound"),
        (
            "limits.max_held_header_list_size",
            "the engine's own bound over all streams",
        ),
        ("limits.max_held_body_bytes", "the engine's own bound"),
        (
            "limits.max_output_buffer_bytes",
            "the engine's own bound on response bytes gathered for a write; burst-large-200: \
             how many of 200 requests nginx answers beside its limit of 128 depends on what \
             the sockets on the way hold",
        ),
    ] {
        c.assume(field, why);
    }
    let per_second = |max| RateLimit {
        max,
        window_ms: 1000,
    };
    // A limit the server does not show is set above what it was seen to take. PING and
    // SETTINGS each draw one frame in reply, so a run that took all of either shows that
    // no count of replies ends the connection by itself.
    let taken = all_answered(c, "flood-ping-60000", "PING", 60_000)
        || all_answered(c, "flood-settings-60000", "SETTINGS", 60_000);
    for field in ["limits.settings_flood", "limits.ping_flood"] {
        c.assume(
            field,
            if taken {
                "flood-ping-60000, flood-settings-60000: a run took all 60000 while other runs may have closed at counts that differ; no limit found, set above that"
            } else {
                "10000 tolerated; the limit is not found"
            },
        );
    }
    let control_flood = per_second(if taken { 100_000 } else { 20_000 });
    c.assume(
        "limits.rapid_reset_counts_closed_streams",
        "no probe cancels answered requests past a limit",
    );
    Limits {
        max_concurrent_streams,
        max_streams_per_connection: max_streams,
        max_header_list_size: 1 << 20,
        max_header_block_bytes: 1 << 18,
        max_continuation_frames,
        max_request_body_bytes: 1 << 20,
        max_http1_head_bytes: 8192,
        rapid_reset,
        max_new_streams_per_batch: batch,
        settings_flood: control_flood,
        ping_flood: control_flood,
        priority_flood: RateLimit {
            max: priority_max,
            window_ms: 3_600_000,
        },
        window_update_flood: per_second(100_000),
        empty_frame_flood: per_second(100_000),
        reset_flood: per_second(10_000),
        max_pending_control_frames: 10_000,
        max_telemetry_items: 256,
        max_anomaly_events_per_kind: 32,
        max_queued_response_bytes: 65_536,
        max_header_field_bytes,
        max_header_bytes,
        max_header_fields,
        max_refused_streams,
        priority_flood_per_stream: per_stream,
        rapid_reset_counts_closed_streams: false,
        max_header_line_bytes,
        max_path_bytes,
        max_header_field_bytes_hard,
        max_header_fields_hard,
        max_held_header_list_size: 4 << 20,
        max_held_body_bytes: 8 << 20,
        max_output_buffer_bytes: 128 << 10,
    }
}

fn timeouts(c: &mut Ctx) -> Timeouts {
    let goaway = |f: &FrameRec| f.kind == "GOAWAY";
    let preface = c.at("timeout-silent", goaway);
    let idle = c.at("timeout-idle-new", goaway);
    let after = c
        .at("timeout-idle-after-response", goaway)
        .zip(c.at("timeout-idle-after-response", |f| f.kind == "DATA"))
        .map(|(g, d)| g.saturating_sub(d));
    let block = c
        .at("timeout-header-block", |f| {
            f.kind == "RST_STREAM" || f.kind == "GOAWAY"
        })
        .or_else(|| c.closed_at("timeout-header-block"));
    let stall = c
        .at("timeout-send-stall", |f| {
            f.kind == "RST_STREAM" || f.kind == "GOAWAY"
        })
        .or_else(|| c.closed_at("timeout-send-stall"));
    let ms = |s: Option<u64>, or: u64| s.map_or(or, |s| s.max(1) * 1000);
    let preface_ms = ms(preface, 60_000);
    let idle_ms = ms(idle, 60_000);
    let after_ms = after.map(|s| s.max(1) * 1000).filter(|a| *a != idle_ms);
    for (field, id, value) in [
        ("timeouts.preface_ms", "timeout-silent", preface),
        ("timeouts.idle_ms", "timeout-idle-new", idle),
        (
            "timeouts.idle_after_request_ms",
            "timeout-idle-after-response",
            after,
        ),
        ("timeouts.header_block_ms", "timeout-header-block", block),
        ("timeouts.send_stall_ms", "timeout-send-stall", stall),
    ] {
        match value {
            Some(s) => c.note(field, format!("{id}: after {s} s (whole seconds)")),
            None => c.assume(field, "the probe saw no end within its wait"),
        }
    }
    c.note(
        "timeouts.settings_ack_ms",
        "timeout-no-settings-ack: no end of its own before the idle timeout",
    );
    // PINGs all along: the server that does not restart its idle time still ends.
    let pinged_ends = |id: &str| {
        c.probe(id)
            .map(|p| goaway_in(&p.events).is_some() || c.closed_at(id).is_some())
    };
    let idle_resets_on_input = match (
        pinged_ends("timeout-idle-new-pinged"),
        pinged_ends("timeout-idle-after-response-pinged"),
    ) {
        (Some(a), Some(b)) => {
            c.note(
                "timeouts.idle_resets_on_input",
                "timeout-idle-new-pinged, timeout-idle-after-response-pinged: whether PINGs held the end off",
            );
            !(a || b)
        }
        _ => {
            c.assume("timeouts.idle_resets_on_input", "no probe pings while idle");
            true
        }
    };
    // A HEADERS frame that stops half way: a reset of the stream, or an end at the
    // header-block time where that differs from the idle time, shows that the header-block
    // time runs from the frame header.
    let header_block_from_frame_header =
        ["timeout-partial-headers-frame", "timeout-trickled-headers"]
            .iter()
            .all(|id| {
                let frame = c
                    .frames_of(id)
                    .into_iter()
                    .find(|f| f.kind == "RST_STREAM" || f.kind == "GOAWAY");
                let at = frame
                    .as_ref()
                    .and_then(|f| f.after_s)
                    .or_else(|| c.closed_at(id));
                frame.is_some_and(|f| f.kind == "RST_STREAM")
                    || at.zip(block).is_some_and(|(at, block)| {
                        at.abs_diff(block) <= 2 && block.abs_diff(idle_ms / 1000) > 5
                    })
            });
    c.note(
        "timeouts.header_block_from_frame_header",
        "timeout-partial-headers-frame, timeout-trickled-headers: whether the end is that of a header block",
    );
    let send_stall_resets_on_input = c.probe("timeout-send-stall-pinged").is_some_and(|p| {
        !frames(&p.events).any(|f| f.kind == "RST_STREAM" || f.kind == "GOAWAY")
            && !p.events.iter().any(|e| matches!(e, Event::Closed { .. }))
    });
    c.note(
        "timeouts.send_stall_resets_on_input",
        "timeout-send-stall-pinged: whether PINGs held the end off",
    );
    c.assume(
        "timeouts.write_ms",
        "a client that stops reading is not probed",
    );
    c.assume(
        "timeouts.lifetime_ms",
        "not probed; one hour bounds a connection",
    );
    Timeouts {
        preface_ms,
        idle_ms,
        send_stall_ms: ms(stall, 60_000),
        write_ms: 60_000,
        lifetime_ms: 3_600_000,
        settings_ack_ms: None,
        idle_after_request_ms: after_ms,
        header_block_ms: block.map(|s| s.max(1) * 1000),
        idle_resets_on_input,
        send_stall_resets_on_input,
        header_block_from_frame_header,
    }
}

/// The stream window policy: what came back for a body that an application read.
fn stream_window(c: &mut Ctx, initial: u32) -> WindowUpdatePolicy {
    let increment = c
        .frames_of("post-proxied")
        .into_iter()
        .find(|f| f.kind == "WINDOW_UPDATE" && f.stream == 1)
        .and_then(|f| f.increment);
    match increment {
        Some(n) if n == (1u32 << 31) - 1 - initial => {
            c.note(
                "flow_control.stream",
                "post-proxied: one update that opens the window to 2^31-1 when the body is read",
            );
            WindowUpdatePolicy::MaximumOnRead
        }
        Some(bytes) => {
            c.note(
                "flow_control.stream",
                "post-proxied: the increment returned",
            );
            WindowUpdatePolicy::Threshold { bytes }
        }
        None => {
            c.assume(
                "flow_control.stream",
                "no probe made the server return window on a stream it still read",
            );
            WindowUpdatePolicy::Threshold { bytes: 32_768 }
        }
    }
}

/// Compiles `obs` into a persona labelled `label`.
pub fn compile(label: &str, obs: &Observation) -> Result<Compiled, String> {
    let mut c = Ctx {
        obs,
        provenance: BTreeMap::new(),
    };
    let preface = preface(&mut c)?;
    let advertised = preface
        .settings
        .iter()
        .find(|s| s.id == SettingId::MAX_CONCURRENT_STREAMS)
        .map_or(100, |s| s.value);
    let goaway = goaway(&mut c, advertised);
    let hpack = hpack(&mut c)?;
    let max_frame = preface
        .settings
        .iter()
        .find(|s| s.id == SettingId::MAX_FRAME_SIZE)
        .map_or(16_384, |s| s.value);
    let batch = stream_batch(&c, advertised);
    let (errors, refused) = errors(&mut c, max_frame, batch);
    let response_headers = response_headers(&mut c, &refused);
    let data = data(&mut c)?;
    let request_checks = request_checks(&mut c);
    let limits = limits(&mut c, advertised, goaway.after_streams, batch);
    let timeouts = timeouts(&mut c);

    let ping = PingPolicy {
        respond: c.frames_of("ping").iter().any(|f| f.kind == "PING"),
        delay_ms: 0,
    };
    c.note("ping.respond", "ping");
    c.assume(
        "ping.delay_ms",
        "answered at once, as far as a client can tell",
    );
    let settings_ack = SettingsAckPolicy {
        send: c
            .frames_of("get-root")
            .iter()
            .any(|f| f.kind == "SETTINGS" && f.flags & 1 == 1),
        delay_ms: 0,
        before_server_preface: false,
    };
    c.note(
        "settings_ack",
        "get-root: an acknowledgement of the client's SETTINGS",
    );

    let initial = preface
        .settings
        .iter()
        .find(|s| s.id == SettingId::INITIAL_WINDOW_SIZE)
        .map_or(65_535, |s| s.value);
    let flow = stream_window(&mut c, initial);
    // The connection window: what came back while 60 000 bytes of an upload were sent.
    let returned = c
        .frames_of("post-body-60000")
        .iter()
        .find(|f| f.kind == "WINDOW_UPDATE" && f.stream == 0 && f.increment.is_some())
        .filter(|f| f.record != 0)
        .and_then(|f| f.increment);
    let connection = match returned {
        Some(bytes) => {
            c.note(
                "flow_control.connection",
                "post-body-60000: the increment returned",
            );
            WindowUpdatePolicy::Threshold { bytes }
        }
        None => {
            c.note(
                "flow_control.connection",
                "post-body-60000: nothing returned while 60000 bytes were sent; the threshold above that is assumed",
            );
            WindowUpdatePolicy::Threshold { bytes: 1 << 30 }
        }
    };
    let decoder = DecoderPolicy {
        allow_long_huffman_padding: matches!(
            c.seen("hpack-huffman-padding"),
            Some(Seen::Served { .. })
        ),
        allow_late_size_update: matches!(
            c.seen("hpack-size-update-late"),
            Some(Seen::Served { .. })
        ),
    };
    c.note(
        "decoder.allow_long_huffman_padding",
        "hpack-huffman-padding",
    );
    c.note("decoder.allow_late_size_update", "hpack-size-update-late");

    let connect = ConnectPolicy {
        check_protocol: c.seen("connect-protocol") != c.seen("connect"),
    };
    c.note("connect.check_protocol", "connect-protocol against connect");

    let http1 = match c.seen("http1-request") {
        Some(Seen::Goaway { code, debug, .. }) => Http1Reaction::Goaway { code, debug },
        _ => Http1Reaction::Close,
    };
    c.note("http1_on_h2_endpoint", "http1-request");
    c.assume(
        "cleartext",
        "only the TLS port was observed: no h2c, no prior knowledge",
    );
    c.note("push", "no probe brought a PUSH_PROMISE");
    let single = single_value_fields(&c).map(|(names, _)| names);
    c.note(
        "single_value_fields",
        "single-value-fields: the names whose second field is refused as a second host is",
    );

    let persona = H2Persona {
        label: label.to_string(),
        preface,
        settings_ack,
        hpack,
        response_headers,
        data,
        flow_control: FlowControlPolicy {
            connection,
            stream: flow,
        },
        ping,
        goaway,
        errors,
        limits,
        timeouts,
        cleartext: CleartextPolicy {
            prior_knowledge: false,
            h2c_upgrade: None,
        },
        http1_on_h2_endpoint: http1,
        connect,
        push: None,
        decoder,
        request_checks,
        single_value_fields: single.unwrap_or_default(),
    };
    persona.validate()?;
    Ok(Compiled {
        persona,
        provenance: c.provenance,
    })
}

/// The persona file: a note on where it comes from, then the persona as YAML.
pub fn persona_yaml(persona: &H2Persona) -> Result<String, String> {
    let body = serde_yaml_ng::to_string(persona).map_err(|e| e.to_string())?;
    Ok(format!(
        "# Compiled by `h2observe compile` from observation.json; see provenance.json and\n# check.json beside this file. Do not edit by hand.\n{body}"
    ))
}
