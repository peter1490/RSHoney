//! Client conversations for parity checks against a reference directory server, and what
//! the client observed in each.
//!
//! A scenario is one connection: requests written as data (encoded with the crate's own
//! minimal encoder, so the reference and the engine receive the same bytes), raw bytes,
//! reads, an in-band TLS upgrade, pauses and a client close. Running it records, for every
//! read, the frames received (hex, one per BER element), how the read ended and how long the
//! first byte took. The same runner drives a TCP target and the engine in memory
//! (`examples/lab_scenarios.rs`, subcommands `run` and `engine`; the engine side is
//! `tests/parity/engine.rs`).
//!
//! Values that depend on an earlier answer (a paged-results cookie) are taken from what the
//! client received, never written into the scenario.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use rsh_proto_ldap::ber::{self, DecodeCtx, DecodeLimits, Tolerance};
use rsh_proto_ldap::msg::{
    AddRequest, BindAuth, BindRequest, Change, CompareRequest, Control, ModifyDnRequest,
    ModifyRequest, PartialAttribute, SearchRequest, decode_message, encode_minimal,
};
use rsh_proto_ldap::{Filter, LdapMessage, Octets, ProtocolOp};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The scenario file.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFile {
    pub scenarios: Vec<Scenario>,
}

/// One connection.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    #[serde(default)]
    pub description: String,
    /// `ldap` (plain, StartTLS possible) or `ldaps` (TLS from the first byte).
    #[serde(default = "default_service")]
    pub service: String,
    /// Run only by the live runner (needs real time, e.g. timeouts).
    #[serde(default)]
    pub slow: bool,
    pub steps: Vec<Step>,
}

fn default_service() -> String {
    "ldap".into()
}

/// One step.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// An LDAP request, encoded minimally.
    Send(Req),
    /// Raw bytes (hex; spaces ignored).
    SendHex(String),
    /// `count` copies of the bytes `hex` (oversized input).
    SendRepeat { hex: String, count: usize },
    /// Read responses.
    Recv(Recv),
    /// In-band TLS client handshake.
    Starttls {},
    /// Wait.
    SleepMs(u64),
    /// Half-close, then read until the server closes.
    Close {
        #[serde(default = "default_close_ms")]
        timeout_ms: u64,
    },
}

fn default_close_ms() -> u64 {
    3000
}

/// How a read ends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Until {
    /// The final response to message `id` (default: the last request sent).
    #[default]
    Done,
    /// No byte for `idle_ms` (from the start of the step, or since the last byte).
    Idle,
    /// The server closes.
    Close,
}

/// A read.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recv {
    #[serde(default)]
    pub until: Until,
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default = "default_idle")]
    pub idle_ms: u64,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

fn default_idle() -> u64 {
    400
}

fn default_timeout() -> u64 {
    5000
}

/// A request control.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ctl {
    pub oid: String,
    #[serde(default)]
    pub critical: Option<bool>,
    #[serde(default)]
    pub value_hex: Option<String>,
    /// Simple paged results value: size and the cookie of the last paged answer
    /// (`cookie: last`) or none.
    #[serde(default)]
    pub paged: Option<Paged>,
    /// Server-side sort keys.
    #[serde(default)]
    pub sort: Option<Vec<SortKey>>,
}

/// One server-side sort key.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SortKey {
    pub attr: String,
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub reverse: bool,
}

/// Paged-results request value.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Paged {
    pub size: i64,
    /// `last`: the cookie from the last paged response received; `hex:<bytes>`; empty.
    #[serde(default)]
    pub cookie: String,
}

/// A request (`deny_unknown_fields` does not combine with `flatten`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Req {
    pub id: i64,
    #[serde(flatten)]
    pub op: ReqOp,
    #[serde(default)]
    pub controls: Vec<Ctl>,
}

/// One modification.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mod {
    /// add, delete, replace, increment.
    pub op: String,
    pub attr: String,
    #[serde(default)]
    pub values: Vec<String>,
}

/// A request operation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ReqOp {
    Bind {
        #[serde(default)]
        name: String,
        #[serde(default)]
        password: String,
        #[serde(default = "v3")]
        version: i64,
    },
    Sasl {
        #[serde(default)]
        name: String,
        mech: String,
        #[serde(default)]
        creds: Option<String>,
        #[serde(default)]
        creds_hex: Option<String>,
    },
    Search {
        base: String,
        #[serde(default)]
        scope: i64,
        #[serde(default)]
        deref: i64,
        #[serde(default)]
        size: i64,
        #[serde(default)]
        time: i64,
        #[serde(default)]
        types_only: bool,
        #[serde(default = "any_filter")]
        filter: String,
        #[serde(default)]
        attrs: Vec<String>,
    },
    Compare {
        dn: String,
        attr: String,
        value: String,
    },
    Modify {
        dn: String,
        changes: Vec<Mod>,
    },
    Add {
        dn: String,
        attrs: IndexMap<String, Vec<String>>,
    },
    Delete {
        dn: String,
    },
    ModDn {
        dn: String,
        new_rdn: String,
        #[serde(default)]
        delete_old: bool,
        #[serde(default)]
        new_superior: Option<String>,
    },
    Extended {
        oid: String,
        #[serde(default)]
        value_hex: Option<String>,
    },
    /// Password modify (RFC 3062) with the fields given.
    Passmod {
        #[serde(default)]
        user: Option<String>,
        #[serde(default)]
        old: Option<String>,
        #[serde(default)]
        new: Option<String>,
    },
    Abandon {
        target: i64,
    },
    Unbind,
}

fn v3() -> i64 {
    3
}

fn any_filter() -> String {
    "(objectClass=*)".into()
}

pub fn unhex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    hex::decode(clean).unwrap_or_else(|e| panic!("bad hex {s:?}: {e}"))
}

fn paged_value(size: i64, cookie: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    ber::push_tlv(
        &mut c,
        ber::Tag::INTEGER,
        &ber::int_content(size),
        ber::LengthForm::Minimal,
    );
    ber::push_tlv(
        &mut c,
        ber::Tag::OCTET_STRING,
        cookie,
        ber::LengthForm::Minimal,
    );
    ber::tlv(ber::Tag::SEQUENCE, &c, ber::LengthForm::Minimal)
}

/// Encodes a request; `cookie` is the last paged cookie received.
pub fn encode_req(r: &Req, cookie: &[u8]) -> Vec<u8> {
    let s = |x: &str| Octets::from(x);
    let op = match &r.op {
        ReqOp::Bind {
            name,
            password,
            version,
        } => ProtocolOp::BindRequest(BindRequest {
            version: *version,
            name: s(name),
            auth: BindAuth::Simple(s(password)),
        }),
        ReqOp::Sasl {
            name,
            mech,
            creds,
            creds_hex,
        } => ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: s(name),
            auth: BindAuth::Sasl {
                mechanism: s(mech),
                credentials: match (creds, creds_hex) {
                    (Some(c), _) => Some(s(c)),
                    (None, Some(h)) => Some(Octets(unhex(h))),
                    (None, None) => None,
                },
            },
        }),
        ReqOp::Search {
            base,
            scope,
            deref,
            size,
            time,
            types_only,
            filter,
            attrs,
        } => ProtocolOp::SearchRequest(SearchRequest {
            base: s(base),
            scope: *scope,
            deref: *deref,
            size_limit: *size,
            time_limit: *time,
            types_only: *types_only,
            filter: Filter::parse_str(filter).unwrap_or_else(|e| panic!("filter {filter}: {e}")),
            attributes: attrs.iter().map(|a| s(a)).collect(),
        }),
        ReqOp::Compare { dn, attr, value } => ProtocolOp::CompareRequest(CompareRequest {
            dn: s(dn),
            ava: rsh_proto_ldap::filter::Ava {
                attribute: s(attr),
                value: s(value),
            },
        }),
        ReqOp::Modify { dn, changes } => ProtocolOp::ModifyRequest(ModifyRequest {
            dn: s(dn),
            changes: changes
                .iter()
                .map(|m| Change {
                    operation: match m.op.as_str() {
                        "add" => 0,
                        "delete" => 1,
                        "replace" => 2,
                        "increment" => 3,
                        other => other.parse().unwrap_or(9),
                    },
                    modification: PartialAttribute {
                        name: s(&m.attr),
                        values: m.values.iter().map(|v| s(v)).collect(),
                    },
                })
                .collect(),
        }),
        ReqOp::Add { dn, attrs } => ProtocolOp::AddRequest(AddRequest {
            dn: s(dn),
            attributes: attrs
                .iter()
                .map(|(k, vs)| PartialAttribute {
                    name: s(k),
                    values: vs.iter().map(|v| s(v)).collect(),
                })
                .collect(),
        }),
        ReqOp::Delete { dn } => ProtocolOp::DelRequest(s(dn)),
        ReqOp::ModDn {
            dn,
            new_rdn,
            delete_old,
            new_superior,
        } => ProtocolOp::ModifyDnRequest(ModifyDnRequest {
            dn: s(dn),
            new_rdn: s(new_rdn),
            delete_old_rdn: *delete_old,
            new_superior: new_superior.as_deref().map(s),
        }),
        ReqOp::Extended { oid, value_hex } => ProtocolOp::ExtendedRequest {
            name: s(oid),
            value: value_hex.as_deref().map(|h| Octets(unhex(h))),
        },
        ReqOp::Passmod { user, old, new } => {
            let mut c = Vec::new();
            for (n, v) in [(0u32, user), (1, old), (2, new)] {
                if let Some(v) = v {
                    ber::push_tlv(
                        &mut c,
                        ber::Tag::ctx(n, false),
                        v.as_bytes(),
                        ber::LengthForm::Minimal,
                    );
                }
            }
            ProtocolOp::ExtendedRequest {
                name: s("1.3.6.1.4.1.4203.1.11.1"),
                value: Some(Octets(ber::tlv(
                    ber::Tag::SEQUENCE,
                    &c,
                    ber::LengthForm::Minimal,
                ))),
            }
        }
        ReqOp::Abandon { target } => ProtocolOp::AbandonRequest(*target),
        ReqOp::Unbind => ProtocolOp::UnbindRequest,
    };
    let controls: Vec<Control> = r
        .controls
        .iter()
        .map(|c| Control {
            oid: s(&c.oid),
            criticality: c.critical,
            value: match (&c.paged, &c.value_hex) {
                _ if c.sort.is_some() => {
                    let mut keys = Vec::new();
                    for k in c.sort.iter().flatten() {
                        let mut one = Vec::new();
                        ber::push_tlv(
                            &mut one,
                            ber::Tag::OCTET_STRING,
                            k.attr.as_bytes(),
                            ber::LengthForm::Minimal,
                        );
                        if let Some(r) = &k.rule {
                            ber::push_tlv(
                                &mut one,
                                ber::Tag::ctx(0, false),
                                r.as_bytes(),
                                ber::LengthForm::Minimal,
                            );
                        }
                        if k.reverse {
                            ber::push_tlv(
                                &mut one,
                                ber::Tag::ctx(1, false),
                                &[0xff],
                                ber::LengthForm::Minimal,
                            );
                        }
                        ber::push_tlv(
                            &mut keys,
                            ber::Tag::SEQUENCE,
                            &one,
                            ber::LengthForm::Minimal,
                        );
                    }
                    Some(Octets(ber::tlv(
                        ber::Tag::SEQUENCE,
                        &keys,
                        ber::LengthForm::Minimal,
                    )))
                }
                (Some(p), _) => {
                    let ck = if p.cookie == "last" {
                        cookie.to_vec()
                    } else if let Some(h) = p.cookie.strip_prefix("hex:") {
                        unhex(h)
                    } else {
                        Vec::new()
                    };
                    Some(Octets(paged_value(p.size, &ck)))
                }
                (None, Some(h)) => Some(Octets(unhex(h))),
                (None, None) => None,
            },
        })
        .collect();
    let mut m = LdapMessage::new(r.id, op);
    if !controls.is_empty() {
        m.controls = Some(controls);
    }
    encode_minimal(&m)
}

/// What one read observed.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Observed {
    /// Index of the step in the scenario.
    pub step: usize,
    /// Complete BER frames, hex.
    pub frames: Vec<String>,
    /// Bytes after the last complete frame, hex (empty when none).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partial: String,
    /// done | idle | eof | reset | timeout | tls-ok | tls-failed.
    pub end: String,
    /// Milliseconds from the start of the step to the first byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<f64>,
}

/// What a whole scenario observed.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Transcript {
    pub observed: Vec<Observed>,
    /// Problems on the client side (connect failure, write error after close).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Transcripts by scenario id.
pub type Transcripts = BTreeMap<String, Transcript>;

/// Parses a scenario file (enums with data are single-key maps, as in the crate's descriptors).
pub fn parse_scenarios(text: &str) -> Result<Vec<Scenario>, String> {
    let f: ScenarioFile = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .map_err(|e| e.to_string())?;
    Ok(f.scenarios)
}

/// A client stream that may be upgraded to TLS in band.
pub trait Upgrade: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upgrade for T {}

pub type BoxStream = Box<dyn Upgrade>;

/// Performs the client side of a TLS handshake over `io`.
pub type TlsClient = dyn Fn(
        BoxStream,
    )
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, String>> + Send>>
    + Send
    + Sync;

fn lenient() -> DecodeCtx {
    DecodeCtx::new(
        DecodeLimits {
            max_message_bytes: 64 * 1024 * 1024,
            ..DecodeLimits::default()
        },
        Tolerance::lenient(),
    )
}

/// Splits `buf` into complete frames; returns them and the rest.
pub fn split_frames(buf: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let ctx = lenient();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        match ber::frame_len(&buf[i..], &ctx) {
            Ok(Some(n)) if n > 0 => {
                out.push(buf[i..i + n].to_vec());
                i += n;
            }
            _ => break,
        }
    }
    (out, buf[i..].to_vec())
}

/// Whether `frame` is the final response to `id`.
fn is_final(frame: &[u8], id: i64) -> bool {
    let limits = DecodeLimits {
        max_message_bytes: 64 * 1024 * 1024,
        ..DecodeLimits::default()
    };
    match decode_message(frame, limits, Tolerance::lenient()) {
        Ok(d) => {
            d.message.message_id == id
                && !matches!(
                    d.message.op,
                    ProtocolOp::SearchResultEntry(_)
                        | ProtocolOp::SearchResultReference(_)
                        | ProtocolOp::IntermediateResponse { .. }
                )
        }
        Err(_) => false,
    }
}

/// Paged-results cookie in a frame's response controls, if any.
fn paged_cookie(frame: &[u8]) -> Option<Vec<u8>> {
    let limits = DecodeLimits {
        max_message_bytes: 64 * 1024 * 1024,
        ..DecodeLimits::default()
    };
    let d = decode_message(frame, limits, Tolerance::lenient()).ok()?;
    let c = d
        .message
        .controls?
        .into_iter()
        .find(|c| String::from_utf8_lossy(&c.oid) == "1.2.840.113556.1.4.319")?;
    let v = c.value?;
    let ctx = lenient();
    let mut r = ber::Reader::new(&v, &ctx);
    let seq = r.expect(ber::Tag::SEQUENCE, "paged").ok()?;
    let mut c = r.child(&seq).ok()?;
    let t = c.expect(ber::Tag::INTEGER, "size").ok()?;
    let _ = c.integer(&t).ok()?;
    let t = c.read().ok()?;
    c.octets(&t).ok()
}

/// Runs `sc` over `io`. `tls` performs in-band upgrades.
pub async fn run(sc: &Scenario, io: BoxStream, tls: &TlsClient) -> Transcript {
    let mut t = Transcript::default();
    let mut io = Some(io);
    let mut buf: Vec<u8> = Vec::new();
    let mut eof = false;
    let mut last_id: i64 = 0;
    let mut cookie: Vec<u8> = Vec::new();
    for (i, step) in sc.steps.iter().enumerate() {
        let Some(stream) = io.as_mut() else { break };
        match step {
            Step::Send(r) => {
                last_id = r.id;
                let bytes = encode_req(r, &cookie);
                if let Err(e) = write_all(stream, &bytes).await {
                    t.notes.push(format!("step {i}: write: {e}"));
                }
            }
            Step::SendHex(h) => {
                if let Err(e) = write_all(stream, &unhex(h)).await {
                    t.notes.push(format!("step {i}: write: {e}"));
                }
            }
            Step::SendRepeat { hex, count } => {
                let one = unhex(hex);
                let mut all = Vec::with_capacity(one.len() * count);
                for _ in 0..*count {
                    all.extend_from_slice(&one);
                }
                if let Err(e) = write_all(stream, &all).await {
                    t.notes.push(format!("step {i}: write: {e}"));
                }
            }
            Step::SleepMs(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
            Step::Recv(r) => {
                let id = r.id.unwrap_or(last_id);
                let obs = read(stream, &mut buf, &mut eof, r, id, i).await;
                for f in &obs.frames {
                    if let Ok(b) = hex::decode(f)
                        && let Some(c) = paged_cookie(&b)
                    {
                        cookie = c;
                    }
                }
                t.observed.push(obs);
            }
            Step::Close { timeout_ms } => {
                let _ = stream.shutdown().await;
                let r = Recv {
                    until: Until::Close,
                    id: None,
                    idle_ms: 0,
                    timeout_ms: *timeout_ms,
                };
                let obs = read(stream, &mut buf, &mut eof, &r, 0, i).await;
                t.observed.push(obs);
            }
            Step::Starttls {} => {
                let Some(s) = io.take() else { break };
                match tls(s).await {
                    Ok(s) => {
                        io = Some(s);
                        t.observed.push(Observed {
                            step: i,
                            end: "tls-ok".into(),
                            ..Observed::default()
                        });
                    }
                    Err(e) => {
                        t.notes.push(format!("step {i}: tls: {e}"));
                        t.observed.push(Observed {
                            step: i,
                            end: "tls-failed".into(),
                            ..Observed::default()
                        });
                        break;
                    }
                }
            }
        }
    }
    t
}

async fn write_all(s: &mut BoxStream, b: &[u8]) -> std::io::Result<()> {
    s.write_all(b).await?;
    s.flush().await
}

async fn read(
    s: &mut BoxStream,
    buf: &mut Vec<u8>,
    eof: &mut bool,
    r: &Recv,
    id: i64,
    step: usize,
) -> Observed {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(r.timeout_ms);
    let mut obs = Observed {
        step,
        ..Observed::default()
    };
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut last_byte = start;
    let mut first: Option<f64> = None;
    // Frames already buffered (a previous read may have read past its end).
    let end: String = 'outer: loop {
        let (fs, rest) = split_frames(buf);
        if !fs.is_empty() {
            *buf = rest;
            for f in fs {
                let fin = r.until == Until::Done && is_final(&f, id);
                frames.push(f);
                if fin {
                    break 'outer "done".into();
                }
            }
        }
        if *eof {
            break "eof".into();
        }
        let now = Instant::now();
        if now >= deadline {
            break "timeout".into();
        }
        let mut wait = deadline - now;
        if r.until == Until::Idle {
            let idle_end = last_byte + Duration::from_millis(r.idle_ms);
            if now >= idle_end {
                break "idle".into();
            }
            wait = wait.min(idle_end - now);
        }
        let mut tmp = vec![0u8; 65536];
        match tokio::time::timeout(wait, s.read(&mut tmp)).await {
            Err(_) => continue,
            Ok(Ok(0)) => *eof = true,
            Ok(Ok(n)) => {
                if first.is_none() {
                    first = Some(start.elapsed().as_secs_f64() * 1000.0);
                }
                last_byte = Instant::now();
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => {
                *eof = true;
                let reset = e.kind() == std::io::ErrorKind::ConnectionReset;
                let (fs, rest) = split_frames(buf);
                frames.extend(fs);
                *buf = rest;
                break if reset {
                    "reset".into()
                } else {
                    format!("error: {}", e.kind())
                };
            }
        }
    };
    if end == "eof" || end == "reset" || end.starts_with("error") {
        let (fs, rest) = split_frames(buf);
        frames.extend(fs);
        obs.partial = hex::encode(&rest);
        buf.clear();
    }
    obs.frames = frames.iter().map(hex::encode).collect();
    obs.end = end;
    obs.first_byte_ms = first;
    obs
}

/// One difference between two transcripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    pub scenario: String,
    pub detail: String,
}

/// Compares what the client observed (frames, partial bytes, how reads ended), ignoring
/// timings.
pub fn compare(id: &str, reference: &Transcript, candidate: &Transcript) -> Vec<Difference> {
    let mut out = Vec::new();
    let d = |detail: String| Difference {
        scenario: id.to_owned(),
        detail,
    };
    if reference.observed.len() != candidate.observed.len() {
        out.push(d(format!(
            "{} reads on the reference, {} on the candidate",
            reference.observed.len(),
            candidate.observed.len()
        )));
    }
    for (a, b) in reference.observed.iter().zip(&candidate.observed) {
        if a.end != b.end {
            out.push(d(format!(
                "step {}: read ended {} on the reference, {} on the candidate",
                a.step, a.end, b.end
            )));
        }
        if a.partial != b.partial {
            out.push(d(format!(
                "step {}: partial bytes {:?} vs {:?}",
                a.step, a.partial, b.partial
            )));
        }
        let n = a.frames.len().max(b.frames.len());
        for k in 0..n {
            match (a.frames.get(k), b.frames.get(k)) {
                (Some(x), Some(y)) if x == y => {}
                (x, y) => {
                    out.push(d(format!(
                        "step {} frame {k}: reference {} / candidate {}",
                        a.step,
                        x.map(|s| describe(s)).unwrap_or_else(|| "-".into()),
                        y.map(|s| describe(s)).unwrap_or_else(|| "-".into()),
                    )));
                    break;
                }
            }
        }
    }
    out
}

/// A short human-readable form of a frame.
pub fn describe(hexframe: &str) -> String {
    let Ok(b) = hex::decode(hexframe) else {
        return hexframe.to_owned();
    };
    let limits = DecodeLimits {
        max_message_bytes: 64 * 1024 * 1024,
        ..DecodeLimits::default()
    };
    match decode_message(&b, limits, Tolerance::lenient()) {
        Ok(d) => {
            let mut s = format!("{:?}", d.message);
            if s.len() > 600 {
                s.truncate(600);
                s.push('…');
            }
            format!("{s} [{}]", short(hexframe))
        }
        Err(_) => short(hexframe),
    }
}

fn short(h: &str) -> String {
    if h.len() > 160 {
        format!("{}…({} bytes)", &h[..160], h.len() / 2)
    } else {
        h.to_owned()
    }
}
