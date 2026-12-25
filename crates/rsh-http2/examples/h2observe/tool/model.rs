//! What an observation holds: for every probe the client's script (what was written and what
//! was waited for) and the server's events in order. An observation is therefore the captured
//! conversation itself, and can be replayed against another server.

use serde::{Deserialize, Serialize};

/// Name and version written into observations.
pub const TOOL: &str = "rsh-http2 h2observe 1";

/// A full observation of one server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub tool: String,
    /// `:authority` of the requests and the TLS server name.
    pub authority: String,
    pub probes: Vec<ProbeRecord>,
}

/// One probe: a fresh TLS connection, the client's script and what the server did.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeRecord {
    pub id: String,
    pub what: String,
    /// Slow probes wait for server timeouts (tens of seconds).
    #[serde(default, skip_serializing_if = "is_false")]
    pub slow: bool,
    /// Response frames are counted instead of listed (floods).
    #[serde(default, skip_serializing_if = "is_false")]
    pub compact: bool,
    pub script: Vec<Act>,
    pub events: Vec<Event>,
    /// Runs of this probe whose events equal `events`, out of `runs`.
    pub runs: u32,
    pub matching: u32,
    /// The other event sequences seen (none when the server answered the same way each run).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<Vec<Event>>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One client action.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "act", rename_all = "snake_case")]
pub enum Act {
    /// Writes these bytes as one TLS record.
    Send { label: String, hex: String },
    /// Writes `count` generated frames, `per_record` to a TLS record.
    Flood {
        label: String,
        kind: FloodKind,
        count: u32,
        per_record: u32,
    },
    /// A `GET` of `path` with a validator copied from the response on `from_stream`.
    Conditional {
        label: String,
        stream: u32,
        path: String,
        header: String,
        from_stream: u32,
        from_field: String,
    },
    /// `count` `GET`s of `path`, one at a time on increasing streams from `first_stream`:
    /// each is cancelled with RST_STREAM(CANCEL) once its response HEADERS are in, and
    /// `gap_ms` pass before the next.
    CancelEach {
        label: String,
        path: String,
        first_stream: u32,
        count: u32,
        gap_ms: u64,
    },
    /// A PING every `every_ms` until the server closes or `timeout_ms` pass. The answers are
    /// not recorded (how many come depends on when the close falls).
    Pinged {
        label: String,
        every_ms: u64,
        timeout_ms: u64,
    },
    /// Reads until the condition holds, the connection closes or the time is up.
    Wait { until: Until, timeout_ms: u64 },
    /// Reads nothing for this long, so that what the server writes backs up. In a script
    /// with a stall the client's receive buffer is small, and in a compact one the frames
    /// whose order shows when the server read (HEADERS, PING, RST_STREAM and the last
    /// DATA of a stream) are listed all the same.
    Stall { ms: u64 },
    /// TLS close_notify, then a TCP FIN; the client keeps reading.
    CloseWrite,
}

/// What a [`Act::Wait`] waits for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "until", rename_all = "snake_case")]
pub enum Until {
    /// No record for this long.
    Quiet { ms: u64 },
    /// The server's SETTINGS and an acknowledgement for every SETTINGS sent.
    Acked,
    /// END_STREAM or RST_STREAM on each of these streams.
    Ended { streams: Vec<u32> },
    /// A PING acknowledgement with this payload (hex).
    Pong { opaque: String },
    /// The server closes the connection.
    Closed,
}

/// Generated client frames of a [`Act::Flood`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "flood", rename_all = "snake_case")]
pub enum FloodKind {
    Ping,
    Settings,
    /// PRIORITY frames on idle streams from `first_stream`.
    Priority {
        first_stream: u32,
    },
    /// Connection WINDOW_UPDATE of 1.
    WindowUpdate,
    /// DATA frames of zero length on `stream`.
    EmptyData {
        stream: u32,
    },
    /// Empty CONTINUATION frames on `stream`.
    EmptyContinuation {
        stream: u32,
    },
    /// Unknown frames (type 0xfa) of 8 bytes.
    Unknown,
    /// HEADERS of a GET then RST_STREAM(CANCEL), on increasing streams from `first_stream`.
    RapidReset {
        first_stream: u32,
    },
    /// Complete GET requests on increasing streams from `first_stream`.
    Requests {
        first_stream: u32,
        path: String,
    },
    /// HEADERS without END_STREAM on increasing streams from `first_stream`.
    OpenStreams {
        first_stream: u32,
    },
}

/// One thing the client saw, in order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The client wrote (the label of its [`Act`]).
    Sent {
        label: String,
    },
    Frame(Box<FrameRec>),
    /// Frames of one kind counted (compact probes).
    Count {
        frame: String,
        flags: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        count: u32,
    },
    /// The server ended the connection.
    Closed {
        /// `fin`, `rst` or `error`.
        how: String,
        /// A TLS close_notify came before.
        close_notify: bool,
        /// Whole seconds since the connection was made, for slow probes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_s: Option<u64>,
    },
    /// Still open when the probe ended.
    Open,
    /// The TLS handshake did not give ALPN `h2`, or failed.
    HandshakeFailed {
        detail: String,
    },
}

/// A server frame.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FrameRec {
    /// Index of the TLS application record that carries the frame's first byte.
    pub record: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub flags: u8,
    pub stream: u32,
    pub length: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<(String, u32)>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub increment: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stream: Option<u32>,
    /// GOAWAY debug data (text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug: Option<String>,
    /// PING payload (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque: Option<String>,
    /// Header block (hex) of a HEADERS or PUSH_PROMISE block, on its last frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<FieldRec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_updates: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promised: Option<u32>,
    /// SHA-256 of the DATA payload (without padding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// DATA payload when small (base64), for replays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The reserved bit or a decoding problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Slow probes only: whole seconds from the start of the connection to the arrival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_s: Option<u64>,
}

/// One decoded response field and how it was encoded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FieldRec {
    pub name: String,
    pub value: String,
    /// `indexed`, `incremental_indexing`, `without_indexing`, `never_indexed`.
    pub repr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub huff_name: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub huff_value: bool,
}

/// Runs of one byte at least this long are written as `(hh*count)` in a script.
const RUN: usize = 32;

/// `data` as the hex of a script: runs of one byte are abbreviated.
pub fn pack_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut rest = data;
    while let Some(&b) = rest.first() {
        let n = rest.iter().take_while(|&&x| x == b).count();
        if n >= RUN {
            let _ = write!(out, "({b:02x}*{n})");
        } else {
            for _ in 0..n {
                let _ = write!(out, "{b:02x}");
            }
        }
        rest = rest.get(n..).unwrap_or_default();
    }
    out
}

/// The bytes of a script's hex, with or without abbreviated runs. At most 16 MiB.
pub fn unpack_hex(text: &str) -> Result<Vec<u8>, String> {
    const MAX: usize = 16 << 20;
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (plain, after) = match rest.find('(') {
            Some(at) => (rest.get(..at), rest.get(at + 1..)),
            None => (Some(rest), None),
        };
        out.extend(hex::decode(plain.unwrap_or_default()).map_err(|e| e.to_string())?);
        let Some(after) = after else {
            break;
        };
        let (run, tail) = after.split_once(')').ok_or("unterminated run")?;
        let (byte, count) = run.split_once('*').ok_or("run without a count")?;
        let byte = hex::decode(byte).map_err(|e| e.to_string())?;
        let [byte] = byte[..] else {
            return Err("run of more than one byte".into());
        };
        let count: usize = count.parse().map_err(|_| "run count".to_string())?;
        if count > MAX.saturating_sub(out.len()) {
            return Err("script too long".into());
        }
        out.resize(out.len() + count, byte);
        rest = tail;
    }
    if out.len() > MAX {
        return Err("script too long".into());
    }
    Ok(out)
}

/// Whether `body` is a slice of a generated site file ([`super::probes::site_file`]): at
/// least 256 bytes, each 31 (mod 251) more than the one before.
fn generated(body: &[u8]) -> bool {
    body.len() >= 256
        && body.windows(2).all(|w| match w {
            [a, b] => u32::from(*b) == (u32::from(*a) + 31) % 251,
            _ => true,
        })
}

impl Observation {
    /// Drops the DATA bodies that are slices of the generated site files (their length and
    /// SHA-256 stay, and the content is known) and abbreviates the runs in the scripts.
    pub fn trim(&mut self) {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        for p in &mut self.probes {
            for act in &mut p.script {
                if let Act::Send { hex, .. } = act
                    && let Ok(bytes) = unpack_hex(hex)
                {
                    *hex = pack_hex(&bytes);
                }
            }
            for events in std::iter::once(&mut p.events).chain(p.variants.iter_mut()) {
                for e in events {
                    if let Event::Frame(f) = e
                        && f.body
                            .as_deref()
                            .and_then(|b| engine.decode(b).ok())
                            .is_some_and(|b| generated(&b))
                    {
                        f.body = None;
                    }
                }
            }
        }
    }

    /// The stored form: JSON with one probe on each line.
    pub fn to_json(&self) -> Result<String, String> {
        let mut out = format!(
            "{{\"tool\":{},\"authority\":{},\"probes\":[\n",
            serde_json::to_string(&self.tool).map_err(|e| e.to_string())?,
            serde_json::to_string(&self.authority).map_err(|e| e.to_string())?
        );
        for (i, p) in self.probes.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str(&serde_json::to_string(p).map_err(|e| e.to_string())?);
        }
        out.push_str("\n]}\n");
        Ok(out)
    }
}
