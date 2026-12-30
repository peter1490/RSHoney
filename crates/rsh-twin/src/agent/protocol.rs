//! The wire protocol between [`AgentDriver`](crate::driver::agent::AgentDriver) and the twin
//! agent.
//!
//! One Unix stream connection carries one request and its reply; [`Request::Watch`] is
//! answered when the twin ends. A frame is a length (`u32`, big endian) and that many bytes of
//! JSON: `{"v":1,"request":…}` one way, `{"v":1,"reply":…}` the other. Frames are bounded by
//! the reader ([`DEFAULT_MAX_FRAME`]), and a request with an unknown field or another version
//! is refused.
//!
//! The client keeps its side of the connection open until the reply: the agent reads the end of
//! the stream as "nobody waits for this any more".

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::driver::{DriverCapabilities, ServiceEndpoint, TwinHealth, TwinNetworkIdentity};
use crate::error::TwinError;
use crate::id::{TwinId, TwinKind};
use crate::spec::TwinSpec;

/// Version of the protocol.
pub const VERSION: u32 = 1;
/// Largest frame accepted unless configured otherwise.
pub const DEFAULT_MAX_FRAME: usize = 256 * 1024;
/// Smallest and largest configurable frame limits.
pub const FRAME_LIMITS: std::ops::RangeInclusive<usize> = 4096..=16 * 1024 * 1024;

/// What a caller asks. Mirrors [`TwinDriver`](crate::TwinDriver), plus [`Describe`](Self::Describe).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// The driver, what it does for each kind, and the slots' addresses.
    Describe,
    /// Create a twin. The spec must equal the one the agent has for its kind; its limits may be lower.
    Prepare {
        id: TwinId,
        spec: Box<TwinSpec>,
        /// The [`Description::instance`] the caller counts on: another is refused
        /// ([`ErrorKind::Restarted`]).
        instance: String,
    },
    Start {
        id: TwinId,
    },
    Health {
        id: TwinId,
    },
    Endpoints {
        id: TwinId,
    },
    Pause {
        id: TwinId,
    },
    Resume {
        id: TwinId,
    },
    Destroy {
        id: TwinId,
    },
    /// Destroy everything the agent's driver holds.
    Sweep,
    OwnedTwins,
    SweepUnattributed,
    /// Answered when the twin ends by itself or is destroyed.
    Watch {
        id: TwinId,
    },
    NetworkIdentity {
        id: TwinId,
    },
}

impl Request {
    /// The operation's name, for logs.
    pub fn op(&self) -> &'static str {
        match self {
            Self::Describe => "describe",
            Self::Prepare { .. } => "prepare",
            Self::Start { .. } => "start",
            Self::Health { .. } => "health",
            Self::Endpoints { .. } => "endpoints",
            Self::Pause { .. } => "pause",
            Self::Resume { .. } => "resume",
            Self::Destroy { .. } => "destroy",
            Self::Sweep => "sweep",
            Self::OwnedTwins => "owned_twins",
            Self::SweepUnattributed => "sweep_unattributed",
            Self::Watch { .. } => "watch",
            Self::NetworkIdentity { .. } => "network_identity",
        }
    }

    /// The twin the request is about.
    pub fn twin(&self) -> Option<&TwinId> {
        match self {
            Self::Prepare { id, .. }
            | Self::Start { id }
            | Self::Health { id }
            | Self::Endpoints { id }
            | Self::Pause { id }
            | Self::Resume { id }
            | Self::Destroy { id }
            | Self::Watch { id }
            | Self::NetworkIdentity { id } => Some(id),
            Self::Describe | Self::Sweep | Self::OwnedTwins | Self::SweepUnattributed => None,
        }
    }
}

/// What the agent answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Done,
    Description(Description),
    Health(TwinHealth),
    Endpoints(Vec<ServiceEndpoint>),
    Count(u64),
    Twins(Option<Vec<TwinId>>),
    /// The twin ended, with the reason ([`Request::Watch`]).
    Ended(String),
    Identity(Option<TwinNetworkIdentity>),
    Error(WireError),
}

/// What an agent is and offers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    /// Drawn at random when the agent starts, and again when it destroys its twins on its
    /// own: a twin of another instance is gone, and its slot may be given again.
    pub instance: String,
    /// The driver behind the agent (`firecracker`).
    pub driver: String,
    /// What it does for each kind it runs.
    pub kinds: Vec<KindDescription>,
    /// The address of each network slot, as the twins' traffic leaves with it. Empty when the
    /// driver has none.
    pub slots: Vec<IpAddr>,
    /// Without a request for this long the agent destroys every twin.
    pub abandon_after_ms: u64,
}

/// What the driver does for one kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindDescription {
    pub kind: TwinKind,
    pub capabilities: DriverCapabilities,
}

/// Which [`TwinError`] a failure was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Config,
    UnknownKind,
    UnknownTwin,
    UnknownService,
    Unsupported,
    Driver,
    Timeout,
    Io,
    NoCapacity,
    /// The agent is too busy, or stopping: the same request may work later.
    Busy,
    /// The `prepare` counted on another [`Description::instance`].
    Restarted,
    /// A frame or request the agent does not understand.
    Protocol,
}

/// A failure, without what the farm need not know (the agent's log has the whole text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    pub kind: ErrorKind,
    pub detail: String,
    /// For [`ErrorKind::Timeout`]: the bound that was reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_ms: Option<u64>,
}

/// Longest detail of a [`WireError`].
const MAX_DETAIL: usize = 512;

impl WireError {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: without_paths(&detail.into()),
            after_ms: None,
        }
    }

    /// What the caller is told of `e`.
    pub fn from_twin(e: &TwinError) -> Self {
        let (kind, detail) = match e {
            TwinError::Config(d) => (ErrorKind::Config, d.clone()),
            TwinError::UnknownKind(k) => (ErrorKind::UnknownKind, k.clone()),
            TwinError::UnknownTwin(t) => (ErrorKind::UnknownTwin, t.clone()),
            TwinError::UnknownService { .. } => (ErrorKind::UnknownService, e.to_string()),
            TwinError::Unsupported { what, .. } => (ErrorKind::Unsupported, what.clone()),
            TwinError::Driver { detail, .. } => (ErrorKind::Driver, detail.clone()),
            TwinError::NoCapacity { reason, .. } => (ErrorKind::NoCapacity, reason.clone()),
            TwinError::Timeout { .. } => (ErrorKind::Timeout, e.to_string()),
            TwinError::Io(_) => (ErrorKind::Io, e.to_string()),
            TwinError::Frozen(_)
            | TwinError::NotReady(_)
            | TwinError::NotQualified { .. }
            | TwinError::SessionRevoked(_) => (ErrorKind::Driver, e.to_string()),
        };
        let mut wire = Self::new(kind, detail);
        if let TwinError::Timeout { after, .. } = e {
            wire.after_ms = Some(u64::try_from(after.as_millis()).unwrap_or(u64::MAX));
        }
        wire
    }

    /// The [`TwinError`] on the caller's side, for the operation `op` of driver `driver`.
    pub fn into_twin(self, driver: &'static str, op: &'static str) -> TwinError {
        match self.kind {
            ErrorKind::Config => TwinError::Config(self.detail),
            ErrorKind::UnknownKind => TwinError::UnknownKind(self.detail),
            ErrorKind::UnknownTwin => TwinError::UnknownTwin(self.detail),
            ErrorKind::Unsupported => TwinError::Unsupported {
                driver,
                what: self.detail,
            },
            ErrorKind::NoCapacity => TwinError::NoCapacity {
                kind: String::new(),
                reason: self.detail,
            },
            ErrorKind::Timeout => TwinError::Timeout {
                op,
                after: Duration::from_millis(self.after_ms.unwrap_or(0)),
            },
            ErrorKind::Busy => TwinError::driver(driver, op, format!("busy: {}", self.detail)),
            ErrorKind::UnknownService
            | ErrorKind::Driver
            | ErrorKind::Io
            | ErrorKind::Protocol
            | ErrorKind::Restarted => TwinError::driver(driver, op, self.detail),
        }
    }
}

/// Removes host paths from a message and bounds it: the farm does not need them.
pub(crate) fn without_paths(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    let mut before: Option<char> = None;
    while let Some(c) = chars.next() {
        if out.len() >= MAX_DETAIL {
            break;
        }
        let starts_a_path = c == '/'
            && before
                .is_none_or(|b| b.is_whitespace() || matches!(b, '"' | '\'' | '(' | '=' | ':'))
            && chars
                .peek()
                .is_some_and(|n| n.is_ascii_alphanumeric() || matches!(n, '.' | '_' | '-'));
        if starts_a_path {
            while chars
                .next_if(|n| n.is_ascii_alphanumeric() || matches!(n, '.' | '_' | '-' | '/'))
                .is_some()
            {}
            out.push_str("<path>");
            before = Some('>');
            continue;
        }
        out.push(c);
        before = Some(c);
    }
    out
}

#[derive(Serialize)]
struct RequestOut<'a> {
    v: u32,
    request: &'a Request,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIn {
    #[serde(rename = "v")]
    _v: u32,
    request: Request,
}

#[derive(Serialize)]
struct ReplyOut<'a> {
    v: u32,
    reply: &'a Reply,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyIn {
    #[serde(rename = "v")]
    _v: u32,
    reply: Reply,
}

#[derive(Deserialize)]
struct Version {
    v: u32,
}

fn version_of(body: &[u8]) -> Result<(), String> {
    let v: Version = serde_json::from_slice(body).map_err(|e| format!("malformed frame: {e}"))?;
    if v.v == VERSION {
        Ok(())
    } else {
        Err(format!(
            "protocol version {} is not supported (this is {VERSION})",
            v.v
        ))
    }
}

/// The body of a request frame.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&RequestOut {
        v: VERSION,
        request,
    })
    .map_err(|e| format!("encoding the request: {e}"))
}

/// Reads a request out of a frame's body.
pub fn decode_request(body: &[u8]) -> Result<Request, String> {
    version_of(body)?;
    serde_json::from_slice::<RequestIn>(body)
        .map(|r| r.request)
        .map_err(|e| format!("malformed request: {e}"))
}

/// The body of a reply frame.
pub fn encode_reply(reply: &Reply) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&ReplyOut { v: VERSION, reply })
        .map_err(|e| format!("encoding the reply: {e}"))
}

/// Reads a reply out of a frame's body.
pub fn decode_reply(body: &[u8]) -> Result<Reply, String> {
    version_of(body)?;
    serde_json::from_slice::<ReplyIn>(body)
        .map(|r| r.reply)
        .map_err(|e| format!("malformed reply: {e}"))
}

/// Why a frame could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("the connection was closed")]
    Closed,
    #[error("the frame was cut short")]
    Truncated,
    #[error("a frame of {0} bytes is over the limit")]
    TooLarge(u32),
    #[error("an empty frame")]
    Empty,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads one frame's body of at most `max` bytes. Memory grows with what arrives, not with
/// what the length claims.
pub async fn read_frame<R>(io: &mut R, max: usize) -> Result<Vec<u8>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut length = [0u8; 4];
    let mut got = 0usize;
    while got < length.len() {
        let n = io.read(length.get_mut(got..).unwrap_or(&mut [])).await?;
        if n == 0 {
            return Err(if got == 0 {
                FrameError::Closed
            } else {
                FrameError::Truncated
            });
        }
        got = got.saturating_add(n);
    }
    let length = u32::from_be_bytes(length);
    let wanted = usize::try_from(length).map_err(|_| FrameError::TooLarge(length))?;
    if wanted == 0 {
        return Err(FrameError::Empty);
    }
    if wanted > max {
        return Err(FrameError::TooLarge(length));
    }
    let mut body = Vec::new();
    let read = io.take(u64::from(length)).read_to_end(&mut body).await?;
    if read < wanted {
        return Err(FrameError::Truncated);
    }
    Ok(body)
}

/// Writes one frame.
pub async fn write_frame<W>(io: &mut W, body: &[u8], max: usize) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let length = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(u32::MAX))?;
    if body.len() > max {
        return Err(FrameError::TooLarge(length));
    }
    let mut frame = Vec::with_capacity(body.len().saturating_add(4));
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(body);
    io.write_all(&frame).await?;
    io.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_paths_are_taken_out_of_messages() {
        for (from, to) in [
            (
                "/var/lib/rsh-twin/disk.img: No such file or directory (os error 2)",
                "<path>: No such file or directory (os error 2)",
            ),
            (
                "the slot's namespace /run/netns/rshtw0 does not exist",
                "the slot's namespace <path> does not exist",
            ),
            (
                "copy '/a/b' to \"/c\" (/d)",
                "copy '<path>' to \"<path>\" (<path>)",
            ),
            (
                "jail=/srv/jail i/o error at 10.99.0.0/16",
                "jail=<path> i/o error at 10.99.0.0/16",
            ),
            ("a / b", "a / b"),
        ] {
            assert_eq!(without_paths(from), to, "{from}");
        }
        let long = format!("x {}", "y".repeat(10_000));
        assert!(without_paths(&long).len() <= MAX_DETAIL);
        assert!(!without_paths("é/é").contains("<path>"));
    }

    #[test]
    fn requests_are_strict() {
        let id = "twn0123456789abcdef";
        let body = encode_request(&Request::Destroy {
            id: TwinId::parse(id).expect("id"),
        })
        .expect("encode");
        assert_eq!(
            String::from_utf8_lossy(&body),
            format!(r#"{{"v":1,"request":{{"destroy":{{"id":"{id}"}}}}}}"#)
        );
        assert_eq!(decode_request(&body).expect("decode").op(), "destroy");
        assert_eq!(
            decode_request(br#"{"v":1,"request":"sweep"}"#).expect("unit"),
            Request::Sweep
        );
        for bad in [
            r#"{"v":2,"request":"sweep"}"#,
            r#"{"request":"sweep"}"#,
            r#"{"v":1,"request":"reboot_host"}"#,
            r#"{"v":1,"request":"sweep","also":1}"#,
            r#"{"v":1,"request":{"destroy":{"id":"../../etc"}}}"#,
            r#"{"v":1,"request":{"destroy":{"id":"twn0123456789abcdef","extra":1}}}"#,
            r#"{"v":1,"request":{"destroy":{}}}"#,
            "",
            "null",
            "[]",
        ] {
            assert!(decode_request(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn errors_keep_their_kind() {
        let timeout = WireError::from_twin(&TwinError::Timeout {
            op: "prepare",
            after: Duration::from_secs(3),
        })
        .into_twin("firecracker", "prepare");
        assert!(
            matches!(&timeout, TwinError::Timeout { op: "prepare", after } if after.as_secs() == 3),
            "{timeout}"
        );
        for (e, kind) in [
            (TwinError::Config("x".into()), ErrorKind::Config),
            (TwinError::UnknownKind("k".into()), ErrorKind::UnknownKind),
            (TwinError::UnknownTwin("t".into()), ErrorKind::UnknownTwin),
            (
                TwinError::driver("firecracker", "prepare", "/a/b: no"),
                ErrorKind::Driver,
            ),
            (
                TwinError::Unsupported {
                    driver: "firecracker",
                    what: "docker descriptors".into(),
                },
                ErrorKind::Unsupported,
            ),
        ] {
            let wire = WireError::from_twin(&e);
            assert_eq!(wire.kind, kind);
            assert!(!wire.detail.contains("/a/b"), "{}", wire.detail);
            let back = wire.into_twin("firecracker", "prepare");
            assert_eq!(
                std::mem::discriminant(&back),
                std::mem::discriminant(&e),
                "{e} -> {back}"
            );
        }
    }

    #[tokio::test]
    async fn frames_are_bounded_and_whole() {
        let mut out = Vec::new();
        write_frame(&mut out, b"{}", 16).await.expect("write");
        assert_eq!(out, b"\0\0\0\x02{}");
        assert_eq!(read_frame(&mut &out[..], 16).await.expect("read"), b"{}");
        assert!(matches!(
            write_frame(&mut Vec::new(), &[0; 17], 16).await,
            Err(FrameError::TooLarge(17))
        ));
        for (bytes, why) in [
            (&b""[..], "closed"),
            (&b"\0\0"[..], "cut short"),
            (&b"\0\0\0\x05ab"[..], "cut short"),
            (&b"\0\0\0\0"[..], "empty"),
            (&b"\xff\xff\xff\xff"[..], "over the limit"),
        ] {
            let e = read_frame(&mut &bytes[..], 16).await.expect_err(why);
            assert!(e.to_string().contains(why), "{why}: {e}");
        }
    }
}
