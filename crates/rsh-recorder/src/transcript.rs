//! What a recorded byte stream looks like once captured: ordered chunks with timestamps,
//! half-closes, recording gaps and the way the stream ended.
//!
//! A [`Transcript`] is produced by [`crate::RecordingIo`] and consumed by the PCAPNG
//! synthesiser ([`crate::synth`]). Callers may also build one by hand (tests, replays).

use std::fmt;
use std::net::SocketAddr;

use bytes::Bytes;
use rsh_base::{ConnInfo, TlsSummary, Transport};
use serde::{Deserialize, Serialize};

use crate::stamp::{Stamp, WallTime};

/// Direction of a chunk, from the decoy's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Peer → decoy (bytes the decoy read).
    Inbound,
    /// Decoy → peer (bytes the decoy wrote).
    Outbound,
}

impl Direction {
    /// The other direction.
    pub const fn reverse(self) -> Self {
        match self {
            Self::Inbound => Self::Outbound,
            Self::Outbound => Self::Inbound,
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Inbound => 0,
            Self::Outbound => 1,
        }
    }
}

/// Which layer of a connection a stream records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// The bytes as they crossed the transport (encrypted, if the connection is TLS).
    Wire,
    /// Clear text inside a TLS (or other) layer; linked to its wire stream by `parent`.
    Plaintext,
}

/// Which side opened the connection (sent the first SYN).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Initiator {
    /// The remote peer connected to the decoy (the usual case).
    #[default]
    Peer,
    /// The decoy (or its twin) connected out, for example to the fake internet.
    Decoy,
}

/// Identifier of a stream within a session, in creation order from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StreamId(pub u32);

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "s{}", self.0)
    }
}

/// What the caller says about a stream when it starts recording it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSpec {
    /// Addresses and identity of the connection. `conn.peer` is the remote side,
    /// `conn.local` the decoy side.
    pub conn: ConnInfo,
    pub layer: Layer,
    /// For a [`Layer::Plaintext`] stream, the wire stream it was decrypted from.
    pub parent: Option<StreamId>,
    pub initiator: Initiator,
    /// Free-form label, for example the protocol name (`smtp`, `tls`).
    pub label: Option<String>,
}

impl StreamSpec {
    /// A wire-layer stream accepted from `conn.peer`.
    pub fn wire(conn: ConnInfo) -> Self {
        Self {
            conn,
            layer: Layer::Wire,
            parent: None,
            initiator: Initiator::Peer,
            label: None,
        }
    }

    /// A clear-text stream decrypted from the wire stream `parent`.
    pub fn plaintext(conn: ConnInfo, parent: StreamId) -> Self {
        Self {
            conn,
            layer: Layer::Plaintext,
            parent: Some(parent),
            initiator: Initiator::Peer,
            label: None,
        }
    }

    /// Sets the label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// How a stream stopped, when it did not stop by an orderly exchange of FINs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationKind {
    /// The peer reset the connection (`ECONNRESET`, `ECONNABORTED`, `EPIPE`).
    PeerReset,
    /// The decoy side aborted the connection (caller marked it, or fail-closed tripped).
    LocalAbort,
    /// A timeout ended the stream (the I/O reported `TimedOut`, or the caller marked it).
    Timeout,
    /// Any other I/O error.
    IoError,
    /// The stream wrapper was dropped without an explicit end (for example task cancellation).
    Dropped,
    /// The session finished while the stream was still open.
    OpenAtFinish,
}

/// One entry of a transcript, in monotonic order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranscriptItem {
    /// Bytes that crossed the stream, exactly as read or written.
    Data {
        dir: Direction,
        at: Stamp,
        data: Bytes,
    },
    /// A half-close: the peer's end-of-stream (`Inbound`) or the decoy's shutdown (`Outbound`).
    Fin { dir: Direction, at: Stamp },
    /// `len` bytes crossed in `dir` but were not recorded (a recording limit was hit).
    Gap { dir: Direction, len: u64 },
    /// Recording of data stopped here because a limit was reached.
    Truncated { at: Stamp, reason: String },
    /// The stream ended abnormally (or was still open when the session finished).
    End {
        at: Stamp,
        kind: TerminationKind,
        detail: Option<String>,
    },
}

impl TranscriptItem {
    /// Monotonic time of the item, if it has one (gaps do not).
    pub fn mono(&self) -> Option<std::time::Duration> {
        match self {
            Self::Data { at, .. }
            | Self::Fin { at, .. }
            | Self::Truncated { at, .. }
            | Self::End { at, .. } => Some(at.mono),
            Self::Gap { .. } => None,
        }
    }
}

/// Byte counts per direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirBytes {
    pub inbound: u64,
    pub outbound: u64,
}

impl DirBytes {
    pub(crate) fn add(&mut self, dir: Direction, n: u64) {
        match dir {
            Direction::Inbound => self.inbound = self.inbound.saturating_add(n),
            Direction::Outbound => self.outbound = self.outbound.saturating_add(n),
        }
    }

    /// Total of both directions.
    pub fn total(&self) -> u64 {
        self.inbound.saturating_add(self.outbound)
    }
}

/// Summary of how a stream ended, for the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamEnd {
    /// Both sides half-closed (peer end-of-stream and decoy shutdown).
    Clean,
    /// The peer closed; the decoy then dropped the stream without shutting it down.
    PeerClosed,
    /// The decoy shut down; the peer's end-of-stream was never read.
    LocalClosed,
    PeerReset,
    LocalAbort,
    Timeout,
    Error,
    /// Dropped with no half-close and no error.
    Dropped,
    /// Still open when the session finished.
    OpenAtFinish,
}

/// Everything recorded on one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub id: StreamId,
    pub spec: StreamSpec,
    /// When the recording started (taken as the connection's establishment).
    pub opened: Stamp,
    pub items: Vec<TranscriptItem>,
    /// Bytes that crossed the stream, recorded or not.
    pub bytes_seen: DirBytes,
    /// Bytes kept in the transcript.
    pub bytes_recorded: DirBytes,
    /// TLS parameters, when the caller reported them.
    pub tls: Option<TlsSummary>,
}

impl Transcript {
    /// A new, empty transcript (useful to build one by hand).
    pub fn new(id: StreamId, spec: StreamSpec, opened: Stamp) -> Self {
        Self {
            id,
            spec,
            opened,
            items: Vec::new(),
            bytes_seen: DirBytes::default(),
            bytes_recorded: DirBytes::default(),
            tls: None,
        }
    }

    /// Appends a data chunk and updates the counters.
    pub fn push_data(&mut self, dir: Direction, at: Stamp, data: Bytes) {
        let n = data.len() as u64;
        self.bytes_seen.add(dir, n);
        self.bytes_recorded.add(dir, n);
        self.items.push(TranscriptItem::Data { dir, at, data });
    }

    /// The recorded bytes of one direction, concatenated.
    pub fn recorded_bytes(&self, dir: Direction) -> Vec<u8> {
        let mut out = Vec::new();
        for item in &self.items {
            if let TranscriptItem::Data { dir: d, data, .. } = item
                && *d == dir
            {
                out.extend_from_slice(data);
            }
        }
        out
    }

    /// Whether recording stopped early.
    pub fn truncated(&self) -> bool {
        self.items
            .iter()
            .any(|i| matches!(i, TranscriptItem::Truncated { .. }))
    }

    /// Whether `dir` sent a FIN.
    pub fn fin(&self, dir: Direction) -> Option<Stamp> {
        self.items.iter().find_map(|i| match i {
            TranscriptItem::Fin { dir: d, at } if *d == dir => Some(*at),
            _ => None,
        })
    }

    /// The terminal item, if any.
    pub fn termination(&self) -> Option<(Stamp, TerminationKind, Option<&str>)> {
        self.items.iter().find_map(|i| match i {
            TranscriptItem::End { at, kind, detail } => Some((*at, *kind, detail.as_deref())),
            _ => None,
        })
    }

    /// How the stream ended.
    pub fn end(&self) -> StreamEnd {
        let peer_fin = self.fin(Direction::Inbound).is_some();
        let local_fin = self.fin(Direction::Outbound).is_some();
        let term = self.termination().map(|(_, k, _)| k);
        match term {
            Some(TerminationKind::PeerReset) => return StreamEnd::PeerReset,
            Some(TerminationKind::LocalAbort) => return StreamEnd::LocalAbort,
            Some(TerminationKind::Timeout) => return StreamEnd::Timeout,
            Some(TerminationKind::IoError) => return StreamEnd::Error,
            _ => {}
        }
        match (peer_fin, local_fin) {
            (true, true) => StreamEnd::Clean,
            (true, false) => StreamEnd::PeerClosed,
            (false, true) => StreamEnd::LocalClosed,
            (false, false) => match term {
                Some(TerminationKind::OpenAtFinish) => StreamEnd::OpenAtFinish,
                _ => StreamEnd::Dropped,
            },
        }
    }

    /// Wall-clock time of the last item that has one.
    pub fn last_wall(&self) -> WallTime {
        let mut last = self.opened.wall;
        for item in &self.items {
            let at = match item {
                TranscriptItem::Data { at, .. }
                | TranscriptItem::Fin { at, .. }
                | TranscriptItem::Truncated { at, .. }
                | TranscriptItem::End { at, .. } => at.wall,
                TranscriptItem::Gap { .. } => continue,
            };
            if at > last {
                last = at;
            }
        }
        last
    }

    /// Transport of the stream (always TCP for transcripts produced by `RecordingIo`).
    pub fn transport(&self) -> Transport {
        self.spec.conn.transport
    }
}

/// Facts about one recorded stream, as listed in the session manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRecord {
    pub id: StreamId,
    pub layer: Layer,
    pub parent: Option<StreamId>,
    pub initiator: Initiator,
    pub label: Option<String>,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub transport: Transport,
    pub tls: Option<TlsSummary>,
    pub opened_at: WallTime,
    pub last_activity_at: WallTime,
    pub end: StreamEnd,
    pub end_detail: Option<String>,
    pub bytes_seen: DirBytes,
    pub bytes_recorded: DirBytes,
    pub truncated: bool,
}

impl StreamRecord {
    /// Summarises a transcript.
    pub fn from_transcript(t: &Transcript) -> Self {
        Self {
            id: t.id,
            layer: t.spec.layer,
            parent: t.spec.parent,
            initiator: t.spec.initiator,
            label: t.spec.label.clone(),
            peer: t.spec.conn.peer,
            local: t.spec.conn.local,
            transport: t.spec.conn.transport,
            tls: t.tls.clone().or_else(|| t.spec.conn.tls.clone()),
            opened_at: t.opened.wall,
            last_activity_at: t.last_wall(),
            end: t.end(),
            end_detail: t.termination().and_then(|(_, _, d)| d.map(str::to_owned)),
            bytes_seen: t.bytes_seen,
            bytes_recorded: t.bytes_recorded,
            truncated: t.truncated(),
        }
    }
}
