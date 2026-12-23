//! Executes one probe against one target over TCP, TLS or UDP and records every chunk.
//!
//! Timers use tokio time; recorded timestamps and wall-clock times come from [`Env`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::capture::model::{
    BlobRef, ChunkEvent, Dir, Endpoint, ExpansionRecord, ExtractionRecord, Outcome, OutcomeKind,
    Party, ProbeRun, RUN_RECORD_VERSION, RecvEnd, StepRecord, Timing, TlsClientProfile, TlsRecord,
};
use crate::capture::tls::{TapIo, WireLog, client_config, server_name, version_name};
use crate::corpus::{CloseMode, Probe, RecvSpec, Step, TransportKind, Until};
use crate::isolation::{RigStream, Route};
use crate::placeholder::{ExpandCtx, Expansion, Piece, V2Ctx, flatten, region_lengths};
use crate::target::TargetDef;

/// Rig settings that apply to every probe of a capture.
#[derive(Clone, Debug)]
pub struct RigConfig {
    pub connect_timeout_ms: u64,
    /// Hard cap on bytes received over one connection.
    pub max_conn_bytes: usize,
    /// Record raw wire bytes for TLS connections.
    pub record_wire: bool,
    /// Source address to bind.
    pub bind: Option<IpAddr>,
    pub tls: TlsClientProfile,
}

impl Default for RigConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 10_000,
            max_conn_bytes: 64 * 1024 * 1024,
            record_wire: true,
            bind: None,
            tls: TlsClientProfile::default(),
        }
    }
}

/// Identity of a run inside its capture.
#[derive(Clone, Debug)]
pub struct RunIds {
    pub capture_id: String,
    pub seq: u64,
    pub rep: u32,
}

/// A run with its bytes still in memory. Blob references in `run` are empty until stored.
#[derive(Clone, Debug)]
pub struct RawRun {
    pub run: ProbeRun,
    pub tx: Vec<u8>,
    pub rx: Vec<u8>,
    /// DER certificates for each entry of `run.tls`.
    pub certs: Vec<Vec<Vec<u8>>>,
    /// Raw wire bytes and events (TLS connections only).
    pub wire: Option<(Vec<u8>, Vec<u8>, Vec<ChunkEvent>)>,
}

/// What a connection runs over: a socket, or the pipe into a reference without network.
enum Stream {
    Socket(TcpStream),
    Pipe(Box<dyn RigStream>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Socket(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Pipe(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Socket(s) => Pin::new(s).poll_write(cx, data),
            Stream::Pipe(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Socket(s) => Pin::new(s).poll_flush(cx),
            Stream::Pipe(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Socket(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Pipe(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

type TlsStream = tokio_rustls::client::TlsStream<TapIo<Stream>>;

enum Conn {
    Tcp(TapIo<Stream>),
    Tls(Box<TlsStream>),
    Udp(UdpSocket),
    Gone,
}

impl Conn {
    fn tcp(&self) -> Option<&TcpStream> {
        let stream = match self {
            Conn::Tcp(t) => t.get_ref(),
            Conn::Tls(t) => t.get_ref().0.get_ref(),
            _ => return None,
        };
        match stream {
            Stream::Socket(s) => Some(s),
            Stream::Pipe(_) => None,
        }
    }
}

/// A read or write future over whichever connection is open.
impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Conn::Udp(u) => u.poll_recv(cx, buf),
            Conn::Gone => Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "closed"))),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_write(cx, data),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
            Conn::Udp(u) => u.poll_send(cx, data),
            Conn::Gone => Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "closed"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

enum ReadOutcome {
    Data,
    Eof,
    Reset,
    Refused,
    Error(String),
    Deadline,
    Full,
}

struct Exec<'a> {
    env: Arc<dyn Env>,
    cfg: &'a RigConfig,
    origin: Duration,
    conn: Conn,
    udp: bool,
    tx: Vec<u8>,
    rx: Vec<u8>,
    events: Vec<ChunkEvent>,
    consumed: usize,
    /// First server-side end observed: (kind, t_us, detail).
    server_end: Option<(OutcomeKind, u64, Option<String>)>,
    client_end: Option<(OutcomeKind, u64, Option<String>)>,
    steps: Vec<StepRecord>,
    expansions: Vec<ExpansionRecord>,
    tls: Vec<TlsRecord>,
    certs: Vec<Vec<Vec<u8>>>,
    wire: Option<Arc<Mutex<WireLog>>>,
    last_tx_t: Option<u64>,
    connect_t: u64,
    last_recv_end: Option<RecvEnd>,
    named: HashMap<String, String>,
    buf: Vec<u8>,
    /// Variables extracted so far (corpus format 2).
    vars: HashMap<String, Vec<u8>>,
    extractions: Vec<ExtractionRecord>,
    /// Pieces of every format-2 send step expanded so far, by step (region lengths).
    pieces: std::collections::BTreeMap<usize, Vec<Piece>>,
    /// Format-2 send steps expanded ahead of time (to close a region), by step.
    pre: HashMap<usize, (Vec<u8>, Vec<Expansion>)>,
    /// The client has half-closed (`shutdown`).
    half_closed: bool,
}

fn is_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

impl Exec<'_> {
    fn now_us(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.origin);
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
    }

    fn note_server_end(&mut self, kind: OutcomeKind, detail: Option<String>) {
        if self.server_end.is_none() {
            let t = self.now_us();
            self.server_end = Some((kind, t, detail));
        }
    }

    fn server_closed(&self) -> bool {
        self.server_end.is_some() || matches!(self.conn, Conn::Gone)
    }

    async fn read_some(&mut self, deadline: Instant) -> ReadOutcome {
        if self.server_closed() {
            return ReadOutcome::Eof;
        }
        if self.rx.len() >= self.cfg.max_conn_bytes {
            return ReadOutcome::Full;
        }
        if self.buf.len() < 65536 {
            self.buf.resize(65536, 0);
        }
        let room = self
            .cfg
            .max_conn_bytes
            .saturating_sub(self.rx.len())
            .min(self.buf.len());
        let Some(slice) = self.buf.get_mut(..room) else {
            return ReadOutcome::Full;
        };
        let res = tokio::time::timeout_at(deadline, self.conn.read(slice)).await;
        match res {
            Err(_) => ReadOutcome::Deadline,
            Ok(Ok(0)) if !self.udp => {
                self.note_server_end(OutcomeKind::Fin, None);
                ReadOutcome::Eof
            }
            Ok(Ok(n)) => {
                let t = self.now_us();
                let off = u64::try_from(self.rx.len()).unwrap_or(u64::MAX);
                if let Some(data) = self.buf.get(..n) {
                    self.rx.extend_from_slice(data);
                }
                self.events.push(ChunkEvent {
                    t_us: t,
                    dir: Dir::Rx,
                    off,
                    len: u64::try_from(n).unwrap_or(u64::MAX),
                });
                ReadOutcome::Data
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                // TLS peer closed the TCP connection without close_notify.
                self.note_server_end(OutcomeKind::Fin, Some("no TLS close_notify".to_owned()));
                ReadOutcome::Eof
            }
            Ok(Err(e)) if is_reset(&e) => {
                self.note_server_end(OutcomeKind::Rst, None);
                ReadOutcome::Reset
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                self.note_server_end(OutcomeKind::Refused, None);
                ReadOutcome::Refused
            }
            Ok(Err(e)) => {
                self.note_server_end(OutcomeKind::IoError, Some(e.to_string()));
                ReadOutcome::Error(e.to_string())
            }
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let deadline =
            Instant::now() + Duration::from_millis(self.cfg.connect_timeout_ms.max(1000));
        if self.udp {
            let res = tokio::time::timeout_at(deadline, self.conn.write(data)).await;
            return match res {
                Ok(Ok(_)) => {
                    self.record_tx(data);
                    Ok(())
                }
                Ok(Err(e)) => {
                    if e.kind() == io::ErrorKind::ConnectionRefused {
                        self.note_server_end(OutcomeKind::Refused, None);
                    }
                    Err(e.to_string())
                }
                Err(_) => Err("write timeout".into()),
            };
        }
        let mut rest = data;
        while !rest.is_empty() {
            let res = tokio::time::timeout_at(deadline, self.conn.write(rest)).await;
            match res {
                Ok(Ok(0)) => return Err("write returned 0".into()),
                Ok(Ok(n)) => {
                    let (done, more) = rest.split_at(n.min(rest.len()));
                    self.record_tx(done);
                    rest = more;
                }
                Ok(Err(e)) => {
                    if is_reset(&e) {
                        self.note_server_end(OutcomeKind::Rst, Some(format!("on write: {e}")));
                    }
                    return Err(e.to_string());
                }
                Err(_) => return Err("write timeout".into()),
            }
        }
        match tokio::time::timeout_at(deadline, self.conn.flush()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("flush timeout".into()),
        }
    }

    fn record_tx(&mut self, data: &[u8]) {
        let t = self.now_us();
        let off = u64::try_from(self.tx.len()).unwrap_or(u64::MAX);
        self.tx.extend_from_slice(data);
        self.events.push(ChunkEvent {
            t_us: t,
            dir: Dir::Tx,
            off,
            len: u64::try_from(data.len()).unwrap_or(u64::MAX),
        });
        self.last_tx_t = Some(t);
    }

    fn step_record(&self, index: usize, kind: &str, t_start: u64) -> StepRecord {
        StepRecord {
            index,
            kind: kind.to_owned(),
            t_start_us: t_start,
            t_end_us: self.now_us(),
            tx: None,
            rx: None,
            end: None,
            response_us: None,
            error: None,
        }
    }

    async fn send(&mut self, index: usize, data: Vec<u8>) {
        let t0 = self.now_us();
        let start = self.tx.len();
        let res = if matches!(self.conn, Conn::Gone) {
            Err("connection closed".to_owned())
        } else {
            self.write_all(&data).await
        };
        let mut rec = self.step_record(index, "send", t0);
        rec.tx = Some([
            u64::try_from(start).unwrap_or(u64::MAX),
            u64::try_from(self.tx.len()).unwrap_or(u64::MAX),
        ]);
        rec.error = res.err();
        self.steps.push(rec);
    }

    fn check_until(&self, spec: &RecvSpec, start: usize) -> Option<(usize, RecvEnd)> {
        let avail = self.rx.get(start..).unwrap_or(&[]);
        match spec.until {
            Until::Bytes => {
                let n = spec.bytes.unwrap_or(0);
                if avail.len() >= n {
                    return Some((start.saturating_add(n), RecvEnd::Complete));
                }
            }
            Until::Delimiter => {
                if let Some(d) = &spec.delimiter
                    && let Some(pos) = crate::util::find(avail, d)
                {
                    let end = start.saturating_add(pos).saturating_add(d.len());
                    if end - start <= spec.max_bytes {
                        return Some((end, RecvEnd::Complete));
                    }
                }
            }
            Until::Close | Until::Idle => {}
        }
        if avail.len() >= spec.max_bytes {
            return Some((start.saturating_add(spec.max_bytes), RecvEnd::MaxBytes));
        }
        None
    }

    async fn recv(&mut self, index: usize, spec: &RecvSpec) {
        let t0 = self.now_us();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(spec.timeout_ms);
        let idle = Duration::from_millis(spec.idle_ms);
        let start = self.consumed.min(self.rx.len());
        let mut last_byte: Option<Instant> = (self.rx.len() > start).then_some(started);
        let mut error = None;
        let (end_off, end) = loop {
            if let Some(done) = self.check_until(spec, start) {
                break done;
            }
            let idle_mode = spec.until == Until::Idle || (self.udp && spec.until == Until::Close);
            let wake = match last_byte {
                Some(lb) if idle_mode => (lb + idle).min(deadline),
                _ => deadline,
            };
            match self.read_some(wake).await {
                ReadOutcome::Data => last_byte = Some(Instant::now()),
                ReadOutcome::Eof => break (self.rx.len(), RecvEnd::Eof),
                ReadOutcome::Reset => break (self.rx.len(), RecvEnd::Reset),
                ReadOutcome::Refused => break (self.rx.len(), RecvEnd::Refused),
                ReadOutcome::Full => break (self.rx.len(), RecvEnd::MaxBytes),
                ReadOutcome::Error(e) => {
                    error = Some(e);
                    break (self.rx.len(), RecvEnd::Error);
                }
                ReadOutcome::Deadline => {
                    if Instant::now() >= deadline {
                        break (self.rx.len(), RecvEnd::Timeout);
                    }
                    break (self.rx.len(), RecvEnd::Idle);
                }
            }
        };
        let end_off = end_off.min(self.rx.len()).max(start);
        self.consumed = end_off;
        let mut rec = self.step_record(index, "recv", t0);
        rec.rx = Some([
            u64::try_from(start).unwrap_or(u64::MAX),
            u64::try_from(end_off).unwrap_or(u64::MAX),
        ]);
        rec.end = Some(end);
        rec.error = error;
        rec.response_us = self.response_time(start, end_off);
        self.last_recv_end = Some(end);
        self.steps.push(rec);
        for x in &spec.extract {
            let Ok(re) = x.compile() else { continue };
            let data = self.rx.get(start..end_off).unwrap_or(&[]);
            if let Some((pos, value)) = x.apply(&re, data) {
                self.extractions.push(ExtractionRecord {
                    var: x.var.clone(),
                    step: index,
                    off: u64::try_from(start.saturating_add(pos)).unwrap_or(u64::MAX),
                    len: u64::try_from(value.len()).unwrap_or(u64::MAX),
                });
                self.vars.insert(x.var.clone(), value);
            }
        }
    }

    /// Half-closes the sending side; the connection stays readable.
    async fn shutdown(&mut self, index: usize) {
        let t0 = self.now_us();
        let mut rec = self.step_record(index, "shutdown", t0);
        if self.udp || matches!(self.conn, Conn::Gone) {
            rec.error = Some("shutdown needs an open TCP connection".into());
        } else {
            let timeout = Duration::from_millis(self.cfg.connect_timeout_ms.max(1000));
            match tokio::time::timeout(timeout, self.conn.shutdown()).await {
                Ok(Ok(())) => self.half_closed = true,
                Ok(Err(e)) => rec.error = Some(e.to_string()),
                Err(_) => rec.error = Some("shutdown timeout".into()),
            }
        }
        rec.t_end_us = self.now_us();
        self.steps.push(rec);
    }

    /// Sends a send step that was expanded ahead of time, or records why it cannot be sent.
    async fn send_expanded(
        &mut self,
        index: usize,
        expanded: Result<(Vec<u8>, Vec<Expansion>), String>,
    ) {
        match expanded {
            Ok((bytes, exps)) => {
                let base = self.tx.len();
                for e in exps {
                    self.expansions.push(ExpansionRecord {
                        expr: e.expr,
                        value: e.value,
                        step: index,
                        off: u64::try_from(base.saturating_add(e.off)).unwrap_or(u64::MAX),
                        len: u64::try_from(e.len).unwrap_or(u64::MAX),
                    });
                }
                self.send(index, bytes).await;
            }
            Err(e) => {
                let t0 = self.now_us();
                let mut rec = self.step_record(index, "send", t0);
                let at = u64::try_from(self.tx.len()).unwrap_or(u64::MAX);
                rec.tx = Some([at, at]);
                rec.error = Some(e);
                self.steps.push(rec);
            }
        }
    }

    /// Time from the last write before the first byte of `[start, end)` to that byte.
    fn response_time(&self, start: usize, end: usize) -> Option<u64> {
        if end <= start {
            return None;
        }
        let start64 = u64::try_from(start).ok()?;
        let first = self
            .events
            .iter()
            .find(|e| e.dir == Dir::Rx && e.off.saturating_add(e.len) > start64)?;
        let base = self
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx && e.t_us <= first.t_us)
            .map(|e| e.t_us)
            .next_back()
            .unwrap_or(self.connect_t);
        Some(first.t_us.saturating_sub(base))
    }

    async fn sleep(&mut self, index: usize, ms: u64) {
        let t0 = self.now_us();
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            match self.read_some(deadline).await {
                ReadOutcome::Data => {}
                ReadOutcome::Deadline => break,
                _ => {
                    tokio::time::sleep_until(deadline).await;
                    break;
                }
            }
        }
        let rec = self.step_record(index, "sleep_ms", t0);
        self.steps.push(rec);
    }

    async fn starttls(&mut self, index: usize, sni: Option<&str>, default_sni: Option<&str>) {
        let t0 = self.now_us();
        let mut rec = self.step_record(index, "starttls", t0);
        // Evaluated before the connection is taken out (taking it leaves `Conn::Gone`).
        let closed = self.server_closed();
        let conn = std::mem::replace(&mut self.conn, Conn::Gone);
        match conn {
            Conn::Tcp(tap) if !closed => {
                let addr = match tap.get_ref() {
                    Stream::Socket(s) => s.peer_addr().ok().map(|a| a.ip()),
                    Stream::Pipe(_) => None,
                };
                let name = sni.or(default_sni);
                match self.handshake(tap, name, addr, Some(index)).await {
                    Ok(tls) => self.conn = Conn::Tls(Box::new(tls)),
                    Err(e) => {
                        self.note_server_end(OutcomeKind::TlsError, Some(e.clone()));
                        rec.error = Some(e);
                    }
                }
            }
            other => {
                self.conn = other;
                rec.error = Some("starttls needs an open plain TCP connection".into());
            }
        }
        rec.t_end_us = self.now_us();
        self.steps.push(rec);
    }

    async fn handshake(
        &mut self,
        tap: TapIo<Stream>,
        sni: Option<&str>,
        ip: Option<IpAddr>,
        at_step: Option<usize>,
    ) -> Result<TlsStream, String> {
        let config = client_config(&self.cfg.tls).map_err(|e| e.to_string())?;
        let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let sni = self.cfg.tls.sni.as_deref().or(sni);
        let name = server_name(sni, ip);
        let connector = tokio_rustls::TlsConnector::from(config);
        let timeout = Duration::from_millis(self.cfg.connect_timeout_ms);
        let tls = match tokio::time::timeout(timeout, connector.connect(name, tap)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("TLS handshake: {e}")),
            Err(_) => return Err("TLS handshake timeout".into()),
        };
        let t1 = self.now_us();
        let (_, c) = tls.get_ref();
        let certs: Vec<Vec<u8>> = c
            .peer_certificates()
            .map(|cs| cs.iter().map(|d| d.as_ref().to_vec()).collect())
            .unwrap_or_default();
        self.tls.push(TlsRecord {
            at_step,
            t_us: t1,
            version: version_name(c.protocol_version()),
            cipher_suite: c
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite()))
                .unwrap_or_default(),
            alpn: c
                .alpn_protocol()
                .map(|a| String::from_utf8_lossy(a).into_owned()),
            sni: if self.cfg.tls.no_sni {
                None
            } else {
                sni.map(str::to_owned)
            },
            certs: Vec::new(),
        });
        self.certs.push(certs);
        Ok(tls)
    }

    async fn close(&mut self, index: usize, mode: CloseMode, linger_ms: u64) {
        let t0 = self.now_us();
        let mut rec = self.step_record(index, "close", t0);
        match mode {
            CloseMode::Rst => {
                match self.conn.tcp() {
                    Some(tcp) => {
                        if let Err(e) = tcp.set_zero_linger() {
                            rec.error = Some(e.to_string());
                        }
                    }
                    None if matches!(self.conn, Conn::Tcp(_) | Conn::Tls(_)) => {
                        rec.error = Some("no reset can be sent through the relay".into());
                    }
                    None => {}
                }
                if self.client_end.is_none() {
                    self.client_end = Some((OutcomeKind::Rst, self.now_us(), None));
                }
                self.conn = Conn::Gone;
            }
            CloseMode::Fin => {
                if self.client_end.is_none() {
                    self.client_end = Some((OutcomeKind::Fin, self.now_us(), None));
                }
                if !self.udp && !matches!(self.conn, Conn::Gone) {
                    let timeout = Duration::from_millis(self.cfg.connect_timeout_ms.max(1000));
                    if !self.half_closed {
                        match tokio::time::timeout(timeout, self.conn.shutdown()).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => rec.error = Some(e.to_string()),
                            Err(_) => rec.error = Some("shutdown timeout".into()),
                        }
                    }
                    let deadline = Instant::now() + Duration::from_millis(linger_ms);
                    while !self.server_closed() {
                        match self.read_some(deadline).await {
                            ReadOutcome::Data => {}
                            _ => break,
                        }
                    }
                }
                self.conn = Conn::Gone;
            }
        }
        rec.t_end_us = self.now_us();
        self.steps.push(rec);
    }

    fn outcome(&self) -> Outcome {
        match (&self.server_end, &self.client_end) {
            (Some((k, t, d)), None) => Outcome {
                kind: *k,
                by: Party::Server,
                t_us: *t,
                detail: d.clone(),
            },
            (Some((sk, st, sd)), Some((_, ct, _))) if st <= ct => Outcome {
                kind: *sk,
                by: Party::Server,
                t_us: *st,
                detail: sd.clone(),
            },
            (server, Some((ck, ct, _))) => Outcome {
                kind: *ck,
                by: Party::Client,
                t_us: *ct,
                detail: server
                    .as_ref()
                    .map(|(sk, st, _)| format!("server {sk} after {} us", st.saturating_sub(*ct))),
            },
            (None, None) => {
                let kind = if self.last_recv_end == Some(RecvEnd::Timeout) {
                    OutcomeKind::Timeout
                } else {
                    OutcomeKind::Open
                };
                Outcome {
                    kind,
                    by: Party::None,
                    t_us: self.now_us(),
                    detail: None,
                }
            }
        }
    }
}

async fn resolve(host: &str, port: u16, bind: Option<IpAddr>) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "resolve timeout".to_owned())?
    .map_err(|e| format!("resolve {host}: {e}"))?
    .collect();
    let pick = match bind {
        Some(b) => addrs.iter().find(|a| a.is_ipv4() == b.is_ipv4()),
        None => addrs.first(),
    };
    pick.copied()
        .ok_or_else(|| format!("resolve {host}: no usable address"))
}

fn unspecified_like(addr: &SocketAddr) -> IpAddr {
    if addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    }
}

/// Executes `probe` once against `target`.
///
/// A probe tagged `untrusted` holds what an attacker wrote: it is not sent this way, only by
/// [`run_isolated`].
pub async fn run_probe(
    probe: &Probe,
    set: &str,
    target: &TargetDef,
    cfg: &RigConfig,
    env: Arc<dyn Env>,
    ids: &RunIds,
) -> RawRun {
    execute(None, probe, set, target, cfg, env, ids).await
}

/// Executes `probe` once against the reference `route` leads to.
pub async fn run_isolated(
    route: &Route,
    probe: &Probe,
    set: &str,
    target: &TargetDef,
    cfg: &RigConfig,
    env: Arc<dyn Env>,
    ids: &RunIds,
) -> RawRun {
    execute(Some(route), probe, set, target, cfg, env, ids).await
}

async fn execute(
    route: Option<&Route>,
    probe: &Probe,
    set: &str,
    target: &TargetDef,
    cfg: &RigConfig,
    env: Arc<dyn Env>,
    ids: &RunIds,
) -> RawRun {
    let origin = env.monotonic();
    let started_wall = env.now();
    let started_unix_ms = started_wall
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let started_at =
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(started_unix_ms) * 1_000_000)
            .ok()
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_default();
    let svc = target.service(&probe.service).cloned();
    let (host, port, vhost, sni) = match &svc {
        Some(s) => (
            s.host.clone(),
            s.port,
            target.host_for(s),
            target.sni_for(s),
        ),
        None => (String::new(), 0, String::new(), None),
    };
    let mut ex = Exec {
        env: env.clone(),
        cfg,
        origin,
        conn: Conn::Gone,
        udp: probe.transport == TransportKind::Udp,
        tx: Vec::new(),
        rx: Vec::new(),
        events: Vec::new(),
        consumed: 0,
        server_end: None,
        client_end: None,
        steps: Vec::new(),
        expansions: Vec::new(),
        tls: Vec::new(),
        certs: Vec::new(),
        wire: None,
        last_tx_t: None,
        connect_t: 0,
        last_recv_end: None,
        named: HashMap::new(),
        buf: Vec::new(),
        vars: HashMap::new(),
        extractions: Vec::new(),
        pieces: std::collections::BTreeMap::new(),
        pre: HashMap::new(),
        half_closed: false,
    };
    let mut timing = Timing::default();
    let mut addr_used = None;
    let mut client = None;
    let connected = if svc.is_none() {
        ex.server_end = Some((
            OutcomeKind::IoError,
            0,
            Some(format!(
                "service {:?} not in target definition",
                probe.service
            )),
        ));
        false
    } else if let Some(route) = route {
        addr_used = route.address(&probe.service);
        match connect_through(&mut ex, probe, route, sni.as_deref()).await {
            Ok(local) => {
                client = Some(local);
                true
            }
            Err((kind, detail)) => {
                ex.server_end = Some((kind, ex.now_us(), Some(detail)));
                false
            }
        }
    } else if crate::capture::untrusted(probe) {
        ex.server_end = Some((
            OutcomeKind::IoError,
            0,
            Some("untrusted request: not sent to the target's address".into()),
        ));
        false
    } else {
        match resolve(&host, port, cfg.bind).await {
            Err(e) => {
                ex.server_end = Some((OutcomeKind::IoError, ex.now_us(), Some(e)));
                false
            }
            Ok(addr) => {
                addr_used = Some(addr);
                match connect(&mut ex, probe.transport, addr, sni.as_deref()).await {
                    Ok(local) => {
                        client = Some(local);
                        true
                    }
                    Err((kind, detail)) => {
                        ex.server_end = Some((kind, ex.now_us(), Some(detail)));
                        false
                    }
                }
            }
        }
    };
    timing.connect_us = connected.then_some(ex.connect_t);
    if connected {
        timing.tls_us = ex.tls.first().map(|t| t.t_us.saturating_sub(ex.connect_t));
        let target_addr = addr_used.map(|a| a.ip().to_string()).unwrap_or_default();
        let client_ip = client.map(|c| c.ip().to_string()).unwrap_or_default();
        let client_port = client.map(|c| c.port()).unwrap_or(0);
        for (i, step) in probe.steps.iter().enumerate() {
            match step {
                Step::Send(_) if ex.pre.contains_key(&i) => {
                    let pre = ex.pre.remove(&i).ok_or_else(String::new);
                    ex.send_expanded(i, pre).await;
                }
                Step::Send(t) if t.min_format() > 1 => {
                    let expanded = expand_v2(
                        &mut ex,
                        probe,
                        i,
                        &target.facts,
                        &ExpandValues {
                            target_host: &vhost,
                            target_addr: &target_addr,
                            target_port: port,
                            client_addr: &client_ip,
                            client_port,
                        },
                        env.as_ref(),
                    );
                    ex.send_expanded(i, expanded).await;
                }
                Step::Send(t) => {
                    let mut named = std::mem::take(&mut ex.named);
                    let (bytes, exps) = {
                        let mut ctx = ExpandCtx {
                            target_host: &vhost,
                            target_addr: &target_addr,
                            target_port: port,
                            client_addr: &client_ip,
                            client_port,
                            env: env.as_ref(),
                            named: &mut named,
                        };
                        t.expand(&mut ctx)
                    };
                    ex.named = named;
                    let base = ex.tx.len();
                    for e in exps {
                        ex.expansions.push(ExpansionRecord {
                            expr: e.expr,
                            value: e.value,
                            step: i,
                            off: u64::try_from(base.saturating_add(e.off)).unwrap_or(u64::MAX),
                            len: u64::try_from(e.len).unwrap_or(u64::MAX),
                        });
                    }
                    ex.send(i, bytes).await;
                }
                Step::SendBytes(b) => ex.send(i, b.clone()).await,
                Step::Recv(spec) => ex.recv(i, spec).await,
                Step::SleepMs(ms) => ex.sleep(i, *ms).await,
                Step::StartTls { sni: s } => ex.starttls(i, s.as_deref(), sni.as_deref()).await,
                Step::Close(c) => ex.close(i, c.mode, c.linger_ms).await,
                Step::Shutdown => ex.shutdown(i).await,
            }
        }
    }
    let outcome = ex.outcome();
    ex.conn = Conn::Gone;
    timing.first_byte_us = ex.events.iter().find(|e| e.dir == Dir::Rx).map(|e| e.t_us);
    timing.total_us = ex.now_us();
    let wire = ex.wire.as_ref().and_then(|w| {
        let log = w.lock();
        (!ex.tls.is_empty()).then(|| (log.tx.clone(), log.rx.clone(), log.events.clone()))
    });
    let run = ProbeRun {
        v: RUN_RECORD_VERSION,
        run: format!("{}/{}", ids.capture_id, ids.seq),
        seq: ids.seq,
        set: set.to_owned(),
        probe: probe.id.clone(),
        rep: ids.rep,
        transport: probe.transport,
        target: Endpoint {
            service: probe.service.clone(),
            host,
            port,
            addr: addr_used.map(|a| a.to_string()),
            vhost,
            sni,
        },
        client: client.map(|c| c.to_string()),
        started_at,
        started_unix_ms,
        steps: ex.steps,
        tx: BlobRef::default(),
        rx: BlobRef::default(),
        events: ex.events,
        expansions: ex.expansions,
        extractions: ex.extractions,
        tls: ex.tls,
        wire: None,
        outcome,
        timing,
    };
    RawRun {
        run,
        tx: ex.tx,
        rx: ex.rx,
        certs: ex.certs,
        wire,
    }
}

/// Format-1 placeholder values of one run.
struct ExpandValues<'a> {
    target_host: &'a str,
    target_addr: &'a str,
    target_port: u16,
    client_addr: &'a str,
    client_port: u16,
}

/// Expands format-2 send step `i` and the later send steps that close the regions its
/// computed lengths measure (those are kept for when they are sent). Returns step `i`'s bytes.
fn expand_v2(
    ex: &mut Exec<'_>,
    probe: &Probe,
    i: usize,
    facts: &std::collections::BTreeMap<String, Vec<String>>,
    vals: &ExpandValues<'_>,
    env: &dyn Env,
) -> Result<(Vec<u8>, Vec<Expansion>), String> {
    let group = crate::corpus::expansion_group(&probe.steps, i);
    let mut named = std::mem::take(&mut ex.named);
    let mut res: Result<(), String> = Ok(());
    for &j in &group {
        let Some(Step::Send(t)) = probe.steps.get(j) else {
            continue;
        };
        let mut ctx = ExpandCtx {
            target_host: vals.target_host,
            target_addr: vals.target_addr,
            target_port: vals.target_port,
            client_addr: vals.client_addr,
            client_port: vals.client_port,
            env,
            named: &mut named,
        };
        let v2 = V2Ctx {
            facts,
            vars: &ex.vars,
        };
        match t.pieces(&mut ctx, &v2) {
            Ok(p) => {
                ex.pieces.insert(j, p);
            }
            Err(e) => {
                res = Err(e);
                break;
            }
        }
    }
    ex.named = named;
    res?;
    let all: Vec<&[Piece]> = ex.pieces.values().map(Vec::as_slice).collect();
    let regions = region_lengths(&all)?;
    let mut mine = None;
    for &j in &group {
        let Some(pieces) = ex.pieces.get(&j) else {
            continue;
        };
        let flat = flatten(pieces, &regions)?;
        if j == i {
            mine = Some(flat);
        } else {
            ex.pre.insert(j, flat);
        }
    }
    mine.ok_or_else(|| format!("step {i} is not a send step"))
}

/// Opens the connection; returns the local address.
async fn connect(
    ex: &mut Exec<'_>,
    transport: TransportKind,
    addr: SocketAddr,
    sni: Option<&str>,
) -> Result<SocketAddr, (OutcomeKind, String)> {
    let timeout = Duration::from_millis(ex.cfg.connect_timeout_ms);
    let bind_ip = ex.cfg.bind;
    if transport == TransportKind::Udp {
        let local = SocketAddr::new(bind_ip.unwrap_or_else(|| unspecified_like(&addr)), 0);
        let sock = UdpSocket::bind(local)
            .await
            .map_err(|e| (OutcomeKind::IoError, format!("bind: {e}")))?;
        sock.connect(addr)
            .await
            .map_err(|e| (OutcomeKind::IoError, format!("connect: {e}")))?;
        let local = sock
            .local_addr()
            .map_err(|e| (OutcomeKind::IoError, e.to_string()))?;
        ex.connect_t = ex.now_us();
        ex.conn = Conn::Udp(sock);
        return Ok(local);
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| (OutcomeKind::IoError, format!("socket: {e}")))?;
    if let Some(b) = bind_ip {
        socket
            .bind(SocketAddr::new(b, 0))
            .map_err(|e| (OutcomeKind::IoError, format!("bind {b}: {e}")))?;
    }
    let stream = match tokio::time::timeout(timeout, socket.connect(addr)).await {
        Err(_) => return Err((OutcomeKind::ConnectTimeout, "connect timeout".into())),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            return Err((OutcomeKind::Refused, e.to_string()));
        }
        Ok(Err(e)) => return Err((OutcomeKind::IoError, format!("connect: {e}"))),
        Ok(Ok(s)) => s,
    };
    let _ = stream.set_nodelay(true);
    let local = stream
        .local_addr()
        .map_err(|e| (OutcomeKind::IoError, e.to_string()))?;
    open(ex, Stream::Socket(stream), transport, addr, sni).await?;
    Ok(local)
}

/// A connection made by the relay of `route`, inside the reference's network namespace.
async fn connect_through(
    ex: &mut Exec<'_>,
    probe: &Probe,
    route: &Route,
    sni: Option<&str>,
) -> Result<SocketAddr, (OutcomeKind, String)> {
    let Some(addr) = route.address(&probe.service) else {
        return Err((OutcomeKind::IoError, "no such service".into()));
    };
    if probe.transport == TransportKind::Udp {
        return Err((OutcomeKind::IoError, "the relay carries TCP only".into()));
    }
    let timeout = Duration::from_millis(ex.cfg.connect_timeout_ms);
    let (stream, local) = match tokio::time::timeout(timeout, route.connect(&probe.service)).await {
        Err(_) => return Err((OutcomeKind::ConnectTimeout, "connect timeout".into())),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            return Err((OutcomeKind::Refused, e.to_string()));
        }
        Ok(Err(e)) => return Err((OutcomeKind::IoError, format!("connect: {e}"))),
        Ok(Ok(c)) => c,
    };
    open(ex, Stream::Pipe(stream), probe.transport, addr, sni).await?;
    Ok(local)
}

/// Makes `stream`, just connected to `addr`, the connection of this run.
async fn open(
    ex: &mut Exec<'_>,
    stream: Stream,
    transport: TransportKind,
    addr: SocketAddr,
    sni: Option<&str>,
) -> Result<(), (OutcomeKind, String)> {
    ex.connect_t = ex.now_us();
    let log = Arc::new(Mutex::new(WireLog {
        cap: ex.cfg.max_conn_bytes,
        ..WireLog::default()
    }));
    if ex.cfg.record_wire {
        ex.wire = Some(log.clone());
    }
    let tap = TapIo::new(stream, log, ex.env.clone(), ex.origin);
    if transport == TransportKind::Tls {
        let tls = ex
            .handshake(tap, sni, Some(addr.ip()), None)
            .await
            .map_err(|e| (OutcomeKind::TlsError, e))?;
        ex.conn = Conn::Tls(Box::new(tls));
    } else {
        ex.conn = Conn::Tcp(tap);
    }
    Ok(())
}
