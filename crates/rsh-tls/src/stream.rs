//! The established connection: application data over the persona's record layer.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use rsh_base::TlsSummary;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::codes::{content, hs, level};
use crate::conn::Conn;
use crate::crypto::{Drbg, hkdf_expand_label};
use crate::persona::{HeartbeatRule, PostHandshakeRules, Reaction, Reactions};
use crate::record::{DirState, RecordError};
use crate::server::{Established, Tls13Keys};
use crate::tls13::traffic_state;

/// Limits carried over from the persona.
#[derive(Clone, Copy, Debug)]
struct StreamLimits {
    max_record_len: usize,
    max_handshake_message: usize,
    max_warnings: u32,
    max_empty: u32,
}

/// A TLS connection after the handshake. Reads return decrypted application data; writes are
/// fragmented and protected as the persona dictates.
pub struct TlsStream<S> {
    io: S,
    rbuf: BytesMut,
    plain: BytesMut,
    out: BytesMut,
    hs_buf: Vec<u8>,
    read: DirState,
    write: DirState,
    version: u16,
    tls13: Option<Tls13Keys>,
    max_fragment: usize,
    rules: PostHandshakeRules,
    reactions: Reactions,
    limits: StreamLimits,
    drbg: Drbg,
    read_closed: bool,
    write_closed: bool,
    failed: Option<String>,
    warnings: u32,
    empty: u32,
    summary: TlsSummary,
}

impl<S> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// An error raised while processing incoming records.
struct StreamFail {
    message: String,
    /// Alert to send, if any.
    alert: Option<(u8, u8)>,
}

impl<S: rsh_base::Io> TlsStream<S> {
    pub(crate) fn new(conn: Conn<'_, S>, est: Established, summary: TlsSummary) -> Self {
        let persona = conn.persona;
        let drbg = Drbg::from_env(conn.env);
        let limits = StreamLimits {
            max_record_len: usize::from(persona.limits.max_record_len),
            max_handshake_message: usize::try_from(persona.limits.max_handshake_message)
                .unwrap_or(usize::MAX),
            max_warnings: persona.limits.max_warning_alerts,
            max_empty: persona.limits.max_empty_records,
        };
        let mut rbuf = BytesMut::new();
        rbuf.extend_from_slice(&conn.rbuf);
        Self {
            rules: persona.post_handshake.clone(),
            reactions: persona.reactions.clone(),
            io: conn.io,
            rbuf,
            plain: BytesMut::new(),
            out: BytesMut::new(),
            hs_buf: conn.hs_buf,
            read: conn.read,
            write: conn.write,
            version: est.version,
            tls13: est.tls13,
            max_fragment: est.max_fragment.clamp(1, crate::record::MAX_PLAINTEXT),
            limits,
            drbg,
            read_closed: false,
            write_closed: false,
            failed: None,
            warnings: 0,
            empty: 0,
            summary,
        }
    }
}

impl<S> TlsStream<S> {
    /// Negotiated parameters.
    pub fn summary(&self) -> &TlsSummary {
        &self.summary
    }

    /// The underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The underlying transport, mutably. Writing to it directly corrupts the TLS stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    fn seal(&mut self, ctype: u8, data: &[u8]) -> Result<(), RecordError> {
        let drbg = &mut self.drbg;
        let rec = self
            .write
            .seal_record(ctype, self.version, data, &mut |b| drbg.fill(b))?;
        self.out.extend_from_slice(&rec);
        Ok(())
    }

    fn reaction_fail(&self, reaction: &Reaction, message: &str) -> StreamFail {
        let alert = match reaction {
            Reaction::Alert {
                level: l,
                description,
                ..
            } => Some((*l, description.0)),
            _ => None,
        };
        StreamFail {
            message: message.to_owned(),
            alert,
        }
    }

    /// Processes one complete buffered record, if there is one. `Ok(false)`: need more bytes.
    fn process_record(&mut self) -> Result<bool, StreamFail> {
        let Some(&[ctype, vmaj, vmin, l0, l1]) = self.rbuf.get(..5) else {
            return Ok(false);
        };
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        if !(content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&ctype) || vmaj != 3 {
            return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "bad record header"));
        }
        if len > self.limits.max_record_len {
            return Err(
                self.reaction_fail(&self.reactions.record_overflow.clone(), "record too long")
            );
        }
        let total = len.saturating_add(5);
        if self.rbuf.len() < total {
            return Ok(false);
        }
        let record = self.rbuf.split_to(total);
        let body = record.get(5..).unwrap_or(&[]);
        if ctype == content::CHANGE_CIPHER_SPEC {
            return Err(self.reaction_fail(
                &self.reactions.unexpected_message.clone(),
                "ChangeCipherSpec after handshake",
            ));
        }
        let version = u16::from_be_bytes([vmaj, vmin]);
        let (inner, data) = match self.read.open_record(ctype, version, body) {
            Ok(v) => v,
            Err(RecordError::BadMac) => {
                return Err(
                    self.reaction_fail(&self.reactions.bad_record_mac.clone(), "bad record MAC")
                );
            }
            Err(RecordError::Overflow) => {
                return Err(self.reaction_fail(
                    &self.reactions.record_overflow.clone(),
                    "plaintext overflow",
                ));
            }
            Err(_) => {
                return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "bad record"));
            }
        };
        if data.is_empty() {
            self.empty = self.empty.saturating_add(1);
            if self.empty > self.limits.max_empty {
                return Err(self
                    .reaction_fail(&self.reactions.bad_record.clone(), "too many empty records"));
            }
            return Ok(true);
        }
        self.empty = 0;
        match inner {
            content::APPLICATION_DATA => self.plain.extend_from_slice(&data),
            content::ALERT => self.on_alert(&data)?,
            content::HANDSHAKE => {
                if self.hs_buf.len().saturating_add(data.len())
                    > self.limits.max_handshake_message.saturating_add(4)
                {
                    return Err(self.reaction_fail(
                        &self.reactions.bad_record.clone(),
                        "handshake message too long",
                    ));
                }
                self.hs_buf.extend_from_slice(&data);
                self.drain_handshake()?;
            }
            content::HEARTBEAT => self.on_heartbeat(&data)?,
            _ => {
                return Err(self.reaction_fail(
                    &self.reactions.unexpected_message.clone(),
                    "unexpected content type",
                ));
            }
        }
        Ok(true)
    }

    fn on_alert(&mut self, data: &[u8]) -> Result<(), StreamFail> {
        let [lvl, desc] = data else {
            return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "malformed alert"));
        };
        if *desc == 0 {
            self.read_closed = true;
            if self.rules.reply_close_notify && !self.write_closed {
                self.write_closed = true;
                let _ = self.seal(content::ALERT, &[level::WARNING, 0]);
            }
            return Ok(());
        }
        if *lvl == level::WARNING && self.version < 0x0304 {
            self.warnings = self.warnings.saturating_add(1);
            if self.warnings > self.limits.max_warnings {
                return Err(self.reaction_fail(
                    &self.reactions.bad_record.clone(),
                    "too many warning alerts",
                ));
            }
            return Ok(());
        }
        Err(StreamFail {
            message: format!("peer sent alert {desc} (level {lvl})"),
            alert: None,
        })
    }

    fn on_heartbeat(&mut self, data: &[u8]) -> Result<(), StreamFail> {
        if self.rules.heartbeat == HeartbeatRule::Ignore {
            return Ok(());
        }
        // RFC 6520: type(1) payload_length(2) payload padding(>=16). Silently discard requests
        // whose declared length does not fit (the Heartbleed check).
        let (Some(&1), Some(&[a, b])) = (data.first(), data.get(1..3)) else {
            return Ok(());
        };
        let plen = usize::from(u16::from_be_bytes([a, b]));
        if plen.saturating_add(3).saturating_add(16) > data.len() {
            return Ok(());
        }
        let Some(payload) = data.get(3..plen.saturating_add(3)) else {
            return Ok(());
        };
        let mut resp = vec![2, a, b];
        resp.extend_from_slice(payload);
        let mut pad = [0u8; 16];
        self.drbg.fill(&mut pad);
        resp.extend_from_slice(&pad);
        if resp.len() <= crate::record::MAX_PLAINTEXT {
            let _ = self.seal(content::HEARTBEAT, &resp);
        }
        Ok(())
    }

    fn drain_handshake(&mut self) -> Result<(), StreamFail> {
        loop {
            let (typ, len) = match self.hs_buf.get(..4) {
                Some(&[t, a, b, c]) => (
                    t,
                    usize::try_from(u32::from_be_bytes([0, a, b, c])).unwrap_or(usize::MAX),
                ),
                _ => return Ok(()),
            };
            if len > self.limits.max_handshake_message {
                return Err(self.reaction_fail(
                    &self.reactions.bad_record.clone(),
                    "handshake message too long",
                ));
            }
            let total = len.saturating_add(4);
            if self.hs_buf.len() < total {
                return Ok(());
            }
            let msg: Vec<u8> = self.hs_buf.drain(..total).collect();
            let body = msg.get(4..).unwrap_or(&[]);
            self.on_handshake(typ, body)?;
        }
    }

    fn on_handshake(&mut self, typ: u8, body: &[u8]) -> Result<(), StreamFail> {
        let unexpected = self.reactions.unexpected_message.clone();
        if self.version >= 0x0304 {
            if typ != hs::KEY_UPDATE {
                return Err(self.reaction_fail(&unexpected, "unexpected post-handshake message"));
            }
            let request = match body {
                [0] => false,
                [1] => true,
                _ => {
                    return Err(self
                        .reaction_fail(&self.reactions.bad_record.clone(), "malformed KeyUpdate"));
                }
            };
            let Some(keys) = self.tls13.as_mut() else {
                return Err(self.reaction_fail(&unexpected, "KeyUpdate without TLS 1.3 keys"));
            };
            let len = keys.hash.output_len();
            keys.client_secret =
                hkdf_expand_label(keys.hash, &keys.client_secret, b"traffic upd", &[], len);
            let (hash, bulk) = (keys.hash, keys.bulk);
            let next_read = traffic_state(hash, bulk, &keys.client_secret);
            match next_read {
                Some(s) => self.read = s,
                None => {
                    return Err(StreamFail {
                        message: "key update failed".to_owned(),
                        alert: Some((2, 80)),
                    });
                }
            }
            if request && !self.write_closed {
                let msg = [hs::KEY_UPDATE, 0, 0, 1, 0];
                if self.seal(content::HANDSHAKE, &msg).is_err() {
                    return Err(StreamFail {
                        message: "key update failed".to_owned(),
                        alert: Some((2, 80)),
                    });
                }
                if let Some(keys) = self.tls13.as_mut() {
                    keys.server_secret =
                        hkdf_expand_label(keys.hash, &keys.server_secret, b"traffic upd", &[], len);
                    match traffic_state(hash, bulk, &keys.server_secret) {
                        Some(s) => self.write = s,
                        None => {
                            return Err(StreamFail {
                                message: "key update failed".to_owned(),
                                alert: Some((2, 80)),
                            });
                        }
                    }
                }
            }
            return Ok(());
        }
        if typ == hs::CLIENT_HELLO {
            return match self.rules.renegotiation.clone() {
                Reaction::Continue => Ok(()),
                Reaction::Alert {
                    level: l,
                    description,
                    ..
                } if l == level::WARNING => {
                    let _ = self.seal(content::ALERT, &[l, description.0]);
                    Ok(())
                }
                other => Err(self.reaction_fail(&other, "client-initiated renegotiation refused")),
            };
        }
        Err(self.reaction_fail(&unexpected, "unexpected post-handshake message"))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Writes queued records. `Ready(Ok)` once `out` is empty.
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "transport closed",
                )));
            }
            self.out.advance(n.min(self.out.len()));
        }
        Poll::Ready(Ok(()))
    }

    fn fail(&mut self, f: StreamFail, cx: &mut Context<'_>) -> io::Error {
        if let Some((l, d)) = f.alert
            && !self.write_closed
        {
            let _ = self.seal(content::ALERT, &[l, d]);
            self.write_closed = true;
            let _ = self.poll_flush_out(cx);
        }
        self.write_closed = true;
        self.failed = Some(f.message.clone());
        io::Error::new(io::ErrorKind::InvalidData, f.message)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain.is_empty() {
                let n = buf.remaining().min(this.plain.len());
                buf.put_slice(this.plain.get(..n).unwrap_or(&[]));
                this.plain.advance(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(msg) = &this.failed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone())));
            }
            if this.read_closed {
                let _ = this.poll_flush_out(cx);
                return Poll::Ready(Ok(()));
            }
            match this.process_record() {
                Ok(true) => {
                    // Send any response (KeyUpdate, alert, heartbeat) opportunistically.
                    if let Poll::Ready(Err(e)) = this.poll_flush_out(cx) {
                        return Poll::Ready(Err(e));
                    }
                    continue;
                }
                Ok(false) => {}
                Err(f) => return Poll::Ready(Err(this.fail(f, cx))),
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                // EOF without close_notify (truncation); report end of stream.
                this.read_closed = true;
                return Poll::Ready(Ok(()));
            }
            this.rbuf.extend_from_slice(rb.filled());
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(msg) = &this.failed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone())));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream closed",
            )));
        }
        ready!(this.poll_flush_out(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(this.max_fragment);
        if this
            .seal(content::APPLICATION_DATA, buf.get(..n).unwrap_or(&[]))
            .is_err()
        {
            return Poll::Ready(Err(io::Error::other("record sealing failed")));
        }
        if let Poll::Ready(Err(e)) = this.poll_flush_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_out(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_closed {
            this.write_closed = true;
            let _ = this.seal(content::ALERT, &[level::WARNING, 0]);
        }
        ready!(this.poll_flush_out(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
