//! Handshake-time connection driver: bounded record reading, handshake reassembly, flight
//! packing as the persona dictates, and execution of reactions.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::codes::{AlertDescription, alert, content, ext, level};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::negotiate as neg;
use crate::persona::{ExtensionRule, Reaction, RecordVersionRule, TlsPersona};
use crate::record::{DirState, RecordError};

/// `now + ms`, saturating far in the future instead of overflowing.
pub(crate) fn deadline_after(ms: u64) -> Instant {
    let now = Instant::now();
    now.checked_add(Duration::from_millis(ms.min(30 * 86_400_000)))
        .unwrap_or(now)
}

/// An internal failure: what happened and how the persona wants us to react.
#[derive(Debug)]
pub(crate) struct Fail {
    pub kind: TlsErrorKind,
    /// `None`: no reaction (the peer is gone or already alerted us).
    pub reaction: Option<Reaction>,
}

impl Fail {
    pub(crate) fn react(kind: TlsErrorKind, reaction: &Reaction) -> Self {
        Self {
            kind,
            reaction: Some(reaction.clone()),
        }
    }

    pub(crate) fn silent(kind: TlsErrorKind) -> Self {
        Self {
            kind,
            reaction: None,
        }
    }

    pub(crate) fn internal(message: impl Into<String>, persona: &TlsPersona) -> Self {
        Self::react(
            TlsErrorKind::Internal {
                message: message.into(),
            },
            &persona.reactions.unimplemented,
        )
    }
}

/// A message read during the handshake.
#[derive(Debug)]
pub(crate) enum Msg {
    /// A complete handshake message, header included.
    Handshake { typ: u8, raw: Vec<u8> },
    /// A `ChangeCipherSpec` record.
    Ccs,
}

/// One received record after unprotection.
struct Rec {
    ctype: u8,
    data: Vec<u8>,
}

pub(crate) struct Conn<'a, S> {
    pub io: S,
    pub persona: &'a TlsPersona,
    pub env: &'a dyn Env,
    deadline: Instant,
    /// Bytes read from the socket and not yet consumed.
    pub rbuf: Vec<u8>,
    /// Bounded copy of every byte the client sent.
    pub captured: Vec<u8>,
    pub read: DirState,
    pub write: DirState,
    /// Negotiated version once known.
    pub version: Option<u16>,
    /// Version of the client's first record header.
    pub client_record_version: Option<u16>,
    /// `legacy_version` of the client's first hello, once read.
    pub hello_version: Option<u16>,
    /// Plaintext handshake bytes awaiting reassembly.
    pub hs_buf: Vec<u8>,
    /// Handshake transcript (messages with headers).
    pub transcript: Vec<u8>,
    /// The client's `max_fragment_length`, in bytes, once the server acknowledges it.
    max_fragment_length: Option<usize>,
    /// The client's `record_size_limit`, once the server acknowledges it.
    record_size_limit: Option<usize>,
    records_read: u32,
    empty_records: u32,
    warnings: u32,
    /// Remaining budget of undecryptable records to skip (rejected TLS 1.3 early data).
    pub early_data_budget: u32,
    pending_hs: Vec<Vec<u8>>,
    out: Vec<Vec<u8>>,
    /// The first flight is still being written (persona record-version rule applies).
    pub first_flight: bool,
    pub alert_sent: Option<(u8, AlertDescription)>,
    /// The hello being served, shared with the handshake: it is never copied.
    pub client_hello: Option<Arc<ClientHelloInfo>>,
    pub client_hello_raw: Option<Vec<u8>>,
    eof: bool,
    /// The client has sent at least one byte.
    heard: bool,
}

impl<'a, S: rsh_base::Io> Conn<'a, S> {
    pub(crate) fn new(io: S, persona: &'a TlsPersona, env: &'a dyn Env) -> Self {
        Self {
            io,
            persona,
            env,
            deadline: deadline_after(persona.limits.handshake_timeout_ms),
            rbuf: Vec::new(),
            captured: Vec::new(),
            read: DirState::default(),
            write: DirState::default(),
            version: None,
            client_record_version: None,
            hello_version: None,
            hs_buf: Vec::new(),
            transcript: Vec::new(),
            max_fragment_length: None,
            record_size_limit: None,
            records_read: 0,
            empty_records: 0,
            warnings: 0,
            early_data_budget: 0,
            pending_hs: Vec::new(),
            out: Vec::new(),
            first_flight: true,
            alert_sent: None,
            client_hello: None,
            client_hello_raw: None,
            eof: false,
            heard: false,
        }
    }

    fn reactions(&self) -> &'a crate::persona::Reactions {
        &self.persona.reactions
    }

    fn bad_record(&self, reason: &str) -> Fail {
        Fail::react(
            TlsErrorKind::BadRecord {
                reason: reason.to_owned(),
            },
            &self.reactions().bad_record,
        )
    }

    /// Fails as `rule` says, when the persona has one that does not say to carry on.
    fn rule(&self, rule: &Option<Reaction>, reason: &str) -> Result<(), Fail> {
        match rule {
            Some(r) if *r != Reaction::Continue => Err(Fail::react(
                TlsErrorKind::BadRecord {
                    reason: reason.to_owned(),
                },
                r,
            )),
            _ => Ok(()),
        }
    }

    fn record_overflow(&self, reason: &str) -> Fail {
        Fail::react(
            TlsErrorKind::BadRecord {
                reason: reason.to_owned(),
            },
            &self.reactions().record_overflow,
        )
    }

    /// Until when the next bytes of the client may be waited for: the handshake's deadline,
    /// or sooner when the persona bounds the silence before the first byte or between reads.
    fn read_deadline(&self) -> Instant {
        let limits = &self.persona.limits;
        let silence = if self.heard {
            limits.handshake_idle_timeout_ms
        } else {
            limits
                .first_byte_timeout_ms
                .or(limits.handshake_idle_timeout_ms)
        };
        silence.map_or(self.deadline, |ms| deadline_after(ms).min(self.deadline))
    }

    /// Reads more bytes from the socket into `rbuf`. Returns false on EOF.
    async fn fill(&mut self) -> Result<bool, Fail> {
        if self.eof {
            return Ok(false);
        }
        let mut tmp = [0u8; 8192];
        let n = match tokio::time::timeout_at(self.read_deadline(), self.io.read(&mut tmp)).await {
            Err(_) => {
                return Err(Fail::react(
                    TlsErrorKind::Timeout,
                    &self.reactions().timeout,
                ));
            }
            Ok(Err(e)) => {
                return Err(Fail::silent(TlsErrorKind::Io {
                    message: e.to_string(),
                }));
            }
            Ok(Ok(n)) => n,
        };
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        self.heard = true;
        let got = tmp.get(..n).unwrap_or(&[]);
        self.rbuf.extend_from_slice(got);
        let cap = usize::try_from(self.persona.limits.max_captured_bytes).unwrap_or(usize::MAX);
        let room = cap.saturating_sub(self.captured.len());
        self.captured
            .extend_from_slice(got.get(..room.min(got.len())).unwrap_or(&[]));
        Ok(true)
    }

    /// Ensures at least `n` buffered bytes. EOF before that is `PeerClosed`.
    pub(crate) async fn need(&mut self, n: usize) -> Result<(), Fail> {
        while self.rbuf.len() < n {
            if !self.fill().await? {
                return Err(Fail::silent(TlsErrorKind::PeerClosed));
            }
        }
        Ok(())
    }

    /// Reads an SSL 2.0-compatible ClientHello, whose first two bytes are already buffered:
    /// the whole record, its two-byte header included.
    pub(crate) async fn sslv2_record(&mut self) -> Result<Vec<u8>, Fail> {
        self.need(2).await?;
        let len = match self.rbuf.get(..2) {
            Some(&[high, low]) => usize::from(u16::from_be_bytes([high & 0x7f, low])),
            _ => return Err(self.bad_record("short header")),
        };
        if len > usize::from(self.persona.limits.max_record_len) {
            return Err(self.record_overflow("record too long"));
        }
        let total = len.saturating_add(2);
        self.need(total).await?;
        self.records_read = self.records_read.saturating_add(1);
        Ok(self.rbuf.drain(..total.min(self.rbuf.len())).collect())
    }

    /// Reads and unprotects one record.
    async fn read_record(&mut self) -> Result<Rec, Fail> {
        loop {
            self.need(5).await?;
            let hdr: [u8; 5] = match self.rbuf.get(..5).and_then(|h| h.try_into().ok()) {
                Some(h) => h,
                None => return Err(self.bad_record("short header")),
            };
            let [ctype, vmaj, vmin, l0, l1] = hdr;
            let version = u16::from_be_bytes([vmaj, vmin]);
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let known = (content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&ctype);
            // Judged by the header, before the type and before the record is opened.
            if self.version.is_some_and(|v| v <= 0x0303 && version != v) {
                self.rule(
                    &self.reactions().record_version_change,
                    "record version changed",
                )?;
            }
            if !known || vmaj != 3 {
                if vmaj == 3 {
                    self.rule(&self.reactions().unknown_record_type, "unknown record type")?;
                }
                return Err(self.bad_record("invalid record header"));
            }
            if len > usize::from(self.persona.limits.max_record_len) {
                return Err(self.record_overflow("record too long"));
            }
            self.records_read = self.records_read.saturating_add(1);
            if self.records_read > self.persona.limits.max_handshake_records {
                return Err(self.bad_record("too many handshake records"));
            }
            let total = len.saturating_add(5);
            self.need(total).await?;
            let body: Vec<u8> = self.rbuf.get(5..total).unwrap_or(&[]).to_vec();
            self.rbuf.drain(..total.min(self.rbuf.len()));
            if self.client_record_version.is_none() {
                self.client_record_version = Some(version);
            }
            // Rejected 0-RTT data that arrives before the second ClientHello of a
            // HelloRetryRequest is recognised by its content type (RFC 8446 §4.2.10).
            if ctype == content::APPLICATION_DATA
                && !self.read.is_protected()
                && self.skip_early_data(body.len())
            {
                continue;
            }
            // TLS 1.3 allows an unprotected ChangeCipherSpec at any point of the handshake.
            let unprotected_ccs = ctype == content::CHANGE_CIPHER_SPEC && self.read.is_tls13();
            let mut plain_alert = false;
            if self.read.is_tls13()
                && ctype != content::APPLICATION_DATA
                && ctype != content::CHANGE_CIPHER_SPEC
            {
                let reactions = self.reactions();
                match &reactions.tls13_plaintext_alert {
                    Some(Reaction::Continue) if ctype == content::ALERT => plain_alert = true,
                    Some(r) if ctype == content::ALERT => {
                        self.rule(&Some(r.clone()), "unprotected alert")?;
                    }
                    _ => self.rule(&reactions.tls13_plaintext_record, "unprotected record")?,
                }
            }
            let (inner, data) = if unprotected_ccs || plain_alert {
                (ctype, body)
            } else {
                match self.read.open_record(ctype, version, &body) {
                    Ok(v) => v,
                    // Skipped rejected 0-RTT data does not consume a sequence number.
                    Err(RecordError::BadMac) if self.skip_early_data(body.len()) => continue,
                    Err(RecordError::BadMac) => {
                        return Err(Fail::react(
                            TlsErrorKind::BadRecordMac,
                            &self.reactions().bad_record_mac,
                        ));
                    }
                    Err(RecordError::Overflow) => {
                        return Err(self.record_overflow("plaintext overflow"));
                    }
                    Err(RecordError::Decode) => {
                        return Err(self.bad_record("undecodable protected record"));
                    }
                    Err(RecordError::Internal) => {
                        return Err(Fail::internal("record state", self.persona));
                    }
                }
            };
            let tls13 = self.version == Some(0x0304);
            // A persona with a rule for the body of a ChangeCipherSpec sees an empty one too.
            let judged_ccs = tls13
                && inner == content::CHANGE_CIPHER_SPEC
                && self.reactions().tls13_bad_ccs.is_some();
            let judged_alert =
                inner == content::ALERT && self.reactions().malformed_alert.is_some();
            if data.is_empty() && inner != content::APPLICATION_DATA && !judged_ccs && !judged_alert
            {
                if tls13 && inner == content::HANDSHAKE {
                    self.rule(
                        &self.reactions().tls13_empty_handshake_record,
                        "empty handshake record",
                    )?;
                }
                self.empty_records = self.empty_records.saturating_add(1);
                if self.empty_records > self.persona.limits.max_empty_records {
                    return Err(self.bad_record("too many empty records"));
                }
                continue;
            }
            self.empty_records = 0;
            return Ok(Rec { ctype: inner, data });
        }
    }

    /// Charges a record of rejected early data to the budget. False when it does not fit.
    fn skip_early_data(&mut self, body_len: usize) -> bool {
        // Tag and inner content type are not early data.
        let cost = u32::try_from(body_len.saturating_sub(17).max(1)).unwrap_or(u32::MAX);
        match self.early_data_budget.checked_sub(cost) {
            Some(rest) => {
                self.early_data_budget = rest;
                true
            }
            None => false,
        }
    }

    /// Returns the next complete handshake message or a ChangeCipherSpec.
    pub(crate) async fn next_message(&mut self) -> Result<Msg, Fail> {
        let max = usize::try_from(self.persona.limits.max_handshake_message).unwrap_or(usize::MAX);
        loop {
            if self.hs_buf.len() >= 4 {
                let typ = self.hs_buf.first().copied().unwrap_or(0);
                let len = match self.hs_buf.get(1..4) {
                    Some([a, b, c]) => {
                        usize::try_from(u32::from_be_bytes([0, *a, *b, *c])).unwrap_or(usize::MAX)
                    }
                    _ => usize::MAX,
                };
                if len > max {
                    self.rule(&self.reactions().oversized_message, "message too long")?;
                    return Err(self.bad_record("handshake message too long"));
                }
                let total = len.saturating_add(4);
                if self.hs_buf.len() >= total {
                    let raw: Vec<u8> = self.hs_buf.drain(..total).collect();
                    return Ok(Msg::Handshake { typ, raw });
                }
            }
            let rec = self.read_record().await?;
            // RFC 8446 §5.1: no other record type between the fragments of a message.
            if self.version == Some(0x0304)
                && !self.hs_buf.is_empty()
                && rec.ctype != content::HANDSHAKE
            {
                return Err(self.unexpected(rec.ctype, None));
            }
            match rec.ctype {
                content::HANDSHAKE => {
                    if self.hs_buf.len().saturating_add(rec.data.len()) > max.saturating_add(4) {
                        return Err(self.bad_record("handshake message too long"));
                    }
                    self.hs_buf.extend_from_slice(&rec.data);
                }
                content::CHANGE_CIPHER_SPEC => {
                    if self.version == Some(0x0304)
                        && rec.data != [1]
                        && let Some(reaction) = &self.reactions().tls13_bad_ccs
                    {
                        self.rule(&Some(reaction.clone()), "bad ChangeCipherSpec")?;
                        continue;
                    }
                    if !self.hs_buf.is_empty() || rec.data != [1] {
                        return Err(self.unexpected(rec.ctype, None));
                    }
                    return Ok(Msg::Ccs);
                }
                content::ALERT => {
                    // With no version yet the ClientHello is still due, also between its
                    // fragments.
                    if self.version.is_none() {
                        self.rule(&self.reactions().alert_before_hello, "alert before hello")?;
                    }
                    self.on_alert(&rec.data)?;
                }
                content::HEARTBEAT => {
                    // Never answered during the handshake.
                    self.rule(
                        &self.reactions().unanswered_heartbeat,
                        "heartbeat during the handshake",
                    )?;
                    self.warnings = self.warnings.saturating_add(1);
                    if self.warnings > self.persona.limits.max_warning_alerts {
                        return Err(self.bad_record("too many heartbeat records"));
                    }
                }
                other => return Err(self.unexpected(other, None)),
            }
        }
    }

    fn on_alert(&mut self, data: &[u8]) -> Result<(), Fail> {
        let &[lvl, desc] = data else {
            self.rule(&self.reactions().malformed_alert, "malformed alert")?;
            return Err(self.bad_record("malformed alert"));
        };
        if lvl != level::WARNING && lvl != level::FATAL {
            self.rule(&self.reactions().unknown_alert_level, "unknown alert level")?;
        }
        let tls13 = self.version == Some(0x0304);
        let mut ignored = lvl == level::WARNING && desc != 0 && !tls13;
        if tls13
            && desc == alert::USER_CANCELED
            && let Some(reaction) = &self.reactions().tls13_user_canceled
        {
            self.rule(&Some(reaction.clone()), "user_canceled")?;
            ignored = true;
        }
        if ignored {
            self.warnings = self.warnings.saturating_add(1);
            if self.warnings > self.persona.limits.max_warning_alerts {
                return Err(self.bad_record("too many warning alerts"));
            }
            return Ok(());
        }
        let answer = self
            .reactions()
            .peer_alert
            .iter()
            .find(|r| r.descriptions.contains(&AlertDescription(desc)))
            .map(|r| r.reaction.clone())
            .filter(|r| *r != Reaction::Continue);
        Err(Fail {
            kind: TlsErrorKind::PeerAlert {
                level: lvl,
                description: AlertDescription(desc),
            },
            reaction: answer,
        })
    }

    pub(crate) fn unexpected(&self, content_type: u8, handshake_type: Option<u8>) -> Fail {
        Fail::react(
            TlsErrorKind::UnexpectedMessage {
                content_type,
                handshake_type,
            },
            &self.reactions().unexpected_message,
        )
    }

    /// Record-header version for the next outgoing record.
    fn out_version(&self) -> u16 {
        let negotiated = self.version.map(|v| if v >= 0x0304 { 0x0303 } else { v });
        let client = self.client_record_version.unwrap_or(0x0301);
        if self.write.is_protected() {
            return negotiated.unwrap_or(client);
        }
        if !self.first_flight {
            return negotiated.unwrap_or(client);
        }
        match self.persona.records.initial_record_version {
            RecordVersionRule::Negotiated => negotiated.unwrap_or(client),
            RecordVersionRule::ClientRecord => client,
            RecordVersionRule::Fixed(v) => v.0,
            RecordVersionRule::ClientHello => negotiated
                .or(self.hello_version.filter(|v| *v <= 0x0303))
                .unwrap_or(client),
        }
    }

    /// Queues a server handshake message and appends it to the transcript.
    pub(crate) fn queue_handshake(&mut self, msg: Vec<u8>) {
        self.transcript.extend_from_slice(&msg);
        self.pending_hs.push(msg);
    }

    fn seal(&mut self, ctype: u8, data: &[u8]) -> Result<Vec<u8>, Fail> {
        let version = self.out_version();
        let env = self.env;
        let mut rng = |b: &mut [u8]| env.fill_random(b);
        self.write
            .seal_record(ctype, version, data, &mut rng)
            .map_err(|_| Fail::internal("record sealing", self.persona))
    }

    /// Keeps to the record sizes of the hello's extensions that `rules` acknowledges.
    pub(crate) fn acknowledge_limits(&mut self, rules: &[ExtensionRule], ch: &ClientHelloInfo) {
        let listed = |t: u16| rules.iter().any(|r| r.ext_type.0 == t);
        self.max_fragment_length = neg::max_fragment_code(ch)
            .filter(|_| listed(ext::MAX_FRAGMENT_LENGTH))
            .map(neg::max_fragment_size);
        self.record_size_limit =
            neg::client_record_size_limit(ch).filter(|_| listed(ext::RECORD_SIZE_LIMIT));
    }

    /// Keeps to the fragment length of a resumed session in place of the hello's.
    pub(crate) fn resume_fragment_length(&mut self, code: Option<u8>) {
        self.max_fragment_length = code.map(neg::max_fragment_size);
    }

    /// Largest handshake plaintext of one record, protected or not.
    pub(crate) fn handshake_fragment(&self, protected: bool) -> usize {
        let mut max = usize::from(self.persona.records.handshake_fragment);
        if let Some(limit) = self.max_fragment_length {
            max = max.min(limit);
        }
        if let Some(limit) = self.record_size_limit
            && protected
        {
            // In TLS 1.3 the limit counts the inner content type (RFC 8449 §4).
            let inner = usize::from(self.version == Some(0x0304));
            max = max.min(limit.saturating_sub(inner));
        }
        max.max(1)
    }

    /// Turns queued handshake messages into records under the current write state.
    pub(crate) fn pack_pending(&mut self) -> Result<(), Fail> {
        if self.pending_hs.is_empty() {
            return Ok(());
        }
        let frag = self.handshake_fragment(self.write.is_protected());
        let msgs = std::mem::take(&mut self.pending_hs);
        let groups: Vec<Vec<u8>> = if self.persona.records.coalesce_handshake {
            vec![msgs.concat()]
        } else {
            msgs
        };
        for g in groups {
            for chunk in g.chunks(frag) {
                let rec = self.seal(content::HANDSHAKE, chunk)?;
                self.out.push(rec);
            }
        }
        Ok(())
    }

    /// Queues a ChangeCipherSpec record.
    pub(crate) fn queue_ccs(&mut self) -> Result<(), Fail> {
        self.pack_pending()?;
        let rec = self.seal(content::CHANGE_CIPHER_SPEC, &[1])?;
        self.out.push(rec);
        Ok(())
    }

    /// Queues a warning alert (a reaction that lets the handshake continue).
    pub(crate) fn queue_warning_alert(&mut self, description: u8) -> Result<(), Fail> {
        self.pack_pending()?;
        let rec = self.seal(content::ALERT, &[level::WARNING, description])?;
        self.out.push(rec);
        self.alert_sent = Some((level::WARNING, AlertDescription(description)));
        Ok(())
    }

    /// Switches the write protection (pending messages are packed with the old one first).
    pub(crate) fn set_write(&mut self, state: DirState) -> Result<(), Fail> {
        self.pack_pending()?;
        self.write = state;
        Ok(())
    }

    /// Sends everything queued.
    pub(crate) async fn flush(&mut self) -> Result<(), Fail> {
        self.pack_pending()?;
        let records = std::mem::take(&mut self.out);
        let io_err = |e: std::io::Error| {
            Fail::silent(TlsErrorKind::Io {
                message: e.to_string(),
            })
        };
        if self.persona.records.single_write_flight {
            let all = records.concat();
            if !all.is_empty() {
                self.timed_write(&all).await.map_err(io_err)?;
            }
        } else {
            for r in records {
                self.timed_write(&r).await.map_err(io_err)?;
            }
        }
        self.first_flight = false;
        Ok(())
    }

    async fn timed_write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let fut = async {
            self.io.write_all(data).await?;
            self.io.flush().await
        };
        match tokio::time::timeout_at(self.deadline, fut).await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "write timed out",
            )),
        }
    }

    /// Executes a reaction on failure. Never fails; transport errors end it early.
    pub(crate) async fn react(&mut self, reaction: &Reaction) {
        let max_hang = self.persona.limits.max_hang_ms;
        match reaction {
            Reaction::Alert {
                level: lvl,
                description,
                linger_ms,
                then_text,
            } => {
                self.pending_hs.clear();
                self.out.clear();
                if let Ok(mut rec) = self.seal(content::ALERT, &[*lvl, description.0]) {
                    if let Some(text) = then_text {
                        rec.extend(render_response(
                            text.as_bytes(),
                            rsh_base::unix_seconds(self.env),
                        ));
                    }
                    let fut = async {
                        let _ = self.io.write_all(&rec).await;
                        let _ = self.io.flush().await;
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(5), fut).await;
                    self.alert_sent = Some((*lvl, *description));
                }
                if then_text.is_some() {
                    self.discard_arrived().await;
                }
                self.drain_for((*linger_ms).min(max_hang)).await;
            }
            Reaction::Hang { max_ms } => self.drain_for((*max_ms).min(max_hang)).await,
            Reaction::Respond {
                data,
                text,
                linger_ms,
            } => {
                self.pending_hs.clear();
                self.out.clear();
                let body = data
                    .as_deref()
                    .or(text.as_deref().map(str::as_bytes))
                    .unwrap_or(&[]);
                let response = render_response(body, rsh_base::unix_seconds(self.env));
                let fut = async {
                    let _ = self.io.write_all(&response).await;
                    let _ = self.io.flush().await;
                };
                let _ = tokio::time::timeout(Duration::from_secs(5), fut).await;
                // Closing with input unread resets the connection, which can cost the peer the
                // answer: take what has already arrived.
                self.discard_arrived().await;
                self.drain_for((*linger_ms).min(max_hang)).await;
            }
            Reaction::Close | Reaction::Continue => {}
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.io.shutdown()).await;
    }

    /// Reads and discards the input that is already there, without waiting for more.
    async fn discard_arrived(&mut self) {
        let mut tmp = [0u8; 4096];
        for _ in 0..16 {
            match tokio::time::timeout(Duration::ZERO, self.io.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    let cap = usize::try_from(self.persona.limits.max_captured_bytes)
                        .unwrap_or(usize::MAX);
                    let room = cap.saturating_sub(self.captured.len());
                    self.captured
                        .extend_from_slice(tmp.get(..n.min(room)).unwrap_or(&[]));
                }
                _ => return,
            }
        }
    }

    /// Reads and discards input until EOF or `ms` elapse.
    async fn drain_for(&mut self, ms: u64) {
        if ms == 0 || self.eof {
            return;
        }
        let until = deadline_after(ms);
        let mut tmp = [0u8; 4096];
        loop {
            match tokio::time::timeout_at(until, self.io.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    let cap = usize::try_from(self.persona.limits.max_captured_bytes)
                        .unwrap_or(usize::MAX);
                    let room = cap.saturating_sub(self.captured.len());
                    let got = tmp.get(..n.min(room)).unwrap_or(&[]);
                    self.captured.extend_from_slice(got);
                }
                _ => return,
            }
        }
    }

    /// Hash of the transcript so far.
    pub(crate) fn transcript_hash(&self, alg: crate::crypto::HashAlg) -> Vec<u8> {
        alg.hash(&self.transcript)
    }
}

/// Placeholder of [`Reaction::Respond`] for the current time.
const HTTP_DATE: &[u8] = b"{http_date}";

/// `body` with every [`HTTP_DATE`] replaced by the time `unix` seconds after the epoch.
fn render_response(body: &[u8], unix: u64) -> Vec<u8> {
    let date = http_date(unix);
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(&first) = rest.first() {
        if let Some(after) = rest.strip_prefix(HTTP_DATE) {
            out.extend_from_slice(date.as_bytes());
            rest = after;
        } else {
            out.push(first);
            rest = rest.get(1..).unwrap_or(&[]);
        }
    }
    out
}

/// IMF-fixdate (RFC 9110 §5.6.7): `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(unix: u64) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let t = i64::try_from(unix)
        .ok()
        .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let day = DAYS
        .get(usize::from(t.weekday().number_days_from_monday()))
        .unwrap_or(&"Mon");
    let month = MONTHS
        .get(usize::from(u8::from(t.month()).saturating_sub(1)))
        .unwrap_or(&"Jan");
    format!(
        "{day}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        t.day(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use super::{http_date, render_response};

    /// The date of RFC 9110 §5.6.7's example.
    #[test]
    fn http_date_is_imf_fixdate() {
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            render_response(b"a{http_date}b{http_date{}", 0),
            b"aThu, 01 Jan 1970 00:00:00 GMTb{http_date{}"
        );
    }
}
