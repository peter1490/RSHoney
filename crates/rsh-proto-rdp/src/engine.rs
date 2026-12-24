//! The connection state machine: X.224 negotiation, TLS upgrade, CredSSP (in [`crate::nla`]),
//! MCS connect and domain sequence up to the Client Info PDU, licensing, and the persona's
//! ending.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env, Io,
    TlsUpgrader, TokenExchangeFactory,
};

use crate::codec::activation::{
    self, ClientDataDetail, ClientDataPdu, ClientSharePdu, DemandActive,
};
use crate::codec::rdstls;
use crate::codec::reader::utf16le_lossy;
use crate::events::RdpExtensionEvent;
use crate::io::Prefixed;
use crate::persona::{
    ActivationPersona, ClientActivationPdu, ENCRYPTION_METHOD_FIPS, Framing, IdSource,
    LicenseEncryption, MAX_RSA_MODULUS_LEN, PatchValue, ServerActivationPdu,
};
use crate::reading::{self, Monitor};
use crate::reconnect;
use crate::stdsec::{
    self, FipsError, FipsSecurity, KeyStrength, RANDOM_LEN, RsaKey, StandardSecurity,
};
use crate::typed::Typed;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::codec::gcc;
use crate::codec::mcs::{self, DomainPdu};
use crate::codec::rdp::{self, AutoReconnectCookie, ClientInfo};
use crate::codec::reader::utf16le_strict;
use crate::codec::x224::{self, ConnectionRequestError, NegotiationResponse};
use crate::codec::{EncodeError, tpkt};
use crate::events::{
    CredentialSource, DisconnectReason, NegotiationResult, RdpEvent, RdpHandler, RdpSummary, Stage,
};
use crate::persona::{
    LicensingPersona, PersonaError, RdpPersona, RefPolicy, SecurityProtocol, SelectionOutcome,
    ServerBlock, UserChannel, ViolationAction, ViolationKind,
};

/// Errors that prevent serving at all (configuration problems, not attacker behaviour).
#[derive(Debug, Error)]
pub enum RdpError {
    /// The persona cannot be run by this engine.
    #[error(transparent)]
    Persona(#[from] PersonaError),
    /// The persona needs a building block the handler does not provide.
    #[error("the persona requires {0}, which the handler does not provide")]
    MissingService(&'static str),
}

/// Serves one RDP connection on `io` until it ends.
///
/// Everything the client does, including malformed input, ends in `Ok(summary)`; `Err` means
/// the persona or the handler is misconfigured and nothing was read.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<RdpPersona>,
    handler: Arc<dyn RdpHandler>,
    env: Arc<dyn Env>,
) -> Result<RdpSummary, RdpError> {
    persona.validate()?;
    let tls = handler.tls_upgrader();
    let tokens = handler.token_exchange();
    if persona.may_select_tls() && tls.is_none() {
        return Err(RdpError::MissingService("a TLS upgrader"));
    }
    if persona.may_select_nla() && tokens.is_none() {
        return Err(RdpError::MissingService("a token exchange factory"));
    }
    let auth = handler.auth_policy();
    let started = env.monotonic();
    let mut session = Session {
        io: Some(Box::new(io)),
        conn,
        persona: Arc::clone(&persona),
        handler,
        tls,
        tokens,
        auth,
        env: Arc::clone(&env),
        stage: Stage::ConnectionRequest,
        summary: RdpSummary {
            stage: Stage::ConnectionRequest,
            disconnect: DisconnectReason::PeerClosed,
            cookie: None,
            requested_protocols: None,
            negotiation: None,
            tls: None,
            credssp_client_version: None,
            credentials_captured: 0,
            authenticated_principal: None,
            client_name: None,
            client_build: None,
            anomalies: 0,
            duration_ms: 0,
            encryption_method: None,
            activated: false,
        },
        client_src_ref: 0,
        selected: None,
        channels: None,
        negotiation_requested: false,
        std_choice: None,
        stdsec: None,
        client_random: None,
        client_license_encrypt: false,
        client_desktop: ClientDesktop::default(),
        client_info_flags: 0,
        short_client_data: false,
        typed: Typed::default(),
        client_user: None,
        fast_path_output: false,
        unkeyed: false,
        monitors: Vec::new(),
        early_capability_flags: 0,
        sent_once: Vec::new(),
        typed_reported: 0,
        deaf: false,
        lost: None,
    };
    let total = Duration::from_millis(persona.timeouts.session_total_ms);
    let reason = match tokio::time::timeout(total, session.run()).await {
        Ok(Stop(reason)) => reason,
        Err(_) => DisconnectReason::Timeout,
    };
    // What a lost client sent ran out, or its time did: the loss is why the session ended.
    let reason = match (reason, &session.lost) {
        (
            DisconnectReason::PeerClosed
            | DisconnectReason::Timeout
            | DisconnectReason::SessionEnded
            | DisconnectReason::Io { .. },
            Some(lost),
        ) => DisconnectReason::Io {
            error: lost.error.clone(),
        },
        (reason, _) => reason,
    };
    session.finish(reason).await;
    let elapsed = env.monotonic().saturating_sub(started);
    session.summary.duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    Ok(session.summary)
}

/// Why the state machine stopped.
pub(crate) struct Stop(pub(crate) DisconnectReason);

pub(crate) type Flow<T> = Result<T, Stop>;

/// MCS channels assigned in the Connect Response.
#[derive(Clone, Debug)]
pub(crate) struct Channels {
    pub(crate) io: u16,
    pub(crate) statics: Vec<u16>,
    pub(crate) message: Option<u16>,
    pub(crate) user: u16,
    /// The declared names of `statics`, in the same order.
    pub(crate) names: Vec<[u8; 8]>,
}

impl Channels {
    fn contains(&self, id: u16) -> bool {
        id == self.io || id == self.user || self.message == Some(id) || self.statics.contains(&id)
    }
}

pub(crate) struct Session {
    pub(crate) io: Option<BoxedIo>,
    pub(crate) conn: ConnInfo,
    pub(crate) persona: Arc<RdpPersona>,
    pub(crate) handler: Arc<dyn RdpHandler>,
    pub(crate) tls: Option<Arc<dyn TlsUpgrader>>,
    pub(crate) tokens: Option<Arc<dyn TokenExchangeFactory>>,
    pub(crate) auth: Arc<dyn AuthPolicy>,
    pub(crate) stage: Stage,
    pub(crate) summary: RdpSummary,
    pub(crate) client_src_ref: u16,
    pub(crate) selected: Option<SecurityProtocol>,
    pub(crate) channels: Option<Channels>,
    pub(crate) env: Arc<dyn Env>,
    /// The Connection Request carried `RDP_NEG_REQ`.
    pub(crate) negotiation_requested: bool,
    /// Standard RDP security chosen in the Connect Response.
    pub(crate) std_choice: Option<StdChoice>,
    /// Keys after the Security Exchange.
    pub(crate) stdsec: Option<StdKeys>,
    /// The client random of the Security Exchange.
    pub(crate) client_random: Option<[u8; RANDOM_LEN]>,
    /// The client set `SEC_LICENSE_ENCRYPT_CS`.
    pub(crate) client_license_encrypt: bool,
    /// What `CS_CORE` asked for.
    pub(crate) client_desktop: ClientDesktop,
    /// `flags` of the Client Info PDU.
    pub(crate) client_info_flags: u32,
    short_client_data: bool,
    /// Keystrokes since the last `ENTER`.
    typed: Typed,
    /// `userName` of the Client Info PDU: the login window starts with it.
    client_user: Option<String>,
    /// The client's Confirm Active allows fast-path output.
    pub(crate) fast_path_output: bool,
    /// Standard security whose client skipped the Security Exchange: there are no keys.
    pub(crate) unkeyed: bool,
    /// The monitors of a client whose `CS_MONITOR` was read by offset.
    monitors: Vec<Monitor>,
    /// `earlyCapabilityFlags`, when the client data was read by offset.
    early_capability_flags: u16,
    /// Finalisation steps marked `once` that have been sent.
    sent_once: Vec<usize>,
    /// Credentials reported from typed text.
    typed_reported: u32,
    /// Nothing more is processed (see `ActivationReading::deaf_after_bad_pdu_before_activation`).
    deaf: bool,
    /// Set once the client cannot be answered.
    pub(crate) lost: Option<Lost>,
}

/// A client that can no longer be answered. What it had sent is still read, within the
/// close grace.
pub(crate) struct Lost {
    /// The transport error that lost it.
    error: String,
    until: tokio::time::Instant,
    /// Bytes that may still be read.
    budget: u64,
}

/// The desktop `CS_CORE` asks for.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ClientDesktop {
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) color_depth: u16,
}

/// The colour depth `CS_CORE` asks for: `colorDepth`, overridden by `postBeta2ColorDepth`,
/// then by `highColorDepth`, then 32 when a 32-bit session is wanted and supported
/// ([MS-RDPBCGR] 2.2.1.3.2).
fn client_color_depth(core: &gcc::ClientCoreData) -> u16 {
    const WANT_32BPP_SESSION: u16 = 0x0002;
    const SUPPORTS_32BPP: u16 = 0x0008;
    let named = |v: u16, fallback: u16| match v {
        0xCA00 => 4,
        0xCA01 => 8,
        0xCA02 => 15,
        0xCA03 => 16,
        0xCA04 => 24,
        _ => fallback,
    };
    let mut depth = match core.color_depth {
        v @ (0xCA00 | 0xCA01) => named(v, 0),
        _ => 0,
    };
    if let Some(v) = core.post_beta2_color_depth {
        depth = named(v, depth);
    }
    if let Some(v) = core.high_color_depth {
        depth = v;
    }
    if core
        .early_capability_flags
        .is_some_and(|f| f & WANT_32BPP_SESSION != 0)
        && core
            .supported_color_depths
            .is_some_and(|f| f & SUPPORTS_32BPP != 0)
    {
        depth = 32;
    }
    depth
}

/// Standard RDP security as announced in `SC_SECURITY`.
#[derive(Clone, Debug)]
pub(crate) struct StdChoice {
    pub(crate) method: u32,
    pub(crate) level: u32,
    pub(crate) server_random: [u8; RANDOM_LEN],
}

/// One client frame after the MCS connection.
enum Frame {
    /// A TPKT payload.
    Slow(Vec<u8>),
    /// A fast-path PDU: header byte and the bytes after the length.
    Fast { header: u8, body: Vec<u8> },
}

/// Session keys of standard RDP security.
pub(crate) enum StdKeys {
    Rc4(Box<StandardSecurity>),
    Fips(Box<FipsSecurity>),
}

impl StdKeys {
    /// `plain` behind its security header, encrypted. `salted` selects the salted MAC of the
    /// non-FIPS methods.
    fn seal(&mut self, mut flags: u16, flags_hi: u16, plain: &[u8], salted: bool) -> Vec<u8> {
        flags |= rdp::sec::ENCRYPT;
        let mut out = Vec::with_capacity(plain.len().saturating_add(24));
        match self {
            Self::Rc4(keys) => {
                if salted {
                    flags |= rdp::sec::SECURE_CHECKSUM;
                }
                let (mac, cipher) = keys.encrypt(plain, salted);
                rdp::put_security_header(&mut out, flags, flags_hi);
                out.extend_from_slice(&mac);
                out.extend_from_slice(&cipher);
            }
            Self::Fips(keys) => {
                let (mac, padlen, cipher) = keys.encrypt(plain);
                rdp::put_security_header(&mut out, flags, flags_hi);
                out.extend_from_slice(&rdp::FIPS_HEADER_LEN.to_le_bytes());
                out.extend_from_slice(&[rdp::FIPS_VERSION, padlen]);
                out.extend_from_slice(&mac);
                out.extend_from_slice(&cipher);
            }
        }
        out
    }
}

/// `FASTPATH_OUTPUT_SUPPORTED` of the general capability set's `extraFlags`.
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// `FASTPATH_INPUT_SECURE_CHECKSUM` (in the two high bits of the header).
const FASTPATH_SECURE_CHECKSUM: u8 = 0x1;
/// `FASTPATH_INPUT_ENCRYPTED`.
const FASTPATH_ENCRYPTED: u8 = 0x2;

fn encode_failure(e: EncodeError) -> Stop {
    Stop(DisconnectReason::Io {
        error: e.to_string(),
    })
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

const EXCERPT_LEN: usize = 64;

impl Session {
    // ---------------------------------------------------------------------------------------
    // Plumbing
    // ---------------------------------------------------------------------------------------

    pub(crate) fn emit(&mut self, event: RdpEvent) {
        match &event {
            RdpEvent::Credential { .. } => {
                self.summary.credentials_captured =
                    self.summary.credentials_captured.saturating_add(1);
            }
            RdpEvent::Anomaly { .. } => {
                self.summary.anomalies = self.summary.anomalies.saturating_add(1);
            }
            _ => {}
        }
        self.handler.on_event(&self.conn, event);
    }

    pub(crate) fn anomaly(&mut self, kind: &str, detail: impl Into<String>, excerpt: &[u8]) {
        let excerpt = excerpt
            .get(..excerpt.len().min(EXCERPT_LEN))
            .unwrap_or(&[])
            .to_vec();
        self.emit(RdpEvent::Anomaly {
            stage: self.stage,
            kind: kind.to_owned(),
            detail: detail.into(),
            excerpt,
        });
    }

    pub(crate) async fn read_exact(&mut self, buf: &mut [u8], timeout_ms: u64) -> Flow<()> {
        let now = tokio::time::Instant::now();
        let mut deadline = now
            .checked_add(Duration::from_millis(timeout_ms))
            .unwrap_or(now);
        if let Some(lost) = self.lost.as_mut() {
            deadline = deadline.min(lost.until);
            let Some(left) = lost.budget.checked_sub(buf.len() as u64) else {
                return Err(Stop(DisconnectReason::PeerClosed));
            };
            lost.budget = left;
        }
        let mut filled = 0;
        while filled < buf.len() {
            let Some(io) = self.io.as_mut() else {
                return Err(Stop(DisconnectReason::PeerClosed));
            };
            let rest = buf.get_mut(filled..).unwrap_or_default();
            match tokio::time::timeout_at(deadline, io.read(rest)).await {
                Err(_) => return Err(Stop(DisconnectReason::Timeout)),
                Ok(Ok(0)) => {
                    if filled > 0 {
                        let cut = buf.get(..filled).unwrap_or_default().to_vec();
                        self.anomaly(
                            "truncated_pdu",
                            format!("the client closed after {filled} of {} bytes", buf.len()),
                            &cut,
                        );
                    }
                    return Err(Stop(DisconnectReason::PeerClosed));
                }
                Ok(Ok(n)) => filled = filled.saturating_add(n),
                Ok(Err(e)) => {
                    let error = e.to_string();
                    // A reset is reported once, ahead of what had already arrived.
                    if self.lost.is_none() && self.lose(&error) {
                        if let Some(lost) = &self.lost {
                            deadline = deadline.min(lost.until);
                        }
                        continue;
                    }
                    return Err(Stop(DisconnectReason::Io { error }));
                }
            }
        }
        Ok(())
    }

    /// The client cannot be answered any more; `false` when the persona reads nothing then.
    fn lose(&mut self, error: &str) -> bool {
        let limits = &self.persona.limits;
        if limits.close_grace_ms == 0 || limits.close_grace_bytes == 0 {
            return false;
        }
        if self.lost.is_none() {
            let now = tokio::time::Instant::now();
            self.lost = Some(Lost {
                error: error.to_owned(),
                until: now
                    .checked_add(Duration::from_millis(limits.close_grace_ms))
                    .unwrap_or(now),
                budget: limits.close_grace_bytes,
            });
            self.emit(RdpEvent::Unanswered {
                stage: self.stage,
                error: error.to_owned(),
            });
        }
        true
    }

    /// Writes to the client. A write that fails loses the client and, within the close
    /// grace, is not an error: what the client had sent is still read.
    pub(crate) async fn write(&mut self, bytes: &[u8]) -> Flow<()> {
        if self.lost.is_some() {
            return Ok(());
        }
        let Some(io) = self.io.as_mut() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        let res = async {
            io.write_all(bytes).await?;
            io.flush().await
        }
        .await;
        match res {
            Ok(()) => Ok(()),
            Err(e) => {
                let error = e.to_string();
                if self.lose(&error) {
                    Ok(())
                } else {
                    Err(Stop(DisconnectReason::Io { error }))
                }
            }
        }
    }

    async fn send_tpkt(&mut self, tpdu: &[u8]) -> Flow<()> {
        let pkt = tpkt::encode(tpdu).map_err(encode_failure)?;
        self.write(&pkt).await
    }

    async fn send_mcs(&mut self, pdu: &[u8]) -> Flow<()> {
        self.send_tpkt(&x224::encode_data(pdu)).await
    }

    pub(crate) fn emit_ext(&self, event: RdpExtensionEvent) {
        self.handler.on_extension_event(&self.conn, event);
    }

    /// Adds the security header of a server PDU under standard RDP security (encrypting it
    /// at levels 2 and 3).
    fn protect(&mut self, plain: &[u8]) -> Vec<u8> {
        let persona = Arc::clone(&self.persona);
        if self.unkeyed && self.std_choice.as_ref().is_some_and(|c| c.level > 1) {
            let mut out = Vec::with_capacity(plain.len().saturating_add(12));
            rdp::put_security_header(&mut out, rdp::sec::ENCRYPT, 0);
            out.extend_from_slice(&stdsec::unkeyed_mac(plain));
            out.extend_from_slice(plain);
            return out;
        }
        let (Some(ssp), Some(choice), Some(keys)) = (
            persona.standard_security.as_ref(),
            self.std_choice.as_ref(),
            self.stdsec.as_mut(),
        ) else {
            return plain.to_vec();
        };
        if choice.level <= 1 {
            return match ssp.low_level_server_header {
                Some(flags) => {
                    let mut out = Vec::with_capacity(plain.len().saturating_add(4));
                    rdp::put_security_header(&mut out, flags, 0);
                    out.extend_from_slice(plain);
                    out
                }
                None => plain.to_vec(),
            };
        }
        keys.seal(0, 0, plain, ssp.secure_checksum)
    }

    /// Sends a server PDU on the I/O channel with the security header standard RDP security
    /// requires.
    async fn send_protected(&mut self, plain: &[u8]) -> Flow<()> {
        let pdu = self.protect(plain);
        self.send_on_io_channel(&pdu).await
    }

    /// Removes the security header of a client PDU under standard RDP security, decrypting
    /// it and verifying its MAC. Without keys, the PDU carries no security header.
    async fn unprotect(&mut self, data: &[u8], bad: ViolationKind) -> Flow<Vec<u8>> {
        if self.stdsec.is_none() && !self.unkeyed {
            return Ok(data.to_vec());
        }
        let (header, body) = match rdp::parse_security_header(data) {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        if header.flags & rdp::sec::ENCRYPT == 0 {
            self.anomaly(
                "unencrypted_pdu",
                format!(
                    "client PDU without SEC_ENCRYPT (flags 0x{:04x})",
                    header.flags
                ),
                data,
            );
            return Ok(body.to_vec());
        }
        self.decrypt_body(header, body, data).await
    }

    async fn decrypt_body(
        &mut self,
        header: rdp::SecurityHeader,
        body: &[u8],
        whole: &[u8],
    ) -> Flow<Vec<u8>> {
        let bad = ViolationKind::BadEncryptedPdu;
        let fips = match self.stdsec {
            Some(StdKeys::Rc4(_)) => false,
            Some(StdKeys::Fips(_)) => true,
            None => {
                return Err(self
                    .violation(bad, "encrypted PDU before the Security Exchange", whole)
                    .await);
            }
        };
        let plain = if fips {
            let pdu = match rdp::parse_fips_body(body) {
                Ok(v) => v,
                Err(e) => return Err(self.violation(bad, e.to_string(), whole).await),
            };
            if pdu.length != rdp::FIPS_HEADER_LEN || pdu.version != rdp::FIPS_VERSION {
                self.anomaly(
                    "fips_header",
                    format!("length {} version {}", pdu.length, pdu.version),
                    whole,
                );
            }
            let Some(StdKeys::Fips(keys)) = self.stdsec.as_mut() else {
                return Err(Stop(DisconnectReason::Refused));
            };
            keys.decrypt(&pdu.mac, pdu.cipher, pdu.padlen)
                .map_err(|e| (e, pdu.cipher.len()))
        } else {
            let enc = match rdp::parse_encrypted_body(header, body) {
                Ok(v) => v,
                Err(e) => return Err(self.violation(bad, e.to_string(), whole).await),
            };
            let salted = header.flags & rdp::sec::SECURE_CHECKSUM != 0
                && !self
                    .persona
                    .standard_security
                    .as_ref()
                    .is_some_and(|ss| ss.client_mac_unsalted);
            let Some(StdKeys::Rc4(keys)) = self.stdsec.as_mut() else {
                return Err(Stop(DisconnectReason::Refused));
            };
            keys.decrypt(&enc.mac, enc.cipher, salted)
                .map_err(|stdsec::MacMismatch| (FipsError::Mac, enc.cipher.len()))
        };
        match plain {
            Ok(plain) => Ok(plain),
            Err((FipsError::Length, _)) => Err(self
                .violation(bad, "FIPS cipher text is not whole blocks", whole)
                .await),
            Err((FipsError::Mac, length)) => {
                self.emit_ext(RdpExtensionEvent::MacMismatch {
                    flags: header.flags,
                    length,
                });
                Err(self.violation(bad, "MAC does not verify", whole).await)
            }
        }
    }

    async fn send_on_io_channel(&mut self, data: &[u8]) -> Flow<()> {
        let io_channel = self
            .channels
            .as_ref()
            .map_or(self.persona.mcs.network.io_channel_id, |c| c.io);
        self.send_on_channel(io_channel, data).await
    }

    async fn send_on_channel(&mut self, channel: u16, data: &[u8]) -> Flow<()> {
        let mcs = &self.persona.mcs;
        let initiator = self
            .channels
            .as_ref()
            .filter(|_| mcs.indications_from_user_channel)
            .map_or(mcs.server_initiator, |c| c.user);
        let pdu =
            mcs::encode_send_data_indication(initiator, channel, data).map_err(encode_failure)?;
        self.send_mcs(&pdu).await
    }

    async fn read_tpkt(&mut self, timeout_ms: u64) -> Flow<Vec<u8>> {
        let mut header = [0u8; tpkt::HEADER_LEN];
        self.read_exact(&mut header, timeout_ms).await?;
        if let Framing::FirstByte { max_length } = self.persona.framing {
            return self
                .read_by_first_byte(header, max_length, timeout_ms)
                .await;
        }
        let total = match tpkt::parse_header(header) {
            Ok(n) => n,
            Err(e) => {
                let kind = if header[0] == tpkt::VERSION {
                    ViolationKind::BadTpktLength
                } else {
                    ViolationKind::NotTpkt
                };
                return Err(self.violation(kind, e.to_string(), &header).await);
            }
        };
        let mut payload = vec![0u8; total.saturating_sub(tpkt::HEADER_LEN)];
        self.read_exact(&mut payload, timeout_ms).await?;
        Ok(payload)
    }

    /// [`Framing::FirstByte`]: the length comes from the first byte's kind, and the version
    /// is judged once the whole packet is in.
    async fn read_by_first_byte(
        &mut self,
        header: [u8; tpkt::HEADER_LEN],
        max_length: u16,
        timeout_ms: u64,
    ) -> Flow<Vec<u8>> {
        let [b0, b1, b2, b3] = header;
        let total = if b0 == tpkt::VERSION {
            u16::from_be_bytes([b2, b3])
        } else if b1 & 0x80 != 0 {
            u16::from_be_bytes([b1 & 0x7F, b2])
        } else {
            u16::from(b1)
        };
        if total < 4 || total > max_length {
            let detail = format!("packet length {total}");
            let kind = if b0 == tpkt::VERSION {
                ViolationKind::BadTpktLength
            } else {
                ViolationKind::NotTpkt
            };
            return Err(self.violation(kind, detail, &header).await);
        }
        let mut payload = vec![0u8; usize::from(total).saturating_sub(tpkt::HEADER_LEN)];
        self.read_exact(&mut payload, timeout_ms).await?;
        if b0 != tpkt::VERSION {
            let detail = format!("TPKT version {b0}");
            return Err(self
                .violation(ViolationKind::NotTpkt, detail, &header)
                .await);
        }
        Ok(payload)
    }

    /// Records a violation, plays the persona's reaction, and returns the stop reason.
    pub(crate) async fn violation(
        &mut self,
        kind: ViolationKind,
        detail: impl Into<String>,
        excerpt: &[u8],
    ) -> Stop {
        let detail = detail.into();
        debug!(?kind, %detail, "rdp protocol violation");
        let name = serde_json_name(kind);
        self.anomaly(&name, detail, excerpt);
        match self.persona.violations.action(kind) {
            ViolationAction::Close => {}
            ViolationAction::Hang => self.hang().await,
            ViolationAction::X224Disconnect { reason } => {
                let tpdu = x224::encode_disconnect_request(
                    self.client_src_ref,
                    self.persona.x224.confirm_src_ref,
                    reason,
                );
                let _ = self.send_tpkt(&tpdu).await;
            }
            ViolationAction::McsDisconnect { reason } => {
                let _ = self
                    .send_mcs(&mcs::encode_disconnect_provider_ultimatum(reason))
                    .await;
            }
        }
        Stop(DisconnectReason::ProtocolViolation { violation: kind })
    }

    /// Reads and discards until the peer closes or the hang timeout elapses.
    async fn hang(&mut self) {
        if self.lost.is_some() {
            return;
        }
        let Some(io) = self.io.as_mut() else {
            return;
        };
        let deadline = Duration::from_millis(self.persona.timeouts.hang_ms);
        let _ = tokio::time::timeout(deadline, async {
            let mut sink = [0u8; 1024];
            loop {
                match io.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }

    async fn finish(&mut self, reason: DisconnectReason) {
        debug!(?reason, stage = ?self.stage, "rdp connection ends");
        self.summary.stage = self.stage;
        self.summary.disconnect = reason.clone();
        self.emit(RdpEvent::Disconnect {
            stage: self.stage,
            reason: reason.clone(),
        });
        if let Some(mut io) = self.io.take() {
            // Dropping a socket that holds unread input resets the connection, and the reset
            // destroys what the client has not read yet: the persona's last PDUs. When the
            // engine chose to end the session after answering, it therefore reads (and
            // discards) until the client closes, within `shutdown_ms`.
            let linger = matches!(
                reason,
                DisconnectReason::SessionEnded
                    | DisconnectReason::AuthenticationFailed
                    | DisconnectReason::AuthorizationDenied
                    | DisconnectReason::NegotiationFailed { .. }
            );
            let t = Duration::from_millis(self.persona.timeouts.shutdown_ms);
            let _ = tokio::time::timeout(t, async {
                if io.shutdown().await.is_err() || !linger {
                    return;
                }
                let mut sink = [0u8; 1024];
                while matches!(io.read(&mut sink).await, Ok(n) if n > 0) {}
            })
            .await;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Stages
    // ---------------------------------------------------------------------------------------

    async fn run(&mut self) -> Stop {
        match self.stages().await {
            Ok(()) => Stop(DisconnectReason::SessionEnded),
            Err(stop) => stop,
        }
    }

    async fn stages(&mut self) -> Flow<()> {
        let protocol = self.connection_request().await?;
        if protocol.needs_tls() {
            self.tls_upgrade().await?;
        }
        let principal = if protocol.is_nla() {
            let principal = self.credssp().await?;
            if protocol == SecurityProtocol::HybridEx {
                self.early_user_authorization().await?;
            }
            Some(principal)
        } else if protocol == SecurityProtocol::Rdstls {
            self.rdstls().await?
        } else {
            None
        };
        self.mcs_connect().await?;
        let accepted = self.mcs_domain(principal.as_deref()).await?;
        self.licensing().await?;
        self.activation(accepted).await?;
        self.ending(accepted).await
    }

    async fn connection_request(&mut self) -> Flow<SecurityProtocol> {
        self.stage = Stage::ConnectionRequest;
        let persona = Arc::clone(&self.persona);
        let payload = self
            .read_tpkt(persona.timeouts.connection_request_ms)
            .await?;
        let parsed = match &persona.x224.request_scan {
            Some(rules) => x224::parse_connection_request_scanned(&payload, rules),
            None => x224::parse_connection_request(&payload),
        };
        let request = match parsed {
            Ok(r) => r,
            Err(e) => {
                let (kind, err) = match e {
                    ConnectionRequestError::Tpdu(err)
                        if x224::tpdu_code(&payload) != Some(x224::TPDU_CONNECTION_REQUEST) =>
                    {
                        (ViolationKind::UnexpectedTpdu, err)
                    }
                    ConnectionRequestError::Tpdu(err) => (ViolationKind::BadConnectionRequest, err),
                    ConnectionRequestError::Negotiation(err) => {
                        (ViolationKind::BadNegotiationRequest, err)
                    }
                };
                return Err(self.violation(kind, err.to_string(), &payload).await);
            }
        };
        self.client_src_ref = request.src_ref;
        self.negotiation_requested = request.negotiation.is_some();
        self.summary.cookie.clone_from(&request.cookie);
        let requested = request.negotiation.as_ref().map(|n| n.requested_protocols);
        self.summary.requested_protocols = requested;
        let outcome = persona
            .negotiation
            .select(request.negotiation.as_ref())
            .clone();
        let cookie = request.cookie.clone();
        self.emit(RdpEvent::ConnectionRequest {
            raw: payload,
            request,
        });
        if let Some(user) = cookie {
            self.emit(RdpEvent::Credential {
                source: CredentialSource::CookieHint,
                credential: CapturedCredential {
                    mechanism: "rdp-cookie".to_owned(),
                    username: Some(user),
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::None,
                },
                decision: None,
            });
        }

        let x = &persona.x224;
        let dst_ref = match x.confirm_dst_ref {
            RefPolicy::EchoClientSourceRef => self.client_src_ref,
            RefPolicy::Fixed { value } => value,
        };
        // `None`: no Connection Confirm; `Some(None)`: a confirm without `RDP_NEG_RSP` (standard
        // security for a client that sent no `RDP_NEG_REQ`).
        let (response, result) = match outcome {
            SelectionOutcome::Select { protocol, flags }
                if protocol == SecurityProtocol::Rdp && !self.negotiation_requested =>
            {
                let flags = flags.unwrap_or(persona.negotiation.response_flags);
                (Some(None), NegotiationResult::Selected { protocol, flags })
            }
            SelectionOutcome::Select { protocol, flags } => {
                let flags = flags.unwrap_or(persona.negotiation.response_flags);
                (
                    Some(Some(NegotiationResponse::Selected {
                        flags,
                        protocol: protocol.bit(),
                    })),
                    NegotiationResult::Selected { protocol, flags },
                )
            }
            SelectionOutcome::Fail { code } => {
                let failure = NegotiationResponse::Failure {
                    flags: persona.negotiation.failure_flags,
                    code,
                };
                let bare = !self.negotiation_requested
                    && persona.negotiation.bare_confirm_on_failure_without_request;
                (
                    Some((!bare).then_some(failure)),
                    NegotiationResult::Failed { code },
                )
            }
            SelectionOutcome::Disconnect => (None, NegotiationResult::Refused),
        };
        self.summary.negotiation = Some(result.clone());
        self.emit(RdpEvent::Negotiation {
            requested_protocols: requested,
            result: result.clone(),
        });
        if let Some(neg) = response {
            let cc = x224::encode_connection_confirm(
                dst_ref,
                x.confirm_src_ref,
                x.confirm_class_option,
                neg.as_ref(),
            );
            self.send_tpkt(&cc).await?;
        }
        if let (NegotiationResult::Failed { .. }, Some(reason)) =
            (&result, persona.negotiation.after_failure)
        {
            self.send_mcs(&mcs::encode_disconnect_provider_ultimatum(reason))
                .await?;
        }
        match result {
            NegotiationResult::Selected { protocol, .. } => {
                self.selected = Some(protocol);
                Ok(protocol)
            }
            NegotiationResult::Failed { code } => {
                Err(Stop(DisconnectReason::NegotiationFailed { code }))
            }
            NegotiationResult::Refused => Err(Stop(DisconnectReason::Refused)),
        }
    }

    /// When the persona says what answers a client that does not start a TLS handshake,
    /// looks at its first byte and gives it back to the stream.
    async fn expect_client_hello(&mut self) -> Flow<()> {
        /// `ContentType` of a TLS handshake record.
        const HANDSHAKE: u8 = 0x16;
        if self.persona.violations.not_tls_handshake.is_none() {
            return Ok(());
        }
        let mut first = [0u8; 1];
        self.read_exact(&mut first, self.persona.timeouts.tls_handshake_ms)
            .await?;
        if first != [HANDSHAKE] {
            return Err(self
                .violation(
                    ViolationKind::NotTlsHandshake,
                    "not a TLS handshake record",
                    &first,
                )
                .await);
        }
        if let Some(io) = self.io.take() {
            self.io = Some(Box::new(Prefixed::new(first.to_vec(), io)));
        }
        Ok(())
    }

    async fn tls_upgrade(&mut self) -> Flow<()> {
        self.stage = Stage::Tls;
        self.expect_client_hello().await?;
        let (Some(upgrader), Some(io)) = (self.tls.clone(), self.io.take()) else {
            return Err(Stop(DisconnectReason::TlsFailed));
        };
        let conn = self.conn.clone();
        let t = Duration::from_millis(self.persona.timeouts.tls_handshake_ms);
        match tokio::time::timeout(t, upgrader.upgrade(io, &conn)).await {
            Ok(Ok((io, tls))) => {
                self.io = Some(io);
                self.conn.tls = Some(tls.clone());
                self.summary.tls = Some(tls.clone());
                self.emit(RdpEvent::TlsEstablished { tls });
                Ok(())
            }
            Ok(Err(e)) => {
                self.emit(RdpEvent::TlsFailed { error: e.0 });
                Err(Stop(DisconnectReason::TlsFailed))
            }
            Err(_) => {
                self.emit(RdpEvent::TlsFailed {
                    error: "handshake timeout".to_owned(),
                });
                Err(Stop(DisconnectReason::Timeout))
            }
        }
    }

    async fn early_user_authorization(&mut self) -> Flow<()> {
        self.stage = Stage::EarlyUserAuthorization;
        let result = self.persona.early_user_authorization.accepted_result;
        self.write(&result.to_le_bytes()).await?;
        self.emit(RdpEvent::EarlyUserAuthorization { result });
        if result != 0 {
            return Err(Stop(DisconnectReason::AuthorizationDenied));
        }
        Ok(())
    }

    async fn read_mcs_payload(&mut self, bad: ViolationKind) -> Flow<Vec<u8>> {
        let payload = self.read_tpkt(self.persona.timeouts.mcs_message_ms).await?;
        match self.x224_data(&payload) {
            Ok(data) => Ok(data.to_vec()),
            Err(e) => {
                let kind = if x224::tpdu_code(&payload) == Some(x224::TPDU_DATA) {
                    bad
                } else {
                    ViolationKind::UnexpectedTpdu
                };
                Err(self.violation(kind, e.to_string(), &payload).await)
            }
        }
    }

    /// The user data of a client's X.224 Data TPDU.
    fn x224_data<'a>(&self, tpdu: &'a [u8]) -> Result<&'a [u8], crate::codec::DecodeError> {
        if self.persona.mcs.reading.ignore_x224_eot {
            x224::parse_data_any_eot(tpdu).map(|(_, data)| data)
        } else {
            x224::parse_data(tpdu)
        }
    }

    async fn mcs_connect(&mut self) -> Flow<()> {
        self.stage = Stage::McsConnect;
        let persona = Arc::clone(&self.persona);
        let data = self
            .read_mcs_payload(ViolationKind::BadMcsConnectInitial)
            .await?;
        let bad = ViolationKind::BadMcsConnectInitial;
        let rules = persona.mcs.client_data;
        let how = persona.mcs.reading;
        let parsed_initial = if how.skip_domain_parameters {
            mcs::parse_connect_initial_skipping(&data)
        } else if rules.lenient_connect_initial {
            mcs::parse_connect_initial_unbounded(&data).map(|ci| (ci, false))
        } else {
            mcs::parse_connect_initial(&data).map(|ci| (ci, false))
        };
        let (ci, undecoded) = match parsed_initial {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), &data).await),
        };
        if undecoded {
            self.anomaly(
                "connect_initial",
                "domain parameters that do not decode".to_owned(),
                &data,
            );
        }
        let length = ci.user_data.len();
        if how
            .max_user_data_len
            .is_some_and(|max| length == 0 || length > usize::from(max))
        {
            let detail = format!("userData of {length} bytes");
            return Err(self.violation(bad, detail, &[]).await);
        }
        let parsed = match rules.gcc_header_skip {
            None => gcc::parse_conference_create_request(&ci.user_data)
                .and_then(|req| Ok((req.h221_key, gcc::parse_client_data(req.user_data)?)))
                .map_err(|e| e.to_string()),
            Some(skip) => {
                let bytes = usize::from(skip.bytes);
                match ci.user_data.get(bytes..) {
                    Some(blocks) if ci.user_data.len() >= usize::from(skip.min_length) => {
                        // The key is only reported: nothing depends on the header here.
                        let key = gcc::parse_conference_create_request(&ci.user_data)
                            .map_or([0; 4], |req| req.h221_key);
                        Ok((key, gcc::parse_client_data_lenient(blocks)))
                    }
                    _ => Err(format!(
                        "userData of {} bytes is too short",
                        ci.user_data.len()
                    )),
                }
            }
        };
        let (h221_key, cd) = match parsed {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e, &ci.user_data).await),
        };
        // What decides the server's answer, when the persona reads the blocks by offset: the
        // blocks follow the skipped GCC header, or the parsed one.
        let by_offset = rules.by_offset.map(|r| {
            let start = rules
                .gcc_header_skip
                .map(|s| usize::from(s.bytes))
                .or_else(|| {
                    gcc::parse_conference_create_request(&ci.user_data)
                        .ok()
                        .map(|req| ci.user_data.len().saturating_sub(req.user_data.len()))
                });
            reading::read_client_data(
                start
                    .and_then(|n| ci.user_data.get(n..))
                    .unwrap_or_default(),
                &r,
                persona.mcs.network.max_static_channels,
                rules.require_terminated_channel_names,
            )
        });
        self.short_client_data = ci.user_data.len() < usize::from(rules.min_length_after_domain);
        let h221 = String::from_utf8_lossy(&h221_key).into_owned();
        if let Some(core) = &cd.core {
            self.summary.client_name = Some(core.client_name.clone());
            self.summary.client_build = Some(core.client_build);
            self.client_desktop = ClientDesktop {
                width: core.desktop_width,
                height: core.desktop_height,
                color_depth: client_color_depth(core),
            };
        }
        for o in &cd.oddities {
            self.anomaly("client_data", o.clone(), &[]);
        }
        let core_selected = cd.core.as_ref().map(|c| c.server_selected_protocol);
        let client_security = cd
            .security
            .as_ref()
            .map_or((0, 0), |s| (s.encryption_methods, s.ext_encryption_methods));
        let message_requested = cd.message_channel_flags.is_some();
        let multitransport_requested = cd.multitransport_flags.is_some();
        let has_network = cd.network.is_some();
        let declared_channels = cd.network.as_ref().map_or(0, |n| n.channel_count);
        let names: Vec<[u8; 8]> = cd.network.as_ref().map_or_else(Vec::new, |n| {
            n.channels
                .iter()
                .filter(|c| !rules.require_terminated_channel_names || terminated_name(&c.name_raw))
                .map(|c| c.name_raw)
                .collect()
        });
        self.emit(RdpEvent::ClientData {
            connect_initial: Box::new(ci),
            h221_key: h221,
            data: Box::new(cd),
        });
        if rules.require_h221_key && h221_key != gcc::H221_CLIENT_KEY {
            return Err(self.violation(bad, "unexpected H.221 key", &h221_key).await);
        }
        if rules.require_core && core_selected.is_none() {
            return Err(self.violation(bad, "no client core data", &[]).await);
        }
        if rules.by_offset.is_none()
            && rules.refuse_excess_channels
            && declared_channels > u32::from(persona.mcs.network.max_static_channels)
        {
            let detail = format!("{declared_channels} static channels");
            return Err(self
                .violation(ViolationKind::LimitExceeded, detail, &[])
                .await);
        }
        let view = match by_offset {
            None => None,
            Some(Ok(view)) => Some(view),
            Some(Err(detail)) => return Err(self.violation(bad, detail, &[]).await),
        };
        let (has_network, names, limit) = match &view {
            // Every block counts, one by one.
            Some(v) => (v.has_network, v.channels.clone(), usize::MAX),
            None => (
                has_network,
                names,
                usize::from(persona.mcs.network.max_static_channels),
            ),
        };
        if let Some(v) = view {
            self.client_desktop = ClientDesktop {
                width: v.desktop.0,
                height: v.desktop.1,
                color_depth: v.color_depth,
            };
            self.early_capability_flags = v.early_capability_flags;
            self.monitors = v.monitors;
        }
        let selected_bit = self.selected.map_or(0, SecurityProtocol::bit);
        if rules.check_selected_protocol
            && let Some(Some(ssp)) = core_selected
            && ssp != selected_bit
        {
            let detail = format!("client says 0x{ssp:x}, negotiated 0x{selected_bit:x}");
            return Err(self
                .violation(ViolationKind::SelectedProtocolMismatch, detail, &[])
                .await);
        }

        if self.selected == Some(SecurityProtocol::Rdp) {
            self.choose_standard_security(client_security).await?;
        }

        // Channel numbering.
        let m = &persona.mcs;
        let io_channel = m.network.io_channel_id;
        let count = names.len().min(limit);
        let mut next = io_channel.saturating_add(1);
        let mut statics = Vec::with_capacity(count);
        for _ in 0..count {
            statics.push(next);
            next = next.saturating_add(1);
        }
        let message = (m.message_channel && message_requested).then(|| {
            let id = next;
            next = next.saturating_add(1);
            id
        });
        let user = match (m.user_channel_without_client_network, m.user_channel) {
            (Some(value), _) if !has_network => value,
            (_, UserChannel::AfterChannels) => next,
            (_, UserChannel::Fixed { value }) => value,
        };
        let channels = Channels {
            io: io_channel,
            statics,
            message,
            user,
            names,
        };

        let mut blocks = Vec::new();
        for block in &m.block_order {
            let r = match block {
                ServerBlock::Core => gcc::put_server_core(
                    &mut blocks,
                    m.core.version,
                    (m.core.echo_requested_protocols
                        && (self.negotiation_requested || !m.core.echo_only_if_negotiated))
                        .then_some(self.summary.requested_protocols.unwrap_or(0)),
                    m.core.early_capability_flags,
                ),
                ServerBlock::Security => match (&self.std_choice, &persona.standard_security) {
                    (Some(c), Some(ss)) => gcc::put_server_security_standard(
                        &mut blocks,
                        c.method,
                        c.level,
                        &c.server_random,
                        &ss.server_certificate,
                    ),
                    _ => gcc::put_server_security(
                        &mut blocks,
                        m.security.encryption_method,
                        m.security.encryption_level,
                    ),
                },
                ServerBlock::Network => gcc::put_server_network(
                    &mut blocks,
                    channels.io,
                    &channels.statics,
                    m.network.pad_odd_channel_count,
                ),
                ServerBlock::MessageChannel => match channels.message {
                    Some(id) => gcc::put_server_message_channel(&mut blocks, id),
                    None => Ok(()),
                },
                ServerBlock::Multitransport => match m.multitransport_flags {
                    Some(flags) if multitransport_requested => {
                        gcc::put_server_multitransport(&mut blocks, flags)
                    }
                    _ => Ok(()),
                },
            };
            r.map_err(encode_failure)?;
        }
        let mut key = [0u8; 4];
        for (dst, src) in key.iter_mut().zip(m.gcc.h221_key.bytes()) {
            *dst = src;
        }
        let gcc_bytes = gcc::encode_conference_create_response_with(
            &gcc::ConferenceCreateResponse {
                node_id: m.gcc.node_id,
                tag: m.gcc.tag,
                result: m.gcc.result,
                h221_key: key,
                connect_pdu_length: m.gcc.connect_pdu_length,
                user_data: &blocks,
            },
            m.gcc.two_octet_user_data_length,
        )
        .map_err(encode_failure)?;
        let response = mcs::encode_connect_response(
            m.result,
            m.called_connect_id,
            &m.domain_parameters,
            &gcc_bytes,
            m.ber_length_form,
        )
        .map_err(encode_failure)?;
        self.channels = Some(channels);
        self.send_mcs(&response).await
    }

    /// Picks the encryption method of standard RDP security from the client's offer.
    async fn choose_standard_security(&mut self, client: (u32, u32)) -> Flow<()> {
        let persona = Arc::clone(&self.persona);
        let Some(ss) = persona.standard_security.as_ref() else {
            return Err(Stop(DisconnectReason::Refused));
        };
        let (methods, ext_methods) = client;
        let offered = if methods == 0 && ss.use_ext_encryption_methods {
            ext_methods
        } else {
            methods
        };
        let (method, level) = if ss.encryption_level == 0 {
            (0, 0)
        } else {
            match ss
                .method_preference
                .iter()
                .copied()
                .find(|m| ss.announce_without_common_method || offered & m != 0)
            {
                Some(m) => (m, ss.encryption_level),
                None => {
                    let detail = format!(
                        "client offers 0x{methods:08x} (ext 0x{ext_methods:08x}), persona accepts {:?}",
                        ss.method_preference
                    );
                    return Err(self
                        .violation(ViolationKind::NoCommonEncryptionMethod, detail, &[])
                        .await);
                }
            }
        };
        let mut server_random = [0u8; RANDOM_LEN];
        if level > 0 {
            self.env.fill_random(&mut server_random);
        }
        self.summary.encryption_method = Some(method);
        self.emit_ext(RdpExtensionEvent::StandardSecuritySelected {
            client_methods: methods,
            client_ext_methods: ext_methods,
            encryption_method: method,
            encryption_level: level,
            server_random: if level > 0 {
                server_random.to_vec()
            } else {
                Vec::new()
            },
        });
        self.std_choice = Some(StdChoice {
            method,
            level,
            server_random,
        });
        Ok(())
    }

    /// Whether the client must send a Security Exchange PDU before the Client Info PDU.
    fn awaiting_security_exchange(&self) -> bool {
        self.stdsec.is_none()
            && self
                .std_choice
                .as_ref()
                .is_some_and(|c| c.level > 0 && c.method != 0)
    }

    /// Decrypts the client random of the Security Exchange PDU and derives the session keys.
    async fn security_exchange(&mut self, data: &[u8]) -> Flow<()> {
        let bad = ViolationKind::BadSecurityExchange;
        let persona = Arc::clone(&self.persona);
        let (header, body) = match rdp::parse_security_header(data) {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        if header.flags & rdp::sec::EXCHANGE_PKT == 0 {
            let detail = format!(
                "expected the Security Exchange PDU, got flags 0x{:04x}",
                header.flags
            );
            return Err(self.violation(bad, detail, data).await);
        }
        if header.flags & rdp::sec::LICENSE_ENCRYPT_CS != 0 {
            self.client_license_encrypt = true;
        }
        let max = MAX_RSA_MODULUS_LEN.saturating_add(stdsec::EXCHANGE_PADDING);
        let exchange = match rdp::parse_security_exchange(body, max) {
            Ok(x) => x,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        if exchange.trailing > 0 {
            self.anomaly(
                "security_exchange_trailing",
                format!(
                    "{} bytes after the encrypted client random",
                    exchange.trailing
                ),
                data,
            );
        }
        let (Some(ss), Some(choice)) =
            (persona.standard_security.as_ref(), self.std_choice.clone())
        else {
            return Err(Stop(DisconnectReason::Refused));
        };
        let Some(key) = RsaKey::from_persona(&ss.private_key) else {
            return Err(Stop(DisconnectReason::Refused));
        };
        let client_random =
            match stdsec::decrypt_client_random(&key, &exchange.encrypted_client_random) {
                Ok(r) => r,
                Err(e) => return Err(self.violation(bad, e, data).await),
            };
        self.stdsec = Some(if choice.method == ENCRYPTION_METHOD_FIPS {
            StdKeys::Fips(Box::new(FipsSecurity::new(
                &client_random,
                &choice.server_random,
            )))
        } else {
            let Some(strength) = KeyStrength::from_method(choice.method) else {
                return Err(Stop(DisconnectReason::Refused));
            };
            StdKeys::Rc4(Box::new(StandardSecurity::new(
                &client_random,
                &choice.server_random,
                strength,
            )))
        });
        self.client_random = Some(client_random);
        self.emit_ext(RdpExtensionEvent::SecurityExchange {
            flags: header.flags,
            exchange,
            client_random: client_random.to_vec(),
        });
        Ok(())
    }

    /// A tolerant server takes a Client Info PDU where the Security Exchange belongs.
    fn skips_security_exchange(&self, data: &[u8]) -> bool {
        self.persona
            .standard_security
            .as_ref()
            .is_some_and(|ss| ss.tolerate_unencrypted_client)
            && rdp::parse_security_header(data).is_ok_and(|(h, _)| {
                h.flags & (rdp::sec::EXCHANGE_PKT | rdp::sec::INFO_PKT | rdp::sec::ENCRYPT)
                    == rdp::sec::INFO_PKT
            })
    }

    /// The client's Disconnect Provider Ultimatum, answered when the persona does.
    async fn client_disconnected(&mut self, reason: u8) -> Stop {
        if let Some(reply) = self.persona.client_disconnect_reply
            && let Err(stop) = self
                .send_mcs(&mcs::encode_disconnect_provider_ultimatum(reply))
                .await
        {
            return stop;
        }
        Stop(DisconnectReason::ClientDisconnected { reason })
    }

    /// Erect Domain, Attach User and Channel Joins, until the Client Info PDU. Returns whether
    /// the credential was accepted.
    async fn mcs_domain(&mut self, nla_principal: Option<&str>) -> Flow<bool> {
        self.stage = Stage::McsDomain;
        let persona = Arc::clone(&self.persona);
        let m = &persona.mcs;
        let Some(mut channels) = self.channels.clone() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        let sequence = m.domain_sequence;
        let enhanced = self.selected != Some(SecurityProtocol::Rdp);
        let expected_joins =
            (sequence.exact_joins && enhanced).then(|| channels.statics.len().saturating_add(2));
        let too_short = "userData too short, found after the domain sequence";
        let mut joins: usize = 0;
        let mut count: u32 = 0;
        loop {
            count = count.saturating_add(1);
            if count > persona.limits.max_mcs_pdus {
                return Err(self
                    .violation(ViolationKind::LimitExceeded, "too many MCS PDUs", &[])
                    .await);
            }
            let data = self
                .read_mcs_payload(ViolationKind::BadMcsDomainPdu)
                .await?;
            let reading = domain_reading(&m.reading);
            let pdu = match mcs::parse_domain_pdu_with(&data, reading) {
                Ok(p) => p,
                Err(e) => {
                    return Err(self
                        .violation(ViolationKind::BadMcsDomainPdu, e.to_string(), &data)
                        .await);
                }
            };
            if reading.opaque_erect_domain
                && matches!(pdu, DomainPdu::ErectDomainRequest { .. })
                && mcs::parse_domain_pdu(&data).is_err()
            {
                self.anomaly(
                    "erect_domain",
                    "integers that do not decode".to_owned(),
                    &data,
                );
            }
            let option = data.first().is_some_and(|b| b & 0x02 != 0);
            let chosen = (m.reading.option_octets_set_user_id
                && option
                && matches!(
                    pdu,
                    DomainPdu::ErectDomainRequest { .. } | DomainPdu::AttachUserRequest
                ))
            .then(|| data.last_chunk::<2>().map(|c| u16::from_be_bytes(*c)))
            .flatten();
            if let Some(id) = chosen {
                channels.user = id.wrapping_add(1001);
                self.channels = Some(channels.clone());
            }
            if let Some(detail) = sequence_error(&sequence, count, &pdu, &data, &m.reading) {
                return Err(self
                    .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                    .await);
            }
            if let Some(expected) = expected_joins
                && count > 2
                && !matches!(pdu, DomainPdu::DisconnectProviderUltimatum { .. })
                && matches!(pdu, DomainPdu::ChannelJoinRequest { .. }) != (joins < expected)
            {
                let detail = format!("after {joins} of {expected} channel joins");
                return Err(self
                    .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                    .await);
            }
            match pdu {
                DomainPdu::ErectDomainRequest { .. } => {}
                DomainPdu::AttachUserRequest => {
                    let result = m.attach_user_result;
                    let confirm = mcs::encode_attach_user_confirm(
                        result,
                        (result == 0).then_some(channels.user),
                    );
                    self.send_mcs(&confirm).await?;
                    if result != 0 {
                        return Err(Stop(DisconnectReason::Refused));
                    }
                    if self.short_client_data && !enhanced {
                        return Err(self
                            .violation(ViolationKind::BadMcsConnectInitial, too_short, &[])
                            .await);
                    }
                }
                DomainPdu::ChannelJoinRequest {
                    initiator,
                    channel_id,
                } => {
                    if initiator != channels.user {
                        self.anomaly(
                            "channel_join_initiator",
                            format!("initiator {initiator}, assigned {}", channels.user),
                            &data,
                        );
                    }
                    let known = channels.contains(channel_id);
                    let result = if known {
                        0
                    } else {
                        m.join_unknown_channel_result
                    };
                    let confirmed = if sequence.confirm_assigned_initiator && enhanced {
                        channels.user
                    } else {
                        initiator
                    };
                    let confirm = mcs::encode_channel_join_confirm(
                        result,
                        confirmed,
                        channel_id,
                        (result == 0).then_some(channel_id),
                    );
                    self.send_mcs(&confirm).await?;
                    joins = joins.saturating_add(1);
                    if self.short_client_data && expected_joins.is_some_and(|n| joins >= n) {
                        return Err(self
                            .violation(ViolationKind::BadMcsConnectInitial, too_short, &[])
                            .await);
                    }
                }
                DomainPdu::SendDataRequest {
                    channel_id,
                    data: user_data,
                    ..
                } if channel_id == channels.io => {
                    let user_data = user_data.to_vec();
                    if self.awaiting_security_exchange() {
                        if self.skips_security_exchange(&user_data) {
                            self.unkeyed = true;
                        } else {
                            self.security_exchange(&user_data).await?;
                            continue;
                        }
                    }
                    return self.client_info(&user_data, nla_principal).await;
                }
                DomainPdu::SendDataRequest { channel_id, .. } => {
                    let detail = format!("send data on channel {channel_id} before Client Info");
                    return Err(self
                        .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                        .await);
                }
                DomainPdu::DisconnectProviderUltimatum { reason } => {
                    return Err(self.client_disconnected(reason).await);
                }
                DomainPdu::Other { choice } => {
                    let detail = format!("DomainMCSPDU choice {choice}");
                    return Err(self
                        .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                        .await);
                }
            }
        }
    }

    async fn client_info(&mut self, data: &[u8], nla_principal: Option<&str>) -> Flow<bool> {
        let bad = ViolationKind::BadClientInfo;
        let (header, body) = match rdp::parse_security_header(data) {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        if header.flags & rdp::sec::INFO_PKT == 0 {
            let (kind, detail) = if header.flags & rdp::sec::EXCHANGE_PKT != 0 {
                (
                    ViolationKind::UnexpectedMcsPdu,
                    "Security Exchange PDU under enhanced security",
                )
            } else {
                (bad, "expected Client Info PDU")
            };
            return Err(self.violation(kind, detail, data).await);
        }
        if header.flags & rdp::sec::LICENSE_ENCRYPT_CS != 0 {
            self.client_license_encrypt = true;
        }
        let plain;
        let body = if header.flags & rdp::sec::ENCRYPT != 0 {
            if self.stdsec.is_none() {
                return Err(self
                    .violation(bad, "encrypted Client Info without standard security", data)
                    .await);
            }
            plain = self.decrypt_body(header, body, data).await?;
            plain.as_slice()
        } else {
            if self.stdsec.is_some() {
                let tolerated = self
                    .persona
                    .standard_security
                    .as_ref()
                    .is_some_and(|ss| ss.tolerate_unencrypted_client);
                if !tolerated {
                    return Err(self
                        .violation(
                            ViolationKind::BadEncryptedPdu,
                            "unencrypted Client Info under standard security",
                            data,
                        )
                        .await);
                }
                self.anomaly("unencrypted_pdu", "Client Info without SEC_ENCRYPT", &[]);
            }
            body
        };
        // The five strings are evidence as soon as they are whole, whatever follows them.
        let (info, after) = match rdp::parse_client_info(body) {
            Ok(i) => (i, None),
            Err(e) => match rdp::parse_client_info_strings(body) {
                Ok(i) => (i, Some(e.to_string())),
                Err(_) => return Err(self.violation(bad, e.to_string(), data).await),
            },
        };
        self.client_info_flags = info.flags;
        self.client_user = non_empty(&info.user_name);
        let rules = self.persona.client_info;
        let refused = rules.and_then(|r| reading::client_info_refusal(&r, info.flags, body));
        // A server that reads the extended packet only under a flag does not care about
        // what it cannot read without it.
        let gated = rules.and_then(|r| r.extended);
        let refused = refused.or(after.filter(|_| gated.is_none()));
        if let Some(detail) = refused {
            // What was sent is evidence even though the server never answers it.
            let credential = self.client_info_credential(&info);
            self.emit(RdpEvent::ClientInfo {
                info: Box::new(info),
            });
            self.emit(RdpEvent::Credential {
                source: CredentialSource::ClientInfo,
                credential,
                decision: None,
            });
            return Err(self.violation(bad, detail, &[]).await);
        }
        for o in &info.oddities {
            self.anomaly("client_info", o.clone(), &[]);
        }
        let credential = self.client_info_credential(&info);
        let cookie = info
            .extended
            .as_ref()
            .and_then(|e| e.auto_reconnect_cookie.clone());
        self.emit(RdpEvent::ClientInfo {
            info: Box::new(info),
        });
        let (decision, accepted) = match nla_principal {
            // Already authenticated by CredSSP: the Client Info PDU is informational.
            Some(_) => (None, true),
            // Nothing is decided for a client that cannot be told.
            None if self.lost.is_some() => (None, false),
            None => {
                let decision = self
                    .auth
                    .check(&self.conn, crate::SERVICE, &credential)
                    .await;
                if let AuthDecision::Accept { principal } = &decision {
                    self.summary.authenticated_principal = Some(principal.clone());
                }
                let accepted = matches!(decision, AuthDecision::Accept { .. });
                (Some(decision), accepted)
            }
        };
        self.emit(RdpEvent::Credential {
            source: CredentialSource::ClientInfo,
            credential,
            decision,
        });
        // A valid auto-reconnect cookie gives the session back whatever the password.
        let owner = cookie.and_then(|c| self.reconnect(&c));
        let answering = self.lost.is_none();
        let connected = match owner {
            Some(owner) if !accepted && answering => {
                self.summary.authenticated_principal = Some(owner);
                true
            }
            _ => accepted,
        };
        // Whoever connects to a session ends its cookie ([MS-RDPBCGR] 1.3.1.5): from here on
        // only one issued afterwards is accepted.
        if connected
            && answering
            && let Some(principal) = &self.summary.authenticated_principal
            && let Some(store) = self.handler.reconnect_store()
        {
            store.flush(principal);
        }
        Ok(connected)
    }

    /// Checks and reports a presented auto-reconnect cookie; the principal of a valid one.
    fn reconnect(&mut self, cookie: &AutoReconnectCookie) -> Option<String> {
        // Zeros under enhanced security, where the client sends no random (5.5).
        let random = self.client_random.unwrap_or_default();
        let store = self.handler.reconnect_store();
        let (outcome, principal) = reconnect::check(store.as_deref(), cookie, &random);
        self.emit_ext(RdpExtensionEvent::AutoReconnectChecked {
            logon_id: cookie.logon_id,
            outcome,
            principal: principal.clone(),
        });
        principal
    }

    fn client_info_credential(&self, info: &ClientInfo) -> CapturedCredential {
        let secret = if !info.password_present {
            CapturedSecret::None
        } else if info.is_unicode() {
            match utf16le_strict(&info.password) {
                Some(password) => CapturedSecret::Plaintext { password },
                None => CapturedSecret::PlaintextBytes {
                    password: info.password.clone(),
                },
            }
        } else {
            match String::from_utf8(info.password.clone()) {
                Ok(password) => CapturedSecret::Plaintext { password },
                Err(e) => CapturedSecret::PlaintextBytes {
                    password: e.into_bytes(),
                },
            }
        };
        CapturedCredential {
            mechanism: "rdp-client-info".to_owned(),
            username: non_empty(&info.user_name),
            domain: non_empty(&info.domain),
            workstation: self.summary.client_name.clone(),
            secret,
        }
    }

    async fn licensing(&mut self) -> Flow<()> {
        self.stage = Stage::Licensing;
        let persona = Arc::clone(&self.persona);
        if let LicensingPersona::ErrorAlert(alert) = &persona.licensing {
            let encrypt = match (&persona.standard_security, &self.std_choice) {
                (Some(ss), Some(c)) if c.level >= 2 && self.stdsec.is_some() => {
                    match ss.license_encryption {
                        LicenseEncryption::Never => None,
                        LicenseEncryption::Always => Some(ss.secure_checksum),
                        LicenseEncryption::WhenClientRequests => {
                            self.client_license_encrypt.then_some(ss.secure_checksum)
                        }
                    }
                }
                _ => None,
            };
            let pdu = match (encrypt, self.stdsec.as_mut()) {
                (Some(salted), Some(keys)) => keys.seal(
                    alert.security_flags,
                    alert.security_flags_hi,
                    &rdp::encode_license_error_body(alert),
                    salted,
                ),
                _ => rdp::encode_license_error(alert),
            };
            self.send_on_io_channel(&pdu).await?;
        }
        Ok(())
    }

    /// RDSTLS inside TLS: Capabilities, the client's Authentication Request, the Authentication
    /// Response. Returns the principal when the policy accepted the credential.
    async fn rdstls(&mut self) -> Flow<Option<String>> {
        self.stage = Stage::Rdstls;
        let persona = Arc::clone(&self.persona);
        let Some(r) = persona.rdstls.as_ref() else {
            return Err(Stop(DisconnectReason::Refused));
        };
        self.write(&rdstls::encode_capabilities(
            r.version,
            r.supported_versions,
        ))
        .await?;
        self.emit_ext(RdpExtensionEvent::RdstlsCapabilities {
            version: r.version,
            supported_versions: r.supported_versions,
        });
        let raw = self.read_rdstls_request().await?;
        let bad = ViolationKind::BadRdstlsMessage;
        let (header, request) = match rdstls::parse_auth_request(&raw) {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), &raw).await),
        };
        self.emit_ext(RdpExtensionEvent::RdstlsAuthRequest {
            request: request.summary(header),
        });
        let principal = match &request {
            rdstls::RdstlsAuthRequest::Password {
                user_name,
                domain,
                password,
                ..
            } => {
                let credential = CapturedCredential {
                    mechanism: "rdstls".to_owned(),
                    username: non_empty(&utf16le_lossy(user_name)),
                    domain: non_empty(&utf16le_lossy(domain)),
                    workstation: None,
                    secret: CapturedSecret::Hash {
                        scheme: "rdstls-redirection-password".to_owned(),
                        value: hex::encode(password),
                    },
                };
                let decision = if self.lost.is_some() {
                    None
                } else {
                    Some(
                        self.auth
                            .check(&self.conn, crate::SERVICE, &credential)
                            .await,
                    )
                };
                let principal = match &decision {
                    Some(AuthDecision::Accept { principal }) => Some(principal.clone()),
                    Some(AuthDecision::Reject) | None => None,
                };
                self.emit(RdpEvent::Credential {
                    source: CredentialSource::Rdstls,
                    credential,
                    decision,
                });
                principal
            }
            rdstls::RdstlsAuthRequest::AutoReconnect { cookie, .. } => {
                self.reconnect(&AutoReconnectCookie::parse(cookie))
            }
        };
        let result_code = if principal.is_some() {
            r.accepted_result
        } else {
            r.rejected_result
        };
        self.write(&rdstls::encode_auth_response(r.version, result_code))
            .await?;
        self.emit_ext(RdpExtensionEvent::RdstlsAuthResponse { result_code });
        match principal {
            Some(p) => {
                self.summary.authenticated_principal = Some(p.clone());
                Ok(Some(p))
            }
            None if r.close_after_rejection => Err(Stop(DisconnectReason::AuthenticationFailed)),
            None => Ok(None),
        }
    }

    /// Reads one RDSTLS Authentication Request (the PDU has no length field: its fields are
    /// read one by one, each bounded by the persona's limit).
    async fn read_rdstls_request(&mut self) -> Flow<Vec<u8>> {
        let persona = Arc::clone(&self.persona);
        let t = persona.timeouts.credssp_message_ms;
        let bad = ViolationKind::BadRdstlsMessage;
        let mut raw = vec![0u8; rdstls::HEADER_LEN];
        self.read_exact(&mut raw, t).await?;
        let header = match rdstls::parse_header(&raw) {
            Ok(h) => h,
            Err(e) => return Err(self.violation(bad, e.to_string(), &raw).await),
        };
        if header.pdu_type != rdstls::TYPE_AUTHREQ {
            let detail = format!(
                "PduType 0x{:04x}, expected an authentication request",
                header.pdu_type
            );
            return Err(self.violation(bad, detail, &raw).await);
        }
        let fields = match header.data_type {
            rdstls::DATA_PASSWORD_CREDS => 4,
            rdstls::DATA_AUTORECONNECT_COOKIE => {
                let mut session_id = [0u8; 4];
                self.read_exact(&mut session_id, t).await?;
                raw.extend_from_slice(&session_id);
                1
            }
            other => {
                let detail = format!("DataType 0x{other:04x} in an authentication request");
                return Err(self.violation(bad, detail, &raw).await);
            }
        };
        for _ in 0..fields {
            let mut len = [0u8; 2];
            self.read_exact(&mut len, t).await?;
            raw.extend_from_slice(&len);
            let n = u16::from_le_bytes(len);
            if n > persona.limits.max_rdstls_field_len {
                let detail = format!("RDSTLS field of {n} bytes");
                return Err(self
                    .violation(ViolationKind::LimitExceeded, detail, &raw)
                    .await);
            }
            let start = raw.len();
            raw.resize(start.saturating_add(usize::from(n)), 0);
            if let Some(field) = raw.get_mut(start..) {
                self.read_exact(field, t).await?;
            }
        }
        Ok(raw)
    }

    /// Reads a TPKT or fast-path frame.
    async fn read_frame(&mut self, timeout_ms: u64) -> Flow<Frame> {
        let mut first = [0u8; 1];
        self.read_exact(&mut first, timeout_ms).await?;
        let [b0] = first;
        if b0 == tpkt::VERSION {
            let mut header = [b0, 0, 0, 0];
            if let Some(rest) = header.get_mut(1..) {
                self.read_exact(rest, timeout_ms).await?;
            }
            let total = match tpkt::parse_header(header) {
                Ok(n) => n,
                Err(e) => {
                    return Err(self
                        .violation(ViolationKind::BadTpktLength, e.to_string(), &header)
                        .await);
                }
            };
            let mut payload = vec![0u8; total.saturating_sub(tpkt::HEADER_LEN)];
            self.read_exact(&mut payload, timeout_ms).await?;
            return Ok(Frame::Slow(payload));
        }
        let any = self
            .persona
            .activation
            .as_ref()
            .is_some_and(|a| a.reading.any_first_octet_is_fast_path);
        if b0 & 0x03 != 0 && !any {
            return Err(self
                .violation(ViolationKind::NotTpkt, "neither TPKT nor fast-path", &first)
                .await);
        }
        let mut l1 = [0u8; 1];
        self.read_exact(&mut l1, timeout_ms).await?;
        let [len1] = l1;
        let (length, header_len) = if len1 & 0x80 != 0 {
            let mut l2 = [0u8; 1];
            self.read_exact(&mut l2, timeout_ms).await?;
            let [len2] = l2;
            ((usize::from(len1 & 0x7F) << 8) | usize::from(len2), 3usize)
        } else {
            (usize::from(len1), 2usize)
        };
        let least = self.persona.activation.as_ref().map_or(0, |a| {
            usize::from(a.reading.fast_path_min_len_before_activation)
        });
        if !self.summary.activated && length < least {
            let detail = format!("fast-path length {length}");
            return Err(self
                .violation(ViolationKind::BadTpktLength, detail, &[b0, len1])
                .await);
        }
        let body_len = match length.checked_sub(header_len) {
            Some(n) => n,
            None if any => {
                let detail = format!("fast-path length {length}");
                self.anomaly("fast_path_length", detail, &[b0, len1]);
                0
            }
            None => {
                let detail = format!("fast-path length {length}");
                return Err(self
                    .violation(ViolationKind::BadTpktLength, detail, &[b0, len1])
                    .await);
            }
        };
        let mut body = vec![0u8; body_len];
        self.read_exact(&mut body, timeout_ms).await?;
        Ok(Frame::Fast { header: b0, body })
    }

    /// Capability exchange and connection finalisation (Demand Active, Confirm Active, the
    /// finalisation PDUs), when the persona defines them; then, if the persona holds the
    /// session, what the connected client sends.
    async fn activation(&mut self, accepted: bool) -> Flow<()> {
        let persona = Arc::clone(&self.persona);
        let Some(a) = persona.activation.as_ref() else {
            return Ok(());
        };
        if a.only_when_accepted && !accepted {
            return Ok(());
        }
        self.stage = Stage::Activation;
        let Some(channels) = self.channels.clone() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        let capability_sets = self.capability_sets(a, &channels);
        let demand = activation::encode_demand_active(&DemandActive {
            pdu_source: if a.source_is_user_channel {
                channels.user
            } else {
                a.pdu_source
            },
            share_id: a.share_id,
            source_descriptor: &a.source_descriptor,
            pad2_octets: a.pad2_octets,
            capability_sets: capability_sets
                .iter()
                .map(|(t, data)| (*t, data.as_slice()))
                .collect(),
            session_id: a.session_id,
        })
        .map_err(encode_failure)?;
        self.send_protected(&demand).await?;
        self.emit_ext(RdpExtensionEvent::DemandActiveSent {
            share_id: a.share_id,
            capability_sets: capability_sets.len(),
        });
        if let Some(layout) = a.monitor_layout
            && self.early_capability_flags & layout.client_early_capability_flag != 0
            && !self.monitors.is_empty()
        {
            let payload = monitor_layout_payload(&self.monitors);
            self.send_share_data_from(layout.pdu_type2, &payload, Some(layout.pdu_source))
                .await?;
        }
        self.fast_path_output = a.reading.assume_fast_path_output;
        let bad = ViolationKind::BadActivationPdu;
        let mut count: u32 = 0;
        let mut held: u32 = 0;
        loop {
            // Past the activation the session is held: other limits apply.
            let hold = a.hold.filter(|_| self.summary.activated);
            let (seen, most, t) = match hold {
                Some(h) => (&mut held, h.max_client_pdus, h.idle_ms),
                None => (
                    &mut count,
                    a.max_client_pdus,
                    persona.timeouts.mcs_message_ms,
                ),
            };
            *seen = seen.saturating_add(1);
            if *seen > most {
                return Err(self
                    .violation(
                        ViolationKind::LimitExceeded,
                        "too many activation PDUs",
                        &[],
                    )
                    .await);
            }
            let payload = match self.read_frame(t).await? {
                Frame::Fast { header, body } => {
                    if self.deaf {
                        self.check_deaf()?;
                        continue;
                    }
                    self.fast_path(header, &body).await?;
                    continue;
                }
                Frame::Slow(payload) => payload,
            };
            if self.deaf {
                self.check_deaf()?;
                continue;
            }
            let data = match self.x224_data(&payload) {
                Ok(d) => d.to_vec(),
                Err(e) => {
                    let kind = if x224::tpdu_code(&payload) == Some(x224::TPDU_DATA) {
                        bad
                    } else {
                        ViolationKind::UnexpectedTpdu
                    };
                    return Err(self.violation(kind, e.to_string(), &payload).await);
                }
            };
            let pdu = match mcs::parse_domain_pdu_with(&data, domain_reading(&persona.mcs.reading))
            {
                Ok(p) => p,
                Err(e) => {
                    return Err(self
                        .violation(ViolationKind::BadMcsDomainPdu, e.to_string(), &data)
                        .await);
                }
            };
            let user_data = match pdu {
                DomainPdu::SendDataRequest {
                    channel_id,
                    data: user_data,
                    ..
                } => {
                    let user_data = user_data.to_vec();
                    if channel_id != channels.io {
                        // Virtual channel traffic: decrypted only to keep the key stream in
                        // step.
                        let ignored = a.reading.ignore_unknown_channels && user_data.len() >= 4;
                        if channels.contains(channel_id) || ignored {
                            if !channels.contains(channel_id) {
                                self.anomaly(
                                    "unassigned_channel",
                                    format!("send data on unassigned channel {channel_id}"),
                                    &data,
                                );
                            }
                            self.unprotect(&user_data, bad).await?;
                            continue;
                        }
                        let detail = format!("send data on unassigned channel {channel_id}");
                        return Err(self
                            .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                            .await);
                    }
                    user_data
                }
                DomainPdu::DisconnectProviderUltimatum { reason } => {
                    return Err(self.client_disconnected(reason).await);
                }
                other => {
                    let detail = format!("{other:?} during the activation");
                    return Err(self
                        .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                        .await);
                }
            };
            let plain = self.unprotect(&user_data, bad).await?;
            let mut rest = plain.as_slice();
            loop {
                let (one, after) = if a.reading.several_share_pdus {
                    match share_pdu_of(rest) {
                        Some(split) => split,
                        None => {
                            return Err(self
                                .violation(bad, "bad share control totalLength", rest)
                                .await);
                        }
                    }
                } else {
                    (rest, &[][..])
                };
                rest = after;
                match self.share_pdu(a, &channels, one, count).await? {
                    ShareOutcome::Next if !rest.is_empty() => {}
                    ShareOutcome::Next | ShareOutcome::DropRest => break,
                    ShareOutcome::Leave => return Ok(()),
                }
            }
        }
    }

    /// A PDU arrived after the server stopped processing: over TLS that ends the connection.
    fn check_deaf(&self) -> Flow<()> {
        if self.stdsec.is_none() && !self.unkeyed {
            return Err(Stop(DisconnectReason::Refused));
        }
        Ok(())
    }

    /// Something the server cannot use was met before the activation was complete.
    fn met_bad_pdu(&mut self, a: &ActivationPersona) {
        if a.reading.deaf_after_bad_pdu_before_activation && !self.summary.activated {
            self.deaf = true;
        }
    }

    /// One Share Control PDU of the activation phase, and what the server sends for it.
    async fn share_pdu(
        &mut self,
        a: &ActivationPersona,
        channels: &Channels,
        plain: &[u8],
        count: u32,
    ) -> Flow<ShareOutcome> {
        let bad = ViolationKind::BadActivationPdu;
        let lenient = a.reading.ignore_bad_pdus;
        if lenient && let Some(reason) = unusable_data_pdu(plain) {
            self.anomaly("activation_pdu", reason.to_owned(), plain);
            self.met_bad_pdu(a);
            return Ok(ShareOutcome::DropRest);
        }
        let share = match activation::parse_client_share_pdu(plain) {
            Ok(p) => p,
            Err(e) if lenient => match short_font_list(plain) {
                Some(p) => p,
                None => {
                    self.anomaly("activation_pdu", e.to_string(), plain);
                    return Ok(ShareOutcome::Next);
                }
            },
            Err(e) => return Err(self.violation(bad, e.to_string(), plain).await),
        };
        let trigger = match share {
            ClientSharePdu::ConfirmActive(confirm) => {
                if confirm.share_id != a.share_id {
                    self.anomaly(
                        "confirm_active_share_id",
                        format!(
                            "shareId 0x{:08x}, sent 0x{:08x}",
                            confirm.share_id, a.share_id
                        ),
                        &[],
                    );
                }
                for o in &confirm.oddities {
                    self.anomaly("confirm_active", o.clone(), &[]);
                }
                self.fast_path_output = confirm
                    .general
                    .as_ref()
                    .and_then(|g| g.extra_flags)
                    .map_or(a.reading.assume_fast_path_output, |f| {
                        f & FASTPATH_OUTPUT_SUPPORTED != 0
                    });
                self.emit_ext(RdpExtensionEvent::ConfirmActive { confirm });
                Some(ClientActivationPdu::ConfirmActive)
            }
            ClientSharePdu::Data(pdu) => {
                let values = &a.reading.font_list_values;
                let trigger = match (&pdu.detail, pdu.pdu_type2) {
                    (ClientDataDetail::Synchronize { .. }, _) => {
                        Some(ClientActivationPdu::Synchronize)
                    }
                    (ClientDataDetail::Control { action, .. }, _)
                        if *action == activation::CTRLACTION_COOPERATE =>
                    {
                        Some(ClientActivationPdu::ControlCooperate)
                    }
                    (ClientDataDetail::Control { action, .. }, _)
                        if *action == activation::CTRLACTION_REQUEST_CONTROL =>
                    {
                        Some(ClientActivationPdu::ControlRequestControl)
                    }
                    (ClientDataDetail::FontList { list_flags, .. }, _)
                        if if values.is_empty() {
                            list_flags & a.font_list_flags == a.font_list_flags
                        } else {
                            values.contains(list_flags)
                        } =>
                    {
                        Some(ClientActivationPdu::FontList)
                    }
                    (_, activation::PDUTYPE2_PERSISTENT_KEY_LIST) => {
                        Some(ClientActivationPdu::PersistentKeyList)
                    }
                    _ => None,
                };
                let shutdown = pdu.pdu_type2 == activation::PDUTYPE2_SHUTDOWN_REQUEST;
                self.typed_input(&pdu.detail);
                self.emit_ext(RdpExtensionEvent::ActivationPdu { pdu });
                if shutdown {
                    if a.deny_shutdown_requests {
                        self.send_share_data(activation::PDUTYPE2_SHUTDOWN_DENIED, &[])
                            .await?;
                        return Ok(ShareOutcome::Next);
                    }
                    // The client is leaving: the persona's ending follows.
                    return Ok(ShareOutcome::Leave);
                }
                trigger
            }
            ClientSharePdu::Flow => None,
            ClientSharePdu::Other { header } => {
                self.anomaly(
                    "activation_pdu_type",
                    format!("share control pduType 0x{:04x}", header.pdu_type),
                    plain,
                );
                None
            }
        };
        let Some(trigger) = trigger else {
            return Ok(ShareOutcome::Next);
        };
        self.finalisation_steps(a, trigger, channels).await?;
        if trigger == a.complete_after && !self.summary.activated {
            self.summary.activated = true;
            self.emit_ext(RdpExtensionEvent::ActivationComplete { client_pdus: count });
            if a.hold.is_none() {
                return Ok(ShareOutcome::Leave);
            }
        }
        Ok(ShareOutcome::Next)
    }

    /// Reassembles typed text and reports it when `ENTER` ends it.
    fn typed_input(&mut self, detail: &ClientDataDetail) {
        let wanted = self
            .persona
            .activation
            .as_ref()
            .is_some_and(|a| a.capture_typed_credentials);
        let ClientDataDetail::Input { events, .. } = detail else {
            return;
        };
        let most = self.persona.limits.max_typed_credentials;
        for &event in events.iter().filter(|_| wanted) {
            let Some(mut fields) = self.typed.push(event) else {
                continue;
            };
            if self.typed_reported >= most {
                if self.typed_reported == most {
                    self.typed_reported = most.saturating_add(1);
                    let detail = format!("{most} typed credentials reported; no more are");
                    self.anomaly("typed_credentials_limit", detail, &[]);
                }
                continue;
            }
            self.typed_reported = self.typed_reported.saturating_add(1);
            let password = fields.pop().unwrap_or_default();
            // With one field only, the user name is the one the window started with.
            let username = fields
                .pop()
                .filter(|f| !f.is_empty())
                .or_else(|| self.client_user.clone());
            self.emit(RdpEvent::Credential {
                source: CredentialSource::LoginWindow,
                credential: CapturedCredential {
                    mechanism: "rdp-keystrokes".to_owned(),
                    username,
                    domain: None,
                    workstation: self.summary.client_name.clone(),
                    secret: CapturedSecret::Plaintext { password },
                },
                decision: None,
            });
        }
    }

    /// The capability sets of the Demand Active PDU for this client.
    fn capability_sets(&self, a: &ActivationPersona, channels: &Channels) -> Vec<(u16, Vec<u8>)> {
        let desktop = self.client_desktop;
        a.capability_sets
            .iter()
            .filter(|c| {
                c.client_info_flags
                    .is_none_or(|mask| self.client_info_flags & mask != 0)
            })
            .map(|c| {
                let mut data = c.data.clone();
                for patch in &c.patches {
                    let two = |v: u16| v.to_le_bytes().to_vec();
                    let value = match patch.value {
                        PatchValue::UserChannel => two(channels.user),
                        PatchValue::DesktopWidth => two(desktop.width),
                        PatchValue::DesktopHeight => two(desktop.height),
                        PatchValue::ColorDepth { max } => two(desktop.color_depth.min(max)),
                        PatchValue::TiledScreenBytes {
                            tile,
                            bytes_per_tile,
                            extra_bytes,
                            tile_limit,
                            beyond_value,
                        } => {
                            let tile = u32::from(tile.max(1));
                            let tiles = u32::from(desktop.width)
                                .div_ceil(tile)
                                .saturating_mul(u32::from(desktop.height).div_ceil(tile));
                            if tile_limit.is_some_and(|limit| tiles >= limit) {
                                beyond_value
                            } else {
                                tiles
                                    .saturating_mul(bytes_per_tile)
                                    .saturating_add(extra_bytes)
                            }
                            .to_le_bytes()
                            .to_vec()
                        }
                    };
                    let start = usize::from(patch.offset);
                    if let Some(at) = data.get_mut(start..start.saturating_add(value.len())) {
                        at.copy_from_slice(&value);
                    }
                }
                (c.capability_type, data)
            })
            .collect()
    }

    /// Sends a server Share Data PDU of type `pdu_type2`.
    async fn send_share_data(&mut self, pdu_type2: u8, payload: &[u8]) -> Flow<()> {
        self.send_share_data_from(pdu_type2, payload, None).await
    }

    /// [`Self::send_share_data`] with another `pduSource` when `source` is given.
    async fn send_share_data_from(
        &mut self,
        pdu_type2: u8,
        payload: &[u8],
        source: Option<u16>,
    ) -> Flow<()> {
        let mut header = self.persona.mcs.share;
        let activation = self.persona.activation.as_ref();
        if activation.is_some_and(|a| a.source_is_user_channel)
            && let Some(c) = &self.channels
        {
            header.pdu_source = c.user;
        }
        if let Some(source) = source {
            header.pdu_source = source;
        }
        let compressed = activation.is_some_and(|a| a.compressed_length_is_total);
        let mut pdu = rdp::encode_share_data(&header, pdu_type2, payload)
            .ok_or_else(|| encode_failure(EncodeError("share data pdu")))?;
        if compressed {
            // totalLength, at the start, again in compressedLength.
            let total = pdu.get(..2).unwrap_or_default().to_vec();
            if let Some(field) = pdu.get_mut(16..18) {
                field.copy_from_slice(&total);
            }
        }
        self.send_protected(&pdu).await
    }

    /// Sends a fast-path output PDU carrying one update of `code` with `data`.
    async fn send_fast_path_update(&mut self, code: u8, data: &[u8]) -> Flow<()> {
        let size =
            u16::try_from(data.len()).map_err(|_| encode_failure(EncodeError("fast-path")))?;
        let compression = self
            .persona
            .activation
            .as_ref()
            .and_then(|a| a.fast_path_compression_flag)
            .is_some_and(|f| self.client_info_flags & f != 0);
        let mut update = if compression {
            // FASTPATH_OUTPUT_COMPRESSION_USED, then compressionFlags 0: not compressed.
            vec![(code & 0x0F) | 0x80, 0]
        } else {
            vec![code & 0x0F]
        };
        update.extend_from_slice(&size.to_le_bytes());
        update.extend_from_slice(data);
        let persona = Arc::clone(&self.persona);
        let level = self.std_choice.as_ref().map_or(0, |c| c.level);
        let salted = persona
            .standard_security
            .as_ref()
            .is_some_and(|ss| ss.secure_checksum);
        let mut security = 0u8;
        let mut body = Vec::with_capacity(update.len().saturating_add(12));
        if level > 1 && self.unkeyed {
            security = FASTPATH_ENCRYPTED;
            body.extend_from_slice(&stdsec::unkeyed_mac(&update));
            body.extend_from_slice(&update);
        } else if let Some(keys) = self.stdsec.as_mut().filter(|_| level > 1) {
            security = FASTPATH_ENCRYPTED;
            match keys {
                StdKeys::Rc4(keys) => {
                    if salted {
                        security |= FASTPATH_SECURE_CHECKSUM;
                    }
                    let (mac, cipher) = keys.encrypt(&update, salted);
                    body.extend_from_slice(&mac);
                    body.extend_from_slice(&cipher);
                }
                StdKeys::Fips(keys) => {
                    let (mac, padlen, cipher) = keys.encrypt(&update);
                    body.extend_from_slice(&rdp::FIPS_HEADER_LEN.to_le_bytes());
                    body.extend_from_slice(&[rdp::FIPS_VERSION, padlen]);
                    body.extend_from_slice(&mac);
                    body.extend_from_slice(&cipher);
                }
            }
        } else {
            body = update;
        }
        // The length is always written in two octets and counts the whole PDU.
        let total = u16::try_from(body.len().saturating_add(3))
            .ok()
            .filter(|&n| n < 0x8000)
            .ok_or_else(|| encode_failure(EncodeError("fast-path")))?;
        let mut pdu = vec![security << 6];
        pdu.extend_from_slice(&(total | 0x8000).to_be_bytes());
        pdu.extend_from_slice(&body);
        self.write(&pdu).await
    }

    /// A fast-path input PDU: decrypted when protected, its events reported.
    async fn fast_path(&mut self, header: u8, body: &[u8]) -> Flow<()> {
        let flags = header >> 6;
        let plain = if flags & FASTPATH_ENCRYPTED != 0 {
            let mut sec_flags = rdp::sec::ENCRYPT;
            if flags & FASTPATH_SECURE_CHECKSUM != 0 {
                sec_flags |= rdp::sec::SECURE_CHECKSUM;
            }
            let h = rdp::SecurityHeader {
                flags: sec_flags,
                flags_hi: 0,
            };
            self.decrypt_body(h, body, body).await?
        } else {
            body.to_vec()
        };
        self.emit_ext(RdpExtensionEvent::FastPathPdu {
            header,
            length: body.len(),
        });
        let least = persona_zero_events(&self.persona);
        if (header >> 2) & 0x0F == 0 && plain.len() < usize::from(least) {
            return Err(self
                .violation(
                    ViolationKind::BadActivationPdu,
                    "fast-path input too short for its event count",
                    &plain,
                )
                .await);
        }
        // numEvents is in the header, or in a byte of its own when zero there.
        let (count, events) = match ((header >> 2) & 0x0F, plain.split_first()) {
            (0, Some((&n, rest))) => (n, rest),
            (n, _) => (n, plain.as_slice()),
        };
        match activation::parse_fast_path_input(events, count) {
            Ok(events) if !events.is_empty() => {
                let detail = ClientDataDetail::Input {
                    fast_path: true,
                    events,
                };
                self.typed_input(&detail);
                self.emit_ext(RdpExtensionEvent::ActivationPdu {
                    pdu: ClientDataPdu {
                        share_id: 0,
                        stream_id: 0,
                        pdu_type2: activation::PDUTYPE2_INPUT,
                        compressed_type: 0,
                        detail,
                    },
                });
            }
            Ok(_) => {}
            Err(e) => {
                self.anomaly("fast_path_input", e.to_string(), &plain);
                let persona = Arc::clone(&self.persona);
                if let Some(a) = persona.activation.as_ref()
                    && input_runs_out(events, count)
                {
                    self.met_bad_pdu(a);
                }
            }
        }
        Ok(())
    }

    /// Sends the server PDUs the persona plays after `trigger`.
    async fn finalisation_steps(
        &mut self,
        a: &ActivationPersona,
        trigger: ClientActivationPdu,
        channels: &Channels,
    ) -> Flow<()> {
        let persona = Arc::clone(&self.persona);
        let id = |source: IdSource| -> u32 {
            match source {
                IdSource::Fixed { value } => value,
                IdSource::UserChannel => u32::from(channels.user),
                IdSource::ServerInitiator => u32::from(persona.mcs.server_initiator),
                IdSource::IoChannel => u32::from(channels.io),
            }
        };
        let low16 = |v: u32| u16::try_from(v & 0xFFFF).unwrap_or(u16::MAX);
        for (index, step) in a
            .finalisation
            .iter()
            .enumerate()
            .filter(|(_, s)| s.after == trigger)
        {
            let (pdu_type2, payload) = match &step.send {
                ServerActivationPdu::Synchronize {
                    message_type,
                    target_user,
                } => (
                    activation::PDUTYPE2_SYNCHRONIZE,
                    activation::synchronize_payload(*message_type, low16(id(*target_user))),
                ),
                ServerActivationPdu::Control {
                    action,
                    grant_id,
                    control_id,
                } => (
                    activation::PDUTYPE2_CONTROL,
                    activation::control_payload(*action, low16(id(*grant_id)), id(*control_id)),
                ),
                ServerActivationPdu::FontMap {
                    number_entries,
                    total_num_entries,
                    map_flags,
                    entry_size,
                } => (
                    activation::PDUTYPE2_FONTMAP,
                    activation::font_map_payload(
                        *number_entries,
                        *total_num_entries,
                        *map_flags,
                        *entry_size,
                    ),
                ),
                ServerActivationPdu::Raw { pdu_type2, payload } => (*pdu_type2, payload.clone()),
                ServerActivationPdu::UpdateSynchronize => {
                    if self.fast_path_output {
                        self.send_fast_path_update(
                            activation::FASTPATH_UPDATETYPE_SYNCHRONIZE,
                            &[],
                        )
                        .await?;
                        continue;
                    }
                    let mut payload = activation::UPDATETYPE_SYNCHRONIZE.to_le_bytes().to_vec();
                    payload.extend_from_slice(&[0, 0]);
                    (activation::PDUTYPE2_UPDATE, payload)
                }
                ServerActivationPdu::AutoReconnectCookie { first_logon_id } => {
                    let Some(payload) = self.issue_cookie(*first_logon_id) else {
                        continue;
                    };
                    (activation::PDUTYPE2_SAVE_SESSION_INFO, payload)
                }
                ServerActivationPdu::StaticChannel {
                    channel,
                    flags,
                    data,
                    once,
                } => {
                    if *once && self.sent_once.contains(&index) {
                        continue;
                    }
                    let Some(id) = channel_named(channels, channel) else {
                        continue;
                    };
                    if *once {
                        self.sent_once.push(index);
                    }
                    let mut payload = u32::try_from(data.len())
                        .map_err(|_| encode_failure(EncodeError("channel data")))?
                        .to_le_bytes()
                        .to_vec();
                    payload.extend_from_slice(&flags.to_le_bytes());
                    payload.extend_from_slice(data);
                    let pdu = self.protect(&payload);
                    self.send_on_channel(id, &pdu).await?;
                    continue;
                }
            };
            self.send_share_data(pdu_type2, &payload).await?;
        }
        Ok(())
    }

    /// A new auto-reconnect cookie for an accepted session, when the handler keeps them.
    fn issue_cookie(&mut self, first_logon_id: u32) -> Option<Vec<u8>> {
        let principal = self.summary.authenticated_principal.clone()?;
        let store = self.handler.reconnect_store()?;
        let mut random = [0u8; reconnect::COOKIE_LEN];
        self.env.fill_random(&mut random);
        let logon_id = store.issue(&principal, self.conn.peer.ip(), random, first_logon_id);
        self.emit_ext(RdpExtensionEvent::AutoReconnectCookieIssued { logon_id });
        Some(reconnect::save_session_info(logon_id, &random))
    }

    async fn ending(&mut self, accepted: bool) -> Flow<()> {
        let persona = Arc::clone(&self.persona);
        let ending = if accepted {
            persona.endings.accepted
        } else {
            persona.endings.rejected
        };
        if let Some(code) = ending.error_info {
            self.send_share_data(rdp::PDUTYPE2_SET_ERROR_INFO, &code.to_le_bytes())
                .await?;
        }
        if let Some(reason) = ending.disconnect_reason {
            self.send_mcs(&mcs::encode_disconnect_provider_ultimatum(reason))
                .await?;
        }
        self.stage = Stage::Finished;
        Ok(())
    }
}

/// How the persona's MCS reading applies to domain PDUs.
fn domain_reading(reading: &crate::persona::McsReading) -> mcs::DomainReading {
    mcs::DomainReading {
        opaque_erect_domain: reading.opaque_erect_domain,
        ignore_send_data_length: reading.ignore_send_data_length,
    }
}

/// The id of the first assigned static channel called `name`.
fn channel_named(channels: &Channels, name: &str) -> Option<u16> {
    channels
        .names
        .iter()
        .zip(&channels.statics)
        .find(|(declared, _)| {
            let end = declared
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(declared.len());
            declared
                .get(..end)
                .is_some_and(|d| d.eq_ignore_ascii_case(name.as_bytes()))
        })
        .map(|(_, &id)| id)
}

/// A channel name NUL-terminated after one to seven characters.
fn terminated_name(name: &[u8; 8]) -> bool {
    name.iter().position(|&b| b == 0).is_some_and(|end| end > 0)
}

/// What follows a Share Control PDU.
enum ShareOutcome {
    /// The next one of the request, if any.
    Next,
    /// Nothing more of this request is read.
    DropRest,
    /// The activation phase is over.
    Leave,
}

fn persona_zero_events(persona: &RdpPersona) -> u16 {
    persona
        .activation
        .as_ref()
        .map_or(0, |a| a.reading.zero_events_min_len)
}

/// The first Share Control PDU of `data` by its `totalLength`, and what follows it; `None`
/// when the length cannot be.
fn share_pdu_of(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(u16::from_le_bytes([*data.first()?, *data.get(1)?]));
    if length < 6 {
        return None;
    }
    Some((data.get(..length)?, data.get(length..)?))
}

/// Whether an event of fast-path input runs past the end of its PDU, reading an unknown
/// `eventCode` as taking no bytes.
fn input_runs_out(mut events: &[u8], count: u8) -> bool {
    for _ in 0..count {
        let Some((&header, rest)) = events.split_first() else {
            return true;
        };
        let size = match header >> 5 {
            0 => 1,
            1 | 2 => 6,
            4 => 2,
            _ => 0,
        };
        let Some(after) = rest.get(size..) else {
            return true;
        };
        events = after;
    }
    false
}

/// Why a Data PDU cannot be used at all: a cut Share Data Header, compression, or a
/// `compressedLength` beyond `uncompressedLength`.
fn unusable_data_pdu(pdu: &[u8]) -> Option<&'static str> {
    let word = |at: usize| {
        Some(u16::from_le_bytes([
            *pdu.get(at)?,
            *pdu.get(at.checked_add(1)?)?,
        ]))
    };
    if word(2)? & 0x000F != activation::PDUTYPE_DATA {
        return None;
    }
    let (Some(uncompressed), Some(&compressed_type), Some(compressed)) =
        (word(12), pdu.get(15), word(16))
    else {
        return Some("a data PDU with a short header");
    };
    if compressed_type != 0 {
        return Some("a compressed data PDU");
    }
    (compressed > uncompressed).then_some("compressedLength beyond uncompressedLength")
}

/// A Font List that stops after `listFlags`, without `entrySize`.
fn short_font_list(pdu: &[u8]) -> Option<ClientSharePdu> {
    if pdu.len() != 24 || *pdu.get(14)? != activation::PDUTYPE2_FONTLIST {
        return None;
    }
    let mut full = pdu.to_vec();
    full.extend_from_slice(&[0, 0]);
    activation::parse_client_share_pdu(&full).ok()
}

/// `TS_MONITOR_LAYOUT_PDU` data.
fn monitor_layout_payload(monitors: &[Monitor]) -> Vec<u8> {
    let count = u32::try_from(monitors.len()).unwrap_or(u32::MAX);
    let mut out = count.to_le_bytes().to_vec();
    for m in monitors {
        for v in [m.left, m.top, m.right, m.bottom] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&m.primary.to_le_bytes());
    }
    out
}

/// Why `pdu`, the `count`th of the domain sequence, breaks its rules.
fn sequence_error(
    sequence: &crate::persona::DomainSequence,
    count: u32,
    pdu: &DomainPdu<'_>,
    data: &[u8],
    reading: &crate::persona::McsReading,
) -> Option<&'static str> {
    if sequence.ordered {
        let in_place = match count {
            1 => matches!(pdu, DomainPdu::ErectDomainRequest { .. }),
            2 => matches!(pdu, DomainPdu::AttachUserRequest),
            _ => !matches!(
                pdu,
                DomainPdu::ErectDomainRequest { .. } | DomainPdu::AttachUserRequest
            ),
        };
        if !in_place {
            return Some("domain PDU out of order");
        }
    }
    if sequence.refuse_trailing_bytes {
        // The PDUs without optional fields: one byte of choice, and for Erect Domain two
        // integers of one length byte and one value byte.
        let length = match pdu {
            DomainPdu::ErectDomainRequest { .. }
                if reading.opaque_erect_domain && data.first().is_some_and(|b| b & 0x02 != 0) =>
            {
                7
            }
            DomainPdu::ErectDomainRequest { .. } => 5,
            DomainPdu::AttachUserRequest
                if reading.option_octets_set_user_id
                    && data.first().is_some_and(|b| b & 0x02 != 0) =>
            {
                3
            }
            DomainPdu::AttachUserRequest => 1,
            _ => return None,
        };
        if data.len() != length {
            return Some("bytes after the domain PDU");
        }
    }
    None
}

/// The snake_case name of a violation kind, as used in anomaly events.
fn serde_json_name(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::NotTpkt => "not_tpkt",
        ViolationKind::BadTpktLength => "bad_tpkt_length",
        ViolationKind::BadConnectionRequest => "bad_connection_request",
        ViolationKind::BadNegotiationRequest => "bad_negotiation_request",
        ViolationKind::UnexpectedTpdu => "unexpected_tpdu",
        ViolationKind::BadCredsspMessage => "bad_credssp_message",
        ViolationKind::BadMcsConnectInitial => "bad_mcs_connect_initial",
        ViolationKind::SelectedProtocolMismatch => "selected_protocol_mismatch",
        ViolationKind::BadMcsDomainPdu => "bad_mcs_domain_pdu",
        ViolationKind::UnexpectedMcsPdu => "unexpected_mcs_pdu",
        ViolationKind::BadClientInfo => "bad_client_info",
        ViolationKind::LimitExceeded => "limit_exceeded",
        ViolationKind::NoCommonEncryptionMethod => "no_common_encryption_method",
        ViolationKind::BadSecurityExchange => "bad_security_exchange",
        ViolationKind::BadEncryptedPdu => "bad_encrypted_pdu",
        ViolationKind::BadRdstlsMessage => "bad_rdstls_message",
        ViolationKind::BadActivationPdu => "bad_activation_pdu",
        ViolationKind::NotTlsHandshake => "not_tls_handshake",
    }
    .to_owned()
}
