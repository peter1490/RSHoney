//! NetBIOS session requests and SMB1: the multi-protocol negotiate upgrade to SMB2, refusal, or
//! a legacy `NT LM 0.12` negotiate and session setup that exposes the native OS strings.

mod chain;
mod files;
mod sign;

use std::sync::Arc;

use rsh_base::{AuthDecision, Mechanism, TokenExchange, TokenStep};

use super::{Conn, FrameOutcome, Negotiated};
use crate::events::{
    AnomalyKind, AuthOutcome, EndReason, SessionKind, SessionPrincipal, SessionSummary, SmbEvent,
};
use crate::fs::SmbFilesystem;
use crate::persona::{
    DIALECT_WILDCARD, NetbiosSessionPolicy, ShareKind, Smb1Fallback, Smb1Legacy, Smb1TreePersona,
};
use crate::smb2::{self, Header, cmd, flags};
use crate::wire::{Put, Reader, le_u16, utf16le_z};

const SMB1_NEGOTIATE: u8 = 0x72;
const SMB1_SESSION_SETUP_ANDX: u8 = 0x73;
const SMB1_LOGOFF_ANDX: u8 = 0x74;
const SMB1_ECHO: u8 = 0x2B;
const SMB1_TREE_DISCONNECT: u8 = 0x71;
const SMB1_TREE_CONNECT_ANDX: u8 = 0x75;
const SMB1_NT_CANCEL: u8 = 0xA4;
/// `NEGOTIATE_SECURITY_SIGNATURES_ENABLED` and `..._REQUIRED` of `SecurityMode`.
const SIGNATURES_ENABLED: u8 = 0x04;
const SIGNATURES_REQUIRED: u8 = 0x08;
/// `TREE_CONNECT_ANDX_EXTENDED_RESPONSE`.
const TREE_EXTENDED_RESPONSE: u16 = 0x0008;
/// `SMB_FLAGS2_UNICODE`.
const FLAGS2_UNICODE: u16 = 0x8000;
/// `SMB_FLAGS2_NT_STATUS`.
const FLAGS2_NT_STATUS: u16 = 0x4000;

/// SMB1 state after a legacy negotiate.
pub(crate) struct LegacyState {
    persona: Box<Smb1Legacy>,
    exchange: Option<Box<dyn TokenExchange>>,
    mechanism: &'static str,
    legs: u32,
    unicode: bool,
    /// The session set up on `persona.uid`, once one succeeded.
    session: Option<SessionPrincipal>,
    /// Trees connected on it.
    trees: Vec<LegacyTree>,
    /// Trees connected so far (index into the persona's `TID` scheme).
    tree_count: u64,
    /// Opens: `FID` and the connection's open (volatile id).
    fids: Vec<(u16, u64)>,
    /// `FID`s handed out so far (index into the persona's scheme).
    fid_count: u64,
    /// Searches left open by `TRANS2_FIND_FIRST2`.
    searches: Vec<files::Search>,
    /// `SID`s handed out so far.
    sid_count: u64,
    /// Message signing, once a session activated it.
    signing: Option<sign::Signing>,
    /// Transactions waiting for secondary requests.
    pending: Vec<files::Pending>,
    /// Sequence number of the answers to the message being served, when it is signed.
    replying: Option<u32>,
}

/// A tree connected by `TREE_CONNECT_ANDX`.
struct LegacyTree {
    tid: u16,
    share: String,
    share_index: usize,
    kind: ShareKind,
    maximal: u32,
    /// The share's filesystem, looked up only when the persona serves SMB1 files.
    fs: Option<Arc<dyn SmbFilesystem>>,
}

/// Decodes a NetBIOS first-level encoded name (34 bytes: length, 32 half-bytes, terminator).
fn decode_netbios_name(b: &[u8]) -> Option<String> {
    let mut r = Reader::new(b);
    let len = r.u8()?;
    if len != 32 {
        return None;
    }
    let enc = r.take(32)?;
    let mut raw = Vec::with_capacity(16);
    for pair in enc.chunks_exact(2) {
        let hi = pair[0].checked_sub(b'A')?;
        let lo = pair[1].checked_sub(b'A')?;
        if hi > 15 || lo > 15 {
            return None;
        }
        raw.push((hi << 4) | lo);
    }
    let name = raw.get(..15).unwrap_or(&raw);
    Some(
        String::from_utf8_lossy(name)
            .trim_end_matches([' ', '\0'])
            .to_owned(),
    )
}

/// An SMB1 header answering `req` (32 bytes).
fn smb1_header(req: &[u8], command: u8, status: u32, flags: u8, flags2: u16, uid: u16) -> Vec<u8> {
    let field = |off: usize| le_u16(req, off).unwrap_or(0);
    // A DOS error (class 1 ERRDOS, 2 ERRSRV or 3 ERRHRD, code in the high half) is not an NT
    // status, and says so.
    let dos = status & 0xC000_0000 == 0 && matches!(status & 0xFFFF, 1..=3) && status > 0xFFFF;
    let flags2 = if dos {
        flags2 & !FLAGS2_NT_STATUS
    } else {
        flags2
    };
    let mut h = Vec::with_capacity(32);
    h.put_slice(&smb2::PROTO_SMB1);
    h.put_u8(command);
    h.put_u32(status);
    h.put_u8(flags);
    h.put_u16(flags2);
    h.put_u16(field(12));
    h.put_slice(&[0u8; 8]);
    h.put_u16(0);
    h.put_u16(field(24));
    h.put_u16(field(26));
    h.put_u16(uid);
    h.put_u16(field(30));
    h
}

impl Conn {
    pub(crate) fn netbios_session_request(&mut self, p: &[u8]) -> FrameOutcome {
        let called = p
            .get(..34)
            .and_then(decode_netbios_name)
            .unwrap_or_default();
        let calling = p
            .get(34..68)
            .and_then(decode_netbios_name)
            .unwrap_or_default();
        let (accepted, reply) = match &self.persona.transport.netbios_session_request {
            NetbiosSessionPolicy::Accept {
                called_names,
                reject_error_code,
            } => {
                let ok = called_names.is_empty()
                    || called_names.iter().any(|n| n.eq_ignore_ascii_case(&called));
                if ok {
                    (true, Some((0x82u8, Vec::new())))
                } else {
                    (false, Some((0x83u8, vec![*reject_error_code])))
                }
            }
            NetbiosSessionPolicy::Reject { error_code } => (false, Some((0x83, vec![*error_code]))),
            NetbiosSessionPolicy::Close => (false, None),
        };
        self.emit(SmbEvent::NetbiosSession {
            called_name: called,
            calling_name: calling,
            accepted,
        });
        let mut out = FrameOutcome::default();
        if let Some(frame) = reply {
            out.frames.push(frame);
        }
        if !accepted {
            out.close = Some(EndReason::ServerClosed {
                detail: "NetBIOS session refused".into(),
            });
        }
        out
    }

    pub(crate) async fn handle_smb1(&mut self, p: &[u8]) -> FrameOutcome {
        self.summary.requests = self.summary.requests.saturating_add(1);
        let Some(command) = p.get(4).copied() else {
            return FrameOutcome::close("short SMB1 header");
        };
        if self.neg.is_some() || self.smb1_upgraded {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("SMB1 command {command:#04x} after SMB2 negotiate"),
                p,
            );
            return FrameOutcome::close("SMB1 after SMB2");
        }
        if self.smb1_legacy.is_some() {
            return self.legacy_message(p, command).await;
        }
        if command != SMB1_NEGOTIATE || p.len() < 35 {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("SMB1 command {command:#04x} before negotiate"),
                p,
            );
            return FrameOutcome::close("SMB1 before negotiate");
        }
        let dialects = parse_dialects(p);
        let s = self.persona.smb1.clone();
        let wildcard = dialects.iter().any(|d| d == "SMB 2.???");
        let two_002 = dialects.iter().any(|d| d == "SMB 2.002");
        let (outcome, result) = if s.upgrade_wildcard && wildcard {
            ("upgrade_wildcard", self.smb1_upgrade(DIALECT_WILDCARD))
        } else if s.upgrade_2002 && two_002 {
            ("upgrade_2002", self.smb1_upgrade(0x0202))
        } else {
            match s.fallback {
                Smb1Fallback::Close => ("close", FrameOutcome::close("SMB1 refused")),
                Smb1Fallback::Error { status } => {
                    let mut m = smb1_header(p, SMB1_NEGOTIATE, status, 0x98, 0xC001, 0);
                    m.put_u8(0);
                    m.put_u16(0);
                    let mut o = FrameOutcome::close("SMB1 refused");
                    o.frames.push((0, m));
                    ("error", o)
                }
                Smb1Fallback::NoDialect {
                    flags,
                    flags2,
                    flags2_echo_mask,
                } => {
                    let echoed = le_u16(p, 10).unwrap_or(0) & flags2_echo_mask;
                    let uid = le_u16(p, 28).unwrap_or(0);
                    let mut m = smb1_header(p, SMB1_NEGOTIATE, 0, flags, flags2 | echoed, uid);
                    m.put_u8(1);
                    m.put_u16(0xFFFF);
                    m.put_u16(0);
                    let mut o = FrameOutcome::close("no SMB1 dialect acceptable");
                    o.frames.push((0, m));
                    ("no_dialect", o)
                }
                Smb1Fallback::Legacy(l) => ("legacy", self.legacy_negotiate(p, &dialects, l)),
            }
        };
        let raw = self.bounded(p);
        self.emit(SmbEvent::Smb1Negotiate {
            dialects,
            outcome: outcome.to_owned(),
            raw,
        });
        result
    }

    /// Answers an SMB1 negotiate with an SMB2 negotiate response for `dialect`.
    fn smb1_upgrade(&mut self, dialect: u16) -> FrameOutcome {
        let Some(entry) = self.persona.dialect(dialect).cloned() else {
            return FrameOutcome::close("no dialect entry for SMB1 upgrade");
        };
        let body = self.negotiate_body(&entry, dialect, &[]);
        let h = Header {
            credit_charge: 0,
            status: 0,
            command: cmd::NEGOTIATE,
            credits: self.persona.credits.negotiate_grant,
            flags: flags::SERVER_TO_REDIR,
            next_command: 0,
            message_id: 0,
            async_id: 0,
            process_id: 0,
            tree_id: 0,
            session_id: 0,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        m.extend_from_slice(&body);
        // The SMB1 negotiate counted as MessageId 0.
        self.seq_low = 1;
        self.seq_high = 1 + u64::from(self.persona.credits.negotiate_grant);
        if dialect == DIALECT_WILDCARD {
            self.smb1_upgraded = true;
        } else {
            self.summary.dialect = Some(dialect);
            self.neg = Some(Negotiated {
                dialect,
                entry,
                client_dialects: vec![dialect],
                client_guid: [0; 16],
                client_security_mode: 0,
                client_capabilities: 0,
                signing_algo: None,
                compression: None,
                cipher: None,
            });
        }
        FrameOutcome {
            frames: vec![(0, m)],
            close: None,
        }
    }

    fn legacy_negotiate(
        &mut self,
        p: &[u8],
        dialects: &[String],
        mut l: Box<Smb1Legacy>,
    ) -> FrameOutcome {
        if l.uid_random_mask != 0 {
            let random = (self.random_u64() & u64::from(l.uid_random_mask)) as u16;
            // 0 and 0xFFFF name no session.
            l.uid = (l.uid | random).clamp(1, 0xFFFE);
        }
        let index = dialects.iter().position(|d| *d == l.dialect);
        let flags2 = le_u16(p, 10).unwrap_or(0);
        let Some(index) = index else {
            let mut m = smb1_header(p, SMB1_NEGOTIATE, 0, l.flags, l.flags2, 0);
            m.put_u8(1);
            m.put_u16(0xFFFF);
            m.put_u16(0);
            let mut o = FrameOutcome::close("no common SMB1 dialect");
            o.frames.push((0, m));
            return o;
        };
        let negotiate_flags2 = l.negotiate_flags2.unwrap_or(l.flags2);
        let mut m = smb1_header(p, SMB1_NEGOTIATE, 0, l.flags, negotiate_flags2, 0);
        m.put_u8(17);
        m.put_u16(u16::try_from(index).unwrap_or(0));
        m.put_u8(l.security_mode);
        m.put_u16(l.max_mpx_count);
        m.put_u16(l.max_number_vcs);
        m.put_u32(l.max_buffer_size);
        m.put_u32(l.max_raw_size);
        m.put_u32(l.session_key);
        m.put_u32(l.capabilities);
        m.put_u64(self.system_time());
        m.put_u16(l.server_time_zone as u16);
        m.put_u8(0);
        let blob = &self.persona.negotiate.security_blob.0;
        m.put_u16(u16::try_from(16 + blob.len()).unwrap_or(0));
        m.put_slice(&self.persona.identity.server_guid.to_bytes_le());
        m.put_slice(blob);
        self.smb1_legacy = Some(LegacyState {
            unicode: flags2 & FLAGS2_UNICODE != 0 && l.flags2 & FLAGS2_UNICODE != 0,
            persona: l,
            exchange: None,
            mechanism: "spnego",
            legs: 0,
            session: None,
            trees: Vec::new(),
            tree_count: 0,
            fids: Vec::new(),
            fid_count: 0,
            searches: Vec::new(),
            sid_count: 0,
            signing: None,
            pending: Vec::new(),
            replying: None,
        });
        FrameOutcome {
            frames: vec![(0, m)],
            close: None,
        }
    }

    /// One message of a legacy session: its signature checked and its responses signed when
    /// signing is active.
    async fn legacy_message(&mut self, p: &[u8], command: u8) -> FrameOutcome {
        let responses = command != SMB1_NT_CANCEL;
        // MS-CIFS 3.3.5.2.3: `NT_CANCEL` takes one sequence number, every other request two,
        // secondaries included; what answers a secondary is numbered with its primary.
        let transaction = self.legacy_pending_number(p, command);
        let checked = self
            .smb1_legacy
            .as_mut()
            .and_then(|s| s.signing.as_mut())
            .map(|s| s.check(p, responses))
            .map(|checked| match transaction {
                Some(number) => checked.map(|_| number).map_err(|_| number),
                None => checked,
            });
        let number = match checked {
            None => None,
            Some(Ok(n)) => Some(n),
            Some(Err(n)) => {
                self.anomaly(
                    AnomalyKind::BadSignature,
                    None,
                    "SMB1 signature mismatch",
                    p,
                );
                let status = self.persona.status.access_denied;
                let Some(l) = self.smb1_legacy.as_ref().map(|s| s.persona.clone()) else {
                    return FrameOutcome::close("no SMB1 state");
                };
                let mut out = single(error_reply(p, command, status, &l));
                self.legacy_sign(&mut out, n);
                return out;
            }
        };
        let Some(s) = self.smb1_legacy.as_mut() else {
            return FrameOutcome::close("no SMB1 state");
        };
        s.replying = number;
        let l = s.persona.clone();
        let chained = l.andx_chains && chain::has_follow_on(p, command);
        let mut out = if chained {
            self.legacy_chain(p, command, &l).await
        } else {
            self.legacy_command(p, 32, command).await
        };
        // Bits some commands set in `Flags2` of their responses (before they are signed).
        if let Some(bits) = l.command_flags2.get(&command) {
            for (_, m) in &mut out.frames {
                if let Some(flags2) = le_u16(m, 10) {
                    crate::wire::patch(m, 10, &(flags2 | bits).to_le_bytes());
                }
            }
        }
        if let Some(n) = number {
            self.legacy_sign(&mut out, n);
        } else if chained {
            // A chain that set up the signing session is answered as the message that
            // starts it, number 1.
            self.legacy_sign(&mut out, 1);
        }
        out
    }

    fn legacy_sign(&self, out: &mut FrameOutcome, number: u32) {
        if let Some(s) = self.smb1_legacy.as_ref().and_then(|s| s.signing.as_ref()) {
            for (_, m) in &mut out.frames {
                s.sign(m, number);
            }
        }
    }

    /// Serves the command whose `WordCount` is at `at` (32 unless it follows another in an
    /// `AndX` chain).
    async fn legacy_command(&mut self, p: &[u8], at: usize, command: u8) -> FrameOutcome {
        let Some(state) = self.smb1_legacy.as_ref() else {
            return FrameOutcome::close("no SMB1 state");
        };
        let l = state.persona.clone();
        if l.tree.is_some()
            && let Some(f) = l.files.clone()
            && let Some(out) = self.legacy_file_command(p, at, command, &l, &f).await
        {
            return out;
        }
        match command {
            // MS-CIFS 3.3.5.52: a cancel is never answered. Nothing here waits to be canceled.
            SMB1_NT_CANCEL => FrameOutcome::default(),
            SMB1_SESSION_SETUP_ANDX => self.legacy_session_setup(p, at, &l),
            SMB1_ECHO if l.echo_max_count > 0 => self.legacy_echo(p, &l),
            SMB1_TREE_CONNECT_ANDX if l.tree.is_some() => self.legacy_tree_connect(p, at, &l),
            SMB1_TREE_DISCONNECT if l.tree.is_some() => self.legacy_tree_disconnect(p, &l),
            // Only the session the connection has can be logged off.
            SMB1_LOGOFF_ANDX
                if l.tree.as_ref().is_some_and(|_| {
                    le_u16(p, 28) != Some(l.uid)
                        || self
                            .smb1_legacy
                            .as_ref()
                            .is_none_or(|s| s.session.is_none())
                }) =>
            {
                let status = l.tree.as_ref().map_or(0, |tree| tree.bad_uid_status);
                FrameOutcome {
                    frames: vec![(0, error_reply(p, SMB1_LOGOFF_ANDX, status, &l))],
                    close: None,
                }
            }
            SMB1_LOGOFF_ANDX => {
                self.legacy_close_all(None);
                self.sessions.remove(&u64::from(l.uid));
                if let Some(s) = self.smb1_legacy.as_mut() {
                    s.session = None;
                    s.trees.clear();
                }
                let mut m = smb1_header(p, SMB1_LOGOFF_ANDX, 0, l.flags, l.flags2, l.uid);
                m.put_u8(2);
                m.put_u8(0xFF);
                m.put_u8(0);
                m.put_u16(0);
                m.put_u16(0);
                FrameOutcome {
                    frames: vec![(0, m)],
                    close: None,
                }
            }
            other => {
                self.anomaly(
                    AnomalyKind::UnexpectedSmb1,
                    None,
                    format!("SMB1 command {other:#04x} not served"),
                    p,
                );
                let status = l
                    .command_statuses
                    .iter()
                    .find(|c| c.command == other)
                    .map_or(l.unsupported_status, |c| c.status);
                let mut m = smb1_header(p, other, status, l.flags, l.flags2, l.uid);
                m.put_u8(0);
                m.put_u16(0);
                FrameOutcome {
                    frames: vec![(0, m)],
                    close: None,
                }
            }
        }
    }

    /// `ECHO`: one response per `EchoCount`, up to `echo_max_count`, each carrying the data.
    fn legacy_echo(&mut self, p: &[u8], l: &Smb1Legacy) -> FrameOutcome {
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(32)?;
            if r.u8()? != 1 {
                return None;
            }
            let count = r.u16()?;
            let bc = usize::from(r.u16()?);
            Some((count, r.take(bc)?))
        })();
        let Some((count, data)) = parsed else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 echo", p);
            return single(error_reply(
                p,
                SMB1_ECHO,
                self.persona.status.invalid_parameter,
                l,
            ));
        };
        let uid = le_u16(p, 28).unwrap_or(0);
        let len = u16::try_from(data.len()).unwrap_or(0);
        let frames = (1..=count.min(l.echo_max_count))
            .map(|seq| {
                let mut m = smb1_header(p, SMB1_ECHO, 0, l.flags, l.flags2, uid);
                m.put_u8(1);
                m.put_u16(seq);
                m.put_u16(len);
                m.put_slice(data);
                (0u8, m)
            })
            .collect();
        FrameOutcome {
            frames,
            close: None,
        }
    }

    /// The session a request's `UID` names, or the persona's status for an unknown one.
    fn legacy_session(
        &self,
        p: &[u8],
        l: &Smb1Legacy,
        t: &Smb1TreePersona,
    ) -> Result<SessionPrincipal, u32> {
        let uid = le_u16(p, 28).unwrap_or(0);
        self.smb1_legacy
            .as_ref()
            .and_then(|s| s.session.clone())
            .filter(|_| uid == l.uid)
            .ok_or(t.bad_uid_status)
    }

    /// `TREE_CONNECT_ANDX` against the persona's shares, with the SMB2 access rules.
    fn legacy_tree_connect(&mut self, p: &[u8], at: usize, l: &Smb1Legacy) -> FrameOutcome {
        let Some(t) = l.tree.clone() else {
            return single(error_reply(
                p,
                SMB1_TREE_CONNECT_ANDX,
                l.unsupported_status,
                l,
            ));
        };
        let st = self.persona.status;
        let req_unicode = le_u16(p, 10).unwrap_or(0) & FLAGS2_UNICODE != 0;
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            if r.u8()? != 4 {
                return None;
            }
            r.skip(4)?;
            let flags = r.u16()?;
            let pw_len = usize::from(r.u16()?);
            let bc = usize::from(r.u16()?);
            let end = r.pos().saturating_add(bc);
            r.skip(pw_len)?;
            let path = if req_unicode {
                if r.pos() % 2 == 1 {
                    r.skip(1)?;
                }
                let mut units = Vec::new();
                loop {
                    let u = r.u16()?;
                    if u == 0 || units.len() >= 1024 {
                        break;
                    }
                    units.push(u);
                }
                String::from_utf16_lossy(&units)
            } else {
                let mut bytes = Vec::new();
                loop {
                    let b = r.u8()?;
                    if b == 0 || bytes.len() >= 1024 {
                        break;
                    }
                    bytes.push(b);
                }
                String::from_utf8_lossy(&bytes).into_owned()
            };
            // The service follows the path, as an ASCII string.
            let service: Vec<u8> = p
                .get(r.pos()..end.min(p.len()))
                .unwrap_or_default()
                .iter()
                .copied()
                .take_while(|b| *b != 0)
                .take(16)
                .collect();
            Some((flags, path, service))
        })();
        let Some((tflags, path, asked)) = parsed else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 tree connect", p);
            return single(error_reply(
                p,
                SMB1_TREE_CONNECT_ANDX,
                st.invalid_parameter,
                l,
            ));
        };
        let uid = le_u16(p, 28).unwrap_or(0);
        let (server, share) = path.trim_start_matches('\\').split_once('\\').map_or_else(
            || (path.clone(), String::new()),
            |(a, b)| (a.to_owned(), b.to_owned()),
        );
        let decided = (|| {
            let principal = self.legacy_session(p, l, &t)?;
            if !self.server_name_ok(&server) {
                return Err(st.bad_network_name);
            }
            let home = self.home_share(&principal);
            let (index, sp) = match self.persona.share(&share) {
                Some((i, sp)) => (i, sp.clone()),
                None => (
                    self.persona.shares.len(),
                    home.filter(|h| h.name.eq_ignore_ascii_case(&share))
                        .ok_or_else(|| self.no_share_status(&share))?,
                ),
            };
            let access = match principal.kind {
                SessionKind::Anonymous => sp.access.anonymous,
                SessionKind::Guest => sp.access.guest,
                SessionKind::Authenticated => sp.access.authenticated,
            };
            let maximal = access.ok_or(st.access_denied)?;
            if principal.kind == SessionKind::Authenticated
                && let Some(users) = &sp.valid_users
            {
                let user = principal.username.as_deref().unwrap_or("");
                if !users.iter().any(|u| u.eq_ignore_ascii_case(user)) {
                    return Err(st.access_denied);
                }
            }
            let service = match sp.kind {
                ShareKind::Disk => &t.disk_service,
                ShareKind::Pipe => &t.ipc_service,
                ShareKind::Print => &t.print_service,
            };
            if let Some(status) = t.wrong_service_status
                && !asked.starts_with(b"?????")
                && !asked.eq_ignore_ascii_case(service.as_bytes())
            {
                return Err(status);
            }
            let trees = self.smb1_legacy.as_ref().map_or(0, |s| s.trees.len());
            if trees >= self.persona.limits.max_trees as usize {
                return Err(st.insufficient_resources);
            }
            // The filesystem is asked for only when SMB1 files are served.
            let fs = if l.files.is_some() && sp.kind != ShareKind::Pipe {
                self.handler.filesystem(&sp.name, &principal)
            } else {
                None
            };
            Ok((index, sp, maximal, fs))
        })();
        let (status, reply) = match decided {
            Err(status) => (status, error_reply(p, SMB1_TREE_CONNECT_ANDX, status, l)),
            Ok((share_index, sp, maximal, fs)) => {
                let random = self.random_u64();
                let resp_unicode =
                    req_unicode && self.smb1_legacy.as_ref().is_some_and(|s| s.unicode);
                let Some(state) = self.smb1_legacy.as_mut() else {
                    return FrameOutcome::close("no SMB1 state");
                };
                let mut tid = (t.tid.nth(state.tree_count, random) & 0xFFFF) as u16;
                // A scheme with random bits may land on a tree that is connected.
                for step in 1..=64u16 {
                    if tid != 0 && tid != 0xFFFF && !state.trees.iter().any(|x| x.tid == tid) {
                        break;
                    }
                    tid = tid.wrapping_add(step);
                }
                state.tree_count = state.tree_count.saturating_add(1);
                state.trees.push(LegacyTree {
                    tid,
                    share: sp.name.clone(),
                    share_index,
                    kind: sp.kind,
                    maximal,
                    fs,
                });
                let (service, nfs) = match sp.kind {
                    ShareKind::Disk => (&t.disk_service, t.native_file_system.as_str()),
                    ShareKind::Pipe => (&t.ipc_service, ""),
                    ShareKind::Print => (&t.print_service, ""),
                };
                let ext = t.extended_response && tflags & TREE_EXTENDED_RESPONSE != 0;
                let mut m = smb1_header(p, SMB1_TREE_CONNECT_ANDX, 0, l.flags, l.flags2, l.uid);
                crate::wire::patch(&mut m, 24, &tid.to_le_bytes());
                m.put_u8(if ext { 7 } else { 3 });
                m.put_u8(0xFF);
                m.put_u8(0);
                let andx_pos = m.len();
                m.put_u16(0);
                m.put_u16(t.optional_support);
                if ext {
                    let own = t.ipc_maximal_access.filter(|_| sp.kind == ShareKind::Pipe);
                    let guest = match sp.kind {
                        ShareKind::Pipe => own,
                        _ => t.disk_guest_access,
                    };
                    m.put_u32(own.unwrap_or(maximal));
                    m.put_u32(guest.unwrap_or_else(|| sp.access.guest.unwrap_or(0)));
                }
                let bc_pos = m.len();
                m.put_u16(0);
                let start = m.len();
                m.put_slice(service.as_bytes());
                m.put_u8(0);
                if resp_unicode {
                    if t.align_native_file_system {
                        m.pad_to(2);
                    }
                    m.put_slice(&utf16le_z(nfs));
                } else {
                    m.put_slice(nfs.as_bytes());
                    m.put_u8(0);
                }
                let bc = u16::try_from(m.len().saturating_sub(start)).unwrap_or(0);
                crate::wire::patch(&mut m, bc_pos, &bc.to_le_bytes());
                patch_andx_end(&mut m, andx_pos, l);
                (0, m)
            }
        };
        self.emit(SmbEvent::TreeConnect {
            session_id: u64::from(uid),
            path,
            server,
            share,
            accepted: status == 0,
            status,
        });
        single(reply)
    }

    /// `TREE_DISCONNECT` of a tree connected by `TREE_CONNECT_ANDX`.
    fn legacy_tree_disconnect(&mut self, p: &[u8], l: &Smb1Legacy) -> FrameOutcome {
        let Some(t) = l.tree.clone() else {
            return single(error_reply(
                p,
                SMB1_TREE_DISCONNECT,
                l.unsupported_status,
                l,
            ));
        };
        if let Err(status) = self.legacy_session(p, l, &t) {
            return single(error_reply(p, SMB1_TREE_DISCONNECT, status, l));
        }
        let tid = le_u16(p, 24).unwrap_or(0);
        let removed = self.smb1_legacy.as_mut().and_then(|s| {
            let i = s.trees.iter().position(|t| t.tid == tid)?;
            Some(s.trees.remove(i).share)
        });
        let Some(share) = removed else {
            return single(error_reply(p, SMB1_TREE_DISCONNECT, t.bad_tid_status, l));
        };
        self.legacy_close_all(Some(tid));
        self.emit(SmbEvent::TreeDisconnect {
            session_id: u64::from(l.uid),
            share,
        });
        single(error_reply(p, SMB1_TREE_DISCONNECT, 0, l))
    }

    fn legacy_session_setup(&mut self, p: &[u8], at: usize, l: &Smb1Legacy) -> FrameOutcome {
        let st = self.persona.status;
        let error = |status: u32| {
            let mut m = smb1_header(p, SMB1_SESSION_SETUP_ANDX, status, l.flags, l.flags2, 0);
            m.put_u8(0);
            m.put_u16(0);
            FrameOutcome {
                frames: vec![(0, m)],
                close: None,
            }
        };
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            let wc = r.u8()?;
            if wc != 12 {
                return None;
            }
            r.skip(4 + 2 + 2 + 2 + 4)?;
            let blob_len = usize::from(r.u16()?);
            r.skip(4)?;
            let caps = r.u32()?;
            let _bc = r.u16()?;
            let blob = r.take(blob_len)?.to_vec();
            Some((caps, blob, r.pos()))
        })();
        let Some((caps, blob, strings_at)) = parsed else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "SMB1 session setup without extended security",
                p,
            );
            return error(l.bad_session_setup_status.unwrap_or(l.unsupported_status));
        };
        let unicode = self.smb1_legacy.as_ref().is_some_and(|s| s.unicode);
        let (native_os, native_lan) = native_strings(p, strings_at, unicode);
        self.emit(SmbEvent::Smb1SessionSetup {
            native_os,
            native_lan_manager: native_lan,
            capabilities: caps,
        });
        let handler = self.handler.clone();
        let conn = self.conn.clone();
        let max_legs = self.persona.limits.max_auth_legs;
        let Some(state) = self.smb1_legacy.as_mut() else {
            return error(st.logon_failure);
        };
        state.legs = state.legs.saturating_add(1);
        if state.legs > max_legs {
            state.exchange = None;
            return error(st.logon_failure);
        }
        if state.exchange.is_none() {
            let (mech, name) = if blob.starts_with(b"NTLMSSP\0") {
                (Mechanism::Ntlm, "ntlm")
            } else {
                (Mechanism::Spnego, "spnego")
            };
            state.mechanism = name;
            state.exchange = Some(handler.token_exchange().start(mech, "smb", &conn));
        }
        let mechanism = state.mechanism;
        let Some(ex) = state.exchange.as_mut() else {
            return error(st.logon_failure);
        };
        match ex.step(&blob) {
            TokenStep::Continue(token) => {
                self.legacy_session_reply(p, l, super::nt::MORE_PROCESSING_REQUIRED, 0, &token)
            }
            TokenStep::Failed { reason, .. } => {
                state.exchange = None;
                self.emit(SmbEvent::AuthenticationFailed {
                    session_id: u64::from(l.uid),
                    mechanism: mechanism.to_owned(),
                    reason,
                });
                error(st.auth_malformed)
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                session_key,
            } => {
                state.exchange = None;
                let anonymous = credential.username.as_deref().is_none_or(str::is_empty);
                let s = &self.persona.session;
                let guest_ok = s.guest_fallback
                    && (!s.guest_unknown_accounts_only
                        || self.handler.account_exists(
                            credential.username.as_deref().unwrap_or(""),
                            credential.domain.as_deref(),
                        ) != Some(true));
                let outcome = match &decision {
                    AuthDecision::Accept { .. } => AuthOutcome::Authenticated,
                    AuthDecision::Reject if anonymous && s.allow_anonymous => {
                        AuthOutcome::Anonymous
                    }
                    AuthDecision::Reject if !anonymous && guest_ok => AuthOutcome::Guest,
                    AuthDecision::Reject => AuthOutcome::Rejected,
                };
                // A client that spoke raw NTLMSSP is never handed a SPNEGO token.
                let accept_token = if blob.starts_with(b"NTLMSSP\0") {
                    Vec::new()
                } else {
                    s.accept_token.0.clone()
                };
                let principal = SessionPrincipal {
                    kind: match outcome {
                        AuthOutcome::Authenticated => SessionKind::Authenticated,
                        AuthOutcome::Guest => SessionKind::Guest,
                        _ => SessionKind::Anonymous,
                    },
                    principal: match &decision {
                        AuthDecision::Accept { principal } => Some(principal.clone()),
                        AuthDecision::Reject => None,
                    },
                    username: credential.username.clone(),
                    domain: credential.domain.clone(),
                };
                if outcome != AuthOutcome::Rejected {
                    self.legacy_close_all(None);
                    if l.files.is_some() {
                        let key = session_key.as_deref().map(crate::crypto::session_key16);
                        self.legacy_register_session(l.uid, &principal, key);
                    }
                }
                if outcome != AuthOutcome::Rejected
                    && let Some(state) = self.smb1_legacy.as_mut()
                {
                    state.session = Some(principal);
                    state.trees.clear();
                }
                self.summary.sessions.push(SessionSummary {
                    session_id: u64::from(l.uid),
                    outcome,
                    username: credential.username.clone(),
                    domain: credential.domain.clone(),
                    workstation: credential.workstation.clone(),
                    principal: match &decision {
                        AuthDecision::Accept { principal } => Some(principal.clone()),
                        AuthDecision::Reject => None,
                    },
                });
                // Signing starts with the first authenticated session when the server
                // requires it, or offers it and the client asks (MS-CIFS 3.3.5.43). Guest and
                // anonymous sessions never start it.
                let asks = le_u16(p, 10).unwrap_or(0) & sign::FLAGS2_SECURITY_SIGNATURE != 0;
                let required = l.security_mode & SIGNATURES_REQUIRED != 0;
                let offered = l.security_mode & SIGNATURES_ENABLED != 0;
                let start = (outcome == AuthOutcome::Authenticated
                    && (required || (offered && asks))
                    && self
                        .smb1_legacy
                        .as_ref()
                        .is_some_and(|s| s.signing.is_none()))
                .then_some(session_key)
                .flatten()
                .map(|k| sign::Signing::new(&k));
                self.emit(SmbEvent::Authentication {
                    session_id: u64::from(l.uid),
                    dialect: 0,
                    mechanism: mechanism.to_owned(),
                    credential,
                    decision,
                    outcome,
                    signing: start.is_some(),
                });
                match outcome {
                    AuthOutcome::Rejected => error(st.logon_failure),
                    AuthOutcome::Authenticated => {
                        let t = output.unwrap_or_default();
                        let mut reply = self.legacy_session_reply(p, l, 0, 0, &t);
                        // The response that starts signing is number 1.
                        if let Some(signing) = start {
                            for (_, m) in &mut reply.frames {
                                signing.sign(m, 1);
                            }
                            if let Some(s) = self.smb1_legacy.as_mut() {
                                s.signing = Some(signing);
                            }
                        }
                        reply
                    }
                    AuthOutcome::Guest => {
                        self.legacy_session_reply(p, l, 0, l.guest_action, &accept_token)
                    }
                    AuthOutcome::Anonymous => self.legacy_session_reply(p, l, 0, 0, &accept_token),
                }
            }
        }
    }

    fn legacy_session_reply(
        &mut self,
        p: &[u8],
        l: &Smb1Legacy,
        status: u32,
        action: u16,
        token: &[u8],
    ) -> FrameOutcome {
        let unicode = self.smb1_legacy.as_ref().is_some_and(|s| s.unicode);
        let id = &self.persona.identity;
        let mut m = smb1_header(p, SMB1_SESSION_SETUP_ANDX, status, l.flags, l.flags2, l.uid);
        m.put_u8(4);
        m.put_u8(0xFF);
        m.put_u8(0);
        let andx_pos = m.len();
        m.put_u16(0);
        m.put_u16(action);
        m.put_u16(u16::try_from(token.len()).unwrap_or(0));
        let bc_pos = m.len();
        m.put_u16(0);
        let bytes_start = m.len();
        m.put_slice(token);
        let native_os = l.native_os.as_deref().unwrap_or(&id.native_os);
        let mut strings: Vec<&str> = vec![native_os, &id.native_lan_manager];
        if let Some(d) = &id.primary_domain {
            strings.push(d);
        }
        if unicode {
            m.pad_to(2);
            for s in strings {
                m.put_slice(&utf16le_z(s));
            }
        } else {
            for s in strings {
                m.put_slice(s.as_bytes());
                m.put_u8(0);
            }
        }
        let bc = u16::try_from(m.len() - bytes_start).unwrap_or(0);
        crate::wire::patch(&mut m, bc_pos, &bc.to_le_bytes());
        patch_andx_end(&mut m, andx_pos, l);
        FrameOutcome {
            frames: vec![(0, m)],
            close: None,
        }
    }
}

/// Writes the `AndXOffset` of the last `AndX` block of `m`, which names no command after it.
fn patch_andx_end(m: &mut [u8], at: usize, l: &Smb1Legacy) {
    let end = if l.andx_offset_zero {
        0
    } else {
        u16::try_from(m.len()).unwrap_or(0)
    };
    crate::wire::patch(m, at, &end.to_le_bytes());
}

/// A response to `req` with `status` and no words or bytes.
fn error_reply(req: &[u8], command: u8, status: u32, l: &Smb1Legacy) -> Vec<u8> {
    let uid = le_u16(req, 28).unwrap_or(0);
    let mut m = smb1_header(req, command, status, l.flags, l.flags2, uid);
    m.put_u8(0);
    m.put_u16(0);
    m
}

fn single(m: Vec<u8>) -> FrameOutcome {
    FrameOutcome {
        frames: vec![(0, m)],
        close: None,
    }
}

/// Dialect strings of an SMB1 negotiate request (at most 64, each at most 64 bytes).
fn parse_dialects(p: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(bc) = le_u16(p, 33) else {
        return out;
    };
    let end = 35usize.saturating_add(usize::from(bc)).min(p.len());
    let bytes = p.get(35..end).unwrap_or(&[]);
    for entry in bytes.split(|b| *b == 0) {
        if out.len() >= 64 {
            break;
        }
        if let Some((&0x02, name)) = entry.split_first() {
            let name = &name[..name.len().min(64)];
            out.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    out
}

/// Native OS and LAN manager strings following a session setup security blob.
fn native_strings(p: &[u8], at: usize, unicode: bool) -> (String, String) {
    let tail = p.get(at..).unwrap_or(&[]);
    if unicode {
        let skip = at % 2;
        let tail = tail.get(skip..).unwrap_or(&[]);
        let units: Vec<u16> = tail
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take(1024)
            .collect();
        let mut parts = units.split(|u| *u == 0).map(String::from_utf16_lossy);
        (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        )
    } else {
        let mut parts = tail
            .split(|b| *b == 0)
            .map(|s| String::from_utf8_lossy(&s[..s.len().min(256)]).into_owned());
        (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut raw = [b' '; 16];
        for (d, s) in raw.iter_mut().zip(name.bytes()) {
            *d = s;
        }
        raw[15] = 0x20;
        let mut out = vec![32u8];
        for b in raw {
            out.push(b'A' + (b >> 4));
            out.push(b'A' + (b & 0x0F));
        }
        out.push(0);
        out
    }

    #[test]
    fn netbios_names_decode() {
        assert_eq!(
            decode_netbios_name(&encode_name("FS-STORE-012")).as_deref(),
            Some("FS-STORE-012")
        );
        assert_eq!(decode_netbios_name(&[32, b'Z']), None);
        let mut bad = encode_name("X");
        bad[1] = b'a';
        assert_eq!(decode_netbios_name(&bad), None);
    }

    #[test]
    fn smb1_dialect_strings() {
        let mut p = vec![0xFF, b'S', b'M', b'B', 0x72];
        p.resize(32, 0);
        p.push(0);
        let mut bytes = Vec::new();
        for d in ["NT LM 0.12", "SMB 2.002", "SMB 2.???"] {
            bytes.push(2);
            bytes.extend_from_slice(d.as_bytes());
            bytes.push(0);
        }
        p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        p.extend_from_slice(&bytes);
        assert_eq!(
            parse_dialects(&p),
            vec!["NT LM 0.12", "SMB 2.002", "SMB 2.???"]
        );
    }
}
