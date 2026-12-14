//! NetBIOS session requests and SMB1: the multi-protocol negotiate upgrade to SMB2, refusal, or
//! a legacy `NT LM 0.12` negotiate and session setup that exposes the native OS strings.

use rsh_base::{AuthDecision, Mechanism, TokenExchange, TokenStep};

use super::{Conn, FrameOutcome, Negotiated};
use crate::events::{AnomalyKind, AuthOutcome, EndReason, SessionSummary, SmbEvent};
use crate::persona::{DIALECT_WILDCARD, NetbiosSessionPolicy, Smb1Fallback, Smb1Legacy};
use crate::smb2::{self, Header, cmd, flags};
use crate::wire::{Put, Reader, le_u16, utf16le_z};

const SMB1_NEGOTIATE: u8 = 0x72;
const SMB1_SESSION_SETUP_ANDX: u8 = 0x73;
const SMB1_LOGOFF_ANDX: u8 = 0x74;
/// `SMB_FLAGS2_UNICODE`.
const FLAGS2_UNICODE: u16 = 0x8000;

/// SMB1 state after a legacy negotiate.
pub(crate) struct LegacyState {
    persona: Box<Smb1Legacy>,
    exchange: Option<Box<dyn TokenExchange>>,
    mechanism: &'static str,
    legs: u32,
    unicode: bool,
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
            return self.legacy_command(p, command);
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
        l: Box<Smb1Legacy>,
    ) -> FrameOutcome {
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
        let mut m = smb1_header(p, SMB1_NEGOTIATE, 0, l.flags, l.flags2, 0);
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
        });
        FrameOutcome {
            frames: vec![(0, m)],
            close: None,
        }
    }

    fn legacy_command(&mut self, p: &[u8], command: u8) -> FrameOutcome {
        let Some(state) = self.smb1_legacy.as_ref() else {
            return FrameOutcome::close("no SMB1 state");
        };
        let l = state.persona.clone();
        match command {
            SMB1_SESSION_SETUP_ANDX => self.legacy_session_setup(p, &l),
            SMB1_LOGOFF_ANDX => {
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
                let mut m = smb1_header(p, other, l.unsupported_status, l.flags, l.flags2, l.uid);
                m.put_u8(0);
                m.put_u16(0);
                FrameOutcome {
                    frames: vec![(0, m)],
                    close: None,
                }
            }
        }
    }

    fn legacy_session_setup(&mut self, p: &[u8], l: &Smb1Legacy) -> FrameOutcome {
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
            r.skip(32)?;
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
            return error(l.unsupported_status);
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
                ..
            } => {
                state.exchange = None;
                let anonymous = credential.username.as_deref().is_none_or(str::is_empty);
                let s = &self.persona.session;
                let outcome = match &decision {
                    AuthDecision::Accept { .. } => AuthOutcome::Authenticated,
                    AuthDecision::Reject if anonymous && s.allow_anonymous => {
                        AuthOutcome::Anonymous
                    }
                    AuthDecision::Reject if !anonymous && s.guest_fallback => AuthOutcome::Guest,
                    AuthDecision::Reject => AuthOutcome::Rejected,
                };
                let accept_token = s.accept_token.0.clone();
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
                self.emit(SmbEvent::Authentication {
                    session_id: u64::from(l.uid),
                    dialect: 0,
                    mechanism: mechanism.to_owned(),
                    credential,
                    decision,
                    outcome,
                    signing: false,
                });
                match outcome {
                    AuthOutcome::Rejected => error(st.logon_failure),
                    AuthOutcome::Authenticated => {
                        let t = output.unwrap_or_default();
                        self.legacy_session_reply(p, l, 0, 0, &t)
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
        let mut strings: Vec<&str> = vec![&id.native_os, &id.native_lan_manager];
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
        let total = u16::try_from(m.len()).unwrap_or(0);
        crate::wire::patch(&mut m, andx_pos, &total.to_le_bytes());
        FrameOutcome {
            frames: vec![(0, m)],
            close: None,
        }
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
