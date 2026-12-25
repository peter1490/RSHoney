//! IKEv1 XAUTH (draft-beaulieu-ike-xauth) and mode-config (draft-ietf-ipsec-isakmp-mode-cfg)
//! after phase 1.
//!
//! The flow starts only after the farm's policy accepted the phase-1 proof. Main mode then
//! sends its final phase-1 message; both modes send the persona's XAUTH request in a
//! transaction exchange. The user's reply is captured in clear and judged; the persona's status
//! message follows. After an accepted status, the initiator's mode-config request is captured
//! and answered per the persona (again for a later one, if the persona says so); whatever else
//! comes next gets the persona's `finally` reaction, after which the exchange closes or, per
//! the persona, stays. No phase 2 is ever negotiated.
//!
//! Every transaction message is `HDR*, HASH(1), ATTR` with
//! `HASH(1) = prf(SKEYID_a, M-ID | ATTR)`, encrypted with the phase-1 key. The IV of an
//! exchange's first message is `hash(last phase-1 CBC block | M-ID)`; each later message of
//! the same exchange chains on the previous message's last ciphertext block.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret};

use crate::codec::{
    self, AttrV1, AttrValue, Attribute, Body, CpAttribute, CpPayload, Header, IdV1, IkeVersion,
    Payload, flags, pt,
};
use crate::crypto::{cipher, ikev1};
use crate::event::{
    CloseReason, ConfigRequestEvent, DropReason, IdentitySource, IkeEvent, ProtocolAnomaly,
};
use crate::persona::{
    CfgIdentifier, CfgValue, ResponseKind, V1CfgAttribute, V1CfgMessage, V1Xauth, is_v1_psk,
};

use super::build::{self, ElemCtx};
use super::table::{Sa, Stage, V1State, XauthPhase, XauthState};
use super::v1::{EXCH_MAIN, phase1_of};
use super::{Dest, Out, Req, Responder};

/// ISAKMP transaction exchange (mode-config draft §3).
pub(crate) const EXCH_TRANSACTION: u8 = 6;

const V1: IkeVersion = IkeVersion::V1;

// Configuration message types (mode-config draft §3.2).
pub(crate) const CFG_REQUEST: u8 = 1;
const CFG_REPLY: u8 = 2;
const CFG_ACK: u8 = 4;

// XAUTH attributes read from the user's reply (XAUTH draft §6).
const XAUTH_USER_NAME: u16 = 16521;
const XAUTH_USER_PASSWORD: u16 = 16522;
const XAUTH_PASSCODE: u16 = 16523;
const XAUTH_DOMAIN: u16 = 16526;

fn dest_of(now: Duration, sa: &Sa) -> Dest {
    Dest {
        now,
        peer: sa.peer,
        local: sa.local,
        nat_t_port: sa.nat_t_port,
        i_spi: sa.key.i_spi,
    }
}

/// The value bytes of an attribute.
fn attr_bytes(a: &Attribute) -> Vec<u8> {
    match &a.value {
        AttrValue::Short(v) => v.to_be_bytes().to_vec(),
        AttrValue::Long(b) => b.clone(),
    }
}

/// An IKEv1 attribute payload in the shape of the IKEv2 configuration payload of
/// [`ConfigRequestEvent`]: `reserved` holds the reserved byte and the two identifier bytes,
/// `reserved_bit` the attribute's short-form flag.
pub(crate) fn cp_of(a: &AttrV1) -> CpPayload {
    let id = a.identifier.to_be_bytes();
    CpPayload {
        cfg_type: a.cfg_type,
        reserved: vec![a.reserved, id[0], id[1]],
        attributes: a
            .attributes
            .iter()
            .map(|x| CpAttribute {
                reserved_bit: x.is_short(),
                attr_type: x.attr_type,
                value: attr_bytes(x),
            })
            .collect(),
    }
}

impl Responder {
    fn xauth_persona(&self) -> Option<Arc<crate::persona::IkePersona>> {
        self.persona
            .ikev1
            .as_ref()
            .and_then(|p| p.xauth.as_ref())
            .map(|_| Arc::clone(&self.persona))
    }

    /// Whether XAUTH follows the phase 1 of `sa` (persona, negotiated method, keys known).
    pub(crate) fn v1_xauth_applies(&self, sa: &Sa) -> bool {
        let Some(x) = self.persona.ikev1.as_ref().and_then(|p| p.xauth.as_ref()) else {
            return false;
        };
        sa.v1.as_ref().is_some_and(|st| {
            is_v1_psk(st.suite.auth_method)
                && x.auth_methods.contains(&st.suite.auth_method)
                && st.keys.is_some()
                && st.psk.is_some()
        })
    }

    fn fresh_msg_id(&self) -> u32 {
        let id = u32::from_be_bytes(rsh_base::random_array::<4>(self.env.as_ref()));
        id.max(1)
    }

    /// The attribute payload of a persona message; `echo` is the identifier of the message
    /// answered.
    pub(crate) fn cfg_attr(&self, m: &V1CfgMessage, echo: u16) -> AttrV1 {
        self.cfg_attr_of(m, m.attributes.iter(), echo, None)
    }

    /// [`Responder::cfg_attr`] with `attributes` in place of the template's and `address` as
    /// the value of `pool_address` (which is left out without one).
    fn cfg_attr_of<'a>(
        &self,
        m: &V1CfgMessage,
        attributes: impl Iterator<Item = &'a V1CfgAttribute>,
        echo: u16,
        address: Option<Ipv4Addr>,
    ) -> AttrV1 {
        let identifier = match m.identifier {
            CfgIdentifier::Random => {
                u16::from_be_bytes(rsh_base::random_array::<2>(self.env.as_ref()))
            }
            CfgIdentifier::Echo => echo,
            CfgIdentifier::Fixed(n) => n,
        };
        AttrV1 {
            cfg_type: m.cfg_type,
            reserved: m.reserved,
            identifier,
            attributes: attributes
                .filter_map(|a| {
                    Some(Attribute {
                        attr_type: a.attr_type & 0x7fff,
                        value: match &a.value {
                            CfgValue::PoolAddress => AttrValue::Long(address?.octets().to_vec()),
                            CfgValue::Short(v) => AttrValue::Short(*v),
                            CfgValue::Hex(b) => AttrValue::Long(b.clone()),
                            CfgValue::Text(t) => AttrValue::Long(t.as_bytes().to_vec()),
                        },
                    })
                })
                .collect(),
        }
    }

    /// The reply to a mode-config request: the persona's attributes, as far as the request
    /// asked for data ([`V1Xauth::mode_config_for`]).
    fn mode_config_attr(
        &self,
        x: &V1Xauth,
        reply: &V1CfgMessage,
        request: &AttrV1,
        st: &mut V1State,
    ) -> AttrV1 {
        let asked = |t: u16| {
            request
                .attributes
                .iter()
                .filter(|a| a.attr_type == t)
                .count()
        };
        let wanted =
            x.mode_config_for.is_empty() || x.mode_config_for.iter().any(|t| asked(*t) > 0);
        let attributes: Vec<&V1CfgAttribute> = reply
            .attributes
            .iter()
            .filter(|_| wanted)
            .flat_map(|a| {
                let times = if x.mode_config_for.contains(&a.attr_type) {
                    asked(a.attr_type)
                } else {
                    1
                };
                std::iter::repeat_n(a, times)
            })
            .collect();
        let needs_address = attributes
            .iter()
            .any(|a| matches!(a.value, CfgValue::PoolAddress));
        let address = needs_address.then(|| self.pool_address(x, st)).flatten();
        self.cfg_attr_of(reply, attributes.into_iter(), request.identifier, address)
    }

    /// The address this exchange holds; the first time, the lowest one of the pool that no
    /// other exchange holds.
    fn pool_address(&self, x: &V1Xauth, st: &mut V1State) -> Option<Ipv4Addr> {
        let pool = x.address_pool?;
        let xs = st.xauth.as_mut()?;
        if xs.address.is_none() {
            let taken: HashSet<Ipv4Addr> = self
                .sas
                .keys()
                .filter_map(|k| self.sas.get(k)?.v1.as_ref()?.xauth.as_ref()?.address)
                .collect();
            let first = u32::from(pool.first);
            xs.address = (0..pool.count)
                .filter_map(|i| first.checked_add(u32::from(i)).map(Ipv4Addr::from))
                .find(|a| !taken.contains(a));
        }
        xs.address
    }

    /// An encrypted IKEv1 message with the phase-1 key, CBC from `iv`. Returns the message and
    /// its last ciphertext block.
    #[allow(clippy::too_many_arguments)]
    fn v1_encrypt(
        &self,
        sa: &Sa,
        st: &V1State,
        version: u8,
        exchange_type: u8,
        header_flags: u8,
        message_id: u32,
        payloads: Vec<Payload>,
        iv: &[u8],
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let p1 = self.persona.ikev1.as_ref()?;
        let keys = st.keys.as_ref()?;
        let (first, chain) = build::encode_chain(payloads)?;
        let block = st.suite.encr.block_len();
        let mut body = build::v1_plaintext(&chain, &p1.padding, block, self.env.as_ref());
        cipher::cbc_encrypt(st.suite.encr, &keys.enc_key, iv, &mut body).ok()?;
        let last = body.get(body.len().checked_sub(block)?..)?.to_vec();
        let header = Header {
            initiator_spi: sa.key.i_spi,
            responder_spi: sa.key.r_spi,
            next_payload: first,
            version,
            exchange_type,
            flags: header_flags | flags::V1_ENCRYPTION,
            message_id,
            length: u32::try_from(body.len().saturating_add(codec::HEADER_LEN)).ok()?,
        };
        let mut m = codec::Message::new(header);
        m.encrypted_v1 = Some(body);
        Some((m.encode().ok()?, last))
    }

    /// `HDR*, HASH(1), ATTR` in transaction exchange `msg_id`, CBC from `iv`.
    pub(crate) fn v1_cfg_message(
        &self,
        sa: &Sa,
        st: &V1State,
        header: TransactionHeader,
        msg_id: u32,
        iv: &[u8],
        attr: AttrV1,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let keys = st.keys.as_ref()?;
        let byte = header.payload_header_byte;
        let ap = Payload::new(pt::V1_ATTR, byte, Body::AttrV1(attr));
        let (_, a_bytes) = build::encode_chain(vec![ap.clone()])?;
        let hash = ikev1::informational_hash(st.suite.hash, &keys.skeyid_a, msg_id, &a_bytes);
        let hp = Payload::new(pt::V1_HASH, byte, Body::Hash { data: hash });
        self.v1_encrypt(
            sa,
            st,
            header.version,
            EXCH_TRANSACTION,
            header.flags,
            msg_id,
            vec![hp, ap],
            iv,
        )
    }

    /// Main mode's final phase-1 message (`HDR*, IDir, HASH_R`, per the persona template).
    fn v1_main_final(&self, sa: &Sa, st: &mut V1State, x: &V1Xauth) -> Option<Vec<u8>> {
        let p1 = self.persona.ikev1.as_ref()?;
        let psk = st.psk.as_ref()?;
        let prf = st.suite.hash;
        let skeyid = ikev1::skeyid_psk(prf, psk, &st.ni_b, &st.nr_b);
        let idir = IdV1 {
            id_type: p1.identity.id_type,
            protocol: p1.identity.protocol,
            port: p1.identity.port,
            data: build::id_value(&p1.identity.value, Some(sa.local)),
        };
        let idir_b = Payload::new(pt::V1_ID, 0, Body::IdV1(idir.clone()))
            .encode_body()
            .ok()?;
        let hash_r = ikev1::hash_r(prf, &skeyid, &phase1_of(sa, st), &idir_b);
        let variant = st
            .natt_variant
            .and_then(|i| self.persona.nat_traversal.v1_variants.get(i));
        let ctx = ElemCtx {
            peer: Some(sa.peer),
            local: Some(sa.local),
            i_spi: sa.key.i_spi,
            r_spi: sa.key.r_spi,
            client_vids: &st.client_vids,
            nat_t: variant.is_some(),
            natd: variant.map(|v| (v.natd_payload_type, prf)),
            id_v1: Some(&idir),
            hash_v1: Some(&hash_r),
            ..ElemCtx::default()
        };
        let tpl = &x.main_final_response;
        let payloads = build::v1_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let iv = st.last_block.clone();
        let (bytes, last) =
            self.v1_encrypt(sa, st, tpl.version, EXCH_MAIN, tpl.flags, 0, payloads, &iv)?;
        st.last_block = last;
        Some(bytes)
    }

    /// Sends `messages` (fragmented as the persona says) as the exchange's last response. The
    /// first `answers` of them answer the request; the responder sends the rest of its own
    /// accord.
    #[allow(clippy::too_many_arguments)]
    fn v1_xauth_send(
        &mut self,
        dest: &Dest,
        out: &mut Out,
        sa: &mut Sa,
        st: &mut V1State,
        messages: Vec<Vec<u8>>,
        answers: usize,
        retransmit: bool,
    ) -> bool {
        let mut datagrams = Vec::new();
        let mut initiated = 0usize;
        for (i, m) in messages.into_iter().enumerate() {
            let parts = self.v1_fragments(st, m);
            if i >= answers {
                initiated = initiated.saturating_add(parts.len());
            }
            datagrams.extend(parts);
        }
        match self.send_all_to(dest, out, &mut sa.amp, datagrams, ResponseKind::V1Xauth) {
            Some((wires, delay)) => {
                sa.set_last_responses(wires);
                sa.initiated = initiated;
                if retransmit {
                    self.arm_retransmit(sa, dest.now.saturating_add(delay), ResponseKind::V1Xauth);
                } else {
                    self.disarm_retransmit(sa);
                }
                true
            }
            None => false,
        }
    }

    /// After the farm accepted the phase-1 proof: completes phase 1 (main mode) and sends the
    /// XAUTH request. Returns whether the exchange stays.
    pub(crate) fn v1_xauth_start(&mut self, now: Duration, sa: &mut Sa, out: &mut Out) -> bool {
        let Some(persona) = self.xauth_persona() else {
            return false;
        };
        let Some(x) = persona.ikev1.as_ref().and_then(|p| p.xauth.as_ref()) else {
            return false;
        };
        let Some(mut st) = sa.v1.take() else {
            return false;
        };
        let mut messages = Vec::new();
        if sa.exchange_type == EXCH_MAIN {
            match self.v1_main_final(sa, &mut st, x) {
                Some(m) => messages.push(m),
                None => {
                    sa.v1 = Some(st);
                    out.outcome = "xauth:phase1_unavailable".into();
                    return false;
                }
            }
        }
        let msg_id = self.fresh_msg_id();
        let iv = ikev1::informational_iv(
            st.suite.hash,
            &st.last_block,
            msg_id,
            st.suite.encr.block_len(),
        );
        let attr = self.cfg_attr(&x.request, 0);
        let Some((bytes, last)) = self.v1_cfg_message(sa, &st, x.into(), msg_id, &iv, attr) else {
            sa.v1 = Some(st);
            out.outcome = "xauth:request_unavailable".into();
            return false;
        };
        let answers = messages.len();
        messages.push(bytes);
        st.xauth = Some(XauthState {
            phase: XauthPhase::AwaitReply,
            msg_id,
            iv: last,
            accepted: false,
            address: None,
            probes: Vec::new(),
        });
        let dest = dest_of(now, sa);
        let sent = self.v1_xauth_send(&dest, out, sa, &mut st, messages, answers, true);
        sa.v1 = Some(st);
        sa.stage = Stage::V1Xauth;
        sa.expires = now.saturating_add(self.lifetime());
        out.outcome = if sent {
            "xauth_request_sent".into()
        } else {
            "xauth_request_withheld".into()
        };
        true
    }

    /// The farm's verdict on the XAUTH credentials: sends the persona's status message.
    pub(crate) fn v1_xauth_decided(
        &mut self,
        now: Duration,
        sa: &mut Sa,
        accepted: bool,
        out: &mut Out,
    ) -> bool {
        let Some(persona) = self.xauth_persona() else {
            return false;
        };
        let Some(x) = persona.ikev1.as_ref().and_then(|p| p.xauth.as_ref()) else {
            return false;
        };
        let Some(mut st) = sa.v1.take() else {
            return false;
        };
        let msg_id = self.fresh_msg_id();
        let iv = ikev1::informational_iv(
            st.suite.hash,
            &st.last_block,
            msg_id,
            st.suite.encr.block_len(),
        );
        let m = if accepted { &x.on_accept } else { &x.on_reject };
        let attr = self.cfg_attr(m, 0);
        let Some((bytes, last)) = self.v1_cfg_message(sa, &st, x.into(), msg_id, &iv, attr) else {
            sa.v1 = Some(st);
            out.outcome = "xauth:status_unavailable".into();
            return false;
        };
        if let Some(xs) = st.xauth.as_mut() {
            xs.phase = XauthPhase::AwaitAck;
            xs.msg_id = msg_id;
            xs.iv = last;
            xs.accepted = accepted;
        }
        let dest = dest_of(now, sa);
        let sent = self.v1_xauth_send(&dest, out, sa, &mut st, vec![bytes], 0, true);
        sa.v1 = Some(st);
        sa.stage = Stage::V1Xauth;
        sa.expires = now.saturating_add(self.lifetime());
        let label = if accepted {
            "xauth_accepted"
        } else {
            "xauth_rejected"
        };
        out.outcome = if sent {
            label.to_owned()
        } else {
            format!("{label}:withheld")
        };
        true
    }

    /// The user is in: the SA stays for probes and deletion, like one whose phase 1 was the
    /// whole sign-in, and no longer counts as half-open. Without
    /// `established_lifetime_ms` it keeps the life of a half-open exchange.
    fn v1_signed_in(&mut self, now: Duration, sa: &mut Sa) {
        let lifetime = self
            .persona
            .ikev1
            .as_ref()
            .and_then(|p| p.established_lifetime_ms);
        if let Some(ms) = lifetime {
            sa.expires = now.saturating_add(Duration::from_millis(ms));
            self.sas.established(sa);
        }
    }

    /// Ends the flow with the persona's `finally` reaction. Returns whether the exchange
    /// stays.
    fn v1_xauth_end(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let persona = Arc::clone(&self.persona);
        if let Some(x) = persona.ikev1.as_ref().and_then(|p| p.xauth.as_ref()) {
            // An exchange of its own: it is not what a repeated request gets again.
            self.v1_apart_reaction(req, out, sa, &x.finally, "xauth_finally");
            if x.keep_after_finally
                && let Some(xs) = sa.v1.as_mut().and_then(|st| st.xauth.as_mut())
                && xs.accepted
            {
                xs.phase = XauthPhase::Done;
                self.disarm_retransmit(sa);
                self.v1_signed_in(req.now, sa);
                return true;
            }
        }
        self.close(sa, CloseReason::Finished);
        false
    }

    /// A quick mode request while XAUTH is not over, when the persona has a reaction of its
    /// own for it: the exchange is discarded.
    pub(crate) fn v1_xauth_early_quick(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let Some(reaction) = persona
            .ikev1
            .as_ref()
            .and_then(|p| p.xauth.as_ref())
            .and_then(|x| x.early_quick_mode.as_ref())
        else {
            return self.v1_xauth_other(req, out, sa);
        };
        self.protocol_anomaly(
            req,
            V1,
            ProtocolAnomaly::UnsupportedExchange {
                exchange_type: req.msg.header.exchange_type,
            },
        );
        if sa
            .v1
            .as_ref()
            .and_then(|st| self.v1_protected(req, st))
            .is_none()
        {
            out.outcome = "dropped:unprotected".into();
            return true;
        }
        let dest = Dest::from_req(req);
        self.v1_keyed_reaction(
            &dest,
            sa,
            reaction,
            "early_quick_mode",
            out,
            &req.msg.header,
        );
        self.close(sa, CloseReason::Finished);
        false
    }

    /// Any request other than a transaction message once phase 1 is complete (quick mode,
    /// typically): the end of the flow, when it comes from the peer of phase 1 (see
    /// [`Responder::v1_protected`]).
    pub(crate) fn v1_xauth_other(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        self.protocol_anomaly(
            req,
            V1,
            ProtocolAnomaly::UnsupportedExchange {
                exchange_type: req.msg.header.exchange_type,
            },
        );
        self.v1_xauth_last(req, out, sa)
    }

    /// Ends the flow on a message only the peer of phase 1 can have made; another is left
    /// unanswered and changes nothing.
    fn v1_xauth_last(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let protected = sa.v1.as_ref().and_then(|st| self.v1_protected(req, st));
        if protected.is_none() {
            out.outcome = "dropped:unprotected".into();
            return true;
        }
        self.v1_xauth_end(req, out, sa)
    }

    /// The initiator's transaction message (XAUTH reply, status acknowledgement, mode-config
    /// request).
    pub(crate) fn v1_transaction(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let Some(persona) = self.xauth_persona() else {
            return true;
        };
        let Some(x) = persona.ikev1.as_ref().and_then(|p| p.xauth.as_ref()) else {
            return true;
        };
        let Some(mut st) = sa.v1.take() else {
            return false;
        };
        let Some((phase, cur_id, cur_iv)) = st
            .xauth
            .as_ref()
            .map(|xs| (xs.phase, xs.msg_id, xs.iv.clone()))
        else {
            sa.v1 = Some(st);
            return self.v1_xauth_other(req, out, sa);
        };
        if phase == XauthPhase::Done && !x.repeat_mode_config {
            sa.v1 = Some(st);
            return self.v1_xauth_last(req, out, sa);
        }
        let msg_id = req.msg.header.message_id;
        let block = st.suite.encr.block_len();
        let iv = if msg_id == cur_id {
            cur_iv
        } else if matches!(phase, XauthPhase::AwaitModeConfig | XauthPhase::Done) && msg_id != 0 {
            ikev1::informational_iv(st.suite.hash, &st.last_block, msg_id, block)
        } else {
            self.counters.drop(DropReason::OutOfSequence);
            self.protocol_anomaly(req, V1, ProtocolAnomaly::OutOfSequence);
            out.outcome = "dropped:out_of_sequence".into();
            sa.v1 = Some(st);
            return true;
        };
        let (Some(ct), Some(keys)) = (req.msg.encrypted_v1.as_ref(), st.keys.as_ref()) else {
            self.protocol_anomaly(req, V1, ProtocolAnomaly::DecryptionFailed);
            out.outcome = "dropped:not_encrypted".into();
            sa.v1 = Some(st);
            return true;
        };
        if !self.expensive_ok(req.now) {
            out.outcome = "dropped:overload".into();
            sa.v1 = Some(st);
            return true;
        }
        let mut buf = ct.clone();
        if buf.is_empty()
            || cipher::cbc_decrypt(st.suite.encr, &keys.enc_key, &iv, &mut buf).is_err()
        {
            self.protocol_anomaly(req, V1, ProtocolAnomaly::DecryptionFailed);
            out.outcome = "dropped:decryption_failed".into();
            sa.v1 = Some(st);
            return true;
        }
        let last = ct
            .get(ct.len().saturating_sub(block)..)
            .unwrap_or(&[])
            .to_vec();
        let chain = codec::parse_chain(
            V1,
            req.msg.header.next_payload,
            &buf,
            codec::HEADER_LEN,
            &self.config.limits.codec,
        );
        let hash = chain
            .payloads
            .first()
            .and_then(|p| match (&p.body, p.payload_type) {
                (Body::Hash { data }, pt::V1_HASH) => Some(data.clone()),
                _ => None,
            });
        let attr = chain.payloads.iter().find_map(|p| match &p.body {
            Body::AttrV1(a) => Some(a.clone()),
            _ => None,
        });
        let end = buf.len().saturating_sub(chain.rest.len());
        let verified = hash.as_ref().is_some_and(|h| {
            let start = h.len().saturating_add(4);
            buf.get(start..end).is_some_and(|covered| {
                ikev1::informational_hash(st.suite.hash, &keys.skeyid_a, msg_id, covered) == *h
            })
        });
        let Some(attr) = attr.filter(|_| verified) else {
            let anomaly = if hash.is_some() {
                ProtocolAnomaly::HashMismatch
            } else {
                ProtocolAnomaly::DecryptionFailed
            };
            self.protocol_anomaly(req, V1, anomaly);
            out.outcome = "dropped:bad_transaction".into();
            sa.v1 = Some(st);
            return true;
        };
        if let Some(xs) = st.xauth.as_mut() {
            xs.msg_id = msg_id;
            xs.iv = last;
        }
        let conn = self.sa_conn(sa);
        match (phase, attr.cfg_type) {
            (XauthPhase::AwaitReply, CFG_REPLY) => {
                let get = |t: u16| {
                    attr.attributes
                        .iter()
                        .find(|a| a.attr_type == t)
                        .map(attr_bytes)
                };
                let username = get(XAUTH_USER_NAME)
                    .map(|u| self.emit_identity(&conn, IdentitySource::Xauth, 0, &u));
                let secret = match get(XAUTH_USER_PASSWORD).or_else(|| get(XAUTH_PASSCODE)) {
                    Some(p) => match String::from_utf8(p) {
                        Ok(password) => CapturedSecret::Plaintext { password },
                        Err(e) => CapturedSecret::PlaintextBytes {
                            password: e.into_bytes(),
                        },
                    },
                    None => CapturedSecret::None,
                };
                let credential = CapturedCredential {
                    mechanism: "ike-xauth".into(),
                    username,
                    domain: get(XAUTH_DOMAIN).map(|d| String::from_utf8_lossy(&d).into_owned()),
                    workstation: None,
                    secret,
                };
                self.emit_credential(&conn, &credential, None, Vec::new());
                if let Some(xs) = st.xauth.as_mut() {
                    xs.phase = XauthPhase::AwaitDecision;
                }
                sa.v1 = Some(st);
                // The reply answers this responder's request: nothing to resend for it.
                self.disarm_retransmit(sa);
                sa.set_last_responses(Vec::new());
                sa.stage = Stage::V1AwaitAuth;
                self.authorize(out, sa, credential);
                out.outcome = "xauth_credentials_captured".into();
                true
            }
            (XauthPhase::AwaitAck, CFG_ACK) => {
                self.disarm_retransmit(sa);
                sa.set_last_responses(Vec::new());
                let accepted = st.xauth.as_ref().is_some_and(|xs| xs.accepted);
                let probes = st
                    .xauth
                    .as_mut()
                    .map(|xs| std::mem::take(&mut xs.probes))
                    .unwrap_or_default();
                if accepted && x.mode_config_reply.is_some() {
                    if let Some(xs) = st.xauth.as_mut() {
                        xs.phase = XauthPhase::AwaitModeConfig;
                    }
                    sa.v1 = Some(st);
                    self.v1_signed_in(req.now, sa);
                    for probe in &probes {
                        self.v1_dpd_ack(req, out, sa, probe);
                    }
                    out.outcome = "xauth_status_acknowledged".into();
                    true
                } else {
                    sa.v1 = Some(st);
                    if !accepted && let Some(reaction) = &x.after_rejection {
                        let dest = Dest::from_req(req);
                        let header = &req.msg.header;
                        self.v1_keyed_reaction(
                            &dest,
                            sa,
                            reaction,
                            "xauth_rejected_ack",
                            out,
                            header,
                        );
                        self.close(sa, CloseReason::Finished);
                        return false;
                    }
                    self.v1_xauth_end(req, out, sa)
                }
            }
            (XauthPhase::AwaitModeConfig | XauthPhase::Done, CFG_REQUEST) => {
                self.emit(IkeEvent::ConfigRequest(ConfigRequestEvent {
                    conn,
                    request: cp_of(&attr),
                }));
                let Some(reply) = x.mode_config_reply.as_ref() else {
                    sa.v1 = Some(st);
                    return self.v1_xauth_end(req, out, sa);
                };
                let a = self.mode_config_attr(x, reply, &attr, &mut st);
                let chain_iv = st
                    .xauth
                    .as_ref()
                    .map(|xs| xs.iv.clone())
                    .unwrap_or_default();
                let Some((bytes, last)) =
                    self.v1_cfg_message(sa, &st, x.into(), msg_id, &chain_iv, a)
                else {
                    sa.v1 = Some(st);
                    return self.v1_xauth_end(req, out, sa);
                };
                if let Some(xs) = st.xauth.as_mut() {
                    xs.phase = XauthPhase::Done;
                    xs.iv = last;
                }
                let dest = Dest::from_req(req);
                let sent = self.v1_xauth_send(&dest, out, sa, &mut st, vec![bytes], 1, false);
                sa.v1 = Some(st);
                out.outcome = if sent {
                    "mode_config_replied".into()
                } else {
                    "mode_config_reply_withheld".into()
                };
                true
            }
            (XauthPhase::Done, _) => {
                sa.v1 = Some(st);
                self.v1_xauth_end(req, out, sa)
            }
            _ => {
                self.counters.drop(DropReason::OutOfSequence);
                self.protocol_anomaly(req, V1, ProtocolAnomaly::OutOfSequence);
                out.outcome = "dropped:out_of_sequence".into();
                sa.v1 = Some(st);
                true
            }
        }
    }
}

/// The header fields of a transaction exchange.
#[derive(Clone, Copy)]
pub(crate) struct TransactionHeader {
    pub version: u8,
    pub flags: u8,
    pub payload_header_byte: u8,
}

impl From<&V1Xauth> for TransactionHeader {
    fn from(x: &V1Xauth) -> Self {
        Self {
            version: x.version,
            flags: x.flags,
            payload_header_byte: x.payload_header_byte,
        }
    }
}
