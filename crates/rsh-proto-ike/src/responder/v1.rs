//! IKEv1 responder: main mode up to the encrypted identity message, aggressive mode with
//! pre-shared-key authentication, fragment reassembly, then the persona's refusal (or XAUTH
//! and mode-config, see `xauth.rs`).

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret};
use zeroize::Zeroizing;

use crate::codec::{
    self, Anomaly, Body, Delete, FragmentV1, Header, IdV1, IkeVersion, Notify, Payload, SaV1,
    flags, pt,
};
use crate::crypto::{cipher, dh, ikev1, sigauth};
use crate::event::{
    CloseReason, ConfigRequestEvent, DropReason, IdentitySource, IkeEvent, ProtocolAnomaly,
};
use crate::persona::{
    MainModePsk, MessageIdRule, NotifySpi, PayloadRules, Reaction, ResponseKind, SelectionOrder,
    SignatureAnswer, SpiChoice, V1DeleteSpec, V1Fragmentation, V1NotifySpec, V1Persona, is_v1_psk,
    over_limit,
};

use super::build::{self, ElemCtx};
use super::select::{self, V1Choice};
use super::table::{Sa, SaKey, Stage, V1Reassembly, V1State, XauthPhase};
use super::xauth::{CFG_REQUEST, EXCH_TRANSACTION, TransactionHeader, cp_of};
use super::{
    Dest, Out, ReactExtras, Req, Responder, client_notifies, client_vids, has_certreq, id_text,
    is_malformed, missing,
};

pub(crate) const EXCH_MAIN: u8 = 2;
pub(crate) const EXCH_AGGRESSIVE: u8 = 4;
pub(crate) const EXCH_INFO: u8 = 5;
pub(crate) const EXCH_QUICK: u8 = 32;

/// Dead peer detection notify types (RFC 3706 §5.3).
const N_R_U_THERE: u16 = 36136;
const N_R_U_THERE_ACK: u16 = 36137;
/// Protocol identifier of the ISAKMP SA in a DELETE (RFC 2408 §3.15).
const PROTO_ISAKMP: u8 = 1;
/// Notify types below this are errors (RFC 2408 §3.14.1).
const N_FIRST_STATUS_TYPE: u16 = 16384;
/// Probes held while XAUTH runs, and the longest sequence data one may carry to be held
/// (RFC 3706 §5.3 gives it four bytes).
const MAX_QUEUED_PROBES: usize = 8;
const MAX_QUEUED_PROBE_DATA: usize = 64;

const V1: IkeVersion = IkeVersion::V1;

fn body_sa(msg: &codec::Message) -> Option<(&SaV1, &Payload)> {
    msg.payloads.iter().find_map(|p| match &p.body {
        Body::SaV1(sa) => Some((sa, p)),
        _ => None,
    })
}

fn data_of(msg: &codec::Message, ptype: u8) -> Option<Vec<u8>> {
    msg.payloads
        .iter()
        .find_map(|p| match (&p.body, p.payload_type == ptype) {
            (
                Body::KeV1 { data }
                | Body::Nonce { data }
                | Body::Hash { data }
                | Body::Sig { data },
                true,
            ) => Some(data.clone()),
            _ => None,
        })
}

fn id_of(payloads: &[Payload]) -> Option<(IdV1, Vec<u8>)> {
    payloads.iter().find_map(|p| match &p.body {
        Body::IdV1(id) => p.encode_body().ok().map(|b| (id.clone(), b)),
        _ => None,
    })
}

fn find_data(payloads: &[Payload], ptype: u8) -> Option<Vec<u8>> {
    payloads
        .iter()
        .find_map(|p| match (&p.body, p.payload_type == ptype) {
            (Body::Hash { data } | Body::Sig { data }, true) => Some(data.clone()),
            _ => None,
        })
}

/// The fragment payload of a fragment message (also when it arrived with the encryption flag,
/// which leaves the body undecoded).
fn fragment_of(msg: &codec::Message, limits: &codec::CodecLimits) -> Option<FragmentV1> {
    let find = |payloads: &[Payload]| {
        payloads.iter().find_map(|p| match &p.body {
            Body::FragV1(f) => Some(f.clone()),
            _ => None,
        })
    };
    if let Some(f) = find(&msg.payloads) {
        return Some(f);
    }
    let enc = msg.encrypted_v1.as_ref()?;
    let chain = codec::parse_chain(V1, msg.header.next_payload, enc, codec::HEADER_LEN, limits);
    find(&chain.payloads)
}

/// Whether the initiator announced fragmentation support with one of the persona's vendor
/// identifiers (prefix match).
pub(crate) fn announced(cfg: &V1Fragmentation, client_vids: &[Vec<u8>]) -> bool {
    client_vids.iter().any(|v| {
        cfg.client_vendor_ids
            .iter()
            .any(|p| !p.0.is_empty() && v.starts_with(&p.0))
    })
}

fn certs_of(payloads: &[Payload]) -> Vec<Vec<u8>> {
    payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::Cert(c) => Some(c.data.clone()),
            _ => None,
        })
        .collect()
}

impl Responder {
    pub(crate) fn v1_handle(&mut self, req: &Req<'_>, out: &mut Out, anomalies: &[Anomaly]) {
        let persona = Arc::clone(&self.persona);
        let Some(p1) = persona.ikev1.as_ref() else {
            return;
        };
        let rx = &persona.reactions.v1;
        let h = &req.msg.header;
        if h.responder_spi == [0u8; 8] {
            match h.exchange_type {
                EXCH_MAIN | EXCH_AGGRESSIVE => self.v1_first(req, out, p1, anomalies),
                EXCH_INFO => out.outcome = "informational:ignored".into(),
                other => {
                    self.protocol_anomaly(
                        req,
                        V1,
                        ProtocolAnomaly::UnsupportedExchange {
                            exchange_type: other,
                        },
                    );
                    self.react(
                        req,
                        out,
                        &rx.unsupported_exchange,
                        "unsupported_exchange",
                        ReactExtras::default(),
                    );
                }
            }
            return;
        }
        let key = SaKey {
            version: V1,
            i_spi: h.initiator_spi,
            r_spi: h.responder_spi,
        };
        let Some(mut sa) = self.take_sa(&key) else {
            self.counters.drop(DropReason::UnknownSa);
            self.protocol_anomaly(req, V1, ProtocolAnomaly::UnknownSa);
            if h.exchange_type == EXCH_INFO {
                out.outcome = "informational:unknown_sa".into();
            } else {
                self.react(
                    req,
                    out,
                    &rx.invalid_cookie,
                    "invalid_cookie",
                    ReactExtras::default(),
                );
            }
            return;
        };
        let keep = if h.next_payload == pt::V1_FRAG {
            self.v1_fragment(req, out, p1, &mut sa)
        } else {
            self.v1_continue(req, out, p1, &mut sa, anomalies)
        };
        if keep {
            self.restore_sa(sa);
        } else {
            self.discard_sa(sa);
        }
    }

    /// Whether `req` may continue `sa` from where it came (floating the exchange to the
    /// NAT-traversal port when allowed); otherwise answers it as an unknown exchange.
    fn v1_peer_ok(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        if req.peer == sa.peer && req.local == sa.local {
            return true;
        }
        let persona = Arc::clone(&self.persona);
        let natt = sa.v1.as_ref().is_some_and(|s| s.natt_variant.is_some());
        if persona.nat_traversal.port_float && natt && req.peer.ip() == sa.peer.ip() {
            self.sas.repoint(sa.peer, req.peer);
            sa.peer = req.peer;
            sa.local = req.local;
            sa.nat_t_port = req.nat_t_port;
            return true;
        }
        self.protocol_anomaly(req, V1, ProtocolAnomaly::UnknownSa);
        self.react(
            req,
            out,
            &persona.reactions.v1.invalid_cookie,
            "invalid_cookie",
            ReactExtras::default(),
        );
        false
    }

    /// A fragment of a message of an exchange: stored until the message is complete, which is
    /// then handled as if it had arrived whole.
    fn v1_fragment(&mut self, req: &Req<'_>, out: &mut Out, p1: &V1Persona, sa: &mut Sa) -> bool {
        if !self.v1_peer_ok(req, out, sa) {
            return true;
        }
        let max_bytes = self.config.limits.max_reassembly_bytes;
        let frag = fragment_of(req.msg, &self.config.limits.codec);
        let reject = |s: &mut Self, out: &mut Out| {
            s.counters.drop(DropReason::Fragment);
            s.protocol_anomaly(req, V1, ProtocolAnomaly::BadFragment);
            out.outcome = "dropped:fragment".into();
        };
        let (Some(cfg), Some(frag), Some(st)) = (p1.fragmentation.as_ref(), frag, sa.v1.as_mut())
        else {
            reject(self, out);
            return true;
        };
        let allowed = cfg.client_vendor_ids.is_empty() || announced(cfg, &st.client_vids);
        if !allowed || frag.number == 0 || frag.number > cfg.max_fragments {
            reject(self, out);
            return true;
        }
        if st.frags.as_ref().is_some_and(|r| r.id != frag.id) {
            st.frags = None;
        }
        let r = st.frags.get_or_insert_with(|| V1Reassembly {
            id: frag.id,
            parts: std::collections::BTreeMap::new(),
            last: None,
            bytes: 0,
        });
        if r.parts.contains_key(&frag.number) {
            out.outcome = "fragment_duplicate".into();
            return true;
        }
        let bytes = r.bytes.saturating_add(frag.data.len());
        let beyond_last = r.last.is_some_and(|l| frag.number > l)
            || (frag.is_last() && r.parts.keys().any(|n| *n > frag.number));
        if bytes > max_bytes || beyond_last || (frag.is_last() && r.last.is_some()) {
            st.frags = None;
            reject(self, out);
            return true;
        }
        r.bytes = bytes;
        if frag.is_last() {
            r.last = Some(frag.number);
        }
        r.parts.insert(frag.number, frag.data);
        let complete = r.last.is_some_and(|l| r.parts.len() == usize::from(l));
        if !complete {
            sa.expires = req.now.saturating_add(self.lifetime());
            out.outcome = "fragment_stored".into();
            return true;
        }
        let whole: Vec<u8> = st
            .frags
            .take()
            .map(|r| r.parts.into_values().flatten().collect())
            .unwrap_or_default();
        let parsed = match codec::parse(&whole, &self.config.limits.codec) {
            Ok(p) => p,
            Err(a) => {
                let conn = self.sa_conn(sa);
                self.anomaly(&conn, Some(V1), crate::event::AnomalyDetail::Codec(a));
                reject(self, out);
                return true;
            }
        };
        let h = &parsed.message.header;
        if h.next_payload == pt::V1_FRAG
            || h.initiator_spi != sa.key.i_spi
            || h.responder_spi != sa.key.r_spi
        {
            reject(self, out);
            return true;
        }
        let conn = self.sa_conn(sa);
        for a in &parsed.anomalies {
            self.anomaly(
                &conn,
                Some(V1),
                crate::event::AnomalyDetail::Codec(a.clone()),
            );
        }
        let inner = Req {
            now: req.now,
            peer: req.peer,
            local: req.local,
            nat_t_port: req.nat_t_port,
            wire: &whole,
            ike: &whole,
            msg: &parsed.message,
        };
        self.v1_continue(&inner, out, p1, sa, &parsed.anomalies)
    }

    /// Sends a response of the exchange, as fragments when [`Responder::v1_fragments`] says so.
    fn v1_send(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        bytes: Vec<u8>,
        kind: ResponseKind,
    ) -> Option<(Vec<Vec<u8>>, Duration)> {
        let parts = match sa.v1.as_deref_mut() {
            Some(st) => self.v1_fragments(st, bytes),
            None => vec![bytes],
        };
        self.send_all_to(&Dest::from_req(req), out, &mut sa.amp, parts, kind)
    }

    /// The datagrams of a response: the message itself, or its fragments when the
    /// persona fragments responses this long and the initiator announced support.
    pub(crate) fn v1_fragments(&self, st: &mut V1State, message: Vec<u8>) -> Vec<Vec<u8>> {
        let Some(cfg) = self
            .persona
            .ikev1
            .as_ref()
            .and_then(|p| p.fragmentation.as_ref())
        else {
            return vec![message];
        };
        let Some(limit) = cfg.fragment_responses_over else {
            return vec![message];
        };
        let Some(header) = Header::parse(&message) else {
            return vec![message];
        };
        let chunk = limit.saturating_sub(codec::HEADER_LEN.saturating_add(8));
        let count = message.len().div_ceil(chunk.max(1));
        if message.len() <= limit
            || !announced(cfg, &st.client_vids)
            || chunk == 0
            || count > usize::from(u8::MAX)
        {
            return vec![message];
        }
        let id = st
            .next_frag_id
            .unwrap_or_else(|| u16::from_be_bytes(rsh_base::random_array::<2>(self.env.as_ref())));
        if cfg.first_fragment_id.is_some() {
            st.next_frag_id = Some(id.wrapping_add(1));
        }
        let mut out = Vec::with_capacity(count);
        for (i, part) in message.chunks(chunk).enumerate() {
            let number = u8::try_from(i.saturating_add(1)).unwrap_or(u8::MAX);
            let last = i.saturating_add(1) == count;
            let hdr = Header {
                next_payload: pt::V1_FRAG,
                flags: header.flags & !flags::V1_ENCRYPTION,
                length: 0,
                ..header.clone()
            };
            let frag = FragmentV1 {
                id,
                number,
                flags: if last { FragmentV1::LAST } else { 0 },
                data: part.to_vec(),
            };
            let p = Payload::new(pt::V1_FRAG, cfg.payload_header_byte, Body::FragV1(frag));
            match build::plain(hdr, vec![p]) {
                Some(b) => out.push(b),
                None => return vec![message],
            }
        }
        out
    }

    fn select_natt(&self, vids: &[Vec<u8>]) -> Option<usize> {
        let nt = &self.persona.nat_traversal;
        match nt.v1_selection {
            SelectionOrder::ResponderOrder => nt
                .v1_variants
                .iter()
                .position(|v| vids.contains(&v.client_vendor_id)),
            SelectionOrder::InitiatorOrder => vids.iter().find_map(|vid| {
                nt.v1_variants
                    .iter()
                    .position(|v| &v.client_vendor_id == vid)
            }),
        }
    }

    fn v1_first(&mut self, req: &Req<'_>, out: &mut Out, p1: &V1Persona, anomalies: &[Anomaly]) {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let h = &req.msg.header;
        if p1.ignore_zero_initiator_cookie && h.initiator_spi == [0u8; 8] {
            out.outcome = "dropped:zero_cookie".into();
            return;
        }
        let ik = self.init_key(req, V1);
        if let Some(k) = self.sas.by_init(&ik)
            && let Some(mut sa) = self.take_sa(&k)
        {
            if sa.last_request == req.ike {
                self.duplicate(req, out, &mut sa);
            } else {
                // The exchange has gone on since this message: a late repeat of it.
                self.counters.drop(DropReason::Duplicate);
                out.outcome = "duplicate:late".into();
            }
            self.restore_sa(sa);
            return;
        }
        if !self.source_not_blocked(req.peer) {
            out.outcome = "dropped:source_blocked".into();
            return;
        }
        let enabled = match h.exchange_type {
            EXCH_MAIN => p1.main_mode,
            _ => p1.aggressive_mode,
        };
        if !enabled {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::UnsupportedExchange {
                    exchange_type: h.exchange_type,
                },
            );
            self.react(
                req,
                out,
                &rx.unsupported_exchange,
                "unsupported_exchange",
                ReactExtras::default(),
            );
            return;
        }
        if p1.require_plain_first_message
            && (h.message_id != 0 || h.flags & flags::V1_ENCRYPTION != 0)
        {
            out.outcome = "dropped:first_message_header".into();
            return;
        }
        if is_malformed(anomalies) {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        }
        let rules = match h.exchange_type {
            EXCH_MAIN => p1.first_message_rules.as_ref(),
            _ => p1.aggressive_rules.as_ref(),
        };
        if rules.is_some_and(|r| self.v1_refused_payloads(req, out, r)) {
            return;
        }
        let Some((client_sa, sa_payload)) = body_sa(req.msg) else {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::MissingPayload {
                    payload_type: pt::V1_SA,
                },
            );
            // Main mode without an SA payload says so as `malformed`.
            let (reaction, label) = if h.exchange_type == EXCH_MAIN {
                (&rx.malformed, "malformed")
            } else {
                rx.unreadable()
            };
            self.react(req, out, reaction, label, ReactExtras::default());
            return;
        };
        self.offer(req, V1);
        if p1.reject_transform_count_mismatch
            && client_sa
                .proposals
                .iter()
                .any(|p| usize::from(p.declared_transforms) != p.transforms.len())
        {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        }
        if let Some(reaction) = &rx.wrong_protocol
            && !client_sa.proposals.iter().any(|p| p.protocol_id == 1)
            && !(p1.reserved_protocol_is_no_proposal
                && client_sa.proposals.iter().all(|p| p.protocol_id == 0))
        {
            self.react(req, out, reaction, "wrong_protocol", ReactExtras::default());
            return;
        }
        let Some(choice) = select::select_v1(p1, client_sa) else {
            self.react(
                req,
                out,
                &rx.no_proposal_chosen,
                "no_proposal_chosen",
                ReactExtras::default(),
            );
            return;
        };
        let Ok(sai_b) = sa_payload.encode_body() else {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        };
        let vids = client_vids(req.msg);
        let natt = self.select_natt(&vids);
        if !self.source_may_open(req.peer) {
            out.outcome = "dropped:source_half_open_cap".into();
            return;
        }
        if h.exchange_type == EXCH_MAIN {
            self.v1_main_sa(req, out, p1, client_sa, &choice, sai_b, natt, &vids);
        } else {
            self.v1_aggressive(req, out, p1, client_sa, &choice, sai_b, natt, &vids);
        }
    }

    /// Applies the persona's payload rules to a message; returns whether that dealt with it.
    fn v1_refused_payloads(&mut self, req: &Req<'_>, out: &mut Out, rules: &PayloadRules) -> bool {
        let types = || req.msg.payloads.iter().map(|p| p.payload_type);
        let error_notified =
            rules.ignored_errors
                && req.msg.payloads.iter().any(
                    |p| matches!(&p.body, Body::Notify(n) if n.notify_type < N_FIRST_STATUS_TYPE),
                );
        if error_notified || types().any(|t| rules.ignored.contains(&t)) {
            out.outcome = "dropped:unexpected_payload".into();
            return true;
        }
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let (reaction, label) = if types().any(|t| rules.refused.contains(&t)) {
            match &rx.unexpected_payload {
                Some(r) => (r, "unexpected_payload"),
                None => (&rx.malformed, "malformed"),
            }
        } else if over_limit(&rules.limits, types()) {
            (&rx.malformed, "malformed")
        } else {
            return false;
        };
        self.react(req, out, reaction, label, ReactExtras::default());
        true
    }

    fn v1_ctx<'a>(
        &self,
        req: &Req<'_>,
        r_spi: [u8; 8],
        natt: Option<usize>,
        hash: crate::crypto::HashAlg,
        vids: &'a [Vec<u8>],
        notifies: &'a [u16],
    ) -> ElemCtx<'a> {
        let variant = natt.and_then(|i| self.persona.nat_traversal.v1_variants.get(i));
        ElemCtx {
            peer: Some(req.peer),
            local: Some(req.local),
            i_spi: req.msg.header.initiator_spi,
            r_spi,
            client_vids: vids,
            client_notifies: notifies,
            client_certreq: has_certreq(req.msg),
            nat_t: variant.is_some(),
            natd: variant.map(|v| (v.natd_payload_type, hash)),
            ..ElemCtx::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn v1_main_sa(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        client_sa: &SaV1,
        choice: &V1Choice,
        sai_b: Vec<u8>,
        natt: Option<usize>,
        vids: &[Vec<u8>],
    ) {
        let h = &req.msg.header;
        let Some(r_spi) = self.fresh_spi(req, V1) else {
            out.outcome = "dropped:spi_in_use".into();
            return;
        };
        let Some(resp_sa) = select::v1_response_sa(p1, client_sa, choice) else {
            return;
        };
        let notifies = client_notifies(req.msg);
        let natt_vid = natt
            .and_then(|i| self.persona.nat_traversal.v1_variants.get(i))
            .map(|v| v.response_vendor_id.clone());
        let mut ctx = self.v1_ctx(req, r_spi, natt, choice.suite.hash, vids, &notifies);
        ctx.sa_v1 = Some(&resp_sa);
        ctx.natt_vid = natt_vid.as_deref();
        let tpl = &p1.main_sa_response;
        let payloads = build::v1_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let header = Header {
            initiator_spi: h.initiator_spi,
            responder_spi: r_spi,
            next_payload: 0,
            version: tpl.version,
            exchange_type: EXCH_MAIN,
            flags: tpl.flags,
            message_id: h.message_id,
            length: 0,
        };
        let Some(bytes) = build::plain(header, payloads) else {
            return;
        };
        let key = SaKey {
            version: V1,
            i_spi: h.initiator_spi,
            r_spi,
        };
        let mut sa = self.new_sa(req, key, EXCH_MAIN, Stage::V1MainSa);
        sa.v1 = Some(Box::new(V1State {
            suite: choice.suite,
            sai_b,
            natt_variant: natt,
            g_xi: Vec::new(),
            g_xr: Vec::new(),
            ni_b: Vec::new(),
            nr_b: Vec::new(),
            shared: None,
            idii_b: None,
            identity: None,
            psk: None,
            keys: None,
            last_block: Vec::new(),
            client_vids: vids.to_vec(),
            frags: None,
            next_frag_id: p1.fragmentation.as_ref().and_then(|f| f.first_fragment_id),
            xauth: None,
            proved: false,
        }));
        if let Some((wires, delay)) = self.v1_send(req, out, &mut sa, bytes, ResponseKind::V1MainSa)
        {
            sa.set_last_responses(wires);
            self.arm_retransmit(
                &mut sa,
                req.now.saturating_add(delay),
                ResponseKind::V1MainSa,
            );
        }
        out.outcome = "main_sa_sent".into();
        self.insert_sa(sa);
    }

    #[allow(clippy::too_many_arguments)]
    fn v1_aggressive(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        client_sa: &SaV1,
        choice: &V1Choice,
        sai_b: Vec<u8>,
        natt: Option<usize>,
        vids: &[Vec<u8>],
    ) {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let h = &req.msg.header;
        if let Some(t) = missing(req.msg, &[pt::V1_KE, pt::V1_NONCE, pt::V1_ID]) {
            self.protocol_anomaly(req, V1, ProtocolAnomaly::MissingPayload { payload_type: t });
            let (reaction, label) = rx.unreadable();
            self.react(req, out, reaction, label, ReactExtras::default());
            return;
        }
        let (Some(g_xi), Some(ni_b), Some((idii, idii_b))) = (
            data_of(req.msg, pt::V1_KE),
            data_of(req.msg, pt::V1_NONCE),
            id_of(&req.msg.payloads),
        ) else {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        };
        if p1.nonce_i_len.is_some_and(|r| !r.contains(ni_b.len())) {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        }
        if p1
            .aggressive_auth_methods
            .as_ref()
            .is_some_and(|m| !m.contains(&choice.suite.offered_auth_method))
        {
            match p1.unknown_identity.reaction() {
                Some(r) => {
                    self.react(req, out, &r, "unknown_identity", ReactExtras::default());
                }
                None => {
                    self.react(
                        req,
                        out,
                        &rx.no_proposal_chosen,
                        "no_proposal_chosen",
                        ReactExtras::default(),
                    );
                }
            }
            return;
        }
        let group = choice.suite.group;
        if g_xi.len() != group.public_len() {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::InvalidKeyExchange {
                    group: group.id(),
                    len: g_xi.len(),
                },
            );
            self.react(
                req,
                out,
                &rx.invalid_key_exchange,
                "invalid_key_exchange",
                ReactExtras::default(),
            );
            return;
        }
        let conn = self.conn(req.peer, req.local, &h.initiator_spi);
        let identity = self.emit_identity(
            &conn,
            IdentitySource::V1Aggressive,
            idii.id_type,
            &idii.data,
        );
        self.note_identity(req, &idii.data);
        let keys_of_identity = p1.aggressive_psk.as_ref().unwrap_or(&p1.psk);
        let (psk, random_key) =
            match self.lookup_psk_typed(keys_of_identity, &identity, &idii.data, idii.id_type) {
                Some(k) => (k, false),
                None => match p1.unknown_identity.reaction() {
                    None => (Zeroizing::new(self.random(32)), true),
                    Some(r) => {
                        self.react(req, out, &r, "unknown_identity", ReactExtras::default());
                        return;
                    }
                },
            };
        if !self.expensive_ok(req.now) {
            self.react(req, out, &rx.overload, "overload", ReactExtras::default());
            return;
        }
        let kp = match dh::generate(group, self.env.as_ref()) {
            Ok(k) => k,
            Err(_) => return,
        };
        let shared = match kp.agree(&g_xi) {
            Ok(s) => s,
            Err(_) => {
                self.protocol_anomaly(
                    req,
                    V1,
                    ProtocolAnomaly::InvalidKeyExchange {
                        group: group.id(),
                        len: g_xi.len(),
                    },
                );
                self.react(
                    req,
                    out,
                    &rx.invalid_key_exchange,
                    "invalid_key_exchange",
                    ReactExtras::default(),
                );
                return;
            }
        };
        let nr_b = self.random(p1.nonce_len);
        let Some(r_spi) = self.fresh_spi(req, V1) else {
            out.outcome = "dropped:spi_in_use".into();
            return;
        };
        let idir = IdV1 {
            id_type: p1.identity.id_type,
            protocol: p1.identity.protocol,
            port: p1.identity.port,
            data: build::id_value(&p1.identity.value, Some(req.local)),
        };
        let idir_b = Payload::new(pt::V1_ID, 0, Body::IdV1(idir.clone()))
            .encode_body()
            .unwrap_or_default();
        let prf = choice.suite.hash;
        let skeyid = ikev1::skeyid_psk(prf, &psk, &ni_b, &nr_b);
        let phase1 = ikev1::Phase1 {
            g_xi: &g_xi,
            g_xr: &kp.public,
            cky_i: &h.initiator_spi,
            cky_r: &r_spi,
            sai_b: &sai_b,
        };
        let hash_r = ikev1::hash_r(prf, &skeyid, &phase1, &idir_b);
        let keys = ikev1::derive(prf, &skeyid, &shared, &phase1, choice.suite.encr).ok();
        let Some(resp_sa) = select::v1_response_sa(p1, client_sa, choice) else {
            return;
        };
        let notifies = client_notifies(req.msg);
        let natt_vid = natt
            .and_then(|i| self.persona.nat_traversal.v1_variants.get(i))
            .map(|v| v.response_vendor_id.clone());
        let mut ctx = self.v1_ctx(req, r_spi, natt, prf, vids, &notifies);
        ctx.sa_v1 = Some(&resp_sa);
        ctx.ke = Some(&kp.public);
        ctx.nonce = Some(&nr_b);
        ctx.id_v1 = Some(&idir);
        ctx.hash_v1 = Some(&hash_r);
        ctx.natt_vid = natt_vid.as_deref();
        let tpl = &p1.aggressive_response;
        let payloads = build::v1_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let header = Header {
            initiator_spi: h.initiator_spi,
            responder_spi: r_spi,
            next_payload: 0,
            version: tpl.version,
            exchange_type: EXCH_AGGRESSIVE,
            flags: tpl.flags,
            message_id: h.message_id,
            length: 0,
        };
        let Some(bytes) = build::plain(header, payloads) else {
            return;
        };
        // The material from which the persona's key can be audited offline.
        let fields: [&[u8]; 9] = [
            &kp.public,
            &g_xi,
            &r_spi,
            &h.initiator_spi,
            &sai_b,
            &idir_b,
            &ni_b,
            &nr_b,
            &hash_r,
        ];
        let credential = CapturedCredential {
            mechanism: "ike-aggressive-psk".into(),
            username: Some(identity.clone()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: "ike-aggressive-psk".into(),
                challenge: fields.get(..8).unwrap_or(&[]).concat(),
                response: hash_r.clone(),
                crackable: Some(ikev1::psk_crack_line(fields)),
            },
        };
        self.emit_credential(&conn, &credential, None, Vec::new());
        let key = SaKey {
            version: V1,
            i_spi: h.initiator_spi,
            r_spi,
        };
        let mut sa = self.new_sa(req, key, EXCH_AGGRESSIVE, Stage::V1Aggressive);
        let iv = keys.as_ref().map(|k| k.iv.clone()).unwrap_or_default();
        sa.v1 = Some(Box::new(V1State {
            suite: choice.suite,
            sai_b,
            natt_variant: natt,
            g_xi,
            g_xr: kp.public.clone(),
            ni_b,
            nr_b,
            shared: Some(shared),
            idii_b: Some(idii_b),
            identity: Some(identity),
            psk: Some(psk),
            keys,
            last_block: iv,
            client_vids: vids.to_vec(),
            frags: None,
            next_frag_id: p1.fragmentation.as_ref().and_then(|f| f.first_fragment_id),
            xauth: None,
            proved: false,
        }));
        if let Some((wire, delay)) =
            self.v1_send(req, out, &mut sa, bytes, ResponseKind::V1Aggressive)
        {
            sa.set_last_responses(wire);
            self.arm_retransmit(
                &mut sa,
                req.now.saturating_add(delay),
                ResponseKind::V1Aggressive,
            );
        }
        out.outcome = if random_key {
            "aggressive_sent:random_key".into()
        } else {
            "aggressive_sent".into()
        };
        self.insert_sa(sa);
    }

    fn v1_continue(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        sa: &mut Sa,
        anomalies: &[Anomaly],
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        if !self.v1_peer_ok(req, out, sa) {
            return true;
        }
        if sa.last_request == req.ike {
            self.duplicate(req, out, sa);
            return true;
        }
        let exch = req.msg.header.exchange_type;
        if p1.ignore_phase_1_message_id
            && exch == EXCH_MAIN
            && req.msg.header.message_id != 0
            && matches!(sa.stage, Stage::V1MainSa | Stage::V1MainKe)
        {
            out.outcome = "dropped:message_id".into();
            return true;
        }
        if let Some(rules) = &p1.established
            && matches!(exch, EXCH_QUICK | EXCH_TRANSACTION)
            && self.v1_unreadable(req, sa)
        {
            self.refresh(sa, req);
            self.protocol_anomaly(req, V1, ProtocolAnomaly::DecryptionFailed);
            return self.v1_apart_reaction(req, out, sa, &rules.unreadable, "unreadable");
        }
        match (sa.stage, exch) {
            (_, EXCH_INFO) => {
                // An informational exchange takes the place of no stored answer: what was
                // resent before it is resent after it.
                let answered = sa.answered;
                self.refresh(sa, req);
                sa.answered = answered;
                self.v1_informational(req, out, sa)
            }
            (Stage::V1MainSa, EXCH_MAIN) => {
                self.refresh(sa, req);
                self.v1_main_ke(req, out, p1, sa, anomalies)
            }
            (Stage::V1MainKe, EXCH_MAIN) => {
                self.refresh(sa, req);
                self.v1_main_auth(req, out, sa)
            }
            (Stage::V1Aggressive, EXCH_AGGRESSIVE) => {
                self.refresh(sa, req);
                self.v1_aggressive_final(req, out, sa)
            }
            (Stage::V1Xauth, EXCH_TRANSACTION) => {
                self.refresh(sa, req);
                self.v1_transaction(req, out, sa)
            }
            (Stage::V1Xauth, EXCH_QUICK)
                if sa
                    .v1
                    .as_ref()
                    .and_then(|st| st.xauth.as_ref())
                    .is_some_and(|x| {
                        matches!(
                            x.phase,
                            XauthPhase::AwaitReply
                                | XauthPhase::AwaitDecision
                                | XauthPhase::AwaitAck
                        )
                    }) =>
            {
                self.refresh(sa, req);
                self.v1_xauth_early_quick(req, out, sa)
            }
            (Stage::V1Xauth, _) => {
                self.refresh(sa, req);
                self.v1_xauth_other(req, out, sa)
            }
            (Stage::V1Established, EXCH_QUICK) => {
                self.refresh(sa, req);
                self.v1_established_quick(req, out, p1, sa)
            }
            (Stage::V1Established, EXCH_TRANSACTION) => {
                self.refresh(sa, req);
                self.v1_established_transaction(req, out, p1, sa)
            }
            (Stage::V1Established, _) => {
                self.refresh(sa, req);
                out.outcome = "established".into();
                true
            }
            (Stage::V1AwaitAuth, _) => {
                self.counters.drop(DropReason::OutOfSequence);
                out.outcome = "awaiting_authorization".into();
                true
            }
            _ => {
                self.protocol_anomaly(req, V1, ProtocolAnomaly::OutOfSequence);
                self.react(
                    req,
                    out,
                    &rx.unsupported_exchange,
                    "unsupported_exchange",
                    ReactExtras::default(),
                );
                true
            }
        }
    }

    fn v1_main_ke(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        sa: &mut Sa,
        anomalies: &[Anomaly],
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let (unreadable, unreadable_label) = rx.unreadable();
        // A payload that does not parse is named as such; after that, payloads that do not
        // belong are refused before the rest of the chain is judged.
        if anomalies
            .iter()
            .any(|a| matches!(a.kind, codec::AnomalyKind::MalformedPayload { .. }))
        {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return true;
        }
        if p1
            .key_exchange_rules
            .as_ref()
            .is_some_and(|r| self.v1_refused_payloads(req, out, r))
        {
            return true;
        }
        if is_malformed(anomalies) {
            self.react(
                req,
                out,
                unreadable,
                unreadable_label,
                ReactExtras::default(),
            );
            return true;
        }
        if let Some(t) = missing(req.msg, &[pt::V1_KE, pt::V1_NONCE]) {
            self.protocol_anomaly(req, V1, ProtocolAnomaly::MissingPayload { payload_type: t });
            self.react(
                req,
                out,
                unreadable,
                unreadable_label,
                ReactExtras::default(),
            );
            return true;
        }
        let (Some(g_xi), Some(ni_b)) =
            (data_of(req.msg, pt::V1_KE), data_of(req.msg, pt::V1_NONCE))
        else {
            return true;
        };
        let Some(suite) = sa.v1.as_ref().map(|s| s.suite) else {
            return true;
        };
        if p1.nonce_i_len.is_some_and(|r| !r.contains(ni_b.len())) {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return true;
        }
        if g_xi.len() != suite.group.public_len() {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::InvalidKeyExchange {
                    group: suite.group.id(),
                    len: g_xi.len(),
                },
            );
            self.react(
                req,
                out,
                &rx.invalid_key_exchange,
                "invalid_key_exchange",
                ReactExtras::default(),
            );
            return true;
        }
        if p1
            .key_exchange_auth_methods
            .as_ref()
            .is_some_and(|m| !m.contains(&suite.offered_auth_method))
        {
            let (reaction, label) = match &rx.unsupported_auth_method {
                Some(r) => (r, "unsupported_auth_method"),
                None => (&rx.no_proposal_chosen, "no_proposal_chosen"),
            };
            let dest = Dest::from_req(req);
            self.v1_keyed_reaction(&dest, sa, reaction, label, out, &req.msg.header);
            self.close(sa, CloseReason::Finished);
            return false;
        }
        if !self.expensive_ok(req.now) {
            self.react(req, out, &rx.overload, "overload", ReactExtras::default());
            return true;
        }
        let Ok(kp) = dh::generate(suite.group, self.env.as_ref()) else {
            return true;
        };
        let Ok(shared) = kp.agree(&g_xi) else {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::InvalidKeyExchange {
                    group: suite.group.id(),
                    len: g_xi.len(),
                },
            );
            self.react(
                req,
                out,
                &rx.invalid_key_exchange,
                "invalid_key_exchange",
                ReactExtras::default(),
            );
            return true;
        };
        let nr_b = self.random(p1.nonce_len);
        // Main mode chooses the key before the identity is known: by peer address.
        let psk = self.lookup_psk(&p1.psk, &req.peer.ip().to_string());
        let vids: Vec<Vec<u8>> = Vec::new();
        let notifies = client_notifies(req.msg);
        let natt = sa.v1.as_ref().and_then(|s| s.natt_variant);
        let natt_vid = natt
            .and_then(|i| self.persona.nat_traversal.v1_variants.get(i))
            .map(|v| v.response_vendor_id.clone());
        let mut ctx = self.v1_ctx(req, sa.key.r_spi, natt, suite.hash, &vids, &notifies);
        ctx.auth_method = Some(suite.offered_auth_method);
        ctx.ke = Some(&kp.public);
        ctx.nonce = Some(&nr_b);
        ctx.natt_vid = natt_vid.as_deref();
        let tpl = &p1.main_ke_response;
        let payloads = build::v1_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let h = &req.msg.header;
        let header = Header {
            initiator_spi: h.initiator_spi,
            responder_spi: sa.key.r_spi,
            next_payload: 0,
            version: tpl.version,
            exchange_type: EXCH_MAIN,
            flags: tpl.flags,
            message_id: h.message_id,
            length: 0,
        };
        let Some(bytes) = build::plain(header, payloads) else {
            return true;
        };
        if let Some(st) = sa.v1.as_mut() {
            st.g_xi = g_xi;
            st.g_xr = kp.public.clone();
            st.ni_b = ni_b;
            st.nr_b = nr_b;
            st.shared = Some(shared);
            st.psk = psk;
        }
        self.disarm_retransmit(sa);
        sa.stage = Stage::V1MainKe;
        if let Some((wires, delay)) = self.v1_send(req, out, sa, bytes, ResponseKind::V1MainKe) {
            sa.set_last_responses(wires);
            self.arm_retransmit(sa, req.now.saturating_add(delay), ResponseKind::V1MainKe);
        }
        out.outcome = "main_ke_sent".into();
        true
    }

    /// Decrypts a phase-1 body with `iv`; returns the payloads and the last ciphertext block.
    fn v1_decrypt(
        &mut self,
        req: &Req<'_>,
        st: &V1State,
        enc_key: &[u8],
        iv: &[u8],
        ct: &[u8],
    ) -> Option<(Vec<Payload>, Vec<u8>)> {
        let mut buf = ct.to_vec();
        let block = st.suite.encr.block_len();
        if buf.is_empty() || cipher::cbc_decrypt(st.suite.encr, enc_key, iv, &mut buf).is_err() {
            return None;
        }
        let last = ct.get(ct.len().saturating_sub(block)..)?.to_vec();
        let chain = codec::parse_chain(
            V1,
            req.msg.header.next_payload,
            &buf,
            codec::HEADER_LEN,
            &self.config.limits.codec,
        );
        if !chain.anomalies.is_empty() || chain.payloads.is_empty() {
            return None;
        }
        Some((chain.payloads, last))
    }

    fn v1_main_auth(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let Some(mut st) = sa.v1.take() else {
            return false;
        };
        let suite = st.suite;
        let h = &req.msg.header;
        let valid_chain = |p: &[Payload]| {
            p.first().is_some_and(|f| f.payload_type == pt::V1_ID)
                && p.iter()
                    .any(|x| matches!(x.payload_type, pt::V1_HASH | pt::V1_SIG))
        };
        // Each attempt: the identity its key belongs to (if restricted), the key, SKEYID.
        type Attempt = (
            Option<String>,
            Option<Zeroizing<Vec<u8>>>,
            Zeroizing<Vec<u8>>,
        );
        let attempts: Vec<Attempt> = if is_v1_psk(suite.auth_method) {
            self.main_mode_keys(&st)
                .into_iter()
                .map(|(owner, k)| {
                    let skeyid = ikev1::skeyid_psk(suite.hash, &k, &st.ni_b, &st.nr_b);
                    (owner, Some(k), skeyid)
                })
                .collect()
        } else {
            st.shared
                .as_ref()
                .map(|g| ikev1::skeyid_sig(suite.hash, &st.ni_b, &st.nr_b, g))
                .map(|s| vec![(None, None, s)])
                .unwrap_or_default()
        };
        let no_attempt = attempts.is_empty();
        if req.msg.encrypted_v1.is_none()
            && let Some(reaction) = &rx.unencrypted_auth
            && let Some((_, _, skeyid)) = attempts.first()
            && let Some(g) = st.shared.as_ref()
        {
            st.keys = ikev1::derive(suite.hash, skeyid, g, &phase1_of(sa, &st), suite.encr).ok();
            if let Some(k) = &st.keys {
                st.last_block.clone_from(&k.iv);
            }
            sa.v1 = Some(st);
            let dest = Dest::from_req(req);
            self.v1_keyed_reaction(&dest, sa, reaction, "unencrypted_auth", out, h);
            self.close(sa, CloseReason::Finished);
            return false;
        }
        type Chosen = (
            Option<Zeroizing<Vec<u8>>>,
            Option<Zeroizing<Vec<u8>>>,
            Option<ikev1::V1Keys>,
            Vec<Payload>,
        );
        type Fallback = (Option<Zeroizing<Vec<u8>>>, Option<ikev1::V1Keys>);
        let mut chosen: Option<Chosen> = None;
        let mut fallback: Option<Fallback> = None;
        for (i, (owner, psk, skeyid)) in attempts.into_iter().enumerate() {
            let keys = st.shared.as_ref().and_then(|g| {
                ikev1::derive(suite.hash, &skeyid, g, &phase1_of(sa, &st), suite.encr).ok()
            });
            let attempt: Option<(Vec<Payload>, Option<Vec<u8>>)> =
                match (&req.msg.encrypted_v1, &keys) {
                    (Some(ct), Some(k)) => {
                        if !self.expensive_ok(req.now) {
                            if i == 0 {
                                sa.v1 = Some(st);
                                self.react(
                                    req,
                                    out,
                                    &rx.overload,
                                    "overload",
                                    ReactExtras::default(),
                                );
                                return true;
                            }
                            break;
                        }
                        self.v1_decrypt(req, &st, &k.enc_key, &k.iv, ct)
                            .map(|(p, last)| (p, Some(last)))
                    }
                    (Some(_), None) => None,
                    (None, _) => Some((req.msg.payloads.clone(), None)),
                };
            let fits = attempt.as_ref().is_some_and(|(p, _)| {
                valid_chain(p)
                    && owner.as_ref().is_none_or(|o| {
                        id_of(p).is_some_and(|(id, _)| id_text(id.id_type, &id.data) == *o)
                    })
            });
            match attempt {
                Some((p, last)) if fits => {
                    if let Some(l) = last {
                        st.last_block = l;
                    }
                    chosen = Some((psk, Some(skeyid), keys, p));
                    break;
                }
                _ => {
                    if fallback.is_none() {
                        fallback = Some((psk, keys));
                    }
                }
            }
        }
        if chosen.is_none()
            && no_attempt
            && req.msg.encrypted_v1.is_none()
            && valid_chain(&req.msg.payloads)
        {
            chosen = Some((None, None, None, req.msg.payloads.clone()));
        }
        let skeyid = match chosen {
            Some((psk, skeyid, keys, p)) => {
                if psk.is_some() {
                    st.psk = psk;
                }
                st.keys = keys;
                Ok((skeyid, p))
            }
            None => {
                if let Some((psk, keys)) = fallback {
                    if psk.is_some() {
                        st.psk = psk;
                    }
                    st.keys = keys;
                }
                // Nothing was read, so a protected refusal starts from the first phase-1
                // IV (RFC 2409 §5.7).
                if st.last_block.is_empty()
                    && let Some(k) = &st.keys
                {
                    st.last_block.clone_from(&k.iv);
                }
                Err(())
            }
        };
        let conn = self.sa_conn(sa);
        let Ok((skeyid, payloads)) = skeyid else {
            // Wrong key or garbage: keep what an offline audit would need.
            let credential = CapturedCredential {
                mechanism: "ike-main-mode".into(),
                username: None,
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "ike-main-encrypted".into(),
                    challenge: [
                        sa.key.i_spi.as_slice(),
                        &sa.key.r_spi,
                        &st.sai_b,
                        &st.g_xi,
                        &st.g_xr,
                        &st.ni_b,
                        &st.nr_b,
                    ]
                    .concat(),
                    response: req.msg.encrypted_v1.clone().unwrap_or_default(),
                    crackable: None,
                },
            };
            self.emit_credential(&conn, &credential, Some(false), Vec::new());
            self.protocol_anomaly(req, V1, ProtocolAnomaly::DecryptionFailed);
            let broken = req.msg.encrypted_v1.as_ref().is_some_and(|c| {
                c.is_empty() || c.len().checked_rem(st.suite.encr.block_len()) != Some(0)
            });
            sa.v1 = Some(st);
            let dest = Dest::from_req(req);
            let (reaction, label) = match &rx.bad_ciphertext_length {
                Some(r) if broken => (r, "bad_ciphertext_length"),
                _ => (&rx.decryption_failed, "decryption_failed"),
            };
            self.v1_keyed_reaction(&dest, sa, reaction, label, out, h);
            if persona
                .ikev1
                .as_ref()
                .is_some_and(|p| p.repeat_after_decryption_failure)
            {
                // Forget the message so that a repeat of it is processed again.
                sa.last_request = Vec::new();
                return true;
            }
            self.close(sa, CloseReason::Finished);
            return false;
        };
        let Some((idii, idii_b)) = id_of(&payloads) else {
            sa.v1 = Some(st);
            return true;
        };
        let identity = self.emit_identity(&conn, IdentitySource::V1Main, idii.id_type, &idii.data);
        let certs = certs_of(&payloads);
        let mut direct: Option<bool> = None;
        let hash_i_prf = sigauth::v1_hash_i_prf(suite.auth_method).unwrap_or(suite.hash);
        let expected = skeyid
            .as_ref()
            .map(|s| ikev1::hash_i(hash_i_prf, s, &phase1_of(sa, &st), &idii_b));
        let credential = if is_v1_psk(suite.auth_method) {
            let hash_i = find_data(&payloads, pt::V1_HASH).unwrap_or_default();
            let fields: [&[u8]; 9] = [
                &st.g_xi,
                &st.g_xr,
                &sa.key.i_spi,
                &sa.key.r_spi,
                &st.sai_b,
                &idii_b,
                &st.ni_b,
                &st.nr_b,
                &hash_i,
            ];
            let matches = expected.as_ref().map(|e| *e == hash_i);
            st.proved = matches == Some(true);
            let c = CapturedCredential {
                mechanism: "ike-main-psk".into(),
                username: Some(identity.clone()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "ike-main-psk".into(),
                    challenge: fields.get(..8).unwrap_or(&[]).concat(),
                    response: hash_i.clone(),
                    crackable: Some(ikev1::psk_crack_line(fields)),
                },
            };
            self.emit_credential(&conn, &c, matches, certs);
            c
        } else {
            let sig = find_data(&payloads, pt::V1_SIG).unwrap_or_default();
            let cfg = persona
                .ikev1
                .as_ref()
                .and_then(|p1| p1.main_mode_signature.as_ref());
            let check = match (cfg, expected.as_ref()) {
                (Some(cfg), Some(hash_i)) if self.expensive_ok(req.now) => Some(sigauth::check(
                    sigauth::Proto::V1,
                    suite.auth_method,
                    &sig,
                    hash_i,
                    &certs,
                    cfg,
                    rsh_base::unix_seconds(self.env.as_ref()),
                )),
                _ => None,
            };
            let matches = check.as_ref().and_then(|c| sigauth::matches(c.verdict));
            st.proved = matches == Some(true);
            if let (Some(cfg), Some(c)) = (cfg, check.as_ref()) {
                direct = match sigauth::answer(cfg, c.verdict) {
                    SignatureAnswer::Policy => None,
                    SignatureAnswer::Reject => Some(false),
                    SignatureAnswer::Accept => Some(true),
                };
            }
            let c = CapturedCredential {
                mechanism: "ike-main-signature".into(),
                username: Some(identity.clone()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: format!("ike-main-sig-{}", suite.auth_method),
                    challenge: expected.unwrap_or_default(),
                    response: sig,
                    crackable: None,
                },
            };
            self.emit_credential_checked(&conn, &c, matches, certs, check);
            c
        };
        st.idii_b = Some(idii_b);
        st.identity = Some(identity);
        sa.v1 = Some(st);
        self.disarm_retransmit(sa);
        sa.stage = Stage::V1AwaitAuth;
        if let Some(accepted) = direct {
            // The persona answers the verdict itself: no question to the farm.
            let keep = self.v1_finish(req.now, sa, accepted, out);
            if !keep {
                self.close(sa, CloseReason::Finished);
            }
            return keep;
        }
        self.authorize(out, sa, credential);
        out.outcome = "main_identity_captured".into();
        true
    }

    fn v1_aggressive_final(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let Some(mut st) = sa.v1.take() else {
            return false;
        };
        let h = &req.msg.header;
        let payloads = match (
            &req.msg.encrypted_v1,
            st.keys.as_ref().map(|k| (k.enc_key.clone(), k.iv.clone())),
        ) {
            (Some(ct), Some((key, iv))) => match self.v1_decrypt(req, &st, &key, &iv, ct) {
                Some((p, last)) => {
                    st.last_block = last;
                    Some(p)
                }
                None => None,
            },
            (Some(_), None) => None,
            (None, _) => Some(req.msg.payloads.clone()),
        };
        let conn = self.sa_conn(sa);
        let identity = st.identity.clone();
        let Some(hash_i) = payloads.as_deref().and_then(|p| find_data(p, pt::V1_HASH)) else {
            if payloads.is_none() {
                self.protocol_anomaly(req, V1, ProtocolAnomaly::DecryptionFailed);
                sa.v1 = Some(st);
                let dest = Dest::from_req(req);
                self.v1_keyed_reaction(
                    &dest,
                    sa,
                    &rx.decryption_failed,
                    "decryption_failed",
                    out,
                    h,
                );
                self.close(sa, CloseReason::Finished);
                return false;
            }
            sa.v1 = Some(st);
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::MissingPayload {
                    payload_type: pt::V1_HASH,
                },
            );
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return true;
        };
        let idii_b = st.idii_b.clone().unwrap_or_default();
        let prf = st.suite.hash;
        let expected = st.psk.as_ref().map(|k| {
            let skeyid = ikev1::skeyid_psk(prf, k, &st.ni_b, &st.nr_b);
            ikev1::hash_i(prf, &skeyid, &phase1_of(sa, &st), &idii_b)
        });
        let fields: [&[u8]; 9] = [
            &st.g_xi,
            &st.g_xr,
            &sa.key.i_spi,
            &sa.key.r_spi,
            &st.sai_b,
            &idii_b,
            &st.ni_b,
            &st.nr_b,
            &hash_i,
        ];
        let credential = CapturedCredential {
            mechanism: "ike-aggressive-psk".into(),
            username: identity,
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: "ike-aggressive-psk-initiator".into(),
                challenge: fields.get(..8).unwrap_or(&[]).concat(),
                response: hash_i.clone(),
                crackable: Some(ikev1::psk_crack_line(fields)),
            },
        };
        let matches = expected.map(|e| e == hash_i);
        st.proved = matches == Some(true);
        self.emit_credential(&conn, &credential, matches, Vec::new());
        sa.v1 = Some(st);
        self.disarm_retransmit(sa);
        sa.stage = Stage::V1AwaitAuth;
        self.authorize(out, sa, credential);
        out.outcome = "aggressive_hash_captured".into();
        true
    }

    /// An informational exchange. A DELETE ends the SA only when it names it (protocol 1
    /// with both cookies); once phase 1 has keys it must also be encrypted under them and
    /// carry a right `HASH(1)`, and before that it is taken as it comes unless the persona
    /// ignores it.
    fn v1_informational(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let persona = Arc::clone(&self.persona);
        let p1 = persona.ikev1.as_ref();
        let keyed = sa.v1.as_ref().is_some_and(|s| s.keys.is_some());
        let payloads = match &req.msg.encrypted_v1 {
            None => Some(req.msg.payloads.clone()),
            Some(_) => sa.v1.as_ref().and_then(|st| self.v1_protected(req, st)),
        };
        let cookies = [sa.key.i_spi, sa.key.r_spi].concat();
        let deletes = || {
            payloads.iter().flatten().filter_map(|x| match &x.body {
                Body::Delete(d) => Some(d),
                _ => None,
            })
        };
        let any_delete = deletes().next().is_some();
        let names_this =
            deletes().any(|d| d.protocol_id == PROTO_ISAKMP && d.spis.contains(&cookies));
        // Anyone who saw the cookies can send one in the clear.
        let clear = req.msg.encrypted_v1.is_none();
        let trusted = !clear || (!keyed && !p1.is_some_and(|p| p.ignore_clear_delete));
        if names_this && trusted {
            out.outcome = "informational:delete".into();
            self.close(sa, CloseReason::Deleted);
            return false;
        }
        // RFC 3706: the protected probe of a peer that proved its key and has signed in.
        let probe = payloads.as_ref().filter(|_| !clear).and_then(|p| {
            p.iter().find_map(|x| match &x.body {
                Body::Notify(n) if n.notify_type == N_R_U_THERE => Some(n.clone()),
                _ => None,
            })
        });
        if let Some(n) = probe
            && p1.is_some_and(|p| p.answer_dpd)
            && let Some(st) = sa.v1.as_mut()
            && st.proved
        {
            let signed_in = sa.established
                || st.xauth.as_ref().is_some_and(|x| {
                    x.accepted && matches!(x.phase, XauthPhase::AwaitModeConfig | XauthPhase::Done)
                });
            if signed_in {
                return self.v1_dpd_ack(req, out, sa, &n);
            }
            // While XAUTH runs the probe waits for the sign-in to succeed.
            if let Some(x) = st.xauth.as_mut()
                && matches!(
                    x.phase,
                    XauthPhase::AwaitReply | XauthPhase::AwaitDecision | XauthPhase::AwaitAck
                )
            {
                if x.probes.len() < MAX_QUEUED_PROBES && n.data.len() <= MAX_QUEUED_PROBE_DATA {
                    x.probes.push(n);
                }
                out.outcome = "dpd_queued".into();
                return true;
            }
        }
        out.outcome = if names_this && clear {
            "informational:unprotected_delete".into()
        } else if any_delete {
            "informational:delete_ignored".into()
        } else {
            "informational".into()
        };
        true
    }

    /// A quick mode or transaction message that starts an exchange in a signed-in SA and
    /// holds nothing its keys can have made.
    fn v1_unreadable(&self, req: &Req<'_>, sa: &Sa) -> bool {
        sa.established
            && req.msg.encrypted_v1.is_some()
            && sa.v1.as_ref().is_some_and(|st| {
                st.xauth
                    .as_ref()
                    .is_none_or(|x| x.msg_id != req.msg.header.message_id)
                    && self.v1_protected(req, st).is_none()
            })
    }

    /// A reaction sent as an exchange of its own inside a kept SA: a repeat of the request
    /// gets nothing again.
    pub(crate) fn v1_apart_reaction(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        reaction: &Reaction,
        label: &str,
    ) -> bool {
        let dest = Dest::from_req(req);
        self.v1_keyed_reaction(&dest, sa, reaction, label, out, &req.msg.header);
        sa.set_last_responses(Vec::new());
        true
    }

    /// A quick mode request in an SA whose phase 1 was the whole sign-in. No tunnel is built.
    fn v1_established_quick(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        sa: &mut Sa,
    ) -> bool {
        self.protocol_anomaly(
            req,
            V1,
            ProtocolAnomaly::UnsupportedExchange {
                exchange_type: EXCH_QUICK,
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
        match &p1.established {
            Some(e) => self.v1_apart_reaction(req, out, sa, &e.quick_mode, "quick_mode"),
            None => {
                out.outcome = "established".into();
                true
            }
        }
    }

    /// A configuration request in an SA that had no XAUTH.
    fn v1_established_transaction(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p1: &V1Persona,
        sa: &mut Sa,
    ) -> bool {
        let request = sa
            .v1
            .as_ref()
            .and_then(|st| self.v1_protected(req, st))
            .and_then(|p| {
                p.into_iter().find_map(|x| match x.body {
                    Body::AttrV1(a) if a.cfg_type == CFG_REQUEST => Some(a),
                    _ => None,
                })
            });
        let Some(request) = request else {
            self.protocol_anomaly(
                req,
                V1,
                ProtocolAnomaly::UnsupportedExchange {
                    exchange_type: EXCH_TRANSACTION,
                },
            );
            out.outcome = "established".into();
            return true;
        };
        let conn = self.sa_conn(sa);
        self.emit(IkeEvent::ConfigRequest(ConfigRequestEvent {
            conn,
            request: cp_of(&request),
        }));
        let Some(cfg) = p1.established.as_ref().and_then(|e| e.mode_config.as_ref()) else {
            out.outcome = "established".into();
            return true;
        };
        let reply = self.cfg_attr(&cfg.reply, request.identifier);
        let message = sa.v1.as_ref().and_then(|st| {
            // The reply continues the exchange: its IV is the request's last block.
            let ct = req.msg.encrypted_v1.as_ref()?;
            let iv = ct.get(ct.len().checked_sub(st.suite.encr.block_len())?..)?;
            let header = TransactionHeader {
                version: cfg.version,
                flags: cfg.flags,
                payload_header_byte: cfg.payload_header_byte,
            };
            self.v1_cfg_message(sa, st, header, req.msg.header.message_id, iv, reply)
        });
        let sent = message.and_then(|(bytes, _)| {
            let dest = Dest::from_req(req);
            self.send_to(&dest, out, &mut sa.amp, bytes, ResponseKind::V1Xauth)
        });
        out.outcome = if sent.is_some() {
            "mode_config_replied".into()
        } else {
            "mode_config_reply_withheld".into()
        };
        if let Some((wire, _)) = sent {
            sa.set_last_response(wire);
        }
        true
    }

    /// `R-U-THERE-ACK` with the probe's sequence number.
    pub(crate) fn v1_dpd_ack(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        probe: &Notify,
    ) -> bool {
        let spec = V1DpdAck {
            version: req.msg.header.version,
            flags: req.msg.header.flags & !flags::V1_ENCRYPTION,
            payload_header_byte: 0,
        };
        let n = Notify {
            doi: Some(1),
            protocol_id: 1,
            notify_type: N_R_U_THERE_ACK,
            spi: [sa.key.i_spi, sa.key.r_spi].concat(),
            data: probe.data.clone(),
        };
        let info = Informational {
            version: spec.version,
            exchange_type: EXCH_INFO,
            flags: spec.flags,
            message_id: self.random_message_id(),
            responder_spi: sa.key.r_spi,
            payload_header_byte: spec.payload_header_byte,
        };
        let bytes = self.v1_encrypted_informational(
            sa,
            &info,
            Payload::new(pt::V1_N, spec.payload_header_byte, Body::Notify(n)),
        );
        let sent = bytes.and_then(|b| {
            let dest = Dest::from_req(req);
            self.send_to(&dest, out, &mut sa.amp, b, ResponseKind::V1AuthResult)
        });
        out.outcome = if sent.is_some() {
            "dpd_acknowledged".into()
        } else {
            "dpd_withheld".into()
        };
        true
    }

    /// The payloads of an encrypted informational or phase-2 message whose HASH(1) is right:
    /// only a peer that derived the keys of phase 1 can have made it.
    pub(crate) fn v1_protected(&self, req: &Req<'_>, st: &V1State) -> Option<Vec<Payload>> {
        let ct = req.msg.encrypted_v1.as_ref()?;
        let keys = st.keys.as_ref()?;
        let msg_id = req.msg.header.message_id;
        if msg_id == 0 || ct.is_empty() {
            return None;
        }
        let iv = ikev1::informational_iv(
            st.suite.hash,
            &st.last_block,
            msg_id,
            st.suite.encr.block_len(),
        );
        let mut buf = ct.clone();
        cipher::cbc_decrypt(st.suite.encr, &keys.enc_key, &iv, &mut buf).ok()?;
        let chain = codec::parse_chain(
            V1,
            req.msg.header.next_payload,
            &buf,
            codec::HEADER_LEN,
            &self.config.limits.codec,
        );
        let first = chain.payloads.first()?;
        let (Body::Hash { data }, pt::V1_HASH) = (&first.body, first.payload_type) else {
            return None;
        };
        // HASH(1) covers the payloads after it, without the padding.
        let end = buf.len().saturating_sub(chain.rest.len());
        let covered = buf.get(data.len().saturating_add(4)..end)?;
        let right = ikev1::informational_hash(st.suite.hash, &keys.skeyid_a, msg_id, covered);
        (right == *data).then_some(chain.payloads)
    }

    /// Candidate main-mode keys, per [`MainModePsk`]: the key chosen by address (if any),
    /// then with `by_identity` the default key and the per-identity keys, each with the
    /// identity it is restricted to.
    fn main_mode_keys(&self, st: &V1State) -> Vec<(Option<String>, Zeroizing<Vec<u8>>)> {
        let mut out: Vec<(Option<String>, Zeroizing<Vec<u8>>)> = Vec::new();
        if let Some(k) = st.psk.clone() {
            out.push((None, k));
        }
        let Some(p1) = self.persona.ikev1.as_ref() else {
            return out;
        };
        if let MainModePsk::ByIdentity { max_keys } = p1.main_mode_psk {
            // A key already tried without restriction need not be tried again.
            let tried = |out: &[(Option<String>, Zeroizing<Vec<u8>>)], k: &[u8]| {
                out.iter().any(|(o, x)| o.is_none() && x.as_slice() == k)
            };
            if let Some(d) = &p1.psk.default {
                let k = Zeroizing::new(d.bytes());
                if !tried(&out, &k) {
                    out.push((None, k));
                }
            }
            for e in &p1.psk.per_identity {
                let k = Zeroizing::new(e.psk.bytes());
                if !tried(&out, &k) {
                    out.push((Some(e.identity.clone()), k));
                }
            }
            out.truncate(max_keys);
        }
        out
    }

    /// Answers the farm's verdict: the persona's final IKEv1 answer (the exchange is then
    /// discarded), or XAUTH when it follows. Returns whether the exchange stays.
    pub(crate) fn v1_finish(
        &mut self,
        now: Duration,
        sa: &mut Sa,
        accepted: bool,
        out: &mut Out,
    ) -> bool {
        if let Some(phase) = sa
            .v1
            .as_ref()
            .and_then(|st| st.xauth.as_ref())
            .map(|x| x.phase)
        {
            if phase == XauthPhase::AwaitDecision {
                return self.v1_xauth_decided(now, sa, accepted, out);
            }
            out.outcome = "xauth:stale_decision".into();
            return true;
        }
        let harvest = self
            .persona
            .ikev1
            .as_ref()
            .and_then(|p| p.xauth.as_ref())
            .is_some_and(|x| x.after_rejected_phase_1)
            // Without the key the initiator could not read the request, and no gateway sends it.
            && sa.v1.as_ref().is_some_and(|st| st.proved);
        if (accepted || harvest) && self.v1_xauth_applies(sa) {
            return self.v1_xauth_start(now, sa, out);
        }
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let aggressive = sa.exchange_type == EXCH_AGGRESSIVE;
        let special = if accepted {
            &rx.aggressive_accepted
        } else {
            &rx.aggressive_rejected
        };
        let (reaction, label) = match special {
            Some(r) if aggressive && accepted => (r, "aggressive_accepted"),
            Some(r) if aggressive => (r, "aggressive_rejected"),
            _ if accepted => (&rx.auth_accepted, "auth_accepted"),
            _ => (&rx.auth_rejected, "auth_rejected"),
        };
        let header = Header {
            initiator_spi: sa.key.i_spi,
            responder_spi: sa.key.r_spi,
            next_payload: 0,
            version: 0x10,
            exchange_type: sa.exchange_type,
            flags: 0,
            message_id: 0,
            length: 0,
        };
        let dest = Dest {
            now,
            peer: sa.peer,
            local: sa.local,
            nat_t_port: sa.nat_t_port,
            i_spi: sa.key.i_spi,
        };
        self.v1_keyed_reaction(&dest, sa, reaction, label, out, &header);
        // A gateway that answers with an error keeps nothing, however right the key was.
        let refusal = match reaction {
            Reaction::NotifyV1(n) => n.notify_type < N_FIRST_STATUS_TYPE,
            Reaction::DeleteV1(_) => true,
            Reaction::NotifyV2(_) | Reaction::Silence => false,
        };
        let lifetime = persona
            .ikev1
            .as_ref()
            .and_then(|p| p.established_lifetime_ms)
            .filter(|_| accepted && !refusal && sa.v1.as_ref().is_some_and(|st| st.keys.is_some()));
        let Some(ms) = lifetime else {
            return false;
        };
        sa.stage = Stage::V1Established;
        sa.expires = now.saturating_add(Duration::from_millis(ms));
        self.sas.established(sa);
        true
    }

    /// A reaction inside an exchange that may have keys.
    pub(crate) fn v1_keyed_reaction(
        &mut self,
        dest: &Dest,
        sa: &mut Sa,
        reaction: &Reaction,
        label: &str,
        out: &mut Out,
        req_header: &Header,
    ) {
        // A refusal after the proposal was chosen may carry a hash of nothing.
        let random_hash = match reaction {
            Reaction::NotifyV1(spec) if spec.random_hash => sa
                .v1
                .as_ref()
                .map(|st| self.random(st.suite.hash.output_len())),
            _ => None,
        };
        let ctx = ElemCtx {
            peer: Some(dest.peer),
            local: Some(dest.local),
            i_spi: sa.key.i_spi,
            r_spi: sa.key.r_spi,
            hash_v1: random_hash.as_deref(),
            ..ElemCtx::default()
        };
        let mut hdr = req_header.clone();
        hdr.responder_spi = sa.key.r_spi;
        let bytes = match reaction {
            Reaction::Silence => None,
            Reaction::NotifyV1(spec) if spec.encrypted => self
                .v1_encrypted_notify(sa, spec)
                .or_else(|| build::v1_notify(spec, &hdr, sa.key.r_spi, &ctx, self.env.as_ref())),
            Reaction::NotifyV1(spec) => {
                build::v1_notify(spec, &hdr, sa.key.r_spi, &ctx, self.env.as_ref())
            }
            Reaction::NotifyV2(spec) => {
                build::v2_notify_parts(spec, &hdr, sa.key.r_spi, &ctx, self.env.as_ref())
                    .and_then(|(h, p)| build::plain(h, vec![p]))
            }
            Reaction::DeleteV1(spec) => self.v1_encrypted_delete(sa, spec),
        };
        match bytes {
            None => out.outcome = format!("reaction:{label}:silence"),
            Some(b) => {
                let sent = self.send_to(dest, out, &mut sa.amp, b, ResponseKind::V1AuthResult);
                out.outcome = if sent.is_some() {
                    format!("reaction:{label}")
                } else {
                    format!("reaction:{label}:withheld")
                };
                if let Some((wire, _)) = sent {
                    sa.set_last_response(wire);
                }
            }
        }
    }

    /// `HDR*, HASH(1), N` protected with the phase-1 keys (RFC 2409 §5.7).
    fn v1_encrypted_notify(&self, sa: &Sa, spec: &V1NotifySpec) -> Option<Vec<u8>> {
        let st = sa.v1.as_ref()?;
        st.keys.as_ref()?;
        let r_spi = match spec.responder_spi {
            SpiChoice::Zero => [0; 8],
            SpiChoice::Echo | SpiChoice::Generated | SpiChoice::EchoOrGenerated => sa.key.r_spi,
        };
        let ctx = ElemCtx {
            peer: Some(sa.peer),
            local: Some(sa.local),
            i_spi: sa.key.i_spi,
            r_spi,
            ..ElemCtx::default()
        };
        let n = Notify {
            doi: Some(spec.doi),
            protocol_id: spec.protocol_id,
            notify_type: spec.notify_type,
            spi: match &spec.spi {
                NotifySpi::Cookies => [sa.key.i_spi, r_spi].concat(),
                NotifySpi::Fixed(b) => b.clone(),
            },
            data: build::notify_data(&spec.data, &ctx)?,
        };
        let msg_id = match spec.message_id {
            MessageIdRule::Random => self.random_message_id(),
            MessageIdRule::Zero | MessageIdRule::Echo => 0,
        };
        let info = Informational {
            version: spec.version,
            exchange_type: spec.exchange_type,
            flags: spec.flags,
            message_id: msg_id,
            responder_spi: r_spi,
            payload_header_byte: spec.payload_header_byte,
        };
        self.v1_encrypted_informational(
            sa,
            &info,
            Payload::new(pt::V1_N, spec.payload_header_byte, Body::Notify(n)),
        )
    }

    /// `HDR*, HASH(1), D`: the responder deletes the ISAKMP SA.
    fn v1_encrypted_delete(&self, sa: &Sa, spec: &V1DeleteSpec) -> Option<Vec<u8>> {
        let delete = Delete {
            doi: Some(spec.doi),
            protocol_id: spec.protocol_id,
            spi_size: 16,
            spis: vec![[sa.key.i_spi, sa.key.r_spi].concat()],
        };
        let info = Informational {
            version: spec.version,
            exchange_type: EXCH_INFO,
            flags: spec.flags,
            message_id: self.random_message_id(),
            responder_spi: sa.key.r_spi,
            payload_header_byte: spec.payload_header_byte,
        };
        self.v1_encrypted_informational(
            sa,
            &info,
            Payload::new(pt::V1_D, spec.payload_header_byte, Body::Delete(delete)),
        )
    }

    fn random_message_id(&self) -> u32 {
        u32::from_be_bytes(rsh_base::random_array::<4>(self.env.as_ref()))
    }

    /// One payload behind `HASH(1)`, encrypted with the phase-1 keys under its own IV.
    fn v1_encrypted_informational(
        &self,
        sa: &Sa,
        info: &Informational,
        payload: Payload,
    ) -> Option<Vec<u8>> {
        let p1 = self.persona.ikev1.as_ref()?;
        let st = sa.v1.as_ref()?;
        let keys = st.keys.as_ref()?;
        let (_, bytes) = build::encode_chain(vec![payload.clone()])?;
        let hash1 =
            ikev1::informational_hash(st.suite.hash, &keys.skeyid_a, info.message_id, &bytes);
        let hp = Payload::new(
            pt::V1_HASH,
            info.payload_header_byte,
            Body::Hash { data: hash1 },
        );
        let (first, chain) = build::encode_chain(vec![hp, payload])?;
        let block = st.suite.encr.block_len();
        let iv = ikev1::informational_iv(st.suite.hash, &st.last_block, info.message_id, block);
        let mut body = build::v1_plaintext(&chain, &p1.padding, block, self.env.as_ref());
        cipher::cbc_encrypt(st.suite.encr, &keys.enc_key, &iv, &mut body).ok()?;
        let header = Header {
            initiator_spi: sa.key.i_spi,
            responder_spi: info.responder_spi,
            next_payload: first,
            version: info.version,
            exchange_type: info.exchange_type,
            flags: info.flags | flags::V1_ENCRYPTION,
            message_id: info.message_id,
            length: u32::try_from(body.len().saturating_add(codec::HEADER_LEN)).ok()?,
        };
        let mut m = codec::Message::new(header);
        m.encrypted_v1 = Some(body);
        m.encode().ok()
    }
}

/// The header fields of a dead-peer-detection answer.
struct V1DpdAck {
    version: u8,
    flags: u8,
    payload_header_byte: u8,
}

/// The header of an encrypted informational message.
struct Informational {
    version: u8,
    exchange_type: u8,
    flags: u8,
    message_id: u32,
    responder_spi: [u8; 8],
    payload_header_byte: u8,
}

/// The phase-1 values of an exchange in progress.
pub(crate) fn phase1_of<'a>(sa: &'a Sa, st: &'a V1State) -> ikev1::Phase1<'a> {
    ikev1::Phase1 {
        g_xi: &st.g_xi,
        g_xr: &st.g_xr,
        cky_i: &sa.key.i_spi,
        cky_r: &sa.key.r_spi,
        sai_b: &st.sai_b,
    }
}
