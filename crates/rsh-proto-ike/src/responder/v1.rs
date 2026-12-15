//! IKEv1 responder: main mode up to the encrypted identity message, aggressive mode with
//! pre-shared-key authentication, then the persona's refusal.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret};
use zeroize::Zeroizing;

use crate::codec::{
    self, Anomaly, Body, Header, IdV1, IkeVersion, Notify, Payload, SaV1, flags, pt,
};
use crate::crypto::{cipher, dh, ikev1};
use crate::event::{CloseReason, DropReason, IdentitySource, ProtocolAnomaly};
use crate::persona::{
    MessageIdRule, NotifySpi, Reaction, ResponseKind, SelectionOrder, SpiChoice, V1NotifySpec,
    V1Persona, is_v1_psk,
};

use super::build::{self, ElemCtx};
use super::select::{self, V1Choice};
use super::table::{Sa, SaKey, Stage, V1State};
use super::{
    Dest, Out, ReactExtras, Req, Responder, client_notifies, client_vids, has_certreq,
    is_malformed, missing,
};

pub(crate) const EXCH_MAIN: u8 = 2;
pub(crate) const EXCH_AGGRESSIVE: u8 = 4;
pub(crate) const EXCH_INFO: u8 = 5;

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
        if self.v1_continue(req, out, p1, &mut sa, anomalies) {
            self.restore_sa(sa);
        } else {
            self.discard_sa(sa);
        }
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
        let ik = Self::init_key(req.peer, V1, h.initiator_spi);
        if let Some(k) = self.sas.by_init(&ik)
            && let Some(mut sa) = self.take_sa(&k)
        {
            if sa.last_request == req.ike {
                self.duplicate(req, out, &mut sa);
                self.restore_sa(sa);
                return;
            }
            // A different first message with the same initiator SPI replaces the exchange.
            self.close(&sa, CloseReason::Deleted);
            self.discard_sa(sa);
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
        if is_malformed(anomalies) {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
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
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        };
        self.offer(req, V1);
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
        let r_spi = self.gen_spi(req.peer, req.local, &h.initiator_spi);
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
        }));
        if let Some((wire, delay)) = self.send(req, out, &mut sa.amp, bytes, ResponseKind::V1MainSa)
        {
            sa.last_response = Some(wire);
            self.arm_retransmit(&mut sa, req.now.saturating_add(delay));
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
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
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
        let (psk, random_key) = match self.lookup_psk(&p1.psk, &identity) {
            Some(k) => (k, false),
            None => match &p1.unknown_identity {
                crate::persona::UnknownIdentity::RespondWithRandomKey => {
                    (Zeroizing::new(self.random(32)), true)
                }
                crate::persona::UnknownIdentity::React(r) => {
                    self.react(req, out, r, "unknown_identity", ReactExtras::default());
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
        let r_spi = self.gen_spi(req.peer, req.local, &h.initiator_spi);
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
        }));
        if let Some((wire, delay)) =
            self.send(req, out, &mut sa.amp, bytes, ResponseKind::V1Aggressive)
        {
            sa.last_response = Some(wire);
            self.arm_retransmit(&mut sa, req.now.saturating_add(delay));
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
        if req.peer != sa.peer || req.local != sa.local {
            let natt = sa.v1.as_ref().is_some_and(|s| s.natt_variant.is_some());
            if persona.nat_traversal.port_float && natt && req.peer.ip() == sa.peer.ip() {
                self.sas.repoint(&sa.key, sa.peer, req.peer);
                sa.peer = req.peer;
                sa.local = req.local;
                sa.nat_t_port = req.nat_t_port;
            } else {
                self.protocol_anomaly(req, V1, ProtocolAnomaly::UnknownSa);
                self.react(
                    req,
                    out,
                    &rx.invalid_cookie,
                    "invalid_cookie",
                    ReactExtras::default(),
                );
                return true;
            }
        }
        if sa.last_request == req.ike {
            self.duplicate(req, out, sa);
            return true;
        }
        let exch = req.msg.header.exchange_type;
        match (sa.stage, exch) {
            (_, EXCH_INFO) => {
                self.refresh(sa, req);
                self.v1_informational(req, out, sa)
            }
            (Stage::V1MainSa, EXCH_MAIN) => {
                self.refresh(sa, req);
                self.v1_main_ke(req, out, p1, sa, anomalies);
                true
            }
            (Stage::V1MainKe, EXCH_MAIN) => {
                self.refresh(sa, req);
                self.v1_main_auth(req, out, sa)
            }
            (Stage::V1Aggressive, EXCH_AGGRESSIVE) => {
                self.refresh(sa, req);
                self.v1_aggressive_final(req, out, sa)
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
    ) {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        if is_malformed(anomalies) {
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        }
        if let Some(t) = missing(req.msg, &[pt::V1_KE, pt::V1_NONCE]) {
            self.protocol_anomaly(req, V1, ProtocolAnomaly::MissingPayload { payload_type: t });
            self.react(req, out, &rx.malformed, "malformed", ReactExtras::default());
            return;
        }
        let (Some(g_xi), Some(ni_b)) =
            (data_of(req.msg, pt::V1_KE), data_of(req.msg, pt::V1_NONCE))
        else {
            return;
        };
        let Some(suite) = sa.v1.as_ref().map(|s| s.suite) else {
            return;
        };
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
            return;
        }
        if !self.expensive_ok(req.now) {
            self.react(req, out, &rx.overload, "overload", ReactExtras::default());
            return;
        }
        let Ok(kp) = dh::generate(suite.group, self.env.as_ref()) else {
            return;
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
            return;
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
            return;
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
        if let Some((wire, delay)) = self.send(req, out, &mut sa.amp, bytes, ResponseKind::V1MainKe)
        {
            sa.last_response = Some(wire);
            self.arm_retransmit(sa, req.now.saturating_add(delay));
        }
        out.outcome = "main_ke_sent".into();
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
        let Some(st) = sa.v1.take() else {
            return false;
        };
        let suite = st.suite;
        let h = &req.msg.header;
        let skeyid: Option<Zeroizing<Vec<u8>>> = if is_v1_psk(suite.auth_method) {
            st.psk
                .as_ref()
                .map(|k| ikev1::skeyid_psk(suite.hash, k, &st.ni_b, &st.nr_b))
        } else {
            st.shared
                .as_ref()
                .map(|g| ikev1::skeyid_sig(suite.hash, &st.ni_b, &st.nr_b, g))
        };
        let keys = match (&skeyid, &st.shared) {
            (Some(s), Some(g)) => {
                ikev1::derive(suite.hash, s, g, &phase1_of(sa, &st), suite.encr).ok()
            }
            _ => None,
        };
        let mut st = st;
        let payloads: Option<Vec<Payload>> = match (&req.msg.encrypted_v1, &keys) {
            (Some(ct), Some(k)) => {
                if !self.expensive_ok(req.now) {
                    sa.v1 = Some(st);
                    self.react(req, out, &rx.overload, "overload", ReactExtras::default());
                    return true;
                }
                match self.v1_decrypt(req, &st, &k.enc_key, &k.iv, ct) {
                    Some((p, last)) => {
                        st.last_block = last;
                        Some(p)
                    }
                    None => None,
                }
            }
            (Some(_), None) => None,
            (None, _) => Some(req.msg.payloads.clone()),
        };
        st.keys = keys;
        let valid = payloads.filter(|p| {
            p.first().is_some_and(|f| f.payload_type == pt::V1_ID)
                && p.iter()
                    .any(|x| matches!(x.payload_type, pt::V1_HASH | pt::V1_SIG))
        });
        let conn = self.sa_conn(sa);
        let Some(payloads) = valid else {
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
        };
        let Some((idii, idii_b)) = id_of(&payloads) else {
            sa.v1 = Some(st);
            return true;
        };
        let identity = self.emit_identity(&conn, IdentitySource::V1Main, idii.id_type, &idii.data);
        let certs = certs_of(&payloads);
        let expected = skeyid
            .as_ref()
            .map(|s| ikev1::hash_i(suite.hash, s, &phase1_of(sa, &st), &idii_b));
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
            self.emit_credential(&conn, &c, None, certs);
            c
        };
        st.idii_b = Some(idii_b);
        st.identity = Some(identity);
        sa.v1 = Some(st);
        self.disarm_retransmit(sa);
        sa.stage = Stage::V1AwaitAuth;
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
        self.emit_credential(
            &conn,
            &credential,
            expected.map(|e| e == hash_i),
            Vec::new(),
        );
        sa.v1 = Some(st);
        self.disarm_retransmit(sa);
        sa.stage = Stage::V1AwaitAuth;
        self.authorize(out, sa, credential);
        out.outcome = "aggressive_hash_captured".into();
        true
    }

    fn v1_informational(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) -> bool {
        let payloads = match (&req.msg.encrypted_v1, sa.v1.as_ref()) {
            (None, _) => Some(req.msg.payloads.clone()),
            (Some(ct), Some(st)) => st.keys.as_ref().and_then(|k| {
                let iv = ikev1::informational_iv(
                    st.suite.hash,
                    &st.last_block,
                    req.msg.header.message_id,
                    st.suite.encr.block_len(),
                );
                let mut buf = ct.clone();
                cipher::cbc_decrypt(st.suite.encr, &k.enc_key, &iv, &mut buf).ok()?;
                let chain = codec::parse_chain(
                    V1,
                    req.msg.header.next_payload,
                    &buf,
                    codec::HEADER_LEN,
                    &self.config.limits.codec,
                );
                Some(chain.payloads)
            }),
            (Some(_), None) => None,
        };
        let delete = payloads
            .as_ref()
            .is_some_and(|p| p.iter().any(|x| matches!(x.body, Body::Delete(_))));
        if delete {
            out.outcome = "informational:delete".into();
            self.close(sa, CloseReason::Deleted);
            return false;
        }
        out.outcome = "informational".into();
        true
    }

    /// Sends the persona's final IKEv1 answer and leaves the exchange to be discarded.
    pub(crate) fn v1_finish(&mut self, now: Duration, sa: &mut Sa, accepted: bool, out: &mut Out) {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v1;
        let (reaction, label) = if accepted {
            (&rx.auth_accepted, "auth_accepted")
        } else {
            (&rx.auth_rejected, "auth_rejected")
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
    }

    /// A reaction inside an exchange that may have keys.
    fn v1_keyed_reaction(
        &mut self,
        dest: &Dest,
        sa: &mut Sa,
        reaction: &Reaction,
        label: &str,
        out: &mut Out,
        req_header: &Header,
    ) {
        let ctx = ElemCtx {
            peer: Some(dest.peer),
            local: Some(dest.local),
            i_spi: sa.key.i_spi,
            r_spi: sa.key.r_spi,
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
            }
        }
    }

    /// `HDR*, HASH(1), N` protected with the phase-1 keys (RFC 2409 §5.7).
    fn v1_encrypted_notify(&self, sa: &Sa, spec: &V1NotifySpec) -> Option<Vec<u8>> {
        let p1 = self.persona.ikev1.as_ref()?;
        let st = sa.v1.as_ref()?;
        let keys = st.keys.as_ref()?;
        let msg_id = match spec.message_id {
            MessageIdRule::Random => {
                u32::from_be_bytes(rsh_base::random_array::<4>(self.env.as_ref()))
            }
            MessageIdRule::Zero | MessageIdRule::Echo => 0,
        };
        let r_spi = match spec.responder_spi {
            SpiChoice::Zero => [0; 8],
            SpiChoice::Echo | SpiChoice::Generated => sa.key.r_spi,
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
        let np = Payload::new(pt::V1_N, spec.payload_header_byte, Body::Notify(n));
        let (_, n_bytes) = build::encode_chain(vec![np.clone()])?;
        let hash1 = ikev1::informational_hash(st.suite.hash, &keys.skeyid_a, msg_id, &n_bytes);
        let hp = Payload::new(
            pt::V1_HASH,
            spec.payload_header_byte,
            Body::Hash { data: hash1 },
        );
        let (first, chain) = build::encode_chain(vec![hp, np])?;
        let block = st.suite.encr.block_len();
        let iv = ikev1::informational_iv(st.suite.hash, &st.last_block, msg_id, block);
        let mut body = build::v1_plaintext(&chain, &p1.padding, block, self.env.as_ref());
        cipher::cbc_encrypt(st.suite.encr, &keys.enc_key, &iv, &mut body).ok()?;
        let header = Header {
            initiator_spi: sa.key.i_spi,
            responder_spi: r_spi,
            next_payload: first,
            version: spec.version,
            exchange_type: spec.exchange_type,
            flags: spec.flags | flags::V1_ENCRYPTION,
            message_id: msg_id,
            length: u32::try_from(body.len().saturating_add(codec::HEADER_LEN)).ok()?,
        };
        let mut m = codec::Message::new(header);
        m.encrypted_v1 = Some(body);
        m.encode().ok()
    }
}

/// The phase-1 values of an exchange in progress.
fn phase1_of<'a>(sa: &'a Sa, st: &'a V1State) -> ikev1::Phase1<'a> {
    ikev1::Phase1 {
        g_xi: &st.g_xi,
        g_xr: &st.g_xr,
        cky_i: &sa.key.i_spi,
        cky_r: &sa.key.r_spi,
        sai_b: &st.sai_b,
    }
}
