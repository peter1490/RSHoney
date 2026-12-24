//! Shared test helpers: fixture loading, request builders and a minimal SNMPv3 manager.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{Env, TestEnv};
use rsh_proto_snmp::ber::{
    self, DecodeOptions, EmptyOidForm, IntegerForm, LengthForm, OidForm, SingleArcForm,
    UnsignedForm, tag,
};
use rsh_proto_snmp::message::{
    self, AnyPdu, IntegerRules, LengthRules, Message, Pdu, ScopedData, UsmParams, V3Data, V3Out,
};
use rsh_proto_snmp::usm::{self, AuthProtocol, PrivProtocol};
use rsh_proto_snmp::value::ValueEncoding;
use rsh_proto_snmp::{
    AgentConfig, CollectingObserver, ObjectStore, Oid, SnmpAgent, SnmpPersona, TreeDescriptor,
    Value,
};

pub const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

pub fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURES}/{name}")).expect("fixture")
}

pub fn persona(name: &str) -> SnmpPersona {
    SnmpPersona::from_yaml(&fixture(&format!("illustrative-{name}.persona.yaml"))).expect("persona")
}

pub fn tree() -> TreeDescriptor {
    TreeDescriptor::from_yaml(&fixture("illustrative-device.tree.yaml")).expect("tree")
}

pub fn peer() -> SocketAddr {
    "203.0.113.57:40001".parse().unwrap()
}

pub fn local() -> SocketAddr {
    "198.51.100.20:161".parse().unwrap()
}

pub struct Harness {
    pub agent: SnmpAgent,
    pub env: Arc<TestEnv>,
    pub obs: Arc<CollectingObserver>,
}

impl Harness {
    pub fn with(persona: SnmpPersona, desc: &TreeDescriptor) -> Self {
        Self::with_env(persona, desc, Arc::new(TestEnv::default()))
    }

    pub fn with_env(persona: SnmpPersona, desc: &TreeDescriptor, env: Arc<TestEnv>) -> Self {
        let (store, _w) =
            ObjectStore::from_descriptor(desc, &persona.encoding.values).expect("store");
        let obs = Arc::new(CollectingObserver::new());
        let agent = SnmpAgent::new(AgentConfig {
            persona: Arc::new(persona),
            store: Arc::new(store),
            env: env.clone(),
            observer: obs.clone(),
            auth_policy: None,
            decoy_id: "dcy_test".into(),
        })
        .expect("agent");
        Harness { agent, env, obs }
    }

    pub fn new(name: &str) -> Self {
        Self::with(persona(name), &tree())
    }

    pub fn now(&self) -> Duration {
        self.env.monotonic()
    }

    /// Sends one datagram and returns the single immediate response, if any.
    pub fn ask(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        self.ask_from(peer(), req)
    }

    /// Like [`Harness::ask`] but also releases a delayed response.
    pub fn ask_any(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if let Some(r) = self.ask(req) {
            return Some(r);
        }
        let later = self.now() + Duration::from_secs(5);
        let out = self.agent.handle_timeout(later);
        assert!(out.len() <= 1);
        out.into_iter().next().map(|t| t.payload.to_vec())
    }

    pub fn ask_from(&mut self, from: SocketAddr, req: &[u8]) -> Option<Vec<u8>> {
        let now = self.now();
        let out = self.agent.handle_datagram(now, from, local(), req);
        assert!(out.len() <= 1);
        out.into_iter().next().map(|t| {
            assert_eq!(t.to, from);
            assert_eq!(t.from, local());
            t.payload.to_vec()
        })
    }
}

pub fn minimal_rules() -> LengthRules {
    LengthRules {
        message: LengthForm::Minimal,
        pdu: LengthForm::Minimal,
        varbind_list: LengthForm::Minimal,
        varbind: LengthForm::Minimal,
        field: LengthForm::Minimal,
        v3_global_data: LengthForm::Minimal,
        v3_security_parameters: LengthForm::Minimal,
        v3_scoped_pdu: LengthForm::Minimal,
    }
}

pub fn minimal_ints() -> IntegerRules {
    IntegerRules {
        version: IntegerForm::Minimal,
        request_id: IntegerForm::Minimal,
        error_fields: IntegerForm::Minimal,
        v3_header: IntegerForm::Minimal,
        usm: IntegerForm::Minimal,
    }
}

pub fn minimal_values() -> ValueEncoding {
    ValueEncoding {
        length: LengthForm::Minimal,
        integer: IntegerForm::Minimal,
        unsigned: UnsignedForm {
            leading_zero: true,
            min_octets: 0,
        },
        oid: OidForm {
            empty: EmptyOidForm::ZeroLength,
            single_arc: SingleArcForm::Times40,
        },
    }
}

pub fn oid(s: &str) -> Oid {
    s.parse().unwrap()
}

fn oid_tlv(o: &Oid) -> Vec<u8> {
    ber::tlv(
        tag::OID,
        &ber::encode_oid_content(o.arcs(), minimal_values().oid),
        LengthForm::Minimal,
    )
}

/// Encodes a PDU (manager side, minimal forms).
pub fn pdu(pdu_tag: u8, rid: i32, a: i32, b: i32, vbs: &[(Oid, Value)]) -> Vec<u8> {
    let varbinds: Vec<Vec<u8>> = vbs
        .iter()
        .map(|(o, v)| {
            message::varbind_tlv(
                &oid_tlv(o),
                &v.encode(&minimal_values()),
                LengthForm::Minimal,
            )
        })
        .collect();
    message::pdu_tlv(
        pdu_tag,
        &message::int_tlv(i64::from(rid), IntegerForm::Minimal, LengthForm::Minimal),
        &message::int_tlv(i64::from(a), IntegerForm::Minimal, LengthForm::Minimal),
        &message::int_tlv(i64::from(b), IntegerForm::Minimal, LengthForm::Minimal),
        &varbinds,
        &minimal_rules(),
    )
}

/// A v1 (version 0) or v2c (version 1) message.
pub fn community_msg(version: i64, community: &[u8], pdu: &[u8]) -> Vec<u8> {
    message::community_message(
        &message::int_tlv(version, IntegerForm::Minimal, LengthForm::Minimal),
        community,
        pdu,
        &minimal_rules(),
    )
}

pub fn get(version: i64, community: &str, rid: i32, oids: &[&str]) -> Vec<u8> {
    let vbs: Vec<(Oid, Value)> = oids.iter().map(|o| (oid(o), Value::Null)).collect();
    community_msg(version, community.as_bytes(), &pdu(0xA0, rid, 0, 0, &vbs))
}

pub fn get_next(version: i64, community: &str, rid: i32, oids: &[&str]) -> Vec<u8> {
    let vbs: Vec<(Oid, Value)> = oids.iter().map(|o| (oid(o), Value::Null)).collect();
    community_msg(version, community.as_bytes(), &pdu(0xA1, rid, 0, 0, &vbs))
}

pub fn get_bulk(community: &str, rid: i32, nr: i32, mr: i32, oids: &[&str]) -> Vec<u8> {
    let vbs: Vec<(Oid, Value)> = oids.iter().map(|o| (oid(o), Value::Null)).collect();
    community_msg(1, community.as_bytes(), &pdu(0xA5, rid, nr, mr, &vbs))
}

pub fn set(version: i64, community: &str, rid: i32, vbs: &[(Oid, Value)]) -> Vec<u8> {
    community_msg(version, community.as_bytes(), &pdu(0xA3, rid, 0, 0, vbs))
}

/// Decodes a response (lenient) into its PDU.
pub fn response_pdu(bytes: &[u8]) -> Pdu {
    let data = Bytes::copy_from_slice(bytes);
    let d = message::decode_message(&data, &DecodeOptions::lenient(), 10_000);
    match d.result.expect("decodable response") {
        Message::Community(m) => match m.pdu {
            AnyPdu::Standard(p) => p,
            AnyPdu::TrapV1(_) => panic!("trap"),
        },
        Message::V3(m) => match m.data {
            ScopedData::Plain(s) => match s.pdu {
                AnyPdu::Standard(p) => p,
                AnyPdu::TrapV1(_) => panic!("trap"),
            },
            ScopedData::Encrypted(_) => panic!("encrypted"),
            ScopedData::Unreadable => panic!("unreadable"),
        },
    }
}

pub fn names(p: &Pdu) -> Vec<String> {
    p.varbinds.iter().map(|v| v.name.to_string()).collect()
}

/// A minimal SNMPv3 manager (USM), for tests.
pub struct Manager {
    pub user: Vec<u8>,
    pub auth: Option<(AuthProtocol, String)>,
    pub privacy: Option<(PrivProtocol, String)>,
    pub engine_id: Vec<u8>,
    pub boots: i32,
    pub time: i32,
    pub msg_id: i32,
    pub salt: u64,
    /// Overrides the scoped PDU's context engine id (default: `engine_id`).
    pub context_engine: Option<Vec<u8>>,
    pub context_name: Vec<u8>,
}

pub struct V3Reply {
    pub flags: u8,
    pub usm: UsmParams,
    pub pdu: Pdu,
    pub context_engine_id: Vec<u8>,
    pub context_name: Vec<u8>,
    pub digest_ok: Option<bool>,
}

impl Manager {
    pub fn new(user: &str) -> Self {
        Manager {
            user: user.as_bytes().to_vec(),
            auth: None,
            privacy: None,
            engine_id: Vec::new(),
            boots: 0,
            time: 0,
            msg_id: 1000,
            salt: 0x0102_0304_0506_0708,
            context_engine: None,
            context_name: Vec::new(),
        }
    }

    pub fn auth(mut self, p: AuthProtocol, pw: &str) -> Self {
        self.auth = Some((p, pw.into()));
        self
    }

    pub fn privacy(mut self, p: PrivProtocol, pw: &str) -> Self {
        self.privacy = Some((p, pw.into()));
        self
    }

    fn auth_key(&self) -> Option<(AuthProtocol, Vec<u8>)> {
        let (p, pw) = self.auth.as_ref()?;
        let ku = usm::password_to_key(*p, pw.as_bytes()).ok()?;
        Some((*p, usm::localize_key(*p, &ku, &self.engine_id)))
    }

    fn priv_key(&self) -> Option<(PrivProtocol, Vec<u8>)> {
        let (a, _) = self.auth.as_ref()?;
        let (p, pw) = self.privacy.as_ref()?;
        let ku = usm::password_to_key(*a, pw.as_bytes()).ok()?;
        let kul = usm::localize_key(*a, &ku, &self.engine_id);
        Some((*p, usm::priv_key(*a, *p, &kul, &self.engine_id).ok()?))
    }

    /// Builds a request at `flags` (auth/priv bits; reportable is added).
    pub fn request(&mut self, pdu_bytes: &[u8], flags: u8) -> Vec<u8> {
        self.msg_id += 1;
        let ce = self
            .context_engine
            .clone()
            .unwrap_or_else(|| self.engine_id.clone());
        let scoped = message::scoped_pdu_tlv(&ce, &self.context_name, pdu_bytes, &minimal_rules());
        let mut priv_params = Vec::new();
        let data = if flags & 2 != 0 {
            let (p, key) = self.priv_key().expect("priv key");
            self.salt = self.salt.wrapping_add(1);
            let salt: [u8; 8] = if p.is_cbc() {
                let mut s = [0u8; 8];
                s[..4].copy_from_slice(&(self.boots as u32).to_be_bytes());
                s[4..].copy_from_slice(&(self.salt as u32).to_be_bytes());
                s
            } else {
                self.salt.to_be_bytes()
            };
            priv_params = salt.to_vec();
            usm::encrypt(p, &key, self.boots as u32, self.time as u32, &salt, &scoped).unwrap()
        } else {
            scoped
        };
        let auth = if flags & 1 != 0 {
            self.auth_key()
        } else {
            None
        };
        let usm_p = UsmParams {
            engine_id: self.engine_id.clone().into(),
            boots: self.boots,
            time: self.time,
            user: self.user.clone().into(),
            auth_params: auth
                .as_ref()
                .map(|(p, _)| vec![0u8; p.mac_len()])
                .unwrap_or_default()
                .into(),
            priv_params: priv_params.into(),
            auth_params_range: 0..0,
        };
        let mid = message::int_tlv(
            i64::from(self.msg_id),
            IntegerForm::Minimal,
            LengthForm::Minimal,
        );
        let out = V3Out {
            msg_id_tlv: &mid,
            msg_max_size: 65507,
            flags: flags | 4,
            usm: &usm_p,
            data: if flags & 2 != 0 {
                V3Data::Encrypted(&data)
            } else {
                V3Data::Plain(&data)
            },
        };
        let (mut msg, off) = message::v3_message(&out, &minimal_ints(), &minimal_rules());
        if let Some((p, k)) = auth {
            let d = usm::auth_digest(p, &k, &msg);
            msg[off..off + d.len()].copy_from_slice(&d);
        }
        msg
    }

    /// Discovery: empty engine id and user, noAuthNoPriv, a get with no varbinds.
    pub fn discovery(&mut self) -> Vec<u8> {
        let saved_user = std::mem::take(&mut self.user);
        let saved_engine = std::mem::take(&mut self.engine_id);
        let (b, t) = (self.boots, self.time);
        self.boots = 0;
        self.time = 0;
        let m = self.request(&pdu(0xA0, 1, 0, 0, &[]), 0);
        self.user = saved_user;
        self.engine_id = saved_engine;
        self.boots = b;
        self.time = t;
        m
    }

    /// Decodes a reply, verifying the digest and decrypting.
    pub fn parse(&self, bytes: &[u8]) -> V3Reply {
        let data = Bytes::copy_from_slice(bytes);
        let d = message::decode_message(&data, &DecodeOptions::strict(), 10_000);
        let m = match d.result.expect("decodable v3 reply") {
            Message::V3(m) => m,
            Message::Community(_) => panic!("not v3"),
        };
        let usm_p = m.usm.clone().expect("usm");
        let digest_ok = if m.flags & 1 != 0 {
            let (p, k) = self.auth_key().expect("auth key");
            let mut z = bytes.to_vec();
            z[usm_p.auth_params_range.clone()].fill(0);
            Some(usm::verify_digest(p, &k, &z, &usm_p.auth_params))
        } else {
            None
        };
        let scoped = match m.data {
            ScopedData::Plain(s) => s,
            ScopedData::Encrypted(ct) => {
                let (p, key) = self.priv_key().expect("priv key");
                let pt = usm::decrypt(
                    p,
                    &key,
                    usm_p.boots as u32,
                    usm_p.time as u32,
                    &usm_p.priv_params,
                    &ct,
                )
                .expect("decrypt");
                let (r, _, _) =
                    message::decode_scoped_pdu(&Bytes::from(pt), &DecodeOptions::strict(), 10_000);
                r.expect("scoped pdu")
            }
            ScopedData::Unreadable => panic!("unreadable"),
        };
        let pdu = match scoped.pdu {
            AnyPdu::Standard(p) => p,
            AnyPdu::TrapV1(_) => panic!("trap"),
        };
        V3Reply {
            flags: m.flags,
            usm: usm_p,
            pdu,
            context_engine_id: scoped.context_engine_id.to_vec(),
            context_name: scoped.context_name.to_vec(),
            digest_ok,
        }
    }

    /// Adopts engine id, boots and time from a report.
    pub fn learn(&mut self, r: &V3Reply) {
        self.engine_id = r.usm.engine_id.to_vec();
        self.boots = r.usm.boots;
        self.time = r.usm.time;
    }
}
