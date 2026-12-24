//! Shared test helpers: fixture loading, a harness around the responder, and minimal in-test
//! IKEv1 and IKEv2 initiators built on the crate's public codec and crypto.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TestEnv,
};
use rsh_proto_ike::codec::{
    self, AttrValue, Attribute, AuthV2, Body, CodecLimits, EapMessage, Header, IdV1, IdV2,
    IkeVersion, KeV2, Message, Notify, Payload, ProposalV1, ProposalV2, SaV1, SaV2,
    TrafficSelector, TransformV1, TransformV2, TsPayload, pt,
};
use rsh_proto_ike::crypto::ikev1::{self, Phase1, V1Keys};
use rsh_proto_ike::crypto::ikev2::{self, V2Keys, V2Suite};
use rsh_proto_ike::crypto::{DhGroup, EncrAlg, HashAlg, Integ, KeyPair, cipher, dh};
use rsh_proto_ike::event::{CredentialEvent, IdentityEvent};
use rsh_proto_ike::persona::{
    CfgIdentifier, CfgValue, SecretValue, V1CfgAttribute, V1CfgMessage, V1Element, V1Payload,
    V1Template, V1Xauth,
};
use rsh_proto_ike::{
    Action, AuthRequest, CollectingObserver, Datagram, IkeEvent, IkePersona, Limits, Responder,
    ResponderConfig, VendorIdTable,
};

pub const PEER: &str = "192.0.2.10:500";
pub const PEER_FLOAT: &str = "192.0.2.10:4500";
pub const LOCAL: &str = "198.51.100.1:500";
pub const LOCAL_NATT: &str = "198.51.100.1:4500";

pub fn addr(s: &str) -> SocketAddr {
    s.parse().expect("test address")
}

pub fn fixture_text(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(p).expect("fixture")
}

pub fn persona(name: &str) -> IkePersona {
    let text = fixture_text(&format!("illustrative-{name}.yaml"));
    let p: IkePersona = serde_yaml_ng::from_str(&text).expect("persona parses");
    p.validate().expect("persona valid");
    p
}

pub fn vendor_table() -> VendorIdTable {
    serde_yaml_ng::from_str(&fixture_text("illustrative-vendor-ids.yaml")).expect("vid table")
}

pub fn config() -> ResponderConfig {
    ResponderConfig {
        decoy_id: "decoy-ike-test".into(),
        nat_t_ports: vec![4500],
        limits: Limits::default(),
        vendor_ids: vendor_table(),
    }
}

/// Auth policy with fixed answers and known PSKs.
#[derive(Default)]
pub struct TestAuth {
    pub accept: bool,
    pub known: BTreeMap<String, String>,
}

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = if self.accept {
            AuthDecision::Accept {
                principal: "honey".into(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        (service == "ike")
            .then(|| self.known.get(username).cloned())
            .flatten()
    }
}

/// A responder with a deterministic environment and a collecting observer.
pub struct Harness {
    pub r: Responder,
    pub env: Arc<TestEnv>,
    pub obs: Arc<CollectingObserver>,
}

impl Harness {
    pub fn new(name: &str, seed: u64) -> Self {
        Self::with(persona(name), config(), seed, Arc::new(TestAuth::default()))
    }

    pub fn with(
        persona: IkePersona,
        config: ResponderConfig,
        seed: u64,
        auth: Arc<dyn AuthPolicy>,
    ) -> Self {
        let env = Arc::new(TestEnv::new(1_767_225_600, seed));
        let obs = Arc::new(CollectingObserver::new());
        let r = Responder::new(Arc::new(persona), config, env.clone(), auth, obs.clone())
            .expect("responder");
        Self { r, env, obs }
    }

    pub fn now(&self) -> Duration {
        use rsh_base::Env;
        self.env.monotonic()
    }

    pub fn send(&mut self, peer: &str, local: &str, bytes: &[u8]) -> Vec<Action> {
        let now = self.now();
        self.r.handle_datagram(now, addr(peer), addr(local), bytes)
    }

    /// Moves time forward and fires due timers.
    pub fn advance(&mut self, d: Duration) -> Vec<Action> {
        self.env.advance(d);
        let now = self.now();
        self.r.poll_timeout(now)
    }

    pub fn decide(&mut self, req: &AuthRequest, accept: bool) -> Vec<Action> {
        let now = self.now();
        let d = if accept {
            AuthDecision::Accept {
                principal: "honey".into(),
            }
        } else {
            AuthDecision::Reject
        };
        self.r.auth_decided(now, req.ticket, &d)
    }

    pub fn events(&self) -> Vec<IkeEvent> {
        self.obs.take()
    }
}

pub fn sends(actions: &[Action]) -> Vec<Datagram> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(d) => Some(d.clone()),
            Action::Authorize(_) => None,
        })
        .collect()
}

pub fn one_send(actions: &[Action]) -> Vec<u8> {
    let s = sends(actions);
    assert_eq!(s.len(), 1, "expected exactly one datagram, got {actions:?}");
    s.into_iter().next().map(|d| d.bytes).unwrap_or_default()
}

pub fn authorizations(actions: &[Action]) -> Vec<AuthRequest> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Authorize(r) => Some((**r).clone()),
            Action::Send(_) => None,
        })
        .collect()
}

pub fn credentials(events: &[IkeEvent]) -> Vec<CredentialEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            IkeEvent::Credential(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

pub fn identities(events: &[IkeEvent]) -> Vec<IdentityEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            IkeEvent::Identity(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

pub fn outcomes(events: &[IkeEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            IkeEvent::Exchange(x) => Some(x.outcome.clone()),
            _ => None,
        })
        .collect()
}

pub fn crackable(c: &CredentialEvent) -> String {
    match &c.credential.secret {
        CapturedSecret::ChallengeResponse { crackable, .. } => {
            crackable.clone().unwrap_or_default()
        }
        other => panic!("not challenge-response: {other:?}"),
    }
}

pub fn parse(bytes: &[u8]) -> Message {
    let p = codec::parse(bytes, &CodecLimits::default()).expect("response parses");
    assert!(
        p.anomalies.is_empty(),
        "response anomalies: {:?}",
        p.anomalies
    );
    p.message
}

pub fn header_bytes(h: &Header) -> Vec<u8> {
    let mut v = Vec::with_capacity(28);
    v.extend_from_slice(&h.initiator_spi);
    v.extend_from_slice(&h.responder_spi);
    v.push(h.next_payload);
    v.push(h.version);
    v.push(h.exchange_type);
    v.push(h.flags);
    v.extend_from_slice(&h.message_id.to_be_bytes());
    v.extend_from_slice(&h.length.to_be_bytes());
    v
}

/// Encodes a payload chain with its next-payload links; returns the first type and the bytes.
pub fn chain_bytes(payloads: Vec<Payload>) -> (u8, Vec<u8>) {
    let mut m = Message::new(Header {
        initiator_spi: [0; 8],
        responder_spi: [0; 8],
        next_payload: 0,
        version: 0x20,
        exchange_type: 0,
        flags: 0,
        message_id: 0,
        length: 0,
    });
    m.payloads = payloads;
    m.finalize().expect("finalize");
    let bytes = m.encode().expect("encode");
    (m.header.next_payload, bytes[28..].to_vec())
}

pub fn message(header: Header, payloads: Vec<Payload>) -> Vec<u8> {
    let mut m = Message::new(header);
    m.payloads = payloads;
    m.finalize().expect("finalize");
    m.encode().expect("encode")
}

pub fn v1_header(i_spi: [u8; 8], r_spi: [u8; 8], exch: u8, flags: u8, msg_id: u32) -> Header {
    Header {
        initiator_spi: i_spi,
        responder_spi: r_spi,
        next_payload: 0,
        version: 0x10,
        exchange_type: exch,
        flags,
        message_id: msg_id,
        length: 0,
    }
}

pub fn v2_header(i_spi: [u8; 8], r_spi: [u8; 8], exch: u8, flags: u8, msg_id: u32) -> Header {
    Header {
        initiator_spi: i_spi,
        responder_spi: r_spi,
        next_payload: 0,
        version: 0x20,
        exchange_type: exch,
        flags,
        message_id: msg_id,
        length: 0,
    }
}

// ---------------------------------------------------------------------------------------------
// IKEv1
// ---------------------------------------------------------------------------------------------

/// One IKEv1 transform offer: (cipher id, key length, hash, auth method, group).
#[derive(Clone, Copy, Debug)]
pub struct V1Offer {
    pub enc: u16,
    pub key_len: Option<u16>,
    pub hash: u16,
    pub auth: u16,
    pub group: u16,
}

pub const V1_AES128_SHA1_PSK_G2: V1Offer = V1Offer {
    enc: 7,
    key_len: Some(128),
    hash: 2,
    auth: 1,
    group: 2,
};

pub fn v1_sa(offers: &[V1Offer]) -> SaV1 {
    let n = offers.len();
    let transforms = offers
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let mut attributes = vec![Attribute {
                attr_type: 1,
                value: AttrValue::Short(o.enc),
            }];
            if let Some(k) = o.key_len {
                attributes.push(Attribute {
                    attr_type: 14,
                    value: AttrValue::Short(k),
                });
            }
            attributes.extend([
                Attribute {
                    attr_type: 2,
                    value: AttrValue::Short(o.hash),
                },
                Attribute {
                    attr_type: 3,
                    value: AttrValue::Short(o.auth),
                },
                Attribute {
                    attr_type: 4,
                    value: AttrValue::Short(o.group),
                },
                Attribute {
                    attr_type: 11,
                    value: AttrValue::Short(1),
                },
                Attribute {
                    attr_type: 12,
                    value: AttrValue::Long(vec![0, 0, 0x70, 0x80]),
                },
            ]);
            TransformV1 {
                next: if i + 1 < n { 3 } else { 0 },
                reserved: 0,
                number: u8::try_from(i + 1).unwrap_or(0),
                transform_id: 1,
                reserved2: 0,
                attributes,
            }
        })
        .collect();
    SaV1 {
        doi: 1,
        situation: vec![0, 0, 0, 1],
        proposals: vec![ProposalV1 {
            next: 0,
            reserved: 0,
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            declared_transforms: u8::try_from(n).unwrap_or(0),
            transforms,
        }],
    }
}

/// Client side of an IKEv1 exchange.
pub struct V1Client {
    pub env: TestEnv,
    pub i_spi: [u8; 8],
    pub r_spi: [u8; 8],
    pub sa: SaV1,
    pub sai_b: Vec<u8>,
    pub kp: Option<KeyPair>,
    pub ni: Vec<u8>,
    pub idii: IdV1,
    pub vids: Vec<Vec<u8>>,
    pub g_xr: Vec<u8>,
    pub nr: Vec<u8>,
    pub shared: Vec<u8>,
}

impl V1Client {
    pub fn new(seed: u64, offers: &[V1Offer]) -> Self {
        let env = TestEnv::new(1, seed);
        let i_spi = rsh_base::random_array::<8>(&env);
        let ni = rsh_base::random_array::<20>(&env).to_vec();
        let sa = v1_sa(offers);
        let sai_b = Payload::new(pt::V1_SA, 0, Body::SaV1(sa.clone()))
            .encode_body()
            .expect("sa");
        Self {
            env,
            i_spi,
            r_spi: [0; 8],
            sa,
            sai_b,
            kp: None,
            ni,
            idii: IdV1 {
                id_type: 2,
                protocol: 17,
                port: 500,
                data: b"vpn-a.example.test".to_vec(),
            },
            vids: Vec::new(),
            g_xr: Vec::new(),
            nr: Vec::new(),
            shared: Vec::new(),
        }
    }

    pub fn group(&self) -> DhGroup {
        let g = self.sa.proposals[0].transforms[0]
            .attribute(4)
            .and_then(Attribute::as_u64)
            .unwrap_or(2);
        DhGroup::from_id(u16::try_from(g).unwrap_or(2)).expect("group")
    }

    fn keypair(&mut self) -> Vec<u8> {
        let kp = dh::generate(self.group(), &self.env).expect("dh");
        let public = kp.public.clone();
        self.kp = Some(kp);
        public
    }

    fn vid_payloads(&self) -> Vec<Payload> {
        self.vids
            .iter()
            .map(|v| Payload::new(pt::V1_VID, 0, Body::VendorId { data: v.clone() }))
            .collect()
    }

    pub fn idii_b(&self) -> Vec<u8> {
        Payload::new(pt::V1_ID, 0, Body::IdV1(self.idii.clone()))
            .encode_body()
            .expect("id")
    }

    /// Main mode message 1.
    pub fn mm1(&self) -> Vec<u8> {
        let mut p = vec![Payload::new(pt::V1_SA, 0, Body::SaV1(self.sa.clone()))];
        p.extend(self.vid_payloads());
        message(v1_header(self.i_spi, [0; 8], 2, 0, 0), p)
    }

    /// Main mode message 3 (after reading message 2).
    pub fn mm3(&mut self, mm2: &[u8], natd: Option<(u8, SocketAddr, SocketAddr)>) -> Vec<u8> {
        let m = parse(mm2);
        self.r_spi = m.header.responder_spi;
        let g_xi = self.keypair();
        let mut p = vec![
            Payload::new(pt::V1_KE, 0, Body::KeV1 { data: g_xi }),
            Payload::new(
                pt::V1_NONCE,
                0,
                Body::Nonce {
                    data: self.ni.clone(),
                },
            ),
        ];
        if let Some((ptype, responder, client)) = natd {
            for a in [responder, client] {
                p.push(Payload::new(
                    ptype,
                    0,
                    Body::NatD {
                        data: natd_v1(HashAlg::Sha1, &self.i_spi, &self.r_spi, a),
                    },
                ));
            }
        }
        message(v1_header(self.i_spi, self.r_spi, 2, 0, 0), p)
    }

    /// Reads message 4 (KE, nonce) and computes the shared secret.
    pub fn read_mm4(&mut self, mm4: &[u8]) {
        let m = parse(mm4);
        self.g_xr = data_of(&m, pt::V1_KE);
        self.nr = data_of(&m, pt::V1_NONCE);
        self.shared = self
            .kp
            .as_ref()
            .expect("kp")
            .agree(&self.g_xr)
            .expect("agree")
            .to_vec();
    }

    pub fn g_xi(&self) -> Vec<u8> {
        self.kp
            .as_ref()
            .map(|k| k.public.clone())
            .unwrap_or_default()
    }

    pub fn keys(&self, prf: HashAlg, encr: EncrAlg, psk: &[u8]) -> (Vec<u8>, V1Keys) {
        let skeyid = ikev1::skeyid_psk(prf, psk, &self.ni, &self.nr).to_vec();
        let g_xi = self.g_xi();
        let keys = ikev1::derive(
            prf,
            &skeyid,
            &self.shared,
            &Phase1 {
                g_xi: &g_xi,
                g_xr: &self.g_xr,
                cky_i: &self.i_spi,
                cky_r: &self.r_spi,
                sai_b: &self.sai_b,
            },
            encr,
        )
        .expect("derive");
        (skeyid, keys)
    }

    pub fn hash_i(&self, prf: HashAlg, skeyid: &[u8]) -> Vec<u8> {
        let g_xi = self.g_xi();
        ikev1::hash_i(
            prf,
            skeyid,
            &Phase1 {
                g_xi: &g_xi,
                g_xr: &self.g_xr,
                cky_i: &self.i_spi,
                cky_r: &self.r_spi,
                sai_b: &self.sai_b,
            },
            &self.idii_b(),
        )
    }

    /// An encrypted phase-1 message from the initiator: `HDR*, payloads`.
    pub fn encrypted(
        &self,
        exch: u8,
        msg_id: u32,
        encr: EncrAlg,
        key: &[u8],
        iv: &[u8],
        payloads: Vec<Payload>,
    ) -> Vec<u8> {
        let (first, mut plain) = chain_bytes(payloads);
        let block = encr.block_len();
        while plain.len() % block != 0 {
            plain.push(0);
        }
        cipher::cbc_encrypt(encr, key, iv, &mut plain).expect("cbc");
        let mut m = Message::new(v1_header(self.i_spi, self.r_spi, exch, 1, msg_id));
        m.header.next_payload = first;
        m.encrypted_v1 = Some(plain);
        m.finalize().expect("finalize");
        m.encode().expect("encode")
    }

    /// Main mode message 5 with the PSK the initiator believes in.
    pub fn mm5(&self, prf: HashAlg, encr: EncrAlg, psk: &[u8]) -> Vec<u8> {
        let (skeyid, keys) = self.keys(prf, encr, psk);
        let hash = self.hash_i(prf, &skeyid);
        self.encrypted(
            2,
            0,
            encr,
            &keys.enc_key,
            &keys.iv,
            vec![
                Payload::new(pt::V1_ID, 0, Body::IdV1(self.idii.clone())),
                Payload::new(pt::V1_HASH, 0, Body::Hash { data: hash }),
            ],
        )
    }

    /// Aggressive mode message 1.
    pub fn am1(&mut self) -> Vec<u8> {
        let g_xi = self.keypair();
        let mut p = vec![
            Payload::new(pt::V1_SA, 0, Body::SaV1(self.sa.clone())),
            Payload::new(pt::V1_KE, 0, Body::KeV1 { data: g_xi }),
            Payload::new(
                pt::V1_NONCE,
                0,
                Body::Nonce {
                    data: self.ni.clone(),
                },
            ),
            Payload::new(pt::V1_ID, 0, Body::IdV1(self.idii.clone())),
        ];
        p.extend(self.vid_payloads());
        message(v1_header(self.i_spi, [0; 8], 4, 0, 0), p)
    }

    /// Reads aggressive mode message 2.
    pub fn read_am2(&mut self, am2: &[u8]) -> Message {
        let m = parse(am2);
        self.r_spi = m.header.responder_spi;
        self.g_xr = data_of(&m, pt::V1_KE);
        self.nr = data_of(&m, pt::V1_NONCE);
        self.shared = self
            .kp
            .as_ref()
            .expect("kp")
            .agree(&self.g_xr)
            .expect("agree")
            .to_vec();
        m
    }
}

pub fn data_of(m: &Message, ptype: u8) -> Vec<u8> {
    m.payloads
        .iter()
        .find_map(|p| match (&p.body, p.payload_type == ptype) {
            (
                Body::KeV1 { data }
                | Body::Nonce { data }
                | Body::Hash { data }
                | Body::NatD { data }
                | Body::VendorId { data },
                true,
            ) => Some(data.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("payload {ptype} missing"))
}

pub fn natd_v1(hash: HashAlg, i: &[u8; 8], r: &[u8; 8], a: SocketAddr) -> Vec<u8> {
    let ip = match a.ip() {
        std::net::IpAddr::V4(v) => v.octets().to_vec(),
        std::net::IpAddr::V6(v) => v.octets().to_vec(),
    };
    hash.digest(&[i, r, &ip, &a.port().to_be_bytes()])
}

pub fn natd_v2(i: &[u8; 8], r: &[u8; 8], a: SocketAddr) -> Vec<u8> {
    natd_v1(HashAlg::Sha1, i, r, a)
}

// ---------------------------------------------------------------------------------------------
// IKEv2
// ---------------------------------------------------------------------------------------------

/// Builds an IKEv2 transform.
pub fn tf(transform_type: u8, id: u16, key_len: Option<u16>) -> TransformV2 {
    TransformV2 {
        last: 3,
        reserved: 0,
        transform_type,
        reserved2: 0,
        transform_id: id,
        attributes: key_len
            .map(|k| {
                vec![Attribute {
                    attr_type: 14,
                    value: AttrValue::Short(k),
                }]
            })
            .unwrap_or_default(),
    }
}

/// An IKE SA proposal list; `last` fields are filled in.
pub fn v2_sa(proposals: Vec<Vec<TransformV2>>) -> SaV2 {
    let n = proposals.len();
    SaV2 {
        proposals: proposals
            .into_iter()
            .enumerate()
            .map(|(i, mut ts)| {
                let tn = ts.len();
                for (j, t) in ts.iter_mut().enumerate() {
                    t.last = if j + 1 < tn { 3 } else { 0 };
                }
                ProposalV2 {
                    last: if i + 1 < n { 2 } else { 0 },
                    reserved: 0,
                    number: u8::try_from(i + 1).unwrap_or(0),
                    protocol_id: 1,
                    spi: Vec::new(),
                    declared_transforms: u8::try_from(tn).unwrap_or(0),
                    transforms: ts,
                }
            })
            .collect(),
    }
}

/// AES-CBC-128, HMAC-SHA-256 PRF and integrity, the given group.
pub fn v2_cbc_proposal(group: u16) -> Vec<TransformV2> {
    vec![
        tf(1, 12, Some(128)),
        tf(2, 5, None),
        tf(3, 12, None),
        tf(4, group, None),
    ]
}

/// AES-GCM-16-128 with the given PRF and group.
pub fn v2_gcm_proposal(prf: u16, group: u16) -> Vec<TransformV2> {
    vec![tf(1, 20, Some(128)), tf(2, prf, None), tf(4, group, None)]
}

/// Client side of an IKEv2 exchange.
pub struct V2Client {
    pub env: TestEnv,
    pub spi: [u8; 8],
    pub sa: SaV2,
    pub kp: KeyPair,
    pub ni: Vec<u8>,
    pub notifies: Vec<Notify>,
    pub vids: Vec<Vec<u8>>,
    pub msg1: Vec<u8>,
}

impl V2Client {
    pub fn new(seed: u64, sa: SaV2, group: u16) -> Self {
        let env = TestEnv::new(1, seed);
        let spi = rsh_base::random_array::<8>(&env);
        let ni = rsh_base::random_array::<32>(&env).to_vec();
        let kp = dh::generate(DhGroup::from_id(group).expect("group"), &env).expect("dh");
        Self {
            env,
            spi,
            sa,
            kp,
            ni,
            notifies: Vec::new(),
            vids: Vec::new(),
            msg1: Vec::new(),
        }
    }

    pub fn notify(mut self, t: u16, data: Vec<u8>) -> Self {
        self.notifies.push(Notify {
            doi: None,
            protocol_id: 0,
            notify_type: t,
            spi: Vec::new(),
            data,
        });
        self
    }

    /// NAT detection notifications for the given addresses (as the client believes them).
    pub fn with_natd(self, client: SocketAddr, responder: SocketAddr) -> Self {
        let i = self.spi;
        self.notify(16388, natd_v2(&i, &[0; 8], client))
            .notify(16389, natd_v2(&i, &[0; 8], responder))
    }

    pub fn sa_init_with_cookie(&mut self, cookie: Option<Vec<u8>>) -> Vec<u8> {
        let mut p = Vec::new();
        if let Some(c) = cookie {
            p.push(Payload::new(
                pt::V2_N,
                0,
                Body::Notify(Notify {
                    doi: None,
                    protocol_id: 0,
                    notify_type: 16390,
                    spi: Vec::new(),
                    data: c,
                }),
            ));
        }
        p.push(Payload::new(pt::V2_SA, 0, Body::SaV2(self.sa.clone())));
        p.push(Payload::new(
            pt::V2_KE,
            0,
            Body::KeV2(KeV2 {
                group: self.kp.group.id(),
                reserved: 0,
                data: self.kp.public.clone(),
            }),
        ));
        p.push(Payload::new(
            pt::V2_NONCE,
            0,
            Body::Nonce {
                data: self.ni.clone(),
            },
        ));
        for n in &self.notifies {
            p.push(Payload::new(pt::V2_N, 0, Body::Notify(n.clone())));
        }
        for v in &self.vids {
            p.push(Payload::new(
                pt::V2_V,
                0,
                Body::VendorId { data: v.clone() },
            ));
        }
        let bytes = message(v2_header(self.spi, [0; 8], 34, 0x08, 0), p);
        self.msg1 = bytes.clone();
        bytes
    }

    pub fn sa_init(&mut self) -> Vec<u8> {
        self.sa_init_with_cookie(None)
    }

    /// Reads the IKE_SA_INIT response and derives the IKE SA keys.
    pub fn session(&self, msg2: &[u8]) -> V2Session {
        let m = parse(msg2);
        let sa = m
            .payloads
            .iter()
            .find_map(|p| match &p.body {
                Body::SaV2(s) => Some(s.clone()),
                _ => None,
            })
            .expect("SA in response");
        let ke = m
            .payloads
            .iter()
            .find_map(|p| match &p.body {
                Body::KeV2(k) => Some(k.clone()),
                _ => None,
            })
            .expect("KE in response");
        let nr = m
            .payloads
            .iter()
            .find_map(|p| match (&p.body, p.payload_type) {
                (Body::Nonce { data }, pt::V2_NONCE) => Some(data.clone()),
                _ => None,
            })
            .expect("nonce in response");
        let suite = suite_of(&sa);
        let shared = self.kp.agree(&ke.data).expect("agree");
        let keys = ikev2::derive(
            &suite,
            &self.ni,
            &nr,
            &shared,
            &self.spi,
            &m.header.responder_spi,
        )
        .expect("derive");
        V2Session {
            spi_i: self.spi,
            spi_r: m.header.responder_spi,
            suite,
            keys,
            msg1: self.msg1.clone(),
            msg2: msg2.to_vec(),
            ni: self.ni.clone(),
            nr,
            next_id: 1,
        }
    }
}

pub fn suite_of(sa: &SaV2) -> V2Suite {
    let p = &sa.proposals[0];
    let mut encr = None;
    let mut prf = None;
    let mut integ = None;
    for t in &p.transforms {
        match t.transform_type {
            1 => encr = EncrAlg::from_ikev2(t.transform_id, t.key_length()),
            2 => prf = HashAlg::from_ikev2_prf(t.transform_id),
            3 => integ = Integ::from_id(t.transform_id),
            _ => {}
        }
    }
    V2Suite {
        prf: prf.expect("prf"),
        integ,
        encr: encr.expect("encr"),
    }
}

/// An established (half-open, from the responder's view) IKEv2 SA, from the initiator side.
pub struct V2Session {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    pub suite: V2Suite,
    pub keys: V2Keys,
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
    pub ni: Vec<u8>,
    pub nr: Vec<u8>,
    pub next_id: u32,
}

impl V2Session {
    fn plaintext(&self, chain: &[u8]) -> Vec<u8> {
        let mut pt = chain.to_vec();
        let pad = if self.suite.encr.is_aead() {
            0
        } else {
            let b = self.suite.encr.block_len();
            (b - (pt.len() + 1) % b) % b
        };
        pt.extend(std::iter::repeat_n(0u8, pad));
        pt.push(u8::try_from(pad).unwrap_or(0));
        pt
    }

    /// `HDR, SK { inner }` from the initiator.
    pub fn sealed(&mut self, exch: u8, inner: Vec<Payload>) -> Vec<u8> {
        let (first, chain) = chain_bytes(inner);
        let pt = self.plaintext(&chain);
        let iv = vec![0x5a; self.suite.encr.iv_len()];
        let sk_len = 4 + iv.len() + pt.len() + self.suite.icv_len();
        let mut h = v2_header(self.spi_i, self.spi_r, exch, 0x08, self.next_id);
        h.next_payload = pt::V2_SK;
        h.length = u32::try_from(28 + sk_len).unwrap_or(0);
        let mut prefix = header_bytes(&h);
        prefix.push(first);
        prefix.push(0);
        prefix.extend_from_slice(&u16::try_from(sk_len).unwrap_or(0).to_be_bytes());
        self.next_id += 1;
        ikev2::seal(
            &self.suite,
            &self.keys.sk_ei,
            &self.keys.sk_ai,
            &prefix,
            &iv,
            &pt,
        )
        .expect("seal")
    }

    /// The same message split into RFC 7383 fragments of at most `chunk` plaintext bytes.
    pub fn fragmented(&mut self, exch: u8, inner: Vec<Payload>, chunk: usize) -> Vec<Vec<u8>> {
        let (first, chain) = chain_bytes(inner);
        let parts: Vec<&[u8]> = chain.chunks(chunk).collect();
        let total = u16::try_from(parts.len()).unwrap_or(0);
        let mut out = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let number = u16::try_from(i + 1).unwrap_or(0);
            let pt = self.plaintext(part);
            let iv = vec![0x30 + u8::try_from(i).unwrap_or(0); self.suite.encr.iv_len()];
            let skf_len = 8 + iv.len() + pt.len() + self.suite.icv_len();
            let mut h = v2_header(self.spi_i, self.spi_r, exch, 0x08, self.next_id);
            h.next_payload = pt::V2_SKF;
            h.length = u32::try_from(28 + skf_len).unwrap_or(0);
            let mut prefix = header_bytes(&h);
            prefix.push(if number == 1 { first } else { 0 });
            prefix.push(0);
            prefix.extend_from_slice(&u16::try_from(skf_len).unwrap_or(0).to_be_bytes());
            prefix.extend_from_slice(&number.to_be_bytes());
            prefix.extend_from_slice(&total.to_be_bytes());
            out.push(
                ikev2::seal(
                    &self.suite,
                    &self.keys.sk_ei,
                    &self.keys.sk_ai,
                    &prefix,
                    &iv,
                    &pt,
                )
                .expect("seal"),
            );
        }
        self.next_id += 1;
        out
    }

    /// Decrypts a response from the responder.
    pub fn open(&self, bytes: &[u8]) -> (Header, Vec<Payload>) {
        let m = parse(bytes);
        let last = m.payloads.last().expect("SK payload");
        let Body::Sk { data } = &last.body else {
            panic!("not an encrypted message: {m:?}");
        };
        let enc_start = bytes.len() - data.len();
        let plain = ikev2::open(
            &self.suite,
            &self.keys.sk_er,
            &self.keys.sk_ar,
            bytes,
            enc_start,
        )
        .expect("open response");
        let chain = codec::parse_chain(
            IkeVersion::V2,
            last.next_payload,
            &plain,
            0,
            &CodecLimits::default(),
        );
        assert!(chain.anomalies.is_empty(), "{:?}", chain.anomalies);
        (m.header, chain.payloads)
    }

    pub fn idi(id_type: u8, data: &[u8]) -> IdV2 {
        IdV2 {
            id_type,
            reserved: vec![0; 3],
            data: data.to_vec(),
        }
    }

    /// IKE_AUTH inner payloads with shared-key authentication for `identity` and `psk`.
    pub fn auth_payloads(&self, idi: &IdV2, psk: &[u8]) -> Vec<Payload> {
        let idi_b = Payload::new(pt::V2_IDI, 0, Body::IdV2(idi.clone()))
            .encode_body()
            .expect("idi");
        let signed = ikev2::signed_octets(
            self.suite.prf,
            &self.msg1,
            &self.nr,
            &self.keys.sk_pi,
            &idi_b,
        );
        let auth = ikev2::psk_auth(self.suite.prf, psk, &signed);
        let mut p = vec![Payload::new(pt::V2_IDI, 0, Body::IdV2(idi.clone()))];
        p.push(Payload::new(
            pt::V2_AUTH,
            0,
            Body::AuthV2(AuthV2 {
                method: 2,
                reserved: vec![0; 3],
                data: auth,
            }),
        ));
        p.extend(child_payloads());
        p
    }
}

/// A child SA proposal and traffic selectors (never honoured by the responder).
pub fn child_payloads() -> Vec<Payload> {
    let child = SaV2 {
        proposals: vec![ProposalV2 {
            last: 0,
            reserved: 0,
            number: 1,
            protocol_id: 3,
            spi: vec![1, 2, 3, 4],
            declared_transforms: 2,
            transforms: vec![
                TransformV2 {
                    last: 3,
                    ..tf(1, 12, Some(128))
                },
                TransformV2 {
                    last: 0,
                    ..tf(3, 12, None)
                },
            ],
        }],
    };
    let ts = TsPayload {
        reserved: vec![0; 3],
        selectors: vec![TrafficSelector {
            ts_type: 7,
            ip_protocol: 0,
            start_port: 0,
            end_port: 65535,
            start_address: vec![0, 0, 0, 0],
            end_address: vec![255, 255, 255, 255],
        }],
    };
    vec![
        Payload::new(pt::V2_SA, 0, Body::SaV2(child)),
        Payload::new(pt::V2_TSI, 0, Body::Ts(ts.clone())),
        Payload::new(pt::V2_TSR, 0, Body::Ts(ts)),
    ]
}

pub fn eap_response_identity(identifier: u8, identity: &[u8]) -> Payload {
    Payload::new(
        pt::V2_EAP,
        0,
        Body::Eap(EapMessage {
            code: 2,
            identifier,
            eap_type: Some(1),
            data: identity.to_vec(),
        }),
    )
}

pub fn notify_types(payloads: &[Payload]) -> Vec<u16> {
    payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::Notify(n) => Some(n.notify_type),
            _ => None,
        })
        .collect()
}

pub fn first_notify(m: &Message) -> Notify {
    m.payloads
        .iter()
        .find_map(|p| match &p.body {
            Body::Notify(n) => Some(n.clone()),
            _ => None,
        })
        .expect("notify")
}

// ---------------------------------------------------------------------------------------------
// XAUTH
// ---------------------------------------------------------------------------------------------

fn cfg_message(cfg_type: u8, attributes: Vec<(u16, CfgValue)>) -> V1CfgMessage {
    V1CfgMessage {
        cfg_type,
        reserved: 0,
        identifier: CfgIdentifier::Random,
        attributes: attributes
            .into_iter()
            .map(|(attr_type, value)| V1CfgAttribute { attr_type, value })
            .collect(),
    }
}

/// Persona A with XAUTH and mode-config, for pre-shared-key XAUTH initiators (method 65001),
/// with `default_key` for peers it has no key for.
pub fn xauth_persona(default_key: &str) -> IkePersona {
    let mut p = persona("gateway-a");
    p.ikev1.as_mut().unwrap().psk.default = Some(SecretValue::Text(default_key.into()));
    let finally = p.reactions.v1.auth_accepted.clone();
    let v1 = p.ikev1.as_mut().unwrap();
    for t in &mut v1.transforms {
        t.auth_method = vec![65001, 1];
    }
    let element = |payload| V1Element {
        payload,
        when: None,
    };
    v1.xauth = Some(V1Xauth {
        auth_methods: vec![65001],
        main_final_response: V1Template {
            version: 0x10,
            flags: 0,
            payload_header_byte: 0,
            payloads: vec![element(V1Payload::Identification), element(V1Payload::Hash)],
        },
        version: 0x10,
        flags: 0,
        payload_header_byte: 0,
        request: cfg_message(
            1,
            vec![
                (16521, CfgValue::Hex(vec![])),
                (16522, CfgValue::Hex(vec![])),
            ],
        ),
        on_reject: cfg_message(3, vec![(16527, CfgValue::Short(0))]),
        on_accept: cfg_message(3, vec![(16527, CfgValue::Short(1))]),
        mode_config_reply: Some(cfg_message(
            2,
            vec![
                (1, CfgValue::Hex(vec![10, 99, 0, 7])),
                (2, CfgValue::Hex(vec![255, 255, 255, 0])),
            ],
        )),
        finally,
        after_rejected_phase_1: false,
        after_rejection: None,
        address_pool: None,
        mode_config_for: Vec::new(),
        repeat_mode_config: false,
        early_quick_mode: None,
        keep_after_finally: false,
    });
    p.validate().expect("xauth persona");
    p
}
