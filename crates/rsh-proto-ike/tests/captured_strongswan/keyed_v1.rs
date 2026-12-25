//! IKEv1 main mode, XAUTH, mode config and aggressive mode under this run's keys: the client
//! sends the captured payloads encrypted with its own keys (its hashes computed for them, its
//! key-exchange value its own), and the engine's messages are decrypted and compared with what
//! the reference sent, header, lengths and payloads.

use std::collections::BTreeMap;

use rsh_base::{AuthDecision, CapturedSecret, TestEnv};
use rsh_proto_ike::crypto::ikev1::{self, Phase1, V1Keys};
use rsh_proto_ike::crypto::{DhGroup, EncrAlg, HashAlg, KeyPair, cipher, dh};
use rsh_proto_ike::event::{AnomalyDetail, ProtocolAnomaly};
use rsh_proto_ike::{Action, IkeEvent};

use crate::replay::{Engine, persona_for};
use crate::support::Harness;
use crate::transcript::{Head, Scenario, Step, head, load, payloads};

const STAFF: &[u8] = b"Nw-Staff-Tunnel-2026";
const PARTNERS: &[u8] = b"partners2019";

type Raw = (u8, u8, Vec<u8>);

/// The farm accepts exactly the configured credentials, as the reference does.
fn settle(h: &mut Harness, actions: Vec<Action>, seen: &mut Vec<IkeEvent>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut events = h.events();
    let mut queue = actions;
    while !queue.is_empty() {
        for a in std::mem::take(&mut queue) {
            match a {
                Action::Send(d) => out.push(d.bytes),
                Action::Authorize(r) => {
                    let right = match &r.credential.secret {
                        CapturedSecret::Plaintext { password } => {
                            r.credential.username.as_deref() == Some("jsmith")
                                && password == "Northwind2026!"
                        }
                        _ => {
                            events.iter().rev().find_map(|e| match e {
                                IkeEvent::Credential(c) => {
                                    Some(c.matches_persona_key == Some(true))
                                }
                                _ => None,
                            }) == Some(true)
                        }
                    };
                    let decision = if right {
                        AuthDecision::Accept {
                            principal: "decoy".into(),
                        }
                    } else {
                        AuthDecision::Reject
                    };
                    let now = h.now();
                    queue.extend(h.r.auth_decided(now, r.ticket, &decision));
                }
            }
        }
        events.extend(h.events());
    }
    seen.append(&mut events);
    out
}

fn chain(list: &[Raw]) -> (u8, Vec<u8>) {
    let mut out = Vec::new();
    for (i, (_, critical, body)) in list.iter().enumerate() {
        out.push(list.get(i + 1).map_or(0, |n| n.0));
        out.push(*critical);
        out.extend_from_slice(&u16::try_from(body.len() + 4).expect("length").to_be_bytes());
        out.extend_from_slice(body);
    }
    (list.first().map_or(0, |p| p.0), out)
}

fn message(
    i_spi: [u8; 8],
    r_spi: [u8; 8],
    next: u8,
    exch: u8,
    flags: u8,
    id: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&i_spi);
    m.extend_from_slice(&r_spi);
    m.extend_from_slice(&[next, 0x10, exch, flags]);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(
        &u32::try_from(28 + body.len())
            .expect("length")
            .to_be_bytes(),
    );
    m.extend_from_slice(body);
    m
}

fn body_of(list: &[Raw], t: u8) -> Vec<u8> {
    list.iter()
        .find(|p| p.0 == t)
        .unwrap_or_else(|| panic!("payload {t} missing"))
        .2
        .clone()
}

/// The initiator's half of a phase-1 exchange.
#[derive(Default)]
struct Peer {
    i_spi: [u8; 8],
    r_spi: [u8; 8],
    kp: Option<KeyPair>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    g_xr: Vec<u8>,
    sai_b: Vec<u8>,
    idii_b: Vec<u8>,
    prf: Option<HashAlg>,
    encr: Option<EncrAlg>,
    psk: Vec<u8>,
    skeyid: Vec<u8>,
    keys: Option<V1Keys>,
    /// Last cipher block of the last phase-1 message both sides could read.
    p1_last: Vec<u8>,
    /// The next IV of each other exchange.
    mid: BTreeMap<u32, Vec<u8>>,
}

impl Peer {
    fn g_xi(&self) -> Vec<u8> {
        self.kp.as_ref().expect("key pair").public.clone()
    }

    /// The transform the responder chose (message 2).
    fn chose(&mut self, sa_body: &[u8]) {
        // DOI, situation, proposal header, transform header, attributes.
        let spi_len = usize::from(sa_body[14]);
        let mut attrs = &sa_body[16 + spi_len + 8..];
        let (mut enc, mut bits, mut hash) = (0, None, 0);
        while attrs.len() >= 4 {
            let t = u16::from_be_bytes([attrs[0], attrs[1]]);
            let v = u16::from_be_bytes([attrs[2], attrs[3]]);
            let tv = t & 0x8000 != 0;
            match t & 0x7fff {
                1 => enc = u64::from(v),
                2 => hash = u64::from(v),
                14 => bits = Some(u64::from(v)),
                _ => {}
            }
            let skip = if tv { 4 } else { 4 + usize::from(v) };
            attrs = &attrs[skip..];
        }
        self.prf = HashAlg::from_ikev1_hash(hash);
        self.encr = EncrAlg::from_ikev1(enc, bits);
    }

    fn phase1<'a>(&'a self, g_xi: &'a [u8]) -> Phase1<'a> {
        Phase1 {
            g_xi,
            g_xr: &self.g_xr,
            cky_i: &self.i_spi,
            cky_r: &self.r_spi,
            sai_b: &self.sai_b,
        }
    }

    fn derive(&mut self) {
        let prf = self.prf.expect("prf");
        let g_xi = self.g_xi();
        let shared = self
            .kp
            .as_ref()
            .expect("key pair")
            .agree(&self.g_xr)
            .expect("agree");
        self.skeyid = ikev1::skeyid_psk(prf, &self.psk, &self.ni, &self.nr).to_vec();
        let keys = ikev1::derive(
            prf,
            &self.skeyid,
            &shared,
            &self.phase1(&g_xi),
            self.encr.expect("encr"),
        )
        .expect("derive");
        self.p1_last = keys.iv.clone();
        self.keys = Some(keys);
    }

    fn block(&self) -> usize {
        self.encr.expect("encr").block_len()
    }

    fn exchange_iv(&self, id: u32) -> Vec<u8> {
        self.mid.get(&id).cloned().unwrap_or_else(|| {
            ikev1::informational_iv(self.prf.expect("prf"), &self.p1_last, id, self.block())
        })
    }

    /// Encrypts a chain, zero padded to the block; returns the last block too.
    fn encrypt(&self, iv: &[u8], mut plain: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        while !plain.len().is_multiple_of(self.block()) {
            plain.push(0);
        }
        let keys = self.keys.as_ref().expect("keys");
        cipher::cbc_encrypt(self.encr.expect("encr"), &keys.enc_key, iv, &mut plain)
            .expect("encrypt");
        let last = plain[plain.len() - self.block()..].to_vec();
        (plain, last)
    }

    fn decrypt(&self, iv: &[u8], body: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut plain = body.to_vec();
        let keys = self.keys.as_ref().expect("keys");
        cipher::cbc_decrypt(self.encr.expect("encr"), &keys.enc_key, iv, &mut plain)
            .expect("decrypt");
        (plain, body[body.len() - self.block()..].to_vec())
    }

    /// `prf(SKEYID_a, M-ID | the payloads after HASH)`.
    fn exchange_hash(&self, id: u32, rest: &[Raw]) -> Vec<u8> {
        let keys = self.keys.as_ref().expect("keys");
        ikev1::informational_hash(self.prf.expect("prf"), &keys.skeyid_a, id, &chain(rest).1)
    }
}

/// The secret of the connection a scenario talks to: the partners' in aggressive mode.
fn secret_of(s: &Scenario) -> &'static [u8] {
    if s.group == "v1-aggr" || s.steps[0].bytes.get(18) == Some(&4) {
        PARTNERS
    } else {
        STAFF
    }
}

/// Which pre-shared key the captured client used.
fn psk_of(s: &Scenario) -> &'static [u8] {
    match s.id.as_str() {
        "psk-wrong" | "psk-wrong-retransmit" | "wrong-key" => b"not the secret",
        _ => secret_of(s),
    }
}

/// Replaces the key-exchange value of a clear message with `public` (same group, same length).
fn with_key(wire: &[u8], public: &[u8]) -> Vec<u8> {
    let mut d = wire.to_vec();
    let h = head(&d).expect("header");
    let list = payloads(h.next, &d[28..]);
    let ke = body_of(&list, 4);
    assert_eq!(ke.len(), public.len(), "the engine chose another group");
    let at = d.windows(ke.len()).position(|w| w == ke).expect("KE");
    d[at..at + public.len()].copy_from_slice(public);
    d
}

/// The bytes of a captured message with this run's responder cookie.
fn with_cookie(wire: &[u8], r_spi: [u8; 8]) -> Vec<u8> {
    let mut d = wire.to_vec();
    d[8..16].copy_from_slice(&r_spi);
    d
}

/// Cisco IKE fragments `(data)` put back together.
fn defragment(steps: &[&Step]) -> Vec<u8> {
    steps.iter().flat_map(|s| s.bytes[36..].to_vec()).collect()
}

/// `like`, a captured fragment, carrying `data` instead.
fn refragment(like: &Step, r_spi: [u8; 8], data: &[u8]) -> Vec<u8> {
    let mut d = with_cookie(&like.bytes[..36], r_spi);
    d.extend_from_slice(data);
    assert_eq!(d.len(), like.bytes.len());
    d
}

/// `d` with every `captured` cookie pair after the header replaced by this run's `ours`.
fn naming(mut d: Vec<u8>, captured: Vec<u8>, ours: Vec<u8>) -> Vec<u8> {
    let mut at = 28;
    while at + captured.len() <= d.len() {
        if d[at..at + captured.len()] == captured[..] {
            d[at..at + ours.len()].copy_from_slice(&ours);
            at += ours.len();
        } else {
            at += 1;
        }
    }
    d
}

struct Run<'s> {
    s: &'s Scenario,
    engine: Engine,
    peer: Peer,
    group: DhGroup,
    seed: u64,
    /// Captured responder message IDs to the engine's.
    ids: BTreeMap<u32, u32>,
    last: Vec<u8>,
    /// Engine datagrams not yet matched with a captured one.
    got: std::collections::VecDeque<Vec<u8>>,
    /// The reference's datagrams so far, each with the engine's answer to it.
    seen: Vec<(Vec<u8>, Vec<u8>)>,
    problems: Vec<String>,
}

impl Run<'_> {
    fn deliver(&mut self, step: &Step, ike: &[u8]) {
        let skip = if step.port == 4500 { 4 } else { 0 };
        let wire = [&step.bytes[..skip], ike].concat();
        let sport = 40_000 + u16::from(skip == 4);
        let actions = self.engine.h.send(
            &format!("10.231.24.50:{sport}"),
            &format!("{}:{}", self.s.target, step.port),
            &wire,
        );
        let out = settle(&mut self.engine.h, actions, &mut self.engine.events);
        self.got.extend(out.into_iter().map(|d| d[skip..].to_vec()));
    }

    fn client(&mut self, step: &Step, i: usize) {
        let skip = if step.port == 4500 { 4 } else { 0 };
        let wire = &step.bytes[skip..];
        let h = head(wire).expect("header");
        let encrypted = h.flags & 1 != 0;
        let d = if step.note == "MM5 again" || step.note == "the same bytes again" {
            self.last.clone()
        } else if !encrypted && h.next == 132 {
            unreachable!("fragments are handled together")
        } else if !encrypted && step.note != "MM5 in clear" && h.message_id == 0 {
            let list = payloads(h.next, &wire[28..]);
            // Another message 1: another client state.
            if h.r_spi == [0; 8] && list.iter().any(|p| p.0 == 1) {
                self.peer = Peer::default();
                self.ids.clear();
            }
            self.peer.i_spi = h.i_spi;
            if list.iter().any(|p| p.0 == 1) {
                // Message 1: the SA payload, and in aggressive mode the rest.
                self.peer.sai_b = body_of(&list, 1);
                if h.exchange == 4 {
                    self.peer.ni = body_of(&list, 10);
                    self.peer.idii_b = body_of(&list, 5);
                    let ke = body_of(&list, 4);
                    self.group = group_of_len(ke.len()).expect("group");
                    let public = self.new_key();
                    with_key(wire, &public)
                } else {
                    wire.to_vec()
                }
            } else if let Some(group) = list
                .iter()
                .find(|p| p.0 == 4)
                .and_then(|p| group_of_len(p.2.len()))
                && list.iter().any(|p| p.0 == 10)
            {
                // A well-formed message 3; a broken one is sent as captured (below).
                self.peer.ni = body_of(&list, 10);
                self.group = group;
                let public = self.new_key();
                with_cookie(&with_key(wire, &public), self.peer.r_spi)
            } else if list.iter().any(|p| p.0 == 8) {
                // Aggressive mode message 3 in the clear.
                let mut list = list;
                list[0].2 = self.hash_i();
                let (first, body) = chain(&list);
                message(h.i_spi, self.peer.r_spi, first, h.exchange, 0, 0, &body)
            } else {
                with_cookie(wire, self.peer.r_spi)
            }
        } else if let Some(plain) = &step.plain {
            self.sealed(step, h, plain.payloads.clone())
        } else {
            // What the engine cannot read whatever its keys: the captured bytes.
            with_cookie(wire, self.peer.r_spi)
        };
        let d = if encrypted {
            d
        } else {
            // A DELETE or notification in clear names the SA by its two cookies.
            naming(
                d,
                [h.i_spi, h.r_spi].concat(),
                [h.i_spi, self.peer.r_spi].concat(),
            )
        };
        let _ = i;
        self.last.clone_from(&d);
        self.deliver(step, &d);
    }

    fn new_key(&mut self) -> Vec<u8> {
        let env = TestEnv::new(1, self.seed);
        let kp = dh::generate(self.group, &env).expect("key pair");
        let public = kp.public.clone();
        self.peer.kp = Some(kp);
        public
    }

    fn hash_i(&self) -> Vec<u8> {
        let g_xi = self.peer.g_xi();
        let mut hash = ikev1::hash_i(
            self.peer.prf.expect("prf"),
            &self.peer.skeyid,
            &self.peer.phase1(&g_xi),
            &self.peer.idii_b,
        );
        if matches!(self.s.id.as_str(), "hash-wrong" | "wrong-hash") {
            hash[0] ^= 1;
        }
        hash
    }

    /// The captured plaintext under this run's keys.
    fn sealed(&mut self, step: &Step, h: Head, mut list: Vec<Raw>) -> Vec<u8> {
        let phase1 = h.exchange == 2 || h.exchange == 4;
        let id = self.ids.get(&h.message_id).copied().unwrap_or(h.message_id);
        if phase1 {
            if let Some(idii) = list.iter().find(|p| p.0 == 5) {
                self.peer.idii_b = idii.2.clone();
            }
            let hash = self.hash_i();
            for p in &mut list {
                if p.0 == 8 {
                    p.2 = hash.clone();
                }
            }
        } else if list.first().is_some_and(|p| p.0 == 8) {
            // Notifications about this SA name it by its cookies (other cookies stay).
            let cookies = [self.peer.i_spi, self.peer.r_spi].concat();
            let captured = [h.i_spi, h.r_spi].concat();
            for p in list.iter_mut().skip(1) {
                if matches!(p.0, 11 | 12)
                    && p.2.len() >= 24
                    && p.2[5] == 16
                    && p.2[8..24] == captured
                {
                    p.2[8..24].copy_from_slice(&cookies);
                }
            }
            list[0].2 = self.peer.exchange_hash(id, &list[1..]);
        }
        let (first, body) = chain(&list);
        let iv = if phase1 {
            self.peer.p1_last.clone()
        } else {
            self.peer.exchange_iv(id)
        };
        let (cipher_text, last) = self.peer.encrypt(&iv, body);
        if phase1 {
            // A responder that cannot read the message keeps the earlier IV.
            if !matches!(
                self.s.id.as_str(),
                "psk-wrong" | "psk-wrong-retransmit" | "wrong-key"
            ) {
                self.peer.p1_last = last;
            }
        } else {
            self.peer.mid.insert(id, last);
        }
        let d = message(
            self.peer.i_spi,
            self.peer.r_spi,
            first,
            h.exchange,
            h.flags,
            id,
            &cipher_text,
        );
        assert_eq!(
            d.len(),
            step.bytes.len() - if step.port == 4500 { 4 } else { 0 },
            "{}: the client's message has the captured length",
            self.s.id
        );
        d
    }

    fn reference(&mut self, step: &Step, i: usize) {
        let name = format!("{}/{} step {i}", self.s.group, self.s.id);
        let skip = if step.port == 4500 { 4 } else { 0 };
        let want = &step.bytes[skip..];
        let Some(got) = self.got.pop_front() else {
            self.problems
                .push(format!("{name}: the engine sent nothing"));
            return;
        };
        if let Some((_, mine)) = self.seen.iter().find(|(theirs, _)| theirs == want) {
            // The reference sent a datagram again: so must the engine, its own.
            if *mine != got {
                self.problems
                    .push(format!("{name}: not the datagram sent before"));
            }
            return;
        }
        self.seen.push((want.to_vec(), got.clone()));
        let (w, g) = (head(want).expect("header"), head(&got).expect("header"));
        let ours = head(&self.last[..]).expect("header");
        // Which message ID: none, the one just sent, or one the responder chose.
        let id_kind = |h: &Head| match h.message_id {
            0 => 0,
            m if m == ours.message_id => 1,
            m if self.ids.values().any(|v| *v == m) => 1,
            _ => 2,
        };
        let captured_ids = |m: u32| {
            if m == 0 {
                0
            } else if self.ids.contains_key(&m)
                || head(&self.s.steps[i - 1].bytes[skip..]).is_some_and(|q| q.message_id == m)
            {
                1
            } else {
                2
            }
        };
        let shape = |h: &Head, kind: u8| (h.next, h.version, h.exchange, h.flags, kind, h.length);
        if shape(&g, id_kind(&g)) != shape(&w, captured_ids(w.message_id)) {
            self.problems.push(format!(
                "{name}: header {:?}, the reference's {:?}",
                shape(&g, id_kind(&g)),
                shape(&w, captured_ids(w.message_id))
            ));
        }
        if captured_ids(w.message_id) == 2 {
            self.ids.insert(w.message_id, g.message_id);
        }
        if g.flags & 1 == 0 {
            self.clear_reply(&name, &g, &got);
            return;
        }
        let phase1 = g.exchange == 2;
        if self.peer.keys.is_none() {
            self.problems
                .push(format!("{name}: encrypted before there are keys"));
            return;
        }
        let Some(plain) = &step.plain else {
            return;
        };
        if plain.payloads.is_empty() {
            // The capture could not read it either (the keys differ): header and length only.
            return;
        }
        // As the capture: what a client with the wrong secret cannot read is opened with the
        // responder's secret, the IV still the untouched phase-1 IV.
        let wrong = plain.responder_key.then(|| {
            let right = secret_of(self.s);
            let used = std::mem::replace(&mut self.peer.psk, right.to_vec());
            self.peer.derive();
            self.peer.mid.clear();
            used
        });
        let iv = if phase1 {
            self.peer.p1_last.clone()
        } else {
            self.peer.exchange_iv(g.message_id)
        };
        let (clear, last) = self.peer.decrypt(&iv, &got[28..]);
        if phase1 {
            self.peer.p1_last = last;
        } else {
            self.peer.mid.insert(g.message_id, last);
        }
        let have = payloads(g.next, &clear);
        let have = self.blanked(&name, &have, g.message_id, phase1, true);
        let theirs = self.blanked(&name, &plain.payloads, w.message_id, phase1, false);
        if have != theirs {
            self.problems.push(format!(
                "{name}:\n  reference {theirs:02x?}\n  engine    {have:02x?}"
            ));
        }
        if let Some(used) = wrong {
            self.peer.psk = used;
            self.peer.derive();
        }
    }

    /// Payloads without what differs between runs; with `verify`, the engine's hashes and
    /// cookies are checked first.
    fn blanked(
        &mut self,
        name: &str,
        list: &[Raw],
        id: u32,
        phase1: bool,
        verify: bool,
    ) -> Vec<Raw> {
        if verify && list.first().is_some_and(|p| p.0 == 8) && !phase1 {
            let want = self.peer.exchange_hash(id, &list[1..]);
            if list[0].2 != want {
                self.problems
                    .push(format!("{name}: HASH(1) does not verify"));
            }
        }
        if verify && phase1 && list.iter().any(|p| p.0 == 8) {
            let g_xi = self.peer.g_xi();
            let want = ikev1::hash_r(
                self.peer.prf.expect("prf"),
                &self.peer.skeyid,
                &self.peer.phase1(&g_xi),
                &body_of(list, 5),
            );
            if body_of(list, 8) != want {
                self.problems
                    .push(format!("{name}: HASH_R does not verify"));
            }
        }
        let cookies = [self.peer.i_spi, self.peer.r_spi].concat();
        list.iter()
            .map(|(t, c, body)| {
                let mut body = body.clone();
                if *t == 8 {
                    body = vec![0; body.len()];
                } else if matches!(t, 11 | 12) && body.len() >= 24 && body[5] == 16 {
                    if verify && body[8..24] != cookies {
                        self.problems.push(format!("{name}: cookies in the SPI"));
                    }
                    body[8..24].fill(0);
                }
                (*t, *c, body)
            })
            .collect()
    }

    fn clear_reply(&mut self, name: &str, g: &Head, got: &[u8]) {
        let list = payloads(g.next, &got[28..]);
        if list.iter().any(|p| p.0 == 1) {
            self.peer.r_spi = g.r_spi;
            self.peer.chose(&body_of(&list, 1));
        }
        if list.iter().any(|p| p.0 == 4) {
            self.peer.g_xr = body_of(&list, 4);
            self.peer.nr = body_of(&list, 10);
            self.peer.psk = psk_of(self.s).to_vec();
            self.peer.derive();
        }
        if g.exchange == 4 && list.iter().any(|p| p.0 == 8) {
            let g_xi = self.peer.g_xi();
            let want = ikev1::hash_r(
                self.peer.prf.expect("prf"),
                &self.peer.skeyid,
                &self.peer.phase1(&g_xi),
                &body_of(&list, 5),
            );
            // With the wrong key on the client's side the hash cannot verify.
            if self.s.id != "wrong-key" && body_of(&list, 8) != want {
                self.problems
                    .push(format!("{name}: HASH_R does not verify"));
            }
        }
    }
}

fn group_of_len(public: usize) -> Option<DhGroup> {
    match public {
        256 => DhGroup::from_id(14),
        64 => DhGroup::from_id(19),
        _ => None,
    }
}

/// Replays one scenario; `timed` lets the engine's timers run between and after the steps.
fn run(s: &Scenario, seed: u64, timed: bool) -> Vec<String> {
    run_on(
        Engine::new(persona_for(&s.target), seed),
        s,
        seed,
        timed,
        0.0,
    )
    .0
}

/// As [`run`], on a responder that may already hold exchanges, whose clock is at `from_ms`;
/// returns it for the next one.
fn run_on(
    engine: Engine,
    s: &Scenario,
    seed: u64,
    timed: bool,
    from_ms: f64,
) -> (Vec<String>, Engine) {
    let mut r = Run {
        s,
        engine,
        peer: Peer::default(),
        group: DhGroup::from_id(14).expect("group"),
        seed,
        ids: BTreeMap::new(),
        last: Vec::new(),
        got: std::collections::VecDeque::new(),
        seen: Vec::new(),
        problems: Vec::new(),
    };
    // What a shared responder's timers still send to earlier scenarios' clients is not this
    // one's.
    let clients: Vec<[u8; 8]> = s
        .steps
        .iter()
        .filter(|x| x.send)
        .filter_map(|x| head(&x.bytes[if x.port == 4500 { 4 } else { 0 }..]))
        .map(|h| h.i_spi)
        .collect();
    let mine = |d: &[u8]| {
        let skip = if d.starts_with(&[0; 4]) { 4 } else { 0 };
        head(&d[skip..]).is_some_and(|h| clients.contains(&h.i_spi))
    };
    let mut i = 0;
    while i < s.steps.len() {
        let step = &s.steps[i];
        if timed {
            r.engine
                .until(from_ms + step.t_ms + if step.send { 0.0 } else { 100.0 });
            while let Some(o) = r.engine.out.pop_front() {
                if mine(&o.bytes) {
                    r.got.push_back(o.bytes);
                }
            }
        }
        if step.send && step.note.starts_with("fragment ") {
            let parts: Vec<&Step> = s.steps[i..].iter().take_while(|x| x.send).collect();
            let mut whole = defragment(&parts);
            let list = {
                let h = head(&whole).expect("inner header");
                payloads(h.next, &whole[28..])
            };
            r.peer.ni = body_of(&list, 10);
            r.group = group_of_len(body_of(&list, 4).len()).expect("group");
            let public = r.new_key();
            whole = with_cookie(&with_key(&whole, &public), r.peer.r_spi);
            let mut at = 0;
            for part in &parts {
                let len = part.bytes.len() - 36;
                let d = refragment(part, r.peer.r_spi, &whole[at..at + len]);
                at += len;
                r.last.clone_from(&d);
                r.deliver(part, &d);
            }
            // The answer is compared with the message before the fragments' header.
            r.last = whole;
            i += parts.len();
            continue;
        }
        if step.send {
            r.client(step, i);
        } else {
            r.reference(step, i);
        }
        i += 1;
    }
    for extra in &r.got {
        r.problems.push(format!(
            "{}/{}: the engine sent {} more bytes: {:?}",
            s.group,
            s.id,
            extra.len(),
            head(extra)
        ));
    }
    (r.problems, r.engine)
}

fn report(problems: Vec<String>) {
    assert!(
        problems.is_empty(),
        "{} differences\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn main_mode_xauth_and_mode_config() {
    let all = load("v1-main-full");
    assert!(all.len() >= 29);
    let mut problems = Vec::new();
    for (i, s) in all.iter().enumerate() {
        problems.extend(run(s, 0x0100 + i as u64, false));
    }
    report(problems);
}

/// Configuration requests, quick mode before and after XAUTH, and repeated messages, all
/// against one responder: the address a client is given depends on who holds one.
#[test]
fn xauth_follow_ups() {
    let all = load("v1-xauth-followup");
    assert!(all.len() >= 6);
    let mut engine = Engine::new(persona_for(&all[0].target), 0x0901);
    let mut problems = Vec::new();
    for (i, s) in all.iter().enumerate() {
        let (found, next) = run_on(engine, s, 0x0900 + i as u64, false, 0.0);
        problems.extend(found);
        engine = next;
    }
    report(problems);
}

#[test]
fn aggressive_mode_exchanges() {
    let mut problems = Vec::new();
    let mut ran = 0;
    for (i, s) in load("v1-aggr").iter().enumerate() {
        if crate::AGGRESSIVE_WITH_KEYS.contains(&s.id.as_str()) {
            ran += 1;
            problems.extend(run(s, 0x0200 + i as u64, false));
        }
    }
    assert_eq!(ran, crate::AGGRESSIVE_WITH_KEYS.len());
    report(problems);
}

#[test]
fn xauth_request_is_retransmitted_as_the_reference_does() {
    let s = load("v1-timers-xauth").remove(0);
    let reference: Vec<f64> = s.steps.iter().filter(|x| !x.send).map(|x| x.t_ms).collect();
    assert_eq!(reference.len(), 7, "MM2, MM4, MM6, XAUTH and three repeats");
    report(run(&s, 0x0300, true));
}

/// Where the engine does not do what the reference did, as PROVENANCE.md says: the scenario and
/// how many of its datagrams differ. Every other one must be the same.
const V1_KNOWN_DIFFERENCES: [(&str, usize); 11] = [
    // The reference negotiates the child SA; here no tunnel is ever built.
    ("aggr-quick-valid", 2),
    // It names the selectors, not the transforms: the persona has one answer.
    ("aggr-quick-disjoint", 1),
    // An unprotected notification before the keys ends the reference's exchange.
    ("clear-error-after-mm2", 1),
    ("clear-status-after-mm2", 2),
    // Message 5 in an unusual order or with an unknown payload is accepted by the reference.
    ("mm5-hash-first", 3),
    ("mm5-unknown-payload", 3),
    // A configuration message other than a request after XAUTH is answered by the reference.
    ("cfg-set", 1),
    ("cfg-ack", 1),
    ("cfg-reply", 1),
    ("cfg-type-7", 1),
    // Quick mode for the selectors the connection has, after XAUTH: the reference negotiates.
    ("xauth-quick-own", 2),
];

fn check_known(s: &Scenario, found: Vec<String>, problems: &mut Vec<String>, known: &mut usize) {
    match V1_KNOWN_DIFFERENCES.iter().find(|(id, _)| *id == s.id) {
        Some((_, n)) => {
            *known += 1;
            assert_eq!(
                found.len(),
                *n,
                "{}: the stated difference: {found:#?}",
                s.id
            );
        }
        None => problems.extend(found),
    }
}

/// Signed-in SAs minutes later, against one responder as the reference was one daemon (its
/// address pool shows who still holds a lease), with the engine's timers running: the SAs of
/// five sign-ins stay, a new message 1 is answered, dead-peer detection is answered more than
/// half a minute on, deletions and repeats are treated as the reference treats them.
#[test]
fn signed_in_security_associations() {
    let all = load("v1-established");
    assert!(all.len() >= 15);
    assert_eq!(all[0].id, "five-then-mm1");
    let mut engine = Engine::new(persona_for(&all[0].target), 0x0601);
    let (mut problems, mut known, mut from_ms) = (Vec::new(), 0, 0.0);
    for (i, s) in all.iter().enumerate() {
        let (found, next) = run_on(engine, s, 0x0600 + i as u64, true, from_ms);
        engine = next;
        from_ms += s.steps.last().map_or(0.0, |x| x.t_ms) + 1000.0;
        check_known(s, found, &mut problems, &mut known);
        let mut events = std::mem::take(&mut engine.events);
        events.extend(engine.h.events());
        let quick_reported = events.iter().any(|e| {
            matches!(e, IkeEvent::Anomaly(a) if matches!(
                a.detail,
                AnomalyDetail::Protocol {
                    anomaly: ProtocolAnomaly::UnsupportedExchange { exchange_type: 32 },
                }
            ))
        });
        // Quick mode is refused either way, and always reported.
        let asked = s
            .steps
            .iter()
            .any(|x| x.send && x.bytes.get(18) == Some(&32));
        assert_eq!(quick_reported, asked, "{}: quick mode reported", s.id);
    }
    assert_eq!(known, 2);
    report(problems);
}

/// Messages out of the ordinary, each against a fresh responder.
#[test]
fn odd_ikev1_messages() {
    let mut all = load("v1-odd");
    assert!(all.len() >= 30);
    all.extend(load("v1-quick"));
    let (mut problems, mut known) = (Vec::new(), 0);
    for (i, s) in all.iter().enumerate() {
        let found = run(s, 0x0700 + i as u64, true);
        check_known(s, found, &mut problems, &mut known);
    }
    assert_eq!(known, V1_KNOWN_DIFFERENCES.len() - 2);
    report(problems);
}
