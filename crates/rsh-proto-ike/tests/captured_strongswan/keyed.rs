//! Exchanges whose datagrams are made with the keys of the run. The capture recorded the
//! decrypted payloads of both sides, so the client here sends the captured payloads under its
//! own keys (with `AUTH` computed for them), and the engine's answers are opened and compared
//! payload by payload with the reference's.

use rsh_base::{AuthDecision, TestEnv};
use rsh_proto_ike::crypto::ikev2::{self, V2Keys, V2Suite};
use rsh_proto_ike::crypto::{DhGroup, HashAlg, dh};
use rsh_proto_ike::{Action, IkeEvent};

use crate::replay::{Engine, persona_for};
use crate::support::{Harness, V2Client, v2_sa};
use crate::transcript::{Head, Scenario, Step, head, load, payloads, scenario};

/// The staff connection's secret, as lab/refs/strongswan-6.0.1/swanctl.conf has it.
pub const STAFF_PSK: &[u8] = b"Nw-Staff-Tunnel-2026";
const WRONG_PSK: &[u8] = b"not the secret";

/// `(type, critical, body)`.
pub type Raw = (u8, u8, Vec<u8>);

/// Answers the policy question with the truth about the key: the farm accepts exactly the
/// configured secret, as the reference does.
pub fn settle(h: &mut Harness, actions: Vec<Action>) -> (Vec<Vec<u8>>, Vec<IkeEvent>) {
    let mut out = Vec::new();
    let mut events = h.events();
    let mut queue = actions;
    while !queue.is_empty() {
        for a in std::mem::take(&mut queue) {
            match a {
                Action::Send(d) => out.push(d.bytes),
                Action::Authorize(r) => {
                    let right = events.iter().rev().find_map(|e| match e {
                        IkeEvent::Credential(c) => Some(c.matches_persona_key == Some(true)),
                        _ => None,
                    });
                    let decision = if right == Some(true) {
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
    (out, events)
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

/// The initiator's half of an IKEv2 SA with the engine.
pub struct Session {
    pub suite: V2Suite,
    pub keys: V2Keys,
    pub spi_r: [u8; 8],
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
    pub ni: Vec<u8>,
    pub nr: Vec<u8>,
}

impl Session {
    /// Padding as charon pads: to the block, the last byte counting the zeros before it.
    fn padded(&self, chain: &[u8]) -> Vec<u8> {
        let mut plain = chain.to_vec();
        let pad = if self.suite.encr.is_aead() {
            0
        } else {
            let block = self.suite.encr.block_len();
            (block - (plain.len() + 1) % block) % block
        };
        plain.extend(std::iter::repeat_n(0, pad));
        plain.push(u8::try_from(pad).expect("padding"));
        plain
    }

    /// `HDR, SK { list }` with the exchange, message ID and flags of the captured header.
    pub fn seal(&self, like: &Head, first_type: u8, chain: &[u8]) -> Vec<u8> {
        self.seal_exact(like, first_type, &self.padded(chain))
    }

    /// As [`Session::seal`], around exactly `plain` (padding and pad length included).
    pub fn seal_exact(&self, like: &Head, first_type: u8, plain: &[u8]) -> Vec<u8> {
        let iv = vec![0x5a; self.suite.encr.iv_len()];
        let sk_len = 4 + iv.len() + plain.len() + self.suite.icv_len();
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&like.i_spi);
        prefix.extend_from_slice(&self.spi_r);
        prefix.extend_from_slice(&[46, 0x20, like.exchange, like.flags]);
        prefix.extend_from_slice(&like.message_id.to_be_bytes());
        prefix.extend_from_slice(&u32::try_from(28 + sk_len).expect("length").to_be_bytes());
        prefix.extend_from_slice(&[first_type, 0]);
        prefix.extend_from_slice(&u16::try_from(sk_len).expect("length").to_be_bytes());
        ikev2::seal(
            &self.suite,
            &self.keys.sk_ei,
            &self.keys.sk_ai,
            &prefix,
            &iv,
            plain,
        )
        .expect("seal")
    }

    /// An authentic message whose ciphertext is one byte short of a whole block: a sealed
    /// message cut before its checksum, which is computed again.
    pub fn seal_truncated(&self, like: &Head) -> Vec<u8> {
        let d = self.seal(like, 0, &[]);
        let tag = self.suite.icv_len();
        let mut body = d[..d.len() - tag - 1].to_vec();
        let total = u32::try_from(body.len() + tag).expect("length");
        body[24..28].copy_from_slice(&total.to_be_bytes());
        let sk = u16::try_from(body.len() + tag - 28).expect("length");
        body[30..32].copy_from_slice(&sk.to_be_bytes());
        let mac = self
            .suite
            .integ
            .expect("a block cipher suite")
            .compute(&self.keys.sk_ai, &body);
        body.extend_from_slice(&mac);
        body
    }

    /// `HDR, SKF` with exactly these fragment numbers, around `chain`.
    pub fn fragment(
        &self,
        like: &Head,
        first_type: u8,
        chain: &[u8],
        number: u16,
        total: u16,
    ) -> Vec<u8> {
        let plain = self.padded(chain);
        let seed = u8::try_from(number % 200).expect("index");
        let iv = vec![0x30 + seed; self.suite.encr.iv_len()];
        let skf_len = 8 + iv.len() + plain.len() + self.suite.icv_len();
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&like.i_spi);
        prefix.extend_from_slice(&self.spi_r);
        prefix.extend_from_slice(&[53, 0x20, like.exchange, like.flags]);
        prefix.extend_from_slice(&like.message_id.to_be_bytes());
        prefix.extend_from_slice(&u32::try_from(28 + skf_len).expect("len").to_be_bytes());
        prefix.extend_from_slice(&[first_type, 0]);
        prefix.extend_from_slice(&u16::try_from(skf_len).expect("len").to_be_bytes());
        prefix.extend_from_slice(&number.to_be_bytes());
        prefix.extend_from_slice(&total.to_be_bytes());
        ikev2::seal(
            &self.suite,
            &self.keys.sk_ei,
            &self.keys.sk_ai,
            &prefix,
            &iv,
            &plain,
        )
        .expect("seal")
    }

    /// The payloads of an encrypted response of the engine.
    pub fn open(&self, d: &[u8]) -> Vec<Raw> {
        let h = head(d).expect("header");
        assert_eq!(h.next, 46, "an encrypted response");
        let plain = ikev2::open(&self.suite, &self.keys.sk_er, &self.keys.sk_ar, d, 32)
            .expect("the response opens");
        payloads(d[28], &plain)
    }

    /// `prf(prf(psk, "Key Pad for IKEv2"), msg | nonce | prf(SK_p, ID))`.
    pub fn psk_auth(
        &self,
        psk: &[u8],
        message: &[u8],
        nonce: &[u8],
        sk_p: &[u8],
        id: &[u8],
    ) -> Vec<u8> {
        let signed = ikev2::signed_octets(self.suite.prf, message, nonce, sk_p, id);
        ikev2::psk_auth(self.suite.prf, psk, &signed)
    }
}

/// The captured `IKE_SA_INIT` request with this client's key-exchange value in place of the
/// captured one, sent, and the SA derived from the answer.
pub fn init(engine: &mut Engine, s: &Scenario, seed: u64) -> (Session, Vec<u8>) {
    let step = &s.steps[0];
    let skip = if step.port == 4500 { 4 } else { 0 };
    let mut msg1 = step.bytes[skip..].to_vec();
    let h = head(&msg1).expect("header");
    let list = payloads(h.next, &msg1[28..]);
    let ke = list.iter().find(|p| p.0 == 34).expect("KE").2.clone();
    let ni = list.iter().find(|p| p.0 == 40).expect("Ni").2.clone();
    let group = DhGroup::from_id(u16::from_be_bytes([ke[0], ke[1]])).expect("group");
    let env = TestEnv::new(1, seed);
    let kp = dh::generate(group, &env).expect("key pair");
    let at = msg1
        .windows(ke.len() - 4)
        .position(|w| w == &ke[4..])
        .expect("KE value in the message");
    msg1[at..at + kp.public.len()].copy_from_slice(&kp.public);
    let wire = [&step.bytes[..skip], msg1.as_slice()].concat();
    engine.send(step, &s.target, 40_000 + u16::from(skip == 4), &wire);
    let reply = engine.out.pop_front().expect("IKE_SA_INIT reply").bytes;
    let msg2 = reply[skip..].to_vec();

    let mut client = V2Client::new(seed, v2_sa(Vec::new()), group.id());
    client.spi = h.i_spi;
    client.ni = ni.clone();
    client.kp = kp;
    client.msg1 = msg1.clone();
    let v = client.session(&msg2);
    let session = Session {
        suite: v.suite,
        keys: v.keys,
        spi_r: v.spi_r,
        msg1,
        msg2,
        ni,
        nr: v.nr,
    };
    (session, reply)
}

/// The captured payloads of a request, with a shared-key `AUTH` computed for this SA.
fn re_authenticated(session: &Session, mut list: Vec<Raw>, psk: &[u8]) -> Vec<Raw> {
    let id = list.iter().find(|p| p.0 == 35).map(|p| p.2.clone());
    if let Some(id) = id
        && let Some(auth) = list.iter_mut().find(|p| p.0 == 39)
        // A shared-key method with a whole MAC; anything else is sent as captured.
        && auth.2.len() == 4 + session.suite.prf.output_len()
        && auth.2[0] == 2
    {
        let mac = session.psk_auth(psk, &session.msg1, &session.nr, &session.keys.sk_pi, &id);
        auth.2.truncate(4);
        auth.2.extend_from_slice(&mac);
    }
    list
}

fn child_payloads() -> Vec<Raw> {
    crate::support::child_payloads()
        .into_iter()
        .map(|p| (p.payload_type, 0, p.encode_body().expect("body")))
        .collect()
}

/// An `IKE_AUTH` for jsmith with the captured client's shape, for the steps whose captured
/// bytes could not be opened afterwards (they are the same in every such scenario).
fn standard_auth(session: &Session, psk: &[u8]) -> Vec<Raw> {
    let mut id = vec![3, 0, 0, 0];
    id.extend_from_slice(b"jsmith@northwind-trading.example");
    let mut auth = vec![2, 0, 0, 0];
    auth.extend(vec![0; session.suite.prf.output_len()]);
    let mut list = vec![(35, 0, id), (39, 0, auth)];
    list.extend(child_payloads());
    re_authenticated(session, list, psk)
}

/// What a reply holds, with the parts that depend on the run checked and blanked.
fn comparable(session: Option<&Session>, list: &[Raw]) -> Vec<Raw> {
    list.iter()
        .map(|(t, c, body)| {
            let body = if *t == 39 {
                if let Some(s) = session {
                    let idr = &list.iter().find(|p| p.0 == 36).expect("IDr with AUTH").2;
                    let want = s.psk_auth(STAFF_PSK, &s.msg2, &s.ni, &s.keys.sk_pr, idr);
                    assert_eq!(
                        body[4..],
                        want[..],
                        "the responder's AUTH is over its own answer"
                    );
                }
                // The method; the length is that of the session's PRF, checked above.
                body[..4].to_vec()
            } else {
                body.clone()
            };
            (*t, *c, body)
        })
        .collect()
}

/// NAT detection data is a hash of the SPIs and an address (RFC 7296 §2.23): checks the
/// responder's against this run's and blanks it, as the reference's is blanked. `source` and
/// `destination` are `None` for the reference, whose SPIs are others.
fn blank_nat_detection(list: &mut [Raw], mine: Option<[Vec<u8>; 2]>, name: &str) {
    for (t, _, body) in list {
        let which = match body.get(2..4) {
            Some([0x40, 0x04]) if *t == 41 => 0,
            Some([0x40, 0x05]) if *t == 41 => 1,
            _ => continue,
        };
        assert_eq!(body.len(), 24, "{name}: a SHA-1 hash");
        if let Some(want) = &mine {
            assert_eq!(body[4..], want[which][..], "{name}: NAT detection hash");
        }
        body[4..].fill(0);
    }
}

fn nat_detection(i_spi: [u8; 8], r_spi: [u8; 8], ip: [u8; 4], port: u16) -> Vec<u8> {
    HashAlg::Sha1
        .digest(&[&i_spi, &r_spi, &ip, &port.to_be_bytes()])
        .to_vec()
}

fn plain_raw(step: &Step) -> Option<Vec<Raw>> {
    step.plain.as_ref().map(|p| p.payloads.clone())
}

/// The reference's answers of `psk-ok-ts-mismatch`, `IDr`, `AUTH`, `N(TS_UNACCEPTABLE)`: what
/// it says when authentication succeeds and it installs no child SA.
fn accepted_without_child() -> Vec<Raw> {
    let s = scenario("v2-auth", "psk-ok-ts-mismatch");
    plain_raw(s.steps.iter().filter(|x| !x.send).nth(1).expect("reply")).expect("payloads")
}

/// The reference's refusal, `N(AUTHENTICATION_FAILED)`.
fn refused() -> Vec<Raw> {
    let s = scenario("v2-auth", "psk-wrong");
    plain_raw(s.steps.iter().filter(|x| !x.send).nth(1).expect("reply")).expect("payloads")
}

/// The one thing the reference did with a good child request here: the lab kernel cannot
/// install an SA, and charon then answers only `N(NO_PROPOSAL_CHOSEN)`.
const LAB_ARTEFACT: [u8; 4] = [0, 0, 0, 14];

/// The persona holds no private key and no client certificate, so these are refused although
/// the reference, which holds them, accepted.
const NOT_REPRODUCED: [&str; 5] = [
    "cert-ok",
    "cert-ok-method1",
    "cert-no-cert",
    "cert-gateway",
    "cert-garbage",
];

fn wrong_key(id: &str, step: &Step) -> bool {
    matches!(
        id,
        "psk-wrong"
            | "psk-wrong-gcm"
            | "id-unknown-user-wrong-key"
            | "fragmented-wrong"
            | "mobike-cp-wrong-key"
    ) || (id == "after-failure" && step.note.contains("wrong key"))
}

/// The fragment numbers `(number, total)` of the captures that sent impossible ones.
fn impossible_fragment(note: &str) -> Option<(u16, u16)> {
    match note {
        "fragment total 0" => Some((1, 0)),
        "fragment number above the total" => Some((3, 2)),
        "fragment number 0" => Some((0, 2)),
        _ => None,
    }
}

/// Replays one `IKE_AUTH` scenario and returns what differs.
fn run(s: &Scenario, seed: u64) -> Vec<String> {
    let fragment_count = s.steps.iter().filter(|x| x.note == "fragment").count();
    // The captured client sent its fragments back to back.
    let burst = u32::try_from(fragment_count).expect("count") + 16;
    let mut engine = Engine::bursting(persona_for(&s.target), seed, burst.max(40));
    let (session, _) = init(&mut engine, s, seed);
    let mut problems = Vec::new();
    let mut last = Vec::new();
    let mut fragments = 0u16;
    let mut i = 2;
    while i < s.steps.len() {
        let step = &s.steps[i];
        assert!(step.send, "{}: step {i} is not a request", s.id);
        let replies: Vec<&Step> = s.steps[i + 1..].iter().take_while(|x| !x.send).collect();
        let name = format!("{}/{} step {i} ({})", s.group, s.id, step.note);
        i += 1 + replies.len();
        let skip = if step.port == 4500 { 4 } else { 0 };
        let like = head(&step.bytes[skip..]).expect("header");
        let psk = if wrong_key(&s.id, step) {
            WRONG_PSK
        } else {
            STAFF_PSK
        };
        let datagrams: Vec<Vec<u8>> = match plain_raw(step) {
            _ if step.note == "the same bytes again" => vec![last.clone()],
            // What nothing was encrypted or authenticated in (a clear message, an encrypted
            // payload of noise): the captured one, addressed to this responder.
            _ if step.note == "in the clear" || step.note == "raw" => {
                let mut d = step.bytes[skip..].to_vec();
                d[8..16].copy_from_slice(&session.spi_r);
                vec![d]
            }
            _ if step.note == "bad padding" => {
                let mut plain = vec![0; 15];
                plain.push(0xff);
                vec![session.seal_exact(&like, 0, &plain)]
            }
            _ if step.note == "no plaintext" => vec![session.seal_exact(&like, 0, &[])],
            _ if step.note == "not a whole block" => vec![session.seal_truncated(&like)],
            _ if impossible_fragment(&step.note).is_some() => {
                let (number, total) = impossible_fragment(&step.note).expect("checked");
                let mut list = standard_auth(&session, psk);
                list.retain(|p| matches!(p.0, 35 | 39));
                let (first, bytes) = chain(&list);
                let first = if number == 1 { first } else { 0 };
                vec![session.fragment(&like, first, &bytes, number, total)]
            }
            _ if step.note.starts_with("delete fragment ") => {
                // A delete for the IKE SA, in two fragments.
                let (first, bytes) = chain(&[(42, 0, vec![1, 0, 0, 0])]);
                let number = u16::from(step.note.ends_with('2')) + 1;
                let (front, back) = bytes.split_at(bytes.len().div_ceil(2));
                let (part, first) = if number == 1 {
                    (front, first)
                } else {
                    (back, 0)
                };
                vec![session.fragment(&like, first, part, number, 2)]
            }
            Some(list) => {
                let (first, bytes) = chain(&re_authenticated(&session, list, psk));
                vec![session.seal(&like, first, &bytes)]
            }
            None if step.note == "fragment" => {
                // The fragments of one IKE_AUTH, as many as the captured client sent.
                fragments += 1;
                if fragments > 1 {
                    Vec::new()
                } else {
                    let mut list = standard_auth(&session, psk);
                    if s.group == "v2-followup" {
                        // These clients asked for no child SA.
                        list.retain(|p| matches!(p.0, 35 | 39));
                    }
                    split(&session, &like, &list, fragment_count)
                }
            }
            None if step.note == "inner length too large" => {
                let (first, mut bytes) = chain(&standard_auth(&session, psk));
                bytes[2] = 0xff;
                vec![session.seal(&like, first, &bytes)]
            }
            None => {
                let (first, bytes) = chain(&standard_auth(&session, psk));
                let mut d = session.seal(&like, first, &bytes);
                if step.note == "corrupted checksum" {
                    *d.last_mut().expect("bytes") ^= 1;
                }
                vec![d]
            }
        };
        if step.note == "fragment" && datagrams.is_empty() {
            continue;
        }
        let mut got = Vec::new();
        let count = datagrams.len();
        for d in datagrams {
            last.clone_from(&d);
            let wire = [&step.bytes[..skip], d.as_slice()].concat();
            let actions = engine.h.send(
                "10.231.24.50:40000",
                &format!("{}:{}", s.target, step.port),
                &wire,
            );
            got.extend(settle(&mut engine.h, actions).0);
        }
        // The fragments were sent together; the captured answer follows the last of them.
        let replies: Vec<&Step> = if count > 1 {
            s.steps[i..].iter().filter(|x| !x.send).take(1).collect()
        } else {
            replies
        };
        if count > 1 {
            while i < s.steps.len() && (!s.steps[i].send || s.steps[i].note == "fragment") {
                i += 1;
            }
        }
        if got.len() != replies.len() {
            problems.push(format!(
                "{name}: the engine sent {} datagrams, the reference {}",
                got.len(),
                replies.len()
            ));
            continue;
        }
        let refused_certificate = like.exchange == 35 && NOT_REPRODUCED.contains(&s.id.as_str());
        for (mine, theirs) in got.iter().zip(&replies) {
            let mine = &mine[skip..];
            let theirs_head = head(&theirs.bytes[skip..]).expect("header");
            let mine_head = head(mine).expect("header");
            let header = |h: &Head| (h.exchange, h.flags, h.message_id, h.version);
            if header(&mine_head) != header(&theirs_head) {
                problems.push(format!(
                    "{name}: header {:?}, the reference's {:?}",
                    header(&mine_head),
                    header(&theirs_head)
                ));
            }
            if theirs_head.next != 46 {
                // A notification in clear: every byte after the SPIs is the same.
                if (mine_head.next, mine.get(16..))
                    != (theirs_head.next, theirs.bytes.get(skip + 16..))
                {
                    problems.push(format!("{name}: a different message in clear"));
                }
                continue;
            }
            let mut want = plain_raw(theirs);
            let answers_auth = theirs_head.exchange == 35;
            if answers_auth && NOT_REPRODUCED.contains(&s.id.as_str()) {
                assert_eq!(
                    want.as_deref().map(|w| w[0].2.clone()),
                    Some(LAB_ARTEFACT.to_vec()),
                    "{name}: the reference accepted this certificate"
                );
                want = Some(refused());
            } else if answers_auth
                && want
                    .as_ref()
                    .is_some_and(|w| w == &[(41, 0, LAB_ARTEFACT.to_vec())])
            {
                want = Some(accepted_without_child());
            }
            let have = session.open(mine);
            let Some(want) = want else {
                // The capture could not open this one: it is the answer to a request whose
                // twin in another scenario was opened.
                let twin = if wrong_key(&s.id, step) || s.id == "after-failure" {
                    refused()
                } else {
                    accepted_without_child()
                };
                if comparable(Some(&session), &have) != comparable(None, &twin) {
                    problems.push(format!("{name}: {have:?}, expected {twin:?}"));
                }
                continue;
            };
            let (mut have, mut want) = (comparable(Some(&session), &have), comparable(None, &want));
            if theirs_head.exchange == 37 {
                let target: std::net::Ipv4Addr = s.target.parse().expect("target");
                let hashes = [
                    nat_detection(like.i_spi, session.spi_r, target.octets(), step.port),
                    nat_detection(like.i_spi, session.spi_r, [10, 231, 24, 50], 40_000),
                ];
                blank_nat_detection(&mut have, Some(hashes), &name);
                blank_nat_detection(&mut want, None, &name);
            }
            if have != want {
                problems.push(format!(
                    "{name}:\n  reference {want:02x?}\n  engine    {have:02x?}"
                ));
            }
        }
        if refused_certificate {
            // The refusal discards the SA; what followed in the capture needs it.
            break;
        }
    }
    problems
}

/// `list` as `n` RFC 7383 fragments.
fn split(session: &Session, like: &Head, list: &[Raw], n: usize) -> Vec<Vec<u8>> {
    let (first, bytes) = chain(list);
    let size = bytes.len().div_ceil(n);
    let mut parts: Vec<&[u8]> = bytes.chunks(size).collect();
    assert!(parts.len() <= n);
    // More fragments than there are bytes to fill them: the rest are empty.
    parts.resize(n, &[]);
    let total = u16::try_from(n).expect("total");
    parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let number = u16::try_from(i + 1).expect("index");
            let first = if i == 0 { first } else { 0 };
            session.fragment(like, first, part, number, total)
        })
        .collect()
}

#[test]
fn ike_auth_outcomes() {
    let mut problems = Vec::new();
    let all = load("v2-auth");
    assert!(all.len() >= 40);
    for (i, s) in all.iter().enumerate() {
        problems.extend(run(s, 0x0a07 + i as u64));
    }
    assert!(
        problems.is_empty(),
        "{} differences\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// The answer the persona cannot give: it does not evaluate traffic selectors, so an address
/// request next to a child SA with disjoint selectors gets no TS_UNACCEPTABLE after
/// INTERNAL_ADDRESS_FAILURE.
const SELECTORS_NOT_EVALUATED: &str = "cp-ts-mismatch";

/// Requests after `IKE_AUTH` and unusual `IKE_AUTH` requests: repeats, unprotected and broken
/// messages, deletions, COOKIE2, fragments, MOBIKE and configuration payloads.
#[test]
fn ike_sa_follow_ups() {
    let mut problems = Vec::new();
    let all = load("v2-followup");
    assert!(all.len() >= 40);
    for (i, s) in all.iter().enumerate() {
        let found = run(s, 0x0f01 + i as u64);
        if s.id == SELECTORS_NOT_EVALUATED {
            assert_eq!(found.len(), 1, "{}: the stated gap: {found:?}", s.id);
            continue;
        }
        problems.extend(found);
    }
    assert!(
        problems.is_empty(),
        "{} differences\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// Encrypted payloads that are judged before their checksum, fragments after authentication,
/// and a responder name asked for in other letters.
#[test]
fn encrypted_payload_edges() {
    let mut problems = Vec::new();
    let all = load("v2-edges");
    assert!(all.len() >= 24);
    for (i, s) in all.iter().enumerate() {
        problems.extend(run(s, 0x0e01 + i as u64));
    }
    assert!(
        problems.is_empty(),
        "{} differences\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// Requests inside and before an IKE SA that the other groups leave out: empty encrypted
/// payloads under each kind of cipher, deletions before IKE_AUTH, repeated and excess
/// payloads, MOBIKE's probes, an IKE_SA_INIT inside the SA and a rekey of nothing.
#[test]
fn ike_sa_requests_out_of_the_ordinary() {
    let mut problems = Vec::new();
    let all = load("v2-more");
    assert!(all.len() >= 25);
    for (i, s) in all.iter().enumerate() {
        problems.extend(run(s, 0x0d01 + i as u64));
    }
    assert!(
        problems.is_empty(),
        "{} differences\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn ike_auth_behind_the_nat_t_port() {
    let s = scenario("v2-natt", "float");
    let problems = run(&s, 0x4500);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn half_open_sa_lifetime() {
    // IKE_AUTH 25 s after IKE_SA_INIT is answered, 35 s after it is not.
    for (id, answered) in [("half-open-25s", true), ("half-open-35s", false)] {
        let s = scenario("v2-timers", id);
        assert_eq!(s.steps.len(), if answered { 4 } else { 3 }, "{id}");
        let mut engine = Engine::new(persona_for(&s.target), 0x3041);
        let (session, _) = init(&mut engine, &s, 0x3041);
        engine.until(s.steps[2].t_ms);
        let like = head(&s.steps[2].bytes).expect("header");
        let (first, bytes) = chain(&standard_auth(&session, STAFF_PSK));
        let d = session.seal(&like, first, &bytes);
        let actions = engine
            .h
            .send("10.231.24.50:40000", &format!("{}:500", s.target), &d);
        let (out, _) = settle(&mut engine.h, actions);
        assert_eq!(out.len(), usize::from(answered), "{id}");
    }
}
