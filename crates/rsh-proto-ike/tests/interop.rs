//! Interoperability with a real initiator: strongSwan (charon + swanctl) in a container
//! negotiates with the responder on a UDP socket (tests/swan/mod.rs says how), and must
//! accept what the persona answers, up to its encrypted refusal.
//!
//! What a successful run proves, per case: strongSwan accepted the selected proposal, the
//! Diffie-Hellman value and nonce, the NAT detection hashes (it detects no NAT), and it
//! decrypted and verified the refusal; the responder derived the same keys, decrypted the
//! initiator's messages and recorded the authentication attempt that was really made.
//!
//! Runs only when the image `rsh-proto-ike-strongswan:1` already exists (build it by hand with
//! `docker build -t rsh-proto-ike-strongswan:1 tests/interop`); the tests never pull or build
//! images and skip cleanly without it.

mod support;
mod swan;

#[path = "../examples/support/driver.rs"]
mod driver;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_proto_ike::crypto::{HashAlg, ikev1, ikev2};
use rsh_proto_ike::event::{AnomalyDetail, ProtocolAnomaly, SignatureVerdict};
use rsh_proto_ike::persona::{
    CookieDemand, MainModePsk, NotifyData, PskEntry, SecretValue, SignatureAnswer, SignatureAuth,
    V1Element, V1Fragmentation, V1Payload, V2Cipher, V2Element, V2Payload, V2ProposalPolicy,
};
use rsh_proto_ike::{IkeEvent, IkePersona};
use support::*;
use swan::{Initiation, Net, Outcome, pki, run};

const IDENTITY: &str = "alice@example.test";
/// The key persona A holds for [`IDENTITY`] (illustrative fixture).
const PERSONA_KEY: &str = "illustrative-a-v2-key";
/// The aggressive-mode identity of persona A and its key (illustrative fixture).
const AM_IDENTITY: &str = "vpn-a.example.test";
const AM_KEY: &str = "illustrative-a-key";
/// Main mode chooses the key by peer address, which depends on the network: the test persona
/// gets this key as its default.
const MM_KEY: &str = "illustrative-main-mode-key";
const MM_IDENTITY: &str = "client-main.example.test";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    V2,
    V1Main,
    V1Aggressive,
}

/// Persona A with the default main-mode key.
fn base() -> IkePersona {
    let mut p = persona("gateway-a");
    if let Some(v1) = p.ikev1.as_mut() {
        v1.psk.default = Some(SecretValue::Text(MM_KEY.into()));
    }
    p
}

/// `swanctl.conf` of one connection. `options` are lines of the connection, `local` and
/// `remote` the bodies of the authentication rounds.
struct Conf {
    version: u8,
    proposals: String,
    options: String,
    local: String,
    remote: String,
    secrets: String,
}

impl Conf {
    fn render(&self) -> String {
        let esp = if self.version == 2 {
            "aes128gcm16"
        } else {
            "aes128-sha1"
        };
        format!(
            "connections {{\n  rsh {{\n    version = {v}\n    remote_addrs = {{addr}}\n    remote_port = {{port}}\n    proposals = {p}\n    mobike = no\n{o}\n    local {{\n{l}\n    }}\n    remote {{\n{r}\n    }}\n    children {{\n      rsh {{\n        remote_ts = 10.99.0.0/24\n        esp_proposals = {esp}\n      }}\n    }}\n  }}\n}}\nsecrets {{\n{s}\n}}\n",
            v = self.version,
            p = self.proposals,
            o = self.options,
            l = self.local,
            r = self.remote,
            s = self.secrets,
        )
    }

    /// Pre-shared-key authentication of `identity`.
    fn psk(mode: Mode, proposals: &str, identity: &str, key: &str) -> Conf {
        Conf {
            version: if mode == Mode::V2 { 2 } else { 1 },
            proposals: proposals.to_owned(),
            options: if mode == Mode::V1Aggressive {
                "    aggressive = yes".into()
            } else {
                String::new()
            },
            local: format!("      auth = psk\n      id = {identity}"),
            remote: "      auth = psk\n      id = %any".into(),
            secrets: format!("  ike-rsh {{\n    id = {identity}\n    secret = \"{key}\"\n  }}"),
        }
    }

    /// Certificate authentication with `leaf.crt` of the files.
    fn pubkey(version: u8, proposals: &str) -> Conf {
        Conf {
            version,
            proposals: proposals.to_owned(),
            options: "    send_cert = always".into(),
            local: format!("      auth = pubkey\n      certs = leaf.crt\n      id = {IDENTITY}"),
            remote: "      auth = pubkey\n      id = %any".into(),
            secrets: String::new(),
        }
    }
}

/// Lines of the charon log worth showing.
fn show(label: &str, out: &Outcome) {
    for line in out.log.lines().filter(|l| {
        l.contains("selected proposal")
            || l.contains("AUTHENTICATION_FAILED")
            || l.contains("parsed ")
            || l.contains("established")
            || l.contains("does not match")
            || l.contains("authentication of")
    }) {
        eprintln!("[{label}] {}", line.trim());
    }
}

/// strongSwan decrypted the persona's refusal and complained about nothing.
fn assert_refused(label: &str, mode: Mode, out: &Outcome) {
    let refusal = if mode == Mode::V2 {
        "received AUTHENTICATION_FAILED notify error"
    } else {
        "received AUTHENTICATION_FAILED error notify"
    };
    assert!(
        out.log.contains(refusal),
        "{label}: strongSwan did not decrypt the refusal\n{}",
        out.show()
    );
    assert_no_complaint(label, out);
}

fn assert_no_complaint(label: &str, out: &Outcome) {
    for bad in [
        "integrity check failed",
        "does not match",
        "verification failed",
        "invalid HASH",
        "could not decrypt",
        "behind NAT",
        "invalid_payload_type",
        "parsing payload failed",
        "message parsing failed",
        "unable to resolve",
    ] {
        assert!(!out.log.contains(bad), "{label}: {bad}\n{}", out.show());
    }
}

/// No anomaly from a conforming initiator, except, for IKEv1, its Quick Mode: the request
/// after XAUTH ends the flow (an exchange the responder does not serve) and its
/// retransmission finds the phase-1 SA closed.
fn assert_no_anomaly(label: &str, mode: Mode, out: &Outcome) {
    let quick_mode = [
        AnomalyDetail::Protocol {
            anomaly: ProtocolAnomaly::UnknownSa,
        },
        AnomalyDetail::Protocol {
            anomaly: ProtocolAnomaly::UnsupportedExchange { exchange_type: 32 },
        },
    ];
    let anomalies: Vec<_> = out
        .events
        .iter()
        .filter(|e| match e {
            IkeEvent::Anomaly(a) => !(mode != Mode::V2 && quick_mode.contains(&a.detail)),
            _ => false,
        })
        .collect();
    assert!(anomalies.is_empty(), "{label}: {anomalies:?}\n{}", out.log);
}

/// The captures of one mechanism; every IKEv1 re-establishment must be consistent.
fn captured(
    label: &str,
    out: &Outcome,
    scheme: &str,
) -> Vec<rsh_proto_ike::event::CredentialEvent> {
    let found: Vec<_> = credentials(&out.events)
        .into_iter()
        .filter(|c| {
            matches!(&c.credential.secret,
                CapturedSecret::ChallengeResponse { scheme: s, .. } if s == scheme)
        })
        .collect();
    assert!(!found.is_empty(), "{label}: no {scheme}\n{}", out.show());
    found
}

struct PskCase {
    mode: Mode,
    proposals: &'static str,
    identity: &'static str,
    key: &'static str,
    /// The key the responder holds for that identity.
    persona_key: &'static str,
}

const fn psk_case(mode: Mode, proposals: &'static str) -> PskCase {
    let (identity, key) = match mode {
        Mode::V2 => (IDENTITY, PERSONA_KEY),
        Mode::V1Aggressive => (AM_IDENTITY, AM_KEY),
        Mode::V1Main => (MM_IDENTITY, MM_KEY),
    };
    PskCase {
        mode,
        proposals,
        identity,
        key,
        persona_key: key,
    }
}

/// Negotiates with a pre-shared key and checks what each side concluded.
async fn psk_exchange(net: &Net, persona: IkePersona, case: &PskCase, charon: &str) {
    let label = format!("{:?} {} / key {}", case.mode, case.proposals, case.key);
    let conf = Conf::psk(case.mode, case.proposals, case.identity, case.key);
    let mut init = Initiation::new(persona, conf.render());
    init.charon = charon.to_owned();
    let Some(out) = run(net, init).await else {
        return;
    };
    show(&label, &out);
    assert_refused(&label, case.mode, &out);
    let expect_match = case.key == case.persona_key;
    let check = |scheme: &str| {
        let found = captured(&label, &out, scheme);
        if case.mode == Mode::V2 {
            assert_eq!(found.len(), 1, "{label}: {scheme}");
        }
        for c in &found {
            assert_eq!(
                c.credential.username.as_deref(),
                Some(case.identity),
                "{label}"
            );
        }
        found
    };
    match case.mode {
        Mode::V2 => {
            let c = &check("ikev2-psk")[0];
            assert_eq!(c.matches_persona_key, Some(expect_match), "{label}");
            let line = crackable(c);
            assert_eq!(
                ikev2::check_psk_line(&line, case.key.as_bytes()),
                Some(true),
                "{label}"
            );
            assert_eq!(
                ikev2::check_psk_line(&line, b"some other key"),
                Some(false),
                "{label}"
            );
        }
        Mode::V1Aggressive => {
            // strongSwan verified HASH_R and established phase 1 (it then sent HASH_I).
            assert!(out.log.contains("established"), "{label}\n{}", out.show());
            let hash = if case.proposals.contains("sha256") {
                HashAlg::Sha256
            } else {
                HashAlg::Sha1
            };
            for c in check("ike-aggressive-psk") {
                let line = crackable(&c);
                assert_eq!(
                    ikev1::check_psk_crack_line(&line, hash, case.persona_key.as_bytes()),
                    Some(true),
                    "{label}"
                );
                assert_eq!(
                    ikev1::check_psk_crack_line(&line, hash, b"some other key"),
                    Some(false),
                    "{label}"
                );
            }
            for c in check("ike-aggressive-psk-initiator") {
                assert_eq!(c.matches_persona_key, Some(true), "{label}");
            }
        }
        Mode::V1Main => {
            for c in check("ike-main-psk") {
                assert_eq!(c.matches_persona_key, Some(true), "{label}");
            }
        }
    }
    assert_no_anomaly(&label, case.mode, &out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_psk_initiators_against_persona_a() {
    let Some(net) = Net::new().await else { return };
    let mut cases = vec![
        // Persona A, first proposal: AES-CBC-256, HMAC-SHA2-256-128, PRF-SHA2-256, ECP-256.
        psk_case(Mode::V2, "aes256-sha256-ecp256"),
        // Persona A, second proposal: AES-GCM-16-256, PRF-SHA2-256, Curve25519.
        psk_case(Mode::V2, "aes256gcm16-prfsha256-x25519"),
        // Persona A, first proposal with its second choices: AES-CBC-128, SHA1, MODP-2048.
        psk_case(Mode::V2, "aes128-sha1-modp2048"),
        psk_case(Mode::V1Aggressive, "aes256-sha256-modp2048"),
        psk_case(Mode::V1Main, "aes128-sha1-modp2048"),
        psk_case(Mode::V1Main, "3des-sha1-modp1024"),
    ];
    // A wrong key: still decrypted and captured, flagged as not matching.
    let mut wrong = psk_case(Mode::V2, "aes256-sha256-ecp256");
    wrong.key = "not-the-persona-key";
    cases.push(wrong);
    for case in &cases {
        psk_exchange(&net, base(), case, "").await;
    }
}

/// Persona A accepting every algorithm the crate computes.
fn every_algorithm() -> IkePersona {
    let mut p = base();
    let v1 = p.ikev1.as_mut().unwrap();
    for t in &mut v1.transforms {
        t.hash = vec![1, 2, 4, 5, 6];
        t.group = vec![1, 2, 5, 14, 15, 16, 17, 19, 20, 21, 28, 29];
    }
    v1.transforms[0].encryption = [(7, 128), (7, 192), (7, 256)]
        .into_iter()
        .map(|(id, k)| rsh_proto_ike::persona::V1Cipher {
            id,
            key_length: Some(k),
        })
        .collect();
    let v2 = p.ikev2.as_mut().unwrap();
    let cipher = |id, key_length| V2Cipher { id, key_length };
    let groups = vec![1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 28, 29, 31];
    let prf = vec![1, 2, 4, 5, 6, 7, 8];
    v2.proposals = vec![
        V2ProposalPolicy {
            encr: vec![
                cipher(3, None),
                cipher(12, Some(128)),
                cipher(12, Some(192)),
                cipher(12, Some(256)),
                cipher(13, Some(128)),
                cipher(13, Some(192)),
                cipher(13, Some(256)),
            ],
            prf: prf.clone(),
            integ: vec![1, 2, 5, 8, 12, 13, 14],
            dh: groups.clone(),
        },
        V2ProposalPolicy {
            encr: vec![
                cipher(20, Some(128)),
                cipher(20, Some(192)),
                cipher(20, Some(256)),
                cipher(28, None),
            ],
            prf,
            integ: vec![],
            dh: groups,
        },
    ];
    p.validate().expect("every algorithm is computable");
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_algorithm_suites() {
    let Some(net) = Net::new().await else { return };
    // MODP-6144 and 8192 take seconds in an unoptimised build.
    let slow = "retransmit_timeout = 20.0";
    let v2 = [
        "aes256ctr-sha384-ecp384",
        "aes128ctr-aesxcbc-prfaesxcbc-modp3072",
        "aes192-aescmac-prfaescmac-ecp521",
        "aes192ctr-md5-modp768",
        "chacha20poly1305-prfsha512-ecp256bp",
        "aes256gcm16-prfsha384-ecp384bp",
        "aes192gcm16-prfsha256-ecp256",
        "3des-sha384-modp4096",
        "aes128-sha512-modp1536",
        "aes256-sha256-modp6144",
        "aes256-sha512-modp8192",
    ];
    for proposals in v2 {
        psk_exchange(
            &net,
            every_algorithm(),
            &psk_case(Mode::V2, proposals),
            slow,
        )
        .await;
    }
    let v1 = [
        "aes192-sha384-modp3072",
        "aes256-sha512-ecp256",
        "aes128-md5-modp1536",
        "aes128-sha256-ecp384",
        "3des-md5-modp1024",
        "aes256-sha384-ecp521",
        "aes128-sha1-ecp256bp",
        "aes256-sha256-modp4096",
    ];
    for proposals in v1 {
        psk_exchange(
            &net,
            every_algorithm(),
            &psk_case(Mode::V1Main, proposals),
            slow,
        )
        .await;
    }
}

fn signature_config(anchor: &str) -> SignatureAuth {
    SignatureAuth {
        trust_anchors: vec![anchor.to_owned()],
        check_validity: true,
        max_chain: 4,
        on_valid: SignatureAnswer::Policy,
        on_untrusted: SignatureAnswer::Policy,
        on_invalid: SignatureAnswer::Reject,
        on_unverifiable: SignatureAnswer::Reject,
    }
}

/// Files of a certificate identity: the leaf, its key, the authority and, for the chain case,
/// the intermediate.
fn identity_files(pki: &BTreeMap<String, String>, leaf: &str) -> Vec<(String, String)> {
    let key_dir = match leaf {
        "rsa" => "rsa",
        _ => "ecdsa",
    };
    let issuer = match leaf {
        "chain" => "int",
        "rogue" => "rogueca",
        _ => "ca",
    };
    let mut files = vec![
        (
            "x509/leaf.crt".to_owned(),
            pki[&format!("{leaf}.crt")].clone(),
        ),
        (
            format!("{key_dir}/leaf.key"),
            pki[&format!("{leaf}.key")].clone(),
        ),
        (
            format!("x509ca/{issuer}.crt"),
            pki[&format!("{issuer}.crt")].clone(),
        ),
    ];
    if leaf == "chain" {
        files.push(("x509ca/ca.crt".to_owned(), pki["ca.crt"].clone()));
    }
    files
}

struct SignatureCase {
    leaf: &'static str,
    /// Persona announces SIGNATURE_HASH_ALGORITHMS, so strongSwan uses method 14.
    rfc7427: bool,
    charon: &'static str,
    method: u64,
    algorithm: &'static str,
    verdict: SignatureVerdict,
    /// Certificates the responder examines.
    chain: usize,
    /// The hash of the proposal (`sha256` unless the case says otherwise).
    hash: &'static str,
}

fn signature_case(leaf: &'static str, method: u64, algorithm: &'static str) -> SignatureCase {
    SignatureCase {
        leaf,
        rfc7427: false,
        charon: "",
        method,
        algorithm,
        verdict: SignatureVerdict::Valid,
        chain: 1,
        hash: "sha256",
    }
}

async fn signature_exchange(
    net: &Net,
    pki: &BTreeMap<String, String>,
    version: u8,
    case: &SignatureCase,
) {
    let mode = if version == 2 { Mode::V2 } else { Mode::V1Main };
    let label = format!(
        "v{version} {} method {} {:?}",
        case.leaf, case.method, case.verdict
    );
    let mut p = base();
    let config = signature_config(&pki["ca.crt"]);
    if version == 2 {
        let v2 = p.ikev2.as_mut().unwrap();
        v2.auth.signature = Some(config);
        if case.rfc7427 {
            // SHA2-256, SHA2-384, SHA2-512.
            v2.sa_init_response.payloads.push(V2Element {
                payload: V2Payload::Notify {
                    protocol_id: 0,
                    notify_type: 16431,
                    spi: vec![],
                    data: NotifyData::Hex(vec![0, 2, 0, 3, 0, 4]),
                },
                when: None,
            });
        }
    } else {
        let v1 = p.ikev1.as_mut().unwrap();
        v1.main_mode_signature = Some(config);
        // Aggressive mode would need the responder's own signature.
        v1.aggressive_mode = false;
        for t in &mut v1.transforms {
            t.auth_method = vec![3, 9, 10, 11];
        }
    }
    let group = if version == 2 { "ecp256" } else { "modp2048" };
    let conf = Conf::pubkey(version, &format!("aes256-{}-{group}", case.hash));
    let mut init = Initiation::new(p, conf.render());
    init.charon = case.charon.to_owned();
    init.files = identity_files(pki, case.leaf);
    let Some(out) = run(net, init).await else {
        return;
    };
    show(&label, &out);
    assert_refused(&label, mode, &out);
    let scheme = if version == 2 {
        format!("ikev2-auth-method-{}", case.method)
    } else {
        format!("ike-main-sig-{}", case.method)
    };
    for c in captured(&label, &out, &scheme) {
        let check = c
            .signature
            .as_ref()
            .unwrap_or_else(|| panic!("{label}: not verified\n{}", out.show()));
        assert_eq!(check.method, case.method, "{label}");
        assert_eq!(check.verdict, case.verdict, "{label}: {:?}", check.detail);
        assert!(
            check.algorithm.starts_with(case.algorithm),
            "{label}: {}",
            check.algorithm
        );
        assert_eq!(check.chain.len(), case.chain, "{label}: {:?}", check.chain);
        assert!(
            check.chain[0]
                .subject
                .contains(&format!("CN={}", case.leaf)),
            "{label}: {:?}",
            check.chain
        );
        let expected = match case.verdict {
            SignatureVerdict::Valid => Some(true),
            _ => Some(false),
        };
        assert_eq!(c.matches_persona_key, expected, "{label}");
        // The raw certificates of the attempt are kept, the leaf first.
        assert_eq!(
            c.certificates.first().map(|h| h.0.clone()),
            Some(swan::der(&pki[&format!("{}.crt", case.leaf)])),
            "{label}"
        );
    }
    assert_no_anomaly(&label, mode, &out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_ikev2_signature_authentication() {
    let Some(net) = Net::new().await else { return };
    let pki = pki().await;
    let mut cases = vec![
        // Without SIGNATURE_HASH_ALGORITHMS: the methods of RFC 7296 and RFC 4754.
        signature_case("rsa", 1, "rsa-pkcs1-"),
        signature_case("ec256", 9, "ecdsa-p256-sha256"),
        signature_case("ec384", 10, "ecdsa-p384-sha384"),
        signature_case("ec521", 11, "ecdsa-p521-sha512"),
    ];
    for leaf in ["rsa", "ec256", "ec384", "ec521"] {
        let mut c = signature_case(
            leaf,
            14,
            if leaf == "rsa" {
                "rsa-pkcs1-sha"
            } else {
                "ecdsa-"
            },
        );
        c.rfc7427 = true;
        cases.push(c);
    }
    let mut pss = signature_case("rsa", 14, "rsa-pss-sha");
    pss.rfc7427 = true;
    pss.charon = "rsa_pss = yes";
    cases.push(pss);
    let mut chain = signature_case("chain", 9, "ecdsa-p256-sha256");
    chain.chain = 2;
    cases.push(chain);
    let mut rogue = signature_case("rogue", 9, "ecdsa-p256-sha256");
    rogue.verdict = SignatureVerdict::Untrusted;
    cases.push(rogue);
    let mut expired = signature_case("expired", 9, "ecdsa-p256-sha256");
    expired.verdict = SignatureVerdict::Expired;
    cases.push(expired);
    for case in &cases {
        signature_exchange(&net, pki, 2, case).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_ikev1_signature_authentication() {
    let Some(net) = Net::new().await else { return };
    let pki = pki().await;
    let mut cases = vec![
        signature_case("rsa", 3, "rsa-pkcs1-raw"),
        // The proposal's PRF is SHA-256 throughout: HASH_I of methods 10 and 11 uses the
        // curve's hash all the same.
        signature_case("ec256", 9, "ecdsa-p256-sha256"),
        signature_case("ec384", 10, "ecdsa-p384-sha384"),
        signature_case("ec521", 11, "ecdsa-p521-sha512"),
    ];
    let mut chain = signature_case("chain", 9, "ecdsa-p256-sha256");
    chain.chain = 2;
    cases.push(chain);
    let mut rogue = signature_case("rogue", 9, "ecdsa-p256-sha256");
    rogue.verdict = SignatureVerdict::Untrusted;
    cases.push(rogue);
    let mut sha1 = signature_case("ec256", 9, "ecdsa-p256-sha256");
    sha1.hash = "sha1";
    cases.push(sha1);
    for case in &cases {
        signature_exchange(&net, pki, 1, case).await;
    }
}

/// Accepts exactly one XAUTH password, and every phase-1 proof.
struct XauthPolicy {
    password: &'static str,
}

impl AuthPolicy for XauthPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = match &credential.secret {
            CapturedSecret::Plaintext { password } => password == self.password,
            _ => true,
        };
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "honey".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_xauth_and_mode_config() {
    let Some(net) = Net::new().await else { return };
    // (password, XAUTH accepted, the farm rejects phase 1 but the persona goes on)
    for (password, accepted, harvest) in [
        ("s3cret-pass", true, false),
        ("wrong-pass", false, false),
        ("s3cret-pass", false, true),
    ] {
        let label = format!("xauth {password} harvest {harvest}");
        let conf = Conf {
            version: 1,
            proposals: "aes256-sha256-modp2048".into(),
            options: "    vips = 0.0.0.0".into(),
            local: format!(
                "      auth = psk\n      id = {MM_IDENTITY}\n    }}\n    local-xauth {{\n      auth = xauth\n      xauth_id = bob"
            ),
            remote: "      auth = psk\n      id = %any".into(),
            secrets: format!(
                "  ike-rsh {{\n    id = {MM_IDENTITY}\n    secret = \"{MM_KEY}\"\n  }}\n  xauth-bob {{\n    id = bob\n    secret = \"{password}\"\n  }}"
            ),
        };
        let mut persona = xauth_persona(MM_KEY);
        persona
            .ikev1
            .as_mut()
            .unwrap()
            .xauth
            .as_mut()
            .unwrap()
            .after_rejected_phase_1 = harvest;
        let mut init = Initiation::new(persona, conf.render());
        init.auth = if harvest {
            // Rejects the group key and the user alike.
            Arc::new(rsh_base::RejectAll)
        } else {
            Arc::new(XauthPolicy {
                password: "s3cret-pass",
            })
        };
        let Some(out) = run(&net, init).await else {
            return;
        };
        show(&label, &out);
        assert_no_complaint(&label, &out);
        let xauth: Vec<_> = credentials(&out.events)
            .into_iter()
            .filter(|c| c.credential.mechanism == "ike-xauth")
            .collect();
        assert!(!xauth.is_empty(), "{label}\n{}", out.show());
        for c in &xauth {
            assert_eq!(c.credential.username.as_deref(), Some("bob"), "{label}");
            assert_eq!(
                c.credential.secret,
                CapturedSecret::Plaintext {
                    password: password.into()
                },
                "{label}"
            );
        }
        let configs: Vec<_> = out
            .events
            .iter()
            .filter_map(|e| match e {
                IkeEvent::ConfigRequest(c) => Some(c),
                _ => None,
            })
            .collect();
        if accepted {
            assert!(
                out.log
                    .contains("XAuth authentication of 'bob' (myself) successful"),
                "{label}\n{}",
                out.show()
            );
            // The mode-config request asks for an address, and ours is installed.
            assert!(!configs.is_empty(), "{label}\n{}", out.show());
            assert!(
                configs[0]
                    .request
                    .attributes
                    .iter()
                    .any(|a| a.attr_type == 1),
                "{label}: {configs:?}"
            );
            assert!(
                out.log.contains("installing new virtual IP 10.99.0.7"),
                "{label}\n{}",
                out.show()
            );
        } else {
            assert!(
                out.log
                    .contains("XAuth authentication of 'bob' (myself) failed"),
                "{label}\n{}",
                out.show()
            );
            assert!(configs.is_empty(), "{label}: {configs:?}");
        }
        assert_no_anomaly(&label, Mode::V1Main, &out);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_main_mode_key_by_identity() {
    let Some(net) = Net::new().await else { return };
    let mut p = base();
    let v1 = p.ikev1.as_mut().unwrap();
    v1.main_mode_psk = MainModePsk::ByIdentity { max_keys: 8 };
    v1.psk.default = Some(SecretValue::Text("some-other-default".into()));
    v1.psk.per_identity.push(PskEntry {
        identity: MM_IDENTITY.into(),
        psk: SecretValue::Text("the-key-of-this-identity".into()),
        id_type: None,
        suffix: false,
        ignore_case: false,
    });
    let mut case = psk_case(Mode::V1Main, "aes128-sha1-modp2048");
    case.key = "the-key-of-this-identity";
    case.persona_key = "the-key-of-this-identity";
    psk_exchange(&net, p, &case, "").await;
}

const FRAGMENTATION_VID: [u8; 16] = [
    0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85, 0x25, 0xe7, 0xde, 0x7f, 0x00, 0xd6, 0xc2, 0xd3,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_ikev1_fragmentation() {
    let Some(net) = Net::new().await else { return };
    let pki = pki().await;
    let mut p = base();
    let v1 = p.ikev1.as_mut().unwrap();
    v1.fragmentation = Some(V1Fragmentation {
        client_vendor_ids: vec![rsh_proto_ike::event::HexBytes(FRAGMENTATION_VID.to_vec())],
        max_fragments: 32,
        // MM4 (DH value and nonce) is longer than this: we fragment it too.
        fragment_responses_over: Some(200),
        payload_header_byte: 0,
        first_fragment_id: None,
    });
    v1.main_mode_signature = Some(signature_config(&pki["ca.crt"]));
    v1.aggressive_mode = false;
    for t in &mut v1.transforms {
        t.auth_method = vec![3];
        // MODP-3072: a key exchange message long enough to be split.
        t.group.push(15);
    }
    // strongSwan fragments to a peer that announces support, Microsoft's flags included.
    let mut vid = FRAGMENTATION_VID.to_vec();
    vid.extend([0x80, 0, 0, 0]);
    v1.main_sa_response.payloads.push(V1Element {
        payload: V1Payload::VendorId(vid),
        when: None,
    });
    let conf = Conf::pubkey(1, "aes256-sha256-modp3072");
    let mut init = Initiation::new(p, conf.render());
    init.charon = "fragment_size = 256".into();
    init.files = identity_files(pki, "rsa");
    let Some(out) = run(&net, init).await else {
        return;
    };
    let label = "v1 fragmentation";
    show(label, &out);
    assert_refused(label, Mode::V1Main, &out);
    // Both directions really were fragmented.
    assert!(
        out.log.contains("sending IKE fragment") || out.log.contains("splitting IKE message"),
        "{}",
        out.show()
    );
    assert!(
        out.log.contains("received fragment") || out.log.contains("reassembled fragmented"),
        "{}",
        out.show()
    );
    for c in captured(label, &out, "ike-main-sig-3") {
        assert_eq!(
            c.signature.as_ref().unwrap().verdict,
            SignatureVerdict::Valid
        );
    }
    assert_no_anomaly(label, Mode::V1Main, &out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_ikev2_fragmentation_and_certificates() {
    let Some(net) = Net::new().await else { return };
    let pki = pki().await;
    let mut p = base();
    let v2 = p.ikev2.as_mut().unwrap();
    v2.fragmentation.fragment_responses_over = Some(256);
    v2.auth.signature = Some(signature_config(&pki["ca.crt"]));
    // A responder certificate makes the refusal long enough to need fragments.
    v2.auth.on_reject.payloads.insert(
        0,
        V2Element {
            payload: V2Payload::Certificate {
                encoding: 4,
                data: swan::der(&pki["rsa.crt"]),
            },
            when: None,
        },
    );
    let conf = Conf::pubkey(2, "aes256-sha256-ecp256");
    let mut init = Initiation::new(p, conf.render());
    init.charon = "fragment_size = 400".into();
    init.files = identity_files(pki, "rsa");
    let Some(out) = run(&net, init).await else {
        return;
    };
    let label = "v2 fragmentation";
    show(label, &out);
    assert!(
        out.log.contains("received FRAGMENTATION_SUPPORTED") || out.log.contains("FRAG_SUP"),
        "{}",
        out.show()
    );
    // strongSwan split its IKE_AUTH and reassembled ours.
    assert!(out.log.contains("splitting IKE message"), "{}", out.show());
    assert!(out.log.contains("received fragment #"), "{}", out.show());
    assert!(out.log.contains("reassembled fragmented"), "{}", out.show());
    assert_refused(label, Mode::V2, &out);
    for c in captured(label, &out, "ikev2-auth-method-1") {
        assert_eq!(
            c.signature.as_ref().unwrap().verdict,
            SignatureVerdict::Valid
        );
    }
    assert_no_anomaly(label, Mode::V2, &out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_answers_the_cookie_and_eap() {
    let Some(net) = Net::new().await else { return };
    // Cookies: IKE_SA_INIT is answered with a cookie, strongSwan repeats it.
    let mut p = base();
    p.ikev2.as_mut().unwrap().cookies.demand = CookieDemand::Always;
    let case = psk_case(Mode::V2, "aes256-sha256-ecp256");
    let conf = Conf::psk(Mode::V2, case.proposals, case.identity, case.key);
    let Some(out) = run(&net, Initiation::new(p, conf.render())).await else {
        return;
    };
    show("cookie", &out);
    assert!(
        out.log
            .contains("parsed IKE_SA_INIT response 0 [ N(COOKIE) ]"),
        "{}",
        out.show()
    );
    assert_refused("cookie", Mode::V2, &out);
    captured("cookie", &out, "ikev2-psk");
    assert_no_anomaly("cookie", Mode::V2, &out);

    // EAP: the responder authenticates itself with the pre-shared key and asks for the
    // identity; strongSwan verifies our AUTH before it answers.
    let conf = Conf {
        version: 2,
        proposals: "aes256-sha256-ecp256".into(),
        options: String::new(),
        local: format!("      auth = eap-mschapv2\n      id = {IDENTITY}\n      eap_id = carol"),
        remote: "      auth = psk\n      id = vpn-a.example.test".into(),
        secrets: format!(
            "  ike-rsh {{\n    id-1 = vpn-a.example.test\n    id-2 = {IDENTITY}\n    secret = \"{PERSONA_KEY}\"\n  }}\n  eap-carol {{\n    id = carol\n    secret = \"eap-pass\"\n  }}"
        ),
    };
    let Some(out) = run(&net, Initiation::new(base(), conf.render())).await else {
        return;
    };
    show("eap", &out);
    assert!(
        out.log
            .contains("authentication of 'vpn-a.example.test' with pre-shared key successful"),
        "{}",
        out.show()
    );
    assert!(
        out.log.contains("server requested EAP_IDENTITY"),
        "{}",
        out.show()
    );
    assert_refused("eap", Mode::V2, &out);
    let identities: Vec<_> = credentials(&out.events)
        .into_iter()
        .filter(|c| {
            c.credential.mechanism.starts_with("ike-eap")
                || c.credential.username.as_deref() == Some("carol")
        })
        .collect();
    assert!(!identities.is_empty(), "{}", out.show());
    assert_no_anomaly("eap", Mode::V2, &out);
}

/// NAT-T on the port the initiator floats to (4500: the non-ESP marker is used both ways).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_nat_traversal_port() {
    let Some(net) = Net::new().await else { return };
    for mode in [Mode::V2, Mode::V1Main, Mode::V1Aggressive] {
        let case = psk_case(mode, "aes256-sha256-modp2048");
        let label = format!("port 4500 {mode:?}");
        let mut conf = Conf::psk(mode, case.proposals, case.identity, case.key);
        // From port 4500 too: the initiator then puts the non-ESP marker on every message.
        conf.options.push_str("\n    local_port = 4500");
        let mut init = Initiation::new(base(), conf.render());
        init.to_port_4500 = true;
        let Some(out) = run(&net, init).await else {
            return;
        };
        show(&label, &out);
        assert!(out.log.contains("[4500]"), "{label}\n{}", out.show());
        assert_refused(&label, mode, &out);
        assert!(!credentials(&out.events).is_empty(), "{label}");
        assert_no_anomaly(&label, mode, &out);
    }
}

/// The NAT-T drafts: strongSwan speaks draft-02 (NAT-D payload 130) when the responder
/// announces only that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_ikev1_nat_t_draft() {
    use rsh_proto_ike::persona::V1NatTVariant;
    let Some(net) = Net::new().await else { return };
    // MD5("draft-ietf-ipsec-nat-t-ike-02\n"), the identifier of that draft.
    let draft02 = hex::decode("90cb80913ebb696e086381b5ec427b1f").unwrap();
    let mut p = base();
    p.nat_traversal.v1_variants = vec![V1NatTVariant {
        client_vendor_id: draft02.clone(),
        natd_payload_type: 130,
        response_vendor_id: draft02,
    }];
    let case = psk_case(Mode::V1Main, "aes256-sha256-modp2048");
    let conf = Conf::psk(Mode::V1Main, case.proposals, case.identity, case.key);
    let Some(out) = run(&net, Initiation::new(p, conf.render())).await else {
        return;
    };
    show("draft-02", &out);
    assert_refused("draft-02", Mode::V1Main, &out);
    assert!(!credentials(&out.events).is_empty());
    assert_no_anomaly("draft-02", Mode::V1Main, &out);
}
