//! `Scanner::check_credential` on challenge-response captures and public keys.

mod common;

use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use hmac::{Hmac, KeyInit, Mac};
use md4::Md4;
use md5::Md5;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_honeytoken::{
    ActiveSet, Discriminator, ExactValue, KindClass, NotTried, PlacementId, RegistryRecord,
    Scanner, TokenTrip, Transformation,
};
use serde::Deserialize;
use sha1::Sha1;
use sha2::Digest;

/// One exchange of `fixtures/vectors.json`, written by client libraries
/// (`fixtures/make_vectors.py`).
#[derive(Deserialize)]
struct Exchange {
    scheme: String,
    username: Option<String>,
    domain: Option<String>,
    password: String,
    challenge: String,
    response: String,
    /// Kerberos: a string-to-key iteration count that is not the default.
    #[serde(default)]
    iterations: Option<u32>,
}

#[derive(Deserialize)]
struct Vectors {
    challenges: Vec<Exchange>,
}

fn exchanges() -> Vec<Exchange> {
    [
        include_str!("fixtures/vectors.json"),
        include_str!("fixtures/vectors-extra.json"),
    ]
    .iter()
    .flat_map(|text| serde_json::from_str::<Vectors>(text).unwrap().challenges)
    .collect()
}

fn credential(x: &Exchange) -> CapturedCredential {
    CapturedCredential {
        mechanism: x.scheme.clone(),
        username: x.username.clone(),
        domain: x.domain.clone(),
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: x.scheme.clone(),
            challenge: hex::decode(&x.challenge).unwrap(),
            response: hex::decode(&x.response).unwrap(),
            crackable: None,
        },
    }
}

/// A registry record of a minted password, with its planted strings replaced.
fn record(id: &str, strings: &[(&str, &str)]) -> RegistryRecord {
    static TEMPLATE: OnceLock<RegistryRecord> = OnceLock::new();
    let mut r = TEMPLATE
        .get_or_init(|| {
            let e = env(5);
            let m = minter(e.as_ref());
            let p = m.new_placement(PlacementId(9), e.as_ref()).unwrap();
            m.mint("pw-human", &p, &Discriminator::None, e.as_ref())
                .unwrap()
                .record()
        })
        .clone();
    r.token_id = id.to_owned();
    r.exact_values = strings
        .iter()
        .map(|(role, value)| ExactValue {
            role: Some((*role).to_owned()),
            value: (*value).to_owned(),
            case_insensitive: false,
        })
        .collect();
    r
}

fn scanner(records: Vec<RegistryRecord>) -> Scanner {
    Scanner::from_active_set(ActiveSet::new(records).unwrap(), env(6))
}

fn proven(trips: &[TokenTrip]) -> Vec<Option<&str>> {
    trips
        .iter()
        .filter(|t| t.transformations == [Transformation::ChallengeResponse])
        .map(|t| t.token_id.as_deref())
        .collect()
}

#[test]
fn every_reference_exchange_names_the_honey_password_that_made_it() {
    let others = || {
        (0..3).map(|i| {
            record(
                &format!("other-{i}"),
                &[("password", &format!("Not-This-{i}!"))],
            )
        })
    };
    for x in exchanges() {
        let mut records: Vec<_> = others().collect();
        records.push(record("planted", &[("password", &x.password)]));
        let extra: Vec<u32> = x.iterations.into_iter().collect();
        let trips = scanner(records)
            .with_kerberos_iterations(extra)
            .check_credential(&credential(&x));
        assert_eq!(
            proven(&trips),
            [Some("planted")],
            "{} {:?}",
            x.scheme,
            x.password
        );
        assert_eq!(trips[0].field.as_deref(), Some("response"));
        if x.password.len() >= 8 {
            assert!(!trips[0].context.contains(&x.password));
        }
        let trips = scanner(others().collect())
            .with_kerberos_iterations(x.iterations.into_iter().collect())
            .check_credential(&credential(&x));
        assert!(proven(&trips).is_empty(), "{}", x.scheme);
    }
}

#[test]
fn costly_schemes_are_bounded_and_the_named_user_goes_first() {
    let all = exchanges();
    let slow = all.iter().find(|x| x.scheme == "scram-sha-256").unwrap();
    let cheap = all
        .iter()
        .find(|x| x.scheme == "cram-md5" && x.password != slow.password)
        .unwrap();
    let user = slow.username.as_deref().unwrap();
    let mut records: Vec<_> = (0..40)
        .map(|i| {
            record(
                &format!("other-{i:02}"),
                &[("password", &format!("No-{i}!"))],
            )
        })
        .collect();
    records.push(record("zz-slow", &[("password", &slow.password)]));
    records.push(record("zz-cheap", &[("password", &cheap.password)]));
    // Two candidates' worth of derivation: the slow exchange is out of reach, the cheap one
    // is not.
    let bounded = scanner(records.clone()).with_derivation_budget(8192);
    assert!(proven(&bounded.check_credential(&credential(slow))).is_empty());
    assert_eq!(
        proven(&bounded.check_credential(&credential(cheap))),
        [Some("zz-cheap")]
    );
    // A record holding the offered user name is tried before the other forty: its user name
    // and its password are the two candidates.
    records.push(record(
        "zz-named",
        &[("username", user), ("password", &slow.password)],
    ));
    let bounded = scanner(records).with_challenge_budget(2);
    assert_eq!(
        proven(&bounded.check_credential(&credential(slow))),
        [Some("zz-named")]
    );
}

#[test]
fn a_password_is_resealed_from_the_honey_user_name_beside_it() {
    let e = env(7);
    let m = minter(e.as_ref());
    let p = m.new_placement(PlacementId(11), e.as_ref()).unwrap();
    let pair = m
        .mint("cloud-pair", &p, &Discriminator::None, e.as_ref())
        .unwrap();
    let challenge = b"<1.2@decoy.example>";
    let secret = pair.part("secret_access_key").unwrap();
    let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(challenge);
    let cred = CapturedCredential {
        mechanism: "cram-md5".into(),
        username: Some(pair.part("access_key_id").unwrap().to_owned()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: "cram-md5".into(),
            challenge: challenge.to_vec(),
            response: hex::encode(mac.finalize().into_bytes()).into_bytes(),
            crackable: None,
        },
    };
    // Keys only: no registry at all.
    let trips = m.scanner(e).check_credential(&cred);
    assert!(
        trips.iter().any(|t| t.role == "secret_access_key"
            && t.transformations == [Transformation::ChallengeResponse]),
        "{trips:?}"
    );
}

#[test]
fn malformed_exchanges_of_every_scheme_prove_nothing() {
    let all = exchanges();
    let mut seen = std::collections::BTreeSet::new();
    for x in all.iter().filter(|x| seen.insert(x.scheme.clone())) {
        let s = scanner(vec![record("planted", &[("password", &x.password)])]);
        for (challenge, response) in [
            (Vec::new(), Vec::new()),
            (vec![b':'; 200], vec![b'='; 40]),
            (b"r=a,s=!!,i=4096".to_vec(), b"c=x,p=".to_vec()),
            (b"r=a,s=AAAA,i=99999999999".to_vec(), vec![0; 32]),
            (vec![0xff; 70_000], vec![0; 32]),
            (vec![0; 8], vec![0xff; 70_000]),
        ] {
            let mut cred = credential(x);
            cred.secret = CapturedSecret::ChallengeResponse {
                scheme: x.scheme.clone(),
                challenge,
                response,
                crackable: None,
            };
            assert!(
                proven(&s.check_credential(&cred)).is_empty(),
                "{}",
                x.scheme
            );
        }
    }
}

// Exchanges computed here, for the parameters no client library sends on request.

fn hmac_of<D: Digest + hmac::EagerHash>(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<D> as KeyInit>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn exchange(
    scheme: &str,
    username: &str,
    domain: Option<&str>,
    challenge: Vec<u8>,
    response: Vec<u8>,
) -> CapturedCredential {
    CapturedCredential {
        mechanism: scheme.to_owned(),
        username: Some(username.to_owned()),
        domain: domain.map(str::to_owned),
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: scheme.to_owned(),
            challenge,
            response,
            crackable: None,
        },
    }
}

/// A `scram-sha-1` exchange whose client-first message ends with `extension`.
fn scram(password: &str, rounds: u32, extension: &str) -> CapturedCredential {
    let salt = b"illustrative-salt";
    let first = format!("n=alice,r=client{extension}");
    let server = format!("r=clientserver,s={},i={rounds}", STANDARD.encode(salt));
    let unproven = "c=biws,r=clientserver";
    let mut salted = [0u8; 20];
    pbkdf2::pbkdf2::<Hmac<Sha1>>(password.as_bytes(), salt, rounds, &mut salted).unwrap();
    let client_key = hmac_of::<Sha1>(&salted, b"Client Key");
    let signature = hmac_of::<Sha1>(
        &Sha1::digest(&client_key),
        format!("{first},{server},{unproven}").as_bytes(),
    );
    let proof: Vec<u8> = client_key
        .iter()
        .zip(signature)
        .map(|(a, b)| a ^ b)
        .collect();
    exchange(
        "scram-sha-1",
        "alice",
        None,
        format!("{first},{server}").into_bytes(),
        format!("{unproven},p={}", STANDARD.encode(proof)).into_bytes(),
    )
}

fn cram(password: &str) -> CapturedCredential {
    let challenge = b"<1.2@decoy.example>";
    let response = hex::encode(hmac_of::<Md5>(password.as_bytes(), challenge));
    exchange(
        "cram-md5",
        "alice",
        None,
        challenge.to_vec(),
        response.into_bytes(),
    )
}

const PLANTED: &str = "Planted-Pass-1!";

fn planted() -> Scanner {
    scanner(vec![record("planted", &[("password", PLANTED)])])
}

/// Whether the planted password was proven, and whether the report says something was left.
fn outcome(s: &Scanner, cred: &CapturedCredential) -> (bool, bool) {
    let report = s.check_credential_report(cred);
    (
        proven(&report.trips) == [Some("planted")],
        report.not_all_tried,
    )
}

#[test]
fn a_client_extension_does_not_hide_the_password() {
    // A client may name its extensions after the attributes of the server's message.
    for extension in ["", ",x=y", ",i=1", ",i=1000000", ",s=AAAA"] {
        let got = outcome(&planted(), &scram(PLANTED, 4096, extension));
        assert_eq!(got, (true, false), "{extension:?}");
    }
    // `r=` is what marks the server's message. A client that uses the name, alone or with a
    // whole message made up, can keep the password from being proven, but not from being
    // reported as not tried.
    for extension in [",r=other", ",r=other,s=AAAA,i=1"] {
        let got = outcome(&planted(), &scram(PLANTED, 4096, extension));
        assert_eq!(got, (false, true), "{extension:?}");
    }
}

#[test]
fn a_count_the_server_never_sent_is_not_computed() {
    let salt = b"illustrative-salt";
    let rounds = 200_000;
    let unproven = format!("c=biws,s={},i={rounds}", STANDARD.encode(salt));
    let mut salted = [0u8; 20];
    pbkdf2::pbkdf2::<Hmac<Sha1>>(PLANTED.as_bytes(), salt, rounds, &mut salted).unwrap();
    let client_key = hmac_of::<Sha1>(&salted, b"Client Key");
    let signature = hmac_of::<Sha1>(
        &Sha1::digest(&client_key),
        format!("n=alice,r=x,{unproven}").as_bytes(),
    );
    let proof: Vec<u8> = client_key
        .iter()
        .zip(signature)
        .map(|(a, b)| a ^ b)
        .collect();
    let cred = exchange(
        "scram-sha-1",
        "alice",
        None,
        b"n=alice,r=x".to_vec(),
        format!("{unproven},p={}", STANDARD.encode(proof)).into_bytes(),
    );
    // 200 000 rounds would be far over this budget: they must not be run under a cost of one.
    let s = planted().with_derivation_budget(8192);
    assert_eq!(outcome(&s, &cred), (false, true));
}

#[test]
fn the_report_says_when_not_everything_was_tried() {
    let right = cram(PLANTED);
    let wrong = cram("something-else");
    let s = planted();
    assert_eq!(outcome(&s, &right), (true, false));
    // Everything was tried and nothing matched: "no match".
    assert_eq!(outcome(&s, &wrong), (false, false));
    assert_eq!(s.check_credential(&right).len(), 1);
    // No candidate allowed.
    let none = planted().with_challenge_budget(0);
    assert_eq!(outcome(&none, &right), (false, true));
    // Exchanges that cannot be computed.
    let mut unknown = right.clone();
    let oversized = exchange("cram-md5", "alice", None, vec![b'a'; 70_000], vec![0; 32]);
    if let CapturedSecret::ChallengeResponse { scheme, .. } = &mut unknown.secret {
        *scheme = "illustrative-scheme".to_owned();
    }
    let body = exchange(
        "http-digest-md5",
        "alice",
        Some("realm"),
        b"realm:nonce:GET:/:auth-int:00000001:c".to_vec(),
        vec![b'0'; 32],
    );
    let garbled = exchange(
        "scram-sha-256",
        "alice",
        None,
        b"n=alice".to_vec(),
        vec![0; 32],
    );
    for cred in [unknown, oversized, body, garbled] {
        assert_eq!(outcome(&s, &cred), (false, true), "{cred:?}");
    }
}

#[test]
fn all_requests_share_one_budget_of_derivation_rounds() {
    let clock = env(6);
    let records = vec![record("planted", &[("password", PLANTED)])];
    let s = Scanner::from_active_set(ActiveSet::new(records).unwrap(), clock.clone())
        .with_shared_derivation_budget(8192, 4096);
    let twin = s.clone();
    let costly = scram(PLANTED, 4096, "");
    assert_eq!(outcome(&s, &costly), (true, false));
    assert_eq!(outcome(&twin, &costly), (true, false));
    // Spent, for this scanner and its clone; a scheme without derivation is still checked.
    assert_eq!(outcome(&s, &costly), (false, true));
    assert_eq!(outcome(&twin, &costly), (false, true));
    assert_eq!(outcome(&s, &cram(PLANTED)), (true, false));
    // Half a second refills half a candidate, the next half the rest.
    clock.advance(Duration::from_millis(500));
    assert_eq!(outcome(&s, &costly), (false, true));
    clock.advance(Duration::from_millis(500));
    assert_eq!(outcome(&s, &costly), (true, false));
    // No more than the burst is ever kept.
    clock.advance(Duration::from_secs(3600));
    for expected in [(true, false), (true, false), (false, true)] {
        assert_eq!(outcome(&s, &costly), expected);
    }
}

#[tokio::test]
async fn the_asynchronous_check_reports_the_same() {
    for cred in [
        cram(PLANTED),
        cram("something-else"),
        scram(PLANTED, 4096, ""),
    ] {
        let s = planted();
        let expected = s.check_credential_report(&cred);
        assert_eq!(s.check_credential_async(cred).await, expected);
    }
}

#[test]
fn an_expired_password_is_not_a_candidate() {
    for (expires_at, live) in [(START - 1, false), (START, false), (START + 1, true)] {
        let mut r = record("planted", &[("password", PLANTED)]);
        r.expires_at = Some(expires_at);
        let got = outcome(&scanner(vec![r]), &cram(PLANTED));
        assert_eq!(got, (live, false), "expires at {expires_at}");
    }
}

#[test]
fn scram_rounds_are_computed_up_to_a_million() {
    assert_eq!(
        outcome(&planted(), &scram(PLANTED, 1_000_000, "")),
        (true, false)
    );
    assert_eq!(
        outcome(&planted(), &scram(PLANTED, 1_000_001, "")),
        (false, true)
    );
}

#[test]
fn only_passwords_are_candidates() {
    // A record that is not a password, whose strings have other roles.
    let mut pair = record("planted", &[("access_key_id", PLANTED)]);
    pair.class = KindClass::CloudAccessKey;
    assert_eq!(
        outcome(&scanner(vec![pair.clone()]), &cram(PLANTED)),
        (false, false)
    );
    pair.exact_values[0].role = None;
    assert_eq!(
        outcome(&scanner(vec![pair.clone()]), &cram(PLANTED)),
        (false, false)
    );
    pair.exact_values[0].role = Some("password".to_owned());
    assert_eq!(outcome(&scanner(vec![pair]), &cram(PLANTED)), (true, false));
}

#[test]
fn a_user_name_with_sharp_s_is_upper_cased_either_way() {
    let password = PLANTED;
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let nt = Md4::digest(utf16(password));
    let challenge = [7u8; 8];
    let blob = b"\x01\x01illustrative-blob";
    // Windows keeps `ß`; a client with a full case mapping sends `SS`.
    for upper in ["STRAßE", "STRASSE"] {
        let owf = hmac_of::<Md5>(&nt, &utf16(&format!("{upper}Domain")));
        let mut response = hmac_of::<Md5>(&owf, &[&challenge[..], blob].concat());
        response.extend_from_slice(blob);
        let cred = exchange(
            "ntlmv2",
            "straße",
            Some("Domain"),
            challenge.to_vec(),
            response,
        );
        assert_eq!(outcome(&planted(), &cred), (true, false), "{upper}");
    }
}

/// An HTTP Digest (MD5, `qop=auth`) exchange of the planted password.
fn digest(nonce: &str) -> CapturedCredential {
    let md5 = |s: String| hex::encode(Md5::digest(s.as_bytes()));
    let a1 = md5(format!("alice:realm:{PLANTED}"));
    let a2 = md5("GET:/a".to_owned());
    let response = md5(format!("{a1}:{nonce}:00000001:c0:auth:{a2}"));
    exchange(
        "http-digest-md5",
        "alice",
        Some("realm"),
        format!("realm:{nonce}:GET:/a:auth:00000001:c0").into_bytes(),
        response.into_bytes(),
    )
}

#[test]
fn a_nonce_full_of_colons_is_read_every_way_up_to_a_limit() {
    // `n` times `AB:` makes `n` ways of reading the capture, the true one the last (one way
    // when `n` is 0).
    let nonce = |n: usize| "AB:".repeat(n) + "end";
    for n in [0, 8, 9, 10, 64] {
        assert_eq!(
            outcome(&planted(), &digest(&nonce(n))),
            (true, false),
            "{n}"
        );
    }
    assert_eq!(outcome(&planted(), &digest(&nonce(65))), (false, true));
    // Ten ways cost ten rounds a candidate, out of the budget.
    for (rounds, expected) in [(10, (true, false)), (9, (false, true))] {
        let s = planted().with_derivation_budget(rounds);
        assert_eq!(outcome(&s, &digest(&nonce(10))), expected, "{rounds}");
    }
}

/// The reasons the report gives for an exchange.
fn reasons(s: &Scanner, cred: &CapturedCredential) -> Vec<NotTried> {
    let report = s.check_credential_report(cred);
    assert_eq!(report.not_all_tried, !report.not_tried.is_empty());
    report.not_tried
}

#[test]
fn the_report_says_why_something_was_not_tried() {
    let s = planted();
    assert_eq!(reasons(&s, &cram("something-else")), []);
    assert_eq!(
        reasons(&planted().with_challenge_budget(0), &cram(PLANTED)),
        [NotTried::Budget]
    );
    let plain = |scheme: &str, challenge: &[u8], response: Vec<u8>| {
        exchange(scheme, "alice", Some("realm"), challenge.to_vec(), response)
    };
    let cases = [
        (
            plain("illustrative-scheme", b"c", vec![0; 16]),
            NotTried::UnknownScheme,
        ),
        (
            plain("cram-md5", &vec![b'a'; 70_000], vec![0; 32]),
            NotTried::Oversized,
        ),
        (
            plain(
                "http-digest-md5",
                b"realm:nonce:GET:/:auth-int:00000001:c",
                vec![b'0'; 32],
            ),
            NotTried::DigestBodyNotCaptured,
        ),
        (
            plain("http-digest-md5", b"realm-only", vec![b'0'; 32]),
            NotTried::Capture,
        ),
        (
            plain("scram-sha-256", b"n=alice", vec![0; 32]),
            NotTried::ScramServerFirst,
        ),
        (scram_with_count("1000001"), NotTried::ScramIterations),
    ];
    for (cred, why) in cases {
        assert_eq!(reasons(&s, &cred), [why], "{cred:?}");
        assert!(s.check_credential(&cred).is_empty());
    }
    // A report written before the reasons existed still reads.
    let old: rsh_honeytoken::CredentialReport =
        serde_json::from_str(r#"{"trips":[],"not_all_tried":true}"#).unwrap();
    assert!(old.not_all_tried && old.not_tried.is_empty());
    let json = serde_json::to_value(s.check_credential_report(&plain(
        "illustrative-scheme",
        b"c",
        vec![0; 16],
    )))
    .unwrap();
    assert_eq!(json["not_tried"], serde_json::json!(["unknown_scheme"]));
}

/// A SCRAM exchange that announces `count` iterations, which nothing is computed for.
fn scram_with_count(count: &str) -> CapturedCredential {
    exchange(
        "scram-sha-256",
        "alice",
        None,
        format!("n=alice,r=x,r=xy,s=c2FsdA==,i={count}").into_bytes(),
        vec![0; 32],
    )
}

#[test]
fn lm_covers_ascii_and_says_when_a_password_depends_on_a_code_page() {
    let lm = |password: &str| {
        let x = exchanges()
            .into_iter()
            .find(|x| x.scheme == "lm" && x.password.len() > 14)
            .unwrap();
        let s = scanner(vec![record("planted", &[("password", password)])]);
        (
            proven(&s.check_credential(&credential(&x))).len(),
            reasons(&s, &credential(&x)),
        )
    };
    let long = exchanges()
        .into_iter()
        .find(|x| x.scheme == "lm" && x.password.len() > 14)
        .unwrap()
        .password;
    assert_eq!(lm(&long), (1, vec![]));
    // LM keeps 14 characters and no case.
    let cut = format!("{}-another-end", long[..14].to_uppercase());
    assert_eq!(lm(&cut), (1, vec![]));
    assert_eq!(lm("P\u{e4}ssw\u{f6}rd"), (0, vec![NotTried::LmPassword]));
}

#[test]
fn kerberos_counts_the_decoy_announces_are_tried() {
    let other: Vec<Exchange> = exchanges()
        .into_iter()
        .filter(|x| x.iterations.is_some())
        .collect();
    assert_eq!(other.len(), 4);
    for x in other {
        let records = vec![record("planted", &[("password", &x.password)])];
        // The default count alone does not prove it, and says nothing is missing: the
        // capture does not tell the count.
        let s = scanner(records.clone());
        assert!(proven(&s.check_credential(&credential(&x))).is_empty());
        let count = x.iterations.unwrap();
        let s = scanner(records.clone()).with_kerberos_iterations(vec![0, 2_000_000, count]);
        assert_eq!(
            proven(&s.check_credential(&credential(&x))),
            [Some("planted")]
        );
        // Every count is paid for.
        let tight = scanner(records)
            .with_kerberos_iterations(vec![count])
            .with_derivation_budget(u64::from(count));
        assert_eq!(reasons(&tight, &credential(&x)), [NotTried::Budget]);
    }
}

#[test]
fn a_password_saslprep_changes_costs_two_derivations() {
    let x = exchanges()
        .into_iter()
        .find(|x| x.scheme == "scram-sha-1" && x.password.contains('\u{ad}'))
        .unwrap();
    let records = vec![record("planted", &[("password", &x.password)])];
    let s = scanner(records.clone()).with_derivation_budget(2 * 4096);
    assert_eq!(
        proven(&s.check_credential(&credential(&x))),
        [Some("planted")]
    );
    let s = scanner(records).with_derivation_budget(2 * 4096 - 1);
    assert_eq!(reasons(&s, &credential(&x)), [NotTried::Budget]);
}
