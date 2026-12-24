//! The work a hello asks for grows with its size, not with the product of two counts its
//! sender chooses: lists repeated as far as their length fields allow, side by side.
//!
//! The bounds are generous (they hold on a loaded machine), and what they guard against takes
//! many times as long.

use std::time::{Duration, Instant};

use crate::codes::ext;
use crate::hello::{ClientHelloInfo, HelloAnomaly};
use crate::negotiate as neg;
use crate::persona::{Reaction, TlsPersona};
use crate::scenario_tests::{identity, interop};

const BOUND: Duration = Duration::from_secs(5);
/// How often each case is run, so that one bound tells linear work from a product of counts.
const ROUNDS: usize = 20;

fn list16(values: impl Iterator<Item = u16>) -> Vec<u8> {
    let body: Vec<u8> = values.flat_map(u16::to_be_bytes).collect();
    vec16(&body)
}

fn vec16(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("fits");
    [&len.to_be_bytes()[..], bytes].concat()
}

/// A TLS 1.2 ClientHello body with these suites and extensions.
fn body(suites: &[u16], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![3, 3];
    out.extend([1u8; 32]);
    out.push(0);
    out.extend(list16(suites.iter().copied()));
    out.extend([1, 0]);
    let block: Vec<u8> = extensions
        .iter()
        .flat_map(|(t, d)| [&t.to_be_bytes()[..], &vec16(d)].concat())
        .collect();
    out.extend(vec16(&block));
    out
}

fn parse(body: &[u8]) -> ClientHelloInfo {
    ClientHelloInfo::parse(body, 0x0301).expect("parses")
}

fn within_bound(what: &str, mut work: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..ROUNDS {
        work();
        assert!(start.elapsed() < BOUND, "{what}: {:?}", start.elapsed());
    }
}

/// A persona that reads the client's lists in the client's order, so that a repeated entry is
/// seen as often as it is sent.
fn client_order() -> TlsPersona {
    let mut persona = interop();
    persona.tls12_certificate_needs_signature = true;
    persona
}

#[test]
fn repeated_suites_beside_a_long_list_cost_no_product() {
    let persona = client_order();
    let identity = identity();
    let (entry, _) = identity.select(None).expect("an entry");
    // ECDHE-RSA suites, over and over, and only signature schemes the server does not have:
    // each suite is looked at and passed over.
    let suites = vec![0xc02f; 15_000];
    let schemes = list16(std::iter::repeat_n(0x0807, 16_000));
    let groups = list16([0x001d].into_iter());
    let hello = parse(&body(
        &suites,
        &[
            (ext::SIGNATURE_ALGORITHMS, schemes),
            (ext::SUPPORTED_GROUPS, groups),
        ],
    ));
    within_bound("suites by signature schemes", || {
        assert!(neg::select_suite_12(&persona, &hello, entry, 0x0303).is_none());
    });
}

#[test]
fn key_shares_beside_a_long_group_list_cost_no_product() {
    let persona = client_order();
    // 6000 shares of one group, and a list of 16000 entries that ends with it.
    let shares: Vec<u8> = std::iter::repeat_n([0, 0x18, 0, 1, 7], 6_000)
        .flatten()
        .collect();
    let listed = |filler: u16| list16(std::iter::repeat_n(filler, 16_000).chain([0x0018]));
    let hello = |filler: u16| {
        parse(&body(
            &[0x1301],
            &[
                (ext::SUPPORTED_GROUPS, listed(filler)),
                (ext::KEY_SHARE, vec16(&shares)),
            ],
        ))
    };
    let mut strict = persona.clone();
    strict.reactions.unlisted_key_share = Some(Reaction::alert(47));
    let unknown = hello(0x0a0a);
    within_bound("shares against the list", || {
        assert!(crate::tls13::check_key_shares(&strict, &unknown).is_ok());
    });
    // The list repeats a group the server has; the shares are all of another.
    let repeated = hello(0x001d);
    let mut tuples = persona.clone();
    tuples.group_tuples = vec![vec![crate::codes::NamedGroup(0x001d)]];
    for persona in [&persona, &tuples] {
        within_bound("shares against candidates", || {
            let _ = crate::tls13::decide_group(persona, &repeated);
        });
    }
}

#[test]
fn many_extensions_cost_no_square() {
    let extensions: Vec<(u16, Vec<u8>)> = (0..16_000u16)
        .map(|n| (n.saturating_add(100), Vec::new()))
        .collect();
    let body = body(&[0xc02f], &extensions);
    within_bound("extensions", || {
        assert_eq!(parse(&body).extensions.len(), 16_000);
    });
}

#[test]
fn server_names_beside_protocols_cost_no_product() {
    // 10000 entries that are no host name, then 10000 protocol names that are no UTF-8.
    let names: Vec<u8> = std::iter::repeat_n([0, 0, 0], 10_000).flatten().collect();
    let protocols: Vec<u8> = std::iter::repeat_n([1, 0xff], 10_000).flatten().collect();
    let body = body(
        &[0xc02f],
        &[
            (ext::SERVER_NAME, vec16(&names)),
            (ext::ALPN, vec16(&protocols)),
        ],
    );
    within_bound("names by protocols", || {
        let hello = parse(&body);
        assert_eq!(hello.alpn.len(), 10_000);
        assert_eq!(
            hello.anomalies,
            [HelloAnomaly::InvalidServerName, HelloAnomaly::NonUtf8Alpn]
        );
    });
}

/// The observer's reading of a server flight: a server that sends many messages and then
/// many small records does not have every message read again for every record.
#[test]
fn a_flight_of_many_records_is_read_once() {
    use crate::crypto::{HashAlg, derive_secret, hkdf_extract};
    use crate::probe::{ClientShare, read_flight_keys};

    let env = rsh_base::TestEnv::new(0, 3);
    let share = ClientShare::generate(29, &env).expect("x25519");
    let server = crate::kx::Ephemeral::generate(29, &env).expect("x25519");
    let message = |kind: u8, body: &[u8]| {
        let len = u32::try_from(body.len()).expect("fits").to_be_bytes();
        [&[kind], &len[1..], body].concat()
    };
    let record = |body: &[u8]| {
        let len = u16::try_from(body.len()).expect("fits").to_be_bytes();
        [&[22, 3, 3][..], &len, body].concat()
    };
    // ServerHello: TLS_AES_128_GCM_SHA256 and a key share.
    let mut key_share = 29u16.to_be_bytes().to_vec();
    key_share.extend(vec16(&server.public));
    let extensions = [&51u16.to_be_bytes()[..], &vec16(&key_share)].concat();
    let mut hello = vec![3, 3];
    hello.extend([7u8; 32]);
    hello.extend([0, 0x13, 0x01, 0]);
    hello.extend(vec16(&extensions));
    let server_hello = message(2, &hello);
    let client_hello = b"as it was sent".to_vec();

    let hash = HashAlg::Sha256;
    let shared = server.agree(share.public()).expect("agreement");
    let early = hkdf_extract(hash, &[], &[0; 32]);
    let derived = derive_secret(hash, &early, b"derived", &hash.hash(&[]));
    let secret = hkdf_extract(hash, &derived, &shared);
    let transcript = [client_hello.as_slice(), &server_hello].concat();
    let traffic = derive_secret(hash, &secret, b"s hs traffic", &hash.hash(&transcript));
    let mut keys =
        crate::tls13::traffic_state(hash, crate::suites::Bulk::Aes128Gcm, &traffic).expect("keys");

    let mut answer = record(&server_hello);
    // Nearly as much as is kept: messages of no content, then eight thousand records of one
    // each.
    let many = message(99, &[]).repeat(4096);
    let one = message(99, &[]);
    for data in std::iter::repeat_n(&many, 14).chain(std::iter::repeat_n(&one, 8000)) {
        answer.extend(
            keys.seal_record(22, 0x0303, data, &mut |_| {})
                .expect("sealed"),
        );
    }
    answer.extend(
        keys.seal_record(22, 0x0303, &message(20, &[0; 32]), &mut |_| {})
            .expect("sealed"),
    );
    let start = Instant::now();
    let read = read_flight_keys(&client_hello, &share, &answer);
    let took = start.elapsed();
    let (flight, _, used) = read.expect("a flight");
    assert_eq!((flight.record_sizes.len(), used), (8015, answer.len()));
    assert!(took < BOUND, "{took:?}");
}
