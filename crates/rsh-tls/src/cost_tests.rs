//! The work a hello asks for grows with its size, not with the product of two counts its
//! sender chooses: lists repeated as far as their length fields allow, side by side. The
//! memory a parsed hello holds is bounded too.
//!
//! The bounds are generous (they hold on a loaded machine), and what they guard against takes
//! many times as long.

use std::time::{Duration, Instant};

use crate::codes::ext;
use crate::hello::{ClientHelloInfo, HelloAnomaly, MAX_LISTED_ENTRIES};
use crate::negotiate as neg;
use crate::persona::{Preference, Reaction, TlsPersona};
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
        assert_eq!(hello.alpn_names().count(), 10_000);
        assert_eq!(hello.alpn.len(), MAX_LISTED_ENTRIES);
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

/// Heap bytes a parsed hello holds. Every field is named, so that a new one has to be counted.
pub(crate) fn held(ch: &ClientHelloInfo) -> usize {
    let ClientHelloInfo {
        record_version: _,
        legacy_version: _,
        random,
        session_id,
        cipher_suites,
        compression_methods,
        extensions,
        supported_versions,
        supported_groups,
        ec_point_formats,
        signature_algorithms,
        signature_algorithms_cert,
        sni,
        alpn,
        key_shares,
        psk_key_exchange_modes,
        max_fragment_length: _,
        anomalies,
        has_extension_block: _,
        oddities: _,
    } = ch;
    // What an allocation of a few bytes costs at least.
    let block = |capacity: usize| if capacity == 0 { 0 } else { capacity.max(32) };
    fn slots<T>(list: &Vec<T>) -> usize {
        list.capacity() * size_of::<T>()
    }
    block(random.capacity())
        + block(session_id.capacity())
        + slots(cipher_suites)
        + block(compression_methods.capacity())
        + slots(extensions)
        + extensions
            .iter()
            .map(|e| block(e.data.capacity()))
            .sum::<usize>()
        + slots(supported_versions)
        + slots(supported_groups)
        + block(ec_point_formats.capacity())
        + slots(signature_algorithms)
        + slots(signature_algorithms_cert)
        + sni.as_ref().map_or(0, |s| block(s.capacity()))
        + slots(alpn)
        + alpn.iter().map(|a| block(a.capacity())).sum::<usize>()
        + slots(key_shares)
        + key_shares
            .iter()
            .map(|k| block(k.key_exchange.capacity()))
            .sum::<usize>()
        + block(psk_key_exchange_modes.capacity())
        + slots(anomalies)
}

/// An ALPN extension with these names.
fn alpn_of<'a>(names: impl Iterator<Item = &'a str>) -> (u16, Vec<u8>) {
    let list: Vec<u8> = names
        .flat_map(|n| [&[n.len() as u8][..], n.as_bytes()].concat())
        .collect();
    (ext::ALPN, vec16(&list))
}

/// A key share extension with a one-byte key for each group.
fn shares_of(groups: impl Iterator<Item = u16>) -> (u16, Vec<u8>) {
    let list: Vec<u8> = groups
        .flat_map(|g| [&g.to_be_bytes()[..], &[0, 1, 9]].concat())
        .collect();
    (ext::KEY_SHARE, vec16(&list))
}

#[test]
fn a_maximum_size_hello_holds_little_more_than_its_bytes() {
    let names = alpn_of(std::iter::repeat_n("a", 31_000));
    let shares = shares_of((0..13_000).map(|i| 0x1000 + i));
    for (what, extension) in [("ALPN names", names), ("key shares", shares)] {
        let hello = body(&[0x002f], &[extension]);
        assert!(hello.len() > 60_000, "{what}");
        let parsed = parse(&hello);
        let bytes = held(&parsed);
        assert!(bytes < 2 * hello.len(), "{what}: {bytes}");
        assert!(parsed.alpn.len() <= MAX_LISTED_ENTRIES, "{what}");
        assert!(parsed.key_shares.len() <= MAX_LISTED_ENTRIES, "{what}");
    }
    // Each extension is kept by itself, at up to 64 bytes for 5 on the wire: the most a hello
    // can make the parsed fields hold.
    for data in [&[][..], &[7][..]] {
        let count = 0xffff_usize / (4 + data.len());
        let extensions: Vec<(u16, Vec<u8>)> = (0..count)
            .map(|i| (0x1000 + i as u16, data.to_vec()))
            .collect();
        let bytes = held(&parse(&body(&[0x002f], &extensions)));
        assert!(bytes < 1 << 20, "{count} extensions: {bytes}");
    }
}

/// The lists copied into the parsed fields are cut; what is negotiated is read from all of
/// each.
#[test]
fn an_entry_past_the_copied_ones_still_counts() {
    let mut persona = interop();
    persona.alpn.protocols = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let names = std::iter::repeat_n("zz", 100).chain(["http/1.1", "h2"]);
    let groups = body(&[0x1301], &[alpn_of(names)]);
    let parsed = parse(&groups);
    assert_eq!(parsed.alpn.len(), MAX_LISTED_ENTRIES);
    for (preference, want) in [(Preference::Server, "h2"), (Preference::Client, "http/1.1")] {
        persona.alpn.preference = preference;
        let Ok((picked, _)) = neg::pick_alpn(&persona, &parsed) else {
            panic!("no overlap");
        };
        assert_eq!(picked.as_deref(), Some(want.as_bytes()), "{preference:?}");
    }

    // A hundred shares of groups nobody implements, then x25519.
    let unknown = || (0..100).map(|i| 0x1000 + i);
    let listed = |groups: Vec<u16>| (ext::SUPPORTED_GROUPS, list16(groups.into_iter()));
    let all: Vec<u16> = unknown().chain([29]).collect();
    let hello = parse(&body(
        &[0x1301],
        &[listed(all), shares_of(unknown().chain([29]))],
    ));
    assert_eq!(hello.key_shares.len(), MAX_LISTED_ENTRIES);
    assert!(matches!(
        crate::tls13::decide_group(&persona, &hello),
        crate::tls13::GroupDecision::Share(29)
    ));
    persona.reactions.unlisted_key_share = Some(Reaction::Close);
    assert!(crate::tls13::check_key_shares(&persona, &hello).is_ok());
    // The one share of a group the hello does not list comes last.
    let hello = parse(&body(
        &[0x1301],
        &[
            listed(unknown().collect()),
            shares_of(unknown().chain([29])),
        ],
    ));
    assert!(crate::tls13::check_key_shares(&persona, &hello).is_err());
}
