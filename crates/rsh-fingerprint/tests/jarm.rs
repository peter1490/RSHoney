//! JARM: probes and offline hashing checked against the reference implementation
//! (salesforce/jarm `jarm.py` v1.0), and the scanner against a local TLS server.
//!
//! The reference values below were produced by running the reference's pure functions
//! (`packet_building`, `read_packet`, `jarm_hash`) with `os.urandom` returning 0x11 bytes and
//! `random.choice` returning the second GREASE value (0x1a1a) — the same randomness the
//! [`Fixed`] environment gives our builder.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Env;
use rsh_fingerprint::jarm::{
    self, JarmAnswer, JarmScanOptions, JarmTarget, STANDARD_PROBES, build_probe,
};
use rsh_fingerprint::tls::{ClientHello, ext, is_grease};
use sha2::Digest as _;

struct Fixed;

impl Env for Fixed {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH
    }
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
    fn fill_random(&self, buf: &mut [u8]) {
        buf.fill(0x11);
    }
}

fn probe(i: usize) -> Vec<u8> {
    let env: &dyn Env = &Fixed;
    let mut rng = env;
    build_probe(
        STANDARD_PROBES.get(i).expect("probe"),
        "lab.example",
        &mut rng,
    )
}

/// `(length, sha256)` of each probe from the reference, host `lab.example`.
const REFERENCE_PROBES: [(usize, &str); 10] = [
    (
        425,
        "e50a23454a773176e497f303cb18243f6818af07c9370da39db2953ffcebf432",
    ),
    (
        425,
        "5b0f6a76bf21e817c136b1c89c0c43cd5f27d6df2e889e182a0d90059bbdc1de",
    ),
    (
        346,
        "05d6e68341c5daa6e6f8d067a78052f2cbec4a23736399e48bc204565e97f6e8",
    ),
    (
        332,
        "ee9a668859020152c130d3a8e38572f4244f32f70d7eba61c70224009babc604",
    ),
    (
        413,
        "55a8631ed1100869434a1990ed14e403579f5a997e783f405f4ec259f47aa4ba",
    ),
    (
        414,
        "3cbe06a4829f11bc1c9049082891899fd566f714f9c5732a8e6bddee3330e3dc",
    ),
    (
        427,
        "9638959c11e7b06de3766856290ed33ba12f3dcccc3ff6aecc428365eca9bf82",
    ),
    (
        427,
        "2cdee99ee1ea591576ab0143a3dbd1981270f80f6a6ed07a25cd1e7acd55d4b2",
    ),
    (
        417,
        "cd47eef1d1a4ef223d83997c0422da2e80571060e39ff5cbde2a097d5febb904",
    ),
    (
        440,
        "2dca967bdda22c7bf647cf0ddd0233c3321dcddf21fd0ec5f730ea67bff3a8e8",
    ),
];

/// The full `tls1_2_middle_out` probe (GREASE, rare ALPN, reversed ALPN order) from the
/// reference.
const REFERENCE_PROBE_5: &str = "16030301980100019403031111111111111111111111111111111111111111111111111111111111111111201111111111111111111111111111111111111111111111111111111111111111008c1a1ac012c013c007c027cc14c02f1301c0141302c028cca9c030c073c060c072c061c02cc076c0afc077c0adcca8c0241305c00a1304c02b1303c0aecc13c0acc011c023000ac009002fc008003c009ac09c00c4c0a00088009c00be00350045003d009fc09dc0a3c0a1c09f009d006b0041003900ba009e0084c0a200c0c09e000700670004003300050016010000bf1a1a000000000010000e00000b6c61622e6578616d706c65001700000001000101ff01000100000a000a0008001d001700180019000b000201000023000000100030002e0268710368326306737064792f3306737064792f3206737064792f3108687474702f312e3008687474702f302e39000d001400120403080404010503080505010806060102010033002b00291a1a000100001d00201111111111111111111111111111111111111111111111111111111111111111002d00020101";

#[test]
fn probes_are_byte_identical_to_reference() {
    for (i, (len, sha)) in REFERENCE_PROBES.iter().enumerate() {
        let p = probe(i);
        assert_eq!(p.len(), *len, "probe {i} length");
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&p)),
            *sha,
            "probe {i} digest"
        );
    }
    assert_eq!(hex::encode(probe(4)), REFERENCE_PROBE_5);
}

/// Structural checks against the JARM description: versions, cipher lists and orders,
/// GREASE placement, ALPN lists, supported_versions.
#[test]
fn probe_structure_matches_description() {
    for (i, spec) in STANDARD_PROBES.iter().enumerate() {
        let p = probe(i);
        let ch = ClientHello::parse(&p).expect("our parser reads every probe");
        assert!(!ch.truncated, "{}", spec.name);
        let record_version = u16::from_be_bytes([p[1], p[2]]);
        let grease_ciphers = ch.cipher_suites.iter().filter(|c| is_grease(**c)).count();
        assert_eq!(grease_ciphers, usize::from(spec.grease), "{}", spec.name);
        if spec.grease {
            assert!(
                is_grease(ch.cipher_suites[0]),
                "GREASE first: {}",
                spec.name
            );
            assert!(is_grease(ch.extensions[0].ext_type), "{}", spec.name);
        }
        let real: Vec<u16> = ch
            .cipher_suites
            .iter()
            .copied()
            .filter(|c| !is_grease(*c))
            .collect();
        let tls13_offered = real.iter().any(|c| c >> 8 == 0x13);
        match spec.name {
            "tls1_2_forward" => assert_eq!(real, jarm::ALL_CIPHERS.to_vec()),
            "tls1_2_reverse" | "tls1_3_reverse" => {
                let mut rev = jarm::ALL_CIPHERS.to_vec();
                rev.reverse();
                assert_eq!(real, rev);
            }
            "tls1_2_top_half" => assert_eq!(real.len(), 35),
            "tls1_2_bottom_half" => assert_eq!(real.len(), 34),
            "tls1_3_invalid" => {
                assert_eq!(real.len(), 64);
                assert!(!tls13_offered);
            }
            _ => assert_eq!(real.len(), 69, "{}", spec.name),
        }
        let alpn: Vec<String> = ch
            .alpn_protocols()
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let rare = matches!(spec.alpn, jarm::JarmAlpn::Rare);
        assert_eq!(alpn.len(), if rare { 7 } else { 9 }, "{}", spec.name);
        assert_eq!(alpn.contains(&"h2".to_owned()), !rare);
        let sv = ch.supported_versions();
        match spec.version {
            jarm::JarmVersion::Tls13 => {
                assert_eq!(record_version, 0x0301);
                assert_eq!(ch.legacy_version, 0x0303);
                assert!(sv.contains(&0x0304), "{}", spec.name);
            }
            jarm::JarmVersion::Tls12 => {
                assert_eq!(record_version, 0x0303);
                let expect_sv =
                    matches!(spec.supported_versions, jarm::JarmSupportedVersions::Tls12);
                assert_eq!(ch.extension(ext::SUPPORTED_VERSIONS).is_some(), expect_sv);
                assert!(!sv.contains(&0x0304));
            }
            jarm::JarmVersion::Tls11 => {
                assert_eq!((record_version, ch.legacy_version), (0x0302, 0x0302));
                assert!(sv.is_empty());
            }
            _ => unreachable!("no SSLv3/TLS1.0 probe in the standard set"),
        }
        assert_eq!(ch.server_name().as_deref(), Some("lab.example"));
    }
}

/// Reference answers (hex) with the reference's per-probe strings, raw JARM and hash.
const REFERENCE_ANSWERS: [(&str, &str); 10] = [
    (
        "16030300660200006203033333333333333333333333333333333333333333333333333333333333333333202222222222222222222222222222222222222222222222222222222222222222c02f00001aff01000100000b0004030001020010000500030268320017000016030300100b00000c",
        "c02f|0303|h2|ff01-000b-0010-0017",
    ),
    (
        "160303007a0200007603033333333333333333333333333333333333333333333333333333333333333333202222222222222222222222222222222222222222222222222222222222222222130100002e002b0002030400330024001d00204444444444444444444444444444444444444444444444444444444444444444",
        "1301|0303||002b-0033",
    ),
    ("15030300020228", "|||"),
    (
        "16030300510200004d03033333333333333333333333333333333333333333333333333333333333333333202222222222222222222222222222222222222222222222222222222222222222009c000b000003000000",
        "009c|0303||",
    ),
    ("", "|||"),
    (
        "16030300500200004c03033333333333333333333333333333333333333333333333333333333333333333202222222222222222222222222222222222222222222222222222222222222222c03000000400100000",
        "|||",
    ),
    (
        "16030300510200004d0303333333333333333333333333333333333333333333333333333333333333333320222222222222222222222222222222222222222222222222222222222222222200ff000005ff01000100",
        "00ff|0303||ff01",
    ),
    (
        "1603030035020000310302333333333333333333333333333333333333333333333333333333333333333300c013000009ff0100010000230000",
        "c013|0302||ff01-0023",
    ),
    (
        "485454502f312e31203430302042616420526571756573740d0a0d0a",
        "|||",
    ),
    (
        "160303005a0200005603033333333333333333333333333333333333333333333333333333333333333333202222222222222222222222222222222222222222222222222222222222222222cca800000eff01000100001000050003",
        "cca8|0303||ff01-0010",
    ),
];
const REFERENCE_RAW: &str = "c02f|0303|h2|ff01-000b-0010-0017,1301|0303||002b-0033,|||,009c|0303||,|||,|||,00ff|0303||ff01,c013|0302||ff01-0023,|||,cca8|0303||ff01-0010";
const REFERENCE_HASH: &str = "29d41d00013d00000046d21c0003fddc82561f080ed89675cf093dd0cca230";

#[test]
fn offline_hash_matches_reference() {
    let answers: Vec<JarmAnswer> = REFERENCE_ANSWERS
        .iter()
        .map(|(h, _)| JarmAnswer::Data {
            bytes: hex::decode(h).expect("hex"),
        })
        .collect();
    for (a, (_, want)) in answers.iter().zip(REFERENCE_ANSWERS.iter()) {
        assert_eq!(jarm::probe_answer(a), *want);
    }
    let j = jarm::jarm_from_answers(&answers);
    assert_eq!(j.raw, REFERENCE_RAW);
    assert_eq!(j.hash, REFERENCE_HASH);
    assert_eq!(jarm::jarm_hash(REFERENCE_RAW), REFERENCE_HASH);

    // A timeout anywhere blanks the fingerprint, as in the reference.
    let mut with_timeout = answers.clone();
    with_timeout[3] = JarmAnswer::Timeout;
    let j = jarm::jarm_from_answers(&with_timeout);
    assert_eq!(j.raw, jarm::EMPTY_RAW);
    assert_eq!(j.hash, "0".repeat(62));
}

// ----------------------------------------------------------------------------------------
// Scanner against a local TLS server (rustls), ephemeral port, no internet.
// ----------------------------------------------------------------------------------------

async fn tls_server() -> std::net::SocketAddr {
    let ck = rcgen::generate_simple_self_signed(vec!["lab.example".to_owned()]).expect("cert");
    let cert = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        ck.signing_key.serialize_der(),
    ));
    // The ring provider is deprecated only for lacking post-quantum key exchange, which this
    // test server does not need; it keeps the dev-dependency tree pure Rust (no aws-lc).
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("config");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });
    addr
}

fn quick() -> JarmScanOptions {
    JarmScanOptions {
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        ..JarmScanOptions::default()
    }
}

#[tokio::test]
async fn scanner_against_local_rustls_server() {
    let addr = tls_server().await;
    let target = JarmTarget {
        addr,
        sni: Some("lab.example".into()),
    };
    let env = rsh_base::TestEnv::default();
    let scan = jarm::scan(&target, &quick(), &env).await;
    assert_eq!(scan.probes.len(), 10);
    assert_eq!(scan.jarm.hash.len(), 62);
    assert_ne!(scan.jarm.hash, "0".repeat(62), "{:#?}", scan.probes);

    // rustls speaks TLS 1.2 and 1.3 only: the TLS 1.1 probe is refused with an alert.
    let by_name = |n: &str| {
        scan.probes
            .iter()
            .find(|p| p.probe == n)
            .map(|p| p.answer_string.clone())
            .unwrap_or_default()
    };
    assert_eq!(by_name("tls1_1_middle_out"), "|||");
    for n in ["tls1_3_forward", "tls1_3_reverse", "tls1_3_middle_out"] {
        let a = by_name(n);
        assert!(a.starts_with("13"), "{n}: {a}");
        assert!(a.contains("002b"), "{n}: {a}");
    }
    let tls12 = by_name("tls1_2_reverse");
    assert!(tls12.contains("|0303|"), "{tls12}");

    // Offline recomputation from the recorded answers gives the same fingerprint.
    let answers: Vec<JarmAnswer> = scan.probes.iter().map(|p| p.answer.clone()).collect();
    assert_eq!(jarm::jarm_from_answers(&answers), scan.jarm);

    // The server's answers do not depend on our randomness: a second scan is identical.
    let env2 = rsh_base::TestEnv::new(1_800_000_000, 99);
    let again = jarm::scan(&target, &quick(), &env2).await;
    assert_eq!(again.jarm.hash, scan.jarm.hash);
    assert_eq!(scan.fingerprint().value, scan.jarm.hash);
}

#[tokio::test]
async fn scanner_closed_port_gives_empty_fingerprint() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let target = JarmTarget { addr, sni: None };
    let scan = jarm::scan(&target, &quick(), &rsh_base::TestEnv::default()).await;
    assert_eq!(scan.probes.len(), 10);
    assert!(scan.probes.iter().all(|p| p.answer == JarmAnswer::Failed));
    assert_eq!(scan.jarm.raw, jarm::EMPTY_RAW);
    assert_eq!(scan.jarm.hash, "0".repeat(62));
}

#[tokio::test]
async fn scanner_silent_server_times_out_and_stops() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    let opts = JarmScanOptions {
        connect_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_millis(200),
        ..JarmScanOptions::default()
    };
    let scan = jarm::scan(
        &JarmTarget { addr, sni: None },
        &opts,
        &rsh_base::TestEnv::default(),
    )
    .await;
    assert_eq!(scan.probes.len(), 1);
    assert_eq!(scan.probes[0].answer, JarmAnswer::Timeout);
    assert_eq!(scan.jarm.hash, "0".repeat(62));
}
