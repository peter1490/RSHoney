//! JARM-style determinism: the server's answer to each of ten probe hellos is a pure function
//! of (persona, identity, randomness seed, hello), and persona edits show up on the wire.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{chain_template, persona};
use rsh_base::TestEnv;
use rsh_tls::describe::describe_server_bytes;
use rsh_tls::hello::ClientHelloInfo;
use rsh_tls::persona::{ExtensionRule, Preference};
use rsh_tls::probe::{
    ProbeSpec, build_client_hello, jarm_style_probes, jarm_style_raw, probe_result,
};
use rsh_tls::{ServerIdentity, TlsError, TlsPersona, cert};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T0: u64 = 1_767_225_600;

/// A deterministic RSA identity (fixed clock and seed).
fn identity() -> Arc<ServerIdentity> {
    let env = TestEnv::new(T0, 99);
    let chain = match cert::generate(&chain_template("illustrative-chain-rsa.yaml"), &env) {
        Ok(c) => c,
        Err(e) => panic!("chain: {e}"),
    };
    Arc::new(ServerIdentity::multi(
        chain.certified_key().into_iter().collect(),
    ))
}

/// Sends `hello`, half-closes, and returns every byte the server wrote plus its result.
async fn answer(
    p: &TlsPersona,
    id: &Arc<ServerIdentity>,
    hello: &[u8],
    seed: u64,
) -> (Vec<u8>, Option<TlsError>) {
    let (mut client, server_io) = tokio::io::duplex(1 << 20);
    let p = p.clone();
    let id = id.clone();
    let server = tokio::spawn(async move {
        let env = TestEnv::new(T0, seed);
        rsh_tls::accept(server_io, &p, &id, &env).await.err()
    });
    if let Err(e) = client.write_all(hello).await {
        panic!("write: {e}");
    }
    let _ = client.shutdown().await;
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out)).await {
        Ok(_) => {}
        Err(_) => panic!("server did not close"),
    }
    let err = match tokio::time::timeout(Duration::from_secs(10), server).await {
        Ok(Ok(e)) => e,
        other => panic!("server task: {other:?}"),
    };
    (out, err)
}

fn hellos(seed: u64) -> Vec<(ProbeSpec, Vec<u8>)> {
    let env = TestEnv::new(T0, seed);
    jarm_style_probes()
        .into_iter()
        .map(|s| {
            let h = build_client_hello(&s, "localhost", &env);
            (s, h)
        })
        .collect()
}

async fn run_all(
    p: &TlsPersona,
    id: &Arc<ServerIdentity>,
    seed: u64,
) -> Vec<(String, Vec<u8>, String)> {
    let mut out = Vec::new();
    for (spec, hello) in hellos(1) {
        let (bytes, _) = answer(p, id, &hello, seed).await;
        out.push((spec.name.to_string(), bytes.clone(), probe_result(&bytes)));
    }
    out
}

fn results(r: &[(String, Vec<u8>, String)]) -> Vec<String> {
    r.iter().map(|x| x.2.clone()).collect()
}

fn result_of<'a>(r: &'a [(String, Vec<u8>, String)], name: &str) -> &'a str {
    r.iter()
        .find(|x| x.0 == name)
        .map(|x| x.2.as_str())
        .unwrap_or("")
}

fn ext_part(result: &str) -> Vec<String> {
    result
        .rsplit('|')
        .next()
        .unwrap_or("")
        .split('-')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Pinned answers of `illustrative-modern.yaml`: a regression guard. Every value follows from
/// the persona (server preference; TLS 1.2 ServerHello order renegotiation_info,
/// ec_point_formats, extended_master_secret, ALPN; TLS 1.3 order supported_versions,
/// key_share) and the probe contents.
const MODERN_GOLDEN: [&str; 10] = [
    "c030|0303|h2|ff01-000b-0017-0010",
    "c030|0303|h2|ff01-000b-0017-0010",
    "c030|0303|h2|ff01-000b-0017-0010",
    "|||",
    "c030|0303||ff01-000b-0017",
    "|||",
    "1302|0304||002b-0033",
    "1302|0304||002b-0033",
    "|||",
    "1302|0304||002b-0033",
];

#[tokio::test]
async fn answers_are_deterministic_and_pinned() {
    let id = identity();
    let p = persona("illustrative-modern.yaml");
    let a = run_all(&p, &id, 42).await;
    let b = run_all(&p, &id, 42).await;
    for (x, y) in a.iter().zip(b.iter()) {
        assert_eq!(
            x.1, y.1,
            "probe {}: bytes differ between identical runs",
            x.0
        );
    }
    let r = results(&a);
    for (name, res) in a.iter().map(|x| (&x.0, &x.2)) {
        eprintln!("{name:28} {res}");
    }
    eprintln!("raw: {}", jarm_style_raw(&r));
    assert_eq!(
        r,
        MODERN_GOLDEN
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>()
    );
    // A different random seed changes the bytes (randoms, keys) but not the fingerprint.
    let c = run_all(&p, &id, 7).await;
    assert_eq!(results(&c), r);
    assert!(
        a.iter()
            .zip(c.iter())
            .any(|(x, y)| !x.1.is_empty() && x.1 != y.1)
    );
}

#[tokio::test]
async fn different_personas_differ() {
    let id = identity();
    let modern = results(&run_all(&persona("illustrative-modern.yaml"), &id, 1).await);
    let legacy_runs = run_all(&persona("illustrative-legacy-appliance.yaml"), &id, 1).await;
    let legacy = results(&legacy_runs);
    for (name, res) in legacy_runs.iter().map(|x| (&x.0, &x.2)) {
        eprintln!("legacy {name:28} {res}");
    }
    assert_ne!(jarm_style_raw(&modern), jarm_style_raw(&legacy));
    // The legacy persona never answers TLS 1.3.
    assert!(legacy.iter().all(|r| !r.contains("|0304|")));
}

#[tokio::test]
async fn tls12_extension_order_follows_persona() {
    let id = identity();
    let p = persona("illustrative-modern.yaml");
    let before = run_all(&p, &id, 1).await;
    let mut q = p.clone();
    q.server_hello.tls12_extensions.reverse();
    let after = run_all(&q, &id, 1).await;
    let mut want = ext_part(result_of(&before, "tls12_forward"));
    want.reverse();
    assert_eq!(ext_part(result_of(&after, "tls12_forward")), want);
    assert_eq!(
        ext_part(result_of(&after, "tls12_forward")),
        vec!["0010", "0017", "000b", "ff01"]
    );
    // Dropping an extension from the persona drops it from the wire.
    let mut r = p.clone();
    r.server_hello
        .tls12_extensions
        .retain(|e| e.ext_type.0 != 23);
    let dropped = run_all(&r, &id, 1).await;
    assert!(!ext_part(result_of(&dropped, "tls12_forward")).contains(&"0017".to_string()));
    // An `always` rule with a fixed body appears even if the client did not offer it.
    let mut s = p.clone();
    s.server_hello.tls12_extensions.push(ExtensionRule {
        ext_type: rsh_tls::codes::ExtensionType(0xff99),
        when: rsh_tls::persona::When::Always,
        data: Some(vec![0xab]),
    });
    let added = run_all(&s, &id, 1).await;
    assert_eq!(
        ext_part(result_of(&added, "tls12_forward"))
            .last()
            .map(String::as_str),
        Some("ff99")
    );
}

#[tokio::test]
async fn tls13_extension_order_follows_persona() {
    let id = identity();
    let mut p = persona("illustrative-modern.yaml");
    p.server_hello.tls13_extensions.reverse();
    let after = run_all(&p, &id, 1).await;
    assert_eq!(result_of(&after, "tls13_reverse"), "1302|0304||0033-002b");
}

#[tokio::test]
async fn tls13_without_common_suite_follows_persona() {
    let id = identity();
    let mut p = persona("illustrative-modern.yaml");
    let fail = run_all(&p, &id, 1).await;
    assert_eq!(result_of(&fail, "tls13_no_tls13_ciphers"), "|||");
    p.tls13_without_common_suite = rsh_tls::persona::Tls13WithoutSuite::NextVersion;
    let next = run_all(&p, &id, 1).await;
    assert_eq!(
        result_of(&next, "tls13_no_tls13_ciphers"),
        "c030|0303|h2|ff01-000b-0017-0010"
    );
    // The other probes are unaffected.
    for (a, b) in fail
        .iter()
        .zip(next.iter())
        .filter(|(a, _)| a.0 != "tls13_no_tls13_ciphers")
    {
        assert_eq!(a.2, b.2, "{}", a.0);
    }
}

#[tokio::test]
async fn cipher_preference_follows_persona() {
    let id = identity();
    let p = persona("illustrative-modern.yaml");
    assert_eq!(p.cipher_preference, Preference::Server);
    let server_pref = run_all(&p, &id, 1).await;
    let mut q = p.clone();
    q.cipher_preference = Preference::Client;
    let client_pref = run_all(&q, &id, 1).await;
    // Expected under client preference: the first suite of the probe's own list that the
    // persona enables for TLS 1.2.
    let (spec, hello) = hellos(1)
        .into_iter()
        .find(|(s, _)| s.name == "tls12_reverse")
        .unwrap_or_else(|| panic!("probe"));
    let ch = match ClientHelloInfo::parse(hello.get(9..).unwrap_or(&[]), 0x0301) {
        Ok(c) => c,
        Err(e) => panic!("{}: {e:?}", spec.name),
    };
    let enabled: Vec<u16> = q
        .cipher_suites
        .iter()
        .map(|c| c.0)
        .filter(|c| *c >> 8 != 0x13)
        .collect();
    let expected = ch
        .cipher_suites
        .iter()
        .map(|c| c.0)
        .find(|c| enabled.contains(c))
        .unwrap_or(0);
    assert!(result_of(&server_pref, "tls12_reverse").starts_with("c030|"));
    assert!(result_of(&client_pref, "tls12_reverse").starts_with(&format!("{expected:04x}|")));
    assert_ne!(expected, 0xc030);
}

#[tokio::test]
async fn abnormal_condition_reactions_follow_persona() {
    let id = identity();
    let (spec, hello) = hellos(1)
        .into_iter()
        .find(|(s, _)| s.name == "tls12_bottom_half")
        .unwrap_or_else(|| panic!("probe"));
    // No common cipher. The modern persona keeps the RFC default (fatal handshake_failure)...
    let (bytes, err) = answer(&persona("illustrative-modern.yaml"), &id, &hello, 1).await;
    let d = describe_server_bytes(&bytes);
    assert_eq!(d.alerts.len(), 1, "{}", spec.name);
    assert_eq!(
        d.alerts.first().map(|a| (a.level, a.description.0)),
        Some((2, 40))
    );
    let err = err.unwrap_or_else(|| panic!("expected failure"));
    assert_eq!(
        err.client_bytes, hello,
        "the error carries the client's bytes"
    );
    assert!(err.client_hello.is_some());
    // ...the legacy persona closes silently.
    let (bytes, err) = answer(
        &persona("illustrative-legacy-appliance.yaml"),
        &id,
        &hello,
        1,
    )
    .await;
    assert!(bytes.is_empty());
    assert!(err.is_some_and(|e| e.alert_sent.is_none()));

    // Unsupported version (SSL 3.0 hello): default protocol_version vs persona's
    // handshake_failure, both at the client's record version.
    let mut ssl3 = hello.clone();
    if let Some(v) = ssl3.get_mut(9..11) {
        v.copy_from_slice(&[3, 0]);
    }
    let (bytes, _) = answer(&persona("illustrative-modern.yaml"), &id, &ssl3, 1).await;
    assert_eq!(
        describe_server_bytes(&bytes)
            .alerts
            .first()
            .map(|a| a.description.0),
        Some(70)
    );
    let (bytes, _) = answer(
        &persona("illustrative-legacy-appliance.yaml"),
        &id,
        &ssl3,
        1,
    )
    .await;
    assert_eq!(
        describe_server_bytes(&bytes)
            .alerts
            .first()
            .map(|a| a.description.0),
        Some(40)
    );

    // Not TLS at all.
    let (bytes, err) = answer(
        &persona("illustrative-modern.yaml"),
        &id,
        b"GET / HTTP/1.0\r\n\r\n",
        1,
    )
    .await;
    assert!(bytes.is_empty());
    assert_eq!(
        err.map(|e| e.client_bytes),
        Some(b"GET / HTTP/1.0\r\n\r\n".to_vec())
    );
}

#[tokio::test]
async fn flight_shape_follows_record_rules() {
    let id = identity();
    let (_, hello) = hellos(1)
        .into_iter()
        .find(|(s, _)| s.name == "tls12_forward")
        .unwrap_or_else(|| panic!("probe"));
    let p = persona("illustrative-modern.yaml");
    let (coalesced, _) = answer(&p, &id, &hello, 1).await;
    let d = describe_server_bytes(&coalesced);
    assert_eq!(d.handshake_types, vec![2, 11, 12, 14]);
    assert_eq!(d.records.len(), 1, "one record for the whole flight");
    assert_eq!(d.certificates.len(), 1);
    let sh = d.server_hello.unwrap_or_else(|| panic!("no ServerHello"));
    assert_eq!(sh.ja3s_string(), "771,49200,65281-11-23-16");

    let mut q = p.clone();
    q.records.coalesce_handshake = false;
    let (split, _) = answer(&q, &id, &hello, 1).await;
    assert_eq!(
        describe_server_bytes(&split).records.len(),
        4,
        "one record per message"
    );

    let mut r = p.clone();
    r.records.handshake_fragment = 256;
    let (frag, _) = answer(&r, &id, &hello, 1).await;
    let d = describe_server_bytes(&frag);
    assert!(d.records.iter().all(|x| x.length <= 256));
    assert_eq!(d.handshake_types, vec![2, 11, 12, 14]);
    assert!(d.records.len() > 4);

    // Record version of the first flight.
    let mut s = p.clone();
    s.records.initial_record_version = rsh_tls::persona::RecordVersionRule::ClientRecord;
    let (first, _) = answer(&s, &id, &hello, 1).await;
    assert_eq!(first.get(1..3), Some(&[3u8, 1][..]));
}
