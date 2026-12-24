//! Fingerprints of recorded traffic against what other implementations computed for the
//! same packets (`fixtures/captured-rig`, see its `PROVENANCE.md`).

use rsh_fingerprint::http::{
    HttpLimits, header_order, http_client_fingerprint, http_server_fingerprint, parse_head,
};
use rsh_fingerprint::ssh::{self, KexInit};
use rsh_fingerprint::tcp::{self, TcpOption, TcpPacket};
use rsh_fingerprint::tls::{ClientHello, Ja4Transport, ServerHello, ja3, ja3s, ja4};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors(kind: &str) -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/captured-rig/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    all[kind].as_array().unwrap().clone()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("{key} in {v}"))
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(v, key)).unwrap()
}

/// tshark 4.2.2 computed `ja3`, `ja4`, `ja4_r` and `ja3s` of these hellos.
#[test]
fn tls_values_equal_those_of_tshark() {
    let all = vectors("tls");
    assert!(all.len() >= 20, "{}", all.len());
    let mut servers = 0;
    let mut greased = 0;
    let mut empty = 0;
    for v in &all {
        let run = text(v, "run");
        let hello = ClientHello::parse(&bytes(v, "hello")).unwrap();
        assert_eq!(ja3(&hello).hash, text(v, "ja3"), "{run} ja3");
        let got = ja4(&hello, Ja4Transport::Tcp);
        let theirs = text(v, "ja4_r");
        // JA4.md: with no extension, JA4_c is twelve zeros. tshark 4.2.2 hashes the empty
        // string. (The SSLv3 hellos of nmap's ssl-enum-ciphers.)
        if text(v, "ja4").ends_with("_e3b0c44298fc") {
            empty += 1;
            let (first_two, _) = text(v, "ja4").rsplit_once('_').unwrap();
            assert_eq!(got.ja4, format!("{first_two}_000000000000"), "{run} ja4");
            continue;
        }
        // JA4.md says GREASE is ignored anywhere it is seen. tshark 4.2.2 keeps GREASE
        // signature algorithms, which Chromium sends with a random value per connection.
        let (head, algorithms) = theirs.rsplit_once('_').unwrap();
        let kept: Vec<&str> = algorithms.split(',').filter(|a| !is_grease(a)).collect();
        let kept = kept.join(",");
        assert_eq!(got.ja4_r, format!("{head}_{kept}"), "{run} ja4_r");
        if kept == algorithms {
            assert_eq!(got.ja4, text(v, "ja4"), "{run} ja4");
        } else {
            greased += 1;
            let (_, extensions) = head.rsplit_once('_').unwrap();
            let (first_two, _) = got.ja4.rsplit_once('_').unwrap();
            assert!(text(v, "ja4").starts_with(first_two), "{run}");
            let digest = Sha256::digest(format!("{extensions}_{kept}"));
            assert_eq!(
                got.ja4,
                format!("{first_two}_{}", hex::encode(&digest[..6])),
                "{run} ja4"
            );
            assert_ne!(got.ja4, text(v, "ja4"), "{run}");
        }
        if v["server_hello"].is_string() {
            servers += 1;
            let reply = ServerHello::parse(&bytes(v, "server_hello")).unwrap();
            assert_eq!(ja3s(&reply).hash, text(v, "ja3s"), "{run} ja3s");
        }
    }
    assert!(servers >= 15, "{servers}");
    assert_eq!(greased, 4, "the Chromium hellos");
    assert_eq!(empty, 2, "the SSLv3 hellos");
}

fn is_grease(value: &str) -> bool {
    u16::from_str_radix(value, 16).is_ok_and(|v| v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff)
}

/// Without the GREASE signature algorithm, the connections of one browser share their JA4.
#[test]
fn chromium_ja4_does_not_change_with_the_grease_value() {
    let tls = vectors("tls");
    let got: Vec<(String, String)> = tls
        .iter()
        .filter(|v| text(v, "run") == "chromium-b")
        .map(|v| {
            let hello = ClientHello::parse(&bytes(v, "hello")).unwrap();
            (
                text(v, "ja4").to_owned(),
                ja4(&hello, Ja4Transport::Tcp).ja4,
            )
        })
        .collect();
    assert_eq!(got.len(), 2);
    assert_ne!(got[0].0, got[1].0, "tshark's values differ");
    assert_eq!(got[0].1, got[1].1);
}

/// tshark 4.2.2 computed `hassh` and `hasshServer` of these KEXINITs; the server is the
/// OpenSSH lab reference (banner `SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4`).
#[test]
fn hassh_values_equal_those_of_tshark() {
    let all = vectors("ssh");
    assert!(all.len() >= 6, "{}", all.len());
    for v in &all {
        let run = text(v, "run");
        let client = KexInit::parse(&bytes(v, "client_kexinit")).unwrap();
        assert!(!client.truncated);
        assert_eq!(client.hassh().hash, text(v, "hassh"), "{run} hassh");
        let server = KexInit::parse(&bytes(v, "server_kexinit")).unwrap();
        assert_eq!(
            server.hassh_server().hash,
            text(v, "hassh_server"),
            "{run} hasshServer"
        );
        let fp = ssh::hassh_server_fingerprint(&server, Some(text(v, "server_ident")));
        assert_eq!(fp.value, "671c5858369db8e0a60108d866bbf8ec");
    }
}

fn option_kind(o: &TcpOption) -> u64 {
    match o {
        TcpOption::Eol { .. } => 0,
        TcpOption::Nop => 1,
        TcpOption::Mss { .. } => 2,
        TcpOption::WindowScale { .. } => 3,
        TcpOption::SackPermitted => 4,
        TcpOption::Sack { .. } => 5,
        TcpOption::Timestamp { .. } => 8,
        TcpOption::Other { kind, .. } => u64::from(*kind),
    }
}

/// The SYN and SYN-ACK fields are those tshark 4.2.2 dissected.
fn check_packet(v: &Value) -> TcpPacket {
    let p = tcp::parse_packet(&bytes(v, "packet")).unwrap();
    assert_eq!(u64::from(p.window), v["window"].as_u64().unwrap());
    assert_eq!(u64::from(p.ttl), v["ttl"].as_u64().unwrap());
    let kinds: Vec<u64> = v["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_u64().unwrap())
        .collect();
    assert_eq!(p.options.iter().map(option_kind).collect::<Vec<_>>(), kinds);
    let signature = tcp::signature(&p);
    assert_eq!(
        u64::from(signature.mss.unwrap_or(0)),
        v["mss"].as_u64().unwrap()
    );
    assert_eq!(
        u64::from(signature.window_scale.unwrap_or(0)),
        v["wscale"].as_u64().unwrap()
    );
    p
}

#[test]
fn syn_and_syn_ack_fields_equal_those_of_tshark() {
    let all = vectors("tcp");
    assert!(all.len() >= 5, "{}", all.len());
    for v in &all {
        check_packet(&v["syn"]);
        if v.get("synack").is_some() {
            check_packet(&v["synack"]);
        }
    }
}

/// Run, p0f-layout signature of its SYN, and the link its MSS stands for in the measured
/// table. The signatures are this crate's; their fields are checked above.
#[test]
fn syn_signatures_and_measured_links() {
    let table = tcp::measured_mtu_labels();
    assert_eq!(table.len(), 3);
    let mut got = Vec::new();
    for v in &vectors("tcp") {
        let p = tcp::parse_packet(&bytes(&v["syn"], "packet")).unwrap();
        let s = tcp::signature(&p);
        let link = s.inferred_mtu().and_then(|m| tcp::link_type(m, &table));
        got.push((
            text(v, "run").to_owned(),
            s.signature(),
            link.map(str::to_owned),
        ));
    }
    let ethernet = Some("Ethernet".to_owned());
    let linux = "4:64:0:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+:0";
    let want = [
        ("chromium-a", linux, ethernet.clone()),
        ("curl-a", linux, ethernet.clone()),
        ("masscan-syn", "4:255:0:0:1024,0:::0", None),
        ("nmap-syn", "4:64:0:1460:1024,0:mss::0", ethernet.clone()),
        ("requests-b", linux, ethernet.clone()),
        ("zgrab2-a", linux, ethernet),
    ];
    let want: Vec<(String, String, Option<String>)> = want
        .into_iter()
        .map(|(r, s, l)| (r.to_owned(), s.to_owned(), l))
        .collect();
    assert_eq!(got, want);
}

/// JA4T and JA4TS: the four parts written out from tshark's fields, in the order of
/// FoxIO's description (window, option kinds, MSS, window scale). No tool of FoxIO's was run.
#[cfg(feature = "ja4plus")]
#[test]
fn ja4t_is_made_of_the_fields_tshark_reads() {
    let expected = |v: &Value| {
        let kinds: Vec<String> = v["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_u64().unwrap().to_string())
            .collect();
        let kinds = if kinds.is_empty() {
            "00".to_owned()
        } else {
            kinds.join("-")
        };
        let wscale = match v["wscale"].as_u64().unwrap() {
            0 => "00".to_owned(),
            n => n.to_string(),
        };
        format!(
            "{}_{kinds}_{:02}_{wscale}",
            v["window"].as_u64().unwrap(),
            v["mss"].as_u64().unwrap()
        )
    };
    let mut seen = Vec::new();
    for v in &vectors("tcp") {
        for side in ["syn", "synack"] {
            let Some(packet) = v.get(side) else {
                continue;
            };
            let fp = tcp::ja4t_fingerprint(&bytes(packet, "packet")).unwrap();
            assert_eq!(fp.value, expected(packet), "{} {side}", text(v, "run"));
            seen.push(format!("{} {side} {}", text(v, "run"), fp.value));
        }
    }
    for want in [
        "curl-a syn 64240_2-4-8-1-3_1460_10",
        "curl-a synack 65160_2-4-8-1-3_1460_10",
        "nmap-syn syn 1024_2_1460_00",
        "masscan-syn syn 1024_00_00_00",
    ] {
        assert!(seen.iter().any(|s| s == want), "{want} not in {seen:?}");
    }
}

/// The digests were computed with Python's hashlib from the documented definition.
#[test]
fn header_order_digests_of_recorded_heads() {
    let limits = HttpLimits::default();
    for (kind, minimum) in [("http_client", 30), ("http_server", 2)] {
        let all = vectors(kind);
        assert!(all.len() >= minimum, "{kind} {}", all.len());
        for v in &all {
            let raw: Vec<u8> = text(v, "head").chars().map(|c| c as u8).collect();
            let head = parse_head(&raw, &limits).unwrap();
            assert!(head.anomalies.is_empty(), "{:?}", head.anomalies);
            let names: Vec<String> = head
                .names()
                .iter()
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .collect();
            let want: Vec<&str> = v["names"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap())
                .collect();
            assert_eq!(names, want);
            let order = header_order(&head.names());
            assert_eq!(order.order_hash, text(v, "order_hash"));
            assert_eq!(order.casing_hash, text(v, "casing_hash"));
            let fp = if kind == "http_client" {
                http_client_fingerprint(&head)
            } else {
                http_server_fingerprint(&head)
            };
            assert_eq!(fp.value, order.value());
        }
    }
}

/// SYNs recorded over the measured links (`capture/measure-mtu.sh`): the table gives each
/// its link back.
#[test]
fn every_measured_link_is_recognised_from_its_syn() {
    let table = tcp::measured_mtu_labels();
    let got: Vec<(String, u16, Option<&str>)> = vectors("mtu")
        .iter()
        .map(|v| {
            let p = check_packet(&v["syn"]);
            let mtu = tcp::signature(&p).inferred_mtu().unwrap();
            (text(v, "run").to_owned(), mtu, tcp::link_type(mtu, &table))
        })
        .collect();
    let want = [
        ("ethernet", 1500, "Ethernet"),
        ("vxlan", 1450, "VXLAN over Ethernet (IPv4)"),
        ("loopback", 65535, "Linux loopback"),
    ];
    let want: Vec<(String, u16, Option<&str>)> = want
        .into_iter()
        .map(|(r, m, l)| (r.to_owned(), m, Some(l)))
        .collect();
    assert_eq!(got, want);
}
