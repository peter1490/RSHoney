//! TCP signatures, HTTP header fingerprints, JA4H/JA4T (feature `ja4plus`) and the registry.

use rsh_fingerprint::http::{self, HttpLimits, parse_head};
use rsh_fingerprint::http2::{Http2ClientPreface, Http2Priority};
use rsh_fingerprint::tcp::{self, build_ipv4_tcp, flags};
use rsh_fingerprint::tls::build;
use rsh_fingerprint::{FingerprintKind, Material, Registry};

const LINUX_OPTS: [u8; 20] = [
    2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
];

#[test]
fn syn_ack_with_quirks() {
    // Windows-like SYN-ACK: MSS, NOP, WS 8, NOP, NOP, SOK; DF with zero IP ID; ACK set.
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
    let pkt = build_ipv4_tcp(
        121,
        true,
        0,
        flags::SYN | flags::ACK | flags::ECE,
        0x1000,
        0x2000,
        65535,
        &opts,
        &[],
    );
    let fp = tcp::tcp_fingerprint(&pkt).expect("fp");
    assert_eq!(fp.kind, FingerprintKind::TcpSynAck);
    // Hand-derived from the notation's definition.
    assert_eq!(
        fp.value,
        "4:128:0:1460:65535,8:mss,nop,ws,nop,nop,sok:df,ecn:0"
    );
    assert_eq!(
        fp.raw_string.as_deref(),
        Some("4:121+7:0:1460:65535,8:mss,nop,ws,nop,nop,sok:df,ecn:0")
    );
}

#[test]
fn syn_quirks_seq_ack_ts2_exws_and_payload() {
    // TS (ts1 = 0, ts2 = 9), WS 15, then EOL followed by two bytes (one non-zero).
    let opts = [8, 10, 0, 0, 0, 0, 0, 0, 0, 9, 3, 3, 15, 0, 1, 0];
    let pkt = build_ipv4_tcp(
        30,
        false,
        0,
        flags::SYN | flags::PSH,
        0,
        5,
        1024,
        &opts,
        b"x",
    );
    let p = tcp::parse_packet(&pkt).expect("parse");
    let s = tcp::signature(&p);
    assert_eq!(
        s.signature(),
        "4:32:0:0:1024,15:ts,ws,eol+2:id-,seq-,ack+,pushf+,ts1-,ts2+,opt+,exws:+"
    );
}

#[test]
fn ipv6_syn_with_hop_by_hop_and_flow_label() {
    let mut p = vec![0x60, 0x01, 0x23, 0x45];
    let tcp_hdr = {
        let mut t = Vec::new();
        t.extend_from_slice(&40000u16.to_be_bytes());
        t.extend_from_slice(&22u16.to_be_bytes());
        t.extend_from_slice(&7u32.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&((10u16 << 12) | flags::SYN).to_be_bytes());
        t.extend_from_slice(&64800u16.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 0]);
        t.extend_from_slice(&LINUX_OPTS);
        t
    };
    let hbh = [6u8, 0, 1, 4, 0, 0, 0, 0];
    p.extend_from_slice(
        &u16::try_from(hbh.len() + tcp_hdr.len())
            .expect("len")
            .to_be_bytes(),
    );
    p.push(0); // next header: hop-by-hop
    p.push(57);
    p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8].repeat(4));
    p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p.extend_from_slice(&hbh);
    p.extend_from_slice(&tcp_hdr);
    let fp = tcp::tcp_fingerprint(&p).expect("fp");
    assert_eq!(fp.kind, FingerprintKind::TcpSyn);
    // 64800 = 45 * 1440, the MSS of a 1500-byte IPv6 MTU: p0f writes it as mss*45.
    assert_eq!(fp.value, "6:64:0:1460:mss*45,7:mss,sok,ts,nop,ws:flow:0");
    assert_eq!(fp.detail("ipv6_ext_headers"), Some(&serde_json::json!([0])));
}

#[test]
fn non_syn_and_garbage_packets_are_errors() {
    let pkt = build_ipv4_tcp(64, true, 1, flags::ACK, 1, 1, 100, &[], &[]);
    assert!(tcp::tcp_fingerprint(&pkt).is_err());
    assert!(tcp::parse_packet(&[0x45, 0, 0]).is_err());
    assert!(tcp::parse_packet(&[0x99; 60]).is_err());
    // Malformed option length is a quirk, not an error.
    let pkt = build_ipv4_tcp(64, true, 1, flags::SYN, 1, 0, 100, &[2, 9, 5, 0xb4], &[]);
    let s = tcp::signature(&tcp::parse_packet(&pkt).expect("parse"));
    assert!(s.quirks.contains(&"bad".to_owned()));
}

#[cfg(feature = "ja4plus")]
#[test]
fn ja4t_hand_derived() {
    let pkt = build_ipv4_tcp(
        64,
        true,
        0x1234,
        flags::SYN,
        1000,
        0,
        64240,
        &LINUX_OPTS,
        &[],
    );
    let fp = tcp::ja4t_fingerprint(&pkt).expect("ja4t");
    assert_eq!(fp.kind, FingerprintKind::Ja4t);
    assert_eq!(fp.value, "64240_2-4-8-1-3_1460_7");
    let pkt = build_ipv4_tcp(64, true, 0, flags::SYN | flags::ACK, 1, 2, 65160, &[], &[]);
    let fp = tcp::ja4t_fingerprint(&pkt).expect("ja4ts");
    assert_eq!(fp.kind, FingerprintKind::Ja4ts);
    assert_eq!(fp.value, "65160_00_00_00");
}

#[test]
fn http_client_and_server_fingerprints() {
    let req =
        b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: gzip\r\n\r\n";
    let head = parse_head(req, &HttpLimits::default()).expect("parse");
    let fp = http::http_client_fingerprint(&head);
    assert_eq!(fp.kind, FingerprintKind::HttpClientHeaders);
    assert_eq!(
        fp.raw_string.as_deref(),
        Some("Host,User-Agent,Accept-Encoding")
    );
    assert_eq!(
        fp.detail("user_agent"),
        Some(&serde_json::json!("Mozilla/5.0"))
    );
    let lower = parse_head(
        b"GET / HTTP/1.1\r\nhost: a\r\nuser-agent: x\r\naccept-encoding: br\r\n\r\n",
        &HttpLimits::default(),
    )
    .expect("parse");
    let o1 = http::header_order(&head.names());
    let o2 = http::header_order(&lower.names());
    assert_eq!(o1.order_hash, o2.order_hash);
    assert_ne!(o1.casing_hash, o2.casing_hash);

    let resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: x\r\nContent-Type: text/html\r\n\r\n";
    let head = parse_head(resp, &HttpLimits::default()).expect("parse");
    let fp = http::http_server_fingerprint(&head);
    assert_eq!(fp.raw_string.as_deref(), Some("Server,Date,Content-Type"));
    assert_eq!(fp.detail("status"), Some(&serde_json::json!("200")));
}

/// JA4H (JA4+). Sections a and b reproduce published examples of the JA4+ README (IcedID,
/// Cobalt Strike, LummaC2); their header lists were recovered by SHA-256 pre-image search.
/// Cookie sections are hand-derived.
#[cfg(feature = "ja4plus")]
#[test]
fn ja4h_reproduces_published_sections() {
    let h = |raw: &[u8]| {
        let head = parse_head(raw, &HttpLimits::default()).expect("parse");
        http::ja4h_from_head(&head).expect("request")
    };
    let icedid =
        h(b"GET /x HTTP/1.1\r\nConnection: Keep-Alive\r\nHost: a\r\nCookie: __gads=1\r\n\r\n");
    assert!(
        icedid.ja4h.starts_with("ge11cn020000_9ed1ff1f7b03_"),
        "{}",
        icedid.ja4h
    );
    let cs = h(b"GET / HTTP/1.1\r\nAccept: */*\r\nHost: a\r\nAccept-Encoding: gzip\r\nUser-Agent: x\r\nConnection: close\r\nCache-Control: no-cache\r\nCookie: a=b\r\n\r\n");
    assert!(
        cs.ja4h.starts_with("ge11cn060000_4e59edc1297a_"),
        "{}",
        cs.ja4h
    );
    let lumma = h(b"POST /api HTTP/1.1\r\nConnection: Keep-Alive\r\nContent-Type: x\r\nUser-Agent: y\r\nContent-Length: 3\r\nHost: z\r\n\r\n");
    assert_eq!(
        lumma.ja4h,
        "po11nn050000_d253db9d024b_000000000000_000000000000"
    );

    let j = h(b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: y\r\nAccept-Language: en-US,en;q=0.9\r\nCookie: b=2; a=1\r\nReferer: z\r\n\r\n");
    assert_eq!(
        j.ja4h,
        "ge11cr03enus_ea59799162d6_1eb7c54d5283_06beefe2b477"
    );
    assert_eq!(
        j.ja4h_r,
        "ge11cr03enus_Host,User-Agent,Accept-Language_a,b_a=1,b=2"
    );
    assert_eq!(
        j.ja4h_ro,
        "ge11cr03enus_Host,User-Agent,Accept-Language_b,a_b=2,a=1"
    );

    // HTTP/2 header list: pseudo-headers are skipped.
    let hdrs = vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":path".to_vec(), b"/".to_vec()),
        (b"user-agent".to_vec(), b"x".to_vec()),
    ];
    assert!(
        http::ja4h("GET", "20", &hdrs)
            .ja4h
            .starts_with("ge20nn010000_")
    );
}

#[test]
fn registry_routes_material_to_methods() {
    let reg = Registry::default();
    let ch = build::client_hello(0x0303, &[0; 32], &[], &[0x1301], &[0], &[build::sni(b"x")]);
    let kinds: Vec<FingerprintKind> = reg
        .fingerprints(&Material::TlsClientHello {
            bytes: ch,
            flavor: Default::default(),
            transport: Default::default(),
        })
        .into_iter()
        .map(|f| f.kind)
        .collect();
    assert_eq!(kinds, vec![FingerprintKind::Ja3, FingerprintKind::Ja4]);

    let pkt = build_ipv4_tcp(64, true, 1, flags::SYN, 1, 0, 100, &LINUX_OPTS, &[]);
    let fps = reg.fingerprints(&Material::TcpPacket { bytes: pkt });
    assert_eq!(fps.first().map(|f| f.kind), Some(FingerprintKind::TcpSyn));
    assert_eq!(fps.len(), if cfg!(feature = "ja4plus") { 2 } else { 1 });

    let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    let fps = reg.fingerprints(&Material::HttpRequest { bytes: req });
    assert_eq!(fps.len(), if cfg!(feature = "ja4plus") { 2 } else { 1 });

    let pre = Http2ClientPreface {
        settings: vec![(1, 65536)],
        window_update: None,
        priorities: vec![Http2Priority {
            stream_id: 3,
            exclusive: false,
            depends_on: 0,
            weight: 0,
        }],
        pseudo_headers: vec![":method".into()],
    };
    let fps = reg.fingerprints(&Material::Http2Client { preface: pre });
    assert_eq!(
        fps.first().and_then(|f| f.raw_string.clone()).as_deref(),
        Some("1:65536|00|3:0:0:1|m")
    );

    // Parse failures are reported with their kind, not dropped silently.
    let all = reg.compute_all(&Material::SshClient {
        bytes: vec![0, 0, 0, 1],
    });
    assert_eq!(all.len(), 1);
    assert!(matches!(
        all.first(),
        Some((FingerprintKind::Hassh, Err(_)))
    ));

    // Material round-trips through serde (the bus carries it as JSON).
    let m = Material::Favicon {
        bytes: vec![1, 2, 3],
    };
    let json = serde_json::to_string(&m).expect("json");
    let back: Material = serde_json::from_str(&json).expect("back");
    assert_eq!(back, m);
    assert!(json.contains("\"type\":\"favicon\""));
}
