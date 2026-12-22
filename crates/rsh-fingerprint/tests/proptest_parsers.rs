//! Hostile-input properties: arbitrary bytes, every truncation of valid material and random
//! byte edits of valid material go through every parser and the registry without panicking.

use std::sync::OnceLock;

use proptest::prelude::*;
use rsh_fingerprint::http::{self, HttpLimits};
use rsh_fingerprint::http2::{Http2ClientPreface, Http2Priority};
use rsh_fingerprint::jarm::{self, JarmAnswer};
use rsh_fingerprint::ssh::{self, KexInit, SshLimits};
use rsh_fingerprint::tls::{
    self, ClientHello, HelloFlavor, Ja4Transport, ServerHello, TlsLimits, build, ext,
};
use rsh_fingerprint::{Material, Registry, tcp, x509};

fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::default)
}

fn tight_tls() -> TlsLimits {
    TlsLimits {
        max_handshake_len: 96,
        max_records: 2,
        max_extensions: 3,
    }
}

/// Feeds `bytes` to every byte-level parser, fingerprint function and registry entry.
fn exercise(bytes: &[u8]) {
    for flavor in [HelloFlavor::Tls, HelloFlavor::Dtls] {
        for limits in [TlsLimits::default(), tight_tls()] {
            if let Ok(ch) = ClientHello::parse_with(bytes, flavor, &limits) {
                let _ = tls::ja3(&ch);
                let _ = tls::ja3n(&ch);
                let _ = tls::ja4(&ch, Ja4Transport::for_flavor(flavor));
                let _ = tls::ja4(&ch, Ja4Transport::Quic);
                let _ = tls::ja3_fingerprint(&ch);
            }
            if let Ok(sh) = ServerHello::parse_with(bytes, flavor, &limits) {
                let _ = tls::ja3s(&sh);
                let _ = tls::ja3s_fingerprint(&sh);
                #[cfg(feature = "ja4plus")]
                let _ = tls::ja4s(&sh, Ja4Transport::Tcp);
            }
            let _ = tls::handshake_messages(bytes, &limits);
        }
    }
    let ssh_tight = SshLimits {
        max_packet_len: 64,
        max_banner_line: 16,
        max_preamble_lines: 1,
    };
    for limits in [SshLimits::default(), ssh_tight] {
        let _ = ssh::parse_stream_start(bytes, &limits);
        let _ = KexInit::parse_packet(bytes, &limits);
    }
    if let Ok(k) = KexInit::parse(bytes) {
        let _ = ssh::hassh_fingerprint(&k, Some("x"));
        let _ = ssh::hassh_server_fingerprint(&k, None);
    }
    let _ = KexInit::parse_payload(bytes);
    for limits in [
        HttpLimits::default(),
        HttpLimits {
            max_head_len: 32,
            max_headers: 2,
        },
    ] {
        if let Ok(head) = http::parse_head(bytes, &limits) {
            let _ = http::http_client_fingerprint(&head);
            let _ = http::http_server_fingerprint(&head);
            #[cfg(feature = "ja4plus")]
            let _ = http::ja4h_from_head(&head);
        }
    }
    let _ = http::favicon_mmh3(bytes);
    if let Ok(p) = tcp::parse_packet(bytes) {
        let s = tcp::signature(&p);
        let _ = (s.signature(), s.p0f_raw());
        #[cfg(feature = "ja4plus")]
        let _ = tcp::ja4t(&p);
    }
    if let Ok(c) = x509::parse_certificate(bytes) {
        let _ = x509::x509_shape_fingerprint(&c);
        #[cfg(feature = "ja4plus")]
        let _ = x509::ja4x(&c);
    }
    let _ = x509::pem_certificates(&String::from_utf8_lossy(bytes));
    let _ = jarm::probe_answer(&JarmAnswer::Data {
        bytes: bytes.to_vec(),
    });
    for m in materials(bytes) {
        let _ = registry().compute_all(&m);
    }
}

fn materials(bytes: &[u8]) -> Vec<Material> {
    let b = bytes.to_vec();
    vec![
        Material::TlsClientHello {
            bytes: b.clone(),
            flavor: HelloFlavor::Tls,
            transport: Ja4Transport::Tcp,
        },
        Material::TlsClientHello {
            bytes: b.clone(),
            flavor: HelloFlavor::Dtls,
            transport: Ja4Transport::Dtls,
        },
        Material::TlsServerHello {
            bytes: b.clone(),
            flavor: HelloFlavor::Tls,
            transport: Ja4Transport::Tcp,
        },
        Material::Certificate { der: b.clone() },
        Material::SshClient { bytes: b.clone() },
        Material::SshServer { bytes: b.clone() },
        Material::HttpRequest { bytes: b.clone() },
        Material::HttpResponse { bytes: b.clone() },
        Material::Favicon { bytes: b.clone() },
        Material::TcpPacket { bytes: b.clone() },
        Material::Http2ClientBytes { bytes: b.clone() },
        Material::Http2ServerBytes { bytes: b.clone() },
        Material::Dhcp { bytes: b.clone() },
        Material::Ntp {
            payload: b.clone(),
            first_packet_unix_secs: 0,
        },
        Material::JarmAnswers {
            answers: vec![JarmAnswer::Data { bytes: b }; 10],
        },
    ]
}

/// Valid material of every kind, used as seeds for truncation and mutation.
fn seeds() -> &'static Vec<Vec<u8>> {
    static S: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    S.get_or_init(|| {
        let ch = build::client_hello(
            0x0303,
            &[7; 32],
            &[1; 32],
            &[0x0a0a, 0x1301, 0x1302, 0xc02b],
            &[0],
            &[
                build::extension(0x0a0a, &[]),
                build::sni(b"lab.example"),
                build::alpn(&[b"h2", b"http/1.1"]),
                build::u16_list_ext(ext::SUPPORTED_GROUPS, &[0x1a1a, 0x001d, 0x0017]),
                build::u16_list_ext(ext::SIGNATURE_ALGORITHMS, &[0x0403, 0x0804]),
                build::u16_list8_ext(ext::SUPPORTED_VERSIONS, &[0x0304, 0x0303]),
            ],
        );
        let sh = build::server_hello(
            0x0303,
            &[9; 32],
            &[1; 32],
            0x1301,
            Some(&[
                build::extension(ext::SUPPORTED_VERSIONS, &[0x03, 0x04]),
                build::extension(0x0033, &[0, 0x1d, 0, 2, 1, 2]),
            ]),
        );
        let kex = ssh::build_kexinit_payload(
            &[3; 16],
            &[
                b"curve25519-sha256,diffie-hellman-group14-sha256",
                b"ssh-ed25519,rsa-sha2-512",
                b"aes128-ctr",
                b"aes128-ctr",
                b"hmac-sha2-256",
                b"hmac-sha2-256",
                b"none",
                b"none",
                b"",
                b"",
            ],
            false,
        );
        let mut ssh_stream = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        ssh_stream.extend_from_slice(&ssh::build_packet(&kex));
        let opts = [
            2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ];
        let ck = rcgen::generate_simple_self_signed(vec!["lab.example".to_owned()]).ok();
        let cert = ck.map(|c| c.cert.der().to_vec()).unwrap_or_default();
        vec![
            build::record(0x16, 0x0301, &ch),
            ch,
            build::record(0x16, 0x0303, &sh),
            sh,
            ssh_stream,
            kex,
            b"GET /a HTTP/1.1\r\nHost: x\r\nCookie: a=1; b\r\nAccept-Language: fr\r\n\r\n".to_vec(),
            b"HTTP/1.1 301 Moved\r\nServer: s\r\n folded\r\nLocation: /\r\n\r\n".to_vec(),
            tcp::build_ipv4_tcp(64, true, 0, tcp::flags::SYN, 1, 0, 64240, &opts, &[]),
            cert,
            // An HTTP/2 client preface with one request, and a server's answer to it.
            [
                &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
                &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100],
                &[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84],
            ]
            .concat(),
            [
                &[0, 0, 0, 4, 0, 0, 0, 0, 0][..],
                &[0, 0, 0, 4, 1, 0, 0, 0, 0],
                &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88],
            ]
            .concat(),
        ]
    })
}

#[test]
fn every_truncation_of_valid_material_is_handled() {
    for (i, seed) in seeds().iter().enumerate() {
        // The seed itself must be valid material for at least one fingerprint, otherwise
        // truncating it would only exercise the error paths.
        let ok = materials(seed)
            .iter()
            .filter(|m| !matches!(m, Material::Favicon { .. } | Material::JarmAnswers { .. }))
            .any(|m| !registry().fingerprints(m).is_empty());
        assert!(ok, "seed {i} yields no fingerprint");
        for n in 0..=seed.len() {
            exercise(seed.get(..n).unwrap_or(&[]));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        exercise(&bytes);
    }

    #[test]
    fn arbitrary_bytes_behind_plausible_first_bytes(
        first in prop::sample::select(vec![0x16u8, 0x01, 0x02, 0x14, 0x30, 0x45, 0x60, b'S', b'G', b'H']),
        rest in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let mut bytes = vec![first];
        bytes.extend_from_slice(&rest);
        exercise(&bytes);
    }

    #[test]
    fn mutated_valid_material_never_panics(
        which in 0usize..64,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..6),
    ) {
        let all = seeds();
        let mut bytes = all.get(which % all.len().max(1)).cloned().unwrap_or_default();
        let len = bytes.len();
        if len > 0 {
            for (i, v) in edits {
                if let Some(b) = bytes.get_mut(i % len) {
                    *b = v;
                }
            }
        }
        exercise(&bytes);
    }

    #[test]
    fn jarm_hash_of_arbitrary_answers(
        answers in proptest::collection::vec(
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..300)
                    .prop_map(|bytes| JarmAnswer::Data { bytes }),
                Just(JarmAnswer::Timeout),
                Just(JarmAnswer::Failed),
            ],
            0..12,
        ),
        raw in ".{0,200}",
    ) {
        // Three characters per answer plus 32 (62 for the standard ten answers), or 62 zeros
        // when any probe timed out.
        let j = jarm::jarm_from_answers(&answers);
        if answers.iter().any(|a| matches!(a, JarmAnswer::Timeout)) {
            prop_assert_eq!(j.hash, "0".repeat(62));
        } else {
            prop_assert_eq!(j.hash.len(), 3 * j.raw.split(',').count() + 32);
        }
        let h = jarm::jarm_hash(&raw);
        prop_assert_eq!(h.len(), 3 * raw.split(',').count() + 32);
        prop_assert!(h.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn http2_notation_of_arbitrary_preface(
        settings in proptest::collection::vec((any::<u16>(), any::<u32>()), 0..10),
        window_update in proptest::option::of(any::<u32>()),
        prio in proptest::collection::vec((any::<u32>(), any::<bool>(), any::<u32>(), any::<u8>()), 0..6),
        pseudo in proptest::collection::vec("[:a-z]{0,10}", 0..6),
    ) {
        let preface = Http2ClientPreface {
            settings,
            window_update,
            priorities: prio
                .into_iter()
                .map(|(stream_id, exclusive, depends_on, weight)| Http2Priority {
                    stream_id, exclusive, depends_on, weight,
                })
                .collect(),
            pseudo_headers: pseudo,
        };
        let fps = registry().fingerprints(&Material::Http2Client { preface });
        prop_assert_eq!(fps.len(), 1);
    }
}
