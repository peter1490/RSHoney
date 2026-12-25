//! Interoperability with `openssl s_client` for the CCM, ARIA and Camellia suites and the
//! secp521r1 and x448 groups: every one of them must complete a handshake and carry data in
//! both directions. A test whose tool, or tool feature, is missing says why and passes.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::peers::{openssl_or_skip, s_client};
use common::{After, Server, persona, pki};
use rsh_tls::codes::{CipherSuite, NamedGroup, ProtocolVersion};
use rsh_tls::persona::{DhParamsRule, DheRules, NoCommonFfdhe};
use rsh_tls::{PersonaWarning, TlsPersona};

/// The TLS 1.2 suites: code and OpenSSL name.
const SUITES: &[(u16, &str)] = &[
    (0xc09c, "AES128-CCM"),
    (0xc09d, "AES256-CCM"),
    (0xc09e, "DHE-RSA-AES128-CCM"),
    (0xc09f, "DHE-RSA-AES256-CCM"),
    (0xc0a0, "AES128-CCM8"),
    (0xc0a1, "AES256-CCM8"),
    (0xc0a2, "DHE-RSA-AES128-CCM8"),
    (0xc0a3, "DHE-RSA-AES256-CCM8"),
    (0xc0ac, "ECDHE-ECDSA-AES128-CCM"),
    (0xc0ad, "ECDHE-ECDSA-AES256-CCM"),
    (0xc0ae, "ECDHE-ECDSA-AES128-CCM8"),
    (0xc0af, "ECDHE-ECDSA-AES256-CCM8"),
    (0xc050, "ARIA128-GCM-SHA256"),
    (0xc051, "ARIA256-GCM-SHA384"),
    (0xc052, "DHE-RSA-ARIA128-GCM-SHA256"),
    (0xc053, "DHE-RSA-ARIA256-GCM-SHA384"),
    (0xc05c, "ECDHE-ECDSA-ARIA128-GCM-SHA256"),
    (0xc05d, "ECDHE-ECDSA-ARIA256-GCM-SHA384"),
    (0xc060, "ECDHE-ARIA128-GCM-SHA256"),
    (0xc061, "ECDHE-ARIA256-GCM-SHA384"),
    (0x0041, "CAMELLIA128-SHA"),
    (0x0084, "CAMELLIA256-SHA"),
    (0x0045, "DHE-RSA-CAMELLIA128-SHA"),
    (0x0088, "DHE-RSA-CAMELLIA256-SHA"),
    (0x00ba, "CAMELLIA128-SHA256"),
    (0x00c0, "CAMELLIA256-SHA256"),
    (0x00be, "DHE-RSA-CAMELLIA128-SHA256"),
    (0x00c4, "DHE-RSA-CAMELLIA256-SHA256"),
    (0xc072, "ECDHE-ECDSA-CAMELLIA128-SHA256"),
    (0xc073, "ECDHE-ECDSA-CAMELLIA256-SHA384"),
    (0xc076, "ECDHE-RSA-CAMELLIA128-SHA256"),
    (0xc077, "ECDHE-RSA-CAMELLIA256-SHA384"),
];

/// True if this OpenSSL build can offer `name` at all.
fn offers(tool: &Path, name: &str) -> bool {
    Command::new(tool)
        .args(["ciphers", "-s", &format!("{name}:@SECLEVEL=0")])
        .output()
        .is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split(':')
                .any(|c| c.trim() == name)
        })
}

/// The interop persona with only `suites` and `groups` below TLS 1.3, plus DHE parameters.
fn only(versions: &[ProtocolVersion], suites: &[u16], groups: &[u16]) -> TlsPersona {
    let mut p = persona("illustrative-interop.yaml");
    p.versions = versions.to_vec();
    p.cipher_suites = suites.iter().map(|c| CipherSuite(*c)).collect();
    p.groups = groups.iter().map(|g| NamedGroup(*g)).collect();
    p.dhe = Some(DheRules {
        params: DhParamsRule::Named {
            group: NamedGroup(256),
        },
        negotiate_ffdhe: false,
        on_no_common_ffdhe: NoCommonFfdhe::SkipDhe,
        pad_public_value: true,
        exponent_bits: 0,
        anonymous: Vec::new(),
    });
    p
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => panic!("client thread: {e}"),
    }
}

/// Handshake and several echoed lines of different lengths (CBC padding and record
/// boundaries), then a clean close.
async fn converse(
    tool: &Path,
    persona: TlsPersona,
    args: &[&str],
) -> (String, rsh_tls::HandshakeInfo) {
    let mut server = Server::start(persona, pki().identity.clone(), After::Echo).await;
    let port = server.port();
    let tool: PathBuf = tool.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let lines: Vec<String> = [1usize, 7, 8, 15, 16, 17, 900]
        .iter()
        .map(|n| format!("{}-{n}", "x".repeat(*n)))
        .collect();
    let sent: Vec<u8> = lines
        .iter()
        .flat_map(|l| format!("{l}\n").into_bytes())
        .collect();
    let (ok, output) = blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut client = s_client(&tool, port, &args);
        for line in &lines {
            client.send(format!("{line}\n").as_bytes());
            client.wait_for(line);
        }
        client.finish()
    })
    .await;
    assert!(ok, "s_client failed:\n{output}");
    let o = server.next(&output).await;
    let info = match o.result {
        Ok(i) => i,
        Err(e) => panic!("server: {:?}\n{output}", e.kind),
    };
    assert_eq!(o.received, sent, "{output}");
    (output, info)
}

#[tokio::test]
async fn every_ccm_aria_and_camellia_suite_completes_a_handshake() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (code, name) in SUITES {
        if !offers(&tool, name) {
            eprintln!("SKIP: this OpenSSL does not offer {name}");
            continue;
        }
        let p = only(&[ProtocolVersion::TLS12], &[*code], &[29, 23]);
        assert!(
            !p.validate()
                .expect("valid persona")
                .iter()
                .any(|w| matches!(w, PersonaWarning::UnimplementedCipherSuite { .. })),
            "{name}"
        );
        let cipher = format!("{name}:@SECLEVEL=0");
        let (out, info) = converse(&tool, p, &["-tls1_2", "-cipher", &cipher]).await;
        assert_eq!(info.cipher_suite, CipherSuite(*code), "{name}");
        assert!(out.contains(name), "{name}:\n{out}");
    }
}

#[tokio::test]
async fn the_sha1_camellia_suites_work_below_tls12() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (flag, version) in [
        ("-tls1", ProtocolVersion::TLS10),
        ("-tls1_1", ProtocolVersion::TLS11),
    ] {
        for (code, name) in [(0x0041, "CAMELLIA128-SHA"), (0x0084, "CAMELLIA256-SHA")] {
            if !offers(&tool, name) {
                eprintln!("SKIP: this OpenSSL does not offer {name}");
                continue;
            }
            let cipher = format!("{name}:@SECLEVEL=0");
            let p = only(&[version], &[code], &[29, 23]);
            let (_, info) = converse(&tool, p, &[flag, "-cipher", &cipher]).await;
            assert_eq!(info.version, version, "{name}");
            assert_eq!(info.cipher_suite, CipherSuite(code), "{name}");
        }
    }
}

#[tokio::test]
async fn the_tls13_ccm_suites_complete_a_handshake() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (code, name) in [
        (0x1304, "TLS_AES_128_CCM_SHA256"),
        (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    ] {
        let p = only(&[ProtocolVersion::TLS13], &[code], &[29]);
        let (out, info) = converse(
            &tool,
            p,
            &[
                "-tls1_3",
                "-ciphersuites",
                name,
                "-cipher",
                "DEFAULT:@SECLEVEL=0",
            ],
        )
        .await;
        assert_eq!(info.cipher_suite, CipherSuite(code), "{name}");
        assert!(out.contains(name), "{name}:\n{out}");
    }
}

#[tokio::test]
async fn secp521r1_and_x448_complete_a_handshake() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (code, name) in [(25u16, "P-521"), (30, "X448")] {
        // TLS 1.3 with a key share for the group at once.
        let p = only(&[ProtocolVersion::TLS13], &[0x1301], &[code]);
        let (_, info) = converse(&tool, p, &["-tls1_3", "-groups", name]).await;
        assert_eq!(info.group, Some(NamedGroup(code)), "{name}");
        assert!(!info.hello_retry, "{name}");

        // TLS 1.3 by way of a HelloRetryRequest: the first share is for P-256.
        let p = only(&[ProtocolVersion::TLS13], &[0x1301], &[code]);
        let groups = format!("P-256:{name}");
        let (_, info) = converse(&tool, p, &["-tls1_3", "-groups", &groups]).await;
        assert_eq!(info.group, Some(NamedGroup(code)), "{name}");
        assert!(info.hello_retry, "{name}");

        // TLS 1.2 ECDHE.
        let p = only(&[ProtocolVersion::TLS12], &[0xc02f], &[code]);
        let (out, info) = converse(&tool, p, &["-tls1_2", "-groups", name]).await;
        assert_eq!(info.group, Some(NamedGroup(code)), "{name}");
        // OpenSSL 3.5 names the line "Peer Temp Key".
        assert!(out.contains(" Temp Key:"), "{name}:\n{out}");
    }
}
