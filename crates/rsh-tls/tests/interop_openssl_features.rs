//! Interoperability with `openssl s_client` for the parts of the engine a plain handshake does
//! not reach: finite-field DH, resumption, renegotiation, key update and certificate
//! timestamps. Every test skips (passes with a note) when the tool is missing.

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use common::peers::{Process, openssl_or_skip, s_client};
use common::{
    After, Outcome, Server, chain_template, persona, pki, scratch_dir, unique, with_psk_resumption,
};
use rsh_tls::cert::{self, CertExtension, SctSignature, SctSpec, SctTime};
use rsh_tls::codes::{CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme};
use rsh_tls::persona::{
    AnonymousDhParams, DhParamsRule, DheRules, HelloRequestRule, NoCommonFfdhe, Reaction,
    RenegotiationPolicy, TicketUse,
};
use rsh_tls::{ExtensionRule, RenegotiationOutcome, ServerIdentity, TlsPersona};

/// Every TLS ≤ 1.2 DHE suite: OpenSSL name and code.
const DHE_SUITES: &[(&str, u16)] = &[
    ("DHE-RSA-AES128-GCM-SHA256", 0x009e),
    ("DHE-RSA-AES256-GCM-SHA384", 0x009f),
    ("DHE-RSA-CHACHA20-POLY1305", 0xccaa),
    ("DHE-RSA-AES128-SHA256", 0x0067),
    ("DHE-RSA-AES256-SHA256", 0x006b),
    ("DHE-RSA-AES128-SHA", 0x0033),
    ("DHE-RSA-AES256-SHA", 0x0039),
];

fn interop() -> TlsPersona {
    persona("illustrative-interop.yaml")
}

fn ffdhe(codes: &[u16]) -> Vec<NamedGroup> {
    codes.iter().map(|c| NamedGroup(*c)).collect()
}

/// The interop persona with the DHE suites and `params`.
fn dhe_persona(params: DhParamsRule, negotiate_ffdhe: bool) -> TlsPersona {
    let mut p = interop();
    p.cipher_suites
        .extend(DHE_SUITES.iter().map(|(_, c)| CipherSuite(*c)));
    p.dhe = Some(DheRules {
        params,
        negotiate_ffdhe,
        on_no_common_ffdhe: NoCommonFfdhe::SkipDhe,
        pad_public_value: true,
        exponent_bits: 0,
        anonymous: Vec::new(),
    });
    p
}

fn named(group: u16) -> DhParamsRule {
    DhParamsRule::Named {
        group: NamedGroup(group),
    }
}

/// Runs a blocking client on its own thread so that the server keeps running.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => panic!("client thread: {e}"),
    }
}

/// Sends a line and waits for the server to echo it.
fn ping(client: &mut Process) {
    client.send(b"ping\n");
    client.wait_for("ping");
}

/// Handshake, one echo, clean close. Returns what the client printed and what the server saw.
async fn converse(server: &mut Server, tool: PathBuf, args: &[&str]) -> (String, Outcome) {
    let port = server.port();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let (ok, output) = blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut client = s_client(&tool, port, &args);
        ping(&mut client);
        client.finish()
    })
    .await;
    assert!(ok, "s_client failed:\n{output}");
    let o = server.next(&output).await;
    if let Err(e) = &o.result {
        panic!("server: {:?}\n{output}", e.kind);
    }
    assert_eq!(o.received, b"ping\n", "{output}");
    (output, o)
}

fn info(o: &Outcome) -> &rsh_tls::HandshakeInfo {
    match &o.result {
        Ok(i) => i,
        Err(e) => panic!("server: {:?}", e.kind),
    }
}

// ----- Encrypt-then-MAC -----

#[tokio::test]
async fn encrypt_then_mac_with_cbc_suites_in_every_legacy_version_and_on_resumption() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut persona = resuming(true, false);
    persona.server_hello.tls12_extensions.push(ExtensionRule {
        ext_type: rsh_tls::codes::ExtensionType(22),
        when: rsh_tls::persona::When::IfOffered,
        data: None,
    });
    persona.validate().expect("valid persona");
    let mut server = Server::start(persona, pki().identity.clone(), After::Echo).await;
    const SEEN: &str = "TLS server extension \"encrypt-then-mac\" (id=22), len=0";
    for (version, cipher) in [
        ("-tls1_2", "ECDHE-RSA-AES128-SHA"),
        ("-tls1_2", "ECDHE-ECDSA-AES256-SHA384"),
        ("-tls1_1", "ECDHE-RSA-AES256-SHA:@SECLEVEL=0"),
        // TLS 1.0: the IV is chained and the MAC covers the ciphertext alone.
        ("-tls1", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"),
    ] {
        let args = [version, "-cipher", cipher, "-tlsextdebug"];
        let (one, two, out) = offer_again(&mut server, &tool, &args, &args).await;
        assert!(!info(&one).resumed, "{version} {cipher}");
        assert!(info(&two).resumed, "{version} {cipher}:\n{out}");
        assert!(out.contains(SEEN), "{version} {cipher}:\n{out}");
    }
    // An AEAD suite has no MAC to move, and a client that does not offer it gets MtE.
    for args in [
        [
            "-tls1_2",
            "-cipher",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "-tlsextdebug",
        ],
        ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA", "-no_etm"],
    ] {
        let mut all = args.to_vec();
        if all.last() == Some(&"-no_etm") {
            all.push("-tlsextdebug");
        }
        let (out, _) = converse(&mut server, tool.clone(), &all).await;
        assert!(!out.contains("encrypt-then-mac"), "{all:?}:\n{out}");
    }
}

// ----- Finite-field Diffie-Hellman -----

#[tokio::test]
async fn anonymous_suites_take_the_group_listed_for_their_strength() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut persona = dhe_persona(named(256), false);
    // ADH-AES128-SHA256 and ADH-AES256-SHA256.
    persona
        .cipher_suites
        .extend([CipherSuite(0x006c), CipherSuite(0x006d)]);
    let rules = persona.dhe.as_mut().expect("dhe");
    rules.anonymous = vec![
        AnonymousDhParams {
            max_key_bits: Some(128),
            params: named(257),
        },
        AnonymousDhParams {
            max_key_bits: None,
            params: named(258),
        },
    ];
    persona.validate().expect("valid persona");
    let mut server = Server::start(persona, pki().identity.clone(), After::Echo).await;
    for (cipher, bits) in [
        ("ADH-AES128-SHA256:@SECLEVEL=0", 3072),
        ("ADH-AES256-SHA256:@SECLEVEL=0", 4096),
        ("DHE-RSA-AES128-GCM-SHA256", 2048),
    ] {
        let (out, _) = converse(&mut server, tool.clone(), &["-tls1_2", "-cipher", cipher]).await;
        assert!(
            out.contains(&format!(" Temp Key: DH, {bits} bits")),
            "{cipher}:\n{out}"
        );
    }
}

#[tokio::test]
async fn dhe_every_suite_with_the_persona_group() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server = Server::start(
        dhe_persona(named(256), false),
        pki().identity.clone(),
        After::Echo,
    )
    .await;
    for (cipher, code) in DHE_SUITES {
        let (out, o) = converse(&mut server, tool.clone(), &["-tls1_2", "-cipher", cipher]).await;
        assert_eq!(info(&o).cipher_suite, CipherSuite(*code), "{cipher}");
        assert_eq!(info(&o).group, Some(NamedGroup(256)), "{cipher}");
        // OpenSSL 3.5 names the line "Peer Temp Key", earlier versions "Server Temp Key".
        assert!(out.contains(" Temp Key: DH, 2048 bits"), "{cipher}:\n{out}");
    }
}

#[tokio::test]
async fn dhe_in_tls10_and_tls11() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server = Server::start(
        dhe_persona(named(256), false),
        pki().identity.clone(),
        After::Echo,
    )
    .await;
    for (flag, version) in [
        ("-tls1", ProtocolVersion::TLS10),
        ("-tls1_1", ProtocolVersion::TLS11),
    ] {
        let (_, o) = converse(
            &mut server,
            tool.clone(),
            &[flag, "-cipher", "DHE-RSA-AES128-SHA:@SECLEVEL=0"],
        )
        .await;
        assert_eq!(info(&o).version, version);
        assert_eq!(info(&o).cipher_suite, CipherSuite(0x0033));
    }
}

/// The prime and generator of a DH group that OpenSSL knows by name.
fn openssl_dh_params(tool: &std::path::Path, group: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    // `genpkey -genparam` of OpenSSL 3.0 writes PEM even with `-outform DER`.
    let mut pem = Command::new(tool)
        .args(["genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt"])
        .arg(format!("group:{group}"))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let out = Command::new(tool)
        .args(["dhparam", "-outform", "DER"])
        .stdin(pem.stdout.take()?)
        .output()
        .ok()?;
    pem.wait().ok()?;
    // DHParameter ::= SEQUENCE { prime INTEGER, base INTEGER, ... } (PKCS #3).
    fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = b.split_first()?;
        if t != tag {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let mut len = 0usize;
            for _ in 0..(first & 0x7f) {
                let (&x, tail) = rest.split_first()?;
                len = len * 256 + usize::from(x);
                rest = tail;
            }
            len
        };
        (rest.len() >= len).then(|| rest.split_at(len))
    }
    let (seq, _) = tlv(&out.stdout, 0x30)?;
    let (p, rest) = tlv(seq, 0x02)?;
    let (g, _) = tlv(rest, 0x02)?;
    Some((p.to_vec(), g.to_vec()))
}

#[tokio::test]
async fn dhe_explicit_parameters_and_unpadded_public_value() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    // RFC 3526 group 14: not an RFC 7919 group, so it can only be sent as explicit values.
    let (p, g) = openssl_dh_params(&tool, "modp_2048").expect("modp_2048 parameters");
    let mut persona = dhe_persona(DhParamsRule::Explicit { p, g }, false);
    if let Some(d) = persona.dhe.as_mut() {
        d.pad_public_value = false;
    }
    let mut server = Server::start(persona, pki().identity.clone(), After::Echo).await;
    let (out, o) = converse(
        &mut server,
        tool,
        &["-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"],
    )
    .await;
    assert_eq!(info(&o).group, None);
    assert!(out.contains(" Temp Key: DH, 2048 bits"), "{out}");
}

#[tokio::test]
async fn dhe_with_negotiation_enabled_falls_back_to_the_persona_group() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    // OpenSSL never lists finite-field groups in a TLS 1.2 hello (the RFC 7919 selection
    // itself is covered by the scripted-client tests of the crate), so the persona's own
    // parameters apply even with `negotiate_ffdhe`.
    let mut p = dhe_persona(named(257), true);
    p.groups = ffdhe(&[29, 256]);
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let (out, o) = converse(
        &mut server,
        tool,
        &["-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"],
    )
    .await;
    assert_eq!(info(&o).group, Some(NamedGroup(257)));
    assert!(out.contains(" Temp Key: DH, 3072 bits"), "{out}");
}

#[tokio::test]
async fn tls13_every_ffdhe_group() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = interop();
    p.groups = ffdhe(&[256, 257, 258, 259, 260]);
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    for (group, code, bits) in [
        ("ffdhe2048", 256, 2048),
        ("ffdhe3072", 257, 3072),
        ("ffdhe4096", 258, 4096),
        ("ffdhe6144", 259, 6144),
        ("ffdhe8192", 260, 8192),
    ] {
        let (out, o) = converse(&mut server, tool.clone(), &["-tls1_3", "-groups", group]).await;
        assert_eq!(info(&o).group, Some(NamedGroup(code)), "{group}");
        assert!(!info(&o).hello_retry, "{group}");
        assert!(
            out.contains(&format!(" Temp Key: DH, {bits} bits")),
            "{group}:\n{out}"
        );
    }
}

#[tokio::test]
async fn tls13_hello_retry_to_an_ffdhe_group() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = interop();
    p.groups = ffdhe(&[257]);
    p.hello_retry.cookie_len = 16;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let (_, o) = converse(
        &mut server,
        tool,
        &["-tls1_3", "-groups", "P-256:ffdhe3072"],
    )
    .await;
    assert!(info(&o).hello_retry);
    assert_eq!(info(&o).group, Some(NamedGroup(257)));
}

// ----- TLS 1.2 resumption -----

/// The interop persona with resumption by ticket, by session ID, or both.
fn resuming(tickets: bool, ids: bool) -> TlsPersona {
    let mut p = interop();
    p.sessions.tls12_tickets = tickets;
    p.sessions.tls12_ticket_resumption = tickets;
    p.sessions.tls12_session_id_resumption = ids;
    p
}

fn session_file() -> String {
    scratch_dir("sessions")
        .join(format!("session-{}.pem", unique()))
        .display()
        .to_string()
}

/// A full handshake that saves its session, then one that offers it. Returns both outcomes
/// and what the second client printed.
async fn offer_again(
    server: &mut Server,
    tool: &std::path::Path,
    first: &[&str],
    second: &[&str],
) -> (Outcome, Outcome, String) {
    let file = session_file();
    let mut a = first.to_vec();
    a.extend(["-sess_out", &file]);
    let (out, one) = converse(server, tool.to_path_buf(), &a).await;
    assert!(out.contains("New, TLSv1."), "{out}");
    let mut b = second.to_vec();
    b.extend(["-sess_in", &file]);
    let (out, two) = converse(server, tool.to_path_buf(), &b).await;
    (one, two, out)
}

#[tokio::test]
async fn tls12_resumption_by_ticket() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server =
        Server::start(resuming(true, false), pki().identity.clone(), After::Echo).await;
    for cipher in [
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "AES256-SHA256",
        "ECDHE-RSA-AES128-SHA",
    ] {
        let args = ["-tls1_2", "-cipher", cipher];
        let (one, two, out) = offer_again(&mut server, &tool, &args, &args).await;
        assert!(!info(&one).resumed);
        assert!(info(&two).resumed, "{cipher}:\n{out}");
        // OpenSSL names the cipher's first version here (TLSv1.0 for the SHA-1 suites).
        assert!(out.contains("Reused, TLSv1."), "{cipher}:\n{out}");
        assert_eq!(info(&two).version, ProtocolVersion::TLS12);
        assert_eq!(info(&one).cipher_suite, info(&two).cipher_suite);
        assert!(info(&two).extended_master_secret);
        // The abbreviated handshake has no key exchange.
        assert_eq!(info(&two).group, None);
        assert_eq!(info(&two).signature_scheme, None);
    }
}

#[tokio::test]
async fn tls10_and_tls11_resumption() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server = Server::start(resuming(true, true), pki().identity.clone(), After::Echo).await;
    for flag in ["-tls1", "-tls1_1"] {
        let args = [flag, "-cipher", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"];
        let (_, two, out) = offer_again(&mut server, &tool, &args, &args).await;
        assert!(info(&two).resumed, "{flag}:\n{out}");
    }
}

#[tokio::test]
async fn tls12_resumption_by_session_id() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server =
        Server::start(resuming(false, true), pki().identity.clone(), After::Echo).await;
    let args = ["-tls1_2", "-no_ticket"];
    let (one, two, out) = offer_again(&mut server, &tool, &args, &args).await;
    assert!(info(&two).resumed, "{out}");
    assert!(out.contains("Reused, TLSv1.2"), "{out}");
    assert_eq!(
        info(&two).client_hello.session_id.len(),
        32,
        "{:?}",
        info(&one).client_hello.session_id
    );
}

#[tokio::test]
async fn tls12_reconnect_resumes_every_time() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (p, extra) in [
        (resuming(true, false), None),
        (resuming(false, true), Some("-no_ticket")),
    ] {
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let port = server.port();
        let tool = tool.clone();
        let (ok, out) = blocking(move || {
            let mut args = vec!["-tls1_2", "-reconnect"];
            args.extend(extra);
            let mut client = s_client(&tool, port, &args);
            for _ in 0..5 {
                client.wait_for("Reused, TLSv1.2");
            }
            client.finish()
        })
        .await;
        assert!(ok, "{out}");
        let mut resumed = 0;
        for _ in 0..6 {
            resumed += usize::from(server.info(&out).await.resumed);
        }
        assert_eq!(resumed, 5, "{out}");
    }
}

#[tokio::test]
async fn no_resumption_unless_the_persona_asks() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    // Tickets are issued, a cache is there, but the persona resumes nothing.
    let mut server = Server::start(interop(), pki().identity.clone(), After::Echo).await;
    for args in [&["-tls1_2"][..], &["-tls1_2", "-no_ticket"][..]] {
        let (_, two, out) = offer_again(&mut server, &tool, args, args).await;
        assert!(!info(&two).resumed, "{out}");
        assert!(out.contains("New, TLSv1.2"), "{out}");
    }
    assert!(server.cache.is_empty());
}

// ----- TLS 1.3 resumption -----

#[tokio::test]
async fn tls13_resumption_by_psk() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let p = with_psk_resumption(interop());
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    // Both hash lengths of the binder, and a suite that is not the first choice.
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ] {
        let args = ["-tls1_3", "-ciphersuites", suite];
        let (one, two, out) = offer_again(&mut server, &tool, &args, &args).await;
        assert!(!info(&one).resumed);
        assert!(info(&two).resumed, "{suite}:\n{out}");
        assert!(out.contains("Reused, TLSv1.3"), "{suite}:\n{out}");
        assert_eq!(info(&two).version, ProtocolVersion::TLS13);
        // Still with a key exchange, but no certificate or signature.
        assert!(info(&two).group.is_some());
        assert_eq!(info(&two).signature_scheme, None);
    }
}

#[tokio::test]
async fn tls13_resumption_after_a_hello_retry() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = with_psk_resumption(interop());
    p.groups = ffdhe(&[24]);
    p.hello_retry.cookie_len = 32;
    p.sessions.tls13_ticket_age_tolerance_ms = Some(30_000);
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    // The client's first key share is X25519, so both connections are asked to retry.
    let args = ["-tls1_3", "-groups", "X25519:P-384"];
    let (one, two, out) = offer_again(&mut server, &tool, &args, &args).await;
    assert!(info(&one).hello_retry);
    assert!(info(&two).hello_retry);
    assert!(info(&two).resumed, "{out}");
    assert!(out.contains("Reused, TLSv1.3"), "{out}");
}

#[tokio::test]
async fn tls13_single_use_and_unwanted_tickets() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    // Single use: the saved ticket works once.
    let mut p = with_psk_resumption(interop());
    p.sessions.tls13_ticket_use = TicketUse::SingleUse;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let file = session_file();
    let (_, one) = converse(&mut server, tool.clone(), &["-tls1_3", "-sess_out", &file]).await;
    assert!(!info(&one).resumed);
    // `-sess_out` would be rewritten by every ticket received, so only offer from here on.
    for expected in [true, false] {
        let (out, o) = converse(&mut server, tool.clone(), &["-tls1_3", "-sess_in", &file]).await;
        assert_eq!(info(&o).resumed, expected, "{out}");
    }

    // Tickets are issued by a persona that does not resume them.
    let mut server = Server::start(interop(), pki().identity.clone(), After::Echo).await;
    let (_, two, out) = offer_again(&mut server, &tool, &["-tls1_3"], &["-tls1_3"]).await;
    assert!(two.result.as_ref().is_ok_and(|i| !i.resumed), "{out}");
    assert!(out.contains("New, TLSv1.3"), "{out}");
    assert!(server.cache.is_empty());
}

// ----- Renegotiation -----

/// Handshake, echo, `R`, echo again. Returns the client's output and the server outcome.
async fn renegotiate(server: &mut Server, tool: PathBuf, args: &[&str]) -> (String, Outcome) {
    let port = server.port();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let (ok, output) = blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut client = s_client(&tool, port, &args);
        ping(&mut client);
        client.send(b"R\n");
        client.wait_for("RENEGOTIATING");
        // The second certificate verification is printed when the new flight arrives.
        client.wait_for("verify return:1");
        ping(&mut client);
        client.finish()
    })
    .await;
    assert!(ok, "s_client failed:\n{output}");
    let o = server.next(&output).await;
    assert_eq!(o.received, b"ping\nping\n", "{output}");
    (output, o)
}

fn renegotiating(policy: RenegotiationPolicy) -> TlsPersona {
    let mut p = interop();
    p.post_handshake.client_renegotiation = policy;
    p
}

fn assert_completed(o: &Outcome, suite: u16, secure: bool) {
    assert_eq!(o.renegotiations.len(), 1, "{:?}", o.renegotiations);
    let event = &o.renegotiations[0];
    assert_eq!(
        event.outcome,
        RenegotiationOutcome::Completed {
            cipher_suite: CipherSuite(suite),
            resumed: false,
            secure,
        }
    );
    assert!(
        event.client_hello.is_some(),
        "the renegotiation hello is kept"
    );
}

#[tokio::test]
async fn client_renegotiation_is_performed() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = renegotiating(RenegotiationPolicy::Secure);
    p.cipher_suites.extend([CipherSuite(0x009e)]);
    p.dhe = dhe_persona(named(256), false).dhe;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    for (flag, cipher, code) in [
        ("-tls1_2", "ECDHE-RSA-AES128-GCM-SHA256", 0xc02f),
        ("-tls1_2", "ECDHE-ECDSA-CHACHA20-POLY1305", 0xcca9),
        ("-tls1_2", "ECDHE-RSA-AES256-SHA384", 0xc028),
        ("-tls1_2", "AES128-GCM-SHA256", 0x009c),
        ("-tls1_2", "DHE-RSA-AES128-GCM-SHA256", 0x009e),
        ("-tls1_1", "AES128-SHA:@SECLEVEL=0", 0x002f),
        ("-tls1", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0", 0xc013),
    ] {
        let (_, o) = renegotiate(&mut server, tool.clone(), &[flag, "-cipher", cipher]).await;
        assert_completed(&o, code, true);
    }
}

#[tokio::test]
async fn renegotiation_keeps_the_persona_record_rules() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = renegotiating(RenegotiationPolicy::Secure);
    p.records.handshake_fragment = 100;
    p.records.max_fragment = 64;
    p.records.coalesce_handshake = false;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let (_, o) = renegotiate(&mut server, tool, &["-tls1_2"]).await;
    assert_eq!(o.renegotiations.len(), 1);
}

#[tokio::test]
async fn a_hello_request_makes_s_client_renegotiate() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    // The persona refuses the renegotiations it did not ask for.
    let mut p = renegotiating(RenegotiationPolicy::Refuse);
    p.post_handshake.hello_request = Some(HelloRequestRule {
        after_client_bytes: 5,
    });
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    for flag in ["-tls1_2", "-tls1_1", "-tls1"] {
        let port = server.port();
        let tool = tool.clone();
        let (ok, output) = blocking(move || {
            let args = [flag, "-cipher", "AES128-SHA:@SECLEVEL=0", "-msg"];
            let mut client = s_client(&tool, port, &args);
            // Five bytes make the request due; the echo follows it.
            ping(&mut client);
            // The new handshake, up to both its Finished messages. These `-msg` lines share
            // standard output with the echo, so none can be left over from the first one;
            // what goes to standard error has no order relative to the echo.
            for line in [
                "HelloRequest",
                "ServerHelloDone",
                ", Finished",
                ", Finished",
            ] {
                client.wait_for(line);
            }
            ping(&mut client);
            client.finish()
        })
        .await;
        assert!(ok, "s_client failed:\n{output}");
        let o = server.next(&output).await;
        assert_eq!(o.received, b"ping\nping\n", "{output}");
        assert_completed(&o, 0x002f, true);
        assert!(o.renegotiations[0].server_requested, "{output}");
    }
}

#[tokio::test]
async fn refused_renegotiation_is_reported_and_answered() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    for (warning, expected) in [
        (true, "no renegotiation"),
        (false, "alert handshake failure"),
    ] {
        let mut p = renegotiating(RenegotiationPolicy::Refuse);
        if !warning {
            p.post_handshake.renegotiation = Reaction::alert(40);
        }
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let port = server.port();
        let tool = tool.clone();
        let (_, out) = blocking(move || {
            let mut client = s_client(&tool, port, &["-tls1_2"]);
            ping(&mut client);
            client.send(b"R\n");
            client.wait_for("RENEGOTIATING");
            // Closing the input earlier could end the client before the answer is read.
            client.wait_for(expected);
            client.finish()
        })
        .await;
        assert!(out.contains(expected), "{out}");
        let o = server.next(&out).await;
        assert_eq!(o.received, b"ping\n");
        assert_eq!(o.renegotiations.len(), 1, "{out}");
        assert_eq!(
            o.renegotiations[0].outcome,
            RenegotiationOutcome::Refused {
                reason: "policy".to_owned()
            }
        );
        assert!(!o.renegotiations[0].client_hello_raw.is_empty());
    }
}

#[tokio::test]
async fn renegotiations_are_limited() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut p = renegotiating(RenegotiationPolicy::Secure);
    p.limits.max_renegotiations = 2;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let port = server.port();
    let (_, out) = blocking(move || {
        let mut client = s_client(&tool, port, &["-tls1_2"]);
        ping(&mut client);
        for _ in 0..2 {
            client.send(b"R\n");
            client.wait_for("RENEGOTIATING");
            client.wait_for("verify return:1");
            ping(&mut client);
        }
        client.send(b"R\n");
        client.wait_for("RENEGOTIATING");
        client.wait_for("no renegotiation");
        client.finish()
    })
    .await;
    assert!(out.contains("no renegotiation"), "{out}");
    let o = server.next(&out).await;
    assert_eq!(o.renegotiations.len(), 3, "{:?}", o.renegotiations);
    assert_eq!(
        o.renegotiations[2].outcome,
        RenegotiationOutcome::Refused {
            reason: "limit".to_owned()
        }
    );
}

// ----- TLS 1.3 key update -----

#[tokio::test]
async fn tls13_key_update() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let mut server = Server::start(interop(), pki().identity.clone(), After::Echo).await;
    let port = server.port();
    let (ok, out) = blocking(move || {
        let mut client = s_client(&tool, port, &["-tls1_3"]);
        ping(&mut client);
        // `k` updates the client's keys; `K` also asks the server to update its own.
        for command in [&b"k\n"[..], b"K\n", b"K\n", b"k\n"] {
            client.send(command);
            client.wait_for("KEYUPDATE");
            ping(&mut client);
        }
        client.finish()
    })
    .await;
    assert!(ok, "{out}");
    let o = server.next(&out).await;
    assert_eq!(o.received, b"ping\nping\nping\nping\nping\n", "{out}");
}

// ----- Signed certificate timestamps -----

/// An SCT the way a persona describes one: the reference's shape, random signature.
fn sct(log: u8) -> SctSpec {
    SctSpec::Generated {
        version: 0,
        log_id: hex::encode([log; 32]),
        timestamp: SctTime::AfterNotBefore { millis: 1500 },
        extensions_hex: String::new(),
        signature_algorithm: SignatureScheme(0x0403),
        signature: SctSignature::RandomEcdsa { bytes: 32 },
    }
}

#[tokio::test]
async fn certificate_timestamps_are_seen_by_openssl() {
    let Some(tool) = openssl_or_skip() else {
        return;
    };
    let env = common::now_env(5);
    let logs = scratch_dir("sct").join("no-logs.cnf");
    std::fs::write(&logs, "enabled_logs =\n").unwrap_or_else(|e| panic!("{e}"));
    let logs = logs.display().to_string();
    // One chain whose SCTs are in the certificate, one that sends them in the TLS extension.
    let mut template = chain_template("illustrative-chain-rsa.yaml");
    let embedded = {
        let mut t = template.clone();
        t.leaf.extensions.push(CertExtension::SctList {
            critical: false,
            scts: vec![sct(0x11), sct(0x22)],
        });
        cert::generate(&t, &env).unwrap_or_else(|e| panic!("{e}"))
    };
    template.send_root = false;
    let plain = cert::generate(&template, &env).unwrap_or_else(|e| panic!("{e}"));
    let list = cert::sct_list(&[sct(0x33), sct(0x44), sct(0x55)], 1_700_000_000, &env)
        .unwrap_or_else(|e| panic!("{e}"));
    let stapled = plain.certified_key().map(|k| k.with_sct_list(list));

    let mut p = interop();
    let rule = ExtensionRule::new(18); // signed_certificate_timestamp
    p.server_hello.tls12_extensions.push(rule.clone());
    p.encrypted_extensions.push(rule);

    // Each chain has its own root: trust it explicitly.
    for (chain, key, count) in [
        (&embedded, embedded.certified_key(), 2),
        (&plain, stapled, 3),
    ] {
        let root = scratch_dir("sct").join(format!("root-{}.pem", unique()));
        let pem = cert::to_pem("CERTIFICATE", chain.root_der().unwrap_or_default());
        std::fs::write(&root, pem).unwrap_or_else(|e| panic!("{e}"));
        let identity = Arc::new(ServerIdentity::multi(key.into_iter().collect()));
        let mut server = Server::start(p.clone(), identity, After::Echo).await;
        for version in ["-tls1_2", "-tls1_3"] {
            let port = server.port();
            let (tool, root, logs) = (tool.clone(), root.display().to_string(), logs.clone());
            let (_, out) = blocking(move || {
                let mut c = Command::new(&tool);
                c.arg("s_client")
                    .arg("-connect")
                    .arg(format!("127.0.0.1:{port}"))
                    .args(["-servername", "localhost", "-CAfile", &root])
                    .args(["-ct", "-ctlogfile", &logs, version]);
                let mut client = Process::spawn(c);
                client.wait_for("SCTs present");
                client.finish()
            })
            .await;
            assert!(
                out.contains(&format!("SCTs present ({count})")),
                "{version}:\n{out}"
            );
            // Parsed, with our field values, but from logs OpenSSL does not know.
            assert!(out.contains("Version   : v1 (0x0)"), "{out}");
            assert!(out.contains("ecdsa-with-SHA256"), "{out}");
            let _ = server.next(&out).await;
        }
    }
}
