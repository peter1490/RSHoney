//! Persona-driven reactions and ticket shapes, and rules of the handshake that are easy to
//! lose: none of these tests needs OpenSSL. The fault cases whose answers were measured from
//! OpenSSL are in [`crate::openssl_tests`].

use std::sync::Arc;

use proptest::prelude::*;
use rsh_base::TestEnv;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cert;
use crate::codes::{content, ext, hs};
use crate::error::TlsErrorKind;
use crate::hello::{ClientHelloInfo, HelloAnomaly};
use crate::identity::ServerIdentity;
use crate::openssl_tests::{Series, openssl_like, sslv2};
use crate::persona::{PrefixedReaction, Reaction, RenegotiationPolicy, TlsPersona, UnofferedCurve};
use crate::scenario_tests::*;
use crate::testclient::*;

const ALERT_NO_RENEGOTIATION: (u8, u8) = (1, 100);
const MISSING_EXTENSION: u8 = 109;

fn respond(text: &str) -> Reaction {
    Reaction::Respond {
        data: None,
        text: Some(text.to_owned()),
        linger_ms: 0,
    }
}

/// Everything the server writes in answer to `bytes`, until it closes.
async fn answer(server: &Server, bytes: &[u8]) -> (Vec<u8>, Served) {
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(theirs);
    let mut out = Vec::new();
    within("answer", async {
        // The server may answer and close before it has taken everything.
        let _ = ours.write_all(bytes).await;
        let _ = ours.shutdown().await;
        let _ = ours.read_to_end(&mut out).await;
    })
    .await;
    drop(ours);
    (out, within("server", task).await.expect("server task"))
}

// ----- Bytes outside TLS -----

#[tokio::test]
async fn bytes_that_are_not_tls_can_be_answered_with_bytes() {
    let mut persona = interop();
    persona.reactions.not_tls =
        respond("HTTP/1.1 400 Bad Request\r\nDate: {http_date}\r\n\r\n{http_date}");
    let server = Server::new(persona.clone());
    let (out, served) = answer(&server, b"GET / HTTP/1.0\r\n\r\n").await;
    // T0 is 2026-01-01T00:00:00Z.
    let date = "Thu, 01 Jan 2026 00:00:00 GMT";
    assert_eq!(
        String::from_utf8_lossy(&out),
        format!("HTTP/1.1 400 Bad Request\r\nDate: {date}\r\n\r\n{date}")
    );
    assert!(matches!(
        served.handshake.err().map(|e| e.kind),
        Some(TlsErrorKind::NotTls)
    ));

    persona.reactions.not_tls = Reaction::Respond {
        data: Some(vec![0x00, 0xff, 0x10]),
        text: None,
        linger_ms: 0,
    };
    let (out, _) = answer(&Server::new(persona), b"GET / HTTP/1.0\r\n\r\n").await;
    assert_eq!(out, [0x00, 0xff, 0x10]);

    // Unset, the persona closes without a byte, as before.
    let (out, _) = answer(&Server::new(interop()), b"GET / HTTP/1.0\r\n\r\n").await;
    assert!(out.is_empty());
}

#[tokio::test]
async fn the_first_prefix_rule_that_matches_wins() {
    let mut persona = interop();
    persona.reactions.not_tls = Reaction::alert(70);
    persona.reactions.not_tls_prefixed = vec![
        PrefixedReaction {
            prefixes: vec!["GET ".to_owned(), "POST ".to_owned()],
            reaction: respond("http"),
        },
        PrefixedReaction {
            prefixes: vec!["SSH-".to_owned()],
            reaction: Reaction::Close,
        },
        PrefixedReaction {
            prefixes: vec!["GE".to_owned()],
            reaction: respond("never for GET "),
        },
    ];
    let server = Server::new(persona);
    for (sent, want) in [
        (&b"GET / HTTP/1.0\r\n\r\n"[..], &b"http"[..]),
        (b"POST / HTTP/1.0\r\n\r\n", b"http"),
        (b"GEMINI://host\r\n", b"never for GET "),
        (b"SSH-2.0-x\r\n", b""),
        (b"HELO there\r\n", &[0x15, 3, 1, 0, 2, 2, 70]),
    ] {
        let (out, _) = answer(&server, sent).await;
        assert_eq!(out, want, "{}", String::from_utf8_lossy(sent));
    }
}

#[tokio::test]
async fn the_other_conditions_before_the_hello_can_answer_with_bytes() {
    let mut persona = interop();
    persona.reactions.first_record_unknown_type = Some(respond("unknown"));
    persona.reactions.sslv2_hello = respond("old");
    persona.reactions.alert_before_hello = Some(respond("alert"));
    let server = Server::new(persona);
    let hello = Hello::tls12(&[SUITE]).record();
    let alert = record(content::ALERT, 0x0301, &[1, 112]);
    for (sent, want) in [
        (record(99, 0x0301, &[0; 8]), "unknown"),
        (sslv2(0x0303, &[0x00_002f], 16), "old"),
        ([alert, hello].concat(), "alert"),
    ] {
        let (out, _) = answer(&server, &sent).await;
        assert_eq!(String::from_utf8_lossy(&out), want);
    }
    // Without the first, a record of unknown type is one more thing that is not TLS.
    let mut persona = interop();
    persona.reactions.not_tls = respond("not tls");
    let (out, _) = answer(&Server::new(persona), &record(99, 0x0301, &[0; 8])).await;
    assert_eq!(out, b"not tls");
}

#[test]
fn a_response_is_bounded_and_only_for_what_precedes_the_hello() {
    let problems = |edit: &dyn Fn(&mut TlsPersona)| {
        let mut p = interop();
        edit(&mut p);
        p.validate().err().map(|e| e.problems.join("; "))
    };
    assert_eq!(problems(&|p| p.reactions.not_tls = respond("x")), None);
    let long = "x".repeat(16_385);
    let cases: [&dyn Fn(&mut TlsPersona); 8] = [
        &|p| p.reactions.bad_record = respond("x"),
        &|p| p.reactions.finished_length = Some(respond("x")),
        &|p| p.reactions.not_tls = respond(""),
        &|p| p.reactions.not_tls = respond(&long),
        &|p| {
            p.reactions.not_tls = Reaction::Respond {
                data: Some(vec![1]),
                text: Some("x".to_owned()),
                linger_ms: 0,
            }
        },
        &|p| {
            p.reactions.not_tls = Reaction::Respond {
                data: None,
                text: None,
                linger_ms: 0,
            }
        },
        &|p| {
            p.reactions.not_tls_prefixed = vec![PrefixedReaction {
                prefixes: vec![String::new()],
                reaction: Reaction::Close,
            }]
        },
        &|p| {
            p.reactions.not_tls_prefixed = vec![PrefixedReaction {
                prefixes: vec!["OPTION".to_owned()],
                reaction: Reaction::Close,
            }]
        },
    ];
    for (i, edit) in cases.iter().enumerate() {
        assert!(problems(edit).is_some(), "case {i}");
    }
}

#[test]
fn the_new_fields_are_absent_from_a_persona_that_does_not_set_them() {
    let yaml = serde_yaml_ng::to_string(&interop()).expect("yaml");
    for field in [
        "not_tls_prefixed",
        "first_record_unknown_type",
        "unknown_record_type",
        "alert_before_hello",
        "unanswered_heartbeat",
        "hello_without_extensions",
        "hello_empty_extensions_block",
        "tls13_",
        "finished_length",
        "empty_cipher_list",
        "tls12_ticket_len",
        "ticket_key_name_len",
        "tls12_missing_supported_groups",
        "tls12_unoffered_ecdsa_curve",
    ] {
        let written = yaml
            .lines()
            .any(|l| l.trim_start().starts_with(field) && !l.contains("ticket_"));
        assert!(!written || field == "tls13_", "{field}:\n{yaml}");
    }
    // And one that sets them survives a round trip.
    let like = openssl_like(Series::V30);
    let again: TlsPersona =
        serde_yaml_ng::from_str(&serde_yaml_ng::to_string(&like).expect("yaml")).expect("parse");
    assert_eq!(again.reactions, like.reactions);
    assert_eq!(
        again.tls12_missing_supported_groups,
        like.tls12_missing_supported_groups
    );
}

// ----- The SSL 2.0 framing -----

#[tokio::test]
async fn an_sslv2_framed_hello_is_served_when_the_persona_says_so() {
    let mut persona = interop();
    persona.reactions.sslv2_hello = Reaction::Continue;
    let server = Server::new(persona);
    let framed = sslv2(0x0303, &[0x00_c02b, 0x00_00ff], 16);
    let mut hello = Hello::tls12(&[0xc02b]);
    hello.random = [0; 32];
    hello.random[16..].fill(7);
    hello.extensions.clear();
    let (mut peer, task) = server.connect();
    peer.sslv2 = Some(framed[2..].to_vec());
    let done = within("handshake", peer.handshake12(&hello, None))
        .await
        .expect("handshake");
    within("echo", peer.echo(b"ping")).await.expect("echo");
    let served = finish(peer, task).await;
    assert_eq!(done.server_hello.version, 0x0303);
    let info = served.info();
    assert_eq!(info.client_hello_raw, framed);
    assert_eq!(info.client_hello.anomalies, [HelloAnomaly::Sslv2Framing]);
    assert_eq!(
        info.client_hello
            .cipher_suites
            .iter()
            .map(|s| s.0)
            .collect::<Vec<_>>(),
        [0xc02b, 0x00ff]
    );
    assert!(info.secure_renegotiation);

    // By default the framing is closed on.
    let (out, served) = answer(&Server::new(interop()), &framed).await;
    assert!(out.is_empty());
    assert!(served.handshake.is_err());
}

// ----- The ECDSA certificate's curve -----

#[tokio::test]
async fn an_ecdsa_certificate_on_a_curve_the_client_lacks_is_passed_over_if_the_persona_says() {
    // ECDHE_ECDSA first, ECDHE_RSA second; the certificate is on P-256, the groups are not.
    let hello = || Hello::tls12(&[0xc02b, 0xc02f]).set(supported_groups(&[29]));
    let mut persona = interop();
    persona.tls12_unoffered_ecdsa_curve = UnofferedCurve::Skip;
    for (persona, hello, suite) in [
        (interop(), hello(), 0xc02b),
        (persona.clone(), hello(), 0xc02f),
        (
            persona.clone(),
            hello().set(supported_groups(&[29, 23])),
            0xc02b,
        ),
        (persona, hello().without(ext::SUPPORTED_GROUPS), 0xc02b),
    ] {
        let (done, _) = exchange(&Server::new(persona), hello, None).await;
        assert_eq!(done.server_hello.suite, suite);
    }
}

// ----- Tickets -----

fn ticketing(tls12_len: Option<u16>, name_len: u8) -> TlsPersona {
    let mut p = resumable(true, false);
    p.sessions.tls13_ticket_count = 2;
    p.sessions.ticket_len = 240;
    p.sessions.tls12_ticket_len = tls12_len;
    p.sessions.ticket_key_name_len = name_len;
    p
}

/// The tickets of two TLS 1.2 handshakes and two of one TLS 1.3 handshake.
async fn tickets(server: &Server) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut old = Vec::new();
    for _ in 0..2 {
        let (first, _) = exchange(server, Hello::tls12(&[SUITE]), None).await;
        let session = first.session;
        let ticket = session.ticket.clone().expect("ticket");
        let offer = with_ticket(Hello::tls12(&[SUITE]), &ticket);
        let (again, _) = exchange(server, offer, Some(&session)).await;
        assert!(again.resumed, "a ticket of {} bytes", ticket.len());
        old.push(ticket);
    }
    let client = Client13::new();
    let run = run13(server, &client.offer(client.hello(), None)).await;
    let new = run.tickets.iter().map(|t| t.identity.clone()).collect();
    (old, new)
}

#[tokio::test]
async fn ticket_lengths_and_the_key_name_follow_the_persona() {
    let server = Server::new(ticketing(Some(176), 16));
    let (old, new) = tickets(&server).await;
    assert_eq!(old.iter().map(Vec::len).collect::<Vec<_>>(), [176, 176]);
    assert_eq!(new.iter().map(Vec::len).collect::<Vec<_>>(), [240, 240]);
    let name = &old[0][..16];
    for ticket in old.iter().chain(&new) {
        assert_eq!(&ticket[..16], name);
    }
    assert_ne!(old[0][16..], old[1][16..]);
    assert_ne!(new[0][16..32], new[1][16..32]);

    // The name is the server's: another key, another name; and it is not the certificate's
    // public half in disguise, so two identities with equal personas differ.
    let env = TestEnv::new(1_767_225_600, 99);
    let chain: crate::cert::ChainTemplate = serde_yaml_ng::from_str(include_str!(
        "../tests/fixtures/illustrative-chain-ecdsa.yaml"
    ))
    .expect("chain template");
    let other = ServerIdentity::multi(vec![
        cert::generate(&chain, &env)
            .expect("chain")
            .certified_key()
            .expect("key"),
    ]);
    let ours = identity().new_ticket(64, 16, &env);
    assert_eq!(&ours[..16], name);
    assert_ne!(other.new_ticket(64, 16, &env)[..16], ours[..16]);

    // Unset, both versions use `ticket_len` and tickets share nothing.
    let server = Server::new(ticketing(None, 0));
    let (old, new) = tickets(&server).await;
    assert!(old.iter().chain(&new).all(|t| t.len() == 240));
    assert_ne!(old[0][..16], old[1][..16]);
    assert_ne!(old[0][..16], new[0][..16]);
}

#[test]
fn ticket_shapes_are_validated() {
    let ok = |p: TlsPersona| p.validate().is_ok();
    assert!(ok(ticketing(Some(32), 16)));
    assert!(!ok(ticketing(Some(31), 16)), "fewer than 16 random bytes");
    assert!(!ok(ticketing(Some(15), 0)), "guessable");
    assert!(!ok(ticketing(Some(0), 0)), "empty");
    assert!(!ok(ticketing(Some(200), 33)), "name too long");
}

// ----- Records between the fragments of a message -----

fn renegotiating_any() -> TlsPersona {
    renegotiating(RenegotiationPolicy::Secure)
}

/// RFC 5246 §6.2.1 lets records of other types come between the fragments of a message, and
/// OpenSSL accepts a warning there once it knows the version; TLS 1.3 (§5.1) does not.
#[tokio::test]
async fn before_tls13_a_warning_may_split_a_handshake_message() {
    // In the handshake.
    let server = Server::new(interop());
    let (mut peer, task) = server.connect();
    peer.faults12.split_cke = Some((content::ALERT, vec![1, 112]));
    within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    within("echo", peer.echo(b"ping")).await.expect("echo");
    finish(peer, task).await.info();

    // And on the established stream, application data too: the message in progress is a
    // renegotiation ClientHello.
    for (ctype, body) in [
        (content::ALERT, vec![1u8, 112]),
        (content::APPLICATION_DATA, b"mid".to_vec()),
    ] {
        let server = Server::new(renegotiating_any());
        let (mut peer, task) = server.connect();
        let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
            .await
            .expect("handshake");
        let second = second_hello(&first).encode();
        let (head, tail) = second.split_at(20);
        peer.send(content::HANDSHAKE, head).await.expect("send");
        peer.send(ctype, &body).await.expect("send");
        peer.send(content::HANDSHAKE, tail).await.expect("send");
        let server_hello = within("server hello", async {
            loop {
                match peer.next().await {
                    Ok(Item::Handshake(hs::SERVER_HELLO, raw)) => break Ok(raw),
                    Ok(_) => {}
                    Err(end) => break Err(end),
                }
            }
        })
        .await;
        assert!(server_hello.is_ok(), "{ctype}: {server_hello:?}");
        finish(peer, task).await;
    }
}

// ----- TLS 1.3 has no renegotiation -----

#[tokio::test]
async fn a_client_hello_after_a_tls13_handshake_is_no_renegotiation() {
    let client = Client13::new();
    let hello = client.hello().encode();
    // Whole, and cut short by the end of the connection.
    for sent in [hello.len(), 40] {
        let server = Server::new(interop());
        let (mut peer, task) = server.connect();
        tls13_connect(&mut peer).await;
        peer.send(content::HANDSHAKE, &hello[..sent])
            .await
            .expect("send");
        // The client stays to read, so that the server takes in all that was sent.
        if sent == hello.len() {
            assert_eq!(end_of(&mut peer).await, fatal(UNEXPECTED_MESSAGE));
        } else {
            peer.close_write().await;
            end_of(&mut peer).await;
        }
        let served = finish(peer, task).await;
        assert!(
            served.renegotiations.is_empty(),
            "{sent}: {:?}",
            served.renegotiations
        );
    }
}

// ----- The order of the checks on a second hello -----

/// One TLS 1.3 handshake with a HelloRetryRequest whose second hello is `second`, followed in
/// its record by `trailing`.
async fn retried(
    persona: TlsPersona,
    second: impl FnOnce(Hello) -> Hello,
    trailing: &[u8],
) -> Option<u8> {
    let server = Server::new(persona);
    let client = Client13::new();
    let (mut peer, task) = server.connect();
    peer.faults.after_hello2 = trailing.to_vec();
    let offer = Offer13 {
        retry: Some(second(client.hello())),
        ..client.offer(Hello::tls13(&[SUITE13], &[]), None)
    };
    let result = within("handshake", peer.handshake13(&offer)).await;
    finish(peer, task).await;
    match result {
        Err(End::Alert(2, description)) => Some(description),
        _ => None,
    }
}

#[tokio::test]
async fn the_second_hello_of_a_retry_is_checked_in_order() {
    let without = |t: u16| move |h: Hello| h.without(t);
    // A hello that does not end its record is refused before its extensions are looked at.
    assert_eq!(
        retried(interop(), without(ext::SIGNATURE_ALGORITHMS), &[0]).await,
        Some(UNEXPECTED_MESSAGE)
    );
    assert_eq!(
        retried(interop(), without(ext::SIGNATURE_ALGORITHMS), &[]).await,
        Some(MISSING_EXTENSION)
    );
    // Its mandatory extensions and compression list before the share it was asked for.
    let wrong_share = |h: Hello| h.set(key_share(&[(23, &[4u8; 65])]));
    assert_eq!(
        retried(interop(), wrong_share, &[]).await,
        Some(ILLEGAL_PARAMETER)
    );
    assert_eq!(
        retried(
            interop(),
            |h| wrong_share(h).without(ext::SIGNATURE_ALGORITHMS),
            &[]
        )
        .await,
        Some(MISSING_EXTENSION)
    );
    let mut persona = interop();
    persona.reactions.no_null_compression = Reaction::alert(71);
    let compressed = |mut h: Hello| {
        h.compression = vec![1, 0];
        h
    };
    assert_eq!(
        retried(persona, move |h| compressed(wrong_share(h)), &[]).await,
        Some(71)
    );
}

#[tokio::test]
async fn a_renegotiation_hello_is_checked_in_order() {
    let initial = || Hello::tls12(&[SUITE]);
    let too_old = |mut h: Hello| {
        h.legacy_version = 0x0302;
        h.compression = vec![1];
        h
    };
    let refusal = || End::Alert(ALERT_NO_RENEGOTIATION.0, ALERT_NO_RENEGOTIATION.1);

    // The policy, then the limit, come before anything the hello says.
    let mut limited = renegotiating_any();
    limited.limits.max_renegotiations = 0;
    for persona in [renegotiating(RenegotiationPolicy::Refuse), limited] {
        let server = Server::new(persona);
        let (_, result, _) = renegotiate(&server, initial(), |f| too_old(second_hello(f))).await;
        assert_eq!(result.err(), Some(refusal()));
    }
    // An unbound first handshake before the version.
    let server = Server::new(renegotiating_any());
    let unbound = initial().without(ext::RENEGOTIATION_INFO);
    let (_, result, served) = renegotiate(&server, unbound, |f| {
        too_old(second_hello(f).without(ext::RENEGOTIATION_INFO))
    })
    .await;
    assert_eq!(result.err(), Some(refusal()));
    assert_eq!(refused_for(&served), Some("insecure"));
    // The version before the compression list.
    let (_, result, _) = renegotiate(&server, initial(), |f| too_old(second_hello(f))).await;
    assert_eq!(result.err(), Some(fatal(PROTOCOL_VERSION)));
    let (_, result, _) = renegotiate(&server, initial(), |f| {
        let mut hello = second_hello(f);
        hello.compression = vec![1];
        hello
    })
    .await;
    assert_eq!(result.err(), Some(fatal(ILLEGAL_PARAMETER)));
}

// ----- supported_versions in a renegotiation -----

#[tokio::test]
async fn a_persona_with_tls13_reads_supported_versions_in_a_renegotiation() {
    let initial = || Hello::tls12(&[SUITE]);
    let offering = |legacy: u16, versions: &'static [u16]| {
        move |f: &Done12| {
            let mut hello = second_hello(f).set((ext::SUPPORTED_VERSIONS, vec8(&u16s(versions))));
            hello.legacy_version = legacy;
            hello
        }
    };
    let with13 = renegotiating_any();
    assert!(with13.versions.iter().any(|v| v.0 == 0x0304));
    let server = Server::new(with13);
    // The list decides, not legacy_version (RFC 8446 §4.2.1).
    let (_, result, _) = renegotiate(&server, initial(), offering(0x0303, &[0x0304])).await;
    assert_eq!(result.err(), Some(fatal(PROTOCOL_VERSION)));
    let (_, result, _) = renegotiate(&server, initial(), offering(0x0302, &[0x0303])).await;
    assert_eq!(result.expect("renegotiation").server_hello.version, 0x0303);

    // A persona without TLS 1.3 does not know the extension.
    let mut without13 = renegotiating_any();
    without13.versions.retain(|v| v.0 != 0x0304);
    let server = Server::new(without13);
    let (_, result, _) = renegotiate(&server, initial(), offering(0x0303, &[0x0304])).await;
    assert_eq!(result.expect("renegotiation").server_hello.version, 0x0303);
    let (_, result, _) = renegotiate(&server, initial(), offering(0x0302, &[0x0303])).await;
    assert_eq!(result.err(), Some(fatal(PROTOCOL_VERSION)));
}

// ----- Hostile input -----

/// The measured reactions, with every condition before the hello answering with bytes.
fn answering() -> TlsPersona {
    let mut p = openssl_like(Series::V30);
    let long = "{http_date}".repeat(1400);
    p.reactions.not_tls = respond(&long);
    p.reactions.not_tls_prefixed = vec![PrefixedReaction {
        prefixes: vec!["GET ".to_owned()],
        reaction: respond("get"),
    }];
    p.reactions.first_record_unknown_type = Some(respond("unknown"));
    p.limits.handshake_timeout_ms = 1000;
    p
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_first_flight_gets_a_bounded_answer(
        head in prop_oneof![
            Just(Vec::new()),
            Just(vec![0x80]),
            Just(vec![0x80, 0x2e, 1, 3, 3]),
            Just(vec![0x16, 3, 1]),
            Just(vec![0x15, 3, 1, 0, 2, 1]),
            Just(vec![0x14, 3, 1, 0, 1, 1]),
            Just(vec![99, 3, 1]),
            Just(b"GET ".to_vec()),
        ],
        tail in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        static PERSONA: std::sync::OnceLock<Arc<TlsPersona>> = std::sync::OnceLock::new();
        let persona = PERSONA.get_or_init(|| Arc::new(answering()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("runtime");
        let out = runtime.block_on(async {
            let server = Server::new(persona.as_ref().clone());
            answer(&server, &[head, tail].concat()).await.0
        });
        // The longest answer is the not-TLS one: each placeholder of 11 bytes becomes 29.
        prop_assert!(out.len() <= 1400 * 29);
    }

    #[test]
    fn any_sslv2_message_parses_or_fails(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut framed = vec![1u8];
        framed.extend(&bytes);
        for message in [&bytes, &framed] {
            if let Ok(hello) = ClientHelloInfo::parse_sslv2(message) {
                prop_assert!(hello.cipher_suites.len() <= message.len() / 3);
                prop_assert_eq!(hello.random.len(), 32);
            }
        }
    }
}
