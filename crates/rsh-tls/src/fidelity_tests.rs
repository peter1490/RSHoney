//! Behaviours measured on the lab's references (nginx 1.30.9, nginx 1.28.3, Apache 2.4.72,
//! vsftpd 3.0.5) that a persona states explicitly: bytes after an alert, answers to the
//! client's alerts, key shares for unlisted groups, and per-read handshake timeouts.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::codes::{AlertDescription, ProtocolVersion, content, ext, hs, level};
use crate::error::TlsErrorKind;
use crate::persona::{
    KeyUpdateReply, PeerAlertReaction, Reaction, RecordVersionRule, SniAck, TlsPersona,
};
use crate::probe::{ClientShare, read_flight_keys};
use crate::scenario_tests::*;
use crate::testclient::*;
use rsh_base::TestEnv;

/// The line vsftpd 3.0.5 writes after a fatal alert of its own, as captured.
const OOPS: &str = "500 OOPS: error:0A0000C1:SSL routines::no shared cipher\r\n";
/// The alert record OpenSSL writes for `handshake_failure` to a hello claiming TLS 1.2.
const ALERT_40: [u8; 7] = [0x15, 3, 3, 0, 2, 2, 40];

fn alert_then(description: u8, text: &str) -> Reaction {
    Reaction::Alert {
        level: level::FATAL,
        description: AlertDescription(description),
        linger_ms: 0,
        then_text: Some(text.to_owned()),
    }
}

fn respond(text: &str) -> Reaction {
    Reaction::Respond {
        data: None,
        text: Some(text.to_owned()),
        linger_ms: 0,
    }
}

/// Sends `bytes`, then reads until the server closes.
async fn answer(server: &Server, bytes: &[u8]) -> (Vec<u8>, Served) {
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(theirs);
    let mut out = Vec::new();
    within("answer", async {
        let _ = ours.write_all(bytes).await;
        let _ = ours.read_to_end(&mut out).await;
    })
    .await;
    drop(ours);
    (out, within("server", task).await.expect("server task"))
}

#[tokio::test]
async fn text_follows_a_fatal_alert_in_the_clear() {
    let mut persona = interop();
    persona.reactions.no_common_cipher = alert_then(40, OOPS);
    let server = Server::new(persona.clone());
    let hello = Hello::tls12(&[0x1a1a]).record();
    let (out, served) = answer(&server, &hello).await;
    assert_eq!(out, [&ALERT_40[..], OOPS.as_bytes()].concat());
    let error = served.handshake.expect_err("refused");
    assert!(matches!(error.kind, TlsErrorKind::NoCommonCipher));
    assert_eq!(error.alert_sent, Some((2, AlertDescription(40))));

    // Without it, the alert alone, as before.
    persona.reactions.no_common_cipher = Reaction::alert(40);
    let (out, _) = answer(&Server::new(persona), &hello).await;
    assert_eq!(out, ALERT_40);
}

/// A ClientHello body: `legacy_version`, the suite list and the extension block as given.
fn hello_body(legacy: u16, suites: &[u8], block: &[u8]) -> Vec<u8> {
    let mut body = legacy.to_be_bytes().to_vec();
    body.extend([7u8; 32]);
    body.push(0); // no session id
    body.extend(u16::try_from(suites.len()).expect("short").to_be_bytes());
    body.extend_from_slice(suites);
    body.extend([1, 0]); // the null compression method
    body.extend_from_slice(block);
    body
}

/// A ClientHello message around `body`.
fn hello_message(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    [&[hs::CLIENT_HELLO, len[1], len[2], len[3]][..], body].concat()
}

/// The persona of the lab's OpenSSL references as far as the record version of an alert
/// about a broken first message goes.
fn states_the_hello_version(unread: Option<u16>) -> TlsPersona {
    let mut persona = interop();
    persona.records.initial_record_version = RecordVersionRule::ClientHello;
    persona.records.unread_hello_alert_version = unread.map(ProtocolVersion);
    persona
}

/// Captured on 24 December 2026 from nginx 1.30.9 and Postfix 3.10.13: a hello that the
/// server cannot take apart is refused with a record of version 0x0303, whatever the hello or
/// its record says; once taken apart, with the hello's version.
#[tokio::test]
async fn a_hello_not_taken_apart_is_refused_as_an_unread_one() {
    let server = Server::new(states_the_hello_version(Some(0x0303)));
    let refused = [0x15, 3, 3, 0, 2, 2, 50];
    let suites = [0xc0, 0x2f];
    // A body too short to state a version, under every record version.
    for record_version in [0x0300u16, 0x0301, 0x0302, 0x0303] {
        for body in [&[][..], &[3]] {
            let (out, _) = answer(&server, &record(22, record_version, &hello_message(body))).await;
            assert_eq!(out, refused, "{body:?} under {record_version:04x}");
        }
    }
    // A version and then nothing, framing that does not hold, bytes after the extensions.
    for legacy in [0x0000u16, 0x0200, 0x0300, 0x0301, 0x0302, 0x0304, 0xffff] {
        let cut = legacy.to_be_bytes().to_vec();
        let block_over = hello_body(legacy, &suites, &[1, 44]);
        let extension_cut = hello_body(legacy, &suites, &[0, 3, 0, 23, 0]);
        for body in [cut, block_over, extension_cut] {
            let (out, _) = answer(&server, &record(22, 0x0302, &hello_message(&body))).await;
            assert_eq!(out, refused, "{legacy:04x} {body:?}");
        }
        let trailing = hello_body(legacy, &suites, &[0, 0, b'z', b'z']);
        let mut persona = states_the_hello_version(Some(0x0303));
        persona.reactions.trailing_hello_bytes = Some(Reaction::alert(50));
        let (out, _) = answer(
            &Server::new(persona),
            &record(22, 0x0301, &hello_message(&trailing)),
        )
        .await;
        assert_eq!(out, refused, "trailing, {legacy:04x}");
    }
    // Taken apart, and then found wanting: the alert states the hello's version.
    for legacy in [0x0300u16, 0x0301, 0x0302, 0x0303] {
        let [a, b] = legacy.to_be_bytes();
        let odd_suites = hello_body(legacy, &[0, 0x2f, 0], &[]);
        let no_suites = hello_body(legacy, &[], &[]);
        let bad_groups = hello_body(legacy, &suites, &[0, 8, 0, 10, 0, 4, 0, 5, 0, 29]);
        for body in [odd_suites, no_suites, bad_groups] {
            let (out, _) = answer(&server, &record(22, 0x0301, &hello_message(&body))).await;
            assert_eq!(
                out.get(..3),
                Some(&[0x15, a, b][..]),
                "{legacy:04x} {body:?}"
            );
        }
    }
    // A header cannot state more than TLS 1.2.
    let body = hello_body(0x0400, &[], &[]);
    let (out, _) = answer(&server, &record(22, 0x0301, &hello_message(&body))).await;
    assert_eq!(out, refused);

    // Without a version for an unread hello, the hello's serves, as before.
    let server = Server::new(states_the_hello_version(None));
    let (out, _) = answer(&server, &record(22, 0x0302, &hello_message(&[3, 1]))).await;
    assert_eq!(out, [0x15, 3, 1, 0, 2, 2, 50]);
    let (out, _) = answer(&server, &record(22, 0x0302, &hello_message(&[]))).await;
    assert_eq!(out, [0x15, 3, 2, 0, 2, 2, 50]);
}

/// The same for a hello in the SSL 2.0 framing, which has no record header.
#[tokio::test]
async fn a_framed_hello_not_taken_apart_is_refused_as_an_unread_one() {
    let mut persona = states_the_hello_version(Some(0x0303));
    persona.reactions.sslv2_hello = Reaction::Continue;
    let server = Server::new(persona);
    // Message type, version, the lengths of the three lists, and the lists.
    let framed = |version: u16, rest: &[u8]| {
        let message = [&[1][..], &version.to_be_bytes(), rest].concat();
        let length = u8::try_from(message.len()).expect("short");
        [&[0x80, length][..], &message].concat()
    };
    for version in [0x0300u16, 0x0301, 0x0302] {
        let [a, b] = version.to_be_bytes();
        // Cut after the version, and lengths that the message does not hold.
        for rest in [&[][..], &[0, 6], &[0, 30, 0, 0, 0, 16]] {
            let (out, _) = answer(&server, &framed(version, rest)).await;
            assert_eq!(out, [0x15, 3, 3, 0, 2, 2, 50], "{version:04x} {rest:?}");
        }
        // No cipher spec, or half of one: taken apart.
        let none = [&[0, 0, 0, 0, 0, 16][..], &[7; 16]].concat();
        let odd = [&[0, 4, 0, 0, 0, 16][..], &[0, 0, 0x2f, 0], &[7; 16]].concat();
        for rest in [none, odd] {
            let (out, _) = answer(&server, &framed(version, &rest)).await;
            assert_eq!(
                out.get(..3),
                Some(&[0x15, a, b][..]),
                "{version:04x} {rest:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_first_record_of_unknown_type_is_answered_with_its_record_version() {
    let mut persona = interop();
    persona.reactions.first_record_unknown_type = Some(Reaction::alert(10));
    let server = Server::new(persona.clone());
    for version in [0x0301u16, 0x0303] {
        let (out, _) = answer(&server, &record(99, version, &[0; 8])).await;
        let [a, b] = version.to_be_bytes();
        assert_eq!(out, [0x15, a, b, 0, 2, 2, 10], "{version:04x}");
    }
    persona.reactions.first_record_unknown_type = Some(alert_then(10, "500 OOPS\r\n"));
    let (out, _) = answer(&Server::new(persona), &record(99, 0x0303, &[0; 8])).await;
    assert_eq!(
        out,
        [&[0x15, 3, 3, 0, 2, 2, 10][..], b"500 OOPS\r\n"].concat()
    );
}

/// Completes the server's TLS 1.2 flight, sends an alert, and returns what follows.
async fn after_flight(server: &Server, alert: [u8; 2]) -> (Vec<u8>, Served) {
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(theirs);
    let out = within("flight", async {
        let hello = Hello::tls12(&[SUITE]).record();
        ours.write_all(&hello).await.expect("hello");
        read_flight(&mut ours).await;
        let _ = ours
            .write_all(&record(content::ALERT, 0x0303, &alert))
            .await;
        let mut out = Vec::new();
        let _ = ours.read_to_end(&mut out).await;
        out
    })
    .await;
    drop(ours);
    (out, within("server", task).await.expect("server task"))
}

/// Reads plaintext records until ServerHelloDone.
async fn read_flight(io: &mut DuplexStream) {
    let mut handshake = Vec::new();
    loop {
        let mut header = [0u8; 5];
        io.read_exact(&mut header).await.expect("record");
        assert_eq!(header[0], content::HANDSHAKE);
        let mut body = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        io.read_exact(&mut body).await.expect("record body");
        handshake.extend_from_slice(&body);
        let mut at = 0;
        while let Some(&[kind, a, b, c]) = handshake.get(at..at + 4) {
            if kind == hs::SERVER_HELLO_DONE {
                return;
            }
            at += 4 + u32::from_be_bytes([0, a, b, c]) as usize;
        }
    }
}

#[tokio::test]
async fn an_alert_of_the_client_is_answered_by_its_description() {
    let mut persona = interop();
    persona.reactions.peer_alert = vec![
        PeerAlertReaction {
            descriptions: vec![AlertDescription(48)],
            reaction: respond("500 OOPS: unknown ca\r\n"),
        },
        PeerAlertReaction {
            descriptions: vec![AlertDescription(46), AlertDescription(0)],
            reaction: respond("500 OOPS: other\r\n"),
        },
    ];
    let server = Server::new(persona);
    for (alert, want) in [
        ([2, 48], "500 OOPS: unknown ca\r\n"),
        ([2, 46], "500 OOPS: other\r\n"),
        ([1, 0], "500 OOPS: other\r\n"),
        ([2, 40], ""),
    ] {
        let (out, served) = after_flight(&server, alert).await;
        assert_eq!(String::from_utf8_lossy(&out), want, "{alert:?}");
        let kind = served.handshake.err().map(|e| e.kind);
        assert!(
            matches!(kind, Some(TlsErrorKind::PeerAlert { .. })),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn a_share_for_an_unlisted_group_can_be_refused() {
    let share = rand();
    let grease: &[u8] = &[0];
    let both = |shares: &[(u16, &[u8])], groups: &[u16]| {
        Hello::tls13(&[SUITE13], shares).set(supported_groups(groups))
    };
    let unlisted = both(&[(0x0a0a, grease), (29, &share)], &[29, 23]);
    let listed = both(&[(0x0a0a, grease), (29, &share)], &[0x0a0a, 29, 23]);
    let after = both(&[(29, &share), (30, &[7; 56])], &[29, 23]);

    // Unset, the unlisted share is ignored.
    let server = Server::new(interop());
    for hello in [&unlisted, &listed, &after] {
        let (mut peer, task) = server.connect();
        peer.raw(&hello.record()).await.expect("write");
        let first = within("flight", peer.next()).await.expect("answer");
        assert!(
            matches!(first, Item::Handshake(hs::SERVER_HELLO, _)),
            "{first:?}"
        );
        drop(peer);
        let _ = within("server", task).await;
    }

    let mut persona = interop();
    persona.reactions.unlisted_key_share = Some(Reaction::alert(47));
    let server = Server::new(persona);
    for (hello, refused) in [(&unlisted, true), (&after, true), (&listed, false)] {
        let (mut peer, task) = server.connect();
        peer.raw(&hello.record()).await.expect("write");
        let first = within("flight", peer.next()).await;
        if refused {
            assert_eq!(first.err(), Some(fatal(47)));
        } else {
            assert!(matches!(first, Ok(Item::Handshake(hs::SERVER_HELLO, _))));
        }
        drop(peer);
        let _ = within("server", task).await;
    }
}

/// vsftpd 3.0.5 has one group, P-256, and one protocol, `ftp`: a hello with an x25519 share
/// and no `ftp` is refused outright, not asked to retry.
#[tokio::test]
async fn a_protocol_can_be_refused_before_a_retry_is_asked() {
    let share = rand();
    let hello = |protocol: &str| {
        Hello::tls13(&[SUITE13], &[(29, &share)])
            .set(supported_groups(&[29, 23]))
            .set(alpn(&[protocol]))
    };
    let mut persona = interop();
    persona.groups.retain(|g| g.0 == 23);
    persona.alpn.protocols = vec!["ftp".to_owned()];
    persona.alpn.on_no_overlap = Reaction::alert(120);
    for (before, protocol, refused) in [
        (false, "h2", false),
        (true, "h2", true),
        (true, "ftp", false),
    ] {
        persona.alpn.before_hello_retry = before;
        let server = Server::new(persona.clone());
        let (mut peer, task) = server.connect();
        peer.raw(&hello(protocol).record()).await.expect("write");
        let first = within("flight", peer.next()).await;
        if refused {
            assert_eq!(first.err(), Some(fatal(120)), "{before} {protocol}");
        } else {
            // A HelloRetryRequest is a ServerHello on the wire.
            assert!(
                matches!(first, Ok(Item::Handshake(hs::SERVER_HELLO, _))),
                "{before} {protocol}: {first:?}"
            );
        }
        drop(peer);
        let _ = within("server", task).await;
    }
}

/// Apache 2.4.72 answers `http/1.1` to a client that offers only other protocols.
#[tokio::test]
async fn a_protocol_not_offered_can_be_answered() {
    let mut persona = interop();
    persona.alpn.protocols = vec!["http/1.1".to_owned()];
    persona.alpn.on_no_overlap = Reaction::Continue;
    persona.alpn.fallback = Some("http/1.1".to_owned());
    persona.validate().expect("valid");
    let server = Server::new(persona.clone());
    for (offered, answered) in [(Some("h2"), true), (Some("http/1.1"), true), (None, false)] {
        let mut hello = Hello::tls12(&[0xc02f]);
        if let Some(protocol) = offered {
            hello = hello.set(alpn(&[protocol]));
        }
        let (mut peer, task) = server.connect();
        peer.raw(&hello.record()).await.expect("write");
        let Ok(Item::Handshake(hs::SERVER_HELLO, body)) = within("flight", peer.next()).await
        else {
            panic!("no ServerHello");
        };
        // ALPN, its length and a list of the one protocol `http/1.1`.
        let extension: &[u8] = b"\x00\x10\x00\x0b\x00\x09\x08http/1.1";
        let found = body.windows(extension.len()).any(|w| w == extension);
        assert_eq!(found, answered, "{offered:?}");
        drop(peer);
        let _ = within("server", task).await;
    }

    persona.alpn.on_no_overlap = Reaction::alert(120);
    assert!(persona.validate().is_err());
    persona.alpn.on_no_overlap = Reaction::Continue;
    persona.alpn.protocols.clear();
    assert!(persona.validate().is_err());
}

/// nginx, Apache, vsftpd and slapd answer an SSL 3.0 hello with alert 40, and a hello of
/// another version they refuse with alert 70.
#[tokio::test]
async fn an_ssl3_hello_can_have_its_own_answer() {
    let mut persona = interop();
    persona.versions.retain(|v| v.0 >= 0x0303);
    persona.reactions.unsupported_version = Reaction::alert(70);
    let hello = |version: u16| {
        let mut hello = Hello::tls12(&[0xc02f]);
        hello.legacy_version = version;
        record(content::HANDSHAKE, version, &hello.encode())
    };
    for (own, version, description) in [(false, 0x0300, 70), (true, 0x0300, 40), (true, 0x0301, 70)]
    {
        persona.reactions.ssl3_hello = own.then(|| Reaction::alert(40));
        let (out, _) = answer(&Server::new(persona.clone()), &hello(version)).await;
        let [a, b] = version.to_be_bytes();
        assert_eq!(
            out,
            [0x15, a, b, 0, 2, 2, description],
            "{own} {version:04x}"
        );
    }
}

fn timed(edit: impl FnOnce(&mut TlsPersona)) -> Server {
    let mut persona = interop();
    persona.limits.handshake_timeout_ms = 10_000;
    persona.reactions.timeout = respond("500 OOPS: timeout\r\n");
    edit(&mut persona);
    Server::new(persona)
}

/// Sends the hello a byte every `gap` (`None`: nothing), and reports when the server closed.
async fn trickle(server: &Server, gap: Option<Duration>, bytes: usize) -> (Duration, Vec<u8>) {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let task: JoinHandle<Served> = server.start(theirs);
    let start = Instant::now();
    let (mut reader, mut writer) = tokio::io::split(ours);
    let sending = tokio::spawn(async move {
        let hello = Hello::tls12(&[SUITE]).record();
        if let Some(gap) = gap {
            for &b in hello.iter().take(bytes) {
                tokio::time::sleep(gap).await;
                if writer.write_all(&[b]).await.is_err() {
                    break;
                }
            }
        }
        // The client stays: only the server ends the connection.
        std::future::pending::<()>().await;
    });
    let out = tokio::time::timeout(Duration::from_secs(60), async {
        let mut out = Vec::new();
        let _ = reader.read_to_end(&mut out).await;
        out
    })
    .await
    .expect("the server closes");
    let elapsed = start.elapsed();
    sending.abort();
    let _ = task.await;
    (elapsed, out)
}

fn about(got: Duration, millis: u64) -> bool {
    got >= Duration::from_millis(millis) && got < Duration::from_millis(millis + 100)
}

#[tokio::test(start_paused = true)]
async fn the_first_byte_and_each_read_have_their_own_bound() {
    let plain = timed(|_| {});
    // Without them, only the handshake's own time bounds a silent or a slow client.
    let (t, out) = trickle(&plain, None, 0).await;
    assert!(about(t, 10_000), "{t:?}");
    assert_eq!(out, b"500 OOPS: timeout\r\n");

    let apache_like = timed(|p| {
        p.limits.first_byte_timeout_ms = Some(3_000);
        p.limits.handshake_idle_timeout_ms = Some(2_000);
    });
    let (t, _) = trickle(&apache_like, None, 0).await;
    assert!(about(t, 3_000), "silent: {t:?}");
    // Five bytes, one a second: then two seconds of silence.
    let (t, _) = trickle(&apache_like, Some(Duration::from_secs(1)), 5).await;
    assert!(about(t, 7_000), "partial: {t:?}");
    // Bytes that keep coming are bounded by the whole handshake only.
    let (t, _) = trickle(&apache_like, Some(Duration::from_secs(1)), 60).await;
    assert!(about(t, 10_000), "trickle: {t:?}");

    // The first byte's bound is the idle one when it is not set.
    let idle = timed(|p| p.limits.handshake_idle_timeout_ms = Some(2_000));
    let (t, _) = trickle(&idle, None, 0).await;
    assert!(about(t, 2_000), "{t:?}");
}

#[test]
fn the_new_options_are_validated() {
    let problems = |edit: &dyn Fn(&mut TlsPersona)| {
        let mut p = interop();
        edit(&mut p);
        p.validate().err().map(|e| e.problems.join("; "))
    };
    assert_eq!(problems(&|p| p.reactions.timeout = respond("x")), None);
    assert_eq!(
        problems(&|p| {
            p.reactions.peer_alert = vec![PeerAlertReaction {
                descriptions: vec![AlertDescription(48)],
                reaction: respond("x"),
            }];
        }),
        None
    );
    let long = "x".repeat(16_385);
    let cases: [&dyn Fn(&mut TlsPersona); 8] = [
        &|p| p.reactions.no_common_cipher = alert_then(40, ""),
        &|p| p.reactions.no_common_cipher = alert_then(40, &long),
        &|p| p.reactions.not_tls = alert_then(70, ""),
        &|p| p.reactions.unlisted_key_share = Some(respond("x")),
        &|p| {
            p.reactions.peer_alert = vec![PeerAlertReaction {
                descriptions: Vec::new(),
                reaction: Reaction::Close,
            }];
        },
        &|p| {
            p.reactions.peer_alert = vec![PeerAlertReaction {
                descriptions: vec![AlertDescription(48)],
                reaction: alert_then(40, ""),
            }];
        },
        &|p| p.limits.first_byte_timeout_ms = Some(0),
        &|p| p.limits.handshake_idle_timeout_ms = Some(0),
    ];
    for (i, edit) in cases.iter().enumerate() {
        assert!(problems(edit).is_some(), "case {i}");
    }
}

#[test]
fn the_new_options_round_trip_and_are_left_out_when_unset() {
    let plain = serde_yaml_ng::to_string(&interop()).expect("yaml");
    for field in [
        "then_text",
        "unlisted_key_share",
        "peer_alert",
        "first_byte_timeout_ms",
        "handshake_idle_timeout_ms",
    ] {
        assert!(!plain.contains(field), "{field}");
    }
    let mut persona = interop();
    persona.reactions.no_common_cipher = alert_then(40, OOPS);
    persona.reactions.unlisted_key_share = Some(Reaction::alert(47));
    persona.reactions.peer_alert = vec![PeerAlertReaction {
        descriptions: vec![AlertDescription(0), AlertDescription(48)],
        reaction: respond("x"),
    }];
    persona.limits.first_byte_timeout_ms = Some(90_000);
    persona.limits.handshake_idle_timeout_ms = Some(60_000);
    let yaml = serde_yaml_ng::to_string(&persona).expect("yaml");
    let back: TlsPersona = serde_yaml_ng::from_str(&yaml).expect("round trip");
    assert_eq!(back, persona);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    /// Whatever the client sends, with every new option set, the server neither panics nor
    /// waits longer than its limits.
    #[test]
    fn hostile_bytes_with_the_new_options_set(
        head in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        tail in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        kind in 0usize..3,
    ) {
        let mut persona = interop();
        persona.reactions.peer_alert = vec![PeerAlertReaction {
            descriptions: (0..=255).map(AlertDescription).collect(),
            reaction: respond("bye {http_date}"),
        }];
        persona.reactions.unlisted_key_share = Some(alert_then(47, "{http_date}"));
        persona.limits.first_byte_timeout_ms = Some(50);
        persona.limits.handshake_idle_timeout_ms = Some(50);
        let server = Server::new(persona);
        let prefix = match kind {
            0 => Hello::tls12(&[SUITE]).record(),
            1 => Hello::tls13(&[SUITE13], &[(29, &rand())]).record(),
            _ => Vec::new(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("runtime");
        rt.block_on(async {
            let bytes = [head, prefix, tail].concat();
            let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
            let task = server.start(theirs);
            let _ = ours.write_all(&bytes).await;
            let _ = ours.shutdown().await;
            let mut out = Vec::new();
            let _ = ours.read_to_end(&mut out).await;
            drop(ours);
            within("server", task).await.expect("server task");
        });
    }
}

// ----- What a resumed session keeps, and what follows a handshake -----

/// The extension types and bodies of a ServerHello, those of `max_fragment_length`.
fn fragment_echo(sh: &ServerHello) -> Option<Vec<u8>> {
    sh.extension(ext::MAX_FRAGMENT_LENGTH).map(<[u8]>::to_vec)
}

/// The `max_fragment_length` of an EncryptedExtensions message.
fn fragment_echo13(message: &[u8]) -> Option<Vec<u8>> {
    let mut block = message.get(6..)?;
    while let [a, b, c, d, rest @ ..] = block {
        let (body, tail) = rest.split_at_checked(usize::from(u16::from_be_bytes([*c, *d])))?;
        if u16::from_be_bytes([*a, *b]) == ext::MAX_FRAGMENT_LENGTH {
            return Some(body.to_vec());
        }
        block = tail;
    }
    None
}

fn offering_fragment(hello: Hello, code: Option<u8>) -> Hello {
    match code {
        Some(code) => hello.set((ext::MAX_FRAGMENT_LENGTH, vec![code])),
        None => hello,
    }
}

/// Measured on nginx 1.30.9 and Postfix 3.10.13: a resumed handshake acknowledges the
/// length the session was made with, whatever its hello offers, none included.
#[tokio::test]
async fn a_resumed_session_keeps_its_fragment_length() {
    for (made, offered, echoed) in [
        (None, Some(1), None),
        (Some(1), Some(1), Some(1)),
        (Some(1), None, Some(1)),
        (Some(1), Some(2), Some(1)),
    ] {
        let mut persona = resumable(true, false);
        persona
            .server_hello
            .tls12_extensions
            .push(yaml("{ type: max_fragment_length, when: if_offered }"));
        let server = Server::new(persona);
        let hello = || Hello::tls12(&[SUITE]).set((ext::SESSION_TICKET, Vec::new()));
        let (first, _) = exchange(&server, offering_fragment(hello(), made), None).await;
        assert_eq!(
            fragment_echo(&first.server_hello),
            made.map(|c| vec![c]),
            "{made:?}"
        );
        let session = first.session;
        let ticket = session.ticket.clone().expect("a ticket");
        let again = with_ticket(offering_fragment(hello(), offered), &ticket);
        let (second, _) = exchange(&server, again, Some(&session)).await;
        assert!(second.resumed, "{made:?} {offered:?}");
        assert_eq!(
            fragment_echo(&second.server_hello),
            echoed.map(|c| vec![c]),
            "TLS 1.2: made {made:?}, offered {offered:?}"
        );

        let mut persona = psk_persona();
        persona
            .encrypted_extensions
            .push(yaml("{ type: max_fragment_length, when: if_offered }"));
        let server = Server::new(persona);
        let client = Client13::new();
        let first = offering_fragment(client.hello(), made);
        let run = run13(&server, &client.offer(first, None)).await;
        let ticket = run.tickets.first().cloned().expect("a ticket");
        let again = offering_fragment(client.hello(), offered);
        let run = offer13(&server, &client, again, &ticket, 0).await;
        assert!(run.resumed(), "{made:?} {offered:?}");
        assert_eq!(
            fragment_echo13(&run.done().encrypted_extensions),
            echoed.map(|c| vec![c]),
            "TLS 1.3: made {made:?}, offered {offered:?}"
        );
    }
}

#[tokio::test]
async fn a_key_update_request_is_answered_with_the_next_write_when_asked() {
    let mut persona = interop();
    persona.post_handshake.key_update_reply = KeyUpdateReply::WithNextWrite;
    let server = Server::new(persona);
    let (mut peer, task) = server.connect();
    tls13_connect(&mut peer).await;
    peer.echo(b"before").await.expect("echo");
    // Two requests with nothing written between them draw one answer.
    for _ in 0..2 {
        peer.send(content::HANDSHAKE, &[hs::KEY_UPDATE, 0, 0, 1, 1])
            .await
            .expect("send");
        peer.update_keys(true);
    }
    let silent = tokio::time::timeout(Duration::from_millis(200), peer.next()).await;
    assert!(silent.is_err(), "sent before it had anything to say");
    peer.send(content::APPLICATION_DATA, b"ping")
        .await
        .expect("send");
    let first = within("answer", peer.next()).await.expect("answer");
    assert!(
        matches!(first, Item::Handshake(t, _) if t == hs::KEY_UPDATE),
        "{first:?}"
    );
    peer.update_keys(false);
    assert_eq!(
        within("echo", peer.receive(4)).await.expect("echo"),
        b"ping"
    );
    peer.echo(b"and again").await.expect("echo");
    finish(peer, task).await;
}

#[tokio::test]
async fn after_the_handshake_a_record_of_another_version_meets_the_rule() {
    for rule in [false, true] {
        let mut persona = interop();
        // The rule of the handshake says nothing of what follows it.
        persona.reactions.record_version_change = Some(Reaction::alert(47));
        persona.reactions.established_record_version = rule.then(|| Reaction::alert(70));
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        peer.handshake12(&Hello::tls12(&[SUITE]), None)
            .await
            .expect("handshake");
        let mut record = peer.seal(content::APPLICATION_DATA, b"ping");
        record[2] = 1;
        peer.raw(&record).await.expect("send");
        // Without the rule the record fails its authentication, which covers the version.
        let want = if rule {
            PROTOCOL_VERSION
        } else {
            BAD_RECORD_MAC
        };
        assert_eq!(end_of(&mut peer).await, fatal(want), "rule {rule}");
        finish(peer, task).await;
    }
    // The header is judged first: a major version of no TLS, and a type of none, too.
    for header in [[content::APPLICATION_DATA, 4, 0], [0x47, 0x45, 0x54]] {
        let mut persona = interop();
        persona.reactions.established_record_version = Some(Reaction::alert(PROTOCOL_VERSION));
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        peer.handshake12(&Hello::tls12(&[SUITE]), None)
            .await
            .expect("handshake");
        let mut record = peer.seal(content::APPLICATION_DATA, b"ping");
        record[..3].copy_from_slice(&header);
        peer.raw(&record).await.expect("send");
        assert_eq!(
            end_of(&mut peer).await,
            fatal(PROTOCOL_VERSION),
            "{header:?}"
        );
        finish(peer, task).await;
    }
}

/// Within the handshake too a record of another version is judged by its header, before the
/// authentication that would fail for it.
#[tokio::test]
async fn under_the_new_keys_the_header_is_judged_before_the_record_is_opened() {
    for rule in [false, true] {
        let mut persona = interop();
        persona.reactions.record_version_change = rule.then(|| Reaction::alert(PROTOCOL_VERSION));
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        // Where the Finished is due: bytes that open under no key.
        peer.faults12.plain_after_ccs = vec![record(content::HANDSHAKE, 0x0301, &[0; 40])];
        let want = if rule {
            PROTOCOL_VERSION
        } else {
            BAD_RECORD_MAC
        };
        let ended = peer.handshake12(&Hello::tls12(&[SUITE]), None).await;
        assert_eq!(ended.expect_err("refused"), fatal(want), "rule {rule}");
        finish(peer, task).await;
    }
}

#[tokio::test]
async fn an_unasked_no_renegotiation_warning_meets_the_rule() {
    for rule in [false, true] {
        let mut persona = interop();
        persona.reactions.warning_no_renegotiation = rule.then(|| Reaction::alert(40));
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        peer.handshake12(&Hello::tls12(&[SUITE]), None)
            .await
            .expect("handshake");
        // Another warning is ignored either way.
        peer.send(content::ALERT, &[level::WARNING, 99])
            .await
            .expect("send");
        peer.echo(b"still here").await.expect("echo");
        peer.send(content::ALERT, &[level::WARNING, 100])
            .await
            .expect("send");
        if rule {
            assert_eq!(end_of(&mut peer).await, fatal(HANDSHAKE_FAILURE));
        } else {
            peer.echo(b"and here").await.expect("echo");
        }
        finish(peer, task).await;
    }
}

/// nginx and Postfix close without answering `close_notify`: nor is one sent on shutdown.
#[tokio::test]
async fn a_close_notify_that_is_not_answered_draws_none_on_shutdown() {
    for reply in [false, true] {
        let mut persona = interop();
        persona.post_handshake.reply_close_notify = reply;
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        peer.handshake12(&Hello::tls12(&[SUITE]), None)
            .await
            .expect("handshake");
        peer.send(content::ALERT, &[level::WARNING, 0])
            .await
            .expect("send");
        let end = end_of(&mut peer).await;
        if reply {
            assert_eq!(end, End::Alert(level::WARNING, 0));
        } else {
            assert!(!matches!(end, End::Alert(..)), "{end:?}");
        }
        finish(peer, task).await;
    }
    // Nor after an end of stream that no close_notify announced.
    for reply in [false, true] {
        let mut persona = interop();
        persona.post_handshake.reply_close_notify = reply;
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        peer.handshake12(&Hello::tls12(&[SUITE]), None)
            .await
            .expect("handshake");
        peer.close_write().await;
        let end = end_of(&mut peer).await;
        if reply {
            assert_eq!(end, End::Alert(level::WARNING, 0));
        } else {
            assert!(!matches!(end, End::Alert(..)), "{end:?}");
        }
        finish(peer, task).await;
    }
    // A server that closes first still says so.
    let mut persona = interop();
    persona.post_handshake.reply_close_notify = false;
    persona.reactions.tls13_user_canceled = None;
    let server = Server::new(persona);
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let env = server.env.clone();
    let task = tokio::spawn({
        let persona = server.persona.clone();
        async move {
            let (mut stream, _) =
                crate::server::accept(theirs, &persona, &identity(), env.as_ref())
                    .await
                    .expect("handshake");
            stream.shutdown().await.expect("shutdown");
        }
    });
    let mut peer = Peer::new(ours);
    peer.handshake12(&Hello::tls12(&[SUITE]), None)
        .await
        .expect("handshake");
    assert_eq!(end_of(&mut peer).await, End::Alert(level::WARNING, 0));
    within("server", task).await.expect("server task");
}

/// Under `sni.ack: any` a name with a space or bytes beyond ASCII is acknowledged like any
/// other (nginx 1.30.9, vsftpd 3.0.5); one with a NUL is not a name.
#[tokio::test]
async fn any_name_includes_the_unprintable_ones() {
    for (name, any) in [
        (&b"a b"[..], true),
        (b"b\xc3\xbccher.example", true),
        (b"a\x01b", true),
        (b"other.example", true),
    ] {
        for ack in [SniAck::Any, SniAck::Matched] {
            let mut persona = interop();
            persona.sni.ack = ack;
            let server = Server::new(persona);
            let mut body = vec![0];
            body.extend(vec16(name));
            let hello = Hello::tls12(&[SUITE]).set((ext::SERVER_NAME, vec16(&body)));
            let (done, _) = exchange(&server, hello, None).await;
            assert_eq!(
                done.server_hello.extension(ext::SERVER_NAME).is_some(),
                any && ack == SniAck::Any,
                "{name:?} {ack:?}"
            );
        }
    }
}

/// The observer's client completes a handshake with the engine and goes on, rightly or with a
/// `Finished` of the wrong length.
#[tokio::test]
async fn the_observers_keys_carry_a_connection_on() {
    for short in [false, true] {
        let mut persona = interop();
        persona.reactions.finished_length = Some(Reaction::alert(DECODE_ERROR));
        let server = Server::new(persona);
        let env = TestEnv::new(T0, 5);
        let share = ClientShare::generate(29, &env).expect("x25519");
        let hello = Hello::tls13(&[SUITE13], &[(29, share.public())]).encode();
        let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
        let task = server.start(theirs);
        ours.write_all(&record(content::HANDSHAKE, 0x0301, &hello))
            .await
            .expect("hello");
        let mut answer = Vec::new();
        let mut buf = [0u8; 4096];
        let (mut keys, used) = loop {
            let n = within("flight", ours.read(&mut buf)).await.expect("read");
            assert_ne!(n, 0, "closed within the flight");
            answer.extend_from_slice(&buf[..n]);
            if let Some((flight, keys, used)) = read_flight_keys(&hello, &share, &answer) {
                assert_eq!(flight.group, 29);
                break (keys, used);
            }
        };
        let len = short.then(|| keys.verify_data_len() - 1);
        let mut sent = keys.finished(len).expect("Finished");
        sent.extend(keys.seal(content::APPLICATION_DATA, b"ping").expect("seal"));
        ours.write_all(&sent).await.expect("send");
        let mut after = answer.split_off(used);
        ours.shutdown().await.expect("shutdown");
        within("answer", ours.read_to_end(&mut after))
            .await
            .expect("read");
        let records = keys.open(&after);
        if short {
            assert_eq!(records, [(content::ALERT, vec![2, DECODE_ERROR])]);
        } else {
            let data = (content::APPLICATION_DATA, b"ping".to_vec());
            assert!(records.contains(&data), "{records:?}");
        }
        within("server", task).await.expect("server task");
    }
}

/// A server that asks for a client certificate is given an empty one before the `Finished`;
/// rustls plays it here, the engine asking for none.
#[tokio::test]
async fn the_observers_keys_answer_a_certificate_request() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    // Deprecated only because it lacks post-quantum groups.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let id = identity();
    let key = &id.entries[0].keys[0];
    let chain: Vec<CertificateDer<'static>> = key
        .chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(chain.last().expect("certificate").clone())
        .expect("root");
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .expect("verifier");
    let der = key.key.to_pkcs8_der().expect("PKCS#8");
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(der.into()))
        .expect("config");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));

    let env = TestEnv::new(T0, 5);
    let share = ClientShare::generate(29, &env).expect("x25519");
    let hello = Hello::tls13(&[SUITE13], &[(29, share.public())]).encode();
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let mut tls = acceptor.accept(theirs).await.expect("handshake");
        let mut data = [0u8; 4];
        tls.read_exact(&mut data).await.expect("data");
        data
    });
    ours.write_all(&record(content::HANDSHAKE, 0x0301, &hello))
        .await
        .expect("hello");
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    let mut keys = loop {
        let n = within("flight", ours.read(&mut buf)).await.expect("read");
        assert_ne!(n, 0, "closed within the flight");
        answer.extend_from_slice(&buf[..n]);
        if let Some((flight, keys, _)) = read_flight_keys(&hello, &share, &answer) {
            assert!(flight.certificate_requested);
            break keys;
        }
    };
    let mut sent = keys.finished(None).expect("Finished");
    sent.extend(keys.seal(content::APPLICATION_DATA, b"ping").expect("seal"));
    ours.write_all(&sent).await.expect("send");
    assert_eq!(&within("server", task).await.expect("server task"), b"ping");
}

/// A hello too short for its version may have words of its own (vsftpd 3.0.5 names another
/// reason for it); one that holds a version is judged as any malformed hello.
#[tokio::test]
async fn a_hello_too_short_for_its_version_meets_its_own_rule() {
    for rule in [false, true] {
        let mut persona = interop();
        persona.reactions.malformed_hello = Reaction::alert(DECODE_ERROR);
        persona.reactions.short_hello = rule.then(|| Reaction::alert(ILLEGAL_PARAMETER));
        let server = Server::new(persona);
        for (body, short) in [(&[][..], true), (&[3], true), (&[3, 3], false)] {
            let (out, _) = answer(&server, &record(22, 0x0301, &hello_message(body))).await;
            let want = if rule && short {
                ILLEGAL_PARAMETER
            } else {
                DECODE_ERROR
            };
            assert_eq!(out.get(5..), Some(&[2, want][..]), "{body:?}, rule {rule}");
        }
    }
}
