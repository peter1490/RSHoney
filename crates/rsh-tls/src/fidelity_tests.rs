//! Behaviours measured on the lab's references (nginx 1.30.9, nginx 1.28.3, Apache 2.4.72,
//! vsftpd 3.0.5) that a persona states explicitly: bytes after an alert, answers to the
//! client's alerts, key shares for unlisted groups, and per-read handshake timeouts.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::codes::{AlertDescription, content, hs, level};
use crate::error::TlsErrorKind;
use crate::persona::{PeerAlertReaction, Reaction, TlsPersona};
use crate::scenario_tests::*;
use crate::testclient::*;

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
