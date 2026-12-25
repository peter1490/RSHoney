//! Hostile input: arbitrary bytes, Telnet noise, byte limits. The engine must never panic,
//! must end, and must keep its event output bounded.

mod common;

use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_proto_telnet::{
    AnomalyKind, CharsetRules, EndReason, EventLog, LinemodeRules, SlcAnswer, StartTlsRules,
    TelnetEvent, TelnetOption, TelnetPersona, TelnetServices, TelnetSummary, Terminator,
    serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An "upgrade" that hands the stream back: what follows FOLLOWS is parsed again as Telnet.
struct PassThrough;

impl TlsUpgrader for PassThrough {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let summary = TlsSummary {
                version: "none".into(),
                cipher_suite: "none".into(),
                sni: None,
                alpn: None,
            };
            Ok((io, summary))
        })
    }
}

/// [`start`] with a TLS upgrader present; only personas that turn START_TLS on use it.
fn start_hostile(persona: TelnetPersona) -> Harness {
    let (client, server) = tokio::io::duplex(1 << 16);
    let log = EventLog::new(100_000);
    let auth = Arc::new(TestAuth::default());
    let shutdown = tokio_util::sync::CancellationToken::new();
    let backend = shell();
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(auth.clone())
        .with_backend(Arc::new(backend.clone()))
        .with_tls_upgrader(Arc::new(PassThrough))
        .with_shutdown(shutdown.clone());
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(services),
        Arc::new(TokioEnv::new()),
    ));
    Harness {
        client: Client {
            io: client,
            buf: Vec::new(),
        },
        log,
        auth,
        backend,
        shutdown,
        task,
    }
}

/// Heron without waits, with BINARY, CHARSET, LINEMODE, START_TLS, AUTHENTICATION and
/// ENCRYPT all turned on.
fn all_options() -> TelnetPersona {
    let mut p = quick_heron();
    for option in [
        TelnetOption::BINARY,
        TelnetOption::CHARSET,
        TelnetOption::LINEMODE,
        TelnetOption::START_TLS,
        TelnetOption::AUTHENTICATION,
        TelnetOption::ENCRYPT,
    ] {
        p.negotiation.options.insert(
            option,
            serde_yaml_ng::from_str("{ local: accept, remote: accept }").expect("policy"),
        );
    }
    p.negotiation.opening.push(
        serde_yaml_ng::from_str(
            "send: [ { do: linemode }, { do: start_tls }, { do: charset }, { do: binary }, { do: authentication }, { do: encrypt } ]",
        )
        .expect("step"),
    );
    p.negotiation.authentication = Some(rsh_proto_telnet::AuthenticationRules {
        reply: rsh_proto_telnet::HexBytes(vec![1]),
        max_answers: 64,
    });
    p.negotiation.linemode = Some(LinemodeRules {
        mode_mask: Some(0x1b),
        slc: SlcAnswer::Ack,
        max_answers: 64,
        ..LinemodeRules::default()
    });
    p.negotiation.charset = Some(CharsetRules {
        accept: vec!["UTF-8".into()],
        max_answers: 64,
    });
    p.negotiation.start_tls = Some(StartTlsRules {
        require_server_follows: false,
        reset_options: true,
        after_handshake: Vec::new(),
        only_before_login: false,
        handshake_timeout_secs: 5,
    });
    p.input.binary_line_endings = Some(vec![Terminator::Lf, Terminator::Cr]);
    p.output.binary_unconverted = true;
    p.validate().expect("persona");
    p
}

/// Negotiations and subnegotiations of the options [`all_options`] turns on.
fn option_noise() -> impl Strategy<Value = Vec<u8>> {
    let option = prop_oneof![Just(0u8), Just(34), Just(37), Just(38), Just(42), Just(46)];
    let piece = prop_oneof![
        (251u8..=254, option.clone()).prop_map(|(v, o)| vec![IAC, v, o]),
        (
            option,
            0u8..=8,
            prop::collection::vec(
                prop_oneof![Just(b' '), Just(b';'), Just(IAC), Just(0u8), any::<u8>()],
                0..120
            )
        )
            .prop_map(|(o, command, d)| {
                let mut v = vec![IAC, SB, o, command];
                v.extend_from_slice(&d);
                v.extend_from_slice(&[IAC, SE]);
                v
            }),
        Just(vec![IAC, SB, 46, 1, IAC, SE]),
        Just(b"id\n".to_vec()),
        Just(b"id\r".to_vec()),
        prop::collection::vec(any::<u8>(), 0..20),
    ];
    prop::collection::vec(piece, 0..30).prop_map(|v| v.concat())
}

/// Sends `chunks` (with a short pause between them) while draining output, then closes.
fn run_case(
    persona: TelnetPersona,
    prefix: &[u8],
    chunks: Vec<Vec<u8>>,
) -> (TelnetSummary, Vec<TelnetEvent>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let prefix = prefix.to_vec();
    rt.block_on(async move {
        let h = start_hostile(persona);
        let (mut rd, mut wr) = tokio::io::split(h.client.io);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
            sink.len()
        });
        let _ = wr.write_all(&prefix).await;
        for c in chunks {
            if wr.write_all(&c).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
        let _ = wr.shutdown().await;
        drop(wr);
        let summary = tokio::time::timeout(std::time::Duration::from_secs(7200), h.task)
            .await
            .expect("engine ends")
            .expect("joins")
            .expect("ok");
        let _ = reader.await;
        (summary, h.log.events())
    })
}

fn check_bounds(p: &TelnetPersona, s: &TelnetSummary, events: &[TelnetEvent]) {
    let anomaly_events = events
        .iter()
        .filter(|e| matches!(e.kind, rsh_proto_telnet::TelnetEventKind::Anomaly { .. }))
        .count();
    assert!(anomaly_events as u32 <= p.limits.max_anomaly_events);
    // AUTHENTICATION tokens kept per connection.
    let tokens = events
        .iter()
        .filter(|e| {
            matches!(
                &e.kind,
                rsh_proto_telnet::TelnetEventKind::Credential { credential, .. }
                    if matches!(credential.secret, rsh_base::CapturedSecret::ChallengeResponse { .. })
            )
        })
        .count();
    assert!(tokens <= 8, "{tokens}");
    assert!(s.fingerprint.negotiation.len() <= rsh_proto_telnet::FP_MAX_NEGOTIATIONS);
    assert!(s.fingerprint.terminal_types.len() <= rsh_proto_telnet::FP_MAX_TTYPES);
    assert!(s.fingerprint.environment.len() <= rsh_proto_telnet::FP_MAX_ENV);
    let ends = events
        .iter()
        .filter(|e| matches!(e.kind, rsh_proto_telnet::TelnetEventKind::SessionEnd { .. }))
        .count();
    assert_eq!(ends, 1);
}

/// Telnet-shaped noise: commands, negotiations, subnegotiations and data.
fn noise() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..40),
        (236u8..=255).prop_map(|c| vec![IAC, c]),
        (251u8..=254, any::<u8>()).prop_map(|(v, o)| vec![IAC, v, o]),
        (
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..80),
            any::<bool>()
        )
            .prop_map(|(o, mut d, end)| {
                let mut v = vec![IAC, SB, o];
                v.append(&mut d);
                if end {
                    v.extend_from_slice(&[IAC, SE]);
                }
                v
            }),
        Just(b"\r\n".to_vec()),
        Just(b"\r\0".to_vec()),
        Just(vec![0x08, 0x7f, 0x15]),
    ];
    prop::collection::vec(piece, 0..30).prop_map(|v| v.concat())
}

/// What a terminal driver reacts to, among Telnet commands and subnegotiations.
fn terminal_noise() -> impl Strategy<Value = Vec<u8>> {
    let key = prop_oneof![
        Just(0u8),
        Just(3),
        Just(4),
        Just(9),
        Just(10),
        Just(13),
        Just(0x11),
        Just(0x12),
        Just(0x13),
        Just(0x15),
        Just(0x16),
        Just(0x17),
        Just(0x1a),
        Just(0x1c),
        Just(0x7f),
        Just(b'a'),
        Just(b' '),
        any::<u8>(),
    ];
    let piece = prop_oneof![
        prop::collection::vec(key, 1..40),
        noise(),
        (251u8..=254, any::<u8>()).prop_map(|(v, o)| vec![IAC, v, o]),
        (
            prop_oneof![Just(31u8), Just(24), Just(34), Just(5)],
            prop::collection::vec(any::<u8>(), 0..12)
        )
            .prop_map(|(o, d)| [vec![IAC, SB, o], d, vec![IAC, SE]].concat()),
        Just(b"jsmith\r".to_vec()),
        Just(b"-x\r".to_vec()),
        // `LINEMODE` lists of special characters and modes.
        prop::collection::vec((0u8..=40, any::<u8>(), any::<u8>()), 0..80).prop_map(|list| {
            let mut v = vec![IAC, 251, 34, IAC, SB, 34, 3];
            for (func, flags, value) in list {
                for x in [func, flags, value] {
                    v.push(x);
                    if x == IAC {
                        v.push(IAC);
                    }
                }
            }
            v.extend_from_slice(&[IAC, SE]);
            v
        }),
        any::<u8>().prop_map(|mode| vec![IAC, SB, 34, 1, mode, IAC, SE]),
    ];
    prop::collection::vec(piece, 0..24).prop_map(|v| v.concat())
}

/// Where the noise meets the dialogue.
#[derive(Clone, Copy, Debug)]
enum State {
    /// At the first prompt.
    FirstPrompt,
    /// Logged in.
    Session,
    /// In the wait after a wrong password.
    FailureDelay,
}

/// Brings a captured persona to `state`, answering its opening and waiting for each prompt,
/// then sends `chunks` and closes.
fn run_from(
    persona: TelnetPersona,
    state: State,
    chunks: Vec<Vec<u8>>,
) -> (TelnetSummary, Vec<TelnetEvent>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let mut h = start(persona);
        refuse_until(&mut h.client, b"login: ").await;
        match state {
            State::FirstPrompt => {}
            State::Session | State::FailureDelay => {
                h.client.send(b"admin\r").await;
                h.client.read_until(b"Password: ").await;
                if matches!(state, State::Session) {
                    h.client.send(b"hunter2\r").await;
                    h.client.read_until(b"$ ").await;
                } else {
                    h.client.send(b"wrong\r").await;
                    let said = h.client.read_for(100).await;
                    assert!(
                        !said.windows(9).any(|w| w == b"incorrect"),
                        "the wait is over"
                    );
                    assert_eq!(h.auth.seen.lock().expect("lock").len(), 1);
                }
            }
        }
        let (mut rd, mut wr) = tokio::io::split(h.client.io);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
        });
        for c in chunks {
            if wr.write_all(&c).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
        let _ = wr.shutdown().await;
        drop(wr);
        let summary = tokio::time::timeout(std::time::Duration::from_secs(7200), h.task)
            .await
            .expect("engine ends")
            .expect("joins")
            .expect("ok");
        let _ = reader.await;
        (summary, h.log.events())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn captured_personas_survive_terminal_noise(
        chunks in prop::collection::vec(terminal_noise(), 0..6),
        busybox in any::<bool>(),
        state in prop_oneof![
            Just(State::FirstPrompt),
            Just(State::Session),
            Just(State::FailureDelay),
        ],
    ) {
        let p = captured(if busybox { "captured-busybox-telnetd-1.37.0" } else { "captured-inetutils-telnetd-2.6" });
        let (s, events) = run_from(p.clone(), state, chunks);
        if matches!(state, State::Session) {
            prop_assert_eq!(s.principal.as_deref(), Some("admin"));
        }
        check_bounds(&p, &s, &events);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..400), 0..8), wren_p in any::<bool>()) {
        let p = if wren_p { wren() } else { heron() };
        let total: usize = chunks.iter().map(Vec::len).sum();
        let (s, events) = run_case(p.clone(), b"", chunks);
        prop_assert!(s.bytes_in as usize <= total);
        check_bounds(&p, &s, &events);
    }

    #[test]
    fn telnet_noise_never_panics(chunks in prop::collection::vec(noise(), 0..6), wren_p in any::<bool>()) {
        let p = if wren_p { wren() } else { quick_heron() };
        let (s, events) = run_case(p.clone(), b"", chunks);
        check_bounds(&p, &s, &events);
    }

    #[test]
    fn option_noise_never_panics(chunks in prop::collection::vec(option_noise(), 0..6), login in any::<bool>()) {
        let p = all_options();
        let prefix: &[u8] = if login { b"admin\rhunter2\r" } else { b"" };
        let (s, events) = run_case(p.clone(), prefix, chunks);
        check_bounds(&p, &s, &events);
        let answered = events
            .iter()
            .filter(|e| matches!(e.kind, rsh_proto_telnet::TelnetEventKind::SubnegAnswered { .. }))
            .count();
        prop_assert!(answered <= 128, "{}", answered);
    }

    #[test]
    fn noise_after_login_never_panics(chunks in prop::collection::vec(noise(), 0..6), raw in any::<bool>()) {
        let mut p = quick_heron();
        if raw {
            p.session.input_mode = rsh_proto_telnet::InputMode::Raw;
        }
        let (s, events) = run_case(p.clone(), b"admin\rhunter2\r", chunks);
        prop_assert_eq!(s.principal.as_deref(), Some("admin"));
        check_bounds(&p, &s, &events);
    }
}

#[test]
fn input_limit_ends_the_connection() {
    let mut p = quick_heron();
    p.limits.max_input_bytes = 5000;
    let flood = [IAC, 241].repeat(3000);
    let (s, events) = run_case(p, b"", vec![flood]);
    assert_eq!(s.end_reason, EndReason::InputLimit);
    let kinds = anomalies(&events);
    assert_eq!(
        kinds,
        [AnomalyKind::NegotiationLoop, AnomalyKind::InputLimit]
    );
    assert_eq!(s.commands, 512);
}

#[test]
fn held_input_is_bounded_during_the_opening() {
    // Heron waits for replies during the opening; 20 KB of typed-ahead data overflows the
    // 8 KiB hold.
    let chunks = vec![vec![b'x'; 4000]; 5];
    let (s, events) = run_case(heron(), b"", chunks);
    assert!(anomalies(&events).contains(&AnomalyKind::InputLimit));
    assert_eq!(s.end_reason, EndReason::ClientClosed);
    assert!(s.fingerprint.data_before_negotiation);
}

#[test]
fn hostile_sequences() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("lone IAC at end", vec![b'a', IAC]),
        ("IAC SB at end", vec![IAC, SB]),
        (
            "SB IAC IAC payload",
            vec![IAC, SB, 24, 0, IAC, IAC, IAC, IAC, IAC, SE],
        ),
        (
            "nested SB",
            vec![IAC, SB, 24, IAC, SB, 31, 0, 1, 0, 1, IAC, SE],
        ),
        ("SE outside SB", vec![IAC, SE, IAC, SE]),
        ("NAWS short", vec![IAC, WILL, 31, IAC, SB, 31, 0, IAC, SE]),
        (
            "env garbage",
            vec![IAC, WILL, 39, IAC, SB, 39, 0, 2, 2, 2, 1, 1, 3, IAC, SE],
        ),
        ("only CR", vec![b'\r'; 300]),
        ("NUL flood", vec![0; 3000]),
        ("all bytes", (0..=255u8).collect()),
    ];
    for (name, input) in cases {
        for p in [quick_heron(), wren()] {
            let (s, events) = run_case(p.clone(), b"", vec![input.clone()]);
            check_bounds(&p, &s, &events);
            assert!(
                !matches!(s.end_reason, EndReason::IoError { .. }),
                "case {name}: {:?}",
                s.end_reason
            );
        }
    }
}
