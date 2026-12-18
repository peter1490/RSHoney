//! Opening bytes, RFC 1143 known answers, subnegotiation capture and negotiation anomalies.

mod common;

use common::*;
use rsh_proto_telnet::{
    AnomalyKind, EndReason, EnvCommand, EnvKind, InbandCommand, SubnegInfo, TelnetEventKind,
};
use tokio::time::Instant;

const AYT: u8 = 246;
const SENTINEL: &[u8] = b"\r\n[heron: yes]\r\n";

fn sb(option: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![IAC, SB, option];
    v.extend_from_slice(payload);
    v.extend_from_slice(&[IAC, SE]);
    v
}

#[tokio::test(start_paused = true)]
async fn heron_opening_bytes_and_timing_with_a_silent_client() {
    let mut h = start(heron());
    let t0 = Instant::now();
    let first = h.client.read_until(&[IAC, DO, 39]).await;
    assert_eq!(first, [IAC, DO, 24, IAC, DO, 32, IAC, DO, 35, IAC, DO, 39]);
    assert_eq!(t0.elapsed().as_millis(), 0);
    let second = h.client.read_until(&[IAC, DO, 31]).await;
    assert_eq!(second, [IAC, WILL, 3, IAC, WILL, 1, IAC, DO, 31]);
    // `await_replies` ends after 200 ms of silence.
    assert_eq!(t0.elapsed().as_millis(), 200);
    let rest = h.client.read_until(b"heron login: ").await;
    assert_eq!(t0.elapsed().as_millis(), 250);
    assert_eq!(rest, b"\r\nHeronOS 3.2 (heron) (vty0)\r\n\r\nheron login: ");
    let (summary, events) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert!(summary.fingerprint.negotiation.is_empty());
    assert!(matches!(
        events[0].kind,
        TelnetEventKind::SessionStart { .. }
    ));
    let sent = events
        .iter()
        .filter(|e| matches!(e.kind, TelnetEventKind::Negotiation { .. }))
        .count();
    assert_eq!(sent, 7);
}

#[tokio::test(start_paused = true)]
async fn wren_opening_bytes() {
    let mut h = start(wren());
    let all = h.client.read_until(b"User Name: ").await;
    let mut expected = vec![IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 31, IAC, 241];
    expected.extend_from_slice(
        b"\r\n\r\n    WREN-24G managed switch\r\n    authorised use only\r\n\r\nUser Name: ",
    );
    assert_eq!(show(&all), show(&expected));
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn heron_full_negotiation_is_captured_as_fingerprint() {
    let mut h = start(heron());
    h.client.read_until(&[IAC, DO, 39]).await;
    h.client
        .send(&[IAC, WILL, 24, IAC, WILL, 32, IAC, WILL, 35, IAC, WILL, 39])
        .await;
    let reqs = h.client.read_until(&sb(39, &[1])).await;
    let mut expected = sb(24, &[1]);
    expected.extend(sb(32, &[1]));
    expected.extend(sb(35, &[1]));
    expected.extend(sb(39, &[1]));
    assert_eq!(show(&reqs), show(&expected));

    let mut answers = sb(24, b"\x00XTERM-256COLOR");
    answers.extend(sb(32, b"\x0038400,38400"));
    answers.extend(sb(35, b"\x00ws7:0"));
    answers.extend(sb(
        39,
        b"\x00\x00USER\x01alice\x03LANG\x01C\x00DISPLAY\x01ws7:0",
    ));
    h.client.send(&answers).await;
    // The terminal type changed from nothing: ask again (RFC 1091 cycling).
    assert_eq!(h.client.read_until(&sb(24, &[1])).await, sb(24, &[1]));
    h.client.send(&sb(24, b"\x00XTERM")).await;
    assert_eq!(h.client.read_until(&sb(24, &[1])).await, sb(24, &[1]));
    // Third answer repeats the second: the list is exhausted, and the limit (3) is reached.
    h.client.send(&sb(24, b"\x00XTERM")).await;

    let second = h.client.read_until(&[IAC, DO, 31]).await;
    assert_eq!(second, [IAC, WILL, 3, IAC, WILL, 1, IAC, DO, 31]);
    let mut g2 = vec![IAC, DO, 3, IAC, DO, 1, IAC, WILL, 31];
    g2.extend(sb(31, &[0, 80, 0, 24]));
    h.client.send(&g2).await;
    // USER from NEW-ENVIRON fills the user-name step: the first prompt asks for the password.
    let banner = h.client.read_until(b"Password: ").await;
    assert_eq!(banner, b"\r\nHeronOS 3.2 (heron) (vty0)\r\n\r\nPassword: ");

    let (summary, events) = h.finish().await;
    let fp = &summary.fingerprint;
    assert_eq!(
        fp.negotiation_signature(),
        "WILL ttype,WILL tspeed,WILL xdisploc,WILL new_environ,DO sga,DO echo,WILL naws"
    );
    assert_eq!(fp.terminal_types, ["XTERM-256COLOR", "XTERM", "XTERM"]);
    assert_eq!(fp.window.map(|w| (w.cols, w.rows)), Some((80, 24)));
    assert_eq!(fp.terminal_speed.as_deref(), Some("38400,38400"));
    assert_eq!(fp.x_display.as_deref(), Some("ws7:0"));
    assert_eq!(fp.environment.len(), 3);
    assert_eq!(fp.environment[0].name, b"USER");
    assert_eq!(fp.environment[0].value.as_deref(), Some(&b"alice"[..]));
    assert_eq!(fp.environment[1].kind, EnvKind::Uservar);
    assert_eq!(fp.first_input_ms, Some(0));
    assert!(!fp.data_before_negotiation);
    assert_eq!(summary.username.as_deref(), Some("alice"));
    assert!(anomalies(&events).is_empty(), "{:?}", anomalies(&events));
    let env_event = events.iter().find_map(|e| match &e.kind {
        TelnetEventKind::Subnegotiation {
            info: SubnegInfo::Environment { old, command, vars },
            enabled,
            ..
        } => Some((*old, *command, vars.len(), *enabled)),
        _ => None,
    });
    assert_eq!(env_event, Some((false, EnvCommand::Is, 3, true)));
}

/// Each case: client bytes, then the exact server answer (before the AYT sentinel).
#[tokio::test(start_paused = true)]
async fn rfc1143_known_answers_per_option_and_state() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    // State now: ttype/tspeed/xdisploc/new_environ/naws remote WANTYES; sga/echo local WANTYES.
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("WILL ttype in WANTYES", vec![IAC, WILL, 24], sb(24, &[1])),
        ("WILL ttype in YES", vec![IAC, WILL, 24], vec![]),
        (
            "WONT ttype in YES",
            vec![IAC, WONT, 24],
            vec![IAC, DONT, 24],
        ),
        (
            "WILL ttype in NO (accept)",
            vec![IAC, WILL, 24],
            [vec![IAC, DO, 24], sb(24, &[1])].concat(),
        ),
        ("WONT tspeed in WANTYES", vec![IAC, WONT, 32], vec![]),
        (
            "WILL tspeed in NO (accept)",
            vec![IAC, WILL, 32],
            [vec![IAC, DO, 32], sb(32, &[1])].concat(),
        ),
        ("DONT echo in WANTYES", vec![IAC, DONT, 1], vec![]),
        (
            "DO echo in NO (accept)",
            vec![IAC, DO, 1],
            vec![IAC, WILL, 1],
        ),
        ("DONT echo in YES", vec![IAC, DONT, 1], vec![IAC, WONT, 1]),
        ("DONT echo in NO", vec![IAC, DONT, 1], vec![]),
        ("DO sga in WANTYES", vec![IAC, DO, 3], vec![]),
        (
            "WILL sga remote NO (accept)",
            vec![IAC, WILL, 3],
            vec![IAC, DO, 3],
        ),
        (
            "WILL echo remote (refuse)",
            vec![IAC, WILL, 1],
            vec![IAC, DONT, 1],
        ),
        ("WONT echo remote NO", vec![IAC, WONT, 1], vec![]),
        (
            "DO unlisted (refuse)",
            vec![IAC, DO, 200],
            vec![IAC, WONT, 200],
        ),
        (
            "WILL unlisted (refuse)",
            vec![IAC, WILL, 200],
            vec![IAC, DONT, 200],
        ),
        ("DO status (ignore)", vec![IAC, DO, 5], vec![]),
        ("WILL status (ignore)", vec![IAC, WILL, 5], vec![]),
        ("WONT unknown NO", vec![IAC, WONT, 201], vec![]),
        (
            "DO naws local (refuse)",
            vec![IAC, DO, 31],
            vec![IAC, WONT, 31],
        ),
        ("WILL naws in WANTYES", vec![IAC, WILL, 31], vec![]),
        ("WONT naws in YES", vec![IAC, WONT, 31], vec![IAC, DONT, 31]),
    ];
    for (name, send, expect) in cases {
        let mut bytes = send.clone();
        bytes.extend_from_slice(&[IAC, AYT]);
        h.client.send(&bytes).await;
        let got = h.client.read_until(SENTINEL).await;
        let got = &got[..got.len() - SENTINEL.len()];
        assert_eq!(show(got), show(&expect), "case {name}");
    }
    let (_, events) = h.finish().await;
    assert!(anomalies(&events).is_empty(), "{:?}", anomalies(&events));
    let ayts = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                TelnetEventKind::Command {
                    command: InbandCommand::AreYouThere,
                    ..
                }
            )
        })
        .count();
    assert_eq!(ayts, 22);
}

#[tokio::test(start_paused = true)]
async fn negotiation_loops_are_cut_per_option() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    let mut flood = Vec::new();
    for _ in 0..40 {
        flood.extend_from_slice(&[IAC, WILL, 200, IAC, WONT, 200]);
    }
    flood.extend_from_slice(&[IAC, AYT]);
    h.client.send(&flood).await;
    let got = h.client.read_until(SENTINEL).await;
    let refusals = got.windows(3).filter(|w| *w == [IAC, DONT, 200]).count();
    assert_eq!(
        refusals, 8,
        "16 negotiations accepted for the option: 8 WILL answered"
    );
    let (summary, events) = h.finish().await;
    assert_eq!(anomalies(&events), [AnomalyKind::NegotiationLoop]);
    assert_eq!(summary.fingerprint.negotiation.len(), 16);
}

#[tokio::test(start_paused = true)]
async fn total_control_budget_is_enforced() {
    let mut p = quick_heron();
    p.limits.negotiations_total = 10;
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    let mut flood = Vec::new();
    for i in 0..20u8 {
        flood.extend_from_slice(&[IAC, DO, 100 + i]);
    }
    h.client.send(&flood).await;
    let got = h.client.read_for(100).await;
    assert_eq!(got.windows(2).filter(|w| *w == [IAC, WONT]).count(), 10);
    let (_, events) = h.finish().await;
    assert_eq!(anomalies(&events), [AnomalyKind::NegotiationLoop]);
}

#[tokio::test(start_paused = true)]
async fn subnegotiation_anomalies() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    // Unsolicited: NAWS is still WANTYES (the client never said WILL).
    h.client.send(&sb(31, &[0, 100, 0, 40])).await;
    // Too long: 601 payload bytes against a 512-byte limit.
    h.client.send(&[IAC, WILL, 24]).await;
    let mut long = vec![0u8];
    long.extend(std::iter::repeat_n(b'A', 600));
    h.client.send(&sb(24, &long)).await;
    // Malformed: ended by IAC WILL instead of IAC SE; the WILL is then processed.
    h.client
        .send(&[IAC, SB, 31, 0, 90, 0, 30, IAC, WILL, 200, IAC, AYT])
        .await;
    let got = h.client.read_until(SENTINEL).await;
    assert!(
        got.windows(3).any(|w| w == [IAC, DONT, 200]),
        "{}",
        show(&got)
    );
    // Unterminated at close.
    h.client.send(&[IAC, SB, 24, 0, b'v', b't']).await;
    let (summary, events) = h.finish().await;
    assert_eq!(
        anomalies(&events),
        [
            AnomalyKind::UnsolicitedSubneg,
            AnomalyKind::SubnegTooLong,
            AnomalyKind::MalformedSubneg,
            AnomalyKind::UnsolicitedSubneg,
            AnomalyKind::UnterminatedSubneg,
        ]
    );
    let dropped: Vec<usize> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Subnegotiation { dropped, raw, .. } if *dropped > 0 => {
                assert_eq!(raw.len(), 512);
                Some(*dropped)
            }
            _ => None,
        })
        .collect();
    assert_eq!(dropped, [89]);
    // The last complete window size wins.
    assert_eq!(
        summary.fingerprint.window.map(|w| (w.cols, w.rows)),
        Some((90, 30))
    );
}

#[tokio::test(start_paused = true)]
async fn environment_injection_is_flagged_and_feeds_the_user_name() {
    let mut h = start(heron());
    h.client.read_until(&[IAC, DO, 39]).await;
    h.client.send(&[IAC, WILL, 39]).await;
    h.client.read_until(&sb(39, &[1])).await;
    h.client.send(&sb(39, b"\x00\x00USER\x01-froot")).await;
    h.client.read_until(b"Password: ").await;
    h.client.send(b"x\r\n").await;
    h.client.read_until(b"Authentication refused.\r\n").await;
    let (summary, events) = h.finish().await;
    assert_eq!(anomalies(&events), [AnomalyKind::EnvInjection]);
    let creds = credentials(&events);
    assert_eq!(creds[0].0.username.as_deref(), Some("-froot"));
    assert_eq!(summary.failed_attempts, 1);
}

#[tokio::test(start_paused = true)]
async fn old_environ_is_captured() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, 36]).await;
    let got = h.client.read_until(&sb(36, &[1])).await;
    assert_eq!(got, [vec![IAC, DO, 36], sb(36, &[1])].concat());
    h.client.send(&sb(36, b"\x00\x00USER\x01bob")).await;
    h.client.send(&[IAC, AYT]).await;
    h.client.read_until(SENTINEL).await;
    let (summary, events) = h.finish().await;
    let old = events.iter().any(|e| {
        matches!(
            &e.kind,
            TelnetEventKind::Subnegotiation {
                info: SubnegInfo::Environment { old: true, .. },
                ..
            }
        )
    });
    assert!(old);
    assert_eq!(
        summary.fingerprint.environment[0].value.as_deref(),
        Some(&b"bob"[..])
    );
}

#[tokio::test(start_paused = true)]
async fn in_band_commands_at_login() {
    // Heron restarts the prompt on IP; EC and EL edit the line.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, DO, 1]).await; // let the server echo
    h.client.send(b"adm").await;
    h.client.send(&[IAC, 244]).await; // IP
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admz").await;
    h.client.send(&[IAC, 247]).await; // EC
    h.client.send(b"in\r").await;
    let echo = h.client.read_until(b"Password: ").await;
    assert_eq!(show(&echo), show(b"admz\x08 \x08in\r\nPassword: "));
    h.client.send(&[IAC, 242, IAC, 241]).await; // DM, NOP: recorded only
    h.client.send(b"hunter2\r").await;
    h.client.read_until(b"$ ").await;
    let (summary, events) = h.finish().await;
    assert_eq!(summary.principal.as_deref(), Some("admin"));
    let cmds: Vec<InbandCommand> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Command { command, .. } => Some(*command),
            _ => None,
        })
        .collect();
    assert_eq!(
        cmds,
        [
            InbandCommand::InterruptProcess,
            InbandCommand::EraseCharacter,
            InbandCommand::DataMark,
            InbandCommand::Nop
        ]
    );

    // Wren disconnects on BRK during login.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(&[IAC, 243]).await;
    let (summary, _, _) = h.wait_end().await;
    assert_eq!(summary.end_reason, EndReason::Interrupted);
}
