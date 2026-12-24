//! Login scripts: echo modes, credentials, failures, limits, line endings, timeouts.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_telnet::{
    AnomalyKind, BackendInput, EndReason, Field, LineEnd, LineFate, LoginStep, Stage,
    TelnetEventKind, Template,
};
use tokio::time::Instant;

fn lines(events: &[rsh_proto_telnet::TelnetEvent]) -> Vec<TelnetEventKind> {
    events
        .iter()
        .filter(|e| matches!(e.kind, TelnetEventKind::Line { .. }))
        .map(|e| e.kind.clone())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn heron_login_echo_credential_and_session() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, DO, 1]).await;
    h.client.send(b"admin\r\n").await;
    assert_eq!(
        h.client.read_until(b"Password: ").await,
        b"admin\r\nPassword: "
    );
    h.client.send(b"hunter2\r\n").await;
    let after = h.client.read_until(b"$ ").await;
    assert_eq!(
        show(&after),
        show(b"\r\nLast seen: Thu Jan  1 00:00:00 2026\r\nWelcome to HeronOS, admin.\r\n$ ")
    );
    h.client.send(b"id\r\n").await;
    let out = h.client.read_until(b"$ ").await;
    assert_eq!(show(&out), show(b"id\r\nuid=0(root) gid=0(root)\r\n$ "));
    h.client.send(b"exit\r").await;
    let (summary, events, rest) = h.wait_end().await;
    assert_eq!(show(&rest), show(b"exit\r\n\r\nsigned off\r\n"));
    assert_eq!(
        summary.end_reason,
        EndReason::BackendExit(rsh_proto_telnet::BackendExitReason::Closed)
    );
    assert_eq!(summary.principal.as_deref(), Some("admin"));
    assert_eq!(summary.username.as_deref(), Some("admin"));
    assert_eq!(summary.credentials, 1);
    assert_eq!(summary.lines, 4);

    let creds = credentials(&events);
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].0.mechanism, "password");
    assert_eq!(creds[0].0.username.as_deref(), Some("admin"));
    assert_eq!(password(&creds[0].0), "hunter2");
    assert_eq!(
        creds[0].1,
        AuthDecision::Accept {
            principal: "admin".into()
        }
    );

    let l = lines(&events);
    match &l[0] {
        TelnetEventKind::Line {
            stage,
            step,
            edited,
            raw,
            end,
            redacted,
            ..
        } => {
            assert_eq!(*stage, Stage::Login);
            assert_eq!(*step, Some(0));
            assert_eq!(edited, b"admin");
            assert_eq!(raw, b"admin\r");
            assert_eq!(*end, LineEnd::Cr);
            assert!(!redacted);
        }
        other => panic!("{other:?}"),
    }
    match &l[1] {
        TelnetEventKind::Line {
            redacted,
            raw,
            edited,
            keystrokes,
            ..
        } => {
            assert!(redacted);
            assert!(raw.is_empty() && edited.is_empty());
            assert_eq!(*keystrokes, 8);
        }
        other => panic!("{other:?}"),
    }
    match &l[2] {
        TelnetEventKind::Line { stage, edited, .. } => {
            assert_eq!(*stage, Stage::Session);
            assert_eq!(edited, b"id");
        }
        other => panic!("{other:?}"),
    }
    let rec = h_recorded(&events);
    assert!(rec);
    let order: Vec<&str> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Credential { .. } => Some("credential"),
            TelnetEventKind::Login { .. } => Some("login"),
            TelnetEventKind::BackendExit { .. } => Some("backend_exit"),
            TelnetEventKind::SessionEnd { .. } => Some("end"),
            _ => None,
        })
        .collect();
    assert_eq!(order, ["credential", "login", "backend_exit", "end"]);
}

fn h_recorded(events: &[rsh_proto_telnet::TelnetEvent]) -> bool {
    events.iter().any(|e| {
        matches!(&e.kind, TelnetEventKind::BackendExit { bytes_in, bytes_out, .. }
            if *bytes_in == 6 && *bytes_out > 0)
    })
}

#[tokio::test(start_paused = true)]
async fn backend_sees_lines_and_context() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\rhunter2\rid\rexit\r").await;
    let backend = h.backend.clone();
    let (_, _, out) = h.wait_end().await;
    // No WILL ECHO agreement: Heron echoes nothing.
    assert!(out.starts_with(b"Password: "), "{}", show(&out));
    let rec = backend.recorded.lock().unwrap().clone();
    assert_eq!(
        rec,
        [
            BackendInput::Line(bytes::Bytes::from_static(b"id")),
            BackendInput::Line(bytes::Bytes::from_static(b"exit"))
        ]
    );
    let ctx = backend.contexts.lock().unwrap()[0].clone();
    assert_eq!(ctx.principal, "admin");
    assert_eq!(ctx.username.as_deref(), Some("admin"));
}

#[tokio::test(start_paused = true)]
async fn wren_asterisks_and_enable_password() {
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(b"admin\r\n").await;
    assert_eq!(
        h.client.read_until(b"Password: ").await,
        b"admin\r\nPassword: "
    );
    h.client.send(b"hunx\x08ter2\r\n").await;
    let echo = h.client.read_until(b"Privileged password: ").await;
    assert_eq!(
        show(&echo),
        show(b"****\x08 \x08****\r\n\r\nPrivileged password: ")
    );
    h.client.send(b"en-secret\r\n").await;
    // Echo none for the enable password, then the success text and the backend prompt.
    assert_eq!(h.client.read_until(b"$ ").await, b"\r\n$ ");
    let (summary, events) = h.finish().await;
    let creds = credentials(&events);
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[0].0.mechanism, "password");
    assert_eq!(password(&creds[0].0), "hunter2");
    assert_eq!(creds[1].0.mechanism, "enable");
    assert_eq!(creds[1].0.username.as_deref(), Some("admin"));
    assert_eq!(password(&creds[1].0), "en-secret");
    assert_eq!(summary.principal.as_deref(), Some("admin"));

    // A wrong enable password fails the whole login and restarts at the user name.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(b"admin\r\nhunter2\r\nnope\r\n").await;
    let t0 = Instant::now();
    let got = h.client.read_until(b"User Name: ").await;
    assert_eq!(t0.elapsed(), Duration::from_millis(500));
    assert!(
        got.ends_with(b"\r\n!! rejected, try again\r\n\r\nUser Name: "),
        "{}",
        show(&got)
    );
    let (summary, events) = h.finish().await;
    assert_eq!(summary.failed_attempts, 1);
    assert!(summary.principal.is_none());
    let decisions: Vec<AuthDecision> = credentials(&events).into_iter().map(|c| c.1).collect();
    assert_eq!(
        decisions,
        [
            AuthDecision::Accept {
                principal: "admin".into()
            },
            AuthDecision::Reject
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn failure_delay_attempt_limit_and_typed_ahead_input() {
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    // Everything typed at once: the engine processes it across the failure delays.
    h.client.send(b"u1\r\np1\r\nu2\r\np2\r\nu3\r\np3\r\n").await;
    let t0 = Instant::now();
    let (summary, events, out) = h.wait_end().await;
    assert_eq!(t0.elapsed(), Duration::from_millis(1500));
    assert!(
        out.ends_with(b"\r\n!! rejected, try again\r\n\r\n!! too many failures, closing\r\n"),
        "{}",
        show(&out)
    );
    assert_eq!(out.windows(11).filter(|w| *w == b"User Name: ").count(), 2);
    assert_eq!(summary.end_reason, EndReason::LoginLimit);
    assert_eq!(summary.failed_attempts, 3);
    let users: Vec<String> = credentials(&events)
        .into_iter()
        .map(|c| c.0.username.unwrap_or_default())
        .collect();
    assert_eq!(users, ["u1", "u2", "u3"]);
    let attempts: Vec<u32> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Credential { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .collect();
    assert_eq!(attempts, [0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn password_only_login() {
    let mut p = quick_heron();
    p.login.steps = vec![LoginStep {
        prompt: Template::parse("Access code: ").unwrap(),
        field: Field::Password,
        echo: rsh_proto_telnet::Echo::None,
        mechanism: None,
        before_prompt: vec![],
        after_line: vec![],
        newline_without_echo: None,
        eof: None,
        signals: vec![],
        extra_newline_at: None,
        prompt_before_setup: false,
    }];
    let mut h = start(p);
    h.client.read_until(b"Access code: ").await;
    h.client.send(b"wrong\r").await;
    h.client
        .read_until(b"Authentication refused.\r\nAccess code: ")
        .await;
    h.client.send(b"letmein\r").await;
    h.client.read_until(b"$ ").await;
    let (summary, events) = h.finish().await;
    let creds = credentials(&events);
    assert_eq!(creds.len(), 2);
    assert!(creds.iter().all(|c| c.0.username.is_none()));
    assert_eq!(summary.principal.as_deref(), Some("admin"));
}

#[tokio::test(start_paused = true)]
async fn per_step_negotiation_items() {
    let mut p = quick_heron();
    p.login.steps[1].before_prompt = vec![rsh_proto_telnet::OutItem::Will(
        rsh_proto_telnet::TelnetOption::ECHO,
    )];
    p.login.steps[1].after_line = vec![rsh_proto_telnet::OutItem::Wont(
        rsh_proto_telnet::TelnetOption::ECHO,
    )];
    // Remove the opening WILL ECHO so the step items drive the state.
    p.negotiation.opening = vec![];
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\r").await;
    let got = h.client.read_until(b"Password: ").await;
    assert_eq!(got, [&[IAC, WILL, 1][..], b"Password: "].concat());
    h.client.send(&[IAC, DO, 1]).await;
    h.client.send(b"nope\r").await;
    let got = h.client.read_until(b"refused.\r\n").await;
    assert_eq!(
        got,
        [&[IAC, WONT, 1][..], b"\r\nAuthentication refused.\r\n"].concat()
    );
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn empty_user_names() {
    // Heron re-prompts.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"\r").await;
    h.client.read_until(b"heron login: ").await;
    let (summary, _) = h.finish().await;
    assert_eq!(summary.credentials, 0);
    // Wren accepts an empty name and asks for the password.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(b"\r\n").await;
    assert_eq!(h.client.read_until(b"Password: ").await, b"\r\nPassword: ");
    h.client.send(b"x\r\n").await;
    h.client.read_until(b"try again").await;
    let (_, events) = h.finish().await;
    assert_eq!(credentials(&events)[0].0.username.as_deref(), Some(""));
}

#[tokio::test(start_paused = true)]
async fn line_endings_follow_the_persona() {
    // Wren accepts CR LF and CR NUL only; a bare LF is a control byte (dropped).
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(b"adm\nin\r\0").await;
    assert_eq!(
        h.client.read_until(b"Password: ").await,
        b"admin\r\nPassword: "
    );
    let (_, events) = h.finish().await;
    match &lines(&events)[0] {
        TelnetEventKind::Line {
            edited, end, raw, ..
        } => {
            assert_eq!(edited, b"admin");
            assert_eq!(*end, LineEnd::CrNul);
            assert_eq!(raw, b"adm\nin\r\0");
        }
        other => panic!("{other:?}"),
    }
    // Heron ends a line on CR and swallows the NUL after it.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\r\0").await;
    h.client.read_until(b"Password: ").await;
    h.client.send(b"hunter2\n").await;
    h.client.read_until(b"$ ").await;
    let (summary, events) = h.finish().await;
    assert_eq!(summary.principal.as_deref(), Some("admin"));
    assert!(anomalies(&events).is_empty(), "{:?}", anomalies(&events));
}

#[tokio::test(start_paused = true)]
async fn over_long_lines() {
    // Wren disconnects with a text.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(&[b'a'; 70]).await;
    let (summary, events, out) = h.wait_end().await;
    assert!(
        out.ends_with(b"\r\n!! input too long\r\n"),
        "{}",
        show(&out)
    );
    assert_eq!(out.iter().filter(|&&b| b == b'a').count(), 64);
    assert_eq!(summary.end_reason, EndReason::OverLongLine);
    assert!(anomalies(&events).contains(&AnomalyKind::OverLongLine));
    // Heron truncates and carries on.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    let mut long = vec![b'u'; 600];
    long.push(b'\r');
    h.client.send(&long).await;
    h.client.read_until(b"Password: ").await;
    let (summary, events) = h.finish().await;
    assert_eq!(summary.username.map(|u| u.len()), Some(512));
    match &lines(&events)[0] {
        TelnetEventKind::Line {
            fate,
            keystrokes,
            raw,
            raw_dropped,
            ..
        } => {
            assert_eq!(*fate, LineFate::Truncated);
            assert_eq!(*keystrokes, 601);
            assert_eq!(raw.len(), 601);
            assert_eq!(*raw_dropped, 0);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(anomalies(&events), [AnomalyKind::OverLongLine]);
}

#[tokio::test(start_paused = true)]
async fn binary_input_and_non_utf8_password() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"ad\x01min\r").await;
    h.client.read_until(b"Password: ").await;
    h.client.send(b"p\xe9\xff\xff\r").await;
    h.client.read_until(b"refused.\r\n").await;
    let (_, events) = h.finish().await;
    assert_eq!(anomalies(&events), [AnomalyKind::BinaryInput]);
    let c = &credentials(&events)[0].0;
    assert_eq!(c.username.as_deref(), Some("ad\u{1}min"));
    assert_eq!(
        c.secret,
        CapturedSecret::PlaintextBytes {
            password: vec![b'p', 0xe9, 0xff]
        }
    );
}

#[tokio::test(start_paused = true)]
async fn keystroke_timing() {
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"a").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.client.send(b"b").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    h.client.send(b"c\r").await;
    h.client.read_until(b"Password: ").await;
    let (_, events) = h.finish().await;
    match &lines(&events)[0] {
        TelnetEventKind::Line {
            arrivals,
            gaps_ms,
            duration_ms,
            keystrokes,
            ..
        } => {
            assert_eq!(*arrivals, 3);
            assert_eq!(gaps_ms, &[150, 300]);
            assert_eq!(*duration_ms, 450);
            assert_eq!(*keystrokes, 4);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn login_and_idle_timeouts() {
    // Idle during login (Heron: 30 s, no text).
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    let t0 = Instant::now();
    let (summary, _, out) = h.wait_end().await;
    assert_eq!(t0.elapsed(), Duration::from_secs(30));
    assert!(out.is_empty());
    assert_eq!(summary.end_reason, EndReason::IdleTimeout);

    // Whole-login timeout (Heron: 60 s) while the client keeps typing.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    let t0 = Instant::now();
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_secs(20)).await;
        h.client.send(b"x").await;
    }
    let (summary, _, out) = h.wait_end().await;
    assert_eq!(t0.elapsed(), Duration::from_secs(60));
    assert_eq!(out, b"\r\nLogin window closed after 60 s.\r\n");
    assert_eq!(summary.end_reason, EndReason::LoginTimeout);

    // Wren: idle 45 s with a text.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    let (summary, _, out) = h.wait_end().await;
    assert_eq!(out, b"\r\n!! idle, closing\r\n");
    assert_eq!(summary.end_reason, EndReason::IdleTimeout);
}

#[tokio::test(start_paused = true)]
async fn session_idle_session_limit_and_shutdown() {
    // Session idle (Heron: 900 s, with a text).
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\rhunter2\r").await;
    h.client.read_until(b"$ ").await;
    let t0 = Instant::now();
    let (summary, _, out) = h.wait_end().await;
    assert_eq!(t0.elapsed(), Duration::from_secs(900));
    assert_eq!(out, b"\r\nidle session closed\r\n");
    assert_eq!(summary.end_reason, EndReason::SessionIdleTimeout);

    // Total session limit.
    let mut p = quick_heron();
    p.limits.session_secs = 100;
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\rhunter2\r").await;
    h.client.read_until(b"$ ").await;
    let (summary, _, _) = h.wait_end().await;
    assert_eq!(summary.end_reason, EndReason::SessionLimit);
    assert_eq!(summary.duration_ms, 100_000);

    // Shutdown.
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.shutdown.cancel();
    let (summary, _, _) = h.wait_end().await;
    assert_eq!(summary.end_reason, EndReason::Shutdown);
}

#[tokio::test(start_paused = true)]
async fn open_access_without_login() {
    let mut p = quick_heron();
    p.login.steps.clear();
    p.login.open_principal = "guest".into();
    let mut h = start(p);
    let got = h.client.read_until(b"$ ").await;
    assert!(
        got.ends_with(b"Welcome to HeronOS, guest.\r\n$ "),
        "{}",
        show(&got)
    );
    let (summary, events) = h.finish().await;
    assert_eq!(summary.principal.as_deref(), Some("guest"));
    assert!(credentials(&events).is_empty());
}

#[tokio::test(start_paused = true)]
async fn invalid_persona_is_rejected() {
    let mut p = quick_heron();
    p.login.restart_from = 9;
    let (_c, s) = tokio::io::duplex(64);
    let r = rsh_proto_telnet::serve_connection(
        s,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(p),
        std::sync::Arc::new(rsh_proto_telnet::TelnetServices::new()),
        std::sync::Arc::new(TokioEnv::new()),
    )
    .await;
    assert!(
        matches!(r, Err(rsh_proto_telnet::TelnetError::Persona(e)) if e.path == "login.restart_from")
    );
}

/// A session that ends leaves no password in a line event: not one cut off before its line
/// end, and not one past the bound on the passwords reported for what is not served.
#[tokio::test(start_paused = true)]
async fn a_password_nobody_serves_is_never_left_in_a_line() {
    let plain = |events: &[rsh_proto_telnet::TelnetEvent], word: &str| {
        lines(events).iter().any(|l| {
            matches!(l, TelnetEventKind::Line { edited, .. }
                if edited.windows(word.len()).any(|w| w == word.as_bytes()))
        })
    };
    let mut h = start(quick_heron());
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\r\ncut-short-9").await;
    let (_, events) = h.finish().await;
    let creds = credentials(&events);
    assert_eq!(creds.len(), 1, "{creds:?}");
    assert_eq!(password(&creds[0].0), "cut-short-9");
    assert_eq!(creds[0].1, AuthDecision::Reject);
    assert!(!plain(&events, "cut-short-9"));

    let mut p = quick_heron();
    p.limits.unserved_credentials_max = 0;
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\r\npast-bound-9").await;
    let (_, events) = h.finish().await;
    assert!(credentials(&events).is_empty());
    assert!(!plain(&events, "past-bound-9"));
}
