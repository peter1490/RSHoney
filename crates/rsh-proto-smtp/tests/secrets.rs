//! A password is in credential events and nowhere else: anomalies name the place, the length
//! and a reason, and input that is never processed is still recorded.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_smtp::{
    AnomalyKind, LineSplit, SmtpEvent, SmtpEventKind, SmtpPersona, ViolationAction,
};

const PASSWORD: &str = "hunter2-hunter2";

/// `AUTH PLAIN` for `bob` with [`PASSWORD`].
fn auth_line() -> String {
    format!(
        "AUTH PLAIN {}",
        b64(format!("\0bob\0{PASSWORD}").as_bytes())
    )
}

fn open(persona: SmtpPersona) -> Harness {
    let mut o = Options::new(persona);
    o.conn.tls = Some(tls_summary());
    start_with(o)
}

async fn greeted(persona: SmtpPersona) -> Harness {
    let mut h = open(persona);
    h.client.read_reply().await;
    h
}

fn credentials(events: &[SmtpEvent]) -> Vec<(Option<String>, CapturedSecret, AuthDecision)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Credential {
                credential,
                decision,
                ..
            } => Some((
                credential.username.clone(),
                credential.secret.clone(),
                decision.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// Bob's password was recorded, from a line that reads.
fn assert_recorded(events: &[SmtpEvent]) {
    let want = CapturedSecret::Plaintext {
        password: PASSWORD.into(),
    };
    assert!(
        credentials(events)
            .iter()
            .any(|(u, s, _)| u.as_deref() == Some("bob") && *s == want),
        "{events:?}"
    );
}

fn assert_bytes_kept(events: &[SmtpEvent], bytes: &[u8]) {
    assert!(
        credentials(events).iter().any(|(_, s, _)| matches!(s,
            CapturedSecret::PlaintextBytes { password }
                if password.windows(bytes.len()).any(|w| w == bytes))),
        "{events:?}"
    );
}

/// No event other than a credential holds any of `needles`, whole or a long piece of them.
fn assert_no_leak(events: &[SmtpEvent], needles: &[&[u8]]) {
    let holds = |hay: &[u8]| {
        needles.iter().any(|n| {
            let piece = n.len().min(8);
            n.windows(piece).any(|w| hay.windows(piece).any(|h| h == w))
        })
    };
    for e in events {
        let leaked = match &e.kind {
            SmtpEventKind::Credential { .. } => false,
            SmtpEventKind::Anomaly { detail, raw, .. } => {
                holds(detail.as_bytes()) || raw.as_deref().is_some_and(holds)
            }
            SmtpEventKind::Command { verb, raw, .. } => holds(verb.as_bytes()) || holds(raw),
            other => holds(format!("{other:?}").as_bytes()),
        };
        assert!(!leaked, "{:?}", e.kind);
    }
}

/// The anomaly of this kind says how much it withheld.
fn assert_withheld(events: &[SmtpEvent], kind: AnomalyKind) {
    let found: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Anomaly {
                kind: k,
                detail,
                raw,
            } if *k == kind => Some((detail.clone(), raw.is_some())),
            _ => None,
        })
        .collect();
    assert!(!found.is_empty(), "no {kind:?}: {events:?}");
    for (detail, has_raw) in found {
        assert!(!has_raw && detail.contains("bytes withheld"), "{detail}");
    }
}

fn check_line(events: &[SmtpEvent], kind: AnomalyKind) {
    assert_withheld(events, kind);
    let line = auth_line();
    assert_no_leak(
        events,
        &[PASSWORD.as_bytes(), &line.as_bytes()["AUTH PLAIN ".len()..]],
    );
}

#[tokio::test(start_paused = true)]
async fn pipelined_passwords_are_not_in_the_pipelining_anomaly() {
    let mut h = greeted(postfix()).await;
    h.client
        .send(&format!("EHLO x.example\r\n{}\r\n", auth_line()))
        .await;
    h.client.read_reply().await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    check_line(&events, AnomalyKind::PipeliningViolation);
}

/// The responses pipelined after `AUTH LOGIN` carry no `AUTH` word to know them by.
#[tokio::test(start_paused = true)]
async fn pipelined_responses_after_auth_are_withheld() {
    let mut h = greeted(postfix()).await;
    let pass = b64(PASSWORD.as_bytes());
    h.client
        .send(&format!("AUTH LOGIN\r\n{}\r\n{pass}\r\n", b64(b"bob")))
        .await;
    for _ in 0..3 {
        h.client.read_reply().await;
    }
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    assert_withheld(&events, AnomalyKind::PipeliningViolation);
    assert_no_leak(&events, &[PASSWORD.as_bytes(), pass.as_bytes()]);
}

#[tokio::test(start_paused = true)]
async fn input_that_is_thrown_away_is_still_recorded() {
    let mut p = postfix();
    p.pipelining.violation = ViolationAction::DiscardInput;
    let mut h = greeted(p).await;
    h.client
        .send(&format!("EHLO x.example\r\n{}\r\n", auth_line()))
        .await;
    h.client.read_reply().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.commands, 1);
    assert_recorded(&events);
    assert_eq!(credentials(&events)[0].2, AuthDecision::Reject);
    check_line(&events, AnomalyKind::PipeliningViolation);
}

#[tokio::test(start_paused = true)]
async fn input_left_when_the_server_closes_is_recorded() {
    let mut p = postfix();
    let mut reply = p.errors.reply.clone();
    reply.close = true;
    p.pipelining.violation = ViolationAction::Reject { reply };
    let mut h = greeted(p).await;
    // Neither of the two is processed; the second does not read as base64.
    h.client
        .send(&format!(
            "EHLO x.example\r\n{}\r\nAUTH PLAIN !{PASSWORD}\r\n",
            auth_line()
        ))
        .await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    // What did not read is kept as sent.
    assert_bytes_kept(&events, format!("!{PASSWORD}").as_bytes());
    check_line(&events, AnomalyKind::PipeliningViolation);
}

#[tokio::test(start_paused = true)]
async fn an_early_talker_refused_has_its_password_recorded() {
    let mut p = postfix();
    let mut reply = p.errors.reply.clone();
    reply.close = true;
    p.greeting.early_talker = ViolationAction::Reject { reply };
    p.greeting.early_talker_window_ms = 100;
    let mut h = open(p);
    h.client.send(&format!("{}\r\n", auth_line())).await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    check_line(&events, AnomalyKind::EarlyTalker);
}

#[tokio::test(start_paused = true)]
async fn a_password_behind_starttls_is_recorded_before_it_is_dropped() {
    let mut h = start_with(Options::new(postfix()));
    h.client.read_reply().await;
    h.client.send("EHLO x.example\r\n").await;
    h.client.read_reply().await;
    h.client
        .send(&format!("STARTTLS\r\n{}\r\n", auth_line()))
        .await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    check_line(&events, AnomalyKind::StartTlsInjection);
}

#[tokio::test(start_paused = true)]
async fn a_login_password_that_is_not_base64_is_a_credential() {
    let mut h = greeted(postfix()).await;
    h.client.send("AUTH LOGIN\r\n").await;
    h.client.read_reply().await;
    h.client.send(&format!("{}\r\n", b64(b"bob"))).await;
    h.client.read_reply().await;
    h.client.send(&format!("!!{PASSWORD}\r\n")).await;
    h.client.read_reply().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.credentials, 1);
    assert_eq!(
        credentials(&events),
        [(
            Some("bob".to_owned()),
            CapturedSecret::PlaintextBytes {
                password: format!("!!{PASSWORD}").into_bytes()
            },
            AuthDecision::Reject
        )]
    );
    assert_withheld(&events, AnomalyKind::MalformedSasl);
    assert_no_leak(&events, &[PASSWORD.as_bytes()]);
}

#[tokio::test(start_paused = true)]
async fn an_over_long_sasl_line_is_a_credential() {
    let mut p = postfix();
    p.limits.auth_line_max = 32;
    let mut h = greeted(p).await;
    h.client.send("AUTH PLAIN\r\n").await;
    h.client.read_reply().await;
    let line = format!("{PASSWORD}{}", "A".repeat(100));
    h.client.send(&format!("{line}\r\n")).await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_bytes_kept(&events, &line.as_bytes()[..32]);
    assert_withheld(&events, AnomalyKind::OverLongLine);
    assert_no_leak(&events, &[PASSWORD.as_bytes()]);
}

#[tokio::test(start_paused = true)]
async fn an_over_long_auth_command_is_a_credential() {
    let mut p = postfix();
    p.limits.command_line_max = 64;
    p.limits.command_line_split = None;
    let mut h = greeted(p).await;
    let response = b64(format!("\0bob\0{PASSWORD}{}", "x".repeat(100)).as_bytes());
    h.client.send(&format!("AUTH PLAIN {response}\r\n")).await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_bytes_kept(&events, &response.as_bytes()[..40]);
    assert_withheld(&events, AnomalyKind::OverLongLine);
    assert_no_leak(&events, &[PASSWORD.as_bytes(), response.as_bytes()]);
}

#[tokio::test(start_paused = true)]
async fn a_cut_auth_line_is_one_credential() {
    let mut p = postfix();
    p.limits.command_line_max = 128;
    p.limits.command_line_split = Some(LineSplit {
        bytes: 130,
        close_after: false,
    });
    let mut h = greeted(p).await;
    let response = b64(format!("\0bob\0{PASSWORD}{}", "x".repeat(250)).as_bytes());
    h.client.send(&format!("AUTH PLAIN {response}\r\n")).await;
    h.client.send("QUIT\r\n").await;
    h.client.drain_until_closed().await;
    let (_, events, _) = h.finish().await;
    // One attempt, one credential, with the password of the whole line.
    assert_eq!(
        credentials(&events),
        [(
            Some("bob".to_owned()),
            CapturedSecret::Plaintext {
                password: format!("{PASSWORD}{}", "x".repeat(250))
            },
            AuthDecision::Reject
        )]
    );
    assert_no_leak(&events, &[PASSWORD.as_bytes(), response.as_bytes()]);
}

#[tokio::test(start_paused = true)]
async fn an_unfinished_auth_line_is_a_credential() {
    let mut h = greeted(postfix()).await;
    h.client.send(&auth_line()).await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    check_line(&events, AnomalyKind::UnterminatedLine);
}

/// The reply to a half-sent response, by closing or by waiting until the server gives up.
#[tokio::test(start_paused = true)]
async fn an_unfinished_sasl_response_is_a_credential() {
    for wait in [false, true] {
        let mut h = greeted(postfix()).await;
        h.client.send("AUTH PLAIN\r\n").await;
        h.client.read_reply().await;
        let partial = &b64(format!("\0bob\0{PASSWORD}").as_bytes())[..20];
        h.client.send(partial).await;
        if wait {
            h.client.wait = Duration::from_secs(100_000);
            h.client.drain_until_closed().await;
        }
        let (_, events, _) = h.finish().await;
        assert_bytes_kept(&events, partial.as_bytes());
        assert_no_leak(&events, &[partial.as_bytes()]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_bare_lf_auth_line_is_withheld_from_the_anomaly() {
    let mut h = greeted(postfix()).await;
    h.client.send(&format!("{}\n", auth_line())).await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_recorded(&events);
    check_line(&events, AnomalyKind::BareLfLineEnding);
}

/// Bytes that hold no secret are still carried.
#[tokio::test(start_paused = true)]
async fn other_anomalies_keep_their_bytes() {
    let mut h = greeted(postfix()).await;
    h.client.send("NOOP\n").await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert!(events.iter().any(|e| matches!(&e.kind,
        SmtpEventKind::Anomaly { kind: AnomalyKind::BareLfLineEnding, raw: Some(r), .. }
            if r == b"NOOP")));
}

/// What a client sends around an unfinished or cancelled AUTH, and message lines that start
/// like one, make no credential.
#[tokio::test(start_paused = true)]
async fn harmless_lines_make_no_credential() {
    let scripts = [
        "AUTH LOGIN\r\nEHLO x.example\r\nQUIT\r\n",
        "AUTH LOGIN\r\n*\r\nQUIT\r\n",
        "EHLO x.example\r\nDATA\r\nAuth me please\r\nAuth tokens are great\r\n.\r\nQUIT\r\n",
    ];
    let violations = [
        ViolationAction::Tolerate,
        ViolationAction::DiscardInput,
        ViolationAction::Reject {
            reply: {
                let mut r = postfix().errors.reply;
                r.close = true;
                r
            },
        },
    ];
    for script in scripts {
        for violation in &violations {
            for tls in [true, false] {
                let mut p = postfix();
                p.errors.soft_delay_ms = 0;
                p.pipelining.violation = violation.clone();
                let mut o = Options::new(p);
                if tls {
                    o.conn.tls = Some(tls_summary());
                }
                let mut h = start_with(o);
                h.client.read_reply().await;
                h.client.send(script).await;
                let (_, events, _) = h.finish().await;
                assert_eq!(credentials(&events), [], "{script:?} {violation:?} {tls}");
            }
        }
    }
}

/// A user name given after a refused AUTH is named even when no password follows.
#[tokio::test(start_paused = true)]
async fn a_user_name_without_a_password_is_reported_once() {
    let mut h = start_with(Options::new(postfix()));
    h.client.read_reply().await;
    h.client.send("AUTH LOGIN\r\n").await;
    h.client.read_reply().await;
    h.client.send(&format!("{}\r\n", b64(b"bob"))).await;
    h.client.read_reply().await;
    h.client.send("QUIT\r\n").await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    assert_eq!(credentials(&events), []);
    assert_eq!(
        kinds(&events, |k| matches!(k, SmtpEventKind::AuthAborted { .. })),
        [SmtpEventKind::AuthAborted {
            mechanism: "LOGIN".into(),
            username: Some("bob".into()),
        }]
    );
}
