//! A client that sends everything and leaves: what it had sent is recorded, not answered and
//! not run.

mod common;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_mysql::{EndReason, MyEvent, MyEventKind, MyPersona, MySummary, StatementOutcome};
use tokio::io::AsyncWriteExt;

const QUERY: u8 = 0x03;

/// One command packet.
fn command(code: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 1) as u32;
    let mut p = len.to_le_bytes()[..3].to_vec();
    p.push(0);
    p.push(code);
    p.extend_from_slice(body);
    p
}

/// The login of `legacy` and `commands` in one write, once the greeting is read; then the
/// client leaves.
async fn leave(persona: MyPersona, commands: Vec<u8>) -> (Vec<MyEvent>, MySummary) {
    let h = start(Opts::new(persona));
    let mut raw = Raw::new(h.client);
    let (_, greeting) = raw.read().await.expect("greeting");
    let g = parse_greeting(&greeting);
    let hello = handshake_response(&Hello {
        caps: cap::BASE | cap::MULTI_STATEMENTS,
        user: "legacy",
        auth: native("oldpass", &g.scramble),
        db: None,
        plugin: Some("mysql_native_password"),
        attrs: vec![],
    });
    let mut all = (hello.len() as u32).to_le_bytes()[..3].to_vec();
    all.push(1);
    all.extend(hello);
    all.extend(commands);
    raw.s.write_all(&all).await.expect("client write");
    drop(raw);
    let summary = h.task.await.expect("engine ends").expect("persona valid");
    (h.log.events(), summary)
}

/// Each statement and what became of it.
fn statements(events: &[MyEvent]) -> Vec<(String, bool)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Statement { raw, outcome, .. } => Some((
                String::from_utf8_lossy(raw).into_owned(),
                matches!(outcome, StatementOutcome::NotRun),
            )),
            _ => None,
        })
        .collect()
}

fn credentials(events: &[MyEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e.kind, MyEventKind::Credential { .. }))
        .count()
}

fn count(events: &[MyEvent], f: impl Fn(&MyEventKind) -> bool) -> usize {
    events.iter().filter(|e| f(&e.kind)).count()
}

#[tokio::test]
async fn every_command_of_a_client_that_left_is_recorded_and_not_run() {
    let mut sent = command(QUERY, b"SELECT 1");
    sent.extend(command(QUERY, b"CREATE USER x IDENTIFIED BY 'hunter22'"));
    sent.extend(command(0x0e, b""));
    sent.extend(command(0x02, b"mysql"));
    sent.extend(command(0x01, b""));
    sent.extend(command(QUERY, b"SELECT 2; SELECT 3"));
    let (events, summary) = leave(alpha(), sent).await;

    let seen = statements(&events);
    assert_eq!(
        seen.iter().map(|(_, n)| *n).collect::<Vec<_>>(),
        [true, true, true, true],
        "{seen:?}"
    );
    assert!(!seen[1].0.contains("hunter22"), "{seen:?}");
    // The login and the password of the statement, once each.
    assert_eq!(credentials(&events), 2);
    assert_eq!(
        count(&events, |e| matches!(e, MyEventKind::Unanswered { .. })),
        1
    );
    assert_eq!(count(&events, |e| matches!(e, MyEventKind::Miss { .. })), 0);
    // `COM_INIT_DB` is recorded and takes no effect.
    assert_eq!(
        count(&events, |e| matches!(
            e,
            MyEventKind::DatabaseChanged { .. }
        )),
        0
    );
    assert_eq!(
        count(&events, |e| matches!(
            e,
            MyEventKind::Command { command, .. } if command == "quit"
        )),
        1
    );
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
}

#[tokio::test]
async fn a_statement_cut_off_by_the_close_is_recorded_with_its_password() {
    let mut sent = command(
        QUERY,
        b"CREATE USER y IDENTIFIED BY 'cut-off-pw' REQUIRE SSL",
    );
    sent.truncate(sent.len() - 8);
    let (events, _) = leave(alpha(), sent).await;
    assert_eq!(credentials(&events), 2);
    let seen = statements(&events);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].1 && !seen[0].0.contains("cut-off-pw"), "{seen:?}");
    let secrets: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Credential { credential, .. } => match &credential.secret {
                CapturedSecret::Plaintext { password } => Some(password.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(secrets, ["cut-off-pw"]);
}

#[tokio::test]
async fn with_no_grace_only_what_was_received_is_recorded() {
    let mut persona = alpha();
    persona.limits.close_grace_ms = 0;
    let sent = command(QUERY, &[b'a'; 1000]).repeat(40);
    let (events, _) = leave(persona, sent).await;
    let n = statements(&events).len();
    assert!(n < 40, "{n}");
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

    #[test]
    fn whatever_a_client_that_left_had_sent_is_handled(
        sent in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(leave(alpha(), sent));
    }
}

#[tokio::test]
async fn statements_behind_a_failing_one_are_recorded_as_not_run() {
    let h = start(Opts::new(alpha()));
    let mut raw = Raw::new(h.client);
    let (_, last) = login(
        &mut raw,
        cap::BASE | cap::MULTI_STATEMENTS,
        "admin",
        "s3cret",
        None,
    )
    .await;
    assert_eq!(last[0], 0, "logged in");
    raw.command(b"\x03SELECT * FROM nowhere_at_all; SELECT 2; SELECT 3")
        .await;
    let (_, answer) = raw.read().await.expect("an answer");
    assert_eq!(answer[0], 0xff, "the first statement fails");
    let (_, events) = finish_parts(raw.s, h.task, h.log).await;

    let seen = statements(&events);
    assert_eq!(
        seen.iter().map(|(_, n)| *n).collect::<Vec<_>>(),
        [false, true, true],
        "{seen:?}"
    );
    // The client is still there: nothing says it left.
    assert_eq!(
        count(&events, |e| matches!(e, MyEventKind::Unanswered { .. })),
        0
    );
}

/// The grace bounds what is read once the client is found gone: time, then bytes.
#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    // More than any one read holds: 200 statements of 1 KiB.
    let text = format!("SELECT '{}'", "x".repeat(1024));
    let sent: Vec<u8> = (0..200)
        .flat_map(|_| command(QUERY, text.as_bytes()))
        .collect();
    let (events, _) = leave(alpha(), sent.clone()).await;
    assert_eq!(statements(&events).len(), 200);
    for limit in ["time", "bytes"] {
        let mut persona = alpha();
        if limit == "time" {
            persona.limits.close_grace_ms = 0;
        } else {
            persona.limits.close_grace_bytes = 4096;
        }
        let (events, _) = leave(persona, sent.clone()).await;
        let kept = statements(&events).len();
        assert!(kept < 200, "{limit}: {kept}");
    }
}
