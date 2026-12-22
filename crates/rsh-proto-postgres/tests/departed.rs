//! A client that sends everything and leaves: what it had sent is recorded, not answered and
//! not run. So is what an error makes the server skip.

mod common;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_postgres::{
    EndReason, PgEvent, PgEventKind, PgPersona, PgSummary, QueryPath, StatementOutcome,
};
use tokio::io::AsyncWriteExt;

/// The startup, the password and `messages`, the last two in one write once the password is
/// asked for; then the client leaves.
async fn leave(persona: PgPersona, messages: Vec<u8>) -> (Vec<PgEvent>, PgSummary) {
    let mut h = start(Opts::new(persona));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let asked = read_msg(&mut h.client).await.expect("password request");
    assert_eq!(asked.auth_code(), Some(3));
    let mut all = password("clearpw");
    all.extend(messages);
    h.client.write_all(&all).await.expect("client write");
    drop(h.client);
    let summary = h.task.await.expect("engine ends").expect("persona valid");
    (h.log.events(), summary)
}

/// Each statement: its path, its text, whether it was not run.
fn statements(events: &[PgEvent]) -> Vec<(QueryPath, String, bool)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Statement {
                path, raw, outcome, ..
            } => Some((
                *path,
                String::from_utf8_lossy(raw).into_owned(),
                matches!(outcome, StatementOutcome::NotRun),
            )),
            _ => None,
        })
        .collect()
}

fn passwords(events: &[PgEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Credential { credential, .. } => match &credential.secret {
                CapturedSecret::Plaintext { password } => Some(password.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn count(events: &[PgEvent], f: impl Fn(&PgEventKind) -> bool) -> usize {
    events.iter().filter(|e| f(&e.kind)).count()
}

#[tokio::test]
async fn every_message_of_a_client_that_left_is_recorded_and_not_run() {
    let mut sent = query("SELECT 'a'; CREATE USER x PASSWORD 'hunter22'");
    sent.extend(parse("s", "SELECT $1", &[25]));
    sent.extend(bind("", "s", &[Some(b"bound-value")], &[]));
    sent.extend(execute("", 0));
    sent.extend(parse("t", "SELECT 'never executed'", &[]));
    sent.extend(sync());
    sent.extend(terminate());
    sent.extend(query("SELECT 'after'"));
    let (events, summary) = leave(alpha(), sent).await;

    let seen = statements(&events);
    assert!(seen.iter().all(|(_, _, not_run)| *not_run), "{seen:?}");
    assert_eq!(
        seen.iter().map(|(p, _, _)| *p).collect::<Vec<_>>(),
        [
            QueryPath::Simple,
            QueryPath::Simple,
            QueryPath::Execute,
            QueryPath::Simple,
            // Parsed and never executed: said at the end. The executed one is said once.
            QueryPath::Parse
        ],
        "{seen:?}"
    );
    assert!(!seen.iter().any(|(_, t, _)| t.contains("hunter22")));
    assert_eq!(passwords(&events), ["clearpw", "hunter22"]);
    assert_eq!(
        count(&events, |k| matches!(k, PgEventKind::Bound { .. })),
        1
    );
    assert_eq!(
        count(&events, |k| matches!(k, PgEventKind::Unanswered { .. })),
        1
    );
    assert_eq!(count(&events, |k| matches!(k, PgEventKind::Miss { .. })), 0);
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
}

#[tokio::test]
async fn a_statement_cut_off_by_the_close_is_recorded_with_its_password() {
    let mut sent = query("CREATE USER y PASSWORD 'cut-off-pw' VALID UNTIL 'infinity'");
    sent.truncate(sent.len() - 8);
    let (events, _) = leave(alpha(), sent).await;
    let seen = statements(&events);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].2 && !seen[0].1.contains("cut-off-pw"), "{seen:?}");
    assert_eq!(passwords(&events), ["clearpw", "cut-off-pw"]);
}

#[tokio::test]
async fn statements_behind_a_failing_one_are_recorded_as_not_run() {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    send(
        &mut h.client,
        &query("SELECT * FROM nowhere_at_all; SELECT 2; SELECT 3"),
    )
    .await;
    let answer = until_ready(&mut h.client).await;
    assert!(answer.iter().any(|m| m.tag == b'E'), "{answer:?}");
    // In the extended protocol what follows an error is skipped up to Sync.
    let mut skipped = parse("", "SELECT * FROM nowhere_at_all", &[]);
    skipped.extend(parse("", "SELECT 'skipped'", &[]));
    skipped.extend(sync());
    send(&mut h.client, &skipped).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;

    let seen = statements(&events);
    let not_run: Vec<bool> = seen.iter().map(|(_, _, n)| *n).collect();
    assert_eq!(not_run, [false, true, true, false, true], "{seen:?}");
    assert_eq!(seen[4].1, "SELECT 'skipped'");
    // The client is still there: nothing says it left.
    assert_eq!(
        count(&events, |k| matches!(k, PgEventKind::Unanswered { .. })),
        0
    );
}

#[tokio::test]
async fn with_no_grace_only_what_was_received_is_recorded() {
    let mut persona = alpha();
    persona.limits.close_grace_ms = 0;
    let sent = query(&format!("SELECT '{}'", "a".repeat(1000))).repeat(200);
    let (events, _) = leave(persona, sent).await;
    let n = statements(&events).len();
    assert!(n < 200, "{n}");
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

/// The grace bounds what is read once the client is found gone: time, then bytes.
#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    // More than any one read holds: 200 statements of 1 KiB.
    let text = format!("SELECT '{}'", "x".repeat(1024));
    let sent: Vec<u8> = (0..200).flat_map(|_| query(&text)).collect();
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
