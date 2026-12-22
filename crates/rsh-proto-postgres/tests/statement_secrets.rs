//! Passwords written in statements go out as credentials and appear nowhere else in the
//! events.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{AuthDecision, BoxFuture, CapturedSecret};
use rsh_proto_postgres::responder::{
    Answer, Completion, QueryRequest, QueryResponder, StatementResult,
};
use rsh_proto_postgres::{PgEvent, PgEventKind, PgServices};
use serde_json::Value;

/// Every text an event carries, byte arrays (statement and parameter bytes) included.
fn texts(v: &Value, out: &mut Vec<Vec<u8>>) {
    match v {
        Value::String(s) => out.push(s.clone().into_bytes()),
        Value::Array(a) => {
            let bytes: Option<Vec<u8>> = a
                .iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            match bytes {
                Some(b) => out.push(b),
                None => a.iter().for_each(|x| texts(x, out)),
            }
        }
        Value::Object(o) => o.values().for_each(|x| texts(x, out)),
        _ => {}
    }
}

/// (account, password) of the credentials a statement produced.
fn captured(events: &[PgEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Credential {
                credential,
                decision,
                verified,
            } if credential.mechanism == "postgres_statement" => {
                assert_eq!(*decision, AuthDecision::Reject);
                assert_eq!(*verified, None);
                let secret = match &credential.secret {
                    CapturedSecret::Plaintext { password } => password.clone(),
                    other => panic!("{other:?}"),
                };
                Some((credential.username.clone().unwrap_or_default(), secret))
            }
            _ => None,
        })
        .collect()
}

fn assert_only_in_credentials(events: &[PgEvent], passwords: &[&str]) {
    for e in events {
        if matches!(e.kind, PgEventKind::Credential { .. }) {
            continue;
        }
        let mut found = Vec::new();
        texts(&serde_json::to_value(&e.kind).unwrap(), &mut found);
        for t in &found {
            for pw in passwords {
                assert!(
                    !t.windows(pw.len()).any(|w| w == pw.as_bytes()),
                    "{pw} in {:?}",
                    e.kind
                );
            }
        }
    }
}

fn expect(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(a, p)| ((*a).to_owned(), (*p).to_owned()))
        .collect()
}

#[tokio::test]
async fn simple_query_strings_of_several_statements() {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    for sql in [
        // The first statement fails; the passwords after it are still taken.
        "SELEC; ALTER ROLE bob PASSWORD 'Pw-role-1'; CREATE ROLE eve LOGIN PASSWORD 'Pw-new-2'",
        "ALTER USER carol WITH ENCRYPTED PASSWORD 'Pw-alt-3'",
        "DO $$ BEGIN EXECUTE 'ALTER ROLE deep PASSWORD ''Pw-deep-4'''; END $$",
        "SET my.password = 'Pw-guc-5'",
    ] {
        send(&mut h.client, &query(sql)).await;
        until_ready(&mut h.client).await;
    }
    let (_, events) = finish(h).await;
    assert_eq!(
        captured(&events),
        expect(&[
            ("bob", "Pw-role-1"),
            ("eve", "Pw-new-2"),
            ("carol", "Pw-alt-3"),
            ("deep", "Pw-deep-4"),
            ("clearuser", "Pw-guc-5"),
        ])
    );
    assert_only_in_credentials(
        &events,
        &["Pw-role-1", "Pw-new-2", "Pw-alt-3", "Pw-deep-4", "Pw-guc-5"],
    );
}

/// Answers every statement with a command tag.
struct Accept;

impl QueryResponder for Accept {
    fn respond<'a>(&'a self, _req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async {
            Answer::Results(vec![StatementResult {
                source: "test".into(),
                notices: Vec::new(),
                columns: None,
                rows: Vec::new(),
                completion: Completion::Tag("UPDATE 1".into()),
                error: None,
                effects: Vec::new(),
                param_types: None,
                copy: None,
            }])
        })
    }
}

#[tokio::test]
async fn bound_values_and_unanswered_statements() {
    let mut o = Opts::new(alpha());
    o.services = Some(PgServices::new(Arc::new(Accept)).with_backend_pid(4242));
    let mut h = start(o);
    login_clear(&mut h, "appdb").await;
    let mut wire = parse(
        "s",
        "UPDATE accounts SET password = 'Pw-lit-6' WHERE password = $1",
        &[25],
    );
    wire.extend(bind("", "s", &[Some(b"Pw-bound-7")], &[]));
    wire.extend(execute("", 0));
    wire.extend(sync());
    send(&mut h.client, &wire).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    assert_eq!(
        captured(&events),
        expect(&[("clearuser", "Pw-lit-6"), ("clearuser", "Pw-bound-7")])
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(&e.kind, PgEventKind::Bound { params, .. }
        if params[0].value.as_deref() == Some(b"<redacted>".as_slice())))
    );
    assert_only_in_credentials(&events, &["Pw-lit-6", "Pw-bound-7"]);
}
