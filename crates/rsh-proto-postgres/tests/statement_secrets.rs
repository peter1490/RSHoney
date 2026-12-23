//! Passwords written in statements go out as credentials and appear nowhere else in the
//! events.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedSecret, ConnInfo, Env, TestEnv, TlsUpgrader,
};
use rsh_proto_postgres::classify::Classifier;
use rsh_proto_postgres::responder::{
    Answer, Completion, QueryRequest, QueryResponder, StatementResult,
};
use rsh_proto_postgres::{
    AnomalyKind, EventLog, MemoryUploadSink, PgEvent, PgEventKind, PgHandler, PgServices,
    UploadSink, serve_connection,
};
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

fn accepting() -> Opts {
    let mut o = Opts::new(alpha());
    o.services = Some(PgServices::new(Arc::new(Accept)).with_backend_pid(4242));
    o
}

#[tokio::test]
async fn bound_values_and_unanswered_statements() {
    let mut h = start(accepting());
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

/// Whether some event that is not a credential shows `text`.
fn shown(events: &[PgEvent], text: &str) -> bool {
    events
        .iter()
        .filter(|e| !matches!(e.kind, PgEventKind::Credential { .. }))
        .any(|e| {
            let mut found = Vec::new();
            texts(&serde_json::to_value(&e.kind).unwrap(), &mut found);
            found
                .iter()
                .any(|t| t.windows(text.len()).any(|w| w == text.as_bytes()))
        })
}

#[tokio::test]
async fn a_bind_skipped_after_a_refused_parse_still_reports_its_password() {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    // Two statements cannot be prepared: the `Bind` sent with them is discarded.
    let mut wire = parse("s", "SELECT 1; UPDATE a SET password = $1", &[25]);
    wire.extend(bind("", "s", &[Some(b"Pw-skipped-8")], &[]));
    wire.extend(execute("", 0));
    // So is a second `Parse`, with a password written in it.
    wire.extend(parse("t", "ALTER ROLE z PASSWORD 'Pw-skipped-9'", &[]));
    wire.extend(sync());
    send(&mut h.client, &wire).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    assert_eq!(
        captured(&events),
        expect(&[("clearuser", "Pw-skipped-8"), ("z", "Pw-skipped-9")])
    );
    assert_only_in_credentials(&events, &["Pw-skipped-8", "Pw-skipped-9"]);
}

#[tokio::test]
async fn a_connection_string_bound_to_a_parameter_gives_its_password() {
    let mut h = start(accepting());
    login_clear(&mut h, "appdb").await;
    let mut wire = parse("s", "SELECT dblink_connect($1)", &[25]);
    wire.extend(bind(
        "",
        "s",
        &[Some(b"host=10.0.0.9 user=app password=Pw-conn-10 dbname=x")],
        &[],
    ));
    wire.extend(execute("", 0));
    wire.extend(sync());
    send(&mut h.client, &wire).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    assert_eq!(captured(&events), expect(&[("app", "Pw-conn-10")]));
    assert_only_in_credentials(&events, &["Pw-conn-10"]);
    // Only the password is replaced: the rest of the string stays.
    assert!(shown(
        &events,
        "host=10.0.0.9 user=app password=<redacted> dbname=x"
    ));
}

#[tokio::test]
async fn a_password_past_the_cap_is_shown_because_nothing_reports_it() {
    let mut opts = accepting();
    // Room for the whole query in one event.
    opts.persona.limits.max_event_bytes = 64 * 1024;
    let mut h = start(opts);
    login_clear(&mut h, "appdb").await;
    let sql: String = (0..260)
        .map(|i| format!("ALTER ROLE r{i} PASSWORD 'Pw-many-{i:03}';"))
        .collect();
    send(&mut h.client, &query(&sql)).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    let reported = captured(&events);
    assert_eq!(reported.len(), 256);
    for i in 0..260 {
        let password = format!("Pw-many-{i:03}");
        let credential = reported.iter().any(|(_, p)| *p == password);
        // Each is in a credential event or in the statement, never in neither.
        assert_eq!(credential, !shown(&events, &password), "{password}");
    }
    // What is left in the statement is counted.
    assert!(events.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::PasswordsNotReported { count: 4 },
            ..
        }
    )));
}

#[tokio::test]
async fn a_password_that_is_also_a_word_is_cut_only_where_it_was_read() {
    let mut h = start(accepting());
    login_clear(&mut h, "appdb").await;
    send(
        &mut h.client,
        &query("ALTER ROLE bob PASSWORD 'cmdshell'; SELECT xp_cmdshell('whoami')"),
    )
    .await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    assert_eq!(captured(&events), expect(&[("bob", "cmdshell")]));
    assert!(shown(&events, "PASSWORD '<redacted>'"));
    assert!(shown(&events, "xp_cmdshell"));
}

/// The shipped handler, as one that cannot keep a credential.
struct Refusing(PgServices);

impl PgHandler for Refusing {
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent) {
        self.0.on_event(conn, event);
    }
    fn on_credential(&self, _conn: &ConnInfo, _event: &PgEvent) -> bool {
        false
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.0.tls_upgrader()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.0.auth_policy()
    }
    fn responder(&self) -> &dyn QueryResponder {
        self.0.responder()
    }
    fn classifier(&self) -> &Classifier {
        self.0.classifier()
    }
    fn upload_sink(&self) -> &dyn UploadSink {
        self.0.upload_sink()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        self.0.shutdown_signal()
    }
}

#[tokio::test]
async fn a_password_no_credential_event_kept_is_cut_nowhere() {
    let log = EventLog::new(1000);
    let services = PgServices::new(Arc::new(Accept))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(default_honey()));
    let (client, server) = tokio::io::duplex(1 << 20);
    let env = Arc::new(TestEnv::new(1_767_225_600, 7));
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(alpha()),
        Arc::new(Refusing(services)),
        env.clone() as Arc<dyn Env>,
    ));
    let mut h = Harness {
        client,
        task,
        log,
        sink: MemoryUploadSink::new(1024),
        env,
    };
    login_clear(&mut h, "appdb").await;
    for sql in [
        "ALTER ROLE bob PASSWORD 'Pw-role-1'",
        "SELECT dblink('host=h password=Pw-conn-2', 'x')",
    ] {
        send(&mut h.client, &query(sql)).await;
        until_ready(&mut h.client).await;
    }
    let mut extended = parse("", "UPDATE users SET password = $1", &[]);
    extended.extend(bind("", "", &[Some(b"Pw-bound-3")], &[]));
    extended.extend(execute("", 0));
    extended.extend(sync());
    send(&mut h.client, &extended).await;
    until_ready(&mut h.client).await;
    let (_, events) = finish(h).await;
    let mut shown = Vec::new();
    for e in &events {
        texts(&serde_json::to_value(&e.kind).unwrap(), &mut shown);
    }
    for password in ["Pw-role-1", "Pw-conn-2", "Pw-bound-3"] {
        assert!(
            shown
                .iter()
                .any(|t| t.windows(password.len()).any(|w| w == password.as_bytes())),
            "{password}"
        );
    }
    let redacted = b"<redacted>";
    assert!(
        !shown
            .iter()
            .any(|t| t.windows(redacted.len()).any(|w| w == redacted))
    );
}
