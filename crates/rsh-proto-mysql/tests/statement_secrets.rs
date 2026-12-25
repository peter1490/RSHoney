//! Passwords written in statements go out as credentials and appear nowhere else in the
//! events.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedSecret, ConnInfo, Env, TestEnv, TlsUpgrader,
};
use rsh_proto_mysql::responder::QueryResponder;
use rsh_proto_mysql::{
    Classifier, EventLog, MyEvent, MyEventKind, MyHandler, MyServices, PasswordPath, UploadSink,
    serve_connection,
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
fn captured(events: &[MyEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Credential {
                credential,
                decision,
                verified,
                path: Some(PasswordPath::Statement),
                ..
            } => {
                assert_eq!(credential.mechanism, "mysql_statement");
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

fn assert_only_in_credentials(events: &[MyEvent], passwords: &[&str]) {
    for e in events {
        if matches!(e.kind, MyEventKind::Credential { .. }) {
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

#[tokio::test]
async fn text_statements() {
    let caps = cap::BASE | cap::DEPRECATE_EOF | cap::MULTI_STATEMENTS;
    let h = start(Opts::new(alpha()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    let (_, last) = login(&mut raw, caps, "admin", "s3cret", Some("app")).await;
    assert_eq!(last[0], 0);
    for sql in [
        "ALTER USER 'bob'@'%' IDENTIFIED BY 'Pw-alter-1'",
        // The second statement is never reached if the first one fails; its password is
        // still taken.
        "SET PASSWORD = 'Pw-set-2'; SET PASSWORD FOR 'carol' = 'Pw-set-3'",
        "CHANGE REPLICATION SOURCE TO SOURCE_USER='repl', SOURCE_PASSWORD='Pw-repl-4'",
        "SELECT sys_exec('id') INTO OUTFILE 'x' ; CREATE USER e IDENTIFIED BY 'Pw-tgt-5'",
        "PREPARE s FROM 'CREATE USER deep IDENTIFIED BY ''Pw-deep-6'''",
    ] {
        raw.query1(caps, sql).await;
    }
    let (_, events) = finish_parts(raw.s, task, log).await;
    let got = captured(&events);
    let want: Vec<(String, String)> = [
        ("bob", "Pw-alter-1"),
        ("admin", "Pw-set-2"),
        ("carol", "Pw-set-3"),
        ("repl", "Pw-repl-4"),
        ("e", "Pw-tgt-5"),
        ("deep", "Pw-deep-6"),
    ]
    .iter()
    .map(|(a, p)| ((*a).to_owned(), (*p).to_owned()))
    .collect();
    assert_eq!(got, want);
    // The statements are still recorded, with the password's place marked.
    let shown = events.iter().any(|e| {
        matches!(&e.kind, MyEventKind::Statement { raw, .. }
            if raw == b"ALTER USER 'bob'@'%' IDENTIFIED BY '<redacted>'")
    });
    assert!(shown, "{events:?}");
    assert_only_in_credentials(
        &events,
        &[
            "Pw-alter-1",
            "Pw-set-2",
            "Pw-set-3",
            "Pw-repl-4",
            "Pw-tgt-5",
            "Pw-deep-6",
        ],
    );
}

#[tokio::test]
async fn prepared_statements_and_bound_values() {
    let caps = cap::BASE | cap::MULTI_STATEMENTS;
    let h = start(Opts::new(beta()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    let (_, last) = login(&mut raw, caps, "legacy", "oldpass", Some("inventory")).await;
    assert_eq!(last[0], 0);

    let mut p = vec![0x16];
    p.extend_from_slice(b"UPDATE accounts SET password='Pw-lit-7' WHERE password=?");
    raw.command(&p).await;
    let ok = raw.read_payload().await;
    assert_eq!(ok[0], 0, "prepare refused: {:?}", parse_err(&ok));
    let id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
    // One parameter definition and its terminator.
    raw.read_payload().await;
    raw.read_payload().await;

    let mut p = vec![0x17];
    p.extend_from_slice(&id.to_le_bytes());
    p.push(0);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.push(0); // NULL bitmap
    p.push(1); // types follow
    p.extend_from_slice(&[0xfd, 0]); // VAR_STRING
    lenenc_str(&mut p, b"Pw-bound-8");
    raw.command(&p).await;
    raw.read_payload().await;

    let (_, events) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        captured(&events),
        [
            ("legacy".to_owned(), "Pw-lit-7".to_owned()),
            ("legacy".to_owned(), "Pw-bound-8".to_owned()),
        ]
    );
    assert_only_in_credentials(&events, &["Pw-lit-7", "Pw-bound-8"]);
}

#[tokio::test]
async fn only_the_password_is_replaced_and_only_when_it_is_reported() {
    let caps = cap::BASE | cap::DEPRECATE_EOF;
    let h = start(Opts::new(alpha()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    let (_, last) = login(&mut raw, caps, "admin", "s3cret", Some("app")).await;
    assert_eq!(last[0], 0);
    raw.query1(
        caps,
        "CREATE TABLE t (i int) CONNECTION='mysql://fed:Pw-fed-8@10.1.1.1:3306/d/t'",
    )
    .await;
    // Forty passwords in one statement: all are reported (the bound is 256, and what
    // is past it is counted in a `passwords_not_reported` anomaly).
    let many: Vec<String> = (0..40)
        .map(|i| format!("u{i} IDENTIFIED BY 'Pw-many-{i:02}'"))
        .collect();
    raw.query1(caps, &format!("CREATE USER {}", many.join(", ")))
        .await;
    let (_, events) = finish_parts(raw.s, task, log).await;
    let got = captured(&events);
    assert!(got.contains(&("fed".into(), "Pw-fed-8".into())));
    assert_eq!(got.len(), 41);
    let shown = |text: &str| {
        events
            .iter()
            .filter(|e| !matches!(e.kind, MyEventKind::Credential { .. }))
            .any(|e| {
                let mut found = Vec::new();
                texts(&serde_json::to_value(&e.kind).unwrap(), &mut found);
                found
                    .iter()
                    .any(|t| t.windows(text.len()).any(|w| w == text.as_bytes()))
            })
    };
    assert!(shown("mysql://fed:<redacted>@10.1.1.1:3306/d/t"));
    for i in 0..40 {
        let password = format!("Pw-many-{i:02}");
        let reported = got.iter().any(|(_, p)| *p == password);
        assert_eq!(reported, !shown(&password), "{password}");
    }
}

/// The shipped handler, as one that cannot keep a credential.
struct Refusing(MyServices);

impl MyHandler for Refusing {
    fn on_event(&self, conn: &ConnInfo, event: &MyEvent) {
        self.0.on_event(conn, event);
    }
    fn on_credential(&self, _conn: &ConnInfo, _event: &MyEvent) -> bool {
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
    let caps = cap::BASE | cap::DEPRECATE_EOF;
    let log = EventLog::new(1000);
    let services = services(None)
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(default_honey()));
    let (client, server) = tokio::io::duplex(1 << 20);
    let env = Arc::new(TestEnv::new(1_767_225_600, 7));
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(alpha()),
        Arc::new(Refusing(services)),
        env as Arc<dyn Env>,
    ));
    let mut raw = Raw::new(client);
    let (_, last) = login(&mut raw, caps, "admin", "s3cret", Some("app")).await;
    assert_eq!(last[0], 0);
    for sql in [
        "ALTER USER 'bob'@'%' IDENTIFIED BY 'Pw-alter-1'",
        "SET PASSWORD FOR 'carol' = 'Pw-set-2'",
    ] {
        raw.query1(caps, sql).await;
    }
    let (_, events) = finish_parts(raw.s, task, log).await;
    assert!(captured(&events).is_empty());
    let mut shown = Vec::new();
    for e in &events {
        texts(&serde_json::to_value(&e.kind).unwrap(), &mut shown);
    }
    let holds = |word: &str| {
        shown
            .iter()
            .any(|t| t.windows(word.len()).any(|w| w == word.as_bytes()))
    };
    assert!(holds("Pw-alter-1") && holds("Pw-set-2"));
    assert!(!holds("<redacted>"));
}
