//! A client that sends everything and leaves: what it had sent is recorded, not answered.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_tds::codec::packet::{frame, ptype};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::request::encode_sql_batch;
use rsh_proto_tds::{
    EndReason, ResponseSource, TdsEventKind, TdsPersona, TdsSummary, serve_connection,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

/// The login and `batches` in one write, after the pre-login exchange; `cut` bytes short.
async fn leave(
    persona: Arc<TdsPersona>,
    password: &str,
    batches: &[&str],
    cut: usize,
) -> (Vec<TdsEventKind>, TdsSummary) {
    let (services, log) = services();
    let (mut c, task) = spawn(persona, services);
    c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, false))
        .await;
    let _ = c.read().await;
    let login = login_as("sa", password, "").encode();
    let (mut all, mut id) = frame(ptype::LOGIN7, 0, &login, 4096, 0, 2);
    for sql in batches {
        let batch = encode_sql_batch(Some(&[]), sql);
        let (bytes, next) = frame(ptype::SQL_BATCH, 0, &batch, 4096, 0, id);
        all.extend(bytes);
        id = next;
    }
    all.truncate(all.len() - cut);
    c.io.write_all(&all).await.unwrap();
    drop(c);
    let summary = task.await.unwrap().unwrap();
    let kinds = log.events().into_iter().map(|e| e.kind).collect();
    (kinds, summary)
}

/// Each batch: its text, whether it was answered, whether it was cut.
fn batches(events: &[TdsEventKind]) -> Vec<(String, bool, bool)> {
    events
        .iter()
        .filter_map(|e| match e {
            TdsEventKind::Batch {
                text,
                truncated,
                answer,
                ..
            } => Some((
                text.clone(),
                answer.source != ResponseSource::Unanswered,
                *truncated,
            )),
            _ => None,
        })
        .collect()
}

fn count(events: &[TdsEventKind], f: impl Fn(&TdsEventKind) -> bool) -> usize {
    events.iter().filter(|e| f(e)).count()
}

#[tokio::test]
async fn every_batch_of_a_client_that_left_is_recorded_and_not_answered() {
    let sql = [
        "SELECT 'one'",
        "EXEC xp_cmdshell 'whoami'",
        "SELECT 'three'",
    ];
    let (events, summary) = leave(alpha(), "alpha-pass", &sql, 0).await;

    assert_eq!(batches(&events), sql.map(|s| (s.to_owned(), false, false)));
    let credentials = count(&events, |e| matches!(e, TdsEventKind::Credential { .. }));
    assert_eq!(credentials, 1);
    assert_eq!(
        count(&events, |e| matches!(e, TdsEventKind::Unanswered { .. })),
        1
    );
    assert_eq!(count(&events, |e| matches!(e, TdsEventKind::Miss(_))), 0);
    // What the client was lost to, not how the session would have ended.
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
}

/// A refused login: a server would close; what had been sent is still recorded.
#[tokio::test]
async fn batches_behind_a_refused_login_are_recorded() {
    let (events, _) = leave(alpha(), "wrong", &["SELECT 'one'"], 0).await;
    assert_eq!(
        batches(&events),
        [("SELECT 'one'".to_owned(), false, false)]
    );
}

/// Over a real socket the refusal is written without an error, so the client is not found
/// gone by it: what stands behind the refused login is recorded all the same.
#[tokio::test]
async fn batches_behind_a_refused_login_are_recorded_over_tcp() {
    enum End {
        Close,
        HalfClose,
        Stay,
    }
    let sql = ["SELECT 'one'", "SELECT 'two'", "SELECT 'three'"];
    for end in [End::Close, End::HalfClose, End::Stay] {
        let (services, log) = services();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        let task = tokio::spawn(serve_connection(
            accepted.unwrap().0,
            ConnInfo::for_test(),
            alpha(),
            Arc::new(services),
            env(),
        ));
        let mut c = Client::new(client.unwrap());
        c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, false))
            .await;
        let _ = c.read().await;
        let login = login_as("sa", "wrong", "").encode();
        let (mut all, mut id) = frame(ptype::LOGIN7, 0, &login, 4096, 0, 2);
        for sql in sql {
            let batch = encode_sql_batch(Some(&[]), sql);
            let (bytes, next) = frame(ptype::SQL_BATCH, 0, &batch, 4096, 0, id);
            all.extend(bytes);
            id = next;
        }
        c.send_raw(&all).await;
        let held = match end {
            End::Close => None,
            End::HalfClose => {
                c.io.shutdown().await.unwrap();
                Some(c)
            }
            End::Stay => Some(c),
        };
        let summary = task.await.unwrap().unwrap();
        drop(held);
        let kinds: Vec<_> = log.events().into_iter().map(|e| e.kind).collect();
        assert_eq!(batches(&kinds), sql.map(|s| (s.to_owned(), false, false)));
        assert_eq!(summary.end_reason, EndReason::LoginFailed);
    }
}

#[tokio::test]
async fn a_batch_cut_short_is_recorded_as_far_as_it_goes() {
    // Six bytes are three characters of UCS-2.
    let sql = ["SELECT 'one'", "SELECT 'cut off'"];
    let (events, _) = leave(alpha(), "alpha-pass", &sql, 6).await;
    assert_eq!(
        batches(&events),
        [
            ("SELECT 'one'".to_owned(), false, false),
            ("SELECT 'cut o".to_owned(), false, true),
        ]
    );
}

/// The grace bounds what is read once the client is found gone.
#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    // More than any one read holds: 20 batches of 2 KiB.
    let text = format!("SELECT '{}'", "x".repeat(1024));
    let sql = vec![text.as_str(); 20];
    let (events, _) = leave(alpha(), "alpha-pass", &sql, 0).await;
    assert_eq!(batches(&events).len(), 20);

    let mut persona = (*alpha()).clone();
    persona.limits.close_grace_ms = 0;
    let (events, _) = leave(Arc::new(persona), "alpha-pass", &sql, 0).await;
    let kept = batches(&events).len();
    assert!(kept < 20, "{kept}");
}
