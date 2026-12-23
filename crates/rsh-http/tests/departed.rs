//! A client that sends everything and leaves: what it had sent is recorded, not answered.

mod common;

use common::*;
use rsh_base::ConnInfo;
use rsh_http::{
    BodyAction, ConnPolicy, EndReason, Exchange, HttpEvent, Interim, Payload, ResponsePlan,
    Segment, serve_connection,
};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

const THREE: &[u8] = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n\
GET /b HTTP/1.1\r\nHost: h\r\n\r\n\
GET /c HTTP/1.1\r\nHost: h\r\n\r\n";

/// What was recorded: index, whether it was marked as not answered, the request bytes.
fn recorded(events: &[HttpEvent]) -> Vec<(u64, bool, String)> {
    let mut unanswered = None;
    let mut out = Vec::new();
    for e in events {
        let (index, raw) = match e {
            HttpEvent::Unanswered { index, .. } => {
                unanswered = Some(*index);
                continue;
            }
            HttpEvent::RequestReceived { index, request } => {
                let mut raw = request.head.raw.as_slice().to_vec();
                raw.extend_from_slice(request.body.raw.as_slice());
                (*index, raw)
            }
            HttpEvent::Unparseable { index, input } => (*index, input.raw.as_slice().to_vec()),
            _ => continue,
        };
        out.push((index, unanswered == Some(index), text(&raw)));
    }
    out
}

/// The request line, or what there is of it.
fn lines(events: &[HttpEvent]) -> Vec<(u64, bool, String)> {
    recorded(events)
        .into_iter()
        .map(|(i, u, raw)| (i, u, raw.lines().next().unwrap_or_default().to_owned()))
        .collect()
}

#[tokio::test]
async fn requests_of_a_client_that_left_are_recorded_and_not_answered() {
    let h = TestHandler::new(|_| ok("hi"));
    let (mut client, task) = start(ConnPolicy::default(), h.clone());
    client.write_all(THREE).await.unwrap();
    client.write_all(b"GET /d HTT").await.unwrap();
    drop(client);
    let summary = task.await.unwrap();

    // The first was handed to the handler; writing its answer failed.
    assert_eq!(h.inputs().len(), 1);
    let expected = [
        (0, false, "GET /a HTTP/1.1"),
        (1, true, "GET /b HTTP/1.1"),
        (2, true, "GET /c HTTP/1.1"),
        (3, true, "GET /d HTT"),
    ];
    assert_eq!(
        lines(&h.events()),
        expected.map(|(i, u, l)| (i, u, l.to_owned()))
    );
    assert!(
        matches!(summary.end, EndReason::WriteError { .. }),
        "{summary:?}"
    );
    assert_eq!(summary.exchanges, 1);
}

#[tokio::test]
async fn a_body_is_recorded_when_the_interim_answer_cannot_be_written() {
    let h = TestHandler::with_before_body(
        |_| ok("hi"),
        |_, _, _| BodyAction::Read {
            interim: vec![Interim {
                delay_ms: 0,
                payload: Payload::Raw {
                    segments: vec![Segment::new("HTTP/1.1 100 Continue\r\n\r\n")],
                },
            }],
        },
    );
    let (mut client, task) = start(ConnPolicy::default(), h.clone());
    client
        .write_all(b"POST /u HTTP/1.1\r\nContent-Length: 6\r\nExpect: 100-continue\r\n\r\nsecret")
        .await
        .unwrap();
    drop(client);
    task.await.unwrap();

    assert!(h.inputs().is_empty());
    let recorded = recorded(&h.events());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(
        recorded[0].1 && recorded[0].2.ends_with("secret"),
        "{recorded:?}"
    );
}

#[tokio::test]
async fn an_unread_body_of_an_early_answer_is_drained_and_what_follows_recorded() {
    let h = TestHandler::with_before_body(
        |_| ok("hi"),
        |_, _, _| BodyAction::RespondThenDrain {
            plan: ResponsePlan::raw("HTTP/1.1 401 U\r\nContent-Length: 0\r\n\r\n"),
        },
    );
    let (mut client, task) = start(ConnPolicy::default(), h.clone());
    client
        .write_all(b"POST /u HTTP/1.1\r\nContent-Length: 4\r\n\r\nbodyGET /n HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    drop(client);
    task.await.unwrap();

    let events = h.events();
    let drained: Vec<&[u8]> = events
        .iter()
        .filter_map(|e| match e {
            HttpEvent::BodyDrained { raw, .. } => Some(raw.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(drained, [b"body".as_slice()]);
    let last = lines(&events).pop().unwrap();
    assert_eq!(last, (1, true, "GET /n HTTP/1.1".to_owned()));
}

/// What was not yet read when the client was found gone is read within the grace.
async fn after_grace(edit: impl FnOnce(&mut ConnPolicy)) -> Vec<String> {
    let h = TestHandler::new(|_| ok("hi"));
    let mut policy = ConnPolicy::default();
    // One request a read.
    policy.limits.read_chunk = 28;
    edit(&mut policy);
    let (mut client, server) = tokio::io::duplex(4096);
    client.write_all(THREE).await.unwrap();
    drop(client);
    serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(policy),
        h.clone(),
        TokioEnv::shared(),
    )
    .await
    .unwrap();
    lines(&h.events())
        .into_iter()
        .map(|(_, _, line)| line)
        .collect()
}

#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    assert_eq!(THREE.len(), 3 * 28);
    let all = after_grace(|_| {}).await;
    assert_eq!(all.len(), 3, "{all:?}");

    let none = after_grace(|p| p.limits.close_grace_ms = 0).await;
    assert_eq!(none, ["GET /a HTTP/1.1"]);

    let none = after_grace(|p| p.limits.close_grace_bytes = 0).await;
    assert_eq!(none, ["GET /a HTTP/1.1"]);

    let part = after_grace(|p| p.limits.close_grace_bytes = 28).await;
    assert_eq!(part, ["GET /a HTTP/1.1", "GET /b HTTP/1.1"]);
}

/// A reset: what had arrived is read before the error, and recorded.
#[tokio::test]
async fn a_request_cut_by_a_reset_is_recorded() {
    let h = TestHandler::new(|_| ok("hi"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    let (server, _) = listener.accept().await.unwrap();
    client
        .write_all(b"POST /r HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial")
        .await
        .unwrap();
    client.set_zero_linger().unwrap();
    drop(client);
    let summary = serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(ConnPolicy::default()),
        h.clone(),
        TokioEnv::shared(),
    )
    .await
    .unwrap();

    let recorded = recorded(&h.events());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(recorded[0].2.ends_with("partial"), "{recorded:?}");
    assert!(
        matches!(summary.end, EndReason::ReadError { .. }),
        "{summary:?}"
    );
}

/// A client that only closes its sending side is answered as before.
#[tokio::test]
async fn a_half_closed_client_is_still_answered() {
    let h = TestHandler::new(|i| match i.exchange {
        Exchange::Request(_) => ok("hi"),
        Exchange::Unparseable(_) => ok("no"),
    });
    let (mut client, task) = start(ConnPolicy::default(), h.clone());
    client.write_all(THREE).await.unwrap();
    client.shutdown().await.unwrap();
    let out = read_to_close(&mut client).await;
    task.await.unwrap();
    assert_eq!(text(&out).matches("200 OK").count(), 3);
    assert!(
        lines(&h.events())
            .iter()
            .all(|(_, unanswered, _)| !unanswered)
    );
}
