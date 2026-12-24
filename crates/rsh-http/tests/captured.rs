//! Conversations captured from pinned references (`tests/fixtures/captured-*`, see their
//! `PROVENANCE.md`), replayed against the engine under the policy measured from the same
//! captures: the bytes the engine writes, and when it writes or closes, must be the
//! reference's. Tokio's clock is paused, so timings are those of the policy.

mod common;

use std::time::Duration;

use common::*;
use rsh_http::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

/// What one captured conversation sent and got.
struct Case {
    id: String,
    send: Vec<(u64, Vec<u8>)>,
    end: String,
    end_ms: u64,
    first_rx_ms: Option<u64>,
    rx: Vec<u8>,
}

const APACHE: &str = "captured-httpd-2.4.72";
const NGINX: &str = "captured-nginx-1.30.9";

fn read(product: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/{product}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn policy(product: &str) -> ConnPolicy {
    let p: ConnPolicy = serde_json::from_str(&read(product, "policy.json")).unwrap();
    p.validate().unwrap();
    p
}

/// Text of the fixtures: one byte per character.
fn latin1(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect()
}

fn cases(product: &str, file: &str) -> Vec<Case> {
    let doc: Value = serde_json::from_str(&read(product, file)).unwrap();
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            id: c["id"].as_str().unwrap().to_owned(),
            send: c["send"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    // A part is a string, or [string, how often it is repeated].
                    let bytes = s[1]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(|p| match p.as_str() {
                            Some(t) => latin1(t),
                            None => latin1(p[0].as_str().unwrap())
                                .repeat(usize::try_from(p[1].as_u64().unwrap()).unwrap()),
                        })
                        .collect();
                    (s[0].as_u64().unwrap(), bytes)
                })
                .collect(),
            end: c["end"].as_str().unwrap().to_owned(),
            end_ms: c["end_ms"].as_u64().unwrap_or(0),
            first_rx_ms: c["first_rx_ms"].as_u64(),
            rx: latin1(c["rx"].as_str().unwrap()),
        })
        .collect()
}

/// A captured response as the plan of a route: it closes when it says so.
fn answer(bytes: &[u8]) -> ResponsePlan {
    let close = bytes
        .windows(19)
        .any(|w| w.eq_ignore_ascii_case(b"Connection: close\r\n"));
    ResponsePlan::raw(bytes.to_vec()).then(if close {
        After::Close
    } else {
        After::KeepAlive
    })
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// Plays `case` and returns what came back, when the first byte did, and when the server
/// closed (ms from the start).
async fn play(
    policy: ConnPolicy,
    handler: std::sync::Arc<TestHandler>,
    case: &Case,
) -> (Vec<u8>, Option<u64>, u64) {
    let (client, task) = start_with_buffer(policy, handler, 1 << 20);
    let (mut rd, mut wr) = tokio::io::split(client);
    let t0 = Instant::now();
    let send = case.send.clone();
    let writer = tokio::spawn(async move {
        for (at, bytes) in send {
            tokio::time::sleep_until(t0 + Duration::from_millis(at)).await;
            // The server may have closed by then, as the reference had.
            let _ = wr.write_all(&bytes).await;
        }
        // Held open: the captured client did not half-close.
        std::future::pending::<()>().await;
    });
    let mut out = Vec::new();
    let mut first = None;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = rd.read(&mut buf).await.unwrap();
        let at = u64::try_from(t0.elapsed().as_millis()).unwrap();
        if n == 0 {
            writer.abort();
            drop(task);
            return (out, first, at);
        }
        first.get_or_insert(at);
        out.extend_from_slice(&buf[..n]);
    }
}

async fn timers(product: &str) {
    let mut failed = Vec::new();
    for case in cases(product, "timers.json") {
        assert_eq!(case.end, "fin", "{}: {}", product, case.id);
        let rx = case.rx.clone();
        let handler = TestHandler::new(move |_| answer(&rx));
        let (got, first, closed) = play(policy(product), handler.clone(), &case).await;
        // The capture's clock starts before the connect and counts scheduling: allow that,
        // never a whole step of a timer.
        let near = |a: u64, b: u64| a.abs_diff(b) <= 150;
        if got != case.rx {
            failed.push(format!(
                "{}: got {:?}, reference {:?}",
                case.id,
                text(&got[..got.len().min(40)]),
                text(&case.rx[..case.rx.len().min(40)])
            ));
        }
        if !near(closed, case.end_ms) {
            failed.push(format!(
                "{}: closed at {closed} ms, reference {}",
                case.id, case.end_ms
            ));
        }
        if let (Some(a), Some(b)) = (first, case.first_rx_ms)
            && !near(a, b)
        {
            failed.push(format!("{}: answered at {a} ms, reference {b}", case.id));
        }
        // A 408 is the handler's answer to the request the timer cut.
        if case.rx.starts_with(b"HTTP/1.1 408") {
            let inputs = handler.inputs();
            let last = inputs.last().unwrap();
            let (anomalies, phase) = match &last.exchange {
                Exchange::Request(r) => (r.anomalies.clone(), Phase::Body),
                Exchange::Unparseable(u) => (u.anomalies.clone(), Phase::Head),
            };
            if !anomalies.contains(&Anomaly::IncompleteAtTimeout { phase }) {
                failed.push(format!("{}: anomalies {anomalies:?}", case.id));
            }
        }
    }
    assert!(failed.is_empty(), "{product}:\n{}", failed.join("\n"));
}

#[tokio::test(start_paused = true)]
async fn apache_head_and_body_timers() {
    timers(APACHE).await;
}

#[tokio::test(start_paused = true)]
async fn nginx_head_and_keep_alive_timers() {
    timers(NGINX).await;
}

/// The status the reference answered with, from what the engine read: 400 for bytes its
/// grammar or version syntax refuses, `higher` for a major version above 1, else 200.
async fn request_lines(product: &str, higher: u16) {
    let mut failed = Vec::new();
    for case in cases(product, "requestline.json") {
        let read_as = std::sync::Arc::new(std::sync::Mutex::new(0u16));
        let seen = read_as.clone();
        let handler = TestHandler::new(move |i| {
            let status = match &i.exchange {
                Exchange::Unparseable(_) => 400,
                Exchange::Request(r) => match (&r.head.version, r.head.parsed_version) {
                    (Some(_), None) => 400,
                    (_, Some(v)) if v.major > 1 => higher,
                    _ => 200,
                },
            };
            *seen.lock().unwrap() = status;
            ResponsePlan::raw(format!("{status}")).then(After::Close)
        });
        let (got, ..) = play(policy(product), handler, &case).await;
        let want = String::from_utf8_lossy(&case.rx[9..12.min(case.rx.len())]).into_owned();
        if text(&got) != want {
            failed.push(format!(
                "{}: engine reads it as {}, reference answered {want}",
                case.id,
                text(&got)
            ));
        }
    }
    assert!(failed.is_empty(), "{product}:\n{}", failed.join("\n"));
}

#[tokio::test(start_paused = true)]
async fn apache_request_line_separators_and_versions() {
    // Apache reads any one-digit version as it reads 1.1.
    request_lines(APACHE, 200).await;
}

#[tokio::test(start_paused = true)]
async fn nginx_request_line_separators_and_versions() {
    request_lines(NGINX, 505).await;
}

/// How long the partial captures waited for an answer.
const PARTIAL_WAIT_MS: u64 = 3000;

/// Request lines sent without a header block, some without their end: the engine answers
/// when the reference did, with the same status, and keeps quiet when it kept quiet.
async fn partial_lines(product: &str, higher: u16) {
    let mut failed = Vec::new();
    for case in cases(product, "partial.json") {
        let handler = TestHandler::new(move |i| {
            let status = match &i.exchange {
                Exchange::Unparseable(_) => 400,
                Exchange::Request(r) => match (&r.head.version, r.head.parsed_version) {
                    (Some(_), None) => 400,
                    (_, Some(v)) if v.major > 1 => higher,
                    _ => 200,
                },
            };
            ResponsePlan::raw(format!("{status}")).then(After::Close)
        });
        let (client, task) = start_with_buffer(policy(product), handler, 1 << 20);
        let (mut rd, mut wr) = tokio::io::split(client);
        let t0 = Instant::now();
        for (at, bytes) in &case.send {
            tokio::time::sleep_until(t0 + Duration::from_millis(*at)).await;
            wr.write_all(bytes).await.unwrap();
        }
        let mut got = vec![0u8; 16];
        let until = t0 + Duration::from_millis(PARTIAL_WAIT_MS);
        let answer = match tokio::time::timeout_at(until, rd.read(&mut got)).await {
            Ok(n) => {
                let n = n.unwrap();
                Some((
                    String::from_utf8_lossy(&got[..n]).into_owned(),
                    t0.elapsed().as_millis(),
                ))
            }
            Err(_) => None,
        };
        task.abort();
        let want = case
            .rx
            .starts_with(b"HTTP/")
            .then(|| String::from_utf8_lossy(&case.rx[9..12]).into_owned());
        match (&answer, &want) {
            (None, None) => {}
            (Some((a, at)), Some(w)) if a == w && *at <= 150 => {}
            _ => failed.push(format!(
                "{}: engine {answer:?}, reference {want:?}",
                case.id
            )),
        }
    }
    assert!(failed.is_empty(), "{product}:\n{}", failed.join("\n"));
}

#[tokio::test(start_paused = true)]
async fn apache_judges_a_request_line_when_it_ends() {
    partial_lines(APACHE, 200).await;
}

#[tokio::test(start_paused = true)]
async fn nginx_judges_a_request_line_while_it_arrives() {
    partial_lines(NGINX, 505).await;
}

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Every byte, `100 Continue` included, of captured `Expect: 100-continue` exchanges.
/// `answers_on_head`: the reference answers a request of this head without reading its body.
async fn expectations(product: &str, answers_on_head: fn(&RequestHead) -> bool) {
    for case in cases(product, "expect.json") {
        let final_answer = case.rx.strip_prefix(CONTINUE).unwrap_or(&case.rx).to_vec();
        let (a, b) = (final_answer.clone(), final_answer);
        let handler = TestHandler::with_before_body(
            move |_| answer(&a),
            move |head, _, _| {
                if answers_on_head(head) {
                    BodyAction::Respond {
                        plan: answer(&b),
                        drain_body: false,
                    }
                } else {
                    BodyAction::read()
                }
            },
        );
        let (got, ..) = play(policy(product), handler, &case).await;
        assert_eq!(text(&got), text(&case.rx), "{product}: {}", case.id);
    }
}

#[tokio::test(start_paused = true)]
async fn apache_sends_100_continue_even_when_the_body_came_with_the_head() {
    let with_head = cases(APACHE, "expect.json")
        .into_iter()
        .find(|c| c.id == "root-body-with-head")
        .unwrap();
    assert_eq!(with_head.send.len(), 1);
    assert!(contains(&with_head.send[0].1, b"name=test&value=1"));
    assert!(with_head.rx.starts_with(CONTINUE));
    expectations(APACHE, |_| false).await;
}

#[tokio::test(start_paused = true)]
async fn nginx_100_continue_follows_the_route() {
    // nginx's static server answers a POST (405) and a missing file (404) on the head.
    expectations(NGINX, |h| {
        h.method.as_slice() == b"POST" || h.target.as_slice() != b"/"
    })
    .await;
}

#[test]
fn measured_policies_round_trip() {
    for product in [APACHE, NGINX] {
        let p = policy(product);
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<ConnPolicy>(&json).unwrap(), p);
    }
}

#[test]
fn a_policy_without_the_new_fields_serialises_as_before() {
    let json = serde_json::to_value(ConnPolicy::default()).unwrap();
    assert!(json.get("continue_when_body_arrived").is_none());
    assert!(
        json["parse"]["version"]
            .get("major_decides_above")
            .is_none()
    );
    let rate = serde_json::to_value(MinRate::new(500, None)).unwrap();
    assert_eq!(
        rate,
        serde_json::json!({"bytes_per_sec": 500, "max_ms": null})
    );
}
