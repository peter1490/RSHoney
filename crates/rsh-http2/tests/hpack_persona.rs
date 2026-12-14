//! HPACK encoder output for a fixed persona is byte-stable, directly and on the wire.
//! Expected bytes were computed independently (Python, RFC 7541 Appendix B table); the date
//! literal equals the one in RFC 7541 C.6.1.

mod common;

use bytes::BytesMut;
use common::*;
use rsh_http2::hpack::{EncField, Encoder};
use rsh_http2::{Response, ResponsePlan};

const DATE: &str = "Mon, 21 Oct 2013 20:13:21 GMT";

const ALPHA_1: &str = "88768935145a84d8349bb97f5f87497ca58ae819aa778441a4803f0f1296d07abe941054d444a8\
                       200595040b8166e082a62d1bff";
const ALPHA_2: &str = "88c0bfbe0f1296d07abe941054d444a8200595040b8166e082a62d1bff";
const BETA_1: &str = "20880f270c696c6c7573747261746976650f100a746578742f706c61696e1f28057369643d310f\
                      121d4d6f6e2c203231204f637420323031332032303a31333a323120474d54";
const BETA_2: &str = "880f270c696c6c7573747261746976650f100a746578742f706c61696e1f28057369643d310f121d\
                      4d6f6e2c203231204f637420323031332032303a31333a323120474d54";

fn fields() -> Vec<(&'static str, &'static str)> {
    vec![
        (":status", "200"),
        ("server", "illustrative"),
        ("content-type", "text/plain"),
        ("set-cookie", "sid=1"),
        ("date", DATE),
    ]
}

fn encode(e: &mut Encoder) -> String {
    let f = fields();
    let enc: Vec<EncField<'_>> = f
        .iter()
        .map(|(n, v)| EncField {
            name: n.as_bytes(),
            value: v.as_bytes(),
            sensitive: false,
        })
        .collect();
    let mut b = BytesMut::new();
    e.encode(&enc, &mut b);
    hex(&b)
}

#[test]
fn encoder_output_is_byte_stable_per_persona() {
    let mut a = Encoder::new(alpha().hpack);
    assert_eq!(encode(&mut a), ALPHA_1);
    assert_eq!(encode(&mut a), ALPHA_2);
    let mut b = Encoder::new(beta().hpack);
    assert_eq!(encode(&mut b), BETA_1);
    assert_eq!(encode(&mut b), BETA_2);
}

fn responder() -> std::sync::Arc<TestHandler> {
    TestHandler::new(|_| {
        ResponsePlan::Respond(
            Response::new(200)
                .header("Server", "illustrative")
                .header("content-type", "text/plain")
                .header("set-cookie", "sid=1")
                .header("date", DATE),
        )
    })
}

async fn wire_blocks(p: rsh_http2::H2Persona) -> (String, String) {
    let (mut c, task) = start(p, responder());
    c.handshake().await;
    c.get(1, "/").await;
    let f1 = c
        .frames_until(|f| f.header.kind == 1 && f.header.stream_id == 1)
        .await;
    c.get(3, "/").await;
    let f2 = c
        .frames_until(|f| f.header.kind == 1 && f.header.stream_id == 3)
        .await;
    drop(c);
    task.await.expect("join");
    let last = |v: &[RawFrame]| hex(&v.last().expect("headers").payload);
    (last(&f1), last(&f2))
}

#[tokio::test]
async fn wire_header_blocks_match_persona() {
    // The handler gives `Server`; the persona's lower-casing applies before encoding.
    assert_eq!(wire_blocks(alpha()).await, (ALPHA_1.into(), ALPHA_2.into()));
    assert_eq!(wire_blocks(beta()).await, (BETA_1.into(), BETA_2.into()));
}
