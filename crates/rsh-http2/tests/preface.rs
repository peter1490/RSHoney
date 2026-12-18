//! The first bytes a server sends differ exactly as each persona configures them.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::AsyncReadExt;

const ALPHA_PREFACE: &str = "000012040000000000\
                             000300000080\
                             000400010000\
                             000500ffffff\
                             000004080000000000000f0001";

const BETA_PREFACE: &str = "000024040000000000\
                            000100002000\
                            000200000000\
                            000300000064\
                            000400100000\
                            000600004000\
                            0a0a00000000";

const SETTINGS_ACK: &str = "000000040100000000";

#[tokio::test]
async fn alpha_sends_its_preface_on_connect() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    // Nothing sent by the client yet: the preface is already there.
    let first = c.read_exact_bytes(unhex(ALPHA_PREFACE).len()).await;
    assert_eq!(hex(&first), hex(&unhex(ALPHA_PREFACE)));
    c.handshake().await;
    let ack = c.read_exact_bytes(9).await;
    assert_eq!(hex(&ack), SETTINGS_ACK);
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.mode, rsh_http2::EntryMode::PriorKnowledge);
}

#[tokio::test]
async fn beta_waits_for_the_client_preface() {
    let (mut c, task) = start(beta(), TestHandler::hello());
    let mut probe = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(150), c.io.read(&mut probe)).await;
    assert!(
        early.is_err(),
        "beta must not write before the client preface"
    );
    c.handshake().await;
    let expected = format!("{BETA_PREFACE}{SETTINGS_ACK}");
    let got = c.read_exact_bytes(unhex(&expected).len()).await;
    assert_eq!(hex(&got), hex(&unhex(&expected)));
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn the_two_prefaces_differ_exactly_as_configured() {
    let a = alpha();
    let b = beta();
    assert_ne!(a.preface.settings, b.preface.settings);
    // Re-encode each persona's preface with the frame codec and compare with the wire.
    let mut enc_a = bytes::BytesMut::new();
    rsh_http2::frame::encode_settings(&mut enc_a, false, &a.preface.settings);
    rsh_http2::frame::encode_window_update(&mut enc_a, 0, 983_041);
    assert_eq!(hex(&enc_a), hex(&unhex(ALPHA_PREFACE)));
    let mut enc_b = bytes::BytesMut::new();
    rsh_http2::frame::encode_settings(&mut enc_b, false, &b.preface.settings);
    assert_eq!(hex(&enc_b), hex(&unhex(BETA_PREFACE)));
}

#[tokio::test]
async fn ack_before_preface_ordering_is_persona_driven() {
    let mut p = beta();
    p.preface.timing = rsh_http2::PrefaceTiming::AfterClientSettings;
    p.settings_ack.before_server_preface = true;
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    let expected = format!("{SETTINGS_ACK}{BETA_PREFACE}");
    let got = c.read_exact_bytes(unhex(&expected).len()).await;
    assert_eq!(hex(&got), hex(&unhex(&expected)));
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn preface_ping_follows_settings_when_configured() {
    let mut p = alpha();
    p.preface.then = vec![rsh_http2::PrefaceFrame::Ping {
        opaque: *b"rshoney!",
    }];
    let (mut c, task) = start(p, TestHandler::hello());
    let settings = c.frame().await.expect("settings");
    assert_eq!(settings.header.kind, 4);
    let ping = c.frame().await.expect("ping");
    assert_eq!(hex(&ping.payload), hex(b"rshoney!"));
    assert_eq!(ping.header.flags, 0);
    drop(c);
    task.await.expect("join");
}
