//! Hostile input: arbitrary bytes and arbitrary command sequences never panic, stay within
//! bounded memory, and always end the connection.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smtp::{MemorySink, SmtpPersona, SmtpServices, SmtpSummary, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Read chunk of the engine plus slack: the most unconsumed input it may hold beyond a line.
const SLACK: usize = 2 * 8192;

/// Runs one connection fed with `input` (in `pieces` writes), then closes the client side.
fn run(persona: SmtpPersona, input: Vec<u8>, pieces: usize) -> SmtpSummary {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async move {
        let (client, server) = tokio::io::duplex(16 * 1024);
        let sink = MemorySink::new(1 << 20);
        let services = SmtpServices::new(Arc::new(sink))
            .with_tls(Arc::new(PassThroughTls))
            .with_auth_policy(Arc::new(TestAuth))
            .with_token_exchange(Arc::new(FakeTokens::default()));
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            Arc::new(TestEnv::default()),
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = async {
            let mut sink = [0u8; 4096];
            while let Ok(n) = rd.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        };
        let writer = async {
            let step = (input.len() / pieces.max(1)).max(1);
            for chunk in input.chunks(step) {
                if wr.write_all(chunk).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let _ = wr.shutdown().await;
        };
        let ((), ()) = tokio::join!(reader, writer);
        // Every connection ends: within the persona's session limit at the latest.
        tokio::time::timeout(Duration::from_secs(4 * 3600), task)
            .await
            .expect("connection terminates")
            .expect("no panic")
            .expect("persona valid")
    })
}

fn bound(p: &SmtpPersona) -> usize {
    p.limits.command_line_max.max(p.limits.auth_line_max) + SLACK
}

fn line() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("EHLO x.test".to_owned()),
        Just("HELO y".to_owned()),
        Just("ehlo".to_owned()),
        Just("MAIL FROM:<a@b.test>".to_owned()),
        Just("MAIL FROM:<> SIZE=10 BODY=8BITMIME SMTPUTF8".to_owned()),
        Just("MAIL FROM:<a@b.test> SIZE=99999999999999999999".to_owned()),
        Just("RCPT TO:<alice@example.test>".to_owned()),
        Just("RCPT TO:<jdoe@corp.example> NOTIFY=NEVER".to_owned()),
        Just("RCPT TO:<x@elsewhere>".to_owned()),
        Just("DATA".to_owned()),
        Just(".".to_owned()),
        Just("..stuffed".to_owned()),
        Just("BDAT 3".to_owned()),
        Just("BDAT 2 LAST".to_owned()),
        Just("BDAT 18446744073709551615 LAST".to_owned()),
        Just("RSET".to_owned()),
        Just("NOOP".to_owned()),
        Just("VRFY alice".to_owned()),
        Just("EXPN list".to_owned()),
        Just("HELP".to_owned()),
        Just("STARTTLS".to_owned()),
        Just("AUTH PLAIN".to_owned()),
        Just("AUTH PLAIN AGFsaWNlAHMzY3JldA==".to_owned()),
        Just("AUTH LOGIN".to_owned()),
        Just("AUTH CRAM-MD5".to_owned()),
        Just("AUTH NTLM".to_owned()),
        Just("AUTH GSSAPI TkVHT1RJQVRF".to_owned()),
        Just("TkVHT1RJQVRF".to_owned()),
        Just("YWxpY2U=".to_owned()),
        Just("*".to_owned()),
        Just("QUIT".to_owned()),
        Just("GET / HTTP/1.0".to_owned()),
        "[ -~]{0,60}",
        "[A-Z]{1,8} [ -~]{0,30}",
    ]
}

fn ending() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        8 => Just("\r\n"),
        1 => Just("\n"),
        1 => Just("\r"),
        1 => Just(""),
    ]
}

fn script() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec((line(), ending()), 0..40).prop_map(|items| {
        let mut out = Vec::new();
        for (l, e) in items {
            out.extend_from_slice(l.as_bytes());
            out.extend_from_slice(e.as_bytes());
        }
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, .. ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(input in proptest::collection::vec(any::<u8>(), 0..6000), pieces in 1usize..8, which in any::<bool>()) {
        let p = if which { exchange() } else { postfix() };
        let limit = bound(&p);
        let s = run(p, input.clone(), pieces);
        prop_assert!(s.peak_buffered <= limit, "peak {} > {}", s.peak_buffered, limit);
        prop_assert!(s.bytes_in <= input.len() as u64);
    }

    #[test]
    fn arbitrary_command_sequences_never_panic(input in script(), pieces in 1usize..6, which in any::<bool>()) {
        let p = if which { exchange() } else { postfix() };
        let limit = bound(&p);
        let has_line = input.windows(2).any(|w| w == b"\r\n");
        let s = run(p, input, pieces);
        prop_assert!(s.peak_buffered <= limit, "peak {} > {}", s.peak_buffered, limit);
        // The sessions really reach the command loop.
        prop_assert!(!has_line || s.commands >= 1);
    }
}

#[test]
fn megabyte_without_newline_stays_bounded() {
    for p in [exchange(), postfix()] {
        let limit = bound(&p);
        let s = run(p, vec![b'A'; 1 << 20], 64);
        assert!(
            s.peak_buffered <= limit,
            "peak {} > {limit}",
            s.peak_buffered
        );
    }
}

#[test]
fn huge_message_stays_bounded_and_is_capped() {
    let mut p = postfix();
    p.limits.max_message_size = Some(1000);
    let mut input =
        b"EHLO a\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<alice@example.test>\r\nDATA\r\n".to_vec();
    // 1.8 MB of whole lines.
    input.extend(
        b"0123456789abcdef\r\n"
            .iter()
            .copied()
            .cycle()
            .take(18 * 100_000),
    );
    input.extend_from_slice(b".\r\nQUIT\r\n");
    let limit = bound(&p);
    let s = run(p, input, 256);
    assert!(s.peak_buffered <= limit);
    assert_eq!(s.messages, 0, "oversized message rejected");
}
