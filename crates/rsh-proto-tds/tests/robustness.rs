//! Hostile input end to end: arbitrary bytes before login and arbitrary message sequences
//! after login never panic, stay within the buffer bounds and always end the connection.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_proto_tds::codec::packet::{frame, ptype};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::{TdsPersona, TdsSummary, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
}

/// Feeds `input` (in chunks), closes the write side, drains replies, and returns the summary.
async fn feed(persona: Arc<TdsPersona>, prefix: Vec<u8>, input: Vec<u8>) -> TdsSummary {
    let (client, server) = tokio::io::duplex(1 << 16);
    let (s, _log) = services();
    let s = s.with_token_exchange(Arc::new(FakeTokens::default()));
    let h = tokio::spawn(serve_connection(
        server,
        rsh_base::ConnInfo::for_test(),
        persona,
        Arc::new(s),
        env(),
    ));
    let (mut rd, mut wr) = tokio::io::split(client);
    let drain = tokio::spawn(async move {
        let mut b = vec![0u8; 8192];
        while let Ok(n) = rd.read(&mut b).await {
            if n == 0 {
                break;
            }
        }
    });
    let _ = wr.write_all(&prefix).await;
    for chunk in input.chunks(97) {
        if wr.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
    let summary = tokio::time::timeout(Duration::from_secs(4000), h)
        .await
        .expect("connection ends")
        .expect("no panic")
        .expect("persona valid");
    drain.abort();
    summary
}

fn login_prefix(user: &str, pw: &str) -> Vec<u8> {
    let (mut out, next) = frame(
        ptype::PRELOGIN,
        0,
        &prelogin_payload(encrypt::NOT_SUP, false),
        4096,
        0,
        1,
    );
    let (login, _) = frame(
        ptype::LOGIN7,
        0,
        &login_as(user, pw, "").encode(),
        4096,
        0,
        next,
    );
    out.extend(login);
    out
}

fn bound(p: &TdsPersona) -> usize {
    p.limits.max_packet_len + 16 * 1024
}

/// One client message: a packet type (biased to the meaningful ones), status bits and payload.
fn message() -> impl Strategy<Value = Vec<u8>> {
    let ty = prop_oneof![
        Just(ptype::SQL_BATCH),
        Just(ptype::RPC),
        Just(ptype::ATTENTION),
        Just(ptype::TRANSACTION_MANAGER),
        Just(ptype::BULK_LOAD),
        Just(ptype::PRELOGIN),
        Just(ptype::LOGIN7),
        any::<u8>(),
    ];
    let payload = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..300),
        // Plausible batches: ALL_HEADERS + UTF-16 text from a small alphabet.
        "[ a-zA-Z0-9@'\\[\\];(),.*=_-]{0,120}"
            .prop_map(|s| rsh_proto_tds::codec::request::encode_sql_batch(Some(&[]), &s)),
    ];
    (
        ty,
        prop::sample::select(vec![0u8, 0x02, 0x08, 0x10, 0x01]),
        payload,
        200usize..5000,
    )
        .prop_map(|(ty, st, payload, size)| frame(ty, st, &payload, size, 0, 1).0)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_before_login(bytes in prop::collection::vec(any::<u8>(), 0..4096), beta_p in any::<bool>()) {
        let p = if beta_p { beta() } else { alpha() };
        let b = bound(&p);
        let summary = runtime().block_on(feed(p, Vec::new(), bytes));
        prop_assert!(summary.peak_buffered <= b);
        prop_assert!(!summary.authenticated);
    }

    #[test]
    fn arbitrary_bytes_after_login(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let p = alpha();
        let b = bound(&p);
        let summary = runtime().block_on(feed(p, login_prefix("sa", "alpha-pass"), bytes));
        prop_assert!(summary.authenticated);
        prop_assert!(summary.peak_buffered <= b);
    }

    #[test]
    fn arbitrary_message_sequences_after_login(msgs in prop::collection::vec(message(), 0..24), beta_p in any::<bool>()) {
        let (p, prefix) = if beta_p {
            (beta(), login_prefix("beta_user", "beta-pass"))
        } else {
            (alpha(), login_prefix("sa", "alpha-pass"))
        };
        let b = bound(&p);
        let input: Vec<u8> = msgs.concat();
        let summary = runtime().block_on(feed(p, prefix, input));
        prop_assert!(summary.authenticated);
        prop_assert!(summary.peak_buffered <= b);
    }

    #[test]
    fn arbitrary_login_records(record in prop::collection::vec(any::<u8>(), 0..600)) {
        let (mut prefix, next) = frame(ptype::PRELOGIN, 0, &prelogin_payload(encrypt::NOT_SUP, false), 4096, 0, 1);
        let (login, _) = frame(ptype::LOGIN7, 0, &record, 4096, 0, next);
        prefix.extend(login);
        let summary = runtime().block_on(feed(beta(), prefix, Vec::new()));
        prop_assert!(summary.peak_buffered <= bound(&beta()));
    }
}

#[test]
fn every_connection_ends_when_the_client_stalls() {
    // No input at all and no close: the login timeout ends it.
    let rt = runtime();
    let summary = rt.block_on(async {
        let (client, server) = tokio::io::duplex(1024);
        let (s, _) = services();
        let s = serve_connection(
            server,
            rsh_base::ConnInfo::for_test(),
            alpha(),
            Arc::new(s),
            env(),
        )
        .await;
        drop(client);
        s
    });
    assert!(summary.is_ok());
}
