//! Hostile input end to end: arbitrary bytes before login and arbitrary message sequences
//! after login never panic, stay within the buffer bounds and always end the connection.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_proto_tds::codec::packet::{frame, ptype};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::request::{ProcRef, RpcParam, encode_rpc_call, encode_sql_batch};
use rsh_proto_tds::codec::types::{RawValue, TypeInfo, code};
use rsh_proto_tds::{RecordedResponder, TdsPersona, TdsServices, TdsSummary, serve_connection};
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
    feed_with(services().0, persona, prefix, input).await
}

async fn feed_with(
    s: TdsServices,
    persona: Arc<TdsPersona>,
    prefix: Vec<u8>,
    input: Vec<u8>,
) -> TdsSummary {
    let (client, server) = tokio::io::duplex(1 << 16);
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

fn captured(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-babelfish-5.4.0/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).expect("fixture readable")
}

/// Batches and calls that reach what the captured persona switches on: counted prepared
/// handles and transactions, `SET` forms, patterns with a capture and odd lengths.
fn captured_message() -> impl Strategy<Value = Vec<u8>> {
    let batch = "(set (nocount on|language french|lock_timeout -1|rowcount [0-9]{1,30})|use [a-z]{0,8}|commit|rollback|begin tran|select @@trancount|select \\* from [a-zA-Z_]{0,40}|exec [a-z_.]{0,30}|select serverproperty\\('[a-z]{0,20}'\\))(; ?(set nocount on|commit))?"
        .prop_map(|s| encode_sql_batch(Some(&[]), &s));
    let odd = prop::collection::vec(any::<u8>(), 0..80).prop_map(|tail| {
        let mut out = encode_sql_batch(Some(&[]), "");
        out.extend(tail);
        out
    });
    let call = (
        prop::sample::select(vec![2u16, 10, 11, 12, 13, 15, 99]),
        prop::collection::vec(any::<i32>(), 0..4),
        prop::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(id, numbers, tail)| {
            let params: Vec<RpcParam> = numbers
                .into_iter()
                .map(|n| RpcParam {
                    name: String::new(),
                    status: 0,
                    type_info: TypeInfo::ByteLen {
                        ty: code::INTN,
                        len: 4,
                    },
                    value: RawValue::new(n.rem_euclid(5).to_le_bytes().to_vec()),
                })
                .collect();
            let mut out = encode_sql_batch(Some(&[]), "");
            out.extend(encode_rpc_call(&ProcRef::Id { id }, 0, &params).expect("encodes"));
            out.extend(tail);
            out
        });
    let tm = (
        prop::sample::select(vec![0u16, 1, 5, 6, 7, 8, 9, 200]),
        prop::collection::vec(any::<u8>(), 0..20),
    )
        .prop_map(|(kind, tail)| {
            let mut out = encode_sql_batch(Some(&[]), "");
            out.extend(kind.to_le_bytes());
            out.extend(tail);
            out
        });
    prop_oneof![
        batch.prop_map(|p| (ptype::SQL_BATCH, p)),
        odd.prop_map(|p| (ptype::SQL_BATCH, p)),
        call.prop_map(|p| (ptype::RPC, p)),
        tm.prop_map(|p| (ptype::TRANSACTION_MANAGER, p)),
    ]
    .prop_map(|(ty, payload)| frame(ty, 0x01, &payload, 4096, 0, 1).0)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn the_captured_persona_takes_what_reaches_its_options(msgs in prop::collection::vec(captured_message(), 0..24)) {
        let p = Arc::new(TdsPersona::from_yaml(&captured("persona.yaml")).expect("persona loads"));
        let responder = RecordedResponder::from_yaml(&captured("exchanges.yaml")).expect("exchanges load");
        let b = bound(&p);
        let s = services().0.with_responder(Arc::new(responder));
        let summary = runtime().block_on(feed_with(s, p, login_prefix("sa", "alpha-pass"), msgs.concat()));
        prop_assert!(summary.authenticated);
        prop_assert!(summary.peak_buffered <= b);
    }

    #[test]
    fn arbitrary_bytes_to_the_captured_persona(bytes in prop::collection::vec(any::<u8>(), 0..2048), logged in any::<bool>()) {
        let p = Arc::new(TdsPersona::from_yaml(&captured("persona.yaml")).expect("persona loads"));
        let prefix = if logged { login_prefix("sa", "alpha-pass") } else { Vec::new() };
        let b = bound(&p);
        let summary = runtime().block_on(feed(p, prefix, bytes));
        prop_assert!(summary.peak_buffered <= b);
        prop_assert_eq!(summary.authenticated, logged);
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
