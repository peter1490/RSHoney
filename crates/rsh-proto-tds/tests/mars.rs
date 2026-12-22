//! MARS without a real client: who may use SMP, and the limits on what it may hold.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_tds::codec::packet::{frame, ptype};
use rsh_proto_tds::codec::prelogin::{self, encrypt};
use rsh_proto_tds::codec::request::encode_sql_batch;
use rsh_proto_tds::codec::smp::{self, SmpHeader, flags};
use rsh_proto_tds::{EndReason, TdsPersona, TdsSummary, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

type Served = JoinHandle<Result<TdsSummary, rsh_proto_tds::TdsError>>;

/// A logged-in client whose pre-login carried `mars` as its MARS option.
async fn client(persona: TdsPersona, mars: Option<u8>) -> (Client<DuplexStream>, Served) {
    let (near, far) = tokio::io::duplex(1 << 16);
    let (services, _) = bulk_services();
    let served = tokio::spawn(serve_connection(
        far,
        rsh_base::ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(services),
        env(),
    ));
    let mut options = vec![
        (prelogin::option::VERSION, vec![1, 2, 0, 3, 0, 0]),
        (prelogin::option::ENCRYPTION, vec![encrypt::NOT_SUP]),
    ];
    options.extend(mars.map(|m| (prelogin::option::MARS, vec![m])));
    let mut c = Client::new(near);
    c.send(ptype::PRELOGIN, &prelogin::encode(&options).unwrap())
        .await;
    c.expect().await;
    c.login(&login_as("sa", "alpha-pass", "")).await;
    (c, served)
}

fn data(sid: u16, seq: u32, window: u32, sql: &str) -> Vec<u8> {
    let batch = encode_sql_batch(Some(&[]), sql);
    let (tds, _) = frame(ptype::SQL_BATCH, 0, &batch, 4096, 0, 1);
    smp::encode(flags::DATA, sid, seq, window, &tds)
}

async fn answer(c: &mut Client<DuplexStream>) -> SmpHeader {
    let mut head = [0; smp::HEADER_LEN];
    c.io.read_exact(&mut head).await.unwrap();
    let h = SmpHeader::parse(&head).expect("an SMP packet");
    let mut rest = vec![0; h.length as usize - smp::HEADER_LEN];
    c.io.read_exact(&mut rest).await.unwrap();
    h
}

/// A server that did not offer MARS does not know SMP.
#[tokio::test(start_paused = true)]
async fn smp_is_only_for_clients_that_were_offered_it() {
    let offers = mars_bulk_persona("alpha");
    // Answers MARS off, like the fixture without the MARS section.
    let mut refuses = offers.clone();
    refuses.prelogin = persona("alpha").prelogin;
    for (persona, mars, known) in [
        (&offers, Some(1), true),
        (&offers, None, false),
        (&refuses, Some(1), false),
    ] {
        let (mut c, served) = client(persona.clone(), mars).await;
        let mut input = smp::encode(flags::SYN, 0, 0, 4, &[]);
        input.extend(data(0, 1, 4, "SELECT @@VERSION"));
        c.send_raw(&input).await;
        if known {
            let h = answer(&mut c).await;
            assert_eq!((h.flags, h.sid, h.seq), (flags::DATA, 0, 1));
        }
        c.io.shutdown().await.unwrap();
        let mut rest = Vec::new();
        c.io.read_to_end(&mut rest).await.unwrap();
        assert!(!rest.starts_with(&[smp::SMID]), "{mars:?}: {rest:02x?}");
        let end = served.await.unwrap().unwrap().end_reason;
        assert_eq!(end == EndReason::PolicyClose, !known, "{mars:?}: {end:?}");
    }
}

/// Answers stay within the window the client granted, and go on once it opens.
#[tokio::test(start_paused = true)]
async fn answers_wait_for_the_client_s_window() {
    let (mut c, _served) = client(mars_bulk_persona("alpha"), Some(1)).await;
    c.send_raw(&smp::encode(flags::SYN, 3, 0, 1, &[])).await;
    c.send_raw(&data(3, 1, 1, "SELECT BIG")).await;
    assert_eq!(answer(&mut c).await.seq, 1);
    let more = tokio::time::timeout(std::time::Duration::from_secs(1), answer(&mut c)).await;
    assert!(more.is_err(), "beyond the window: {more:?}");
    c.send_raw(&smp::encode(flags::ACK, 3, 1, 2, &[])).await;
    assert_eq!(answer(&mut c).await.seq, 2);
}

/// Sessions and messages read ahead are bounded.
#[tokio::test(start_paused = true)]
async fn sessions_and_queued_messages_are_bounded() {
    let mut persona = mars_bulk_persona("alpha");
    let limits = persona.mars.as_mut().unwrap();
    (limits.max_sessions, limits.max_backlog) = (2, 2);

    let (mut c, served) = client(persona.clone(), Some(1)).await;
    for sid in 0..3 {
        c.send_raw(&smp::encode(flags::SYN, sid, 0, 4, &[])).await;
    }
    let end = served.await.unwrap().unwrap().end_reason;
    assert_eq!(end, EndReason::PolicyClose);

    // An answer that waits for the window, and three more requests behind it.
    let (mut c, served) = client(persona, Some(1)).await;
    c.send_raw(&smp::encode(flags::SYN, 0, 0, 1, &[])).await;
    c.send_raw(&data(0, 1, 1, "SELECT BIG")).await;
    assert_eq!(answer(&mut c).await.seq, 1);
    for seq in 2..5 {
        c.send_raw(&data(0, seq, 1, "SELECT 1")).await;
    }
    let end = served.await.unwrap().unwrap().end_reason;
    assert_eq!(end, EndReason::InputLimit);
}
