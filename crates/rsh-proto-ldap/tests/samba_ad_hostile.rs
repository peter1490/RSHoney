//! Hostile input against the Samba AD persona, whose AD paths (netlogon pings, ambiguous
//! names, value aliases, angle-bracket bases, the AD controls) the invented personas do not
//! reach: the requests of the recordings, bent at random, neither panic nor grow the answer
//! beyond the persona's bounds, and every connection ends.

#![allow(dead_code)]

#[path = "parity/engine.rs"]
mod engine;
#[path = "samba_ad/fixture.rs"]
mod fixture;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use proptest::prelude::*;
use scenario::Step;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Recorded {
    fx: engine::Fixture,
    /// The CLDAP datagrams recorded.
    datagrams: Vec<Vec<u8>>,
    /// The requests of the recorded conversations, each encoded on its own.
    requests: Vec<Vec<u8>>,
}

fn recorded() -> &'static Recorded {
    static ONCE: OnceLock<Recorded> = OnceLock::new();
    ONCE.get_or_init(|| {
        let read =
            |n: &str| std::fs::read_to_string(fixture::fixture_dir().join(n)).expect("fixture");
        let cldap: BTreeMap<String, serde_json::Value> =
            serde_json::from_str(&read("cldap.json")).expect("probes");
        let datagrams = cldap
            .values()
            .filter_map(|v| hex::decode(v["request"].as_str()?).ok())
            .collect();
        let requests = scenario::parse_scenarios(&read("scenarios.yaml"))
            .expect("scenarios")
            .into_iter()
            .flat_map(|sc| sc.steps)
            .filter_map(|step| match step {
                Step::Send(r) => Some(scenario::encode_req(&r, &[])),
                _ => None,
            })
            .collect();
        Recorded {
            fx: fixture::load(),
            datagrams,
            requests,
        }
    })
}

/// `bytes` with some octets replaced and possibly cut short.
fn bent(
    mut bytes: Vec<u8>,
    changes: &[(prop::sample::Index, u8)],
    keep: Option<prop::sample::Index>,
) -> Vec<u8> {
    for (at, value) in changes {
        if !bytes.is_empty() {
            let i = at.index(bytes.len());
            bytes[i] = *value;
        }
    }
    if let Some(keep) = keep
        && !bytes.is_empty()
    {
        bytes.truncate(keep.index(bytes.len()));
    }
    bytes
}

fn changes() -> impl Strategy<Value = Vec<(prop::sample::Index, u8)>> {
    proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn bent_datagrams_are_answered_within_bounds(
        which in any::<prop::sample::Index>(),
        changes in changes(),
        keep in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let r = recorded();
        let datagram = bent(r.datagrams[which.index(r.datagrams.len())].clone(), &changes, keep);
        let directory: Arc<dyn rsh_proto_ldap::DirectoryStore> = r.fx.directory.clone();
        let mut responder =
            rsh_proto_ldap::CldapResponder::new(r.fx.persona.clone(), directory).expect("cldap");
        let most = r.fx.persona.cldap.as_ref().expect("cldap").max_response_bytes;
        let peer = "10.231.28.2:40000".parse().expect("address");
        let env = rsh_base::SystemEnv::new();
        for action in responder.handle_datagram(rsh_base::Env::now(&env), peer, &datagram) {
            if let rsh_proto_ldap::CldapAction::Reply { payload, .. } = action {
                prop_assert!(payload.len() <= most);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn bent_requests_end_their_connection(
        picks in proptest::collection::vec((any::<prop::sample::Index>(), changes()), 1..4),
        ldaps in any::<bool>(),
    ) {
        let r = recorded();
        // A bind as the recordings' account first, so that the bent searches get far.
        let bind = r
            .requests
            .iter()
            .find(|b| b.windows(10).any(|w| w == b"Welcome123"))
            .expect("a bind");
        let mut stream = bind.clone();
        for (which, changes) in &picks {
            let request = r.requests[which.index(r.requests.len())].clone();
            stream.extend(bent(request, changes, None));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let ended = runtime.block_on(async {
            let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
            let (handler, tls) = fixture::handler(&r.fx, env.clone());
            let (client, server) = tokio::io::duplex(1 << 16);
            let fx = r.fx.clone();
            let task = tokio::spawn(async move {
                engine::serve(Box::new(server), ldaps, &fx, handler, tls, env).await;
            });
            let io: scenario::BoxStream = if ldaps {
                tlsclient::handshake(Box::new(client), "nwt-dc01.northwind-trading.example")
                    .await
                    .expect("tls")
            } else {
                Box::new(client)
            };
            let (mut read, mut write) = tokio::io::split(io);
            let reader = tokio::spawn(async move {
                let mut sink = [0; 4096];
                let mut total = 0usize;
                while let Ok(n @ 1..) = read.read(&mut sink).await {
                    total += n;
                }
                total
            });
            // The server may close before everything is written.
            let _ = write.write_all(&stream).await;
            let _ = write.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(30), task).await;
            let answered = tokio::time::timeout(Duration::from_secs(5), reader).await;
            (ended.map(|r| r.is_ok()), answered.map(|r| r.unwrap_or(0)))
        });
        prop_assert_eq!(ended.0.ok(), Some(true), "the connection panicked or did not end");
        // The bind in front is always answered.
        prop_assert!(ended.1.is_ok_and(|n| n >= 14));
    }
}
