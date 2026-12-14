//! Hostile-input properties: arbitrary bytes and mutated replays of valid sessions never panic
//! the engine, never grow event payloads past the persona limit, and always end the connection
//! once the client goes away.

mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smb::{BasicHandler, EndReason, SmbEvent, SmbFilesystem, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Bytes any one event may carry (persona `limits.max_event_bytes`) plus generous room for the
/// structured fields around them.
const EVENT_SLACK: usize = 64 * 1024;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Feeds `input` to a fresh engine, closes the client's write side and checks the outcome.
fn feed(input: &[u8]) {
    let rt = runtime();
    rt.block_on(async {
        let persona = persona();
        let max_event = persona.limits.max_event_bytes as usize;
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let public: Arc<dyn SmbFilesystem> = public_fs();
        let finance: Arc<dyn SmbFilesystem> = finance_fs();
        let handler = BasicHandler::new(Arc::new(FakeAuth))
            .with_share("Public", public)
            .with_share("Finance", finance)
            .with_sink(Arc::new(move |_c, e| sink.lock().push(e)));
        let (client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(handler),
            Arc::new(TestEnv::default()),
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let drain = tokio::spawn(async move {
            let mut total = 0usize;
            let mut buf = vec![0u8; 1 << 16];
            while let Ok(n) = rd.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });
        // The server may close early; a failed write is an acceptable outcome.
        let _ = wr.write_all(input).await;
        let _ = wr.shutdown().await;
        drop(wr);
        let summary = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .unwrap_or_else(|_| panic!("engine did not terminate"))
            .unwrap_or_else(|e| panic!("engine panicked: {e}"))
            .unwrap_or_else(|e| panic!("engine error: {e}"));
        let _ = tokio::time::timeout(Duration::from_secs(5), drain).await;
        assert!(matches!(
            summary.end,
            EndReason::ClientClosed | EndReason::ServerClosed { .. }
        ));
        for e in events.lock().iter() {
            if let SmbEvent::Anomaly { raw, .. } = e {
                assert!(raw.len() <= max_event, "anomaly raw is bounded");
            }
            if let SmbEvent::FileWrite { data, .. } = e {
                assert!(data.len() <= max_event, "write capture is bounded");
            }
            let size = serde_json::to_vec(e).map(|v| v.len()).unwrap_or(0);
            assert!(size <= max_event * 4 + EVENT_SLACK, "event size {size}");
        }
    });
}

/// Records the bytes of a valid anonymous session that walks most commands.
async fn anonymous_script() -> Vec<u8> {
    let mut r = start();
    let c = &mut r.client;
    c.negotiate(&[0x0202, 0x0210, 0x0300, 0x0302, 0x0311]).await;
    c.anonymous().await;
    c.tree_connect("IPC$").await;
    let p = c.open("srvsvc", 0x0012_019F, 0).await;
    let fid = p.file_id();
    c.call(cmd::WRITE, &Client::write_body(fid, 0, &srvsvc_bind()))
        .await;
    c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    c.call(
        cmd::IOCTL,
        &Client::ioctl_body(fid, 0x0011_C017, &share_enum_request(1), 4280),
    )
    .await;
    c.close(fid).await;
    c.tree_connect("Public").await;
    let d = c.open("", 0x0010_0081, 1).await;
    let dfid = d.file_id();
    c.call(
        cmd::QUERY_DIRECTORY,
        &Client::query_directory_body(dfid, 37, 0, "*", 65536),
    )
    .await;
    c.call(cmd::QUERY_INFO, &Client::query_info_body(dfid, 2, 1, 1024))
        .await;
    c.call(cmd::QUERY_INFO, &Client::query_info_body(dfid, 3, 0, 4096))
        .await;
    c.close(dfid).await;
    c.compound(&[
        (
            cmd::CREATE,
            Client::create_body("Bienvenue.txt", 0x8000_0000, 1, 0, &[(b"MxAc", Vec::new())]),
            false,
        ),
        (cmd::READ, Client::read_body(ANY_FILE, 0, 4096), true),
        (
            cmd::QUERY_INFO,
            Client::query_info_body(ANY_FILE, 1, 18, 4096),
            true,
        ),
        (cmd::CLOSE, Client::close_body(ANY_FILE, 1), true),
    ])
    .await;
    c.call(cmd::ECHO, &Client::simple_body(4)).await;
    c.call(cmd::TREE_DISCONNECT, &Client::simple_body(4)).await;
    c.call(cmd::LOGOFF, &Client::simple_body(4)).await;
    std::mem::take(&mut c.sent)
}

/// Records the bytes of a valid signed 3.0.2 session that writes into the overlay.
async fn signed_script() -> Vec<u8> {
    let mut r = start();
    let c = &mut r.client;
    c.negotiate(&[0x0302]).await;
    c.login(HONEY_USER, HONEY_PASS, None).await;
    c.tree_connect("Public").await;
    let f = c
        .call(
            cmd::CREATE,
            &Client::create_body("Plans\\drop.bin", 0x0012_019F, 3, 0x40, &[]),
        )
        .await;
    let fid = f.file_id();
    c.call(cmd::WRITE, &Client::write_body(fid, 0, b"payload"))
        .await;
    c.call(cmd::READ, &Client::read_body(fid, 0, 64)).await;
    c.close(fid).await;
    std::mem::take(&mut c.sent)
}

/// Splits a recorded stream into transport frames (header included).
fn frames(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 4 <= stream.len() {
        let len =
            u32::from_be_bytes([0, stream[pos + 1], stream[pos + 2], stream[pos + 3]]) as usize;
        let end = (pos + 4 + len).min(stream.len());
        out.push(stream[pos..end].to_vec());
        pos = end;
    }
    out
}

fn scripts() -> &'static [Vec<Vec<u8>>; 2] {
    static SCRIPTS: OnceLock<[Vec<Vec<u8>>; 2]> = OnceLock::new();
    SCRIPTS.get_or_init(|| {
        let rt = runtime();
        rt.block_on(async {
            [
                frames(&anonymous_script().await),
                frames(&signed_script().await),
            ]
        })
    })
}

#[derive(Clone, Debug)]
enum Mutation {
    /// XOR one byte of one frame (payload bytes only, so framing stays valid).
    Flip { frame: usize, at: usize, mask: u8 },
    /// Overwrite four bytes with an extreme value (lengths, offsets, counts).
    Word { frame: usize, at: usize, value: u32 },
    /// Cut a frame's payload short while keeping the transport length consistent.
    Truncate { frame: usize, keep: usize },
    /// Duplicate a frame.
    Repeat { frame: usize },
    /// Drop a frame.
    Drop { frame: usize },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<usize>(), 1u8..=255).prop_map(|(frame, at, mask)| Mutation::Flip {
            frame,
            at,
            mask
        }),
        (
            any::<usize>(),
            any::<usize>(),
            prop_oneof![
                Just(0u32),
                Just(1),
                Just(0xFFFF),
                Just(0x7FFF_FFFF),
                Just(u32::MAX),
                any::<u32>()
            ]
        )
            .prop_map(|(frame, at, value)| Mutation::Word { frame, at, value }),
        (any::<usize>(), any::<usize>())
            .prop_map(|(frame, keep)| Mutation::Truncate { frame, keep }),
        any::<usize>().prop_map(|frame| Mutation::Repeat { frame }),
        any::<usize>().prop_map(|frame| Mutation::Drop { frame }),
    ]
}

fn apply(mut frames: Vec<Vec<u8>>, muts: &[Mutation]) -> Vec<u8> {
    for m in muts {
        if frames.is_empty() {
            break;
        }
        let n = frames.len();
        match *m {
            Mutation::Flip { frame, at, mask } => {
                let f = &mut frames[frame % n];
                if f.len() > 4 {
                    let i = 4 + at % (f.len() - 4);
                    f[i] ^= mask;
                }
            }
            Mutation::Word { frame, at, value } => {
                let f = &mut frames[frame % n];
                if f.len() >= 8 {
                    let i = 4 + at % (f.len() - 7);
                    f[i..i + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            Mutation::Truncate { frame, keep } => {
                let f = &mut frames[frame % n];
                if f.len() > 4 {
                    let k = keep % (f.len() - 4);
                    f.truncate(4 + k);
                    let l = (k as u32).to_be_bytes();
                    f[1..4].copy_from_slice(&l[1..]);
                }
            }
            Mutation::Repeat { frame } => {
                let f = frames[frame % n].clone();
                frames.insert(frame % n, f);
            }
            Mutation::Drop { frame } => {
                frames.remove(frame % n);
            }
        }
    }
    frames.concat()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(input in proptest::collection::vec(any::<u8>(), 0..4096)) {
        feed(&input);
    }

    #[test]
    fn arbitrary_smb2_frames_never_panic(
        payloads in proptest::collection::vec(
            (0u16..0x14, proptest::collection::vec(any::<u8>(), 0..512)),
            1..8,
        )
    ) {
        // Well-formed transport and SMB2 header, arbitrary command bodies, after a valid
        // negotiate and anonymous session from the recorded script.
        let script = &scripts()[0];
        let mut input: Vec<u8> = script.iter().take(3).flatten().copied().collect();
        // Session and tree ids as the engine assigned them in the recording (frame 3 is the
        // IPC$ tree connect, sent inside the session).
        let tc = &script[2];
        let session = &tc[4 + 40..4 + 48];
        let tree = u32::from_le_bytes([script[3][40], script[3][41], script[3][42], script[3][43]]);
        for (i, (command, body)) in payloads.iter().enumerate() {
            let mut m = vec![0xFE, b'S', b'M', b'B', 64, 0, 1, 0, 0, 0, 0, 0];
            m.extend_from_slice(&command.to_le_bytes());
            m.extend_from_slice(&64u16.to_le_bytes());
            m.extend_from_slice(&0u32.to_le_bytes());
            m.extend_from_slice(&0u32.to_le_bytes());
            m.extend_from_slice(&(10 + i as u64).to_le_bytes());
            m.extend_from_slice(&0xFEFFu32.to_le_bytes());
            m.extend_from_slice(&tree.to_le_bytes());
            m.extend_from_slice(session);
            m.extend_from_slice(&[0u8; 16]);
            m.extend_from_slice(body);
            let l = (m.len() as u32).to_be_bytes();
            input.extend_from_slice(&[0, l[1], l[2], l[3]]);
            input.extend_from_slice(&m);
        }
        feed(&input);
    }

    #[test]
    fn mutated_anonymous_session_never_panics(
        muts in proptest::collection::vec(mutation(), 1..6)
    ) {
        feed(&apply(scripts()[0].clone(), &muts));
    }

    #[test]
    fn mutated_signed_session_never_panics(
        muts in proptest::collection::vec(mutation(), 1..6)
    ) {
        feed(&apply(scripts()[1].clone(), &muts));
    }

    #[test]
    fn netbios_and_smb1_noise_never_panics(
        kind in prop_oneof![Just(0x81u8), Just(0x85), Just(0x00), any::<u8>()],
        body in proptest::collection::vec(any::<u8>(), 0..300),
        smb1 in any::<bool>(),
    ) {
        let mut payload = Vec::new();
        if smb1 {
            payload.extend_from_slice(&[0xFF, b'S', b'M', b'B']);
        }
        payload.extend_from_slice(&body);
        let l = (payload.len() as u32).to_be_bytes();
        let mut input = vec![kind, l[1], l[2], l[3]];
        input.extend_from_slice(&payload);
        feed(&input);
    }
}

#[test]
fn recorded_scripts_replay_cleanly() {
    // The unmutated scripts are valid sessions: replaying them yields no anomaly.
    for script in scripts() {
        let rt = runtime();
        rt.block_on(async {
            let mut r = start();
            r.client.send_raw(&script.concat()).await;
            let _ = r.client.io.shutdown().await;
            let mut out = Vec::new();
            let _ = r.client.io.read_to_end(&mut out).await;
            assert!(!out.is_empty());
            let summary = r
                .task
                .await
                .unwrap_or_else(|e| panic!("{e}"))
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(summary.anomalies, 0, "{:?}", r.events.lock());
            assert_eq!(summary.end, EndReason::ClientClosed);
            // The replay reaches the deep states the mutations start from.
            let ev = r.events.lock();
            assert!(ev.iter().any(|e| matches!(
                e,
                SmbEvent::RpcCall { .. } | SmbEvent::FileWrite { accepted: true, .. }
            )));
            assert!(ev.iter().any(|e| matches!(e, SmbEvent::FileClose { .. })));
        });
    }
}
