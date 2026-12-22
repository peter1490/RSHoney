//! Hostile-input properties: arbitrary bytes and mutated replays of valid sessions never panic
//! the engine, never grow event payloads past the persona limit, and always end the connection
//! once the client goes away.

mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::smb1::{self, Smb1};
use common::*;
use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smb::persona::{ContextRule, NoCommon};
use rsh_proto_smb::{
    BasicHandler, EndReason, SmbEvent, SmbFilesystem, SmbPersona, serve_connection,
};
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
    feed_with(persona(), input);
}

fn feed_with(persona: SmbPersona, input: &[u8]) {
    let rt = runtime();
    rt.block_on(async {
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

/// The illustrative persona with every file-server section of the captured one.
fn file_server_persona() -> SmbPersona {
    let captured: SmbPersona =
        serde_yaml_ng::from_str(include_str!("fixtures/captured-samba-4.22.11/persona.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
    let mut p = persona();
    p.files.byte_range_locks = captured.files.byte_range_locks;
    p.files.create = captured.files.create;
    p.files.query = captured.files.query;
    p.files.alternate_name = captured.files.alternate_name;
    p.files.notify = captured.files.notify;
    p.files.search = captured.files.search;
    p.files.set_info = captured.files.set_info;
    p.ioctl.files = captured.ioctl.files;
    p.ioctl.network_interface = captured.ioctl.network_interface;
    p.tree.bare_share_names = true;
    p.status.invalid_lock_range = captured.status.invalid_lock_range;
    p.status.empty_search_pattern = captured.status.empty_search_pattern;
    p.status.open_by_file_id = captured.status.open_by_file_id;
    p
}

/// One request on an open handle: arbitrary bytes, made to reach past the first checks.
#[derive(Clone, Debug)]
struct OnHandle {
    command: u16,
    handle: usize,
    code: u32,
    kind: (u8, u8),
    body: Vec<u8>,
}

fn on_handle() -> impl Strategy<Value = OnHandle> {
    let command = prop_oneof![
        Just(5u16),
        Just(6),
        Just(8),
        Just(9),
        Just(10),
        Just(11),
        Just(14),
        Just(15),
        Just(16),
        Just(17),
    ];
    let code = prop_oneof![
        Just(0x0009_00C0u32),
        Just(0x0009_00C4),
        Just(0x0009_40CF),
        Just(0x0009_80C8),
        Just(0x0014_0078),
        Just(0x0014_40F2),
        Just(0x0014_80F2),
        Just(0x0014_01FC),
    ];
    let kind = prop_oneof![(Just(1u8), 0u8..72), (1u8..5, any::<u8>())];
    let body = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..160),
        // Small numbers: lengths, offsets and counts that pass their checks.
        proptest::collection::vec(prop_oneof![3 => Just(0u8), 1 => 0u8..8], 0..160),
    ];
    (command, 0usize..3, code, kind, body).prop_map(|(command, handle, code, kind, body)| {
        OnHandle {
            command,
            handle,
            code,
            kind,
            body,
        }
    })
}

/// `request` as a body on one of `handles`, with the resume key of the first where a copy
/// wants one.
fn body_on(request: &OnHandle, handles: &[[u8; 16]]) -> Vec<u8> {
    let fid = handles[request.handle % handles.len()];
    let tail = &request.body;
    let mut b = vec![0u8; 0];
    let put = |b: &mut Vec<u8>, at: usize, v: &[u8]| {
        if b.len() < at + v.len() {
            b.resize(at + v.len(), 0);
        }
        b[at..at + v.len()].copy_from_slice(v);
    };
    b.extend_from_slice(tail);
    let structure: u16 = match request.command {
        5 => 57,
        6 => 24,
        8 => 49,
        9 => 49,
        10 => 48,
        11 => 57,
        14 => 33,
        15 => 32,
        16 => 41,
        _ => 33,
    };
    put(&mut b, 0, &structure.to_le_bytes());
    match request.command {
        5 => {
            // A short name of a few letters, wherever the rest points.
            put(&mut b, 44, &120u16.to_le_bytes());
            put(&mut b, 46, &6u16.to_le_bytes());
            put(&mut b, 56, &[b'a', 0, b'.', 0, b'b', 0]);
        }
        6 => put(&mut b, 8, &fid),
        8 => put(&mut b, 16, &fid),
        9 => {
            put(&mut b, 2, &112u16.to_le_bytes());
            let length = u32::try_from(b.len().saturating_sub(48)).unwrap_or(0);
            put(&mut b, 4, &length.to_le_bytes());
            put(&mut b, 16, &fid);
        }
        10 => put(&mut b, 8, &fid),
        11 => {
            put(&mut b, 4, &request.code.to_le_bytes());
            let all = [0xFF; 16];
            let target = if request.code == 0x0014_01FC {
                all
            } else {
                fid
            };
            put(&mut b, 8, &target);
            let input = u32::try_from(b.len().saturating_sub(56)).unwrap_or(0);
            put(&mut b, 24, &120u32.to_le_bytes());
            put(&mut b, 28, &input.to_le_bytes());
            put(&mut b, 44, &65_536u32.to_le_bytes());
            put(&mut b, 48, &1u32.to_le_bytes());
            if matches!(request.code, 0x0014_40F2 | 0x0014_80F2) && input >= 24 {
                put(&mut b, 56, &handles[0]);
                put(&mut b, 72, &0x0014_0078u32.to_le_bytes());
                put(&mut b, 76, &[0; 4]);
                put(&mut b, 80, &1u32.to_le_bytes());
            }
        }
        14 => {
            put(&mut b, 2, &[request.kind.1 % 40, request.kind.0 & 0x13]);
            put(&mut b, 8, &fid);
            let length = u16::try_from(b.len().saturating_sub(32)).unwrap_or(0);
            put(&mut b, 24, &96u16.to_le_bytes());
            put(&mut b, 26, &length.to_le_bytes());
            put(&mut b, 28, &4096u32.to_le_bytes());
        }
        15 => {
            put(&mut b, 4, &4096u32.to_le_bytes());
            put(&mut b, 8, &fid);
        }
        16 => {
            put(&mut b, 2, &[request.kind.0, request.kind.1]);
            put(&mut b, 24, &fid);
        }
        _ => {
            put(&mut b, 2, &[request.kind.0, request.kind.1]);
            let length = u32::try_from(b.len().saturating_sub(32)).unwrap_or(0);
            put(&mut b, 4, &length.to_le_bytes());
            put(&mut b, 8, &96u16.to_le_bytes());
            put(&mut b, 16, &fid);
        }
    }
    b
}

/// Sends `requests` on a session with a file, a second file and a directory open; the engine
/// must still answer an `ECHO` at the end.
fn feed_file_server(requests: &[OnHandle]) {
    runtime().block_on(async {
        let mut r = start_with(file_server_persona());
        let c = &mut r.client;
        c.negotiate(&[0x0202, 0x0210]).await;
        assert_eq!(c.login(HONEY_USER, HONEY_PASS, None).await.status(), 0);
        c.tree_connect("Public").await;
        let mut handles = Vec::new();
        for (name, disposition, options) in [("p.bin", 3, 0x40), ("q.bin", 3, 0x40), ("", 1, 1)] {
            let body = Client::create_body(name, 0x0012_019F, disposition, options, &[]);
            let answer = c.call(cmd::CREATE, &body).await;
            assert_eq!(answer.status(), 0, "{name:?} opens");
            handles.push(answer.file_id());
        }
        for request in requests {
            let body = body_on(request, &handles);
            let message = c.message(request.command, &body, false);
            c.send_frame(&message).await;
        }
        let echo = c.message(cmd::ECHO, &Client::simple_body(4), false);
        c.send_frame(&echo).await;
        loop {
            let Some((_, frame)) = c.recv_frame().await else {
                break;
            };
            if split_compound(&frame)
                .iter()
                .any(|a| a.command() == cmd::ECHO)
            {
                break;
            }
        }
        drop(r.client);
        tokio::time::timeout(Duration::from_secs(20), r.task)
            .await
            .unwrap_or_else(|_| panic!("engine did not terminate"))
            .unwrap_or_else(|e| panic!("engine panicked: {e}"))
            .unwrap_or_else(|e| panic!("engine error: {e}"));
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

/// Records the bytes of a valid SMB1 session that walks the file commands.
async fn smb1_script() -> Vec<u8> {
    let mut r = start_with(overlay_persona());
    let c = &mut r.client;
    let mut s = Smb1::new();
    s.negotiate(c).await;
    s.login(c, false).await;
    s.tree_connect(c, "Public").await;
    s.path(c, smb1::CREATE_DIRECTORY, &["\\d"]).await;
    let fid = s
        .create(c, "\\d\\a.bin", 0x001F_01FF, 3, 0x40)
        .await
        .unwrap_or_else(|e| panic!("create: {e:#x}"));
    // WRITE_ANDX of seven bytes, then READ_ANDX.
    let mut w = vec![0xFF, 0, 0, 0];
    w.extend_from_slice(&fid.to_le_bytes());
    // Offset, timeout, write mode, remaining and the high part of the length.
    w.extend_from_slice(&[0; 14]);
    for v in [7u16, 32 + 1 + 28 + 2] {
        w.extend_from_slice(&v.to_le_bytes());
    }
    w.extend_from_slice(&[0; 4]);
    s.call(c, 0x2F, &w, b"payload").await;
    let mut w = vec![0xFF, 0, 0, 0];
    w.extend_from_slice(&fid.to_le_bytes());
    w.extend_from_slice(&[0; 4]);
    w.extend_from_slice(&64u16.to_le_bytes());
    w.extend_from_slice(&[0; 12]);
    s.call(c, 0x2E, &w, &[]).await;
    // TRANS2_FIND_FIRST2.
    let mut params = Vec::new();
    for v in [0x16u16, 16, 6, 0x0104, 0, 0] {
        params.extend_from_slice(&v.to_le_bytes());
    }
    params.extend_from_slice(&utf16("\\d\\*\0"));
    let (w, b) = Smb1::trans2(1, &params, &[]);
    s.call(c, smb1::TRANSACTION2, &w, &b).await;
    // SET_FILE_INFORMATION and SET_PATH_INFORMATION, end of file.
    let mut params = fid.to_le_bytes().to_vec();
    params.extend_from_slice(&[0x04, 0x01, 0, 0]);
    let (w, b) = Smb1::trans2(8, &params, &3u64.to_le_bytes());
    s.call(c, smb1::TRANSACTION2, &w, &b).await;
    let mut params = vec![0x04, 0x01, 0, 0, 0, 0];
    params.extend_from_slice(&utf16("\\d\\a.bin\0"));
    let (w, b) = Smb1::trans2(6, &params, &1u64.to_le_bytes());
    s.call(c, smb1::TRANSACTION2, &w, &b).await;
    s.call(c, smb1::FLUSH, &fid.to_le_bytes(), &[]).await;
    // LOCKING_ANDX of one range.
    let mut w = vec![0xFF, 0, 0, 0];
    w.extend_from_slice(&fid.to_le_bytes());
    w.extend_from_slice(&[0; 8]);
    w.extend_from_slice(&1u16.to_le_bytes());
    s.call(c, smb1::LOCKING, &w, &[1, 0, 0, 0, 0, 0, 4, 0, 0, 0])
        .await;
    // NT_TRANSACT: the security descriptor.
    let mut params = fid.to_le_bytes().to_vec();
    params.extend_from_slice(&[0, 0, 7, 0, 0, 0]);
    let (w, b) = Smb1::nt_transact(6, &[], &params, &[], 4096);
    s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    s.close(c, fid).await;
    // A chain: open, read and close.
    let chain = [
        {
            let (w, b) = Smb1::create_parts("\\d\\a.bin", 0x0012_0089, 1, 0);
            (smb1::NT_CREATE, w, b)
        },
        (smb1::READ, Smb1::read_words(0xFFFF, 0, 64), Vec::new()),
        (smb1::CLOSE, Smb1::close_words(0xFFFF), Vec::new()),
    ];
    s.send_chain(c, &chain).await;
    // A transaction split over a secondary request.
    let mut params = vec![0x01, 0x01, 0, 0, 0, 0];
    params.extend_from_slice(&utf16("\\d\\a.bin\0"));
    let (w, b) = Smb1::trans2_first(5, (params.len(), 0), &params[..8], &[]);
    s.call(c, smb1::TRANSACTION2, &w, &b).await;
    let (w, b) = Smb1::trans2_more((params.len(), 0), (8, &params[8..]), (0, &[]));
    let m = s.follow_up(smb1::TRANSACTION2_SECONDARY, &w, &b);
    c.send_frame(&m).await;
    c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    s.path(c, smb1::RENAME, &["\\d\\a.bin", "\\d\\b.bin"]).await;
    s.call(
        c,
        smb1::QUERY_INFORMATION,
        &[],
        &Smb1::names(0, &["\\d\\b.bin"]),
    )
    .await;
    s.path(c, smb1::CHECK_DIRECTORY, &["\\d"]).await;
    s.path(c, smb1::DELETE, &["\\d\\*"]).await;
    s.path(c, smb1::DELETE_DIRECTORY, &["\\d"]).await;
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

fn scripts() -> &'static [Vec<Vec<u8>>; 3] {
    static SCRIPTS: OnceLock<[Vec<Vec<u8>>; 3]> = OnceLock::new();
    SCRIPTS.get_or_init(|| {
        let rt = runtime();
        rt.block_on(async {
            [
                frames(&anonymous_script().await),
                frames(&signed_script().await),
                frames(&smb1_script().await),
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
    fn requests_on_open_handles_never_panic(
        requests in proptest::collection::vec(on_handle(), 1..24)
    ) {
        feed_file_server(&requests);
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
    fn mutated_smb1_session_never_panics(
        muts in proptest::collection::vec(mutation(), 1..6)
    ) {
        feed_with(overlay_persona(), &apply(scripts()[2].clone(), &muts));
    }

    /// Compressed frames on a connection that negotiated every algorithm, chaining included.
    #[test]
    fn compressed_noise_never_panics(
        messages in proptest::collection::vec(
            (0u32..20_000, 0u16..6, 0u16..2, 0u32..40,
             proptest::collection::vec(any::<u8>(), 0..300)),
            1..5,
        ),
    ) {
        let mut persona = persona();
        persona.negotiate.contexts.push(ContextRule::Compression {
            algorithms: vec![1, 2, 3, 4],
            flags: 1,
            client_order: false,
            on_no_common: NoCommon::Zero,
        });
        let mut contexts = Client::std_contexts();
        contexts.push((3, vec![4, 0, 0, 0, 1, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0]));
        let body = Client::negotiate_body(&[0x0311], [0x11; 16], &contexts);
        let mut client = Client::new(tokio::io::duplex(64).0);
        let negotiate = client.message(cmd::NEGOTIATE, &body, false);
        let mut payloads = vec![negotiate];
        for (original, algorithm, flags, third, tail) in messages {
            let mut m = vec![0xFC, b'S', b'M', b'B'];
            m.extend(original.to_le_bytes());
            m.extend(algorithm.to_le_bytes());
            m.extend(flags.to_le_bytes());
            m.extend(third.to_le_bytes());
            m.extend(tail);
            payloads.push(m);
        }
        let mut input = Vec::new();
        for p in payloads {
            input.extend((p.len() as u32).to_be_bytes());
            input.extend(p);
        }
        feed_with(persona, &input);
    }

    /// Arbitrary SMB1 commands, chains and transaction pieces on a logged-on tree.
    #[test]
    fn arbitrary_smb1_commands_never_panic(
        messages in proptest::collection::vec(
            (
                prop_oneof![
                    Just(0x24u8), Just(0x25), Just(0x26), Just(0x2E), Just(0x2F), Just(0x32),
                    Just(0x33), Just(0x73), Just(0x74), Just(0x75), Just(0xA0), Just(0xA1),
                    Just(0xA2), any::<u8>(),
                ],
                prop_oneof![
                    Just(2u8), Just(4), Just(7), Just(8), Just(9), Just(10), Just(12), Just(14),
                    Just(18), Just(19), Just(24), any::<u8>(),
                ],
                proptest::collection::vec(
                    prop_oneof![
                        Just(0u8), Just(1), Just(32), Just(64), Just(0xFF), Just(0x2E),
                        Just(0xA2), any::<u8>(),
                    ],
                    0..160,
                ),
                // Which earlier message's `MID` it carries.
                0u16..3,
            ),
            1..10,
        ),
    ) {
        let script = &scripts()[2];
        // Negotiate, both session setup legs and the tree connect.
        let mut input: Vec<u8> = script.iter().take(4).flatten().copied().collect();
        let header = &script[4][4..36];
        for (command, words, rest, mid) in messages {
            let mut m = header.to_vec();
            m[4] = command;
            m[30..32].copy_from_slice(&mid.to_le_bytes());
            m.push(words);
            m.extend(rest);
            input.extend((m.len() as u32).to_be_bytes());
            input.extend(m);
        }
        feed_with(overlay_persona(), &input);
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
    for (i, script) in scripts().iter().enumerate() {
        let rt = runtime();
        rt.block_on(async {
            let mut r = if i == 2 {
                start_with(overlay_persona())
            } else {
                start()
            };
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
