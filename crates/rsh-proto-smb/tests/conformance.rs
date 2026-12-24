//! Behaviour that independent clients (smbclient, smbtorture) found wrong or that no client
//! run reaches: pending pipe reads, compound and teardown rules, re-authentication, the SMB1
//! name commands and SMB1 signing.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::smb1::{self, Smb1, status};
use common::*;
use rsh_base::{BoxFuture, ConnInfo, TestEnv};
use rsh_proto_smb::persona::{ContextRule, NoCommon, Smb1Fallback, Smb1Legacy};
use rsh_proto_smb::{
    AnomalyKind, BasicHandler, CachingScope, FileMeta, FsError, LockRange, MemFs, OpenId,
    OpenIntent, SmbEvent, SmbFilesystem, SmbPath, SmbPersona, serve_connection,
};
use tokio::io::AsyncWriteExt;

const PENDING: u32 = 0x0000_0103;
const INVALID_PARAMETER: u32 = 0xC000_000D;
const NO_SUCH_FILE: u32 = 0xC000_000F;
const ACCESS_DENIED: u32 = 0xC000_0022;
const NAME_NOT_FOUND: u32 = 0xC000_0034;
const NAME_COLLISION: u32 = 0xC000_0035;
const PIPE_EMPTY: u32 = 0xC000_00D9;
const CANCELLED: u32 = 0xC000_0120;
const FILE_CLOSED: u32 = 0xC000_0128;

const PIPE_ACCESS: u32 = 0x0012_019F;
const ALL_ACCESS: u32 = 0x001F_01FF;
const DIRECTORY_FILE: u32 = 0x0000_0001;
const DELETE_ON_CLOSE: u32 = 0x0000_1000;
const OPEN_IF: u32 = 3;

fn events_of(r: &Running) -> Vec<SmbEvent> {
    r.events.lock().clone()
}

/// An anonymous session with `srvsvc` open and `wait_ms` for reads on the empty pipe.
async fn pipe(wait_ms: u64, max_pending: u32) -> (Running, [u8; 16]) {
    let mut persona = persona();
    persona.rpc.empty_read_wait_ms = wait_ms;
    persona.limits.max_pending_reads = max_pending;
    let mut r = start_with(persona);
    r.client.negotiate(&[0x0302]).await;
    r.client.anonymous().await;
    r.client.tree_connect("IPC$").await;
    let p = r.client.open("srvsvc", PIPE_ACCESS, 0).await;
    let fid = p.file_id();
    (r, fid)
}

/// The next `n` responses, whatever frames carry them.
async fn responses(c: &mut Client, n: usize) -> Vec<Resp> {
    let mut out = Vec::new();
    while out.len() < n {
        out.extend(c.recv().await);
    }
    out
}

#[tokio::test]
async fn pipe_read_pends_until_a_write_cancel_or_close() {
    let (mut r, fid) = pipe(30_000, 8).await;
    let c = &mut r.client;
    let interim = c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    assert_eq!(interim.status(), PENDING);
    assert_eq!(interim.flags() & 2, 2, "async");

    // A write produces the answer: both responses arrive, the read with the bind ack.
    let m = c.message(
        cmd::WRITE,
        &Client::write_body(fid, 0, &srvsvc_bind()),
        false,
    );
    c.send_frame(&m).await;
    let two = responses(c, 2).await;
    let read = two
        .iter()
        .find(|x| x.command() == cmd::READ)
        .unwrap_or_else(|| panic!("no read completion"));
    assert_eq!(read.status(), 0);
    assert_eq!(read.message_id(), interim.message_id());
    assert_eq!(read.read_data()[2], 12, "bind_ack");
    assert!(
        two.iter()
            .any(|x| x.command() == cmd::WRITE && x.status() == 0)
    );

    // Cancelled by its message id.
    let interim = c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    assert_eq!(interim.status(), PENDING);
    let next = c.message_id;
    c.message_id = interim.message_id();
    let m = c.message(cmd::CANCEL, &Client::simple_body(4), false);
    c.message_id = next;
    c.send_frame(&m).await;
    let done = c.recv().await.remove(0);
    assert_eq!(done.command(), cmd::READ);
    assert_eq!(done.status(), CANCELLED);

    // Closing the pipe completes what is pending.
    let interim = c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    let m = c.message(cmd::CLOSE, &Client::close_body(fid, 0), false);
    c.send_frame(&m).await;
    let two = responses(c, 2).await;
    let read = two
        .iter()
        .find(|x| x.command() == cmd::READ)
        .unwrap_or_else(|| panic!("no read completion"));
    assert_eq!(read.message_id(), interim.message_id());
    assert_eq!(read.status(), PIPE_EMPTY);
    assert!(
        two.iter()
            .any(|x| x.command() == cmd::CLOSE && x.status() == 0)
    );
}

#[tokio::test]
async fn pipe_read_expires_and_the_number_pending_is_bounded() {
    let (mut r, fid) = pipe(100, 1).await;
    let c = &mut r.client;
    let interim = c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    assert_eq!(interim.status(), PENDING);
    // The list is full: answered at once.
    let over = c.call(cmd::READ, &Client::read_body(fid, 0, 4280)).await;
    assert_eq!(over.status(), PIPE_EMPTY);
    let expired = tokio::time::timeout(Duration::from_secs(5), c.recv())
        .await
        .unwrap_or_else(|_| panic!("the pending read never expired"))
        .remove(0);
    assert_eq!(expired.message_id(), interim.message_id());
    assert_eq!(expired.status(), PIPE_EMPTY);
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::LimitReached,
            ..
        }
    )));
}

/// A signed 3.0.2 session on the writable share.
async fn signed() -> Running {
    let mut r = start();
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    r
}

#[tokio::test]
async fn re_authentication_stays_signed() {
    let mut r = signed().await;
    let c = &mut r.client;
    for _ in 0..2 {
        let one = c
            .call(cmd::SESSION_SETUP, &Client::session_setup_body(b"hello", 1))
            .await;
        assert_eq!(one.status(), 0xC000_0016);
        assert!(one.signed(), "the challenge of a signed session is signed");
        let token = format!("user:{HONEY_USER}:{HONEY_PASS}");
        let two = c
            .call(
                cmd::SESSION_SETUP,
                &Client::session_setup_body(token.as_bytes(), 1),
            )
            .await;
        assert_eq!(two.status(), 0);
        assert!(two.signed());
    }
    // The session and its tree connect are still the same.
    let d = c.open("", 0x0010_0081, DIRECTORY_FILE).await;
    assert_eq!(d.status(), 0);
}

#[tokio::test]
async fn compound_starting_related_is_refused() {
    let mut r = signed().await;
    let out = r
        .client
        .compound(&[
            (cmd::CLOSE, Client::close_body(ANY_FILE, 0), true),
            (cmd::CLOSE, Client::close_body(ANY_FILE, 0), true),
        ])
        .await;
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|x| x.status() == INVALID_PARAMETER));
}

#[tokio::test]
async fn zero_length_and_out_of_range_transfers() {
    let mut r = signed().await;
    let c = &mut r.client;
    let f = c
        .call(
            cmd::CREATE,
            &Client::create_body("empty.bin", ALL_ACCESS, OPEN_IF, 0x40, &[]),
        )
        .await;
    let fid = f.file_id();
    let w = c
        .call(cmd::WRITE, &Client::write_body(fid, 1 << 20, b""))
        .await;
    assert_eq!(w.status(), 0);
    let info = c
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 1, 5, 64))
        .await;
    assert_eq!(le64(&info.output(), 8), 0, "end of file is where it was");
    for body in [
        (cmd::READ, Client::read_body(fid, u64::MAX - 1, 16)),
        (cmd::WRITE, Client::write_body(fid, i64::MAX as u64, b"x")),
    ] {
        assert_eq!(c.call(body.0, &body.1).await.status(), INVALID_PARAMETER);
    }
}

#[tokio::test]
async fn delete_on_close_applies_at_logoff() {
    let mut r = signed().await;
    let c = &mut r.client;
    let f = c
        .call(
            cmd::CREATE,
            &Client::create_body("gone.txt", ALL_ACCESS, OPEN_IF, 0x40 | DELETE_ON_CLOSE, &[]),
        )
        .await;
    assert_eq!(f.status(), 0);
    assert_eq!(
        c.call(cmd::LOGOFF, &Client::simple_body(4)).await.status(),
        0
    );
    c.sign = None;
    c.session_id = 0;
    c.tree_id = 0;
    c.login(HONEY_USER, HONEY_PASS, None).await;
    c.tree_connect("Public").await;
    let again = c.open("gone.txt", ALL_ACCESS, 0x40).await;
    assert_eq!(again.status(), NAME_NOT_FOUND);
}

#[tokio::test]
async fn durable_request_combinations_and_fsctl_on_a_closed_handle() {
    let mut r = start_with(overlay_persona());
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    let c = &mut r.client;
    let both = [
        (b"DHnQ".as_slice(), vec![0u8; 16]),
        (b"DH2Q".as_slice(), vec![0u8; 32]),
    ];
    let f = c
        .call(
            cmd::CREATE,
            &Client::create_body("d.bin", ALL_ACCESS, OPEN_IF, 0x40, &both),
        )
        .await;
    assert_eq!(f.status(), INVALID_PARAMETER);
    // FSCTL_SET_SPARSE on a handle that was never opened.
    let x = c
        .call(
            cmd::IOCTL,
            &Client::ioctl_body([7; 16], 0x0009_00C4, &[], 64),
        )
        .await;
    assert_eq!(x.status(), FILE_CLOSED);
}

/// An SMB1 session on the writable share.
async fn legacy(signing: bool) -> (Running, Smb1) {
    let mut r = start_with(overlay_persona());
    let mut s = Smb1::new();
    s.negotiate(&mut r.client).await;
    s.login(&mut r.client, signing).await;
    s.tree_connect(&mut r.client, "Public").await;
    (r, s)
}

#[tokio::test]
async fn smb1_name_commands() {
    let (mut r, mut s) = legacy(false).await;
    let c = &mut r.client;
    assert_eq!(s.path(c, smb1::CREATE_DIRECTORY, &["\\d"]).await, 0);
    assert_eq!(
        s.path(c, smb1::CREATE_DIRECTORY, &["\\d"]).await,
        NAME_COLLISION
    );
    assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\d"]).await, 0);
    let fid = s
        .create(c, "\\d\\a.txt", ALL_ACCESS, OPEN_IF, 0x40)
        .await
        .unwrap_or_else(|e| panic!("create: {e:#x}"));
    assert_eq!(s.close(c, fid).await, 0);
    assert_eq!(
        s.path(c, smb1::RENAME, &["\\d\\a.txt", "\\d\\b.txt"]).await,
        0
    );
    let q = s
        .call(
            c,
            smb1::QUERY_INFORMATION,
            &[],
            &Smb1::names(0, &["\\d\\b.txt"]),
        )
        .await;
    assert_eq!(status(&q), 0);
    assert_eq!(q[32], 10, "word count");
    assert_eq!(le32(&q, 39), 0, "size");
    // A directory with a file in it stays; a pattern removes the file.
    assert_ne!(s.path(c, smb1::DELETE_DIRECTORY, &["\\d"]).await, 0);
    assert_eq!(s.path(c, smb1::DELETE, &["\\d\\*.log"]).await, NO_SUCH_FILE);
    assert_eq!(s.path(c, smb1::DELETE, &["\\d\\*.txt"]).await, 0);
    assert_eq!(s.path(c, smb1::DELETE_DIRECTORY, &["\\d"]).await, 0);
    assert_ne!(s.path(c, smb1::CHECK_DIRECTORY, &["\\d"]).await, 0);
    assert_ne!(s.path(c, smb1::DELETE, &["\\..\\..\\etc\\passwd"]).await, 0);
    let ev = events_of(&r);
    for operation in ["create_directory", "rename", "delete"] {
        assert!(
            ev.iter().any(|e| matches!(
                e,
                SmbEvent::FileModify { operation: o, accepted: true, .. } if o == operation
            )),
            "{operation}"
        );
    }
}

#[tokio::test]
async fn smb1_set_information() {
    let (mut r, mut s) = legacy(false).await;
    let c = &mut r.client;
    let fid = s
        .create(c, "\\s.bin", ALL_ACCESS, OPEN_IF, 0x40)
        .await
        .unwrap_or_else(|e| panic!("create: {e:#x}"));
    // SET_FILE_INFORMATION, SMB_SET_FILE_END_OF_FILE_INFO.
    let mut params = fid.to_le_bytes().to_vec();
    params.extend_from_slice(&0x0104u16.to_le_bytes());
    params.extend_from_slice(&[0, 0]);
    let (w, b) = Smb1::trans2(8, &params, &100u64.to_le_bytes());
    assert_eq!(status(&s.call(c, smb1::TRANSACTION2, &w, &b).await), 0);
    // SET_PATH_INFORMATION with the same level, by name.
    let mut params = 0x0104u16.to_le_bytes().to_vec();
    params.extend_from_slice(&[0; 4]);
    params.extend_from_slice(&utf16("\\s.bin\0"));
    let (w, b) = Smb1::trans2(6, &params, &7u64.to_le_bytes());
    assert_eq!(status(&s.call(c, smb1::TRANSACTION2, &w, &b).await), 0);
    let q = s
        .call(
            c,
            smb1::QUERY_INFORMATION,
            &[],
            &Smb1::names(0, &["\\s.bin"]),
        )
        .await;
    assert_eq!(le32(&q, 39), 7, "size");
    // Delete through the handle, applied at close.
    let mut params = fid.to_le_bytes().to_vec();
    params.extend_from_slice(&0x0102u16.to_le_bytes());
    params.extend_from_slice(&[0, 0]);
    let (w, b) = Smb1::trans2(8, &params, &[1]);
    assert_eq!(status(&s.call(c, smb1::TRANSACTION2, &w, &b).await), 0);
    assert_eq!(s.close(c, fid).await, 0);
    assert_eq!(
        status(
            &s.call(
                c,
                smb1::QUERY_INFORMATION,
                &[],
                &Smb1::names(0, &["\\s.bin"])
            )
            .await
        ),
        NAME_NOT_FOUND
    );
    // Every file of the process.
    let all = 0xFFFFu16.to_le_bytes();
    assert_eq!(status(&s.call(c, smb1::FLUSH, &all, &[]).await), 0);
}

#[tokio::test]
async fn smb1_signing_covers_every_message() {
    let (mut r, mut s) = legacy(true).await;
    let c = &mut r.client;
    // Signed both ways: `call` checks each response signature.
    assert_eq!(s.path(c, smb1::CREATE_DIRECTORY, &["\\signed"]).await, 0);
    assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\signed"]).await, 0);
    // A request with a wrong signature is refused and recorded, and does nothing.
    let mut m = s.message(
        smb1::DELETE_DIRECTORY,
        &[],
        &Smb1::names(0, &["\\signed"]),
        true,
    );
    m[14..22].copy_from_slice(&[1; 8]);
    c.send_frame(&m).await;
    let (_, refused) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!(status(&refused), ACCESS_DENIED);
    // The refused request still took its two numbers.
    s.seq = s.seq.map(|n| n + 2);
    assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\signed"]).await, 0);
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::BadSignature,
            ..
        }
    )));
}

/// The overlay persona with `change` applied to its SMB1 section.
fn smb1_persona(change: impl FnOnce(&mut Smb1Legacy)) -> SmbPersona {
    let mut p = overlay_persona();
    match &mut p.smb1.fallback {
        Smb1Fallback::Legacy(l) => change(l),
        _ => panic!("the overlay serves SMB1"),
    }
    p
}

const MORE_PROCESSING: u32 = 0xC000_0016;
const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const NOT_SUPPORTED_COMMAND: u32 = 0xC000_0002;
const BAD_FID: u32 = 0xC000_0008;
const OPEN: u32 = 1;
const READ_ACCESS: u32 = 0x0012_0089;
const GREETING: &[u8] = b"Bienvenue au magasin 012\r\n";

type Block = (u8, Vec<u8>, Vec<u8>);

fn block(command: u8, (words, bytes): (Vec<u8>, Vec<u8>)) -> Block {
    (command, words, bytes)
}

/// Opens the greeting file, reads it and closes it, the `FID` left to the server.
fn read_chain(name: &str) -> Vec<Block> {
    vec![
        block(
            smb1::NT_CREATE,
            Smb1::create_parts(name, READ_ACCESS, OPEN, 0),
        ),
        (smb1::READ, Smb1::read_words(0xFFFF, 0, 4096), Vec::new()),
        (smb1::CLOSE, Smb1::close_words(0xFFFF), Vec::new()),
    ]
}

/// The data of the `READ_ANDX` block at `at`.
fn read_data(r: &[u8], at: usize) -> &[u8] {
    assert_eq!(r[at], 12);
    let (len, offset) = (le16(r, at + 11), le16(r, at + 13));
    &r[usize::from(offset)..usize::from(offset) + usize::from(len)]
}

fn commands(r: &[u8]) -> Vec<u8> {
    smb1::blocks(r).iter().map(|b| b.0).collect()
}

/// Logs on with the session setup and tree connect in one message, as old clients do.
async fn chained_logon(r: &mut Running, signing: bool) -> Smb1 {
    let mut s = Smb1::new();
    let c = &mut r.client;
    s.negotiate(c).await;
    let tree = block(smb1::TREE_CONNECT, Smb1::tree_parts("Public"));
    let token = format!("user:{HONEY_USER}:{HONEY_PASS}");
    for (leg, token) in [b"hello".as_slice(), token.as_bytes()].iter().enumerate() {
        let setup = block(smb1::SESSION_SETUP, Smb1::setup_parts(token));
        let m = s.chain(&[setup, tree.clone()], signing);
        c.send_frame(&m).await;
        let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
        s.uid = le16(&rsp, 28);
        if leg == 0 {
            // The chain ends at the first command that does not succeed.
            assert_eq!(status(&rsp), MORE_PROCESSING);
            assert_eq!(commands(&rsp), [smb1::SESSION_SETUP]);
        } else {
            assert_eq!(status(&rsp), 0);
            assert_eq!(commands(&rsp), [smb1::SESSION_SETUP, smb1::TREE_CONNECT]);
            s.tid = le16(&rsp, 24);
            assert_ne!(s.tid, 0);
            if signing {
                // The whole chain is signed as the message that starts signing.
                let mut copy = rsp.clone();
                smb1::sign(&mut copy, 1);
                assert_eq!(copy[14..22], rsp[14..22], "activation signature");
                s.seq = Some(2);
            }
        }
    }
    s
}

#[tokio::test]
async fn smb1_andx_chains_run_in_order() {
    for signing in [false, true] {
        let mut r = start_with(overlay_persona());
        let mut s = chained_logon(&mut r, signing).await;
        let c = &mut r.client;
        let rsp = s.send_chain(c, &read_chain("\\Bienvenue.txt")).await;
        assert_eq!(status(&rsp), 0);
        let blocks = smb1::blocks(&rsp);
        assert_eq!(commands(&rsp), [smb1::NT_CREATE, smb1::READ, smb1::CLOSE]);
        assert_eq!(read_data(&rsp, blocks[1].1), GREETING);
        // The chained CLOSE closed the FID the chained open made.
        let fid = le16(&rsp, 38);
        assert_eq!(s.close(c, fid).await, BAD_FID);

        // An error ends the chain: nothing after it runs.
        let rsp = s.send_chain(c, &read_chain("\\absent.txt")).await;
        assert_eq!(status(&rsp), NAME_NOT_FOUND);
        assert_eq!(commands(&rsp), [smb1::NT_CREATE]);
    }
}

#[tokio::test]
async fn smb1_chains_are_bounded_and_go_forward_only() {
    let mut persona = overlay_persona();
    persona.limits.max_compound = 2;
    let mut r = start_with(persona);
    let mut s = chained_logon(&mut r, false).await;
    let c = &mut r.client;
    let rsp = s.send_chain(c, &read_chain("\\Bienvenue.txt")).await;
    assert_eq!(status(&rsp), INSUFFICIENT_RESOURCES);
    assert_eq!(commands(&rsp), [smb1::NT_CREATE, smb1::READ, smb1::CLOSE]);
    assert_eq!(rsp[smb1::blocks(&rsp)[2].1], 0, "the third did not run");

    // An offset that points at or before its own command would loop.
    for offset in [0u16, 32, 34, 9999] {
        let mut m = s.chain(&read_chain("\\Bienvenue.txt"), false);
        m[35..37].copy_from_slice(&offset.to_le_bytes());
        c.send_frame(&m).await;
        let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
        assert_eq!(status(&rsp), INVALID_PARAMETER, "offset {offset}");
    }
    let ev = events_of(&r);
    for kind in [AnomalyKind::LimitReached, AnomalyKind::MalformedRequest] {
        assert!(
            ev.iter()
                .any(|e| matches!(e, SmbEvent::Anomaly { kind: k, .. } if *k == kind)),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn smb1_chains_are_off_unless_the_persona_says_so() {
    let mut r = start_with(smb1_persona(|l| l.andx_chains = false));
    let mut s = Smb1::new();
    let c = &mut r.client;
    s.negotiate(c).await;
    s.login(c, false).await;
    s.tree_connect(c, "Public").await;
    let rsp = s.send_chain(c, &read_chain("\\Bienvenue.txt")).await;
    // Only the first command is served.
    assert_eq!(status(&rsp), 0);
    assert_eq!(commands(&rsp), [smb1::NT_CREATE]);
}

/// `TRANS2_QUERY_PATH_INFORMATION` (basic information) for `name`.
fn query_path(name: &str) -> Vec<u8> {
    let mut p = 0x0101u16.to_le_bytes().to_vec();
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(&utf16(name));
    p.extend_from_slice(&[0, 0]);
    p
}

#[tokio::test]
async fn smb1_split_transactions_are_reassembled() {
    for signing in [false, true] {
        let mut r = start_with(overlay_persona());
        let mut s = Smb1::new();
        let c = &mut r.client;
        s.negotiate(c).await;
        s.login(c, signing).await;
        s.tree_connect(c, "Public").await;
        let params = query_path("\\Bienvenue.txt");
        let totals = (params.len(), 0);
        let (w, b) = Smb1::trans2_first(5, totals, &params[..6], &[]);
        let mut m = s.message(smb1::TRANSACTION2, &w, &b, signing);
        let primary = s.seq;
        let mut next = primary.map(|n| {
            smb1::sign(&mut m, n);
            n + 2
        });
        let check = |rsp: &[u8]| {
            if let Some(n) = primary {
                let mut copy = rsp.to_vec();
                smb1::sign(&mut copy, n + 1);
                assert_eq!(copy[14..22], rsp[14..22], "response signature");
            }
        };
        c.send_frame(&m).await;
        let (_, interim) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
        check(&interim);
        assert_eq!((status(&interim), interim[32]), (0, 0), "interim");
        assert_eq!(interim.len(), 35);
        for (from, to) in [(6, 20), (20, params.len())] {
            let (w, b) = Smb1::trans2_more(totals, (from, &params[from..to]), (0, &[]));
            let mut m = s.follow_up(smb1::TRANSACTION2_SECONDARY, &w, &b);
            // Each secondary request takes two numbers, like any without a response.
            if let Some(n) = next {
                smb1::sign(&mut m, n);
                next = Some(n + 2);
            }
            c.send_frame(&m).await;
        }
        let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
        check(&rsp);
        assert_eq!((status(&rsp), rsp[4]), (0, smb1::TRANSACTION2));
        assert_eq!(le16(&rsp, 35), 40, "FILE_BASIC_INFORMATION");
        s.seq = next;
        // The connection goes on in step.
        assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\Plans"]).await, 0);
    }
}

#[tokio::test]
async fn smb1_a_split_pipe_call_reaches_the_rpc_service() {
    let mut r = start_with(overlay_persona());
    let mut s = Smb1::new();
    let c = &mut r.client;
    s.negotiate(c).await;
    s.login(c, true).await;
    s.tree_connect(c, "IPC$").await;
    let fid = s
        .create(c, "\\srvsvc", PIPE_ACCESS, OPEN, 0)
        .await
        .unwrap_or_else(|e| panic!("{e:#x}"));
    let bind = srvsvc_bind();
    let (w, b) = Smb1::transact_pipe(fid, bind.len(), &bind[..20]);
    let mut m = s.message(smb1::TRANSACTION, &w, &b, true);
    let n = s.seq.unwrap_or_else(|| panic!("signing"));
    smb1::sign(&mut m, n);
    c.send_frame(&m).await;
    let (_, interim) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!((status(&interim), interim[32]), (0, 0), "interim");
    let (w, b) = Smb1::transact_more(bind.len(), 20, &bind[20..]);
    let mut m = s.follow_up(smb1::TRANSACTION_SECONDARY, &w, &b);
    smb1::sign(&mut m, n + 2);
    c.send_frame(&m).await;
    let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!((status(&rsp), rsp[4]), (0, smb1::TRANSACTION));
    let mut copy = rsp.clone();
    smb1::sign(&mut copy, n + 1);
    assert_eq!(copy[14..22], rsp[14..22], "response signature");
    // The answer is the bind acknowledgement.
    let at = usize::from(le16(&rsp, 47));
    assert_eq!(rsp[at..at + 3], [5, 0, 12]);
}

#[tokio::test]
async fn smb1_secondary_requests_are_bounded_and_checked() {
    let mut r = start_with(smb1_persona(|l| {
        if let Some(f) = &mut l.files {
            f.max_transaction_bytes = 256;
        }
    }));
    let mut s = Smb1::new();
    let c = &mut r.client;
    s.negotiate(c).await;
    s.login(c, false).await;
    s.tree_connect(c, "Public").await;

    // A secondary request of no transaction; the answer carries the primary command.
    let (w, b) = Smb1::trans2_more((4, 0), (0, &[1, 2, 3, 4]), (0, &[]));
    let m = s.message(smb1::TRANSACTION2_SECONDARY, &w, &b, false);
    c.send_frame(&m).await;
    let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!(
        (status(&rsp), rsp[4]),
        (INVALID_PARAMETER, smb1::TRANSACTION2)
    );

    // More than the persona keeps.
    let (w, b) = Smb1::trans2_first(5, (200, 100), &[0; 8], &[]);
    let rsp = s.call(c, smb1::TRANSACTION2, &w, &b).await;
    assert_eq!(status(&rsp), INSUFFICIENT_RESOURCES);

    // A piece past the totals ends the transaction.
    let (w, b) = Smb1::trans2_first(5, (16, 0), &[0; 8], &[]);
    assert_eq!(status(&s.call(c, smb1::TRANSACTION2, &w, &b).await), 0);
    let (w, b) = Smb1::trans2_more((16, 0), (12, &[0; 8]), (0, &[]));
    let m = s.follow_up(smb1::TRANSACTION2_SECONDARY, &w, &b);
    c.send_frame(&m).await;
    let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!(
        (status(&rsp), rsp[4]),
        (INVALID_PARAMETER, smb1::TRANSACTION2)
    );

    // An NT_TRANSACT continued by TRANSACTION2_SECONDARY, as the MS17-010 exploits send it.
    let (mut w, b) = Smb1::nt_transact(2, &[0; 4], &[0; 4], &[], 0);
    // Announce more parameters than the request carries.
    w[3..7].copy_from_slice(&100u32.to_le_bytes());
    let rsp = s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    assert_eq!((status(&rsp), rsp[32]), (0, 0), "interim");
    let (w, b) = Smb1::trans2_more((100, 0), (4, &[0x41; 40]), (0, &[]));
    let m = s.follow_up(smb1::TRANSACTION2_SECONDARY, &w, &b);
    c.send_frame(&m).await;
    let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!(
        (status(&rsp), rsp[4]),
        (INVALID_PARAMETER, smb1::NT_TRANSACT)
    );
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly { detail, .. } if detail.contains("0x33 continues a transaction 0xa0")
    )));
}

#[tokio::test]
async fn smb1_split_transactions_are_refused_without_the_bound() {
    let mut r = start_with(smb1_persona(|l| {
        if let Some(f) = &mut l.files {
            f.max_transaction_bytes = 0;
        }
    }));
    let mut s = Smb1::new();
    let c = &mut r.client;
    s.negotiate(c).await;
    s.login(c, false).await;
    s.tree_connect(c, "Public").await;
    let (w, b) = Smb1::trans2_first(5, (16, 0), &[0; 8], &[]);
    let rsp = s.call(c, smb1::TRANSACTION2, &w, &b).await;
    assert_eq!(status(&rsp), NOT_SUPPORTED_COMMAND);
}

#[tokio::test]
async fn smb1_nt_transact_reads_security_descriptors() {
    let (mut r, mut s) = legacy(false).await;
    let c = &mut r.client;
    let fid = s
        .create(c, "\\Bienvenue.txt", READ_ACCESS, OPEN, 0)
        .await
        .unwrap_or_else(|e| panic!("{e:#x}"));
    let mut params = fid.to_le_bytes().to_vec();
    params.extend_from_slice(&[0, 0]);
    params.extend_from_slice(&7u32.to_le_bytes());
    let (w, b) = Smb1::nt_transact(6, &[], &params, &[], 4096);
    let rsp = s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    assert_eq!(status(&rsp), 0);
    let (needed, sd) = smb1::nt_blocks(&rsp);
    assert_eq!(needed, (sd.len() as u32).to_le_bytes());
    assert_eq!(sd.first(), Some(&1), "a self-relative descriptor");

    let (w, b) = Smb1::nt_transact(6, &[], &params, &[], 4);
    let rsp = s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    assert_eq!(status(&rsp), BUFFER_TOO_SMALL);
    let (again, empty) = smb1::nt_blocks(&rsp);
    assert_eq!((again, empty), (needed_of(sd.len()).as_slice(), &[][..]));

    // Setting one is refused and recorded.
    let (w, b) = Smb1::nt_transact(3, &[], &params, &[1; 20], 0);
    let rsp = s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    assert_eq!(status(&rsp), ACCESS_DENIED);
    // A function that is not served.
    let (w, b) = Smb1::nt_transact(4, &[], &[], &[], 0);
    let rsp = s.call(c, smb1::NT_TRANSACT, &w, &b).await;
    assert_eq!(status(&rsp), NOT_SUPPORTED_COMMAND);
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::FileModify { operation, accepted: false, .. } if operation == "set_security"
    )));
}

fn needed_of(n: usize) -> [u8; 4] {
    (n as u32).to_le_bytes()
}

#[tokio::test]
async fn smb1_byte_range_locks_are_answered() {
    let (mut r, mut s) = legacy(false).await;
    let c = &mut r.client;
    let fid = s
        .create(c, "\\Bienvenue.txt", READ_ACCESS, OPEN, 0)
        .await
        .unwrap_or_else(|e| panic!("{e:#x}"));
    let words = |fid: u16, kind: u8, unlocks: u16, locks: u16| {
        let mut w = vec![0xFF, 0, 0, 0];
        w.extend_from_slice(&fid.to_le_bytes());
        w.extend_from_slice(&[kind, 0, 0, 0, 0, 0]);
        w.extend_from_slice(&unlocks.to_le_bytes());
        w.extend_from_slice(&locks.to_le_bytes());
        w
    };
    let range = [1, 0, 0, 0, 0, 0, 4, 0, 0, 0];
    let rsp = s.call(c, smb1::LOCKING, &words(fid, 0, 0, 1), &range).await;
    assert_eq!((status(&rsp), rsp[32], rsp[33]), (0, 2, 0xFF));
    // Nothing is kept, and what was asked is reported: unlocks first, then locks.
    let two = [range, [1, 0, 8, 0, 0, 0, 2, 0, 0, 0]].concat();
    let rsp = s.call(c, smb1::LOCKING, &words(fid, 1, 1, 1), &two).await;
    assert_eq!(status(&rsp), 0);
    let wanted = |offset, length, flags| LockRange {
        offset,
        length,
        flags,
    };
    assert_eq!(
        lock_events(&r.events),
        [
            (1, vec![wanted(0, 4, 2)], 0),
            (2, vec![wanted(0, 4, 4), wanted(8, 2, 1)], 0),
        ]
    );
    // More ranges announced than sent.
    let rsp = s.call(c, smb1::LOCKING, &words(fid, 0, 0, 5), &range).await;
    assert_eq!(status(&rsp), INVALID_PARAMETER);
    let rsp = s
        .call(c, smb1::LOCKING, &words(fid ^ 0x55, 0, 0, 1), &range)
        .await;
    assert_eq!(status(&rsp), BAD_FID);
    // An oplock release has no answer: the next one belongs to the next request.
    let m = s.message(smb1::LOCKING, &words(fid, 2, 0, 0), &[], false);
    c.send_frame(&m).await;
    assert_eq!(s.close(c, fid).await, 0);
}

/// Records what the engine asks for on each open, and serves it from a [`MemFs`].
struct Handles {
    inner: MemFs,
    calls: parking_lot::Mutex<Vec<(&'static str, OpenId)>>,
    /// The next open does not find the file, as if another made it just afterwards.
    unseen: std::sync::atomic::AtomicBool,
    /// How long a read takes.
    delay: Duration,
}

impl Handles {
    fn new() -> Self {
        let inner = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
        inner
            .add_file("a.txt", b"hello".to_vec(), t(1_700_000_100))
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            inner,
            calls: Default::default(),
            unseen: Default::default(),
            delay: Duration::ZERO,
        }
    }

    fn note(&self, what: &'static str, open: OpenId) {
        self.calls.lock().push((what, open));
    }

    fn of(&self, open: OpenId) -> Vec<&'static str> {
        let calls = self.calls.lock();
        calls.iter().filter(|c| c.1 == open).map(|c| c.0).collect()
    }
}

impl SmbFilesystem for Handles {
    fn stat<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        self.inner.stat(path)
    }
    fn list<'a>(
        &'a self,
        path: &'a SmbPath,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<FileMeta>, FsError>> {
        self.inner.list(path, limit)
    }
    fn read<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        self.inner.read(path, offset, len)
    }
    fn writable(&self) -> bool {
        true
    }
    fn open_as<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        intent: OpenIntent,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        self.note("open", open);
        if self
            .unseen
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Box::pin(async { Err(FsError::NotFound) });
        }
        self.inner.open(path, intent)
    }
    fn create_as<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        directory: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        self.note("create", open);
        self.inner.create(path, directory, now)
    }
    fn read_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        self.note("read", open);
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.inner.read(path, offset, len).await
        })
    }
    fn write_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        offset: u64,
        data: &'a [u8],
        now: u64,
    ) -> BoxFuture<'a, Result<u32, FsError>> {
        self.note("write", open);
        self.inner.write(path, offset, data, now)
    }
    fn delete_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        self.note("delete", open);
        self.inner.delete_at(path, now)
    }
    fn close(&self, open: OpenId) {
        self.note("close", open);
    }
}

/// The open ids of the `FileOpen` events, in order.
fn opens_of(r: &Running) -> Vec<(String, u32, OpenId)> {
    events_of(r)
        .into_iter()
        .filter_map(|e| match e {
            SmbEvent::FileOpen {
                path, status, open, ..
            } => Some((path, status, open)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn every_open_has_an_identity_and_is_closed_once() {
    let fs = Arc::new(Handles::new());
    let mut r = start_with_share(persona(), fs.clone());
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    let c = &mut r.client;
    // Two opens of one path are two identities.
    let one = c.open("a.txt", ALL_ACCESS, 0x40).await.file_id();
    let two = c.open("a.txt", ALL_ACCESS, 0x40).await.file_id();
    c.call(cmd::WRITE, &Client::write_body(two, 0, b"HE")).await;
    c.call(cmd::READ, &Client::read_body(one, 0, 16)).await;
    // A create that fails, and one that makes a file deleted on close.
    let missing = c.open("nope.txt", ALL_ACCESS, 0x40).await;
    assert_eq!(missing.status(), NAME_NOT_FOUND);
    let made = c
        .call(
            cmd::CREATE,
            &Client::create_body("b.txt", ALL_ACCESS, OPEN_IF, 0x40 | DELETE_ON_CLOSE, &[]),
        )
        .await
        .file_id();
    c.close(one).await;
    c.close(made).await;
    // `two` is left open when the connection ends.
    let _ = r.client.io.shutdown().await;
    let _ = r.task.await;

    let opens = {
        let events = r.events.lock();
        events
            .iter()
            .filter_map(|e| match e {
                SmbEvent::FileOpen { open, .. } => Some(*open),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let [a, b, failed, created] = opens[..] else {
        panic!("{opens:?}");
    };
    assert_eq!(fs.of(a), ["open", "read", "close"]);
    assert_eq!(fs.of(b), ["open", "write", "close"]);
    assert_eq!(fs.of(failed), ["open", "close"]);
    assert_eq!(fs.of(created), ["open", "create", "delete", "close"]);
    assert!(events_of_task(&r.events).iter().any(|e| matches!(
        e,
        SmbEvent::FileWrite { open, .. } if *open == b
    )));
}

fn events_of_task(events: &Events) -> Vec<SmbEvent> {
    events.lock().clone()
}

/// `FILE_STREAM_INFORMATION` entries: (name, size).
fn stream_entries(mut b: &[u8]) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    while b.len() >= 24 {
        let next = le32(b, 0) as usize;
        let len = le32(b, 4) as usize;
        out.push((from_utf16(&b[24..24 + len]), le64(b, 8)));
        if next == 0 {
            break;
        }
        b = &b[next..];
    }
    out
}

#[tokio::test]
async fn alternate_data_streams_come_from_the_filesystem() {
    let fs = Arc::new(
        MemFs::new(t(1_700_000_000), 0x1000)
            .with_writes(1 << 20)
            .with_streams(),
    );
    fs.add_file("doc.txt", b"hello".to_vec(), t(1_700_000_100))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = start_with_share(persona(), fs.clone());
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    let c = &mut r.client;
    let s = c
        .call(
            cmd::CREATE,
            &Client::create_body("doc.txt:hidden:$DATA", ALL_ACCESS, OPEN_IF, 0x40, &[]),
        )
        .await;
    assert_eq!(s.status(), 0);
    let sid = s.file_id();
    c.call(cmd::WRITE, &Client::write_body(sid, 0, b"payload!"))
        .await;
    let back = c.call(cmd::READ, &Client::read_body(sid, 0, 64)).await;
    assert_eq!(back.read_data(), b"payload!");
    // The stream's own size, and the list from either handle.
    let std = c
        .call(cmd::QUERY_INFO, &Client::query_info_body(sid, 1, 5, 64))
        .await;
    assert_eq!(le64(&std.output(), 8), 8);
    let base = c.open("doc.txt", ALL_ACCESS, 0x40).await.file_id();
    for fid in [sid, base] {
        let q = c
            .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 1, 22, 4096))
            .await;
        assert_eq!(
            stream_entries(&q.output()),
            [("::$DATA".to_owned(), 5), (":hidden:$DATA".to_owned(), 8)]
        );
    }
    // Another stream type, and a stream opened as a directory.
    let other = c.open("doc.txt:x:$INDEX_ALLOCATION", ALL_ACCESS, 0).await;
    assert_eq!(other.status(), NAME_NOT_FOUND);
    let dir = c.open("doc.txt:hidden", ALL_ACCESS, DIRECTORY_FILE).await;
    assert_ne!(dir.status(), 0);
    // Deleting the stream leaves the file.
    c.close(sid).await;
    let doomed = c
        .open("doc.txt:hidden", ALL_ACCESS, 0x40 | DELETE_ON_CLOSE)
        .await
        .file_id();
    c.close(doomed).await;
    let gone = c.open("doc.txt:hidden", ALL_ACCESS, 0x40).await;
    assert_eq!(gone.status(), NAME_NOT_FOUND);
    assert_eq!(fs.content("doc.txt").as_deref(), Some(&b"hello"[..]));
    assert!(
        opens_of(&r)
            .iter()
            .any(|(p, status, _)| p == "\\doc.txt:hidden" && *status == 0)
    );
}

#[tokio::test]
async fn streams_are_refused_without_the_hook() {
    let mut r = signed().await;
    let x = r.client.open("Bienvenue.txt:evil", ALL_ACCESS, 0x40).await;
    assert_eq!(x.status(), NAME_NOT_FOUND);
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::SuspiciousPath,
            ..
        }
    )));
}

// ---- SMB 3.1.1 compression -------------------------------------------------------------------

const LZNT1: u16 = 1;
const PATTERN: u16 = 4;

/// The fixture persona offering compression.
fn compressing_persona() -> SmbPersona {
    let mut p = persona();
    p.negotiate.contexts.push(ContextRule::Compression {
        algorithms: vec![2, LZNT1, 3, PATTERN],
        flags: 1,
        client_order: false,
        on_no_common: NoCommon::Zero,
    });
    p
}

/// A negotiate request offering `ids`; returns the response's compression context data.
async fn negotiate_compression(c: &mut Client, flags: u32, ids: &[u16]) -> Option<Vec<u8>> {
    let mut d = (ids.len() as u16).to_le_bytes().to_vec();
    d.extend([0, 0]);
    d.extend(flags.to_le_bytes());
    ids.iter().for_each(|a| d.extend(a.to_le_bytes()));
    let mut contexts = Client::std_contexts();
    contexts.push((3, d));
    let body = Client::negotiate_body(&[0x0311], [0x11; 16], &contexts);
    let r = c.call(cmd::NEGOTIATE, &body).await;
    assert_eq!(r.status(), 0);
    c.dialect = 0x0311;
    let count = le16(r.body(), 6);
    let mut at = le32(r.body(), 60) as usize;
    for _ in 0..count {
        let (kind, len) = (le16(&r.raw, at), usize::from(le16(&r.raw, at + 2)));
        if kind == 3 {
            return Some(r.raw[at + 8..at + 8 + len].to_vec());
        }
        at = (at + 8 + len).next_multiple_of(8);
    }
    None
}

fn compression_header(original: usize) -> Vec<u8> {
    let mut m = vec![0xFC, b'S', b'M', b'B'];
    m.extend((original as u32).to_le_bytes());
    m
}

/// The whole message as one unchained LZNT1 payload, made by an independent compressor.
fn lznt1_message(plain: &[u8]) -> Vec<u8> {
    let mut m = compression_header(plain.len());
    m.extend(LZNT1.to_le_bytes());
    m.extend(0u16.to_le_bytes());
    m.extend(0u32.to_le_bytes());
    lznt1::compress(plain, &mut m);
    m
}

/// `head` verbatim followed by `repetitions` bytes of `byte` as a pattern.
fn pattern_message(head: &[u8], byte: u8, repetitions: u32) -> Vec<u8> {
    let mut m = compression_header(head.len() + repetitions as usize);
    let mut payload = |algorithm: u16, first: bool, data: &[u8]| {
        m.extend(algorithm.to_le_bytes());
        m.extend(u16::from(first).to_le_bytes());
        m.extend((data.len() as u32).to_le_bytes());
        m.extend_from_slice(data);
    };
    payload(0, true, head);
    let mut data = vec![byte, 0, 0, 0];
    data.extend(repetitions.to_le_bytes());
    payload(PATTERN, false, &data);
    m
}

fn writable_public() -> Arc<dyn SmbFilesystem> {
    Arc::new(MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20))
}

async fn one(c: &mut Client) -> Resp {
    c.recv().await.remove(0)
}

/// Opens `name` with a batch oplock and a version 2 durable handle of the `CreateGuid` `guid`.
async fn open_durable(c: &mut Client, name: &str, guid: u8) -> [u8; 16] {
    let mut context = vec![0u8; 16];
    context.extend([guid; 16]);
    let mut body = Client::create_body(name, ALL_ACCESS, OPEN_IF, 0, &[(b"DH2Q", context)]);
    body[3] = BATCH;
    let r = c.call(cmd::CREATE, &body).await;
    assert_eq!((r.status(), r.body()[2]), (0, BATCH), "{name}");
    r.file_id()
}

async fn open_if(c: &mut Client, name: &str) {
    let body = Client::create_body(name, ALL_ACCESS, OPEN_IF, 0, &[]);
    assert_eq!(c.call(cmd::CREATE, &body).await.status(), 0, "{name}");
}

/// The number and path of every successful `FileOpen`, and the number of every `FileClose`.
fn opened_and_closed(events: &Events) -> (Vec<(OpenId, String)>, Vec<OpenId>) {
    let mut opened = Vec::new();
    let mut closed = Vec::new();
    for e in events.lock().iter() {
        match e {
            SmbEvent::FileOpen {
                open,
                path,
                status: 0,
                ..
            } => opened.push((*open, path.clone())),
            SmbEvent::FileClose { open, .. } => closed.push(*open),
            _ => {}
        }
    }
    (opened, closed)
}

async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test]
async fn kept_durable_opens_keep_their_number_and_are_closed_in_the_end() {
    let mut p = not_waiting();
    let durable = p.files.durable.as_mut().expect("durable handles");
    durable.reconnect = true;
    durable.default_timeout_ms = 1500;
    durable.max_timeout_ms = 1500;
    let scope = Arc::new(CachingScope::new());
    let events = Events::default();
    let mut c = clients_on(writable_public(), p, Some(scope.clone()), 4, events.clone()).await;
    let mut last = c.pop().unwrap();
    let mut back = c.pop().unwrap();
    let mut other = c.pop().unwrap();
    let mut first = c.pop().unwrap();

    open_if(&mut other, "first.txt").await;
    let fid = open_durable(&mut first, "kept.txt", 7).await;
    let kept = opened_and_closed(&events).0[1].clone();
    drop(first);
    until("the open is kept", || scope.disconnected_opens() == 1).await;
    open_if(&mut other, "second.txt").await;

    let mut context = fid.to_vec();
    context.extend([7u8; 16]);
    context.extend([0u8; 4]);
    let body = Client::create_body("anything", ALL_ACCESS, OPEN_IF, 0, &[(b"DH2C", context)]);
    let r = back.call(cmd::CREATE, &body).await;
    assert_eq!(r.status(), 0);
    let (opened, closed) = opened_and_closed(&events);
    assert_eq!(opened.len(), 4, "{opened:?}");
    // The reconnect names the open it took up, not a new one.
    assert_eq!(opened[3], kept);
    let numbers: std::collections::HashSet<_> = opened[..3].iter().map(|o| o.0).collect();
    assert_eq!(numbers.len(), 3, "{opened:?}");
    assert!(closed.is_empty(), "{closed:?}");
    back.close(r.file_id()).await;
    assert_eq!(opened_and_closed(&events).1, [kept.0]);

    // Nobody comes back for this one: it is closed when its time is up, by itself.
    open_durable(&mut back, "lost.txt", 8).await;
    let lost = opened_and_closed(&events).0[4].0;
    drop(back);
    until("the lost open is closed", || {
        opened_and_closed(&events).1.contains(&lost)
    })
    .await;

    // Another open of its file ends this one at once.
    open_durable(&mut last, "disturbed.txt", 9).await;
    let disturbed = opened_and_closed(&events).0[5].0;
    drop(last);
    until("the open is kept", || scope.disconnected_opens() == 1).await;
    assert!(!opened_and_closed(&events).1.contains(&disturbed));
    open_if(&mut other, "disturbed.txt").await;
    assert!(opened_and_closed(&events).1.contains(&disturbed));
    assert_eq!(scope.disconnected_opens(), 0);
}

#[tokio::test]
async fn compressed_requests_are_read() {
    let mut r = start_with_share(compressing_persona(), writable_public());
    let got = negotiate_compression(&mut r.client, 1, &[PATTERN, LZNT1, 2, 5]).await;
    // Server order, what both named, chaining announced because the client offered it.
    assert_eq!(got.unwrap(), [3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, 0, 4, 0]);
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    // The server does not require signatures; this test sends none.
    r.client.sign = None;
    r.client.tree_connect("Public").await;
    let created = r
        .client
        .call(
            cmd::CREATE,
            &Client::create_body("z.bin", ALL_ACCESS, OPEN_IF, 0, &[]),
        )
        .await;
    assert_eq!(created.status(), 0);
    let fid = created.file_id();

    // WRITE whose data travels as a pattern.
    let mut head = r
        .client
        .message(cmd::WRITE, &Client::write_body(fid, 0, &[]), false);
    head[68..72].copy_from_slice(&5000u32.to_le_bytes());
    r.client
        .send_frame(&pattern_message(&head, b'z', 5000))
        .await;
    let w = one(&mut r.client).await;
    assert_eq!((w.status(), le32(w.body(), 4)), (0, 5000));

    // READ as a compressed message; the reply is not compressed.
    let read = r
        .client
        .message(cmd::READ, &Client::read_body(fid, 0, 6000), false);
    r.client.send_frame(&lznt1_message(&read)).await;
    let got = one(&mut r.client).await;
    assert_eq!(got.status(), 0);
    assert_eq!(got.read_data(), vec![b'z'; 5000]);

    assert!(
        !events_of(&r)
            .iter()
            .any(|e| matches!(e, SmbEvent::Anomaly { .. }))
    );
}

/// The connection is closed and the reason recorded.
async fn expect_refused(mut r: Running, message: &[u8], why: &str) {
    r.client.send_frame(message).await;
    assert!(r.client.recv_frame().await.is_none(), "{why}");
    let found = events_of(&r).iter().any(|e| {
        matches!(e, SmbEvent::Anomaly { kind: AnomalyKind::CompressedMessage, detail, .. }
            if detail.contains(why))
    });
    assert!(found, "{why}: {:?}", events_of(&r));
}

#[tokio::test]
async fn compressed_messages_are_refused() {
    let echo = |c: &mut Client| c.message(cmd::ECHO, &Client::simple_body(4), false);

    // A persona without the context.
    let mut r = start();
    negotiate_compression(&mut r.client, 1, &[LZNT1]).await;
    let m = echo(&mut r.client);
    expect_refused(r, &lznt1_message(&m), "not negotiated").await;

    // Nothing in common: the context answers NONE.
    let mut r = start_with(compressing_persona());
    let got = negotiate_compression(&mut r.client, 1, &[5]).await;
    assert_eq!(got.unwrap(), [1, 0, 0, 0, 1, 0, 0, 0, 0, 0]);
    let m = echo(&mut r.client);
    expect_refused(r, &lznt1_message(&m), "not negotiated").await;

    // Chaining was not offered, so it is neither announced nor accepted.
    let mut r = start_with(compressing_persona());
    let got = negotiate_compression(&mut r.client, 0, &[LZNT1, PATTERN]).await;
    assert_eq!(got.unwrap()[4..8], [0, 0, 0, 0]);
    let m = echo(&mut r.client);
    expect_refused(r, &pattern_message(&m, 0, 16), "algorithm not negotiated").await;

    // A pattern that would expand past the frame limit: judged from the header alone.
    let mut r = start_with(compressing_persona());
    negotiate_compression(&mut r.client, 1, &[LZNT1, PATTERN]).await;
    let m = echo(&mut r.client);
    let bomb = pattern_message(&m, 0, u32::MAX - 1000);
    expect_refused(r, &bomb, "over the limit").await;

    // Decompresses, but to something that is not SMB2.
    let mut r = start_with(compressing_persona());
    negotiate_compression(&mut r.client, 1, &[LZNT1]).await;
    expect_refused(r, &lznt1_message(b"not an smb message"), "not an SMB2").await;
}

#[tokio::test]
async fn compressed_then_encrypted_request() {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce, Tag};

    let mut r = start_with(compressing_persona());
    let body = {
        let mut d = vec![1, 0, 0, 0, 0, 0, 0, 0];
        d.extend(LZNT1.to_le_bytes());
        let mut contexts = Client::std_contexts();
        contexts.push((3, d));
        Client::negotiate_body(&[0x0311], [0x11; 16], &contexts)
    };
    // The connection's pre-authentication hash, for the keys of the session.
    let mut preauth = [0u8; 64];
    let negotiate = r.client.message(cmd::NEGOTIATE, &body, false);
    sha512_chain(&mut preauth, &negotiate);
    r.client.send_frame(&negotiate).await;
    let response = one(&mut r.client).await;
    sha512_chain(&mut preauth, &response.raw);
    r.client.dialect = 0x0311;
    // The hash of the session ends with the last session setup request.
    let mut chain = preauth;
    for token in [&b"hello"[..], b"user:honey:Winter2026!"] {
        let m = r.client.message(
            cmd::SESSION_SETUP,
            &Client::session_setup_body(token, 1),
            false,
        );
        sha512_chain(&mut chain, &m);
        r.client.send_frame(&m).await;
        let response = one(&mut r.client).await;
        if response.status() != 0 {
            sha512_chain(&mut chain, &response.raw);
            r.client.session_id = response.session_id();
        }
    }
    let key = kdf(&HONEY_KEY, b"SMBC2SCipherKey\0", &chain);

    let echo = r.client.message(cmd::ECHO, &Client::simple_body(4), false);
    let mut body = lznt1_message(&echo);
    let mut header = vec![0xFD, b'S', b'M', b'B'];
    header.extend([0u8; 16]);
    header.extend([9u8; 12]);
    header.extend([0u8; 4]);
    header.extend((body.len() as u32).to_le_bytes());
    header.extend([0, 0, 1, 0]);
    header.extend(r.client.session_id.to_le_bytes());
    let tag: Tag = Aes128Gcm::new(&key.into())
        .encrypt_inout_detached(
            &Nonce::from([9u8; 12]),
            &header[20..],
            body.as_mut_slice().into(),
        )
        .unwrap();
    header[4..20].copy_from_slice(&tag);
    header.extend(body);
    r.client.send_frame(&header).await;
    let (_, reply) = r.client.recv_frame().await.expect("an encrypted reply");
    assert_eq!(&reply[..4], b"\xfdSMB", "{:?}", events_of(&r));
}

// ---- oplocks and leases across the connections of one scope ----------------------------------

const BATCH: u8 = 0x09;
const LEVEL_II: u8 = 0x01;
const LEASE: u8 = 0xFF;
const OPLOCK_BREAK: u16 = 18;
const RWH: u32 = 7;
const RH: u32 = 3;

/// The overlay persona with nothing waiting for a break to be acknowledged.
fn not_waiting() -> SmbPersona {
    let mut p = overlay_persona();
    if let Some(op) = &mut p.files.oplocks {
        op.ack_timeout_ms = 0;
    }
    p
}

/// `n` connections to one server, each a different client, sharing `scope`.
async fn clients(scope: Option<Arc<CachingScope>>, n: u8) -> Vec<Client> {
    clients_with(not_waiting(), scope, n).await
}

async fn clients_with(persona: SmbPersona, scope: Option<Arc<CachingScope>>, n: u8) -> Vec<Client> {
    clients_on(writable_public(), persona, scope, n, Arc::default()).await
}

/// `clients_with` on a filesystem of the test's own, keeping the events of all connections.
async fn clients_on(
    fs: Arc<dyn SmbFilesystem>,
    persona: SmbPersona,
    scope: Option<Arc<CachingScope>>,
    n: u8,
    events: Events,
) -> Vec<Client> {
    let mut handler = BasicHandler::new(Arc::new(FakeAuth))
        .with_share("Public", fs)
        .with_sink(Arc::new(move |_c, e| events.lock().push(e)));
    if let Some(scope) = scope {
        handler = handler.with_caching_scope(scope);
    }
    let handler = Arc::new(handler);
    let env = Arc::new(TestEnv::default());
    let persona = Arc::new(persona);
    let mut out = Vec::new();
    for i in 0..n {
        let (a, b) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_connection(
            b,
            ConnInfo::for_test(),
            persona.clone(),
            handler.clone(),
            env.clone(),
        ));
        let mut c = Client::new(a);
        let body = Client::negotiate_body(&[0x0302], [i + 1; 16], &[]);
        assert_eq!(c.call(cmd::NEGOTIATE, &body).await.status(), 0);
        c.dialect = 0x0302;
        c.login(HONEY_USER, HONEY_PASS, None).await;
        c.tree_connect("Public").await;
        out.push(c);
    }
    out
}

async fn open_oplock(c: &mut Client, level: u8) -> (u8, [u8; 16]) {
    let mut body = Client::create_body("cached.txt", ALL_ACCESS, OPEN_IF, 0, &[]);
    body[3] = level;
    let r = c.call(cmd::CREATE, &body).await;
    assert_eq!(r.status(), 0);
    (r.body()[2], r.file_id())
}

/// Opens with a version 1 lease; returns the granted state and the handle.
async fn open_lease(c: &mut Client, key: u8) -> (u32, [u8; 16]) {
    let mut lease = vec![key; 16];
    lease.extend(RWH.to_le_bytes());
    lease.extend([0; 12]);
    let mut body = Client::create_body("cached.txt", ALL_ACCESS, OPEN_IF, 0, &[(b"RqLs", lease)]);
    body[3] = LEASE;
    let r = c.call(cmd::CREATE, &body).await;
    assert_eq!(r.status(), 0);
    // The response context: header, name, padding, then key and state.
    let at = le32(r.body(), 80) as usize;
    let data = at + usize::from(le16(&r.raw, at + 10));
    (le32(&r.raw, data + 16), r.file_id())
}

async fn notification(c: &mut Client) -> Resp {
    let n = c.recv().await.remove(0);
    assert_eq!((n.command(), n.message_id()), (OPLOCK_BREAK, u64::MAX));
    n
}

/// Nothing waits to be read: an ECHO's answer is the next thing on the wire.
async fn no_notification(c: &mut Client) {
    let r = c.call(cmd::ECHO, &Client::simple_body(4)).await;
    assert_eq!(r.status(), 0);
}

#[tokio::test]
async fn oplocks_break_across_the_connections_of_a_scope() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients(Some(scope.clone()), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    assert_eq!(scope.connections(), 2);

    let (level, fa) = open_oplock(&mut a, BATCH).await;
    assert_eq!(level, BATCH);
    let (level, fb) = open_oplock(&mut b, BATCH).await;
    assert_eq!(level, LEVEL_II);
    let n = notification(&mut a).await;
    assert_eq!((n.body()[0], n.body()[2]), (24, LEVEL_II));
    let mut ack = vec![24, 0, LEVEL_II, 0, 0, 0, 0, 0];
    ack.extend(fa);
    assert_eq!(a.call(OPLOCK_BREAK, &ack).await.status(), 0);

    // A write ends the read caching of both, the writer's own included, without
    // acknowledgement.
    let mut w = b.message(cmd::WRITE, &Client::write_body(fb, 0, b"changed"), false);
    b.sign_message(&mut w);
    b.send_frame(&w).await;
    assert_eq!(notification(&mut b).await.body()[2], 0);
    let w = one(&mut b).await;
    assert_eq!((w.command(), w.status()), (cmd::WRITE, 0));
    assert_eq!(notification(&mut a).await.body()[2], 0);
    no_notification(&mut a).await;

    // A connection that ends takes its opens with it.
    drop(a);
    tokio::time::timeout(Duration::from_secs(5), async {
        while scope.connections() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connection leaves the scope");
    b.close(fb).await;
    assert_eq!(open_oplock(&mut b, BATCH).await.0, BATCH);
}

#[tokio::test]
async fn leases_break_across_the_connections_of_a_scope() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients(Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();

    assert_eq!(open_lease(&mut a, 0x31).await.0, RWH);
    // The same key from another client is another lease.
    let (state, fb) = open_lease(&mut b, 0x31).await;
    assert_eq!(state, RH);
    let n = notification(&mut a).await;
    let body = n.body();
    assert_eq!(le16(body, 0), 44);
    assert_eq!(body[8..24], [0x31; 16]);
    assert_eq!((le32(body, 24), le32(body, 28)), (RWH, RH));
    let mut ack = vec![36, 0, 0, 0, 0, 0, 0, 0];
    ack.extend([0x31; 16]);
    ack.extend(RH.to_le_bytes());
    ack.extend([0; 8]);
    assert_eq!(a.call(OPLOCK_BREAK, &ack).await.status(), 0);
    b.close(fb).await;
}

#[tokio::test]
async fn connections_without_a_scope_do_not_see_each_other() {
    let mut c = clients(None, 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    assert_eq!(open_oplock(&mut a, BATCH).await.0, BATCH);
    assert_eq!(open_oplock(&mut b, BATCH).await.0, BATCH);
    no_notification(&mut a).await;
}

/// Many large answers to one compound: what fits the transport's 24-bit length is sent, the
/// rest is refused, and the frame stays well formed.
#[tokio::test]
async fn a_compound_answer_fits_one_frame() {
    let fs = MemFs::new(t(1), 0x1000);
    fs.add_file("big.bin", vec![0x41; 8 << 20], t(1))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = start_with_share(persona(), Arc::new(fs));
    let c = &mut r.client;
    c.negotiate(&[0x0302]).await;
    c.anonymous().await;
    c.tree_connect("Public").await;
    let fid = c.open("big.bin", 0x0012_0089, 0).await.file_id();
    let reads: Vec<_> = (0..5)
        .map(|_| (8u16, Client::read_body(fid, 0, 8 << 20), false))
        .collect();
    let answers = c.compound(&reads).await;
    let statuses: Vec<u32> = answers.iter().map(Resp::status).collect();
    assert_eq!(
        statuses,
        [
            0,
            INSUFFICIENT_RESOURCES,
            INSUFFICIENT_RESOURCES,
            INSUFFICIENT_RESOURCES,
            INSUFFICIENT_RESOURCES
        ]
    );
    assert_eq!(answers[0].read_data().len(), 8 << 20);
    // The second read did not fit; the three after it were not run at all.
    let reads = events_of(&r)
        .iter()
        .filter(|e| matches!(e, SmbEvent::FileRead { .. }))
        .count();
    assert_eq!(reads, 2);
    let c = &mut r.client;
    // The connection goes on.
    assert_eq!(c.call(13, &Client::simple_body(4)).await.status(), 0);
}

/// A client that asks and never reads does not hold its connection past the idle limit.
#[tokio::test]
async fn a_client_that_never_reads_is_dropped() {
    let fs = MemFs::new(t(1), 0x1000);
    fs.add_file("big.bin", vec![0x41; 8 << 20], t(1))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut p = persona();
    p.limits.idle_timeout_secs = 1;
    let mut r = start_with_share(p, Arc::new(fs));
    let c = &mut r.client;
    c.negotiate(&[0x0302]).await;
    c.anonymous().await;
    c.tree_connect("Public").await;
    let fid = c.open("big.bin", 0x0012_0089, 0).await.file_id();
    let m = c.message(8, &Client::read_body(fid, 0, 8 << 20), false);
    c.send_frame(&m).await;
    let limit = Duration::from_secs(20);
    let ended = tokio::time::timeout(limit, r.task).await;
    let summary = ended
        .unwrap_or_else(|_| panic!("still open"))
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(summary.end, rsh_proto_smb::EndReason::IdleTimeout);
}

#[tokio::test]
async fn a_directory_with_entries_cannot_be_marked_for_deletion() {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
    fs.add_dir("full", t(1)).unwrap();
    fs.add_file("full\\a", b"x".to_vec(), t(1)).unwrap();
    fs.add_dir("empty", t(1)).unwrap();
    let p = overlay_persona();
    let refused = p.status.directory_not_empty;
    let mut r = start_with_share(p, Arc::new(fs));
    let c = &mut r.client;
    assert_eq!(c.negotiate(&[0x0302]).await.status(), 0);
    c.login(HONEY_USER, HONEY_PASS, None).await;
    assert_eq!(c.tree_connect("Public").await.status(), 0);
    for (name, status) in [("full", refused), ("empty", 0)] {
        let o = c.open(name, 0x0001_0080, 1).await;
        assert_eq!(o.status(), 0, "{name}");
        let mut b = 33u16.to_le_bytes().to_vec();
        b.extend_from_slice(&[1, 13, 1, 0, 0, 0, 0x60, 0, 0, 0, 0, 0, 0, 0]);
        b.extend_from_slice(&o.file_id());
        b.push(1);
        assert_eq!(c.call(17, &b).await.status(), status, "{name}");
        c.close(o.file_id()).await;
    }
    assert_ne!(c.open("empty", 0x80, 1).await.status(), 0);
    assert_eq!(c.open("full\\a", 0x80, 0).await.status(), 0);
}

#[tokio::test]
async fn delete_on_close_applies_when_the_connection_is_lost() {
    let fs = Arc::new(MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20));
    fs.add_file("a", b"x".to_vec(), t(1)).unwrap();
    let mut r = start_with_share(overlay_persona(), fs.clone());
    let c = &mut r.client;
    assert_eq!(c.negotiate(&[0x0302]).await.status(), 0);
    c.login(HONEY_USER, HONEY_PASS, None).await;
    assert_eq!(c.tree_connect("Public").await.status(), 0);
    assert_eq!(c.open("a", 0x0001_0080, 0x1000).await.status(), 0);
    let path = SmbPath::from_components(vec!["a".to_owned()]);
    assert!(fs.stat(&path).await.is_ok());
    drop(r.client);
    r.task.await.unwrap().unwrap();
    assert!(fs.stat(&path).await.is_err());
}

/// MS-CIFS 3.3.5.2.3 and 3.3.5.52: `NT_CANCEL` is not answered and takes one sequence number,
/// not two. Counted otherwise, the next request would fail its signature check.
#[tokio::test]
async fn smb1_a_request_without_an_answer_takes_one_signing_number() {
    let (mut r, mut s) = legacy(true).await;
    let c = &mut r.client;
    let seq = s.seq.expect("signing");
    let mut cancel = s.message(0xA4, &[], &[], true);
    smb1::sign(&mut cancel, seq);
    c.send_frame(&cancel).await;
    s.seq = Some(seq + 1);
    // `call` checks the response signature, so the numbers agree in both directions.
    assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\"]).await, 0);
    assert_eq!(s.path(c, smb1::CHECK_DIRECTORY, &["\\"]).await, 0);
    assert!(events_of(&r).iter().all(|e| !matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::BadSignature,
            ..
        }
    )));
}

/// An offset that goes back to an earlier command that parses: only the direction rule can
/// stop it, every other check passes and the chain would go round.
#[tokio::test]
async fn smb1_a_chain_never_goes_back_to_an_earlier_command() {
    let mut r = start_with(overlay_persona());
    let mut s = chained_logon(&mut r, false).await;
    let c = &mut r.client;
    let mut m = s.chain(
        &[
            block(
                smb1::NT_CREATE,
                Smb1::create_parts("\\Bienvenue.txt", READ_ACCESS, OPEN, 0),
            ),
            (smb1::READ, Smb1::read_words(0xFFFF, 0, 8), Vec::new()),
            (smb1::READ, Smb1::read_words(0xFFFF, 0, 8), Vec::new()),
        ],
        false,
    );
    let second = u16::from_le_bytes([m[35], m[36]]);
    let third = usize::from(u16::from_le_bytes([
        m[usize::from(second) + 3],
        m[usize::from(second) + 4],
    ]));
    assert!(third > usize::from(second));
    // The last command names the second one again.
    m[third + 1] = smb1::READ;
    m[third + 3..third + 5].copy_from_slice(&second.to_le_bytes());
    c.send_frame(&m).await;
    let (_, rsp) = c.recv_frame().await.unwrap_or_else(|| panic!("closed"));
    assert_eq!(status(&rsp), INVALID_PARAMETER);
    // Three commands ran once each; the fourth block is the error that ends the chain.
    assert_eq!(
        commands(&rsp),
        [smb1::NT_CREATE, smb1::READ, smb1::READ, smb1::READ]
    );
    assert_eq!(rsp[smb1::blocks(&rsp)[3].1], 0);
}

/// `AndXOffset` has 16 bits, so a chain whose answer would pass 64 KiB ends in an error
/// instead of carrying offsets that point nowhere.
#[tokio::test]
async fn smb1_a_chain_answer_stays_within_its_offsets() {
    let fs = MemFs::new(t(1), 0x1000);
    fs.add_file("big.bin", vec![0x42; 100 << 10], t(1))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = start_with_share(overlay_persona(), Arc::new(fs));
    let mut s = chained_logon(&mut r, false).await;
    let c = &mut r.client;
    let mut chain = vec![block(
        smb1::NT_CREATE,
        Smb1::create_parts("\\big.bin", READ_ACCESS, OPEN, 0),
    )];
    for _ in 0..8 {
        chain.push((smb1::READ, Smb1::read_words(0xFFFF, 0, 0xFFFF), Vec::new()));
    }
    let rsp = s.send_chain(c, &chain).await;
    assert_eq!(status(&rsp), INSUFFICIENT_RESOURCES);
    assert!(rsp.len() <= usize::from(u16::MAX), "{}", rsp.len());
    // Walking the blocks checks that every offset goes forward and lands inside.
    let blocks = smb1::blocks(&rsp);
    let (last, reads) = blocks[1..].split_last().unwrap_or_else(|| panic!("blocks"));
    assert!(!reads.is_empty() && reads.len() < 8);
    for (_, at) in reads {
        assert!(!read_data(&rsp, *at).is_empty());
        assert!(read_data(&rsp, *at).iter().all(|b| *b == 0x42));
    }
    assert_eq!(rsp[last.1], 0, "the error block has no words");
}

// ---- share modes, and `CREATE`s that wait for a break to be acknowledged ----------------------

const SHARING_VIOLATION: u32 = 0xC000_0043;
const INVALID_OPLOCK_PROTOCOL: u32 = 0xC000_00E3;
const REQUEST_NOT_ACCEPTED: u32 = 0xC000_00D0;
const FLAG_ASYNC: u32 = 0x2;
const SHARE_ALL: u32 = 7;

/// A `CREATE` of `cached.txt` asking for oplock `level` and sharing `share`.
fn create_shared(level: u8, access: u32, share: u32) -> Vec<u8> {
    let mut body = Client::create_body("cached.txt", access, OPEN_IF, 0, &[]);
    body[3] = level;
    body[32..36].copy_from_slice(&share.to_le_bytes());
    body
}

/// Sends a signed request without waiting for its answer.
async fn send(c: &mut Client, command: u16, body: &[u8]) -> u64 {
    let mut m = c.message(command, body, false);
    let id = le64(&m, 24);
    c.sign_message(&mut m);
    c.send_frame(&m).await;
    id
}

/// The interim answer of a `CREATE` that waits; returns its `AsyncId`.
async fn pending(c: &mut Client, message_id: u64) -> u64 {
    let r = one(c).await;
    assert_eq!(
        (
            r.command(),
            r.status(),
            r.message_id(),
            r.flags() & FLAG_ASYNC
        ),
        (cmd::CREATE, PENDING, message_id, FLAG_ASYNC)
    );
    le64(&r.raw, 32)
}

async fn finished(c: &mut Client, message_id: u64, async_id: u64) -> Resp {
    let r = one(c).await;
    assert_eq!(
        (r.command(), r.message_id(), le64(&r.raw, 32)),
        (cmd::CREATE, message_id, async_id)
    );
    r
}

fn oplock_ack(level: u8, id: [u8; 16]) -> Vec<u8> {
    let mut ack = vec![24, 0, level, 0, 0, 0, 0, 0];
    ack.extend(id);
    ack
}

/// Nothing arrives for a while.
async fn silent(c: &mut Client) {
    let r = tokio::time::timeout(Duration::from_millis(150), c.recv_frame()).await;
    assert!(r.is_err(), "unexpected {r:?}");
}

#[tokio::test]
async fn a_create_waits_for_the_oplock_break_acknowledgement() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let (level, fa) = open_oplock(&mut a, BATCH).await;
    assert_eq!(level, BATCH);

    let id = send(
        &mut b,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    let async_id = pending(&mut b, id).await;
    assert_eq!(notification(&mut a).await.body()[2], LEVEL_II);
    silent(&mut b).await;
    assert_eq!(
        a.call(OPLOCK_BREAK, &oplock_ack(LEVEL_II, fa))
            .await
            .status(),
        0
    );
    let r = finished(&mut b, id, async_id).await;
    assert_eq!((r.status(), r.body()[2]), (0, LEVEL_II));
    let fb = r.file_id();
    b.close(fb).await;
}

#[tokio::test]
async fn a_waiting_create_is_shared_access_checked_again() {
    for close in [true, false] {
        let scope = Arc::new(CachingScope::new());
        let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
        let mut b = c.pop().unwrap();
        let mut a = c.pop().unwrap();
        // A shares nothing, but holds a batch oplock: it is told first and may close.
        let r = a
            .call(cmd::CREATE, &create_shared(BATCH, ALL_ACCESS, 0))
            .await;
        assert_eq!((r.status(), r.body()[2]), (0, BATCH));
        let fa = r.file_id();

        let id = send(
            &mut b,
            cmd::CREATE,
            &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
        )
        .await;
        let async_id = pending(&mut b, id).await;
        assert_eq!(notification(&mut a).await.body()[2], LEVEL_II);
        if close {
            a.close(fa).await;
            let r = finished(&mut b, id, async_id).await;
            assert_eq!((r.status(), r.body()[2]), (0, BATCH));
        } else {
            let ack = oplock_ack(LEVEL_II, fa);
            assert_eq!(a.call(OPLOCK_BREAK, &ack).await.status(), 0);
            let r = finished(&mut b, id, async_id).await;
            assert_eq!(r.status(), SHARING_VIOLATION);
        }
    }
}

#[tokio::test]
async fn a_break_that_is_not_acknowledged_takes_effect() {
    let mut persona = overlay_persona();
    persona.files.oplocks.as_mut().unwrap().ack_timeout_ms = 300;
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(persona, Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let (_, fa) = open_oplock(&mut a, BATCH).await;
    let id = send(
        &mut b,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    let async_id = pending(&mut b, id).await;
    notification(&mut a).await;
    let r = finished(&mut b, id, async_id).await;
    assert_eq!((r.status(), r.body()[2]), (0, LEVEL_II));
    // Too late: nothing is breaking any more.
    let ack = oplock_ack(LEVEL_II, fa);
    assert_eq!(
        a.call(OPLOCK_BREAK, &ack).await.status(),
        INVALID_OPLOCK_PROTOCOL
    );
}

#[tokio::test]
async fn a_holder_that_leaves_ends_the_wait() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    open_oplock(&mut a, BATCH).await;
    let id = send(
        &mut b,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    let async_id = pending(&mut b, id).await;
    drop(a);
    let r = finished(&mut b, id, async_id).await;
    assert_eq!((r.status(), r.body()[2]), (0, BATCH));
}

#[tokio::test]
async fn a_waiting_create_is_cancelled() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let (_, fa) = open_oplock(&mut a, BATCH).await;
    let id = send(
        &mut b,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    let async_id = pending(&mut b, id).await;
    // CANCEL names the request by its MessageId and is not answered itself.
    let mut m = b.message(cmd::CANCEL, &Client::simple_body(4), false);
    m[24..32].copy_from_slice(&id.to_le_bytes());
    b.sign_message(&mut m);
    b.send_frame(&m).await;
    assert_eq!(finished(&mut b, id, async_id).await.status(), CANCELLED);
    no_notification(&mut b).await;
    notification(&mut a).await;
    let ack = oplock_ack(LEVEL_II, fa);
    assert_eq!(a.call(OPLOCK_BREAK, &ack).await.status(), 0);
    silent(&mut b).await;
}

#[tokio::test]
async fn a_client_is_made_to_wait_for_itself_too() {
    let mut c = clients_with(overlay_persona(), None, 1).await;
    let mut a = c.pop().unwrap();
    let (_, fa) = open_oplock(&mut a, BATCH).await;
    let id = send(
        &mut a,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    assert_eq!(notification(&mut a).await.body()[2], LEVEL_II);
    let async_id = pending(&mut a, id).await;
    let ack = send(&mut a, OPLOCK_BREAK, &oplock_ack(LEVEL_II, fa)).await;
    let r = one(&mut a).await;
    assert_eq!((r.message_id(), r.status()), (ack, 0));
    let r = finished(&mut a, id, async_id).await;
    assert_eq!((r.status(), r.body()[2]), (0, LEVEL_II));
}

#[tokio::test]
async fn only_so_many_creates_wait() {
    let mut persona = overlay_persona();
    persona.limits.max_waiting_creates = 1;
    let mut c = clients_with(persona, None, 1).await;
    let mut a = c.pop().unwrap();
    open_oplock(&mut a, BATCH).await;
    let id = send(
        &mut a,
        cmd::CREATE,
        &create_shared(BATCH, ALL_ACCESS, SHARE_ALL),
    )
    .await;
    notification(&mut a).await;
    pending(&mut a, id).await;
    let r = a
        .call(cmd::CREATE, &create_shared(BATCH, ALL_ACCESS, SHARE_ALL))
        .await;
    assert_eq!((r.status(), r.body()[2]), (0, LEVEL_II));
}

#[tokio::test]
async fn share_modes_are_enforced_between_opens() {
    let scope = Arc::new(CachingScope::new());
    let mut c = clients(Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    const READ: u32 = 0x0012_0089;
    const ATTRIBUTES: u32 = 0x80;
    const DELETE: u32 = 0x0001_0000;
    // A reads and lets others read.
    let r = a.call(cmd::CREATE, &create_shared(0, READ, 1)).await;
    assert_eq!(r.status(), 0);
    let fa = r.file_id();
    // On either connection: reading beside it, but not writing, deleting, or refusing it
    // what it does; an open for attributes is outside share modes.
    for who in [&mut a, &mut b] {
        for (access, share, expected) in [
            (READ, 1, 0),
            (ALL_ACCESS, SHARE_ALL, SHARING_VIOLATION),
            (DELETE, SHARE_ALL, SHARING_VIOLATION),
            (READ, 0, SHARING_VIOLATION),
            (ATTRIBUTES, 0, 0),
        ] {
            let r = who
                .call(cmd::CREATE, &create_shared(0, access, share))
                .await;
            assert_eq!(r.status(), expected, "{access:#x} {share}");
            if r.status() == 0 {
                who.close(r.file_id()).await;
            }
        }
    }
    a.close(fa).await;
    let r = b.call(cmd::CREATE, &create_shared(0, ALL_ACCESS, 0)).await;
    assert_eq!(r.status(), 0);

    // Without the status in the persona, share modes are not looked at.
    let mut persona = not_waiting();
    persona.status.sharing_violation = None;
    let mut c = clients_with(persona, None, 1).await;
    let mut a = c.pop().unwrap();
    for _ in 0..2 {
        let r = a.call(cmd::CREATE, &create_shared(0, ALL_ACCESS, 0)).await;
        assert_eq!(r.status(), 0);
    }
}

#[tokio::test]
async fn a_refused_open_changes_nothing() {
    let mut c = clients(None, 1).await;
    let mut a = c.pop().unwrap();
    let r = a.call(cmd::CREATE, &create_shared(0, ALL_ACCESS, 1)).await;
    let fa = r.file_id();
    let w = a
        .call(cmd::WRITE, &Client::write_body(fa, 0, b"keep me"))
        .await;
    assert_eq!(w.status(), 0);
    // An overwriting open that is refused does not truncate.
    let mut body = create_shared(0, ALL_ACCESS, SHARE_ALL);
    body[36..40].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(a.call(cmd::CREATE, &body).await.status(), SHARING_VIOLATION);
    let read = a.call(cmd::READ, &Client::read_body(fa, 0, 100)).await;
    assert_eq!(read.read_data(), b"keep me");
}

#[tokio::test]
async fn smb1_deletion_and_renaming_respect_share_modes() {
    let (mut r, mut s) = legacy(false).await;
    let c = &mut r.client;
    assert_eq!(s.path(c, smb1::CREATE_DIRECTORY, &["\\d"]).await, 0);
    // A file and a directory, each held by an open that does not share deletion.
    let mut fids = Vec::new();
    for (name, options) in [("\\d\\a.txt", 0x40), ("\\d", 0x1)] {
        let (mut words, bytes) = Smb1::create_parts(name, READ_ACCESS, OPEN_IF, options);
        words[31..35].copy_from_slice(&3u32.to_le_bytes());
        let answer = s.call(c, smb1::NT_CREATE, &words, &bytes).await;
        assert_eq!(smb1::status(&answer), 0, "{name}");
        fids.push(le16(&answer, 38));
    }
    assert_eq!(
        s.path(c, smb1::DELETE, &["\\d\\a.txt"]).await,
        SHARING_VIOLATION
    );
    assert_eq!(
        s.path(c, smb1::RENAME, &["\\d\\a.txt", "\\d\\b.txt"]).await,
        SHARING_VIOLATION
    );
    assert_eq!(
        s.path(c, smb1::DELETE_DIRECTORY, &["\\d"]).await,
        SHARING_VIOLATION
    );
    for fid in fids {
        assert_eq!(s.close(c, fid).await, 0);
    }
    assert_eq!(s.path(c, smb1::DELETE, &["\\d\\a.txt"]).await, 0);
    assert_eq!(s.path(c, smb1::DELETE_DIRECTORY, &["\\d"]).await, 0);
}

#[tokio::test]
async fn a_file_made_by_another_in_between_is_opened() {
    let fs = Arc::new(Handles::new());
    let mut r = start_with_share(persona(), fs.clone());
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    fs.unseen.store(true, std::sync::atomic::Ordering::Relaxed);
    let body = Client::create_body("a.txt", ALL_ACCESS, OPEN_IF, 0x40, &[]);
    let opened = r.client.call(cmd::CREATE, &body).await;
    // FILE_OPENED, not a name collision.
    assert_eq!((opened.status(), le32(opened.body(), 4)), (0, 1));
}

#[tokio::test]
async fn request_parameters_the_persona_refuses() {
    const OPEN_BY_FILE_ID: u32 = 0x2000;
    const NOT_SUPPORTED: u32 = 0xC000_00BB;
    const INVALID_LOCK_RANGE: u32 = 0xC000_01A1;
    // The fixture, then the same server with none of these set.
    for checked in [true, false] {
        let mut p = persona();
        if !checked {
            p.status.invalid_lock_range = None;
            p.status.empty_search_pattern = None;
            p.status.open_by_file_id = None;
        }
        let refused = |status: u32| if checked { status } else { 0 };
        let mut r = start_with(p);
        r.client.negotiate(&[0x0302]).await;
        r.client.login(HONEY_USER, HONEY_PASS, None).await;
        r.client.tree_connect("Public").await;
        let c = &mut r.client;
        let by_id = Client::create_body("", ALL_ACCESS, 1, OPEN_BY_FILE_ID, &[]);
        assert_eq!(
            c.call(cmd::CREATE, &by_id).await.status(),
            refused(NOT_SUPPORTED)
        );
        let dir = c.open("", 0x0010_0081, 1).await.file_id();
        let query = Client::query_directory_body(dir, 0x25, 0, "", 4096);
        assert_eq!(
            c.call(cmd::QUERY_DIRECTORY, &query).await.status(),
            refused(0xC000_000D)
        );
        let file = c.open("Bienvenue.txt", ALL_ACCESS, 0x40).await.file_id();
        for (locks, status) in [
            (&[(0u64, 10u64, 0x12u32)][..], 0),
            (&[(0, 10, 0x04)], 0),
            (&[(u64::MAX, 1, 0x02)], 0),
            (&[], 0xC000_000D),
            (&[(0, 1, 0)], 0xC000_000D),
            (&[(0, 1, 0x40)], 0xC000_000D),
            (&[(0, 1, 0x03)], 0xC000_000D),
            (&[(0, 1, 0x14), (0, 1, 0x02)], 0xC000_000D),
            (&[(0, 1, 0x12), (5, 1, 0x04)], 0xC000_000D),
            (&[(0, 1, 0x02), (5, 1, 0x12)], 0xC000_000D),
            (&[(u64::MAX, 5, 0x12)], INVALID_LOCK_RANGE),
        ] {
            let mut body = 48u16.to_le_bytes().to_vec();
            body.extend((locks.len() as u16).to_le_bytes());
            body.extend([0; 4]);
            body.extend(file);
            for (offset, length, flags) in locks {
                body.extend(offset.to_le_bytes());
                body.extend(length.to_le_bytes());
                body.extend(flags.to_le_bytes());
                body.extend([0; 4]);
            }
            // The structure has room for one element even when it has none.
            body.resize(body.len().max(48), 0);
            assert_eq!(
                c.call(0x000A, &body).await.status(),
                refused(status),
                "{locks:?}"
            );
        }
    }
}

// ---- what a holder does to the others, and creates that wait when their session ends ----------

/// The overlay persona with `ms` to acknowledge a break, and as long to take one up.
fn impatient(ms: u32) -> SmbPersona {
    let mut p = overlay_persona();
    if let Some(op) = &mut p.files.oplocks {
        op.ack_timeout_ms = ms;
    }
    p.limits.break_delivery_ms = ms;
    p
}

/// Sends `create` and returns its final answer and whether an interim one came before it.
async fn settled(c: &mut Client, create: &[u8]) -> (bool, Resp) {
    let id = send(c, cmd::CREATE, create).await;
    let first = one(c).await;
    assert_eq!(first.message_id(), id);
    if first.status() != PENDING {
        return (false, first);
    }
    let async_id = le64(&first.raw, 32);
    (true, finished(c, id, async_id).await)
}

/// A renamed file keeps its lease: the key goes on naming it, and an open under the new name
/// breaks it like any other instead of waiting for a break that is never sent.
#[tokio::test]
async fn a_lease_follows_its_file_to_a_new_name() {
    let named = |name: &str, level: u8| {
        let mut lease = vec![0x31; 16];
        lease.extend(RWH.to_le_bytes());
        lease.extend([0; 12]);
        let contexts = [(&b"RqLs"[..], lease)];
        let contexts = if level == LEASE { &contexts[..] } else { &[] };
        let mut body = Client::create_body(name, ALL_ACCESS, OPEN_IF, 0, contexts);
        body[3] = level;
        body
    };
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let r = a.call(cmd::CREATE, &named("old.txt", LEASE)).await;
    assert_eq!(r.status(), 0);
    let to = utf16("new.txt");
    let mut rename = 33u16.to_le_bytes().to_vec();
    rename.extend([1, 10]);
    rename.extend((20 + to.len() as u32).to_le_bytes());
    rename.extend([0x60, 0, 0, 0, 0, 0, 0, 0]);
    rename.extend(r.file_id());
    rename.extend([0; 16]);
    rename.extend((to.len() as u32).to_le_bytes());
    rename.extend(to);
    assert_eq!(a.call(cmd::SET_INFO, &rename).await.status(), 0);

    let again = a.call(cmd::CREATE, &named("new.txt", LEASE)).await;
    assert_eq!(again.status(), 0);
    // The key names that file only.
    let old = a.call(cmd::CREATE, &named("old.txt", LEASE)).await;
    assert_eq!(old.status(), INVALID_PARAMETER);
    let id = send(&mut b, cmd::CREATE, &named("new.txt", 0)).await;
    let async_id = pending(&mut b, id).await;
    let broken = notification(&mut a).await;
    assert_eq!(broken.body()[8..24], [0x31; 16]);
    let mut ack = vec![36, 0, 0, 0, 0, 0, 0, 0];
    ack.extend([0x31; 16]);
    ack.extend(RH.to_le_bytes());
    ack.extend([0; 8]);
    assert_eq!(a.call(OPLOCK_BREAK, &ack).await.status(), 0);
    assert_eq!(finished(&mut b, id, async_id).await.status(), 0);
}

/// The time to acknowledge a break runs out for a holder whose next request is always there
/// already, too. The clock is paused: it moves only when everything waits on it, so the
/// outcome does not depend on how busy the machine is.
#[tokio::test(start_paused = true)]
async fn a_busy_holder_does_not_outlive_its_break() {
    let fs = Handles {
        delay: Duration::from_millis(100),
        ..Handles::new()
    };
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_on(Arc::new(fs), impatient(20), Some(scope), 2, Arc::default()).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let (_, held) = open_oplock(&mut a, BATCH).await;
    let other = a.open("a.txt", READ_ACCESS, 0x40).await.file_id();
    // The break is out, and its time runs.
    let create = create_shared(0, ALL_ACCESS, SHARE_ALL);
    let id = send(&mut b, cmd::CREATE, &create).await;
    let async_id = pending(&mut b, id).await;
    notification(&mut a).await;
    // All of them are there before the first is served, and serving them takes longer than
    // the holder has: there is no moment at which only the timer could end its wait.
    for _ in 0..8 {
        send(&mut a, cmd::READ, &Client::read_body(other, 0, 1)).await;
    }
    let ack = send(&mut a, OPLOCK_BREAK, &oplock_ack(LEVEL_II, held)).await;
    assert_eq!(finished(&mut b, id, async_id).await.status(), 0);
    let late = loop {
        let r = one(&mut a).await;
        if r.message_id() == ack {
            break r;
        }
    };
    assert_eq!(late.status(), INVALID_OPLOCK_PROTOCOL);
}

/// An acknowledgement at a level that was not offered ends the break as well: the opens that
/// wait go on, and later ones do not wait again.
#[tokio::test]
async fn a_wrong_acknowledgement_ends_the_break() {
    for level in [BATCH, 0x33] {
        let scope = Arc::new(CachingScope::new());
        let mut c = clients_with(overlay_persona(), Some(scope), 2).await;
        let mut b = c.pop().unwrap();
        let mut a = c.pop().unwrap();
        let (_, held) = open_oplock(&mut a, BATCH).await;
        let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
        let id = send(&mut b, cmd::CREATE, &wanted).await;
        let async_id = pending(&mut b, id).await;
        notification(&mut a).await;
        let r = a.call(OPLOCK_BREAK, &oplock_ack(level, held)).await;
        assert_eq!(r.status(), INVALID_OPLOCK_PROTOCOL, "{level:#x}");
        assert_eq!(finished(&mut b, id, async_id).await.status(), 0);
        let (waited, r) = settled(&mut b, &wanted).await;
        assert_eq!((waited, r.status()), (false, 0));
    }
}

/// A holder that no longer takes anything is waited for once, not by every open of the file.
#[tokio::test]
async fn a_holder_that_stopped_reading_is_waited_for_once() {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(4 << 20);
    fs.add_file("big.bin", vec![0x41; 1 << 20], t(1)).unwrap();
    let scope = Arc::new(CachingScope::new());
    let events = Arc::default();
    let mut c = clients_on(Arc::new(fs), impatient(200), Some(scope), 2, events).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    open_oplock(&mut a, BATCH).await;
    let big = a.open("big.bin", READ_ACCESS, 0).await.file_id();
    // More than the transport holds: the server is left writing.
    for _ in 0..3 {
        send(&mut a, cmd::READ, &Client::read_body(big, 0, 1 << 20)).await;
    }
    let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
    let mut waited = Vec::new();
    for _ in 0..3 {
        let (w, r) = settled(&mut b, &wanted).await;
        assert_eq!(r.status(), 0);
        b.close(r.file_id()).await;
        waited.push(w);
    }
    assert_eq!(waited, [true, false, false]);
}

/// A `CREATE` that waits when its session or tree ends is answered first, while the keys that
/// protect the answer exist; and it is reported, as is one the client cancels or abandons.
#[tokio::test]
async fn a_waiting_create_is_answered_before_its_session_ends() {
    for end in [cmd::LOGOFF, cmd::TREE_DISCONNECT] {
        let scope = Arc::new(CachingScope::new());
        let events = Events::default();
        let mut c = clients_on(
            writable_public(),
            overlay_persona(),
            Some(scope.clone()),
            2,
            events.clone(),
        )
        .await;
        let mut b = c.pop().unwrap();
        let mut a = c.pop().unwrap();
        open_oplock(&mut a, BATCH).await;
        let abandoned = || {
            let events = events.lock();
            let opens = events.iter().filter_map(|e| match e {
                SmbEvent::FileOpen { path, status, .. } if *status != 0 => {
                    Some((path.clone(), *status))
                }
                _ => None,
            });
            opens.collect::<Vec<_>>()
        };
        let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
        let id = send(&mut b, cmd::CREATE, &wanted).await;
        let async_id = pending(&mut b, id).await;
        let last = send(&mut b, end, &Client::simple_body(4)).await;
        let r = finished(&mut b, id, async_id).await;
        assert_eq!(r.status(), CANCELLED);
        let (algo, key) = b.sign.unwrap();
        assert!(r.signed());
        assert_eq!(mac(algo, &key, &r.raw), r.signature());
        let r = one(&mut b).await;
        assert_eq!((r.message_id(), r.status()), (last, 0));
        let over = || ("\\cached.txt".to_owned(), CANCELLED);
        assert_eq!(abandoned(), [over()]);

        // The holder's own second open waits for itself; then the client is gone.
        let id = send(&mut a, cmd::CREATE, &wanted).await;
        while one(&mut a).await.message_id() != id {}
        drop((a, b));
        tokio::time::timeout(Duration::from_secs(5), async {
            while scope.connections() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both connections end");
        assert_eq!(abandoned(), [over(), over()]);
    }
}

/// A failed re-authentication ends the session, and with it the opens that shut others out.
#[tokio::test]
async fn a_failed_reauthentication_closes_the_session_s_opens() {
    let mut c = clients(Some(Arc::new(CachingScope::new())), 2).await;
    let (mut b, mut a) = (c.pop().unwrap(), c.pop().unwrap());
    let alone = create_shared(0, ALL_ACCESS, 0);
    assert_eq!(a.call(cmd::CREATE, &alone).await.status(), 0);
    let r = b.call(cmd::CREATE, &alone).await;
    assert_eq!(r.status(), SHARING_VIOLATION);
    let r = a
        .call(
            cmd::SESSION_SETUP,
            &Client::session_setup_body(b"not a token", 1),
        )
        .await;
    assert_ne!(r.status(), 0);
    assert_eq!(b.call(cmd::CREATE, &alone).await.status(), 0);
}

/// The same with a session that encrypts: the late answer may not leave in the clear.
#[tokio::test]
async fn a_waiting_create_of_an_encrypted_session_ends_encrypted() {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce, Tag};

    let mut persona = overlay_persona();
    persona.session.encrypt_data = true;
    persona.session.reject_unencrypted = false;
    let scope = Arc::new(CachingScope::new());
    let handler = Arc::new(
        BasicHandler::new(Arc::new(FakeAuth))
            .with_share("Public", writable_public())
            .with_caching_scope(scope),
    );
    let persona = Arc::new(persona);
    let connect = || {
        let (near, far) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_connection(
            far,
            ConnInfo::for_test(),
            persona.clone(),
            handler.clone(),
            Arc::new(TestEnv::default()),
        ));
        Client::new(near)
    };
    // The holder speaks a dialect without encryption.
    let mut a = connect();
    let body = Client::negotiate_body(&[0x0210], [1; 16], &[]);
    assert_eq!(a.call(cmd::NEGOTIATE, &body).await.status(), 0);
    a.dialect = 0x0210;
    a.login(HONEY_USER, HONEY_PASS, None).await;
    a.tree_connect("Public").await;
    open_oplock(&mut a, BATCH).await;

    let mut b = connect();
    let body = Client::negotiate_body(&[0x0311], [2; 16], &Client::std_contexts());
    let negotiate = b.message(cmd::NEGOTIATE, &body, false);
    let mut chain = [0u8; 64];
    sha512_chain(&mut chain, &negotiate);
    b.send_frame(&negotiate).await;
    sha512_chain(&mut chain, &one(&mut b).await.raw);
    b.dialect = 0x0311;
    for token in [&b"hello"[..], b"user:honey:Winter2026!"] {
        let body = Client::session_setup_body(token, 1);
        let m = b.message(cmd::SESSION_SETUP, &body, false);
        sha512_chain(&mut chain, &m);
        b.send_frame(&m).await;
        let r = one(&mut b).await;
        if r.status() != 0 {
            sha512_chain(&mut chain, &r.raw);
            b.session_id = r.session_id();
        }
    }
    b.sign = Some((Algo::Cmac, kdf(&HONEY_KEY, b"SMBSigningKey\0", &chain)));
    let key = kdf(&HONEY_KEY, b"SMBS2CCipherKey\0", &chain);
    let sealed = async |c: &mut Client| {
        let (_, frame) = c.recv_frame().await.expect("an answer");
        assert_eq!(&frame[..4], b"\xfdSMB", "in the clear: {frame:02x?}");
        let (header, body) = frame.split_at(52);
        let mut plain = body.to_vec();
        let tag: Tag = <[u8; 16]>::try_from(&header[4..20]).unwrap().into();
        Aes128Gcm::new(&key.into())
            .decrypt_inout_detached(
                &Nonce::from(<[u8; 12]>::try_from(&header[20..32]).unwrap()),
                &header[20..],
                plain.as_mut_slice().into(),
                &tag,
            )
            .expect("the session's key");
        split_compound(&plain).remove(0)
    };
    let path = Client::tree_connect_body("\\\\FS-STORE-012\\Public");
    send(&mut b, cmd::TREE_CONNECT, &path).await;
    b.tree_id = sealed(&mut b).await.tree_id();
    let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
    let id = send(&mut b, cmd::CREATE, &wanted).await;
    assert_eq!(sealed(&mut b).await.status(), PENDING);
    send(&mut b, cmd::LOGOFF, &Client::simple_body(4)).await;
    let r = sealed(&mut b).await;
    assert_eq!((r.message_id(), r.status()), (id, CANCELLED));
}

fn lease_ack(key: u8, state: u32) -> Vec<u8> {
    let mut b = vec![36, 0, 0, 0, 0, 0, 0, 0];
    b.extend([key; 16]);
    b.extend(state.to_le_bytes());
    b.extend([0; 8]);
    b
}

/// The holder has the whole of its time, however short the time to take a break up is; an
/// acknowledgement that keeps more than offered is refused and changes nothing; and a lease
/// that ran out of time is gone for good.
#[tokio::test]
async fn a_lease_break_ends_in_time_only() {
    let mut persona = impatient(1500);
    persona.limits.break_delivery_ms = 50;
    let scope = Arc::new(CachingScope::new());
    let mut c = clients_with(persona, Some(scope), 2).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    open_lease(&mut a, 0x21).await;
    let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
    let id = send(&mut b, cmd::CREATE, &wanted).await;
    let async_id = pending(&mut b, id).await;
    notification(&mut a).await;
    let r = a.call(OPLOCK_BREAK, &lease_ack(0x21, RWH)).await;
    assert_eq!(r.status(), REQUEST_NOT_ACCEPTED);
    tokio::time::sleep(Duration::from_millis(200)).await;
    silent(&mut b).await;
    assert_eq!(finished(&mut b, id, async_id).await.status(), 0);
    let r = a.call(OPLOCK_BREAK, &lease_ack(0x21, RH)).await;
    assert_ne!(r.status(), 0);
    let (waited, r) = settled(&mut b, &wanted).await;
    assert_eq!((waited, r.status()), (false, 0));
}

/// An open that a read-and-handle lease of another connection does not share is refused after
/// the handle caching is given up; what is written meanwhile takes the read caching as well,
/// once the first break is acknowledged.
#[tokio::test]
async fn a_write_during_a_lease_break_breaks_the_rest() {
    let scope = Arc::new(CachingScope::new());
    let mut clients = clients_with(overlay_persona(), Some(scope), 3).await;
    let mut c = clients.pop().unwrap();
    let mut b = clients.pop().unwrap();
    let mut a = clients.pop().unwrap();
    let wanted = create_shared(0, ALL_ACCESS, SHARE_ALL);
    let writer = b.call(cmd::CREATE, &wanted).await.file_id();
    open_lease(&mut a, 0x22).await;
    let new_state = |m: &Resp| le32(&m.raw, 64 + 28);

    let id = send(&mut c, cmd::CREATE, &create_shared(0, ALL_ACCESS, 0)).await;
    let async_id = pending(&mut c, id).await;
    assert_eq!(new_state(&notification(&mut a).await), 1);
    let r = b
        .call(cmd::WRITE, &Client::write_body(writer, 0, b"new"))
        .await;
    assert_eq!(r.status(), 0);
    no_notification(&mut a).await;
    assert_eq!(a.call(OPLOCK_BREAK, &lease_ack(0x22, 1)).await.status(), 0);
    assert_eq!(new_state(&notification(&mut a).await), 0);
    let r = finished(&mut c, id, async_id).await;
    assert_eq!(r.status(), SHARING_VIOLATION);
}

/// The persona of these tests with what the captured reference serves of byte-range locks,
/// control codes and change notifications.
fn serving() -> SmbPersona {
    let captured: SmbPersona =
        serde_yaml_ng::from_str(include_str!("fixtures/captured-samba-4.22.11/persona.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
    let mut p = overlay_persona();
    p.files.byte_range_locks = captured.files.byte_range_locks;
    p.files.notify = captured.files.notify;
    p.ioctl.files = captured.ioctl.files;
    p.status.invalid_lock_range = captured.status.invalid_lock_range;
    p
}

const LOCK_EXCLUSIVE: u32 = 0x02;
const LOCK_UNLOCK: u32 = 0x04;
const LOCK_NOW: u32 = 0x10;
const LOCK_NOT_GRANTED: u32 = 0xC000_0055;
const NOTIFY_ENUM_DIR: u32 = 0x0000_010C;

fn lock_body(id: [u8; 16], ranges: &[(u64, u64, u32)]) -> Vec<u8> {
    let mut b = 48u16.to_le_bytes().to_vec();
    b.extend((ranges.len() as u16).to_le_bytes());
    b.extend([0; 4]);
    b.extend(id);
    for (offset, length, flags) in ranges {
        b.extend(offset.to_le_bytes());
        b.extend(length.to_le_bytes());
        b.extend(flags.to_le_bytes());
        b.extend([0; 4]);
    }
    b
}

/// The interim answer of a request that waits; returns its `AsyncId`.
async fn waits(c: &mut Client, command: u16, message_id: u64) -> u64 {
    let r = one(c).await;
    assert_eq!(
        (r.command(), r.status(), r.message_id()),
        (command, PENDING, message_id)
    );
    le64(&r.raw, 32)
}

fn lock_events(events: &Events) -> Vec<(u32, Vec<LockRange>, u32)> {
    events
        .lock()
        .iter()
        .filter_map(|e| match e {
            SmbEvent::Lock {
                elements,
                ranges,
                status,
                ..
            } => Some((*elements, ranges.clone(), *status)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_resume_key_names_an_open_of_its_own_session_only() {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
    fs.add_file("src.bin", b"secret payroll".to_vec(), t(1))
        .unwrap();
    let mut c = clients_on(Arc::new(fs), serving(), None, 1, Arc::default()).await;
    let mut c = c.pop().unwrap();
    let src = c.open("src.bin", ALL_ACCESS, 0).await.file_id();
    let r = c
        .call(cmd::IOCTL, &Client::ioctl_body(src, 0x0014_0078, &[], 32))
        .await;
    assert_eq!(r.status(), 0);
    let mut chunk = r.ioctl_output()[..24].to_vec();
    chunk.extend(1u32.to_le_bytes());
    chunk.extend([0; 4]);
    chunk.extend([0; 16]);
    chunk.extend(14u32.to_le_bytes());
    chunk.extend([0; 4]);
    let copy = async |c: &mut Client, name: &str| {
        let mut body = Client::create_body(name, ALL_ACCESS, OPEN_IF, 0, &[]);
        body[3] = 0;
        let to = c.call(cmd::CREATE, &body).await;
        assert_eq!(to.status(), 0);
        let body = Client::ioctl_body(to.file_id(), 0x0014_40F2, &chunk, 12);
        c.call(cmd::IOCTL, &body).await.status()
    };
    // Another session of the same connection, with a tree of its own.
    let first = (c.session_id, c.tree_id, c.sign);
    (c.session_id, c.sign) = (0, None);
    c.login(HONEY_USER, HONEY_PASS, None).await;
    c.tree_connect("Public").await;
    assert_ne!(c.session_id, first.0);
    assert_eq!(copy(&mut c, "stolen.bin").await, NAME_NOT_FOUND);
    // The key is good where it was made.
    (c.session_id, c.tree_id, c.sign) = first;
    assert_eq!(copy(&mut c, "own.bin").await, 0);
}

#[tokio::test]
async fn a_server_side_copy_is_one_read_and_one_write_event() {
    const INVALID_VIEW_SIZE: u32 = 0xC000_001F;
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let fs = Arc::new(MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 19));
    fs.add_file("src.bin", content.clone(), t(1)).unwrap();
    let mut persona = serving();
    persona.limits.max_event_bytes = 100;
    let events = Events::default();
    let mut c = clients_on(fs.clone(), persona, None, 1, events.clone()).await;
    let mut c = c.pop().unwrap();
    let src = c.open("src.bin", ALL_ACCESS, 0).await.file_id();
    let r = c
        .call(cmd::IOCTL, &Client::ioctl_body(src, 0x0014_0078, &[], 32))
        .await;
    let key = r.ioctl_output()[..24].to_vec();
    let body = Client::create_body("dst.bin", ALL_ACCESS, OPEN_IF, 0, &[]);
    let dst = c.call(cmd::CREATE, &body).await.file_id();
    let copy = async |c: &mut Client, chunks: &[(u64, u64, u32)]| {
        let mut input = key.clone();
        input.extend((chunks.len() as u32).to_le_bytes());
        input.extend([0; 4]);
        for (from, to, length) in chunks {
            input.extend(from.to_le_bytes());
            input.extend(to.to_le_bytes());
            input.extend(length.to_le_bytes());
            input.extend([0; 4]);
        }
        events.lock().clear();
        let body = Client::ioctl_body(dst, 0x0014_40F2, &input, 12);
        let status = c.call(cmd::IOCTL, &body).await.status();
        let reads: Vec<_> = events
            .lock()
            .iter()
            .filter_map(|e| match e {
                SmbEvent::FileRead {
                    offset,
                    requested,
                    returned,
                    ..
                } => Some((*offset, *requested, *returned)),
                _ => None,
            })
            .collect();
        let writes: Vec<_> = events
            .lock()
            .iter()
            .filter_map(|e| match e {
                SmbEvent::FileWrite {
                    offset,
                    length,
                    accepted,
                    status,
                    data,
                    ..
                } => Some((*offset, *length, *accepted, *status, data.clone())),
                _ => None,
            })
            .collect();
        (status, reads, writes)
    };
    // Three chunks, each moved in more than one piece.
    let chunks = [
        (0, 0, 100_000),
        (100_000, 100_000, 100_000),
        (200_000, 200_000, 100_000),
    ];
    let (status, reads, writes) = copy(&mut c, &chunks).await;
    assert_eq!(status, 0);
    assert_eq!(reads, [(0, 300_000, 300_000)]);
    let head = content[..100].to_vec();
    assert_eq!(writes, [(0, 300_000, true, 0, head.clone())]);
    assert_eq!(fs.content("dst.bin"), Some(content.clone()));
    // A copy that stops partway says what was written, and why it stopped.
    let (status, reads, writes) = copy(&mut c, &[(0, 0, 1000), (299_000, 0, 2000)]).await;
    assert_eq!(status, INVALID_VIEW_SIZE);
    assert_eq!(reads, [(0, 1000, 1000)]);
    assert_eq!(writes, [(0, 1000, true, INVALID_VIEW_SIZE, head.clone())]);
    // A write the filesystem refuses (past its largest file) is one that was tried.
    let (status, reads, writes) = copy(&mut c, &[(0, 1 << 19, 1000)]).await;
    assert_ne!(status, 0);
    assert_eq!(reads, [(0, 1000, 1000)]);
    assert_eq!(writes, [(1 << 19, 1000, false, status, head)]);
}

#[tokio::test]
async fn a_lock_that_stops_waiting_leaves_no_trace_in_its_scope() {
    for ending in ["cancel", "grant", "close"] {
        let scope = Arc::new(CachingScope::new());
        let events = Events::default();
        let mut c = clients_on(
            writable_public(),
            serving(),
            Some(scope.clone()),
            2,
            events.clone(),
        )
        .await;
        let mut b = c.pop().unwrap();
        let mut a = c.pop().unwrap();
        let held = a.open("f.bin", ALL_ACCESS, 0).await;
        assert_eq!(held.status(), NAME_NOT_FOUND);
        let body = Client::create_body("f.bin", ALL_ACCESS, OPEN_IF, 0, &[]);
        let fa = a.call(cmd::CREATE, &body).await.file_id();
        let fb = b.call(cmd::CREATE, &body).await.file_id();
        let range = |flags| [(0, 10, flags)];
        let r = a
            .call(cmd::LOCK, &lock_body(fa, &range(LOCK_EXCLUSIVE | LOCK_NOW)))
            .await;
        assert_eq!(r.status(), 0);
        let id = send(&mut b, cmd::LOCK, &lock_body(fb, &range(LOCK_EXCLUSIVE))).await;
        let async_id = waits(&mut b, cmd::LOCK, id).await;
        assert_eq!(scope.locked_files(), 1);
        let unlock = lock_body(fa, &range(LOCK_UNLOCK));
        let ended = match ending {
            "cancel" => {
                let mut m = b.message(cmd::CANCEL, &Client::simple_body(4), false);
                m[16..20].copy_from_slice(&FLAG_ASYNC.to_le_bytes());
                m[24..32].copy_from_slice(&id.to_le_bytes());
                m[32..40].copy_from_slice(&async_id.to_le_bytes());
                b.sign_message(&mut m);
                b.send_frame(&m).await;
                let done = one(&mut b).await;
                assert_eq!(a.call(cmd::LOCK, &unlock).await.status(), 0);
                done
            }
            "grant" => {
                assert_eq!(a.call(cmd::LOCK, &unlock).await.status(), 0);
                let done = one(&mut b).await;
                let r = b.call(cmd::LOCK, &lock_body(fb, &range(LOCK_UNLOCK))).await;
                assert_eq!(r.status(), 0);
                done
            }
            _ => {
                // The close answers, and the waiting request with it, in either order.
                let close = send(&mut b, cmd::CLOSE, &Client::close_body(fb, 0)).await;
                let mut both = vec![one(&mut b).await, one(&mut b).await];
                both.retain(|r| r.message_id() != close);
                assert_eq!(a.call(cmd::LOCK, &unlock).await.status(), 0);
                both.remove(0)
            }
        };
        assert_eq!((ended.message_id(), ended.command()), (id, cmd::LOCK));
        assert_eq!(scope.locked_files(), 0, "{ending}");
        // One event a request, the waiting one with its final status.
        let statuses: Vec<u32> = lock_events(&events).iter().map(|e| e.2).collect();
        let expected = match ending {
            "cancel" => vec![0, CANCELLED, 0],
            "grant" => vec![0, 0, 0, 0],
            _ => vec![0, ended.status(), 0],
        };
        let mut sorted = statuses.clone();
        sorted.sort_unstable();
        let mut wanted = expected.clone();
        wanted.sort_unstable();
        assert_eq!(sorted, wanted, "{ending}: {statuses:x?}");
    }
}

/// `SET_INFO` renaming the open `id` to `name`.
fn rename_body(id: [u8; 16], name: &str) -> Vec<u8> {
    let to = utf16(name);
    let mut b = 33u16.to_le_bytes().to_vec();
    b.extend([1, 10]);
    b.extend((20 + to.len() as u32).to_le_bytes());
    b.extend([0x60, 0, 0, 0, 0, 0, 0, 0]);
    b.extend(id);
    b.extend([0; 16]);
    b.extend((to.len() as u32).to_le_bytes());
    b.extend(to);
    b
}

#[tokio::test]
async fn a_waiting_lock_follows_its_file_to_a_new_name() {
    // The renaming open holds the range itself, or another connection does.
    for holder in [0, 2] {
        let scope = Arc::new(CachingScope::new());
        let mut c = clients_on(
            writable_public(),
            serving(),
            Some(scope.clone()),
            3,
            Arc::default(),
        )
        .await;
        let body = Client::create_body("old.bin", ALL_ACCESS, OPEN_IF, 0, &[]);
        let mut ids = Vec::new();
        for client in &mut c {
            ids.push(client.call(cmd::CREATE, &body).await.file_id());
        }
        let range = |flags| [(0, 10, flags)];
        let now = LOCK_EXCLUSIVE | LOCK_NOW;
        let lock = lock_body(ids[holder], &range(now));
        assert_eq!(c[holder].call(cmd::LOCK, &lock).await.status(), 0);
        let wait = lock_body(ids[1], &range(LOCK_EXCLUSIVE));
        let id = send(&mut c[1], cmd::LOCK, &wait).await;
        waits(&mut c[1], cmd::LOCK, id).await;
        let r = c[0]
            .call(cmd::SET_INFO, &rename_body(ids[0], "new.bin"))
            .await;
        assert_eq!(r.status(), 0);
        silent(&mut c[1]).await;
        // The holder of another connection still knows the file by its old name.
        let unlock = lock_body(ids[holder], &range(LOCK_UNLOCK));
        assert_eq!(c[holder].call(cmd::LOCK, &unlock).await.status(), 0);
        let granted = one(&mut c[1]).await;
        assert_eq!(
            (granted.message_id(), granted.status()),
            (id, 0),
            "{holder}"
        );
        // What was granted is a lock of the file under its new name.
        let lock = lock_body(ids[0], &range(now));
        assert_eq!(c[0].call(cmd::LOCK, &lock).await.status(), LOCK_NOT_GRANTED);
        let release = lock_body(ids[1], &range(LOCK_UNLOCK));
        assert_eq!(c[1].call(cmd::LOCK, &release).await.status(), 0);
        assert_eq!(c[0].call(cmd::LOCK, &lock).await.status(), 0);
    }
}

#[tokio::test]
async fn a_lock_request_is_reported_with_a_bounded_list_of_its_ranges() {
    let mut persona = serving();
    persona.limits.max_event_bytes = 2 * size_of::<LockRange>() as u32;
    let scope = Arc::new(CachingScope::new());
    let events = Events::default();
    let mut c = clients_on(writable_public(), persona, Some(scope), 2, events.clone()).await;
    let mut b = c.pop().unwrap();
    let mut a = c.pop().unwrap();
    let body = Client::create_body("f.bin", ALL_ACCESS, OPEN_IF, 0, &[]);
    let fa = a.call(cmd::CREATE, &body).await.file_id();
    let fb = b.call(cmd::CREATE, &body).await.file_id();
    let now = LOCK_EXCLUSIVE | LOCK_NOW;
    let three = [(0, 1, now), (10, 1, now), (20, 1, now)];
    assert_eq!(a.call(cmd::LOCK, &lock_body(fa, &three)).await.status(), 0);
    let r = b.call(cmd::LOCK, &lock_body(fb, &[(20, 1, now)])).await;
    assert_eq!(r.status(), LOCK_NOT_GRANTED);
    let kept = |r: &[(u64, u64, u32)]| -> Vec<LockRange> {
        r.iter()
            .map(|&(offset, length, flags)| LockRange {
                offset,
                length,
                flags,
            })
            .collect()
    };
    assert_eq!(
        lock_events(&events),
        [
            (3, kept(&three[..2]), 0),
            (1, kept(&[(20, 1, now)]), LOCK_NOT_GRANTED),
        ]
    );
    // A request that still waits when its connection goes is reported too.
    let id = send(&mut b, cmd::LOCK, &lock_body(fb, &[(0, 1, LOCK_EXCLUSIVE)])).await;
    waits(&mut b, cmd::LOCK, id).await;
    drop(b);
    for _ in 0..100 {
        if lock_events(&events).len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        lock_events(&events).last(),
        Some(&(1, kept(&[(0, 1, LOCK_EXCLUSIVE)]), CANCELLED))
    );
}

/// A `CHANGE_NOTIFY` of the open directory `id`, any change, not its tree.
fn watch_body(id: [u8; 16]) -> Vec<u8> {
    let mut b = vec![32, 0, 0, 0, 0, 16, 0, 0];
    b.extend(id);
    b.extend(0x17Fu32.to_le_bytes());
    b.extend([0; 4]);
    b
}

/// Creates `name` with `maker` and returns the statuses of the `watches` requests that
/// `watcher` had waiting, in the order of their message ids.
async fn notified(
    clients: &mut [Client],
    watcher: usize,
    maker: usize,
    watches: &[u64],
    name: &str,
) -> Vec<u32> {
    let body = Client::create_body(name, ALL_ACCESS, OPEN_IF, 0, &[]);
    let create = send(&mut clients[maker], cmd::CREATE, &body).await;
    let mut answers = Vec::new();
    if maker != watcher {
        assert_eq!(one(&mut clients[maker]).await.status(), 0);
    }
    while answers.len() < watches.len() {
        let r = one(&mut clients[watcher]).await;
        if maker != watcher || r.message_id() != create {
            answers.push((r.message_id(), r.status()));
        }
    }
    answers.sort_unstable();
    assert_eq!(answers.iter().map(|a| a.0).collect::<Vec<_>>(), watches);
    answers.iter().map(|a| a.1).collect()
}

/// `n` connections with `persona`, the first watching the root of the share with `handles`
/// handles; the message ids of its requests.
async fn watching(
    persona: SmbPersona,
    scope: Option<Arc<CachingScope>>,
    n: u8,
    handles: usize,
) -> (Vec<Client>, Vec<u64>) {
    let mut c = clients_on(writable_public(), persona, scope, n, Arc::default()).await;
    let mut ids = Vec::new();
    for _ in 0..handles {
        let body = Client::create_body("", ALL_ACCESS, 1, DIRECTORY_FILE, &[]);
        let root = c[0].call(cmd::CREATE, &body).await.file_id();
        let id = send(&mut c[0], cmd::CHANGE_NOTIFY, &watch_body(root)).await;
        waits(&mut c[0], cmd::CHANGE_NOTIFY, id).await;
        ids.push(id);
    }
    (c, ids)
}

#[tokio::test]
async fn the_watches_of_a_connection_share_its_byte_budget() {
    // Room for one name of 100 bytes, then for both.
    for (budget, lost) in [(200, NOTIFY_ENUM_DIR), (4096, 0)] {
        let mut persona = serving();
        persona.limits.max_notify_bytes = budget;
        let (mut c, watches) = watching(persona, None, 1, 2).await;
        let statuses = notified(&mut c, 0, 0, &watches, &"n".repeat(100)).await;
        assert_eq!(statuses, [0, lost], "{budget}");
    }
}

#[tokio::test]
async fn changes_over_the_backlog_budget_are_lost() {
    // What the connection reports itself, and what another of its scope reports.
    for others in [false, true] {
        for (budget, status) in [(100, NOTIFY_ENUM_DIR), (4096, 0)] {
            let mut persona = serving();
            persona.limits.max_notify_backlog_bytes = budget;
            let scope = others.then(|| Arc::new(CachingScope::new()));
            let n = if others { 2 } else { 1 };
            let (mut c, watches) = watching(persona, scope, n, 1).await;
            let maker = usize::from(others);
            let statuses = notified(&mut c, 0, maker, &watches, &"n".repeat(100)).await;
            assert_eq!(statuses, [status], "{others} {budget}");
        }
    }
}

/// `f.bin` of a writable share, open by two connections of one scope.
async fn two_openers(persona: SmbPersona, events: Events) -> (Vec<Client>, Vec<[u8; 16]>) {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
    fs.add_file("f.bin", vec![b'x'; 4096], t(1)).unwrap();
    let scope = Some(Arc::new(CachingScope::new()));
    let mut c = clients_on(Arc::new(fs), persona, scope, 2, events).await;
    let body = Client::create_body("f.bin", ALL_ACCESS, OPEN_IF, 0, &[]);
    let mut ids = Vec::new();
    for client in &mut c {
        ids.push(client.call(cmd::CREATE, &body).await.file_id());
    }
    (c, ids)
}

#[tokio::test]
async fn a_connection_keeps_no_more_waiting_locks_than_it_may() {
    let mut persona = serving();
    persona.limits.max_pending_locks = 1;
    let (mut c, ids) = two_openers(persona, Events::default()).await;
    let range = |offset, flags| lock_body(ids[0], &[(offset, 10, flags)]);
    let other = |offset, flags| lock_body(ids[1], &[(offset, 10, flags)]);
    let now = LOCK_EXCLUSIVE | LOCK_NOW;
    assert_eq!(c[0].call(cmd::LOCK, &range(0, now)).await.status(), 0);
    let id = send(&mut c[1], cmd::LOCK, &other(0, LOCK_EXCLUSIVE)).await;
    waits(&mut c[1], cmd::LOCK, id).await;
    // No second one may wait; one that need not wait is still taken.
    let r = c[1].call(cmd::LOCK, &other(0, LOCK_EXCLUSIVE)).await;
    assert_eq!(r.status(), INSUFFICIENT_RESOURCES);
    let r = c[1].call(cmd::LOCK, &other(100, LOCK_EXCLUSIVE)).await;
    assert_eq!(r.status(), 0);
    assert_eq!(
        c[0].call(cmd::LOCK, &range(0, LOCK_UNLOCK)).await.status(),
        0
    );
    let granted = one(&mut c[1]).await;
    assert_eq!((granted.message_id(), granted.status()), (id, 0));
}

#[tokio::test]
async fn a_request_may_lock_more_ranges_than_a_thousand() {
    let (mut c, ids) = two_openers(serving(), Events::default()).await;
    let now = LOCK_EXCLUSIVE | LOCK_NOW;
    let many: Vec<(u64, u64, u32)> = (0..1025).map(|i| (i * 2, 1, now)).collect();
    let r = c[0].call(cmd::LOCK, &lock_body(ids[0], &many)).await;
    assert_eq!(r.status(), 0);
}

#[tokio::test]
async fn zeroing_does_not_write_through_a_lock_of_another_open() {
    const FILE_LOCK_CONFLICT: u32 = 0xC000_0054;
    let events = Events::default();
    let (mut c, ids) = two_openers(serving(), events.clone()).await;
    let lock = lock_body(ids[0], &[(100, 10, LOCK_EXCLUSIVE | LOCK_NOW)]);
    assert_eq!(c[0].call(cmd::LOCK, &lock).await.status(), 0);
    let zero = |id, from: u64, beyond: u64| {
        let input = [from.to_le_bytes(), beyond.to_le_bytes()].concat();
        Client::ioctl_body(id, 0x0009_80C8, &input, 0)
    };
    let r = c[1].call(cmd::IOCTL, &zero(ids[1], 105, 200)).await;
    assert_eq!(r.status(), FILE_LOCK_CONFLICT);
    let r = c[1]
        .call(cmd::READ, &Client::read_body(ids[1], 105, 5))
        .await;
    assert_eq!(
        r.status(),
        FILE_LOCK_CONFLICT,
        "the locked bytes are not read"
    );
    let r = c[0]
        .call(cmd::READ, &Client::read_body(ids[0], 100, 100))
        .await;
    assert!(r.body().ends_with(&[b'x'; 100]), "and nothing was zeroed");
    // Beside the lock, and by the holder of the lock.
    let r = c[1].call(cmd::IOCTL, &zero(ids[1], 200, 300)).await;
    assert_eq!(r.status(), 0);
    let r = c[0].call(cmd::IOCTL, &zero(ids[0], 100, 110)).await;
    assert_eq!(r.status(), 0);
    let recorded: Vec<u32> = events
        .lock()
        .iter()
        .filter_map(|e| match e {
            SmbEvent::FileModify {
                operation, status, ..
            } if operation == "set_zero_data" => Some(*status),
            _ => None,
        })
        .collect();
    assert_eq!(recorded, [FILE_LOCK_CONFLICT, 0, 0]);
}

#[tokio::test]
async fn the_bytes_of_a_path_bound_its_depth_when_the_persona_says_them() {
    const OBJECT_NAME_INVALID: u32 = 0xC000_0033;
    const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
    let captured: SmbPersona =
        serde_yaml_ng::from_str(include_str!("fixtures/captured-samba-4.22.11/persona.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
    let name = |levels: usize| vec!["a"; levels].join("\\");
    let limits = captured.files.path_limits;
    assert!(limits.is_some_and(|l| l.max_parent_bytes == 4095));
    // 4095 bytes of parent hold 2,048 names of one letter; then the file.
    for (limits, levels, status) in [
        (limits, 129, 0),
        (limits, 2049, 0),
        (limits, 2050, OBJECT_PATH_NOT_FOUND),
        (None, 128, 0),
        (None, 129, OBJECT_NAME_INVALID),
    ] {
        let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
        fs.add_dir(&name(levels - 1), t(1)).unwrap();
        let mut persona = serving();
        persona.files.path_limits = limits;
        let mut c = clients_on(Arc::new(fs), persona, None, 1, Arc::default()).await;
        let body = Client::create_body(&name(levels), ALL_ACCESS, OPEN_IF, 0, &[]);
        let r = c[0].call(cmd::CREATE, &body).await;
        assert_eq!(r.status(), status, "{levels}");
    }
}

#[tokio::test]
async fn a_watch_holds_no_more_bytes_than_it_may() {
    let mut persona = serving();
    persona.limits.max_notify_bytes_per_watch = 200;
    for (name, lost) in [("short".to_owned(), false), ("n".repeat(200), true)] {
        let mut c = clients_on(writable_public(), persona.clone(), None, 1, Arc::default()).await;
        let mut c = c.pop().unwrap();
        let body = Client::create_body("", ALL_ACCESS, 1, DIRECTORY_FILE, &[]);
        let root = c.call(cmd::CREATE, &body).await.file_id();
        let mut watch = vec![32, 0, 1, 0, 0, 16, 0, 0];
        watch.extend(root);
        watch.extend(0x17Fu32.to_le_bytes());
        watch.extend([0; 4]);
        let id = send(&mut c, cmd::CHANGE_NOTIFY, &watch).await;
        waits(&mut c, cmd::CHANGE_NOTIFY, id).await;
        let body = Client::create_body(&name, ALL_ACCESS, OPEN_IF, 0, &[]);
        let create = send(&mut c, cmd::CREATE, &body).await;
        let mut answers = vec![one(&mut c).await, one(&mut c).await];
        answers.retain(|r| r.message_id() != create);
        assert_eq!(answers[0].message_id(), id);
        assert_eq!(answers[0].status(), if lost { NOTIFY_ENUM_DIR } else { 0 });
    }
}

#[tokio::test]
async fn zeroing_is_bounded_and_its_range_recorded() {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1 << 20);
    fs.add_file("data.bin", vec![b'x'; 4096], t(1)).unwrap();
    let mut persona = serving();
    persona.limits.max_zero_bytes = 1000;
    let events = Events::default();
    let mut c = clients_on(Arc::new(fs), persona, None, 1, events.clone()).await;
    let mut c = c.pop().unwrap();
    let file = c.open("data.bin", ALL_ACCESS, 0).await.file_id();
    // Too much inside the file; a little; and far past the end, where only the file counts.
    let ranges = [(0, 2000), (0, 500), (4000, 1 << 40)];
    let mut statuses = Vec::new();
    for (from, beyond) in ranges {
        let input = [u64::to_le_bytes(from), u64::to_le_bytes(beyond)].concat();
        let body = Client::ioctl_body(file, 0x0009_80C8, &input, 0);
        statuses.push(c.call(cmd::IOCTL, &body).await.status());
    }
    assert_eq!(statuses, [INSUFFICIENT_RESOURCES, 0, 0]);
    let recorded: Vec<_> = events
        .lock()
        .iter()
        .filter_map(|e| match e {
            SmbEvent::FileModify {
                operation,
                offset,
                length,
                status,
                ..
            } if operation == "set_zero_data" => Some((*offset, *length, *status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded,
        [
            (Some(0), Some(2000), INSUFFICIENT_RESOURCES),
            (Some(0), Some(500), 0),
            (Some(4000), Some((1 << 40) - 4000), 0),
        ]
    );
}
