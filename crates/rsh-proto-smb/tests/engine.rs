//! Packet-level known-answer tests and in-memory end-to-end flows against the engine.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_smb::{AnomalyKind, AuthOutcome, EndReason, SmbEvent, filetime_from_unix};

const STATUS_MORE_PROCESSING: u32 = 0xC000_0016;
const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_BAD_NETWORK_NAME: u32 = 0xC000_00CC;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_NO_SUCH_FILE: u32 = 0xC000_000F;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_PATH_SYNTAX_BAD: u32 = 0xC000_003B;
const STATUS_USER_SESSION_DELETED: u32 = 0xC000_0203;
const STATUS_NETWORK_NAME_DELETED: u32 = 0xC000_00C9;
const STATUS_FILE_CLOSED: u32 = 0xC000_0128;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_PENDING: u32 = 0x0000_0103;
const STATUS_NOTIFY_CLEANUP: u32 = 0x0000_010B;
const STATUS_CANCELLED: u32 = 0xC000_0120;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const DIRECTORY_FILE: u32 = 1;

fn events_of(r: &Running) -> Vec<SmbEvent> {
    r.events.lock().clone()
}

struct Ndr<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Ndr<'_> {
    fn u32(&mut self) -> u32 {
        while !self.pos.is_multiple_of(4) {
            self.pos += 1;
        }
        let v = le32(self.b, self.pos);
        self.pos += 4;
        v
    }
    fn wstr(&mut self) -> String {
        let _max = self.u32();
        let _off = self.u32();
        let n = self.u32() as usize;
        let s = from_utf16(&self.b[self.pos..self.pos + 2 * n]);
        self.pos += 2 * n;
        s.trim_end_matches('\0').to_owned()
    }
}

/// Decodes a level-1 NetShareEnum response PDU into (name, type, remark) and WERROR.
fn decode_share_enum(pdu: &[u8]) -> (Vec<(String, u32, String)>, u32) {
    assert_eq!(pdu[2], 2, "response PDU");
    let stub = &pdu[24..];
    let mut n = Ndr { b: stub, pos: 0 };
    assert_eq!(n.u32(), 1);
    assert_eq!(n.u32(), 1);
    assert_ne!(n.u32(), 0);
    let count = n.u32();
    n.u32();
    assert_eq!(n.u32(), count);
    let mut types = Vec::new();
    for _ in 0..count {
        n.u32();
        types.push(n.u32());
        n.u32();
    }
    let mut out = Vec::new();
    for ty in types {
        let name = n.wstr();
        let remark = n.wstr();
        out.push((name, ty, remark));
    }
    assert_eq!(n.u32(), count);
    let resume = n.u32();
    if resume != 0 {
        n.u32();
    }
    (out, n.u32())
}

#[tokio::test]
async fn negotiate_311_known_answer() {
    let mut r = start();
    let resp = r
        .client
        .negotiate(&[0x0202, 0x0210, 0x0300, 0x0302, 0x0311])
        .await;
    assert_eq!(resp.status(), 0);
    assert_eq!(resp.credits(), 1);
    assert_eq!(resp.flags() & 1, 1, "server-to-redirector");
    let b = resp.body();
    assert_eq!(le16(b, 0), 65);
    assert_eq!(le16(b, 2), 0x0001, "security mode");
    assert_eq!(le16(b, 4), 0x0311);
    assert_eq!(le16(b, 6), 3, "context count: preauth, encryption, signing");
    let guid = uuid::Uuid::parse_str("3f2a9c4e-51b7-4d0e-9a61-7c2e8b14d0a5").unwrap_or_default();
    assert_eq!(&b[8..24], &guid.to_bytes_le());
    assert_eq!(le32(b, 24), 0x2F);
    assert_eq!(le32(b, 28), 8_388_608);
    assert_eq!(
        le64(b, 40),
        filetime_from_unix(1_767_225_600),
        "system time from env"
    );
    assert_eq!(le64(b, 48), 0, "server start time zero per persona");
    assert_eq!(le16(b, 56), 0x80);
    let blob_len = le16(b, 58) as usize;
    let blob = &resp.raw[0x80..0x80 + blob_len];
    assert_eq!(&blob[..2], &[0x60, 0x54]);
    let ctx_off = le32(b, 60) as usize;
    assert_eq!(ctx_off % 8, 0);
    let raw = &resp.raw;
    // Preauth: one algorithm (SHA-512), 32-byte salt.
    assert_eq!(le16(raw, ctx_off), 1);
    assert_eq!(le16(raw, ctx_off + 2), 38);
    assert_eq!(le16(raw, ctx_off + 8), 1);
    assert_eq!(le16(raw, ctx_off + 10), 32);
    assert_eq!(le16(raw, ctx_off + 12), 1);
    // Encryption: AES-128-GCM chosen (server preference, offered by client).
    let enc = (ctx_off + 8 + 38).div_ceil(8) * 8;
    assert_eq!(le16(raw, enc), 2);
    assert_eq!(le16(raw, enc + 8), 1);
    assert_eq!(le16(raw, enc + 10), 2);
    // Signing: AES-CMAC chosen.
    let sig = (enc + 8 + 4).div_ceil(8) * 8;
    assert_eq!(le16(raw, sig), 8);
    assert_eq!(le16(raw, sig + 10), 1);
    let ev = events_of(&r);
    match &ev[0] {
        SmbEvent::Negotiate(n) => {
            assert_eq!(n.dialects, vec![0x0202, 0x0210, 0x0300, 0x0302, 0x0311]);
            assert_eq!(n.selected_dialect, Some(0x0311));
            assert_eq!(n.contexts.len(), 3);
            assert_eq!(
                n.client_guid,
                uuid::Uuid::from_bytes_le([0x11; 16]).to_string()
            );
        }
        e => panic!("unexpected {e:?}"),
    }
}

#[tokio::test]
async fn negotiate_highest_common_without_contexts() {
    let mut r = start();
    let body = Client::negotiate_body(&[0x0202, 0x0300, 0x0210], [1; 16], &[]);
    let resp = r.client.call(cmd::NEGOTIATE, &body).await;
    assert_eq!(le16(resp.body(), 4), 0x0300);
    assert_eq!(le16(resp.body(), 6), 0);
    assert_eq!(le32(resp.body(), 60), 0, "no negotiate contexts");
    // Second negotiate closes the connection.
    let m = r.client.message(cmd::NEGOTIATE, &body, false);
    r.client.send_frame(&m).await;
    assert!(r.client.recv_frame().await.is_none());
    let events = events_of(&r);
    let summary = r
        .task
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(summary.end, EndReason::ServerClosed { .. }));
    assert!(events.iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::RepeatedNegotiate,
            ..
        }
    )));
}

#[tokio::test]
async fn negotiate_311_without_preauth_is_refused() {
    let mut r = start();
    let body = Client::negotiate_body(&[0x0311], [1; 16], &[(2, vec![1, 0, 2, 0])]);
    let resp = r.client.call(cmd::NEGOTIATE, &body).await;
    assert_eq!(resp.status(), 0xC000_000D);
}

#[tokio::test]
async fn anonymous_session_and_share_enumeration() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    let ss = r.client.anonymous().await;
    assert_eq!(ss.status(), 0);
    assert_eq!(le16(ss.body(), 2), 0x0002, "IS_NULL");
    let tok_len = le16(ss.body(), 6) as usize;
    assert_eq!(
        &ss.raw[72..72 + tok_len],
        &hex::decode("a1073005a0030a0100").unwrap_or_default()[..]
    );
    assert!(!ss.signed());

    let tc = r.client.tree_connect("IPC$").await;
    assert_eq!(tc.status(), 0);
    assert_eq!(tc.body()[2], 2, "pipe share");
    assert_eq!(le32(tc.body(), 12), 0x001F_00A9, "anonymous maximal access");

    let cr = r.client.open("srvsvc", 0x0012_019F, 0).await;
    assert_eq!(cr.status(), 0);
    let fid = cr.file_id();
    assert_eq!(le32(cr.body(), 56), 0x80, "pipe attributes");

    // Bind with WRITE then READ.
    let w = r
        .client
        .call(cmd::WRITE, &Client::write_body(fid, 0, &srvsvc_bind()))
        .await;
    assert_eq!(w.status(), 0);
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body(fid, 0, 4280))
        .await;
    assert_eq!(rd.status(), 0);
    let ack = rd.read_data();
    assert_eq!(ack[2], 12, "bind_ack");
    let sec_len = le16(&ack, 24) as usize;
    assert_eq!(&ack[26..26 + sec_len], b"\\PIPE\\srvsvc\0");
    let results = (26 + sec_len).div_ceil(4) * 4;
    assert_eq!(ack[results], 1);
    assert_eq!(le16(&ack, results + 4), 0, "context accepted");
    assert_eq!(&ack[results + 8..results + 24], &NDR);

    // NetShareEnumAll through FSCTL_PIPE_TRANSCEIVE.
    let io = r
        .client
        .call(
            cmd::IOCTL,
            &Client::ioctl_body(fid, 0x0011_C017, &share_enum_request(1), 4280),
        )
        .await;
    assert_eq!(io.status(), 0);
    let (shares, werror) = decode_share_enum(&io.ioctl_output());
    assert_eq!(werror, 0);
    let names: Vec<&str> = shares.iter().map(|s| s.0.as_str()).collect();
    assert_eq!(names, vec!["IPC$", "ADMIN$", "C$", "Public", "Finance"]);
    assert_eq!(shares[0].1, 0x8000_0003);
    assert_eq!(shares[3].2, "Store documents");

    // Level 502 is refused with ACCESS_DENIED.
    let io = r
        .client
        .call(
            cmd::IOCTL,
            &Client::ioctl_body(fid, 0x0011_C017, &share_enum_request(502), 4280),
        )
        .await;
    let out = io.ioctl_output();
    assert_eq!(le32(&out, out.len() - 4), 5);

    assert_eq!(r.client.close(fid).await.status(), 0);
    let ev = events_of(&r);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Authentication {
            outcome: AuthOutcome::Anonymous,
            ..
        }
    )));
    assert!(
        ev.iter().any(
            |e| matches!(e, SmbEvent::PipeOpen { name, accepted: true, .. } if name == "srvsvc")
        )
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, SmbEvent::RpcBind { accepted: true, .. }))
    );
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::RpcCall { operation: Some(op), result: 0, detail, .. }
            if op == "NetrShareEnum" && detail.contains("level=1")
    )));
}

#[tokio::test]
async fn directory_listing_and_file_read() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    assert_eq!(r.client.tree_connect("Public").await.status(), 0);
    let dir = r.client.open("", 0x0010_0081, DIRECTORY_FILE).await;
    assert_eq!(dir.status(), 0);
    let fid = dir.file_id();
    let qd = r
        .client
        .call(
            cmd::QUERY_DIRECTORY,
            &Client::query_directory_body(fid, 37, 0, "*", 65536),
        )
        .await;
    assert_eq!(qd.status(), 0);
    let names: Vec<String> = dir_names(&qd.output()).into_iter().map(|e| e.0).collect();
    assert_eq!(
        names,
        vec![
            ".",
            "..",
            "Archives",
            "Bienvenue.txt",
            "Plans",
            "Procedures"
        ]
    );
    let qd2 = r
        .client
        .call(
            cmd::QUERY_DIRECTORY,
            &Client::query_directory_body(fid, 37, 0, "*", 65536),
        )
        .await;
    assert_eq!(qd2.status(), STATUS_NO_MORE_FILES);
    let qd3 = r
        .client
        .call(
            cmd::QUERY_DIRECTORY,
            &Client::query_directory_body(fid, 37, 1, "*.TXT", 65536),
        )
        .await;
    let entries = dir_names(&qd3.output());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "Bienvenue.txt");
    assert_eq!(entries[0].1, 26);
    assert_eq!(entries[0].2, 0x20);
    let qd4 = r
        .client
        .call(
            cmd::QUERY_DIRECTORY,
            &Client::query_directory_body(fid, 37, 1, "nothing*", 65536),
        )
        .await;
    assert_eq!(qd4.status(), STATUS_NO_SUCH_FILE);
    // Buffer too small for one entry.
    let qd5 = r
        .client
        .call(
            cmd::QUERY_DIRECTORY,
            &Client::query_directory_body(fid, 37, 1, "*", 50),
        )
        .await;
    assert_eq!(qd5.status(), 0xC000_0004);
    r.client.close(fid).await;

    let f = r.client.open("Bienvenue.txt", GENERIC_READ, 0).await;
    assert_eq!(f.status(), 0);
    assert_eq!(le32(f.body(), 4), 1, "FILE_OPENED");
    assert_eq!(le64(f.body(), 48), 26, "end of file");
    let fid = f.file_id();
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body(fid, 0, 1024))
        .await;
    assert_eq!(rd.read_data(), b"Bienvenue au magasin 012\r\n");
    let eof = r
        .client
        .call(cmd::READ, &Client::read_body(fid, 26, 10))
        .await;
    assert_eq!(eof.status(), STATUS_END_OF_FILE);
    r.client.close(fid).await;

    // Chunked read of a large file.
    let f = r
        .client
        .open("Archives\\inventaire.csv", GENERIC_READ, 0)
        .await;
    let fid = f.file_id();
    let mut got = Vec::new();
    loop {
        let rd = r
            .client
            .call(cmd::READ, &Client::read_body(fid, got.len() as u64, 65536))
            .await;
        if rd.status() == STATUS_END_OF_FILE {
            break;
        }
        assert_eq!(rd.status(), 0);
        got.extend_from_slice(&rd.read_data());
    }
    let want: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(got, want);
    r.client.close(fid).await;

    let missing = r.client.open("absent.txt", GENERIC_READ, 0).await;
    assert_eq!(missing.status(), STATUS_OBJECT_NAME_NOT_FOUND);
    let trav = r
        .client
        .open("..\\..\\Windows\\win.ini", GENERIC_READ, 0)
        .await;
    assert_eq!(trav.status(), STATUS_PATH_SYNTAX_BAD);

    let ev = events_of(&r);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::DirectoryList { path, entries: 6, .. } if path == "\\"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::FileRead { path, offset: 0, returned: 26, .. } if path == "\\Bienvenue.txt"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::FileClose { path, bytes_read: 200_000, .. } if path == "\\Archives\\inventaire.csv"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::SuspiciousPath,
            ..
        }
    )));
}

#[tokio::test]
async fn honey_account_with_signing_311() {
    let mut r = start();
    let neg_body = Client::negotiate_body(&[0x0311], [0x22; 16], &Client::std_contexts());
    let m = r.client.message(cmd::NEGOTIATE, &neg_body, false);
    let mut h = [0u8; 64];
    sha512_chain(&mut h, &m);
    r.client.send_frame(&m).await;
    let neg = r.client.recv().await.remove(0);
    sha512_chain(&mut h, &neg.raw);
    r.client.dialect = 0x0311;

    let ss = r.client.login(HONEY_USER, HONEY_PASS, Some(h)).await;
    assert_eq!(ss.status(), 0);
    assert_eq!(le16(ss.body(), 2), 0, "no guest/null flag");
    assert!(
        ss.signed(),
        "final session setup response is signed on 3.1.1"
    );
    let (algo, key) = r.client.sign.unwrap_or_else(|| panic!("key"));
    assert_eq!(
        mac(algo, &key, &ss.raw),
        ss.signature(),
        "signature with KDF(preauth)"
    );

    // Finance is open to authenticated sessions only; requests are signed from now on.
    let tc = r.client.tree_connect("Finance").await;
    assert_eq!(tc.status(), 0);
    assert!(tc.signed());
    let f = r.client.open("Budget 2026.xlsx", GENERIC_READ, 0).await;
    assert_eq!(f.status(), 0);
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body(f.file_id(), 0, 100))
        .await;
    assert_eq!(rd.read_data(), b"PK\x03\x04budget");
    // Write access is outside the share's maximal access.
    let w = r.client.open("Budget 2026.xlsx", GENERIC_WRITE, 0).await;
    assert_eq!(w.status(), STATUS_ACCESS_DENIED);

    // A forged signature is refused.
    let mut m = r.client.message(cmd::ECHO, &Client::simple_body(4), false);
    r.client.sign_message(&mut m);
    m[50] ^= 0xFF;
    r.client.send_frame(&m).await;
    let e = r.client.recv().await.remove(0);
    assert_eq!(e.status(), 0, "echo is not session-checked");
    let mut m = r.client.message(
        cmd::TREE_CONNECT,
        &Client::tree_connect_body("\\\\x\\Public"),
        false,
    );
    r.client.sign_message(&mut m);
    m[50] ^= 0xFF;
    r.client.send_frame(&m).await;
    let bad = r.client.recv().await.remove(0);
    assert_eq!(bad.status(), STATUS_ACCESS_DENIED);

    let ev = events_of(&r);
    let auth = ev
        .iter()
        .find_map(|e| match e {
            SmbEvent::Authentication {
                credential,
                decision,
                outcome,
                signing,
                ..
            } => Some((credential.clone(), decision.clone(), *outcome, *signing)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("authentication event"));
    assert_eq!(auth.0.username.as_deref(), Some(HONEY_USER));
    assert_eq!(
        auth.1,
        AuthDecision::Accept {
            principal: "RETAIL\\honey".into()
        }
    );
    assert_eq!(auth.2, AuthOutcome::Authenticated);
    assert!(auth.3);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::BadSignature,
            ..
        }
    )));
}

#[tokio::test]
async fn signing_on_30_and_21() {
    for (dialect, algo) in [(0x0300u16, Algo::Cmac), (0x0210, Algo::Hmac)] {
        let mut r = start();
        r.client.negotiate(&[dialect]).await;
        let ss = r.client.login(HONEY_USER, HONEY_PASS, None).await;
        assert_eq!(ss.status(), 0);
        let (a, key) = r.client.sign.unwrap_or_else(|| panic!("key"));
        assert_eq!(a, algo);
        if dialect >= 0x0300 {
            assert!(ss.signed());
            assert_eq!(mac(a, &key, &ss.raw), ss.signature());
        } else {
            assert!(!ss.signed(), "2.1 signs only when signing is required");
        }
        // Signed request gets a signed response.
        let tc = r.client.tree_connect("Public").await;
        assert_eq!(tc.status(), 0);
        assert!(tc.signed());
    }
}

#[tokio::test]
async fn validate_negotiate_info() {
    let mut r = start();
    let body = Client::negotiate_body(&[0x0300, 0x0302], [0x33; 16], &[]);
    r.client.call(cmd::NEGOTIATE, &body).await;
    r.client.dialect = 0x0302;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("IPC$").await;
    let mut input = Vec::new();
    input.extend_from_slice(&0x7Fu32.to_le_bytes());
    input.extend_from_slice(&[0x33; 16]);
    input.extend_from_slice(&1u16.to_le_bytes());
    input.extend_from_slice(&2u16.to_le_bytes());
    input.extend_from_slice(&0x0300u16.to_le_bytes());
    input.extend_from_slice(&0x0302u16.to_le_bytes());
    let io = r
        .client
        .call(
            cmd::IOCTL,
            &Client::ioctl_body(ANY_FILE, 0x0014_0204, &input, 24),
        )
        .await;
    assert_eq!(io.status(), 0);
    let out = io.ioctl_output();
    assert_eq!(out.len(), 24);
    assert_eq!(le32(&out, 0), 0x2F);
    assert_eq!(le16(&out, 20), 1);
    assert_eq!(le16(&out, 22), 0x0302);
    // A downgraded dialect list is a mismatch: the connection is dropped.
    input[22..24].copy_from_slice(&0x0202u16.to_le_bytes());
    let mut m = r.client.message(
        cmd::IOCTL,
        &Client::ioctl_body(ANY_FILE, 0x0014_0204, &input, 24),
        false,
    );
    r.client.sign_message(&mut m);
    r.client.send_frame(&m).await;
    assert!(r.client.recv_frame().await.is_none());
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: AnomalyKind::ValidateNegotiateMismatch,
            ..
        }
    )));
}

#[tokio::test]
async fn rejected_and_malformed_authentication() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    // A continuation leg is unsigned, carries the session id and the mechanism's token.
    let leg = r
        .client
        .call(cmd::SESSION_SETUP, &Client::session_setup_body(b"hello", 1))
        .await;
    assert_eq!(leg.status(), STATUS_MORE_PROCESSING);
    assert!(!leg.signed());
    assert_ne!(leg.session_id(), 0);
    let len = le16(leg.body(), 6) as usize;
    assert_eq!(&leg.raw[72..72 + len], b"challenge");
    r.client.session_id = 0;
    let ss = r.client.login("administrator", "Password1", None).await;
    assert_eq!(ss.status(), STATUS_LOGON_FAILURE);
    assert_eq!(le16(ss.body(), 0), 9, "error response");
    // The session is gone.
    let tc = r.client.tree_connect("IPC$").await;
    assert_eq!(tc.status(), STATUS_USER_SESSION_DELETED);
    r.client.session_id = 0;
    let bad = r
        .client
        .call(
            cmd::SESSION_SETUP,
            &Client::session_setup_body(b"garbage", 1),
        )
        .await;
    assert_eq!(bad.status(), 0xC000_000D);
    let ev = events_of(&r);
    let cred = ev
        .iter()
        .find_map(|e| match e {
            SmbEvent::Authentication {
                credential,
                outcome: AuthOutcome::Rejected,
                ..
            } => Some(credential.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("rejected attempt"));
    assert_eq!(cred.username.as_deref(), Some("administrator"));
    assert_eq!(
        cred.secret,
        CapturedSecret::Plaintext {
            password: "Password1".into()
        }
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, SmbEvent::AuthenticationFailed { .. }))
    );
}

#[tokio::test]
async fn guest_fallback_and_share_access() {
    let mut p = persona();
    p.session.guest_fallback = true;
    p.session.allow_anonymous = false;
    let mut r = start_with(p);
    r.client.negotiate(&[0x0311]).await;
    let anon = r.client.anonymous().await;
    assert_eq!(anon.status(), STATUS_LOGON_FAILURE, "anonymous refused");
    r.client.session_id = 0;
    let ss = r.client.login("bob", "x", None).await;
    assert_eq!(ss.status(), 0);
    assert_eq!(le16(ss.body(), 2), 0x0001, "IS_GUEST");
    r.client.sign = None;
    assert_eq!(
        r.client.tree_connect("Finance").await.status(),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(
        r.client.tree_connect("Nope").await.status(),
        STATUS_BAD_NETWORK_NAME
    );
    assert_eq!(
        r.client.tree_connect("C$").await.status(),
        STATUS_ACCESS_DENIED
    );
    let ok = r.client.tree_connect("public").await;
    assert_eq!(ok.status(), 0);
    let ev = events_of(&r);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::TreeConnect { share, accepted: false, status: STATUS_ACCESS_DENIED, .. } if share == "Finance"
    )));
}

#[tokio::test]
async fn writes_go_to_the_overlay_or_are_refused() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    r.client.tree_connect("Public").await;
    // Anonymous maximal access has no write right.
    let w = r.client.open("drop.exe", GENERIC_WRITE, 0).await;
    assert_eq!(w.status(), STATUS_ACCESS_DENIED);
    // An authenticated session (3.0.2 keeps the test free of pre-auth tracking) may write.
    let mut r = start();
    r.client.negotiate(&[0x0302]).await;
    r.client.login(HONEY_USER, HONEY_PASS, None).await;
    r.client.tree_connect("Public").await;
    let c = r
        .client
        .call(
            cmd::CREATE,
            &Client::create_body("Plans\\payload.exe", 0x0012_019F, 3, 0x40, &[]),
        )
        .await;
    assert_eq!(c.status(), 0);
    assert_eq!(le32(c.body(), 4), 2, "FILE_CREATED");
    let fid = c.file_id();
    let w = r
        .client
        .call(
            cmd::WRITE,
            &Client::write_body(fid, 0, b"MZ\x90\x00payload"),
        )
        .await;
    assert_eq!(w.status(), 0);
    assert_eq!(le32(w.body(), 4), 11);
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body(fid, 0, 64))
        .await;
    assert_eq!(rd.read_data(), b"MZ\x90\x00payload");
    r.client.close(fid).await;
    let ev = events_of(&r);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::FileWrite { path, accepted: true, length: 11, data, .. }
            if path == "\\Plans\\payload.exe" && data.starts_with(b"MZ")
    )));
}

#[tokio::test]
async fn compound_create_query_close_and_info_classes() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    r.client.tree_connect("Public").await;
    let parts = vec![
        (
            cmd::CREATE,
            Client::create_body(
                "Procedures\\Ouverture caisse.docx",
                GENERIC_READ,
                1,
                0,
                &[(b"MxAc", Vec::new()), (b"QFid", Vec::new())],
            ),
            false,
        ),
        (
            cmd::QUERY_INFO,
            Client::query_info_body(ANY_FILE, 1, 18, 4096),
            true,
        ),
        (cmd::CLOSE, Client::close_body(ANY_FILE, 1), true),
    ];
    let resps = r.client.compound(&parts).await;
    assert_eq!(resps.len(), 3);
    assert_eq!(resps[0].status(), 0);
    assert_eq!(resps[1].flags() & 4, 4, "related flag mirrored");
    let all = resps[1].output();
    assert_eq!(le64(&all, 48), 10, "end of file in FileAllInformation");
    let name_len = le32(&all, 96) as usize;
    assert_eq!(
        from_utf16(&all[100..100 + name_len]),
        "\\Procedures\\Ouverture caisse.docx"
    );
    assert_eq!(resps[2].status(), 0);
    assert_eq!(le64(resps[2].body(), 48), 10, "post-query attributes");
    // Create contexts answered: MxAc and QFid.
    let body = resps[0].body();
    let ctx_off = le32(body, 80) as usize;
    let ctx = &resps[0].raw[ctx_off..];
    assert_eq!(&ctx[16..20], b"MxAc");
    assert_eq!(le32(ctx, 28), 0x001200A9);

    // File-system and security information on the share root.
    let d = r
        .client
        .open("", FILE_READ_ATTRIBUTES | 0x0002_0000, DIRECTORY_FILE)
        .await;
    let fid = d.file_id();
    let vol = r
        .client
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 2, 1, 1024))
        .await;
    assert_eq!(le32(&vol.output(), 8), 0x5A3C9E12);
    let attr = r
        .client
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 2, 5, 1024))
        .await;
    let a = attr.output();
    assert_eq!(from_utf16(&a[12..12 + le32(&a, 8) as usize]), "NTFS");
    let small = r
        .client
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 3, 0, 8))
        .await;
    assert_eq!(small.status(), STATUS_BUFFER_TOO_SMALL);
    assert_eq!(le32(small.body(), 4), 4);
    let needed = le32(small.body(), 8);
    let sd = r
        .client
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 3, 0, needed))
        .await;
    assert_eq!(sd.status(), 0);
    assert_eq!(sd.output().len(), needed as usize);
    assert_eq!(sd.output()[0], 1);
    let bad = r
        .client
        .call(cmd::QUERY_INFO, &Client::query_info_body(fid, 1, 200, 1024))
        .await;
    assert_eq!(bad.status(), 0xC000_0003);
    r.client.close(fid).await;
}

#[tokio::test]
async fn handle_validation_and_teardown() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    r.client.tree_connect("Public").await;
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body([9; 16], 0, 10))
        .await;
    assert_eq!(rd.status(), STATUS_FILE_CLOSED);
    let saved = r.client.tree_id;
    r.client.tree_id = 0xDEAD;
    let c = r.client.open("Bienvenue.txt", GENERIC_READ, 0).await;
    assert_eq!(c.status(), STATUS_NETWORK_NAME_DELETED);
    r.client.tree_id = saved;
    let echo = r.client.call(cmd::ECHO, &Client::simple_body(4)).await;
    assert_eq!(echo.status(), 0);
    let f = r.client.open("Bienvenue.txt", GENERIC_READ, 0).await;
    assert_eq!(f.status(), 0);
    let td = r
        .client
        .call(cmd::TREE_DISCONNECT, &Client::simple_body(4))
        .await;
    assert_eq!(td.status(), 0);
    let rd = r
        .client
        .call(cmd::READ, &Client::read_body(f.file_id(), 0, 10))
        .await;
    assert_eq!(rd.status(), STATUS_NETWORK_NAME_DELETED);
    let lo = r.client.call(cmd::LOGOFF, &Client::simple_body(4)).await;
    assert_eq!(lo.status(), 0);
    let again = r.client.call(cmd::LOGOFF, &Client::simple_body(4)).await;
    assert_eq!(again.status(), STATUS_USER_SESSION_DELETED);
    drop(r.client);
    let summary = r
        .task
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(summary.end, EndReason::ClientClosed);
    assert_eq!(summary.dialect, Some(0x0311));
    assert_eq!(summary.shares, vec!["Public".to_owned()]);
    assert_eq!(summary.sessions.len(), 1);
}

#[tokio::test]
async fn an_open_of_a_connection_that_drops_is_closed_and_reported() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    r.client.tree_connect("Public").await;
    let f = r.client.open("Bienvenue.txt", GENERIC_READ, 0).await;
    assert_eq!(f.status(), 0);
    // Gone without a CLOSE, TREE_DISCONNECT or LOGOFF.
    drop(r.client);
    r.task
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|e| panic!("{e}"));
    let events = r.events.lock();
    assert!(events.iter().any(|e| matches!(
        e,
        SmbEvent::FileClose { path, .. } if path == "\\Bienvenue.txt"
    )));
}

#[tokio::test]
async fn change_notify_pends_then_cleans_up_or_cancels() {
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    r.client.anonymous().await;
    r.client.tree_connect("Public").await;
    let d = r.client.open("", 0x0010_0081, DIRECTORY_FILE).await;
    let fid = d.file_id();
    let mut body = Vec::new();
    body.extend_from_slice(&32u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&4096u32.to_le_bytes());
    body.extend_from_slice(&fid);
    body.extend_from_slice(&0x17u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    let pend = r.client.call(cmd::CHANGE_NOTIFY, &body).await;
    assert_eq!(pend.status(), STATUS_PENDING);
    assert_eq!(pend.flags() & 2, 2, "async");
    let notify_mid = pend.message_id();
    // Close: the pending notify completes with NOTIFY_CLEANUP before the close response.
    let m = r
        .client
        .message(cmd::CLOSE, &Client::close_body(fid, 0), false);
    r.client.send_frame(&m).await;
    let first = r.client.recv().await.remove(0);
    assert_eq!(first.command(), cmd::CHANGE_NOTIFY);
    assert_eq!(first.status(), STATUS_NOTIFY_CLEANUP);
    assert_eq!(first.message_id(), notify_mid);
    let close = r.client.recv().await.remove(0);
    assert_eq!(close.command(), cmd::CLOSE);

    let d = r.client.open("", 0x0010_0081, DIRECTORY_FILE).await;
    let mut body2 = body.clone();
    body2[8..24].copy_from_slice(&d.file_id());
    let pend = r.client.call(cmd::CHANGE_NOTIFY, &body2).await;
    let mid = pend.message_id();
    r.client.message_id = mid;
    let m = r
        .client
        .message(cmd::CANCEL, &Client::simple_body(4), false);
    r.client.send_frame(&m).await;
    let cancelled = r.client.recv().await.remove(0);
    assert_eq!(cancelled.status(), STATUS_CANCELLED);
    assert_eq!(cancelled.message_id(), mid);
}

#[tokio::test]
async fn smb1_multi_protocol_negotiate_upgrades() {
    let mut r = start();
    let mut p = vec![0xFF, b'S', b'M', b'B', 0x72];
    p.resize(32, 0);
    p.push(0);
    let mut bytes = Vec::new();
    for d in [
        "PC NETWORK PROGRAM 1.0",
        "NT LM 0.12",
        "SMB 2.002",
        "SMB 2.???",
    ] {
        bytes.push(2);
        bytes.extend_from_slice(d.as_bytes());
        bytes.push(0);
    }
    p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    p.extend_from_slice(&bytes);
    r.client.send_frame(&p).await;
    let resp = r.client.recv().await.remove(0);
    assert_eq!(resp.command(), 0);
    assert_eq!(le16(resp.body(), 4), 0x02FF);
    assert_eq!(resp.message_id(), 0);
    r.client.message_id = 1;
    let n = r
        .client
        .negotiate(&[0x0202, 0x0210, 0x0300, 0x0302, 0x0311])
        .await;
    assert_eq!(le16(n.body(), 4), 0x0311);
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::Smb1Negotiate { outcome, dialects, .. } if outcome == "upgrade_wildcard" && dialects.len() == 4
    )));

    // NT LM 0.12 only: closed by the illustrative persona.
    let mut r = start();
    let mut p = vec![0xFF, b'S', b'M', b'B', 0x72];
    p.resize(32, 0);
    p.push(0);
    p.extend_from_slice(&12u16.to_le_bytes());
    p.extend_from_slice(b"\x02NT LM 0.12\0");
    r.client.send_frame(&p).await;
    assert!(r.client.recv_frame().await.is_none());
}

#[tokio::test]
async fn smb1_legacy_answer_exposes_native_os() {
    let mut persona = persona();
    persona.smb1.upgrade_wildcard = false;
    persona.smb1.upgrade_2002 = false;
    persona.smb1.fallback = serde_yaml_ng::from_str(
        "action: legacy\ndialect: NT LM 0.12\nflags: 0x98\nflags2: 0xC853\nsecurity_mode: 3\n\
         max_mpx_count: 50\nmax_number_vcs: 1\nmax_buffer_size: 16644\nmax_raw_size: 65536\n\
         session_key: 0\ncapabilities: 0x8001F3FD\nserver_time_zone: -60\nuid: 2048\n\
         guest_action: 1\nunsupported_status: 0xC0000022\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut r = start_with(persona);
    let mut p = vec![0xFF, b'S', b'M', b'B', 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xC8];
    p.resize(32, 0);
    p.push(0);
    p.extend_from_slice(&12u16.to_le_bytes());
    p.extend_from_slice(b"\x02NT LM 0.12\0");
    r.client.send_frame(&p).await;
    let (_, neg) = r
        .client
        .recv_frame()
        .await
        .unwrap_or_else(|| panic!("negotiate"));
    assert_eq!(&neg[..5], &[0xFF, b'S', b'M', b'B', 0x72]);
    assert_eq!(neg[32], 17, "word count");
    assert_eq!(le16(&neg, 33), 0, "dialect index");

    // Session setup (extended security) with the anonymous token.
    let mut s = vec![0xFF, b'S', b'M', b'B', 0x73, 0, 0, 0, 0, 0x18, 0x53, 0xC8];
    s.resize(32, 0);
    s.push(12);
    s.extend_from_slice(&[0xFF, 0, 0, 0]);
    s.extend_from_slice(&16644u16.to_le_bytes());
    s.extend_from_slice(&50u16.to_le_bytes());
    s.extend_from_slice(&0u16.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&4u16.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0x8000_00D4u32.to_le_bytes());
    let mut bytes = b"anon".to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&utf16("Unix\0Samba\0"));
    s.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    s.extend_from_slice(&bytes);
    r.client.send_frame(&s).await;
    let (_, ss) = r
        .client
        .recv_frame()
        .await
        .unwrap_or_else(|| panic!("session setup"));
    assert_eq!(le32(&ss, 5), 0);
    assert_eq!(le16(&ss, 28), 2048, "uid");
    let text = from_utf16(&ss[ss.len() - 2 * 80..]);
    assert!(text.contains("Windows Server 2019 Standard 17763"));
    let ev = events_of(&r);
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Smb1SessionSetup { native_os, native_lan_manager, .. }
            if native_os == "Unix" && native_lan_manager == "Samba"
    )));
}

#[tokio::test]
async fn netbios_session_request() {
    fn name(n: &str) -> Vec<u8> {
        let mut raw = [b' '; 16];
        raw[..n.len()].copy_from_slice(n.as_bytes());
        raw[15] = 0x20;
        let mut out = vec![32u8];
        for b in raw {
            out.push(b'A' + (b >> 4));
            out.push(b'A' + (b & 0x0F));
        }
        out.push(0);
        out
    }
    let mut r = start();
    let mut req = name("FS-STORE-012");
    req.extend_from_slice(&name("POS-07"));
    let mut frame = vec![0x81, 0, 0, req.len() as u8];
    frame.extend_from_slice(&req);
    r.client.send_raw(&frame).await;
    let (kind, _) = r
        .client
        .recv_frame()
        .await
        .unwrap_or_else(|| panic!("reply"));
    assert_eq!(kind, 0x82);
    let n = r.client.negotiate(&[0x0311]).await;
    assert_eq!(n.status(), 0);

    let mut r = start();
    let mut req = name("OTHERHOST");
    req.extend_from_slice(&name("POS-07"));
    let mut frame = vec![0x81, 0, 0, req.len() as u8];
    frame.extend_from_slice(&req);
    r.client.send_raw(&frame).await;
    let (kind, payload) = r
        .client
        .recv_frame()
        .await
        .unwrap_or_else(|| panic!("reply"));
    assert_eq!((kind, payload), (0x83, vec![0x82]));
    assert!(events_of(&r).iter().any(|e| matches!(
        e,
        SmbEvent::NetbiosSession { called_name, calling_name, accepted: false }
            if called_name == "OTHERHOST" && calling_name == "POS-07"
    )));
}

#[tokio::test]
async fn hostile_frames_close_the_connection() {
    // Request before negotiate.
    let mut r = start();
    let m = r.client.message(
        cmd::TREE_CONNECT,
        &Client::tree_connect_body("\\\\a\\b"),
        false,
    );
    r.client.send_frame(&m).await;
    assert!(r.client.recv_frame().await.is_none());
    // Encrypted transform header.
    let mut r = start();
    r.client
        .send_frame(&[0xFD, b'S', b'M', b'B', 0, 0, 0])
        .await;
    assert!(r.client.recv_frame().await.is_none());
    // Frame over the limit.
    let mut r = start();
    r.client.send_raw(&[0, 0xFF, 0xFF, 0xFF]).await;
    assert!(r.client.recv_frame().await.is_none());
    let summary = r
        .task
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(summary.end, EndReason::ServerClosed { .. }));
    assert_eq!(summary.anomalies, 1);
    // Bad compound offset.
    let mut r = start();
    r.client.negotiate(&[0x0311]).await;
    let mut m = r.client.message(cmd::ECHO, &Client::simple_body(4), false);
    m[20..24].copy_from_slice(&13u32.to_le_bytes());
    r.client.send_frame(&m).await;
    assert!(r.client.recv_frame().await.is_none());
}

/// Client side of SMB 3.x encryption for the tests (RustCrypto AES-GCM / AES-CCM).
fn seal(cipher: u16, key: &[u8; 16], nonce: &[u8; 16], sid: u64, plain: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::inout::InOutBuf;
    use aes_gcm::aead::{KeyInit, Nonce};
    use aes_gcm::{AeadInOut, Aes128Gcm};
    type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U16, ccm::consts::U11>;
    let n = if cipher == 1 { 11 } else { 12 };
    let mut t = b"\xfdSMB".to_vec();
    t.extend_from_slice(&[0u8; 16]);
    let mut field = [0u8; 16];
    field[..n].copy_from_slice(&nonce[..n]);
    t.extend_from_slice(&field);
    t.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    t.extend_from_slice(&sid.to_le_bytes());
    let aad = t[20..52].to_vec();
    let mut buf = plain.to_vec();
    let tag = if cipher == 1 {
        let c = Ccm::new_from_slice(key).unwrap_or_else(|_| panic!("key"));
        let n = Nonce::<Ccm>::try_from(&field[..11]).unwrap_or_else(|_| panic!("nonce"));
        c.encrypt_inout_detached(&n, &aad, InOutBuf::from(&mut buf[..]))
            .unwrap_or_else(|_| panic!("seal"))
            .to_vec()
    } else {
        let c = Aes128Gcm::new_from_slice(key).unwrap_or_else(|_| panic!("key"));
        let n = Nonce::<Aes128Gcm>::try_from(&field[..12]).unwrap_or_else(|_| panic!("nonce"));
        c.encrypt_inout_detached(&n, &aad, InOutBuf::from(&mut buf[..]))
            .unwrap_or_else(|_| panic!("seal"))
            .to_vec()
    };
    t[4..20].copy_from_slice(&tag);
    t.extend_from_slice(&buf);
    t
}

fn open_sealed(cipher: u16, key: &[u8; 16], msg: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::inout::InOutBuf;
    use aes_gcm::aead::{KeyInit, Nonce, Tag};
    use aes_gcm::{AeadInOut, Aes128Gcm};
    type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U16, ccm::consts::U11>;
    let aad = msg.get(20..52)?.to_vec();
    let mut buf = msg.get(52..)?.to_vec();
    let ok = if cipher == 1 {
        let c = Ccm::new_from_slice(key).ok()?;
        let n = Nonce::<Ccm>::try_from(&msg[20..31]).ok()?;
        let tag = Tag::<Ccm>::try_from(&msg[4..20]).ok()?;
        c.decrypt_inout_detached(&n, &aad, InOutBuf::from(&mut buf[..]), &tag)
            .is_ok()
    } else {
        let c = Aes128Gcm::new_from_slice(key).ok()?;
        let n = Nonce::<Aes128Gcm>::try_from(&msg[20..32]).ok()?;
        let tag = Tag::<Aes128Gcm>::try_from(&msg[4..20]).ok()?;
        c.decrypt_inout_detached(&n, &aad, InOutBuf::from(&mut buf[..]), &tag)
            .is_ok()
    };
    ok.then_some(buf)
}

/// SMB 3.1.1 encryption: a request in a transform message is decrypted with the
/// client-to-server key, answered in a transform message under the server-to-client key (not
/// signed), and a message that fails authentication closes the connection.
async fn encrypted_session(cipher: u16) {
    let mut r = start();
    let mut contexts = Client::std_contexts();
    contexts[1] = (
        2,
        [1u16, cipher]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect(),
    );
    let neg_body = Client::negotiate_body(&[0x0311], [0x23; 16], &contexts);
    let m = r.client.message(cmd::NEGOTIATE, &neg_body, false);
    let mut h = [0u8; 64];
    sha512_chain(&mut h, &m);
    r.client.send_frame(&m).await;
    let neg = r.client.recv().await.remove(0);
    sha512_chain(&mut h, &neg.raw);
    r.client.dialect = 0x0311;
    let ss = r.client.login(HONEY_USER, HONEY_PASS, Some(h)).await;
    assert_eq!(ss.status(), 0);
    // Keys use the session's pre-authentication hash (up to the final request).
    let preauth = r
        .client
        .session_preauth
        .unwrap_or_else(|| panic!("session preauth"));
    let c2s = kdf(&HONEY_KEY, b"SMBC2SCipherKey\0", &preauth);
    let s2c = kdf(&HONEY_KEY, b"SMBS2CCipherKey\0", &preauth);
    let sid = r.client.session_id;

    let plain = r.client.message(
        cmd::TREE_CONNECT,
        &Client::tree_connect_body("\\\\FS-STORE-012\\Finance"),
        false,
    );
    let sealed = seal(cipher, &c2s, &[0x5A; 16], sid, &plain);
    r.client.send_frame(&sealed).await;
    let (_, resp) = r
        .client
        .recv_frame()
        .await
        .unwrap_or_else(|| panic!("encrypted response"));
    assert_eq!(&resp[..4], b"\xfdSMB", "response is a transform message");
    assert_eq!(le64(&resp, 44), sid);
    assert_eq!(le32(&resp, 36) as usize, resp.len() - 52);
    let inner = open_sealed(cipher, &s2c, &resp).unwrap_or_else(|| panic!("decrypts"));
    assert_eq!(&inner[..4], b"\xfeSMB");
    assert_eq!(le32(&inner, 8), 0, "tree connect succeeds");
    assert_eq!(
        le32(&inner, 16) & 0x8,
        0,
        "encrypted responses are not signed"
    );

    // A tampered message closes the connection.
    let plain = r.client.message(cmd::ECHO, &Client::simple_body(4), false);
    let mut sealed = seal(cipher, &c2s, &[0x5B; 16], sid, &plain);
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    r.client.send_frame(&sealed).await;
    assert!(r.client.recv_frame().await.is_none(), "connection closed");
}

#[tokio::test]
async fn encryption_aes_128_gcm() {
    encrypted_session(2).await;
}

#[tokio::test]
async fn encryption_aes_128_ccm() {
    encrypted_session(1).await;
}
