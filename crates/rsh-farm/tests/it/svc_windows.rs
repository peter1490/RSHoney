#![cfg(feature = "svc-windows")]
//! End-to-end tests of the `svc-windows` services (smb, rdp): a node serving a Windows decoy,
//! driven by a minimal SMB2 client with real NTLMv2 (and the system `smbutil` when present).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::SystemEnv;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::*;
use crate::svc_windows_support::*;

const ALL_DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];

/// A configuration edit that breaks one document reference, for the build-failure tests.
type EditFn = Box<dyn FnOnce(&mut NodeConfig)>;

// ---------------------------------------------------------------------------------------------
// Negotiate and descriptors
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negotiate_answers_from_the_persona_and_reports_fingerprint_material() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    let r = c.negotiate(&ALL_DIALECTS).await;
    assert_eq!(r.status(), status::SUCCESS);
    assert_eq!(r.dialect(), 0x0311);
    assert_eq!(r.server_guid(), GUID_A);
    assert_eq!(r.security_mode(), 0x0001);
    drop(c);
    let v = farm
        .wait_for("negotiate event and summary", |v| {
            !smb_events(v, "NEGOTIATE").is_empty() && !summaries(v).is_empty()
        })
        .await;
    let n = smb_events(&v, "NEGOTIATE")[0];
    let offered: Vec<&str> = n
        .pointer("/rshoney/smb/dialects_offered")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(offered, ["2.0.2", "2.1", "3.0", "3.0.2", "3.1.1"], "{n}");
    assert_eq!(str_at(n, "/rshoney/smb/dialect"), "3.1.1");
    assert_eq!(
        str_at(n, "/rshoney/smb/client_guid"),
        "11111111-1111-1111-1111-111111111111"
    );
    // The request bytes are in the event and stored in full.
    let hexreq = str_at(n, "/rshoney/smb/request_hex");
    assert!(hexreq.starts_with("fe534d42"), "{n}");
    let digest = str_at(n, "/rshoney/smb/request_object/sha256");
    let stored = farm
        .object(digest)
        .unwrap_or_else(|| panic!("negotiate request not stored: {n}"));
    assert_eq!(hex::encode(&stored[..4]), "fe534d42");
    assert_eq!(str_at(n, "/network/protocol"), "smb");
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_descriptors_give_two_different_wire_answers() {
    let mut a = smb_farm().await;
    let mut b = windows_farm_with(smb_surfaces(), "illustrative-smb-service-b.yaml", |_| {}).await;
    let mut ca = SmbClient::tcp(a.addr(DECOY_IP, SMB)).await;
    let mut cb = SmbClient::tcp(b.addr(DECOY_IP, SMB)).await;
    let ra = ca.negotiate(&ALL_DIALECTS).await;
    let rb = cb.negotiate(&ALL_DIALECTS).await;
    assert_eq!((ra.dialect(), rb.dialect()), (0x0311, 0x0302));
    assert_eq!(
        (ra.server_guid().as_str(), rb.server_guid().as_str()),
        (GUID_A, GUID_B)
    );
    assert_eq!((ra.security_mode(), rb.security_mode()), (0x0001, 0x0003));
    // Share remarks come from the persona too (srvsvc enumeration).
    for (c, remark) in [(&mut ca, "Store documents"), (&mut cb, "Shared documents")] {
        assert_eq!(c.anonymous().await.status(), status::SUCCESS);
        let out = share_enum(c).await;
        assert!(
            contains_utf16(&out, remark),
            "{remark} not in the enumeration"
        );
    }
    a.stop().await;
    b.stop().await;
}

/// Binds srvsvc on IPC$ and returns the `NetrShareEnum` level 1 response stub.
async fn share_enum(c: &mut SmbClient) -> Vec<u8> {
    assert_eq!(c.tree_connect("IPC$").await.status(), status::SUCCESS);
    let r = c.create("srvsvc", RW_ACCESS, FILE_OPEN, 0).await;
    assert_eq!(r.status(), status::SUCCESS, "open srvsvc");
    let fid = r.file_id();
    assert_eq!(
        c.write(fid, 0, &srvsvc_bind()).await.status(),
        status::SUCCESS
    );
    let ack = c.read(fid, 0, 4280).await;
    assert_eq!(ack.status(), status::SUCCESS);
    assert_eq!(ack.read_data().get(2), Some(&12), "bind_ack");
    let r = c
        .call(
            cmd::IOCTL,
            &SmbClient::ioctl_body(fid, FSCTL_PIPE_TRANSCEIVE, &share_enum_request(1), 65_536),
        )
        .await;
    assert_eq!(r.status(), status::SUCCESS, "share enumeration");
    r.ioctl_output()
}

async fn check_with(edit: impl FnOnce(&mut NodeConfig)) -> rsh_farm::check::CheckReport {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let mut config = base_config(dir.path(), &fleet);
    configure_windows(&mut config);
    edit(&mut config);
    let decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, smb_surfaces());
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![decoy]),
    );
    rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_builds_the_smb_surface() {
    let report = check_with(|_| {}).await;
    assert!(report.ok, "{report:#?}");
    let d = &report.decoys[0];
    assert_eq!(d.status, "ok", "{d:?}");
    assert_eq!(d.endpoints.len(), 1, "{d:?}");
    assert!(d.warnings.is_empty(), "{d:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_documents_fail_the_build_with_a_clear_message() {
    let cases: Vec<(EditFn, &str)> = vec![
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.descriptors.remove("smb");
            }),
            "descriptor smb/illustrative-gateway is not in the catalogue",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.descriptors.remove("smb-persona");
            }),
            "smb-persona/illustrative-smb-persona-a",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.descriptors.remove("vfs-manifest");
            }),
            "vfs-manifest/illustrative-share-",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.ntlm_personas.clear();
            }),
            "illustrative-ntlm-fs-store",
        ),
    ];
    for (edit, expected) in cases {
        let report = check_with(edit).await;
        let detail = report.decoys[0].detail.clone().unwrap_or_default();
        assert!(
            !report.ok && detail.contains(expected),
            "{expected}: {detail}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_authentication_attempt_is_a_credential_event() {
    let mut farm = smb_farm().await;
    let addr = farm.addr(DECOY_IP, SMB);
    // Wrong password, then the honey password, on one connection.
    let mut c = SmbClient::tcp(addr).await;
    c.negotiate_21().await;
    let (user, domain, pass) = SVC_BACKUP;
    assert_eq!(
        c.login(user, domain, "wrong-password").await.status(),
        status::LOGON_FAILURE
    );
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    // A user that is not an account at all.
    let mut d = SmbClient::tcp(addr).await;
    d.negotiate_21().await;
    assert_eq!(
        d.login("administrator", "RETAIL", "P@ssw0rd")
            .await
            .status(),
        status::LOGON_FAILURE
    );
    drop((c, d));
    let v = farm
        .wait_for("three credential events", |v| {
            of_dataset(v, "rshoney.credential").len() >= 3
        })
        .await;
    let creds = of_dataset(&v, "rshoney.credential");
    let results: Vec<(&str, &str, bool)> = creds
        .iter()
        .map(|e| {
            (
                str_at(e, "/user/name"),
                str_at(e, "/rshoney/credential/result"),
                e.pointer("/rshoney/credential/honey_account")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )
        })
        .collect();
    assert!(
        results.contains(&("svc_backup", "rejected", true)),
        "{results:?}"
    );
    assert!(
        results.contains(&("svc_backup", "accepted", true)),
        "{results:?}"
    );
    assert!(
        results.contains(&("administrator", "rejected", false)),
        "{results:?}"
    );
    for e in &creds {
        assert_eq!(str_at(e, "/rshoney/credential/service"), "smb", "{e}");
        assert_eq!(
            str_at(e, "/rshoney/credential/secret_scheme"),
            "ntlmv2",
            "{e}"
        );
        assert_eq!(
            str_at(e, "/rshoney/credential/workstation"),
            "ATTACKER-PC",
            "{e}"
        );
    }
    let accepted = creds
        .iter()
        .find(|e| str_at(e, "/rshoney/credential/result") == "accepted")
        .unwrap_or_else(|| panic!("no accepted attempt"));
    assert_eq!(
        str_at(accepted, "/rshoney/credential/principal"),
        "RETAIL\\svc_backup"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

/// Honey passwords typed into SMB share and file names and a wrong password never reach a
/// published event or a log line at TRACE level.
#[test]
fn smb_honey_passwords_never_reach_an_event_or_a_log_line() {
    traced_test(|| async {
        let logs = TraceLogs::start();
        let mut farm = smb_farm().await;
        let addr = farm.addr(DECOY_IP, SMB);
        let (user, domain, pass) = SVC_BACKUP;
        let mut c = SmbClient::tcp(addr).await;
        c.negotiate_21().await;
        let _ = c.login(user, domain, &format!("{pass}!")).await;
        assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
        let _ = c.tree_connect(pass).await;
        assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
        let r = c
            .create(
                &format!("Scans\\{pass}.txt"),
                RW_ACCESS,
                FILE_CREATE,
                NON_DIRECTORY_FILE,
            )
            .await;
        if r.status() == status::SUCCESS {
            let fid = r.file_id();
            let _ = c.write(fid, 0, JDOE.1.as_bytes()).await;
            c.close(fid).await;
        }
        let _ = c
            .create(JDOE.1, LIST_ACCESS, FILE_OPEN, DIRECTORY_FILE)
            .await;
        drop(c);
        let _ = farm.wait_summaries(1).await;
        farm.stop().await;
        assert!(
            published_contains(&farm, "[redacted]"),
            "nothing was redacted"
        );
        assert_secrets_absent(&farm, &logs, &[pass, JDOE.1]);
    });
}

/// The same for RDP: the honey password through NLA, a wrong one, and the password as the
/// connection request's cookie.
#[test]
fn rdp_honey_passwords_never_reach_an_event_or_a_log_line() {
    traced_test(|| async {
        let logs = TraceLogs::start();
        let mut farm = rdp_farm("illustrative-rdp-service-refuse.yaml").await;
        let addr = farm.addr(DECOY_IP, RDP);
        let (user, domain, pass) = SVC_BACKUP;
        for (cookie, password) in [(Some(pass), pass), (None, "Winter2026!")] {
            let mut c = RdpClient::tcp(addr).await;
            let cookie = cookie.map(|p| format!("mstshash={p}"));
            assert_eq!(
                c.connect(cookie.as_deref(), proto::HYBRID).await,
                Negotiated::Selected(proto::HYBRID)
            );
            let mut c = c.starttls().await;
            c.nla(user, domain, password).await;
            assert!(c.closed_within(Duration::from_secs(20)).await);
        }
        let _ = farm.wait_summaries(2).await;
        farm.stop().await;
        assert!(
            published_contains(&farm, "[redacted]"),
            "nothing was redacted"
        );
        assert_secrets_absent(&farm, &logs, &[pass]);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anonymous_sessions_reach_what_the_persona_grants() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.anonymous().await.status(), status::SUCCESS);
    // Finance is for authenticated sessions only; ADMIN$ for nobody; Unknown does not exist.
    assert_eq!(
        c.tree_connect("Finance").await.status(),
        status::ACCESS_DENIED
    );
    assert_eq!(
        c.tree_connect("ADMIN$").await.status(),
        status::ACCESS_DENIED
    );
    assert_eq!(
        c.tree_connect("Unknown").await.status(),
        status::BAD_NETWORK_NAME
    );
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let names = c.list("").await;
    for n in ["Readme.txt", "Procedures", "Scans", "IT"] {
        assert!(names.iter().any(|x| x == n), "{n} not in {names:?}");
    }
    let (st, data) = c.read_file("Readme.txt").await;
    assert_eq!(st, status::SUCCESS);
    assert!(data.starts_with(b"Store documents."), "{data:?}");
    drop(c);
    let v = farm.wait_summaries(1).await;
    let creds = of_dataset(&v, "rshoney.credential");
    assert_eq!(creds.len(), 1, "{creds:?}");
    assert_eq!(str_at(creds[0], "/rshoney/credential/outcome"), "anonymous");
    let trees: Vec<(&str, bool)> = smb_events(&v, "TREE_CONNECT")
        .iter()
        .map(|e| {
            (
                str_at(e, "/rshoney/smb/share"),
                e.pointer("/rshoney/smb/accepted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )
        })
        .collect();
    assert_eq!(
        trees,
        [
            ("Finance", false),
            ("ADMIN$", false),
            ("Unknown", false),
            ("Public", true)
        ]
    );
    assert!(!smb_events(&v, "QUERY_DIRECTORY").is_empty());
    let read = smb_events(&v, "READ");
    assert_eq!(str_at(read[0], "/rshoney/smb/path"), "\\Readme.txt");
    let s = smb_events(&v, "SESSION_SUMMARY");
    assert_eq!(s.len(), 1);
    assert_eq!(
        s[0].pointer("/rshoney/smb/shares").cloned(),
        Some(serde_json::json!(["Public"]))
    );
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Files: honeytokens, writes, hostile paths, limits
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_a_honey_file_emits_its_token() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    let (user, domain, pass) = SVC_BACKUP;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    // Another case and separator than the manifest: the share is case-insensitive.
    let (st, data) = c.read_file("it\\VPN-ACCESS.TXT").await;
    assert_eq!(st, status::SUCCESS);
    assert!(data.starts_with(b"VPN: vpn.retail.example"), "{data:?}");
    let (st, _) = c.read_file("it\\VPN-ACCESS.TXT").await;
    assert_eq!(st, status::SUCCESS);
    assert_eq!(c.tree_connect("Finance").await.status(), status::SUCCESS);
    let (st, _) = c.read_file("Budget\\Forecast 2026.csv").await;
    assert_eq!(st, status::SUCCESS);
    drop(c);
    let v = farm.wait_summaries(1).await;
    let tokens = of_dataset(&v, "rshoney.honeytoken");
    // One open and one read per honey file, however often it is read.
    assert_eq!(tokens.len(), 4, "{tokens:?}");
    let public: Vec<&str> = tokens
        .iter()
        .filter(|e| str_at(e, "/rshoney/honeytoken/kind") == "credential")
        .map(|e| str_at(e, "/rshoney/honeytoken/access"))
        .collect();
    assert_eq!(public, ["open", "read"]);
    for t in &tokens {
        assert_eq!(str_at(t, "/rshoney/honeytoken/action"), "emitted", "{t}");
        assert!(
            str_at(t, "/rshoney/honeytoken/planted_in").starts_with("smb:\\\\"),
            "{t}"
        );
    }
    assert!(
        tokens
            .iter()
            .any(|e| str_at(e, "/rshoney/honeytoken/kind") == "document")
    );
    assert_events_valid(&v);
    farm.stop().await;
}

/// A file a client wrote survives a rebuild of its decoy: share overlays live in the node's
/// state store (`shared::overlay`), not in the service instance the reload replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn written_files_survive_a_decoy_reload() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &std::path::Path| {
            configure_windows_with(c, "illustrative-smb-service.yaml");
            let copy = dir.join("smb-service.yaml");
            std::fs::copy(fixtures().join("illustrative-smb-service.yaml"), &copy)
                .unwrap_or_else(|e| panic!("{e}"));
            c.catalog
                .descriptors
                .entry("smb".into())
                .or_default()
                .insert("illustrative-gateway".into(), copy);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, smb_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await;
    let body = b"kept across the reload\r\n".repeat(40);
    let (user, domain, pass) = SVC_BACKUP;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let r = c
        .create(
            "Scans\\kept.txt",
            RW_ACCESS,
            FILE_CREATE,
            NON_DIRECTORY_FILE,
        )
        .await;
    assert_eq!(r.status(), status::SUCCESS);
    let fid = r.file_id();
    assert_eq!(c.write(fid, 0, &body).await.status(), status::SUCCESS);
    c.close(fid).await;
    drop(c);
    let _ = farm.wait_summaries(1).await;

    // A document the service read changes: the decoy is rebuilt.
    let path = farm.dir.path().join("smb-service.yaml");
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
    text.push_str("\n# edited for the reload test\n");
    std::fs::write(&path, text).unwrap_or_else(|e| panic!("{e}"));
    let report = farm
        .node()
        .reload()
        .await
        .unwrap_or_else(|| panic!("no rebuild"));
    assert_eq!(report.changed.len(), 1, "{report:?}");

    // The same actor finds its file in the rebuilt decoy.
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let (st, back) = c.read_file("Scans\\kept.txt").await;
    assert_eq!(st, status::SUCCESS, "the file did not survive the reload");
    assert_eq!(back, body);
    drop(c);
    let _ = farm.wait_summaries(2).await;
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn written_files_stay_in_the_overlay_and_are_stored_not_run() {
    let mut farm = smb_farm().await;
    let addr = farm.addr(DECOY_IP, SMB);
    let payload: Vec<u8> = b"MZ\x90\x00 illustrative dropper"
        .iter()
        .copied()
        .cycle()
        .take(10_000)
        .collect();
    let mut c = SmbClient::tcp(addr).await;
    c.negotiate_21().await;
    let (user, domain, pass) = SVC_BACKUP;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let r = c
        .create(
            "Scans\\update.exe",
            RW_ACCESS,
            FILE_CREATE,
            NON_DIRECTORY_FILE,
        )
        .await;
    assert_eq!(r.status(), status::SUCCESS);
    let fid = r.file_id();
    assert_eq!(
        c.write(fid, 0, &payload[..6000]).await.status(),
        status::SUCCESS
    );
    assert_eq!(
        c.write(fid, 6000, &payload[6000..]).await.status(),
        status::SUCCESS
    );
    // Two ranges of the file are locked in one request.
    let mut lock = Vec::new();
    lock.extend(48u16.to_le_bytes());
    lock.extend(2u16.to_le_bytes());
    lock.extend(0u32.to_le_bytes());
    lock.extend(fid);
    for (offset, length) in [(0u64, 512u64), (4096, 1)] {
        lock.extend(offset.to_le_bytes());
        lock.extend(length.to_le_bytes());
        lock.extend(0x12u32.to_le_bytes()); // exclusive, fail immediately
        lock.extend(0u32.to_le_bytes());
    }
    assert_eq!(c.call(0x000A, &lock).await.status(), status::SUCCESS);
    c.close(fid).await;
    // The writer sees its file.
    let (st, back) = c.read_file("Scans\\update.exe").await;
    assert_eq!(st, status::SUCCESS);
    assert_eq!(back.len(), payload.len());
    drop(c);
    // Another session of another actor does not (private overlays), and nothing reached the
    // host: the share root lists only the manifest.
    let mut other = SmbClient::over(Box::new(
        tokio::net::TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}")),
    ));
    other.negotiate_21().await;
    assert_eq!(other.anonymous().await.status(), status::SUCCESS);
    assert_eq!(other.tree_connect("Public").await.status(), status::SUCCESS);
    let names = other.list("Scans").await;
    let sees_it = names.iter().any(|n| n == "update.exe");
    drop(other);
    let v = farm.wait_summaries(2).await;
    let locks = smb_events(&v, "LOCK");
    assert_eq!(locks.len(), 1, "{locks:?}");
    assert_eq!(str_at(locks[0], "/rshoney/smb/path"), "\\Scans\\update.exe");
    assert_eq!(
        locks[0].pointer("/rshoney/smb/elements"),
        Some(&serde_json::json!(2))
    );
    assert_eq!(
        locks[0].pointer("/rshoney/smb/ranges/1"),
        Some(&serde_json::json!({"offset": 4096, "length": 1, "flags": 0x12}))
    );
    let files = of_dataset(&v, "rshoney.file");
    assert_eq!(files.len(), 1, "{files:?}");
    let f = files[0];
    let sha = hex::encode(Sha256::digest(&payload));
    assert_eq!(str_at(f, "/file/hash/sha256"), sha);
    assert_eq!(str_at(f, "/file/name"), "update.exe");
    assert_eq!(str_at(f, "/file/extension"), "exe");
    assert_eq!(str_at(f, "/rshoney/artifact/via"), "smb");
    assert_eq!(str_at(f, "/rshoney/artifact/origin"), "upload");
    let stored = farm
        .object(str_at(f, "/rshoney/artifact/object/sha256"))
        .unwrap_or_else(|| panic!("upload not stored: {f}"));
    assert_eq!(stored.as_ref(), payload.as_slice());
    // The two sessions of this test come from one address: whether they share an actor is
    // the node's decision. Either way the file lives only in the overlay of that actor.
    let actors: std::collections::BTreeSet<&str> = summaries(&v)
        .iter()
        .map(|e| str_at(e, "/rshoney/actor/id"))
        .collect();
    if actors.len() == 2 {
        assert!(!sees_it, "a private overlay leaked to another actor");
    }
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_stream_is_written_listed_and_captured() {
    const QUERY_INFO: u16 = 16;
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let descriptor = dir.path().join("smb-streams.yaml");
    let text = std::fs::read_to_string(fixtures().join("illustrative-smb-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "manifest: illustrative-share-public\n",
            "manifest: illustrative-share-public\n    alternate_streams: true\n",
        );
    std::fs::write(&descriptor, text).unwrap_or_else(|e| panic!("{e}"));
    let mut farm = windows_farm_with(smb_surfaces(), "illustrative-smb-service.yaml", move |c| {
        c.catalog
            .descriptors
            .entry("smb".into())
            .or_default()
            .insert("illustrative-gateway".into(), descriptor);
    })
    .await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    let (user, domain, pass) = SVC_BACKUP;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let payload = b"MZ illustrative stream";
    let r = c
        .create(
            "notes.txt:payload.exe",
            RW_ACCESS,
            FILE_CREATE,
            NON_DIRECTORY_FILE,
        )
        .await;
    assert_eq!(r.status(), status::SUCCESS);
    let fid = r.file_id();
    assert_eq!(c.write(fid, 0, payload).await.status(), status::SUCCESS);
    c.close(fid).await;
    // The file the stream hangs from exists, empty, and lists it.
    let base = c
        .create("notes.txt", READ_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
        .await;
    assert_eq!(base.status(), status::SUCCESS);
    let fid = base.file_id();
    let mut query = Vec::new();
    query.extend_from_slice(&41u16.to_le_bytes());
    query.extend_from_slice(&[1, 22]); // file information, FileStreamInformation
    query.extend_from_slice(&4096u32.to_le_bytes());
    query.extend_from_slice(&[0; 16]);
    query.extend_from_slice(&fid);
    let streams = c.call(QUERY_INFO, &query).await;
    assert_eq!(streams.status(), status::SUCCESS);
    let listed = streams.output();
    let name = utf16(":payload.exe:$DATA");
    assert!(
        listed.windows(name.len()).any(|w| w == name),
        "stream not listed: {listed:?}"
    );
    c.close(fid).await;
    drop(c);
    let v = farm.wait_summaries(1).await;
    let files = of_dataset(&v, "rshoney.file");
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(str_at(files[0], "/file/name"), "notes.txt:payload.exe");
    assert_eq!(
        str_at(files[0], "/file/hash/sha256"),
        hex::encode(Sha256::digest(payload))
    );
    // The name is parsed by every call that takes it: it is reported once, not once a call.
    let odd: Vec<_> = of_dataset(&v, "rshoney.anomaly")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/anomaly/code") == "vfs_path")
        .collect();
    assert_eq!(odd.len(), 1, "{odd:?}");
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_paths_stay_inside_the_share() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.anonymous().await.status(), status::SUCCESS);
    // A tree connect naming another server is answered locally, never followed.
    assert_eq!(
        c.tree_connect_path("\\\\192.0.2.99\\Public").await.status(),
        status::SUCCESS
    );
    let long = "A".repeat(300);
    let hostile = [
        "..\\..\\..\\etc\\passwd",
        "Procedures\\..\\..\\Readme.txt",
        "\\\\192.0.2.99\\C$\\Windows\\win.ini",
        "C:\\Windows\\win.ini",
        "CON",
        "nul.txt",
        "COM1",
        "Readme.txt:secret",
        "Readme.txt::$INDEX_ALLOCATION",
        "Readme.txt. . .",
        long.as_str(),
    ];
    for p in hostile {
        let r = c.create(p, READ_ACCESS, FILE_OPEN, 0).await;
        // Either refused or the manifest's own file (trailing dots and spaces are stripped
        // as Windows does): never anything outside the share.
        if r.status() == status::SUCCESS {
            assert_eq!(p, "Readme.txt. . .", "{p} opened");
            let fid = r.file_id();
            let d = c.read(fid, 0, 4096).await;
            assert!(d.read_data().starts_with(b"Store documents."));
            c.close(fid).await;
        }
    }
    // Device names and traversal cannot be created either.
    for p in ["CON", "aux.log", "..\\escape.txt"] {
        let r = c
            .create(p, RW_ACCESS, FILE_CREATE, NON_DIRECTORY_FILE)
            .await;
        assert_ne!(r.status(), status::SUCCESS, "{p} created");
    }
    // The session is still usable.
    let (st, _) = c.read_file("Readme.txt").await;
    assert_eq!(st, status::SUCCESS);
    drop(c);
    let v = farm.wait_summaries(1).await;
    let anomalies = of_dataset(&v, "rshoney.anomaly");
    assert!(
        anomalies
            .iter()
            .any(|e| str_at(e, "/rshoney/anomaly/code") == "suspicious_path"),
        "{anomalies:?}"
    );
    assert!(
        anomalies
            .iter()
            .any(|e| str_at(e, "/rshoney/anomaly/code") == "vfs_path"),
        "{anomalies:?}"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_come_from_the_descriptors() {
    let mut farm = smb_farm().await;
    let addr = farm.addr(DECOY_IP, SMB);
    // The share's quota (max_file_size 262144) answers with the descriptor's status.
    let mut c = SmbClient::tcp(addr).await;
    c.negotiate_21().await;
    let (user, domain, pass) = SVC_BACKUP;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let r = c
        .create("big.bin", RW_ACCESS, FILE_CREATE, NON_DIRECTORY_FILE)
        .await;
    assert_eq!(r.status(), status::SUCCESS);
    let fid = r.file_id();
    let chunk = vec![0x41u8; 65_536];
    let mut refused = None;
    for i in 0..6u64 {
        let w = c.write(fid, i * 65_536, &chunk).await;
        if w.status() != status::SUCCESS {
            refused = Some((i, w.status()));
            break;
        }
    }
    assert_eq!(refused, Some((4, status::DISK_FULL)));
    c.close(fid).await;
    // A frame over the persona's max_frame_bytes closes the connection.
    let len = 8_392_704u32 + 1;
    let l = len.to_be_bytes();
    c.send_raw(&[0, l[1], l[2], l[3]]).await;
    assert!(c.closed_within(Duration::from_secs(10)).await);
    let v = farm.wait_summaries(1).await;
    assert!(
        of_dataset(&v, "rshoney.anomaly")
            .iter()
            .any(|e| str_at(e, "/rshoney/anomaly/code") == "frame_too_large"),
        "{v:?}"
    );
    // The partial file is still captured (4 chunks were accepted).
    let files = of_dataset(&v, "rshoney.file");
    assert_eq!(files.len(), 1);
    assert_eq!(
        files[0].pointer("/file/size").and_then(Value::as_u64),
        Some(4 * 65_536)
    );
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Pipes
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_enumeration_over_srvsvc_is_reported() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.anonymous().await.status(), status::SUCCESS);
    let out = share_enum(&mut c).await;
    for s in ["IPC$", "Public", "Finance", "C$", "ADMIN$"] {
        assert!(contains_utf16(&out, s), "{s} not enumerated");
    }
    drop(c);
    let v = farm.wait_summaries(1).await;
    let pipe = smb_events(&v, "CREATE")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/smb/pipe") == "srvsvc")
        .unwrap_or_else(|| panic!("no pipe open event"));
    assert_eq!(str_at(pipe, "/rshoney/smb/file_action"), "open_pipe");
    assert_eq!(smb_events(&v, "RPC_BIND").len(), 1);
    let rpc = smb_events(&v, "RPC");
    assert!(
        rpc.iter()
            .any(|e| str_at(e, "/rshoney/smb/operation").contains("ShareEnum")),
        "{rpc:?}"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Cancellation, hostile input, the host
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_the_smb_session_promptly() {
    let mut farm = smb_farm().await;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.anonymous().await.status(), status::SUCCESS);
    let decoy = farm.fleet.decoy.to_string();
    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    let started = std::time::Instant::now();
    assert!(c.closed_within(Duration::from_secs(10)).await);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let v = farm.wait_summaries(1).await;
    assert_eq!(
        str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
        "cancelled"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

fn hostile_input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        // A valid frame header and SMB2 magic followed by noise.
        proptest::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut m = vec![0xFE, b'S', b'M', b'B'];
            m.extend_from_slice(&tail);
            let l = (m.len() as u32).to_be_bytes();
            let mut f = vec![0, l[1], l[2], l[3]];
            f.extend_from_slice(&m);
            f
        }),
        // A real negotiate, then noise.
        proptest::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut c = SmbClient::over(Box::new(tokio::io::empty()));
            let body =
                SmbClient::negotiate_body(&ALL_DIALECTS, [7; 16], 1, &SmbClient::std_contexts());
            let m = c.message(cmd::NEGOTIATE, &body);
            let l = (m.len() as u32).to_be_bytes();
            let mut f = vec![0, l[1], l[2], l[3]];
            f.extend_from_slice(&m);
            f.extend_from_slice(&tail);
            f
        }),
    ]
}

#[test]
fn arbitrary_bytes_on_the_smb_surface_never_panic() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            configure_windows(c);
            c.limits.max_session_ms = 5_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, smb_surfaces())]
        })),
        ..FarmOpts::default()
    }));
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&hostile_input(), |bytes| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a20_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, SMB));
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let mut buf = [0u8; 4096];
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut total = 0usize;
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break total,
                        Ok(k) => total = total.saturating_add(k),
                    }
                }
            })
            .await;
            prop_assert!(ended.is_ok(), "session did not end for {:?}", bytes);
            if let Ok(total) = ended {
                prop_assert!(total < 1 << 20, "{total} bytes of replies");
            }
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v)
                    .iter()
                    .any(|e| e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str()))
                {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} after {:?}", bytes);
            Ok(())
        })
    });
    let v = farm.event_values();
    assert_events_valid(&v);
    let mut farm = farm;
    rt.block_on(farm.stop());
    if let Err(e) = result {
        panic!("{e}");
    }
}

/// The Windows services never open connections, files or processes on the host (their
/// shipped code names no socket, file or process API).
#[test]
fn windows_sources_open_nothing_on_the_host() {
    let forbidden = [
        "TcpStream",
        "TcpSocket",
        "UdpSocket",
        "tokio::net",
        "std::net::Tcp",
        "reqwest",
        "std::process",
        "tokio::process",
        "Command::new",
        "std::fs",
        "tokio::fs",
        "File::open",
        "File::create",
    ];
    let mut scanned = 0;
    // The family's own modules, then the shared helpers it is built from.
    let files = service_sources(
        &["smb", "rdp"],
        &[
            "windows.rs",
            "overlay.rs",
            "descriptor.rs",
            "pump.rs",
            "credentials.rs",
            "text.rs",
            "auth.rs",
        ],
    );
    for path in files {
        scanned += 1;
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        for (n, line) in text
            .lines()
            .take_while(|l| !l.contains("#[cfg(test)]"))
            .enumerate()
        {
            for f in forbidden {
                assert!(
                    !line.contains(f),
                    "{}:{}: {f} in shipped code",
                    path.display(),
                    n + 1
                );
            }
        }
    }
    assert!(scanned >= 5, "{scanned} files scanned");
}

// ---------------------------------------------------------------------------------------------
// A real client
// ---------------------------------------------------------------------------------------------

/// macOS `smbutil view` against the decoy with the honey account: a real client negotiates,
/// authenticates with NTLMv2 through the farm's NTLM persona and honey accounts (and verifies
/// the signed final SESSION_SETUP response), and tree-connects. Skips when the tool is missing
/// or cannot reach the decoy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smbutil_authenticates_with_the_honey_account_when_installed() {
    let Some(tool) = find_tool("smbutil") else {
        eprintln!("skipped: smbutil not installed");
        return;
    };
    let mut farm = smb_farm().await;
    let addr = farm.addr(DECOY_IP, SMB);
    let (user, domain, pass) = SVC_BACKUP;
    let url = format!("//{domain};{user}:{pass}@127.0.0.1:{}", addr.port());
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(&tool)
            .args(["view", "-N", url.as_str()])
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            eprintln!("skipped: smbutil did not run: {other:?}");
            farm.stop().await;
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    eprintln!(
        "smbutil {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    let mut v = farm.event_values();
    for _ in 0..200 {
        if !summaries(&v).is_empty() || smb_events(&v, "NEGOTIATE").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        v = farm.event_values();
    }
    if smb_events(&v, "NEGOTIATE").is_empty() {
        eprintln!("skipped: smbutil never reached the decoy");
        farm.stop().await;
        return;
    }
    // Fingerprint material of a real client.
    let n = smb_events(&v, "NEGOTIATE")[0];
    assert!(!str_at(n, "/rshoney/smb/client_guid").is_empty(), "{n}");
    // The honey account was accepted through NTLMv2, and the client went on to a tree
    // connect: it accepted the signed SESSION_SETUP response.
    let accepted = of_dataset(&v, "rshoney.credential")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/credential/result") == "accepted")
        .unwrap_or_else(|| panic!("no accepted credential: {v:?}"));
    assert_eq!(str_at(accepted, "/user/name"), user);
    assert_eq!(
        str_at(accepted, "/rshoney/credential/secret_scheme"),
        "ntlmv2"
    );
    assert!(
        smb_events(&v, "TREE_CONNECT")
            .iter()
            .any(|e| e.pointer("/rshoney/smb/accepted") == Some(&Value::Bool(true))),
        "{v:?}"
    );
    if out.status.success() {
        assert!(stdout.contains("Public"), "{stdout}");
    }
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// RDP
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_connection_request_is_answered_per_persona_and_reported() {
    let mut farm = rdp_farm("illustrative-rdp-service-refuse.yaml").await;
    let addr = farm.addr(DECOY_IP, RDP);
    let mut c = RdpClient::tcp(addr).await;
    let all = proto::SSL | proto::HYBRID | proto::HYBRID_EX;
    assert_eq!(
        c.connect(Some("svc_backup"), all).await,
        Negotiated::Selected(proto::HYBRID_EX)
    );
    drop(c);
    // TLS alone: the NLA persona's failure code (HYBRID_REQUIRED_BY_SERVER).
    let mut d = RdpClient::tcp(addr).await;
    assert_eq!(d.connect(None, proto::SSL).await, Negotiated::Failed(5));
    drop(d);
    let v = farm.wait_summaries(2).await;
    let cr = rdp_events(&v, "connection_request");
    assert_eq!(cr.len(), 2, "{cr:?}");
    let with_cookie = cr
        .iter()
        .find(|e| str_at(e, "/rshoney/rdp/cookie") == "svc_backup")
        .unwrap_or_else(|| panic!("no cookie: {cr:?}"));
    assert_eq!(
        with_cookie
            .pointer("/rshoney/rdp/requested_protocols")
            .cloned(),
        Some(serde_json::json!(["ssl", "hybrid", "hybrid_ex"]))
    );
    let stored = farm
        .object(str_at(with_cookie, "/rshoney/rdp/request_object/sha256"))
        .unwrap_or_else(|| panic!("request not stored"));
    // The X.224 TPDU as received: length indicator, then the Connection Request code.
    assert_eq!(stored.get(1), Some(&0xe0), "{stored:02x?}");
    assert!(stored.windows(9).any(|w| w == b"mstshash="));
    let neg = rdp_events(&v, "negotiation");
    let mut outcomes: Vec<(&str, &str)> = neg
        .iter()
        .map(|e| {
            (
                str_at(e, "/rshoney/rdp/selected_protocol"),
                str_at(e, "/rshoney/rdp/failure_code"),
            )
        })
        .collect();
    outcomes.sort();
    assert_eq!(outcomes, [("", "0x00000005"), ("hybrid_ex", "")]);
    // The cookie is a user-name hint: a credential event without a secret.
    let creds = of_dataset(&v, "rshoney.credential");
    assert!(
        creds
            .iter()
            .any(|e| str_at(e, "/rshoney/credential/source") == "cookie_hint"
                && str_at(e, "/user/name") == "svc_backup"),
        "{creds:?}"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_nla_attempts_are_judged_by_the_honey_accounts() {
    let mut farm = rdp_farm("illustrative-rdp-service-refuse.yaml").await;
    let addr = farm.addr(DECOY_IP, RDP);
    let (user, domain, pass) = SVC_BACKUP;
    for password in [pass, "Winter2026!"] {
        let mut c = RdpClient::tcp(addr).await;
        assert_eq!(
            c.connect(None, proto::HYBRID).await,
            Negotiated::Selected(proto::HYBRID)
        );
        let mut c = c.starttls().await;
        c.nla(user, domain, password).await;
        assert!(c.closed_within(Duration::from_secs(20)).await);
    }
    let v = farm.wait_summaries(2).await;
    let nla: Vec<&str> = of_dataset(&v, "rshoney.credential")
        .iter()
        .filter(|e| str_at(e, "/rshoney/credential/source") == "nla_token_exchange")
        .map(|e| str_at(e, "/rshoney/credential/result"))
        .collect();
    let mut nla = nla;
    nla.sort();
    assert_eq!(nla, ["accepted", "rejected"]);
    for e in of_dataset(&v, "rshoney.credential")
        .iter()
        .filter(|e| str_at(e, "/rshoney/credential/source") == "nla_token_exchange")
    {
        assert_eq!(str_at(e, "/rshoney/credential/service"), "rdp");
        assert_eq!(str_at(e, "/rshoney/credential/secret_scheme"), "ntlmv2");
        assert_eq!(str_at(e, "/user/name"), "svc_backup");
    }
    // The TLS handshake was captured with the persona's certificate and reported.
    let tls = of_dataset(&v, "rshoney.tls");
    assert_eq!(tls.len(), 2, "{tls:?}");
    assert!(!str_at(tls[0], "/tls/client/ja4").is_empty(), "{}", tls[0]);
    let start = rdp_events(&v, "credssp")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/rdp/credssp_stage") == "start")
        .unwrap_or_else(|| panic!("no CredSSP start"));
    assert_eq!(str_at(start, "/rshoney/rdp/client_version"), "6");
    assert_events_valid(&v);
    farm.stop().await;
}

/// A production node runs on tokio's default 2 MiB worker stacks, and a stack overflow
/// aborts it. Events are large, so one service function that holds them by value can need
/// megabytes (the SMB telemetry once did): sessions here must fit in a small part of a stack.
#[test]
fn sessions_fit_in_a_small_part_of_a_worker_stack() {
    on_worker_stacks(SMALL_STACK, async {
        let (user, domain, pass) = SVC_BACKUP;
        let mut farm = smb_farm().await;
        let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
        c.negotiate_21().await;
        assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
        assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
        let r = c
            .create(
                "Scans\\note.txt",
                RW_ACCESS,
                FILE_CREATE,
                NON_DIRECTORY_FILE,
            )
            .await;
        assert_eq!(r.status(), status::SUCCESS);
        let fid = r.file_id();
        assert_eq!(c.write(fid, 0, b"text").await.status(), status::SUCCESS);
        c.close(fid).await;
        drop(c);
        let v = farm.wait_summaries(1).await;
        assert_eq!(of_dataset(&v, "rshoney.file").len(), 1, "{v:?}");
        farm.stop().await;

        let mut farm = rdp_farm("illustrative-rdp-service-refuse.yaml").await;
        let mut c = RdpClient::tcp(farm.addr(DECOY_IP, RDP)).await;
        assert_eq!(
            c.connect(None, proto::HYBRID).await,
            Negotiated::Selected(proto::HYBRID)
        );
        let mut c = c.starttls().await;
        c.nla(user, domain, pass).await;
        assert!(c.closed_within(Duration::from_secs(20)).await);
        let v = farm.wait_summaries(1).await;
        assert!(!of_dataset(&v, "rshoney.credential").is_empty(), "{v:?}");
        farm.stop().await;
    });
}

// ---------------------------------------------------------------------------------------------
// RDP hand-over to a twin
// ---------------------------------------------------------------------------------------------

const RDP_TWIN_POOL: &str = "rdp-twin";

/// The real server's stand-in behind the twin's `rdp` service: a banner, then `twin:<line>`.
async fn rdp_twin_server() -> (SocketAddr, Arc<AtomicU32>) {
    use tokio::io::AsyncBufReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let connections = Arc::new(AtomicU32::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                if w.write_all(b"TWIN-RDP\n").await.is_err() {
                    return;
                }
                let mut lines = tokio::io::BufReader::new(r).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if w.write_all(format!("twin:{l}\n").as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, connections)
}

/// A twin pool on the in-memory driver whose `rdp` service is `target`; the node's rules grant
/// a twin to every lab decoy's session. With `stream`, `twins.stream` hands `rdp` surfaces
/// over from the first byte.
fn rdp_twins(target: SocketAddr, stream: bool) -> rsh_farm::config::TwinsSection {
    let kind = serde_json::json!({
        "spec": {
            "kind": RDP_TWIN_POOL,
            "services": [{ "name": "rdp", "port": 3389 }],
            "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                .unwrap_or_else(|e| panic!("{e}")),
            "network": serde_json::to_value(rsh_twin::NetworkAttachment::default())
                .unwrap_or_else(|e| panic!("{e}")),
            "backend": {
                "driver": "docker",
                "image": "illustrative/rdp-twin:latest",
                "read_only_root": true,
                "tmpfs": [],
                "cap_add": [],
                "user": null,
                "hostname": null,
                "env": {},
            },
        },
        "warm": 1,
        "max_twins": 2,
        "session_time_limit_ms": 300_000,
        "session_idle_limit_ms": 60_000,
    });
    let mut section = serde_json::json!({
        "driver": { "kind": "memory", "targets": { "rdp": target.to_string() } },
        "pool": {
            "kinds": [kind],
            "max_total_twins": 2,
            "probe_max_age_ms": 30_000,
            "probe_timeout_ms": 1_000,
            "allow_without_probes": false,
            "destroy_attempts": 2,
            "timeouts": { "ready_poll_ms": 10 },
        },
        "node_rules": [{
            "name": "lab-grant",
            "effect": "grant",
            "when": { "exposure_class_in": ["lab"] },
        }],
        "maintain_interval_ms": 50,
    });
    if stream {
        section["stream"] = serde_json::json!({ "protocols": { "rdp": { "service": "rdp" } } });
    }
    serde_json::from_value(section).unwrap_or_else(|e| panic!("twins section: {e}"))
}

/// A Windows farm whose decoy serves RDP with the twin descriptor and a twin policy.
async fn rdp_twin_farm(target: SocketAddr, stream: bool) -> Farm {
    rdp_twin_farm_with(rdp_twins(target, stream), 1).await
}

/// [`rdp_twin_farm`] of a given `section`, the decoy taking `max_concurrent` twins.
async fn rdp_twin_farm_with(section: rsh_farm::config::TwinsSection, max_concurrent: u32) -> Farm {
    let pool: rsh_core::fleet::TwinPoolSpec = serde_json::from_value(serde_json::json!({
        "name": RDP_TWIN_POOL,
        "hypervisor": "firecracker",
        "image": "illustrative/rdp-twin",
        "image_sha256": "0".repeat(64),
        "min_warm": 1,
        "max_size": 2,
        "idle_timeout_seconds": 60,
        "max_session_seconds": 600,
        "limits": { "vcpus": 1, "memory_mib": 256, "disk_mib": 512, "bandwidth_kbps": 1000 },
    }))
    .unwrap_or_else(|e| panic!("pool spec: {e}"));
    let farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_windows(c);
            c.twins = Some(section);
        })),
        twin_pools: vec![pool],
        decoys_from: Some(Box::new(move |f: &Fleet| {
            let mut d = f.decoy_with(&f.decoy, DECOY_IP, rdp_surfaces());
            d.twin_policy.enabled = true;
            d.twin_policy.pool = Some(RDP_TWIN_POOL.into());
            d.twin_policy.max_concurrent = max_concurrent;
            vec![d]
        })),
        ..FarmOpts::default()
    })
    .await;
    let manager = farm
        .node()
        .twins()
        .unwrap_or_else(|| panic!("no twin manager"))
        .clone();
    for _ in 0..200 {
        if manager.metrics().kinds.values().any(|k| k.warm >= 1) {
            return farm;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("pool never warmed: {:?}", manager.metrics());
}

/// The first line the server sends on a fresh connection, and its answer to `hello`.
async fn twin_exchange(addr: SocketAddr) -> (String, String) {
    use tokio::io::AsyncBufReadExt;
    let s = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = tokio::io::BufReader::new(s);
    let mut banner = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), r.read_line(&mut banner)).await;
    r.get_mut()
        .write_all(b"hello\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut echo = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), r.read_line(&mut echo)).await;
    (banner, echo)
}

/// `after_auth: twin`: an actor's first connection is the engine's even though the node's
/// rules would grant a twin (only a honey logon or the watch list qualifies the RDP
/// hand-over, and the logon is known only after the engine's handshake); after a honey NLA
/// logon, the actor's next connection is relayed to the twin's `rdp` service from the first
/// byte, with attached and detached twin events naming the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_hands_an_authenticated_actor_to_the_twin_on_its_next_connection() {
    let (target, connections) = rdp_twin_server().await;
    let mut farm = rdp_twin_farm(target, false).await;
    let addr = farm.addr(DECOY_IP, RDP);

    // First connection: the engine negotiates (the twin would have sent its banner first).
    let mut c = RdpClient::tcp(addr).await;
    assert_eq!(
        c.connect(None, proto::HYBRID).await,
        Negotiated::Selected(proto::HYBRID)
    );
    let mut c = c.starttls().await;
    let (user, domain, pass) = SVC_BACKUP;
    c.nla(user, domain, pass).await;
    assert!(c.closed_within(Duration::from_secs(20)).await);
    let v = farm.wait_summaries(1).await;
    assert!(
        of_dataset(&v, "rshoney.credential")
            .iter()
            .any(|e| str_at(e, "/rshoney/credential/result") == "accepted"),
        "{v:?}"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 0, "no twin yet");

    // Next connection of the same actor: the twin from the first byte.
    let (banner, echo) = twin_exchange(addr).await;
    assert_eq!(banner, "TWIN-RDP\n");
    assert_eq!(echo, "twin:hello\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    let v = farm.wait_summaries(2).await;
    assert_events_valid(&v);
    let twin = of_dataset(&v, "rshoney.twin");
    for state in ["attached", "detached"] {
        assert!(
            twin.iter()
                .any(|e| str_at(e, "/rshoney/twin/state") == state
                    && str_at(e, "/rshoney/twin/pool") == RDP_TWIN_POOL),
            "{state}: {twin:?}"
        );
    }
    let sums = summaries(&v);
    assert!(
        sums.iter()
            .any(|s| str_at(s, "/rshoney/connection/close_reason") == "twin_relay_ended"),
        "{sums:?}"
    );
    farm.stop().await;
}

/// RDP's own hand-over counts against the pool's quotas: one source holds at most the
/// configured number of twins, and a connection past it stays on the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_relays_to_a_twin_count_against_the_pool_quotas() {
    use tokio::io::AsyncBufReadExt;
    let (target, connections) = rdp_twin_server().await;
    let mut section = rdp_twins(target, false);
    section.pool.quotas.max_grants_per_source = Some(1);
    let mut farm = rdp_twin_farm_with(section, 4).await;
    let addr = farm.addr(DECOY_IP, RDP);

    // A honey logon, on the engine, qualifies the actor.
    let mut c = RdpClient::tcp(addr).await;
    c.connect(None, proto::HYBRID).await;
    let mut c = c.starttls().await;
    let (user, domain, pass) = SVC_BACKUP;
    c.nla(user, domain, pass).await;
    assert!(c.closed_within(Duration::from_secs(20)).await);
    let _ = farm.wait_summaries(1).await;

    // The next connection holds a twin.
    let held = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut held = tokio::io::BufReader::new(held);
    let mut banner = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), held.read_line(&mut banner)).await;
    assert_eq!(banner, "TWIN-RDP\n");

    // A second one of the same source is past the quota: the engine answers it.
    let mut second = RdpClient::tcp(addr).await;
    assert_eq!(
        second.connect(None, proto::HYBRID).await,
        Negotiated::Selected(proto::HYBRID)
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let v = farm
        .wait_for("a refused hand-over", |v| {
            of_dataset(v, "rshoney.twin")
                .iter()
                .any(|e| str_at(e, "/rshoney/twin/state") == "unavailable")
        })
        .await;
    let refused = of_dataset(&v, "rshoney.twin")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/twin/state") == "unavailable")
        .map(|e| str_at(e, "/rshoney/twin/reason").to_owned())
        .unwrap_or_default();
    assert!(refused.contains("quota"), "{refused}");
    drop(second);
    drop(held);
    farm.stop().await;
}

/// `twins.stream` listing `rdp`: the first connection of a session the node's rules qualify
/// at the first byte (here the lab exposure class) goes to the twin from the first byte,
/// before the engine sees anything; the RDP service's own hand-over is not needed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twins_stream_hands_the_first_rdp_connection_to_the_twin() {
    let (target, connections) = rdp_twin_server().await;
    let mut farm = rdp_twin_farm(target, true).await;
    let (banner, echo) = twin_exchange(farm.addr(DECOY_IP, RDP)).await;
    assert_eq!(banner, "TWIN-RDP\n");
    assert_eq!(echo, "twin:hello\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    let twin = of_dataset(&v, "rshoney.twin");
    let attached = twin
        .iter()
        .find(|e| str_at(e, "/rshoney/twin/state") == "attached")
        .unwrap_or_else(|| panic!("{twin:?}"));
    assert_eq!(str_at(attached, "/rshoney/response/basis"), "twin");
    // No engine telemetry: the engine never saw the session.
    assert!(of_dataset(&v, "rshoney.rdp").is_empty(), "{v:?}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_the_rdp_session_promptly() {
    let mut farm = rdp_farm("illustrative-rdp-service-refuse.yaml").await;
    let mut c = RdpClient::tcp(farm.addr(DECOY_IP, RDP)).await;
    c.connect(None, proto::HYBRID).await;
    // The engine now waits for the TLS ClientHello (persona timeout: 15 s).
    let decoy = farm.fleet.decoy.to_string();
    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    let started = std::time::Instant::now();
    assert!(c.closed_within(Duration::from_secs(10)).await);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let v = farm.wait_summaries(1).await;
    assert_eq!(
        str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
        "cancelled"
    );
    farm.stop().await;
}

async fn check_rdp_with(
    rdp_service: &str,
    edit: impl FnOnce(&mut NodeConfig),
) -> rsh_farm::check::CheckReport {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let mut config = base_config(dir.path(), &fleet);
    configure_windows(&mut config);
    if let Some(m) = config.catalog.descriptors.get_mut("rdp") {
        m.insert("illustrative-gateway".into(), fixtures().join(rdp_service));
    }
    edit(&mut config);
    let decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, rdp_surfaces());
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![decoy]),
    );
    rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_check_builds_and_reports_a_twin_without_policy() {
    let report = check_rdp_with("illustrative-rdp-service-refuse.yaml", |_| {}).await;
    assert!(report.ok, "{report:#?}");
    let d = &report.decoys[0];
    assert!(!d.warnings.iter().any(|w| w.contains("twin")), "{d:?}");
    let report = check_rdp_with("illustrative-rdp-service.yaml", |_| {}).await;
    assert!(report.ok, "{report:#?}");
    let d = &report.decoys[0];
    assert!(
        d.warnings.iter().any(|w| w.contains("no twin policy")),
        "{d:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_missing_documents_fail_the_build_with_a_clear_message() {
    let cases: Vec<(EditFn, &str)> = vec![
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.descriptors.remove("rdp");
            }),
            "descriptor rdp/illustrative-gateway is not in the catalogue",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.descriptors.remove("rdp-persona");
            }),
            "rdp-persona/illustrative-windows-server-nla",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.tls_personas.clear();
            }),
            "illustrative-modern",
        ),
        (
            Box::new(|c: &mut NodeConfig| {
                c.catalog.ntlm_personas.clear();
            }),
            "illustrative-ntlm-fs-store",
        ),
    ];
    for (edit, expected) in cases {
        let report = check_rdp_with("illustrative-rdp-service-refuse.yaml", edit).await;
        let detail = report.decoys[0].detail.clone().unwrap_or_default();
        assert!(
            !report.ok && detail.contains(expected),
            "{expected}: {detail}"
        );
    }
}

fn rdp_hostile_input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        // A valid Connection Request asking for TLS and CredSSP, then noise (TLS records).
        proptest::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut f = connection_request(Some("fuzz"), Some(0x0B));
            f.extend_from_slice(&tail);
            f
        }),
        // A TPKT header with noise.
        proptest::collection::vec(any::<u8>(), 0..512).prop_map(|tail| {
            let mut f = tpkt(&tail);
            f.extend_from_slice(&tail);
            f
        }),
    ]
}

#[test]
fn arbitrary_bytes_on_the_rdp_surface_never_panic() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            configure_windows(c);
            if let Some(m) = c.catalog.descriptors.get_mut("rdp") {
                m.insert(
                    "illustrative-gateway".into(),
                    fixtures().join("illustrative-rdp-service-refuse.yaml"),
                );
            }
            c.limits.max_session_ms = 5_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, rdp_surfaces())]
        })),
        ..FarmOpts::default()
    }));
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&rdp_hostile_input(), |bytes| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a30_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, RDP));
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let mut buf = [0u8; 4096];
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut total = 0usize;
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break total,
                        Ok(k) => total = total.saturating_add(k),
                    }
                }
            })
            .await;
            prop_assert!(ended.is_ok(), "session did not end for {:?}", bytes);
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v)
                    .iter()
                    .any(|e| e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str()))
                {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} after {:?}", bytes);
            Ok(())
        })
    });
    let v = farm.event_values();
    assert_events_valid(&v);
    let mut farm = farm;
    rt.block_on(farm.stop());
    if let Err(e) = result {
        panic!("{e}");
    }
}

/// Connections of one source meet in one world, so a file that one holds unshared is refused
/// to the next until that connection ends. Another source has its own world: it sees neither
/// the file nor the hold, or names would leak from one attacker to another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actors_connections_see_each_others_share_modes() {
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure_windows(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, smb_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await;
    let logged_in = async |source: u8, port: u16| {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, source)), port);
        let io = front
            .connect(peer, Endpoint::tcp(decoy_addr(DECOY_IP, SMB)), 64 * 1024)
            .await
            .expect("endpoint not served");
        let mut c = SmbClient::over(Box::new(io));
        c.negotiate_21().await;
        let login = c.login(JDOE.0, "RETAIL", JDOE.1).await;
        assert_eq!(login.status(), status::SUCCESS);
        assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
        c
    };
    let mut unshared = SmbClient::create_body("held.txt", RW_ACCESS, FILE_OPEN_IF, 0);
    // ShareAccess.
    unshared[32..36].fill(0);

    let mut a = logged_in(10, 40_000).await;
    let held = a.call(cmd::CREATE, &unshared).await;
    assert_eq!(held.status(), status::SUCCESS, "create");

    let mut stranger = logged_in(11, 40_000).await;
    let theirs = stranger
        .create("held.txt", RW_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
        .await;
    assert_eq!(theirs.status(), status::NAME_NOT_FOUND);
    let own = stranger.call(cmd::CREATE, &unshared).await;
    assert_eq!(own.status(), status::SUCCESS, "held by another source");

    let mut again = logged_in(10, 40_001).await;
    let refused = again
        .create("held.txt", RW_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
        .await;
    assert_eq!(refused.status(), status::SHARING_VIOLATION);
    // The holder leaves without closing: nothing stays held.
    drop(a);
    let mut released = false;
    for _ in 0..200 {
        let open = again
            .create("held.txt", RW_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
            .await;
        if open.status() == status::SUCCESS {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The other source still holds its own file of that name.
    assert!(
        released,
        "held by the connection that left or by another source"
    );
    farm.stop().await;
}

/// A file written over SMB that holds a password of the persona is marked, by its label in
/// the manifest and by the event that names it; another one is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_written_file_that_holds_a_persona_password_is_marked() {
    let mut farm = smb_farm().await;
    let (user, domain, pass) = SVC_BACKUP;
    let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
    c.negotiate_21().await;
    assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
    assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
    let secret = format!("password={}\n", JDOE.1);
    let plain = "nothing to see\n".to_owned();
    for (name, body) in [("Scans\\secret.ini", &secret), ("Scans\\plain.txt", &plain)] {
        let r = c
            .create(name, RW_ACCESS, FILE_CREATE, NON_DIRECTORY_FILE)
            .await;
        assert_eq!(r.status(), status::SUCCESS, "{name}");
        let fid = r.file_id();
        assert_eq!(
            c.write(fid, 0, body.as_bytes()).await.status(),
            status::SUCCESS
        );
        c.close(fid).await;
    }
    drop(c);
    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    let labels = artifact_labels(&farm, &v);
    for (body, marked) in [(&secret, true), (&plain, false)] {
        let digest = hex::encode(Sha256::digest(body.as_bytes()));
        let of: Vec<&str> = labels
            .iter()
            .filter(|(sha, _)| *sha == digest)
            .map(|(_, l)| l.as_str())
            .collect();
        assert!(!of.is_empty(), "{labels:?}");
        assert!(
            of.iter()
                .all(|l| l.ends_with(";access=credential") == marked),
            "{of:?}"
        );
        let events: Vec<&Value> = v
            .iter()
            .filter(|e| str_at(e, "/rshoney/artifact/object/sha256") == digest)
            .collect();
        assert!(!events.is_empty(), "no event names the object: {v:?}");
        for e in events {
            assert_eq!(
                e.pointer("/rshoney/artifact/access").is_some(),
                marked,
                "{e}"
            );
        }
    }
    farm.stop().await;
}

/// A persona that takes paths as long as the captured server does: a client makes the deepest
/// tree there is on a node whose workers have less stack than freeing it takes, saves it by
/// leaving, comes back to it, and the node is stopped.
#[test]
fn the_deepest_tree_over_smb_does_not_take_the_node_down() {
    const DEEPEST: usize = 2049;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(1536 * 1024)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let run = async {
        let mut farm = Farm::start(FarmOpts {
            configure: Some(Box::new(|c: &mut NodeConfig, dir: &std::path::Path| {
                configure_windows(c);
                let edit = |file: &str, from: &str, to: &str| {
                    let text = std::fs::read_to_string(fixtures().join(file))
                        .unwrap_or_else(|e| panic!("{file}: {e}"));
                    assert!(text.contains(from), "{file}: {from}");
                    let copy = dir.join(file);
                    std::fs::write(&copy, text.replace(from, to))
                        .unwrap_or_else(|e| panic!("{file}: {e}"));
                    copy
                };
                let persona = edit(
                    "illustrative-smb-persona-a.yaml",
                    "\nfiles:\n",
                    "\nfiles:\n  path_limits: { max_name_bytes: 255, max_parent_bytes: 4095 }\n",
                );
                let service = edit(
                    "illustrative-smb-service.yaml",
                    "max_nodes: 1024",
                    "max_nodes: 4096",
                );
                let d = &mut c.catalog.descriptors;
                d.entry("smb-persona".into())
                    .or_default()
                    .insert("illustrative-smb-persona-a".into(), persona);
                d.entry("smb".into())
                    .or_default()
                    .insert("illustrative-gateway".into(), service);
            })),
            decoys_from: Some(Box::new(|f: &Fleet| {
                vec![f.decoy_with(&f.decoy, DECOY_IP, smb_surfaces())]
            })),
            ..FarmOpts::default()
        })
        .await;
        let (user, domain, pass) = SVC_BACKUP;
        let path = |depth: usize| vec!["a"; depth].join("\\");
        let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
        c.negotiate_21().await;
        assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
        assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
        for depth in 1..=DEEPEST {
            let r = c
                .create(&path(depth), LIST_ACCESS, FILE_CREATE, DIRECTORY_FILE)
                .await;
            assert_eq!(r.status(), status::SUCCESS, "depth {depth}");
            c.close(r.file_id()).await;
        }
        drop(c);
        let _ = farm.wait_summaries(1).await;
        let mut c = SmbClient::tcp(farm.addr(DECOY_IP, SMB)).await;
        c.negotiate_21().await;
        assert_eq!(c.login(user, domain, pass).await.status(), status::SUCCESS);
        assert_eq!(c.tree_connect("Public").await.status(), status::SUCCESS);
        let r = c
            .create(&path(DEEPEST), LIST_ACCESS, FILE_OPEN, DIRECTORY_FILE)
            .await;
        assert_eq!(r.status(), status::SUCCESS, "the tree was kept");
        c.close(r.file_id()).await;
        drop(c);
        let _ = farm.wait_summaries(2).await;
        farm.stop().await;
    };
    // The node's tasks run on the workers; a stack overflow there ends the process.
    runtime.block_on(run);
}
