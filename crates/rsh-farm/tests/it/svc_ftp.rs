#![cfg(feature = "svc-ftp")]
//! End-to-end tests of the `svc-ftp` services (ftp, ftps): a real node, real sockets, the
//! fixtures of `tests/fixtures/svc-ftp/` and the engine personas of `rsh-proto-ftp`.
//!
//! What they prove: the wire comes from the descriptor (two descriptors, two answers; no
//! descriptor, no decoy); credentials and commands are reported; listings, passive transfers
//! and uploads work inside the actor's virtual file system and uploads are stored, never run;
//! hostile names and `SITE EXEC` never reach the host; active mode never connects anywhere;
//! data listeners take only the control peer (unless the descriptor says otherwise) and close
//! at their time limit; limits hold; cancellation ends the session and its data connections;
//! explicit and implicit TLS on control and data; curl interoperates; arbitrary bytes never
//! panic.

use crate::common;
use crate::svc_ftp_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use serde_json::Value;
use sha2::{Digest, Sha256};
use svc_ftp_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Bytes that look like an executable script, to show uploads are stored, never run.
fn payload(n: usize) -> Vec<u8> {
    let mut v = b"#!/bin/sh\ntouch /tmp/rsh-ftp-should-never-exist\n".to_vec();
    v.extend((0..n).map(|i| (i % 251) as u8));
    v.truncate(n);
    v
}

/// A name unique to this run, for host-side existence checks.
fn nonce(tag: &str) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("rsh-ftp-{tag}-{}-{t}", std::process::id())
}

/// Host paths a confused server could have written to for `name`.
fn host_paths(name: &str) -> Vec<std::path::PathBuf> {
    vec![
        std::path::Path::new("/tmp").join(name),
        std::env::temp_dir().join(name),
        crate_dir().join(name),
        std::path::PathBuf::from(name),
    ]
}

fn assert_absent_on_host(name: &str) {
    for p in host_paths(name) {
        assert!(!p.exists(), "{} exists on the host", p.display());
    }
}

// ---------------------------------------------------------------------------------------------
// The wire comes from the descriptor
// ---------------------------------------------------------------------------------------------

/// Greeting, SYST, FEAT, an unknown verb and QUIT, as seen on the wire.
async fn first_contact(variant: Variant) -> Vec<String> {
    let mut farm = ftp_farm(variant).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    let g = c.reply().await;
    assert_eq!(g.code, 220, "{:?}", c.transcript);
    let syst = c.cmd("SYST").await;
    assert_eq!(syst.code, 215);
    let feat = c.cmd("FEAT").await;
    assert_eq!(feat.code, 211);
    let unknown = c.cmd("XYZZY now").await;
    assert_eq!(unknown.code / 100, 5);
    let quit = c.cmd("QUIT").await;
    assert_eq!(quit.code, 221);
    let v = farm.wait_summaries(1).await;
    assert_eq!(commands(&v, "SYST").len(), 1, "{v:?}");
    assert_eq!(commands(&v, "XYZZY").len(), 1);
    assert_eq!(
        str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
        "quit"
    );
    assert_events_valid(&v);
    farm.stop().await;
    c.transcript
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_descriptors_answer_differently_on_the_wire() {
    let kestrel = first_contact(Variant::Kestrel).await;
    let lumen = first_contact(Variant::Lumen).await;
    assert_ne!(kestrel, lumen);
    // Every line is the persona's, with the decoy's identity and the client's address.
    assert_eq!(
        kestrel[0],
        "220 Kestrel FTPd 2.4 at kestrel-01.example.test - hello 127.0.0.1"
    );
    assert!(
        kestrel.contains(&"215 UNIX Type: L8".to_string()),
        "{kestrel:?}"
    );
    assert!(kestrel.contains(&" AUTH TLS".to_string()), "{kestrel:?}");
    assert!(
        kestrel.contains(&"500 Kestrel: what is XYZZY?".to_string()),
        "{kestrel:?}"
    );
    assert_eq!(
        &lumen[..2],
        &["220-Lumen NAS file service", "220 Authorised users only"]
    );
    assert!(
        lumen.contains(&"215 UNIX emulated by Lumen".to_string()),
        "{lumen:?}"
    );
    assert!(lumen.contains(&" MLST Type*;Size*;Modify*;Perm*;UNIX.mode;".to_string()));
    assert!(!lumen.iter().any(|l| l.contains("AUTH TLS")), "{lumen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_descriptor_refuses_the_decoy_with_a_message() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure_ftp(c, None))),
        ..FarmOpts::default()
    })
    .await;
    let decoy = farm.fleet.decoy_with(
        &farm.fleet.decoy2,
        DECOY2_IP,
        ftp_surfaces(Variant::Kestrel),
    );
    let report = farm.apply(vec![decoy]).await;
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert!(
        report.failed[0].1.contains("ftp/illustrative-gateway"),
        "{report:?}"
    );
    assert!(
        farm.node()
            .bound(&Endpoint::tcp(decoy_addr(DECOY2_IP, FTP)))
            .is_none(),
        "an undescribed FTP surface is served"
    );
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Credentials, listings
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_credential_is_reported_and_only_honey_accounts_get_in() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let addr = farm.addr(DECOY_IP, FTP);
    let mut c = Ftp::tcp(addr).await;
    c.reply().await;
    // A honey account that is not allowed on ftp, a wrong password, then the right one.
    let r = c.login(BOB.0, BOB.1).await;
    assert_eq!(r.lines, ["530 Kestrel: access denied"]);
    let r = c.login(ALICE.0, "not-the-password").await;
    assert_eq!(r.code, 530);
    let r = c.login(ALICE.0, ALICE.1).await;
    assert_eq!(r.lines, ["230 Kestrel: welcome alice"]);
    let pwd = c.cmd("PWD").await;
    assert_eq!(pwd.lines, ["257 \"/\" is where you are"]);
    c.cmd("QUIT").await;
    // Anonymous, as the persona's `anonymous` section says.
    let mut a = Ftp::tcp(addr).await;
    a.reply().await;
    let r = a.cmd("USER anonymous").await;
    assert_eq!(r.lines, ["331 Kestrel: guest login, any password"]);
    let r = a.cmd("PASS guest@example.test").await;
    assert_eq!(r.lines, ["230 Kestrel: guest access granted"]);
    let (list, _, done) = passive_read(&mut a, "NLST").await;
    assert_eq!(done.code, 226, "{:?}", a.transcript);
    let names = String::from_utf8_lossy(&list).to_string();
    assert!(
        names.contains("pub") && names.contains("incoming"),
        "{names}"
    );
    a.cmd("QUIT").await;

    let v = farm.wait_summaries(2).await;
    let rejected = credentials(&v, "rejected");
    assert_eq!(rejected.len(), 2, "{rejected:?}");
    assert!(rejected.iter().any(|e| str_at(e, "/user/name") == "bob"));
    let accepted = credentials(&v, "accepted");
    assert_eq!(accepted.len(), 2, "{accepted:?}");
    let alice = accepted
        .iter()
        .find(|e| str_at(e, "/user/name") == "alice")
        .unwrap_or_else(|| panic!("{accepted:?}"));
    assert_eq!(
        alice
            .pointer("/rshoney/credential/honey_account")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(str_at(alice, "/rshoney/credential/mechanism"), "password");
    assert!(
        accepted
            .iter()
            .any(|e| str_at(e, "/user/name") == "anonymous"),
        "{accepted:?}"
    );
    // Every command is an event; passwords are not echoed in the line.
    let pass = commands(&v, "PASS");
    assert_eq!(pass.len(), 4);
    for p in pass {
        assert!(
            !str_at(p, "/rshoney/line/raw").contains("Spring2026!"),
            "{p}"
        );
    }
    assert_events_valid(&v);
    farm.stop().await;
}

/// Honey passwords given at login, inside other commands and as file names never reach a
/// published event or a log line at TRACE level.
/// An uploaded file survives a rebuild of its decoy: the actor overlays live in the node's
/// state store (`shared::overlay`), not in the service instance the reload replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_survive_a_decoy_reload() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &std::path::Path| {
            configure_ftp(c, Some(Variant::Kestrel));
            let copy = dir.join("ftp-service.yaml");
            std::fs::copy(fixtures().join("illustrative-ftp-service.yaml"), &copy)
                .unwrap_or_else(|e| panic!("{e}"));
            c.catalog
                .descriptors
                .entry("ftp".into())
                .or_default()
                .insert("illustrative-gateway".into(), copy);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, ftp_surfaces(Variant::Kestrel))]
        })),
        ..FarmOpts::default()
    })
    .await;
    let body = b"kept across the reload\n".repeat(50);
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    assert_eq!(c.cmd("TYPE I").await.code, 200);
    let (_, done) = passive_write(&mut c, "STOR kept.txt", &body).await;
    assert_eq!(done.code, 226, "{done:?}");
    c.cmd("QUIT").await;
    drop(c);
    let _ = farm.wait_summaries(1).await;

    let path = farm.dir.path().join("ftp-service.yaml");
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
    text.push_str("\n# edited for the reload test\n");
    std::fs::write(&path, text).unwrap_or_else(|e| panic!("{e}"));
    let report = farm
        .node()
        .reload()
        .await
        .unwrap_or_else(|| panic!("no rebuild"));
    assert_eq!(report.changed.len(), 1, "{report:?}");

    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    assert_eq!(c.cmd("TYPE I").await.code, 200);
    let (back, _, done) = passive_read(&mut c, "RETR kept.txt").await;
    assert_eq!(
        done.code, 226,
        "the upload did not survive the reload: {done:?}"
    );
    assert_eq!(back, body);
    c.cmd("QUIT").await;
    drop(c);
    let _ = farm.wait_summaries(2).await;
    farm.stop().await;
}

#[tokio::test]
async fn honey_passwords_never_reach_an_event_or_a_log_line() {
    let logs = TraceLogs::start();
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let addr = farm.addr(DECOY_IP, FTP);
    let mut c = Ftp::tcp(addr).await;
    c.reply().await;
    let _ = c.login(BOB.0, BOB.1).await;
    let _ = c.login(ALICE.0, &format!("{}?", ALICE.1)).await;
    let r = c.login(ALICE.0, ALICE.1).await;
    assert_eq!(r.code, 230, "{:?}", c.transcript);
    let _ = c.cmd(&format!("SITE EXEC echo {}", ALICE.1)).await;
    let _ = c.cmd(&format!("MKD /{}", BOB.1)).await;
    let _ = c.cmd(&format!("RNFR /{}", ALICE.1)).await;
    let _ = c.cmd(&format!("XNOTE {} {}", ALICE.1, BOB.1)).await;
    c.cmd("QUIT").await;
    let _ = farm.wait_summaries(1).await;
    farm.stop().await;
    assert!(
        published_contains(&farm, "[redacted]"),
        "nothing was redacted"
    );
    assert_secrets_absent(&farm, &logs, &[ALICE.1, BOB.1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listings_follow_each_persona() {
    // Kestrel: Unix-style LIST, NLST with the directory prefix, chrooted home.
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    let (list, first, done) = passive_read(&mut c, "LIST").await;
    assert_eq!(first.lines, ["150 Kestrel: listing follows"]);
    assert_eq!(done.lines, ["226 Kestrel: listing done"]);
    let text = String::from_utf8_lossy(&list).to_string();
    assert!(text.starts_with("total "), "{text}");
    assert!(text.contains("\r\n"), "{text:?}");
    let notes = text
        .lines()
        .find(|l| l.ends_with(" notes.txt"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(notes.starts_with("-rw-r--r--"), "{notes}");
    assert!(
        notes.contains(" alice ") && notes.contains(" 34 "),
        "{notes}"
    );
    assert!(text.contains("link-etc -> /etc"), "{text}");
    let (nlst, _, _) = passive_read(&mut c, "NLST .").await;
    let nlst = String::from_utf8_lossy(&nlst).to_string();
    assert!(nlst.lines().any(|l| l.ends_with("backup.tar")), "{nlst}");
    // Kestrel has no MLSD.
    let r = c.cmd("MLSD").await;
    assert_eq!(r.code / 100, 5, "{:?}", c.transcript);
    c.cmd("QUIT").await;
    let v = farm.wait_summaries(1).await;
    let list_ev = commands(&v, "LIST");
    assert_eq!(list_ev.len(), 1);
    assert!(
        list_ev[0].pointer("/rshoney/line/listing").is_some(),
        "{}",
        list_ev[0]
    );
    farm.stop().await;

    // Lumen: DOS-style LIST and MLSD facts, no chroot.
    let mut farm = ftp_farm(Variant::Lumen).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    let r = c.login(ALICE.0, ALICE.1).await;
    assert_eq!(r.lines, ["230 Lumen: logged in"]);
    let (list, first, _) = passive_read(&mut c, "LIST").await;
    assert_eq!(first.code, 125);
    let text = String::from_utf8_lossy(&list).to_string();
    assert!(
        text.lines()
            .any(|l| l.contains("<DIR>") && l.ends_with(" LUMEN")),
        "{text}"
    );
    let (mlsd, _, done) = passive_read(&mut c, "MLSD /LUMEN/Public").await;
    assert_eq!(done.lines, ["226 Lumen: MLSD complete"]);
    let mlsd = String::from_utf8_lossy(&mlsd).to_string();
    let entry = mlsd
        .lines()
        .find(|l| l.ends_with(" report.pdf"))
        .unwrap_or_else(|| panic!("{mlsd}"));
    assert!(entry.starts_with("Type=file;Size=22;Modify="), "{entry}");
    c.cmd("QUIT").await;
    farm.wait_summaries(1).await;
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Passive transfers, captured uploads
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passive_transfers_work_and_uploads_are_stored_never_run() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let addr = farm.addr(DECOY_IP, FTP);
    let mut c = Ftp::tcp(addr).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    assert_eq!(c.cmd("TYPE I").await.code, 200);
    // PASV announces what the persona would: the decoy's own address.
    let (announced, _) = c.pasv().await;
    assert_eq!(announced.ip(), IpAddr::from(DECOY_IP));
    let mut data = data_connect(announced.port()).await;
    c.send_line("RETR notes.txt").await;
    assert_eq!(
        c.reply().await.lines,
        ["150 Kestrel: sending notes.txt (34 bytes)"]
    );
    assert_eq!(read_all(&mut data).await, NOTES.as_bytes());
    assert_eq!(c.reply().await.lines, ["226 Kestrel: sent 34 bytes"]);
    // EPSV.
    let port = c.epsv().await;
    let mut data = data_connect(port).await;
    c.send_line("RETR backup.tar").await;
    assert_eq!(c.reply().await.code, 150);
    assert_eq!(read_all(&mut data).await, b"illustrative archive bytes\n");
    assert_eq!(c.reply().await.code, 226);
    // STOR, APPE, STOU.
    let body = payload(5000);
    let (first, done) = passive_write(&mut c, "STOR upload.sh", &body).await;
    assert_eq!(first.lines, ["150 Kestrel: go ahead"]);
    assert_eq!(done.lines, ["226 Kestrel: stored 5000 bytes"]);
    let more = payload(1000);
    let (_, done) = passive_write(&mut c, "APPE upload.sh", &more).await;
    assert_eq!(done.lines, ["226 Kestrel: appended 1000 bytes"]);
    let (first, done) = passive_write(&mut c, "STOU", b"unique\n").await;
    let unique = first.lines[0]
        .strip_prefix("150 FILE: ")
        .unwrap_or_else(|| panic!("{first:?}"))
        .to_owned();
    assert!(unique.starts_with("kst") && unique.len() == 9, "{unique}");
    assert_eq!(done.code, 226);
    assert_eq!(c.cmd("SIZE upload.sh").await.lines, ["213 6000"]);
    let (back, _, _) = passive_read(&mut c, "RETR upload.sh").await;
    let mut whole = body.clone();
    whole.extend_from_slice(&more);
    assert_eq!(back, whole);
    c.cmd("QUIT").await;
    // The actor's overlay outlives the session (same source, same actor).
    let mut c2 = Ftp::tcp(addr).await;
    c2.reply().await;
    c2.login(ALICE.0, ALICE.1).await;
    assert_eq!(c2.cmd("SIZE upload.sh").await.lines, ["213 6000"]);
    assert_eq!(c2.cmd(&format!("SIZE {unique}")).await.lines, ["213 7"]);
    c2.cmd("QUIT").await;

    let v = farm.wait_summaries(2).await;
    let f = files(&v);
    assert_eq!(f.len(), 3, "{f:?}");
    let stor = f
        .iter()
        .find(|e| str_at(e, "/rshoney/artifact/mode") == "store")
        .unwrap_or_else(|| panic!("{f:?}"));
    assert_eq!(str_at(stor, "/file/hash/sha256"), sha256_hex(&body));
    assert_eq!(str_at(stor, "/file/name"), "/home/alice/upload.sh");
    assert_eq!(str_at(stor, "/rshoney/artifact/origin"), "upload");
    let object = str_at(stor, "/rshoney/artifact/object/sha256");
    assert_eq!(object, sha256_hex(&body));
    assert_eq!(
        farm.object(object).as_deref(),
        Some(body.as_slice()),
        "upload not stored in the recording"
    );
    assert!(
        f.iter()
            .any(|e| str_at(e, "/rshoney/artifact/mode") == "append")
    );
    assert!(
        f.iter()
            .any(|e| str_at(e, "/rshoney/artifact/mode") == "unique")
    );
    // The data connections are part of the session's recording.
    // The two sessions end side by side: take the one that uploaded.
    let uploader = str_at(stor, "/rshoney/session/id");
    let first = summaries(&v)
        .into_iter()
        .find(|s| str_at(s, "/rshoney/session/id") == uploader)
        .unwrap_or_else(|| panic!("no summary"));
    let m = manifest_of(&farm, first);
    let data_streams = m
        .streams
        .iter()
        .filter(|s| s.label.as_deref() == Some("ftp-data"))
        .count();
    assert!(data_streams >= 5, "{:?}", m.streams);
    // Stored, never run.
    assert_absent_on_host("rsh-ftp-should-never-exist");
    let text = farm.node().metrics_text();
    assert_eq!(
        metric_value(&text, "data_connections_accepted"),
        6,
        "{text}"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_are_capped_as_the_descriptors_say() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    c.cmd("TYPE I").await;
    // Under the persona's cap (65536) but over the descriptor's recording cap (32768).
    let big = payload(40_000);
    let (_, done) = passive_write(&mut c, "STOR big.bin", &big).await;
    assert_eq!(done.lines, ["226 Kestrel: stored 40000 bytes"]);
    // Over the persona's cap: aborted with the persona's reply.
    let huge = payload(70_000);
    let (_, done) = passive_write(&mut c, "STOR huge.bin", &huge).await;
    assert_eq!(done.lines, ["552 Kestrel: upload too large"]);
    c.cmd("QUIT").await;
    let v = farm.wait_summaries(1).await;
    let f = files(&v);
    let big_ev = f
        .iter()
        .find(|e| str_at(e, "/file/name").ends_with("/big.bin"))
        .unwrap_or_else(|| panic!("{f:?}"));
    assert_eq!(
        big_ev.pointer("/file/size").and_then(Value::as_u64),
        Some(40_000)
    );
    assert_eq!(
        big_ev
            .pointer("/rshoney/artifact/object/size")
            .and_then(Value::as_u64),
        Some(32_768)
    );
    assert_eq!(
        big_ev
            .pointer("/rshoney/artifact/object/truncated")
            .and_then(Value::as_bool),
        Some(true)
    );
    let stored = farm
        .object(str_at(big_ev, "/rshoney/artifact/object/sha256"))
        .unwrap_or_else(|| panic!("not stored"));
    assert_eq!(&stored[..], &big[..32_768]);
    if let Some(huge_ev) = f
        .iter()
        .find(|e| str_at(e, "/file/name").ends_with("/huge.bin"))
    {
        assert_eq!(
            huge_ev
                .pointer("/rshoney/artifact/complete")
                .and_then(Value::as_bool),
            Some(false),
            "{huge_ev}"
        );
    }
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Attacker bytes never reach the host
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_names_and_site_exec_stay_inside_the_decoy() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    c.cmd("TYPE I").await;
    // Traversal is clamped at the chroot; the host's files are not there.
    let r = c.cmd("CWD ../../../../../../..").await;
    assert_eq!(r.lines, ["250 Kestrel: now in /"]);
    let (_, r, _) = passive_read(&mut c, "RETR ../../../../etc/hosts").await;
    assert_eq!(r.lines, ["550 Kestrel: no such file"]);
    let (_, r, _) = passive_read(&mut c, "RETR /etc/hosts").await;
    assert_eq!(r.code, 550);
    // Following the manifest's symlink gives the decoy's file, never the host's.
    let (passwd, _, _) = passive_read(&mut c, "RETR link-etc/passwd").await;
    if !passwd.is_empty() {
        assert!(passwd.starts_with(b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000"));
    }
    // Uploads and directories with traversal, absolute, odd and long names.
    let escape = nonce("escape");
    let (r, _) = passive_write(
        &mut c,
        &format!("STOR ../../../../../../../tmp/{escape}"),
        b"x",
    )
    .await;
    assert_ne!(r.code, 150, "{:?}", c.transcript);
    let absolute = nonce("abs");
    let (r, _) = passive_write(&mut c, &format!("STOR /tmp/{absolute}"), b"x").await;
    assert_ne!(r.code, 150, "{:?}", c.transcript);
    let dir = nonce("dir");
    c.cmd(&format!("MKD ../../../../tmp/{dir}")).await;
    let long = "A".repeat(300);
    let (r, done) = passive_write(&mut c, &format!("STOR {long}"), b"x").await;
    assert!(r.code >= 500 || done.code >= 500, "{:?}", c.transcript);
    // A name with bytes that are not UTF-8 and a control character.
    let (addr, _) = c.pasv().await;
    let mut d = data_connect(addr.port()).await;
    c.send(b"STOR caf\xe9\x01.txt\r\n").await;
    let first = c.reply().await;
    if first.code == 150 {
        d.write_all(b"odd").await.unwrap_or_else(|e| panic!("{e}"));
        d.shutdown().await.unwrap_or_else(|e| panic!("{e}"));
        drop(d);
        assert_eq!(c.reply().await.code, 226);
    }
    // SITE EXEC is captured and answered from the persona, never run.
    let exec = nonce("exec");
    let r = c.cmd(&format!("SITE EXEC touch /tmp/{exec}")).await;
    assert_eq!(r.lines, ["500 Kestrel: SITE EXEC unknown"]);
    let r = c.cmd("SITE CHMOD 777 notes.txt").await;
    assert_eq!(r.lines, ["200 Kestrel: mode noted"]);
    // A line over the persona's limit.
    let r = c.cmd(&format!("NOOP {}", "B".repeat(600))).await;
    assert_eq!(r.lines, ["500 Kestrel: input line too long"]);
    assert_eq!(c.cmd("NOOP").await.code, 200);
    c.cmd("QUIT").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for name in [&escape, &absolute, &dir, &exec, &long] {
        assert_absent_on_host(name);
    }
    let v = farm.wait_summaries(1).await;
    let site = commands(&v, "SITE");
    assert!(
        site.iter()
            .any(|e| str_at(e, "/rshoney/line/raw").contains(&format!("EXEC touch /tmp/{exec}"))),
        "{site:?}"
    );
    assert!(
        !anomalies(&v, "path_traversal").is_empty(),
        "no traversal anomaly"
    );
    assert!(
        !anomalies(&v, "over_long_line").is_empty(),
        "no over-long anomaly"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_mode_never_connects_anywhere() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    // Listeners on the addresses the commands name: nothing may ever connect to them.
    let v4 = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let p4 = v4.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
    let v6 = TcpListener::bind("[::1]:0").await.ok();
    let p6 = v6
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port());
    // PORT to the client's own address: accepted as the persona says, never dialled.
    let r = c
        .cmd(&format!("PORT 127,0,0,1,{},{}", p4 / 256, p4 % 256))
        .await;
    assert_eq!(r.lines, ["200 Kestrel: PORT ok"]);
    let r = c.cmd("LIST").await;
    assert_eq!(r.lines, ["425 Kestrel: cannot open data connection"]);
    let r = c.cmd(&format!("EPRT |1|127.0.0.1|{p4}|")).await;
    assert_eq!(r.lines, ["200 Kestrel: EPRT ok"]);
    let r = c.cmd("RETR notes.txt").await;
    assert_eq!(r.code, 425);
    let r = c.cmd(&format!("EPRT |1|127.0.0.1|{p4}|")).await;
    assert_eq!(r.code, 200);
    let r = c.cmd("STOR dropped.bin").await;
    assert_eq!(r.code, 425);
    // A third party (bounce, site-to-site): the persona's refusal.
    let r = c.cmd("PORT 192,0,2,55,0,80").await;
    assert_eq!(r.lines, ["500 Kestrel: third-party address refused"]);
    if let Some(p6) = p6 {
        let r = c.cmd(&format!("EPRT |2|::1|{p6}|")).await;
        assert_eq!(r.code, 500, "{:?}", c.transcript);
        let r = c.cmd("LIST").await;
        assert_eq!(r.code / 100, 4);
    }
    // A privileged port.
    let r = c.cmd("PORT 127,0,0,1,0,22").await;
    assert_eq!(r.code, 200);
    assert_eq!(c.cmd("NLST").await.code, 425);
    c.cmd("QUIT").await;
    // Nothing connected.
    let got = tokio::time::timeout(Duration::from_millis(1500), v4.accept()).await;
    assert!(got.is_err(), "the decoy connected to {p4}: {got:?}");
    if let Some(v6) = v6 {
        let got = tokio::time::timeout(Duration::from_millis(200), v6.accept()).await;
        assert!(got.is_err(), "the decoy connected to [::1]: {got:?}");
    }
    let v = farm.wait_summaries(1).await;
    let targets = anomalies(&v, "active_mode_target");
    assert!(targets.len() >= 5, "{targets:?}");
    assert!(
        targets.iter().any(|e| e
            .pointer("/rshoney/anomaly/target_port")
            .and_then(Value::as_u64)
            == Some(u64::from(p4))
            && str_at(e, "/rshoney/anomaly/target_ip") == "127.0.0.1"),
        "{targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|e| str_at(e, "/rshoney/anomaly/target_ip") == "192.0.2.55"
                && e.pointer("/rshoney/anomaly/foreign")
                    .and_then(Value::as_bool)
                    == Some(true)),
        "{targets:?}"
    );
    assert!(!anomalies(&v, "bounce_attempt").is_empty());
    assert!(!anomalies(&v, "privileged_port").is_empty());
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Data listeners
// ---------------------------------------------------------------------------------------------

/// Farm options with every control connection disguised as [`MASKED_PEER`].
fn masked_opts(variant: Variant, max_wait_ms: u64) -> FarmOpts {
    let mut opts = ftp_opts(
        variant,
        Some(Box::new(move |c: &mut NodeConfig| {
            c.frontend.data_listeners.max_wait_ms = max_wait_ms;
        })),
    );
    opts.frontend = Some(Masquerade::new());
    opts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_listeners_take_only_the_control_peer_unless_the_descriptor_says_otherwise() {
    // Kestrel descriptor (`data.any_peer: false`): a connection from another address than
    // the control peer is closed, the listener keeps waiting, then closes at its limit.
    let mut farm = Farm::start(masked_opts(Variant::Kestrel, 1500)).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    let g = c.reply().await;
    assert!(g.lines[0].ends_with("hello 198.51.100.7"), "{g:?}");
    c.login(ALICE.0, ALICE.1).await;
    let (addr, _) = c.pasv().await;
    let mut foreign = data_connect(addr.port()).await;
    c.send_line("LIST").await;
    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(Duration::from_secs(5), foreign.read(&mut buf)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
        "foreign data connection kept: {closed:?}"
    );
    let r = c.reply().await;
    assert_eq!(r.lines, ["425 Kestrel: cannot open data connection"]);
    c.cmd("QUIT").await;
    farm.wait_summaries(1).await;
    let text = farm.node().metrics_text();
    assert!(
        metric_value(&text, "data_connections_foreign_refused") >= 1,
        "{text}"
    );
    assert!(metric_value(&text, "data_listener_timeouts") >= 1, "{text}");
    assert_eq!(
        metric_value(&text, "data_connections_accepted"),
        0,
        "{text}"
    );
    farm.stop().await;

    // Lumen descriptor (`data.any_peer: true`, persona without peer check): served. The
    // persona's fixed announce address is a deployment fact of the system it describes: the
    // decoy announces its own address.
    let mut farm = Farm::start(masked_opts(Variant::Lumen, 5000)).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    let (addr, _) = c.pasv().await;
    assert_eq!(addr.ip(), IpAddr::from(DECOY_IP));
    let mut data = data_connect(addr.port()).await;
    c.send_line("NLST").await;
    assert_eq!(c.reply().await.code, 125);
    let names = String::from_utf8_lossy(&read_all(&mut data).await).to_string();
    assert!(names.contains("LUMEN"), "{names}");
    assert_eq!(c.reply().await.code, 226);
    c.cmd("QUIT").await;
    farm.wait_summaries(1).await;
    let text = farm.node().metrics_text();
    assert_eq!(
        metric_value(&text, "data_connections_accepted"),
        1,
        "{text}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passive_listener_closes_at_its_time_limit() {
    let mut farm = Farm::start(ftp_opts(
        Variant::Kestrel,
        Some(Box::new(|c: &mut NodeConfig| {
            c.frontend.data_listeners.max_wait_ms = 800;
        })),
    ))
    .await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    let (addr, _) = c.pasv().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let late = TcpStream::connect(loopback(addr.port())).await;
    if let Ok(mut s) = late {
        // Whatever answers now is not the listener: nothing is served.
        let mut buf = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
        assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    }
    let r = c.cmd("LIST").await;
    assert_eq!(r.code, 425);
    c.cmd("QUIT").await;
    farm.wait_summaries(1).await;
    let text = farm.node().metrics_text();
    assert_eq!(metric_value(&text, "data_listener_timeouts"), 1, "{text}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_and_line_bounds_come_from_the_descriptor() {
    let mut farm = ftp_farm(Variant::Lumen).await;
    let addr = farm.addr(DECOY_IP, FTP);
    let mut c = Ftp::tcp(addr).await;
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    // `data.max_listeners: 2`.
    c.pasv().await;
    c.pasv().await;
    let r = c.cmd("PASV").await;
    assert_eq!(r.lines, ["421 Lumen: no data port"]);
    c.send_line("QUIT").await;
    // `limits.line_max: 256`, `over_long_line: disconnect`.
    let mut c = Ftp::tcp(addr).await;
    c.reply().await;
    c.send_line(&format!("USER {}", "x".repeat(400))).await;
    let r = c.try_reply().await;
    if let Some(r) = r {
        assert_eq!(r.lines, ["500 Lumen: line rejected"]);
    }
    assert!(c.closed_within(Duration::from_secs(5)).await);
    let v = farm.wait_summaries(2).await;
    assert!(!anomalies(&v, "over_long_line").is_empty());
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_ends_the_session_and_its_data_connections() {
    let mut farm = Farm::start(ftp_opts(
        Variant::Kestrel,
        Some(Box::new(|c: &mut NodeConfig| {
            c.limits.max_session_ms = 2_000;
        })),
    ))
    .await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    let started = tokio::time::Instant::now();
    c.reply().await;
    c.login(ALICE.0, ALICE.1).await;
    let (addr, _) = c.pasv().await;
    let mut data = data_connect(addr.port()).await;
    c.send_line("STOR slow.bin").await;
    assert_eq!(c.reply().await.code, 150);
    data.write_all(b"partial")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // The upload stalls; the node cancels the session at its limit.
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(8), data.read(&mut buf)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "data connection kept: {r:?}"
    );
    assert!(
        c.closed_within(Duration::from_secs(8)).await,
        "control connection kept; {:?}",
        c.transcript
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    let v = farm.wait_summaries(1).await;
    let reason = str_at(summaries(&v)[0], "/rshoney/connection/close_reason");
    assert!(matches!(reason, "max_duration" | "cancelled"), "{reason}");
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_tls_protects_the_control_and_the_data_connections() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    let r = c.cmd("AUTH TLS").await;
    assert_eq!(r.lines, ["234 Kestrel: starting TLS"]);
    c.starttls().await;
    let feat = c.cmd("FEAT").await;
    assert!(
        !feat.lines.iter().any(|l| l.contains("AUTH TLS")),
        "{feat:?}"
    );
    assert_eq!(c.cmd("PBSZ 0").await.lines, ["200 PBSZ=0"]);
    assert_eq!(c.cmd("PROT P").await.lines, ["200 Kestrel: data protected"]);
    let r = c.login(ALICE.0, ALICE.1).await;
    assert_eq!(r.code, 230);
    // ASCII is the default type: the persona converts LF to CRLF on the way out.
    let (bytes, _, _) = passive_read_tls(&mut c, "RETR notes.txt").await;
    assert_eq!(bytes, NOTES.replace('\n', "\r\n").as_bytes());
    assert_eq!(c.cmd("TYPE I").await.code, 200);
    let (bytes, first, done) = passive_read_tls(&mut c, "RETR notes.txt").await;
    assert_eq!(first.code, 150, "{:?}", c.transcript);
    assert_eq!(done.code, 226, "{:?}", c.transcript);
    assert_eq!(bytes, NOTES.as_bytes());
    c.cmd("QUIT").await;
    let v = farm.wait_summaries(1).await;
    let s = summaries(&v)[0];
    assert_eq!(
        s.pointer("/rshoney/connection/tls_upgraded")
            .and_then(Value::as_bool),
        Some(true)
    );
    let tls = of_dataset(&v, "rshoney.tls");
    assert!(tls.len() >= 2, "{tls:?}");
    assert!(
        tls.iter()
            .any(|e| str_at(e, "/rshoney/tls/channel") == "data"),
        "{tls:?}"
    );
    // The credential travelled inside TLS and was still captured.
    assert_eq!(credentials(&v, "accepted").len(), 1);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn implicit_tls_serves_ftps() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tls(farm.addr(DECOY_IP, FTPS)).await;
    let g = c.reply().await;
    assert_eq!(g.code, 220);
    c.cmd("PBSZ 0").await;
    c.cmd("PROT P").await;
    assert_eq!(c.login(ALICE.0, ALICE.1).await.code, 230);
    let (bytes, _, done) = passive_read_tls(&mut c, "LIST").await;
    assert_eq!(done.code, 226, "{:?}", c.transcript);
    assert!(String::from_utf8_lossy(&bytes).contains("notes.txt"));
    c.cmd("QUIT").await;
    let v = farm.wait_summaries(1).await;
    assert_eq!(
        summaries(&v)[0]
            .pointer("/destination/port")
            .and_then(Value::as_u64),
        Some(u64::from(FTPS))
    );
    assert!(!of_dataset(&v, "rshoney.tls").is_empty());
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// A real client
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn curl_downloads_and_uploads_and_its_active_mode_is_never_served() {
    if !curl_speaks("ftp") {
        eprintln!("skipped: no curl with ftp");
        return;
    }
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let addr = farm.addr(DECOY_IP, FTP);
    let base = format!("ftp://127.0.0.1:{}", addr.port());
    let common = |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = [
            "-sS",
            "--max-time",
            "20",
            "--user",
            "alice:Spring2026!",
            "--ftp-skip-pasv-ip",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    };
    // Passive download (EPSV first, as curl does).
    let run = curl(&common(&[&format!("{base}/notes.txt")]), None).await;
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, NOTES.as_bytes());
    // Passive upload, then download it back, with PASV only.
    let body = payload(3000);
    let run = curl(
        &common(&["-T", "-", &format!("{base}/from-curl.bin")]),
        Some(&body),
    )
    .await;
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let run = curl(
        &common(&["--disable-epsv", &format!("{base}/from-curl.bin")]),
        None,
    )
    .await;
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, body);
    // Active mode: curl listens and waits; the decoy never connects.
    let run = curl(
        &common(&[
            "--ftp-port",
            "127.0.0.1",
            "--connect-timeout",
            "5",
            &format!("{base}/notes.txt"),
        ]),
        None,
    )
    .await;
    assert_ne!(run.code, Some(0), "active mode served");
    assert!(run.stdout.is_empty());
    // Explicit TLS, when this curl's TLS library can talk to the decoy.
    let run = curl(
        &common(&["--ssl-reqd", "-k", &format!("{base}/notes.txt")]),
        None,
    )
    .await;
    if curl_tls_unsupported(run.code) {
        eprintln!("curl FTPS part skipped: {}", run.stderr);
    } else {
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(run.stdout, NOTES.as_bytes());
    }
    let v = farm.wait_summaries(5).await;
    assert!(!anomalies(&v, "active_mode_target").is_empty());
    assert!(
        files(&v)
            .iter()
            .any(|f| str_at(f, "/file/hash/sha256") == sha256_hex(&body))
    );
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Arbitrary bytes
// ---------------------------------------------------------------------------------------------

fn hostile_input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048),
        (
            prop::sample::select(vec![
                &b"USER alice\r\nPASS Spring2026!\r\n"[..],
                &b"USER alice\r\nPASS Spring2026!\r\nPASV\r\nLIST\r\nRETR "[..],
                &b"USER alice\r\nPASS Spring2026!\r\nSTOR "[..],
                &b"USER alice\r\nPASS Spring2026!\r\nPORT 127,0,0,1,"[..],
                &b"USER alice\r\nPASS Spring2026!\r\nEPRT |"[..],
                &b"USER alice\r\nPASS Spring2026!\r\nSITE EXEC "[..],
                &b"USER anonymous\r\nPASS x\r\nCWD ../../"[..],
                &b"AUTH TLS\r\n"[..],
                &b"AUTH SSL\r\nPBSZ 0\r\nPROT P\r\n"[..],
                &b"USER \xff\xfe\r\nPASS "[..],
                &b"REST 99999999999999999999\r\nRETR "[..],
            ]),
            prop::collection::vec(any::<u8>(), 0..512),
        )
            .prop_map(|(head, tail)| {
                let mut v = head.to_vec();
                v.extend(tail);
                v
            }),
        prop::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut v = vec![
                0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
            ];
            v.extend(tail);
            v
        }),
    ]
}

#[test]
fn arbitrary_bytes_on_the_ftp_surfaces_never_panic() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            configure_ftp(c, Some(Variant::Kestrel));
            c.limits.max_session_ms = 8_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, ftp_surfaces(Variant::Kestrel))]
        })),
        ..FarmOpts::default()
    }));
    let ports = [FTP, FTPS];
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(hostile_input(), 0..ports.len()), |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a20_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let port = ports[which];
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, port));
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let mut buf = [0u8; 4096];
            if port == FTP {
                let _ = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await;
            }
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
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
            prop_assert!(
                ended.is_ok(),
                "session on {port} did not end for {:?}",
                bytes
            );
            if let Ok(total) = ended {
                prop_assert!(total < 1 << 20, "{total} bytes of replies on {port}");
            }
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v).iter().any(|e| {
                    e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str())
                        && e.pointer("/source/port").and_then(Value::as_u64)
                            == Some(u64::from(peer.port()))
                }) {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} on {port} after {:?}", bytes);
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let events = farm.event_values();
    assert_events_valid(&events);
    for e in of_dataset(&events, "rshoney.line") {
        let raw = str_at(e, "/rshoney/line/raw");
        assert!(raw.len() <= 8192, "raw of {} bytes", raw.len());
    }
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = farm;
    let report = rt.block_on(farm.stop());
    assert!(report.drained, "{report:?}");
}

/// A password line the server finds fault with (here: no CR) is quoted in an anomaly without
/// the password.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anomaly_excerpt_shows_no_password_an_attacker_sent() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, 21)).await;
    let _ = c.reply().await;
    c.send_line("USER eve").await;
    let _ = c.reply().await;
    c.send(b"PASS Atk-Ftp-1\n").await;
    let _ = c.try_reply().await;
    c.send_line("QUIT").await;
    let _ = c.try_reply().await;
    drop(c);
    let _ = farm.wait_summaries(1).await;
    farm.stop().await;

    let (credentials, outside): (Vec<String>, Vec<String>) = farm
        .publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .partition(|p| p.contains("\"rshoney.credential\""));
    assert!(
        credentials.iter().any(|p| p.contains("Atk-Ftp-1")),
        "no credential: {credentials:?}"
    );
    assert!(
        outside.iter().any(|p| p.contains("\"excerpt\"")),
        "no anomaly with an excerpt: {outside:?}"
    );
    for p in &outside {
        assert!(!p.contains("Atk-Ftp-1"), "{p}");
    }
}

/// Commands a client sends behind a slow one and leaves are on record, whether the server
/// still served them or only received them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_sent_behind_a_slow_one_are_recorded_when_the_client_leaves() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let source = crate_dir().join("../rsh-proto-ftp/tests/fixtures/illustrative-kestrel.yaml");
    let mut persona: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&std::fs::read_to_string(source).unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
    let slow: serde_yaml_ng::Value =
        serde_yaml_ng::from_str("SYST: { min_ms: 1500, max_ms: 1500 }")
            .unwrap_or_else(|e| panic!("{e}"));
    persona
        .as_mapping_mut()
        .unwrap_or_else(|| panic!("a mapping"))
        .insert("command_delays".into(), slow);
    let path = dir.path().join("illustrative-slow.yaml");
    std::fs::write(
        &path,
        serde_yaml_ng::to_string(&persona).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut farm = Farm::start(ftp_opts(
        Variant::Kestrel,
        Some(Box::new(move |c: &mut NodeConfig| {
            c.catalog
                .descriptors
                .entry("ftp-persona".into())
                .or_default()
                .insert("illustrative-kestrel".into(), path);
        })),
    ))
    .await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    assert_eq!(c.login("alice", "Spring2026!").await.code, 230);
    c.send(b"SYST\r\nDELE behind-one\r\nMKD behind-two\r\n")
        .await;
    // The client is gone while the first command is still waiting.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(c);
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    farm.stop().await;
    for (verb, argument) in [("DELE", "behind-one"), ("MKD", "behind-two")] {
        let seen = commands(&events, verb);
        assert_eq!(seen.len(), 1, "{verb}: {seen:?}");
        assert_eq!(str_at(seen[0], "/rshoney/line/argument"), argument);
    }
}

/// An upload that holds a password of the persona is marked, by its label in the manifest and
/// by the event that names it; another upload is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_holds_a_persona_password_is_marked() {
    let mut farm = ftp_farm(Variant::Kestrel).await;
    let mut c = Ftp::tcp(farm.addr(DECOY_IP, FTP)).await;
    c.reply().await;
    assert_eq!(c.login(ALICE.0, ALICE.1).await.code, 230);
    assert_eq!(c.cmd("TYPE I").await.code, 200);
    let secret = format!("user={} password={}\n", BOB.0, BOB.1).into_bytes();
    let plain = b"nothing to see\n".to_vec();
    for (name, body) in [("secret.ini", &secret), ("plain.txt", &plain)] {
        let (_, done) = passive_write(&mut c, &format!("STOR {name}"), body).await;
        assert_eq!(done.code, 226, "{done:?}");
    }
    c.cmd("QUIT").await;
    drop(c);
    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    let labels = artifact_labels(&farm, &v);
    for (body, marked) in [(&secret, true), (&plain, false)] {
        let digest = sha256_hex(body);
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
            .filter(|e| {
                e.pointer("/rshoney/artifact/object/sha256")
                    .and_then(Value::as_str)
                    == Some(digest.as_str())
            })
            .collect();
        assert!(!events.is_empty(), "no event names the object");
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
