//! The engine against independent SMB implementations that exercise what `smbclient` alone does
//! not: Samba's `smbtorture`, `smbclient` at every dialect with signing and encryption, and
//! Impacket, all in one small container (`tests/docker/torture/Dockerfile`, image
//! `rsh-proto-smb-torture:1`) talking to the engine on an ephemeral loopback port.
//!
//! The persona is the illustrative file server with oplocks, leases, durable handles and the
//! SMB1 file commands switched on (`illustrative-caching-smb1-overlay.yaml`). Skips cleanly when
//! Docker or the image is missing; never needs the internet at test time.
//!
//! `RSH_SMB_TORTURE="smb2.read smb2.oplock.batch1"` additionally runs the named `smbtorture`
//! tests and prints their output (exploration; they decide nothing).

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::ntlm::NtlmAuth;
use common::*;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smb::persona::Smb1Fallback;
use rsh_proto_smb::{
    AnomalyKind, BasicHandler, CachingScope, MemFs, SmbEvent, SmbFilesystem, SmbPersona,
    serve_connection,
};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-smb-torture:1";

/// One container at a time.
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static RUN: AtomicU32 = AtomicU32::new(0);

/// How a client container reaches the engine's loopback listener (see `docker_smbclient.rs`).
const SERVER_HOST: &str = if cfg!(target_os = "linux") {
    "127.0.0.1"
} else {
    "host.docker.internal"
};

fn docker_ready() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "skipping: docker or image {IMAGE} unavailable (docker build -t {IMAGE} \
             crates/rsh-proto-smb/tests/docker/torture)"
        );
    }
    ok
}

struct Server {
    port: u16,
    events: Events,
    accept: tokio::task::JoinHandle<()>,
}

async fn serve(persona: SmbPersona) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let public: Arc<dyn SmbFilesystem> = Arc::new(
        MemFs::new(t(1_700_000_000), 0x1000)
            .with_writes(16 * 1024 * 1024)
            .with_streams(),
    );
    let finance: Arc<dyn SmbFilesystem> = finance_fs();
    let handler = Arc::new(
        BasicHandler::new(Arc::new(NtlmAuth))
            .with_share("Public", public)
            .with_share("Finance", finance)
            // `smbtorture`'s oplock and lease tests use two connections.
            .with_caching_scope(Arc::new(CachingScope::new()))
            .with_sink(Arc::new(move |_c, e| sink.lock().push(e))),
    );
    let persona = Arc::new(persona);
    let accept = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let (persona, handler) = (persona.clone(), handler.clone());
            tokio::spawn(async move {
                let r =
                    serve_connection(stream, conn, persona, handler, Arc::new(TestEnv::default()))
                        .await;
                if let Err(e) = r {
                    eprintln!("connection ended with {e}");
                }
            });
        }
    });
    Server {
        port,
        events,
        accept,
    }
}

struct Output {
    ok: bool,
    text: String,
}

/// Runs `args` in the client container, removing it if it does not end in time.
async fn client(args: &[&str], limit: Duration) -> Output {
    let name = format!(
        "rsh-proto-smb-torture-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "512m", "--ulimit", "core=1:1",
    ]);
    if cfg!(target_os = "linux") {
        cmd.args(["--network", "host"]);
    }
    cmd.arg(IMAGE).args(args).kill_on_drop(true);
    match tokio::time::timeout(limit, cmd.output()).await {
        Ok(Ok(o)) => Output {
            ok: o.status.success(),
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        },
        Ok(Err(e)) => panic!("docker run: {e}"),
        Err(_) => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            Output {
                ok: false,
                text: format!("timed out after {limit:?}"),
            }
        }
    }
}

/// Runs one `smbtorture` test (or suite) against the `Public` share.
async fn torture(port: u16, test: &str, limit: Duration) -> Output {
    let unc = format!("//{SERVER_HOST}/Public");
    let port = port.to_string();
    let user = format!("RETAIL/{HONEY_USER}%{HONEY_PASS}");
    client(&["smbtorture", &unc, "-p", &port, "-U", &user, test], limit).await
}

#[tokio::test(flavor = "multi_thread")]
async fn exploration_on_request() {
    let Ok(list) = std::env::var("RSH_SMB_TORTURE") else {
        eprintln!("skipping: exploration needs RSH_SMB_TORTURE to name smbtorture tests");
        return;
    };
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    for test in list.split_whitespace() {
        let server = serve(overlay_persona()).await;
        let secs = std::env::var("RSH_SMB_TORTURE_SECS").ok();
        let secs = secs.and_then(|s| s.parse().ok()).unwrap_or(60);
        let out = torture(server.port, test, Duration::from_secs(secs)).await;
        eprintln!("=== {test}: ok={}\n{}", out.ok, out.text);
        if std::env::var_os("RSH_SMB_EVENTS").is_some() {
            for e in server.events.lock().iter() {
                eprintln!("{}", serde_json::to_string(e).unwrap_or_default());
            }
        }
        server.accept.abort();
    }
}

/// The `smbtorture` tests the engine passes with the overlay persona, run one by one. Only
/// functional tests are listed: the suites also hold benchmarks, so a suite is never run
/// whole.
const PASSING: &[&str] = &[
    "raw.open.chained-ntcreatex",
    "smb2.connect",
    "smb2.tcon",
    "smb2.read.eof",
    "smb2.read.dir",
    "smb2.read.access",
    "smb2.rw.rw1",
    "smb2.rw.rw2",
    "smb2.rw.append",
    "smb2.getinfo.qfile_buffercheck",
    "smb2.getinfo.qsec_buffercheck",
    "smb2.getinfo.granted",
    "smb2.compound.compound-break",
    "smb2.compound.create-write-close",
    "smb2.compound.interim1",
    "smb2.compound.interim3",
    "smb2.compound.invalid1",
    "smb2.compound.invalid2",
    "smb2.compound.invalid3",
    "smb2.compound.related1",
    "smb2.compound.related2",
    "smb2.compound.related5",
    "smb2.compound.related6",
    "smb2.compound.related8",
    "smb2.compound.related9",
    "smb2.compound.unrelated1",
    "smb2.create.open",
    "smb2.create.brlocked",
    "smb2.create.multi",
    "smb2.create.delete",
    "smb2.create.leading-slash",
    "smb2.create.mkdir-dup",
    "smb2.dir.find",
    "smb2.dir.many",
    "smb2.dir.sorted",
    "smb2.dir.large-files",
    "smb2.dir.1kfiles_rename",
    "smb2.lease.statopen",
    "smb2.lease.statopen2",
    "smb2.lease.statopen3",
    "smb2.lease.upgrade",
    "smb2.lease.upgrade2",
    "smb2.lease.upgrade3",
    "smb2.lease.duplicate_create",
    "smb2.lease.duplicate_open",
    "smb2.lease.nobreakself",
    "smb2.lease.multibreak",
    "smb2.lease.break",
    "smb2.lease.breaking1",
    "smb2.lease.breaking2",
    "smb2.lease.breaking5",
    "smb2.lease.timeout",
    "smb2.sharemode.sharemode-access",
    "smb2.sharemode.access-sharemode",
    "smb2.oplock.exclusive1",
    "smb2.oplock.exclusive3",
    "smb2.oplock.exclusive9",
    "smb2.oplock.batch1",
    "smb2.oplock.batch2",
    "smb2.oplock.batch5",
    "smb2.oplock.batch7",
    "smb2.oplock.batch22a",
    "smb2.lease.v2_epoch1",
    "smb2.lease.v2_epoch2",
    "smb2.lease.v2_epoch3",
    "smb2.oplock.batch3",
    "smb2.oplock.batch4",
    "smb2.oplock.batch6",
    "smb2.oplock.batch8",
    "smb2.oplock.batch9",
    "smb2.oplock.batch9a",
    "smb2.oplock.batch10",
    "smb2.oplock.batch11",
    "smb2.oplock.batch13",
    "smb2.oplock.batch14",
    "smb2.oplock.batch15",
    "smb2.oplock.batch16",
    "smb2.oplock.batch21",
    "smb2.oplock.batch23",
    "smb2.oplock.batch24",
    "smb2.oplock.batch25",
    "smb2.oplock.batch26",
    "smb2.oplock.exclusive2",
    "smb2.oplock.exclusive4",
    "smb2.oplock.exclusive5",
    "smb2.oplock.levelii500",
    "smb2.oplock.levelii501",
    "smb2.oplock.levelii502",
    "smb2.oplock.statopen1",
    "smb2.durable-open.open-oplock",
    "smb2.durable-open.open-lease",
    "smb2.durable-open.oplock",
    "smb2.durable-open.lease",
    "smb2.durable-open.reopen1",
    "smb2.durable-v2-open.create-blob",
    "smb2.durable-v2-open.open-oplock",
    "smb2.durable-v2-open.open-lease",
    "smb2.durable-v2-open.reopen1",
    "smb2.session.reauth1",
    "smb2.session.reauth2",
    "smb2.session.reauth3",
    "smb2.session.reauth6",
    "smb2.session.two_logoff",
    "smb2.lock.async",
    "smb2.lock.cancel-tdis",
    "smb2.lock.cancel-logoff",
    "smb2.lock.zerobyteread",
    "smb2.lock.truncate",
    "smb2.lease.request",
    "smb2.streams.dir",
    "smb2.streams.io",
    "smb2.streams.names3",
    "smb2.streams.rename",
    "smb2.streams.create-disposition",
    "smb2.streams.zero-byte",
    "smb2.streams.basefile-rename-with-open-stream",
];

#[tokio::test(flavor = "multi_thread")]
async fn smbtorture_passing_tests_still_pass() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let mut failed = Vec::new();
    for test in PASSING {
        let server = serve(overlay_persona()).await;
        let out = torture(server.port, test, Duration::from_secs(60)).await;
        // A test that skips itself proves nothing.
        let skipped = out.text.lines().any(|l| l.starts_with("skip:"));
        if !out.ok || skipped {
            eprintln!("=== {test}\n{}", out.text);
            failed.push(*test);
        }
        server.accept.abort();
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// One `smbclient` session at `dialect`: a listing, a download, an upload read back, and a
/// deletion, with the client's protection set to `protection` ("off", "sign" or "encrypt").
async fn smbclient_session(port: u16, dialect: &str, protection: &str) -> Output {
    let unc = format!("//{SERVER_HOST}/Public");
    let port = port.to_string();
    let user = format!("RETAIL/{HONEY_USER}%{HONEY_PASS}");
    let min = format!("client min protocol={dialect}");
    let max = format!("client max protocol={dialect}");
    let protect = format!("--client-protection={protection}");
    let script = "put /etc/debian_version up.txt; ls; get up.txt /tmp/back.txt; \
                  rename up.txt up2.txt; mkdir d; put /etc/debian_version d\\in.txt; \
                  ls d\\*; del d\\in.txt; rmdir d; del up2.txt; ls";
    // The download must be the upload, byte for byte.
    let shell = "smbclient \"$@\" && cmp /etc/debian_version /tmp/back.txt && echo ROUNDTRIP-OK";
    client(
        &[
            "sh", "-c", shell, "sh", &unc, "-p", &port, "-U", &user, "--option", &min, "--option",
            &max, &protect, "-c", script,
        ],
        Duration::from_secs(40),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn smbclient_every_dialect_signed_and_encrypted() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve(overlay_persona()).await;
    let cases = [
        ("NT1", "off"),
        ("NT1", "sign"),
        ("SMB2_02", "off"),
        ("SMB2_02", "sign"),
        ("SMB2_10", "off"),
        ("SMB2_10", "sign"),
        ("SMB3_00", "sign"),
        ("SMB3_00", "encrypt"),
        ("SMB3_02", "sign"),
        ("SMB3_02", "encrypt"),
        ("SMB3_11", "off"),
        ("SMB3_11", "sign"),
        ("SMB3_11", "encrypt"),
    ];
    let mut failures = Vec::new();
    for (dialect, protection) in cases {
        server.events.lock().clear();
        let out = smbclient_session(server.port, dialect, protection).await;
        let ok = out.ok
            && out.text.contains("ROUNDTRIP-OK")
            && out.text.contains("in.txt")
            && !out.text.contains("NT_STATUS_");
        if !ok {
            let events: Vec<String> = server
                .events
                .lock()
                .iter()
                .rev()
                .take(3)
                .map(|e| serde_json::to_string(e).unwrap_or_default())
                .collect();
            failures.push(format!(
                "== {dialect} {protection} (exit ok: {}):\n{}\nlast events: {events:?}",
                out.ok, out.text
            ));
        }
    }
    server.accept.abort();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Runs a client that only connects to port 445 against the engine over the container's
/// standard input and output: the container has no network, and nothing listens on the host.
const STDIO_BRIDGE: &str = r#"
import os, socket, subprocess, sys, threading

listener = socket.socket()
listener.bind(("127.0.0.1", 445))
listener.listen(1)
client = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=2, stderr=2)
connection, _ = listener.accept()

def upstream():
    while data := connection.recv(65536):
        os.write(1, data)
    os.close(1)

def downstream():
    while data := os.read(0, 65536):
        connection.sendall(data)

up = threading.Thread(target=upstream, daemon=True)
up.start()
threading.Thread(target=downstream, daemon=True).start()
status = client.wait()
up.join(5)
sys.exit(status)
"#;

/// One connection of `smbcacls` over SMB1, signing, to the file `f.txt` of the engine.
async fn smbcacls(persona: SmbPersona, args: &[&str]) -> (Output, Vec<SmbEvent>) {
    let name = format!(
        "rsh-proto-smb-torture-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let user = format!("RETAIL/{HONEY_USER}%{HONEY_PASS}");
    let mut child = tokio::process::Command::new("docker")
        .args([
            "run", "--rm", "-i", "--name", &name, "--memory", "512m", "--ulimit", "core=1:1",
        ])
        .args(["--network", "none", IMAGE, "python3", "-c", STDIO_BRIDGE])
        .args(["smbcacls", "//127.0.0.1/Public", "f.txt", "-U", &user])
        .arg("--option=clientminprotocol=NT1")
        .arg("--option=clientmaxprotocol=NT1")
        .arg("--option=clientsigning=required")
        .arg("--numeric")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("docker run: {e}"));
    let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        panic!("docker run without pipes");
    };
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1024);
    fs.add_file("f.txt", b"hello".to_vec(), t(1_700_000_000))
        .unwrap_or_else(|e| panic!("{e}"));
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let handler = BasicHandler::new(Arc::new(NtlmAuth))
        .with_share("Public", Arc::new(fs))
        .with_sink(Arc::new(move |_c, e| sink.lock().push(e)));
    let served = tokio::spawn(serve_connection(
        tokio::io::join(output, input),
        ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(handler),
        Arc::new(TestEnv::default()),
    ));
    let done = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await;
    let out = match done {
        Ok(Ok(o)) => Output {
            ok: o.status.success(),
            text: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Ok(Err(e)) => panic!("docker run: {e}"),
        Err(_) => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            Output {
                ok: false,
                text: "timed out".into(),
            }
        }
    };
    served.abort();
    let events = events.lock().clone();
    (out, events)
}

/// `smbcacls` reads a security descriptor with `NT_TRANSACT`, and writes a long one in a
/// request that does not fit the server's `MaxBufferSize`, so that it goes on in secondary
/// requests.
#[tokio::test(flavor = "multi_thread")]
async fn samba_splits_and_signs_smb1_transactions() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let persona = |bytes: u32| {
        let mut persona = overlay_persona();
        if let Smb1Fallback::Legacy(l) = &mut persona.smb1.fallback {
            l.max_buffer_size = 1024;
            if let Some(f) = &mut l.files {
                f.max_transaction_bytes = bytes;
            }
        }
        persona
    };
    let (read, _) = smbcacls(persona(65_536), &[]).await;
    assert!(read.ok, "{}", read.text);
    assert!(read.text.contains("REVISION:1"), "{}", read.text);

    // Long enough to need one secondary request: this `smbcacls` sends no second one, to
    // Samba's `smbd` either.
    let mut long = "REVISION:1,OWNER:S-1-5-21-1-2-3-500,GROUP:S-1-5-21-1-2-3-513".to_owned();
    for rid in 1000..1030 {
        long.push_str(&format!(",ACL:S-1-5-21-1-2-3-{rid}:0/0x0/0x001F01FF"));
    }
    let recorded = |events: &[SmbEvent]| {
        events.iter().any(
            |e| matches!(e, SmbEvent::FileModify { operation, .. } if operation == "set_security"),
        )
    };
    // The signed secondary request arrives, verifies, and the function runs on the whole
    // data. What `smbcacls` prints then is not checked: after a split `NT_TRANSACT` it
    // reports `NT_STATUS_INTERNAL_ERROR` whatever the answer, Samba's `smbd` included.
    let (_, events) = smbcacls(persona(65_536), &["-S", &long]).await;
    assert!(recorded(&events), "{events:#?}");
    let bad_signature = events
        .iter()
        .any(|e| matches!(e, SmbEvent::Anomaly { kind, .. } if *kind == AnomalyKind::BadSignature));
    assert!(!bad_signature, "{events:#?}");
    // With no room for secondary requests the same call gets the refusal of a split one,
    // which shows that it was split.
    let (set, events) = smbcacls(persona(0), &["-S", &long]).await;
    assert!(
        set.text.contains("NT_STATUS_NOT_IMPLEMENTED"),
        "{}",
        set.text
    );
    assert!(!recorded(&events), "{events:#?}");
}

/// `rpcclient` reads the account database: who it is, names and SIDs, groups, aliases and
/// their members.
#[tokio::test(flavor = "multi_thread")]
async fn samba_rpcclient_reads_the_directory() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve(directory_persona()).await;
    let user = format!("RETAIL/{HONEY_USER}%{HONEY_PASS}");
    let port = server.port.to_string();
    let run = async |command: &str| {
        client(
            &[
                "rpcclient",
                "-p",
                &port,
                "-U",
                &user,
                SERVER_HOST,
                "-c",
                command,
            ],
            Duration::from_secs(60),
        )
        .await
    };
    let domain = "S-1-5-21-1111111111-222222222-333333333";
    let honey = format!("{domain}-1001");
    for (command, expected) in [
        (
            "getusername".to_owned(),
            vec!["Account Name: honey, Authority Name: FS-EXAMPLE".to_owned()],
        ),
        (
            "lookupnames honey FS-EXAMPLE Cashiers".to_owned(),
            vec![
                format!("honey {honey} (User: 1)"),
                format!("FS-EXAMPLE {domain} (Domain: 3)"),
                format!("Cashiers {domain}-1002 (Domain Group: 2)"),
            ],
        ),
        (
            format!("lookupsids {honey}"),
            vec![format!("{honey} FS-EXAMPLE\\honey (1)")],
        ),
        (
            "queryusergroups 1001".to_owned(),
            vec![
                "group rid:[0x201] attr:[0x7]".to_owned(),
                "group rid:[0x3ea] attr:[0x7]".to_owned(),
            ],
        ),
        (
            "querygroupmem 0x201".to_owned(),
            vec![
                "rid:[0x1f4] attr:[0x7]".to_owned(),
                "rid:[0x3e9] attr:[0x7]".to_owned(),
            ],
        ),
        (
            "queryaliasmem builtin 544".to_owned(),
            vec![format!("sid:[{domain}-500]"), format!("sid:[{honey}]")],
        ),
        (
            "queryaliasmem domain 1003".to_owned(),
            vec![format!("sid:[{honey}]")],
        ),
        (
            format!("queryuseraliases builtin {honey}"),
            vec!["group rid:[0x220]".to_owned()],
        ),
        (
            format!("queryuseraliases domain {honey}"),
            vec!["group rid:[0x3eb]".to_owned()],
        ),
    ] {
        let out = run(&command).await;
        assert!(out.ok, "{command}: {}", out.text);
        for line in expected {
            assert!(out.text.contains(&line), "{command}: {line}: {}", out.text);
        }
    }
    // A group that is not there, and the lookups only a netlogon channel may make.
    for (command, status) in [
        ("querygroupmem 0x999", "NT_STATUS_NO_SUCH_GROUP"),
        ("lookupsids3 S-1-5-32-544", "NT_STATUS_ACCESS_DENIED"),
        ("lookupnames4 honey", "NT_STATUS_ACCESS_DENIED"),
    ] {
        let out = run(command).await;
        assert!(out.text.contains(status), "{command}: {}", out.text);
    }
    // `rpcclient` has no command for `LsarLookupNames3`: Impacket calls it.
    let out = client(
        &[
            "python3",
            "-c",
            LOOKUP_NAMES3,
            SERVER_HOST,
            &port,
            HONEY_USER,
            HONEY_PASS,
        ],
        Duration::from_secs(60),
    )
    .await;
    assert!(out.ok, "{}", out.text);
    for line in [
        format!("honey 1 {honey}"),
        format!("Cashiers 2 {domain}-1002"),
        "nosuch 8 -".to_owned(),
    ] {
        assert!(out.text.contains(&line), "{line}: {}", out.text);
    }
    server.accept.abort();
}

/// Impacket: `LsarLookupNames3` over `\\pipe\\lsarpc`, one line per name.
const LOOKUP_NAMES3: &str = r#"
import sys
from impacket.dcerpc.v5 import transport, lsad, lsat
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED
from impacket.smb3structs import SMB2_DIALECT_21

host, port, user, password = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
t = transport.SMBTransport(host, port, r'\lsarpc', user, password, 'RETAIL')
# Impacket 0.12 cannot open a pipe on a connection that offers directory leasing.
t.preferred_dialect(SMB2_DIALECT_21)
dce = t.get_dce_rpc()
dce.connect()
dce.bind(lsat.MSRPC_UUID_LSAT)
policy = lsad.hLsarOpenPolicy2(dce, MAXIMUM_ALLOWED)['PolicyHandle']
names = ('honey', 'Cashiers', 'nosuch')
try:
    r = lsat.hLsarLookupNames3(dce, policy, names)
except lsat.DCERPCSessionError as e:
    r = e.get_packet()
for name, row in zip(names, r['TranslatedSids']['Sids']):
    use = int(row['Use'])
    sid = row['Sid'].formatCanonical() if use != 8 else '-'
    print(name, use, sid)
"#;
