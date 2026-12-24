#![cfg(feature = "svc-shell")]
//! The `ssh` and `telnet` services end to end: a node on ephemeral ports serving a decoy with
//! both surfaces, driven by the system OpenSSH client (skipped when absent) and a minimal
//! Telnet client over the in-memory frontend.

use crate::common;
use crate::svc_shell_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::{Env, SystemEnv};
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_proto_ssh::probe::{Probe, ProbeConfig, build, msg};
use sha2::{Digest, Sha256};
use svc_shell_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn telnet_ep() -> Endpoint {
    Endpoint::tcp(decoy_addr(DECOY_IP, TELNET_PORT))
}

fn ssh_ep() -> Endpoint {
    Endpoint::tcp(decoy_addr(DECOY_IP, SSH_PORT))
}

async fn channel_farm(front: Arc<ChannelFrontend>) -> Farm {
    Farm::start(FarmOpts {
        frontend: Some(front),
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await
}

async fn telnet(
    front: &ChannelFrontend,
    peer: SocketAddr,
) -> TelnetClient<tokio::io::DuplexStream> {
    let io = front
        .connect(peer, telnet_ep(), 256 * 1024)
        .await
        .unwrap_or_else(|| panic!("telnet not served"));
    TelnetClient::new(io)
}

fn peer(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), port)
}

fn sha_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn close_reason(e: &serde_json::Value) -> Option<&str> {
    str_at(e, "/rshoney/connection/close_reason")
}

fn dump(events: &[&serde_json::Value]) -> String {
    events
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telnet_login_commands_files_and_per_actor_worlds() {
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = channel_farm(front.clone()).await;

    // A wrong password is refused.
    let mut t = telnet(&front, peer(9, 40000)).await;
    t.read_until("login: ")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    t.send(b"admin\r").await;
    t.read_until("Password: ")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    t.send(b"not-the-password\r").await;
    t.read_until("Login incorrect")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    drop(t);

    // Actor A, first session: commands answered from the descriptor, a file written.
    let mut t = telnet(&front, peer(7, 40001)).await;
    let banner = t
        .login(USER, PASSWORD)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(banner.ends_with(PROMPT), "{banner:?}");
    assert_eq!(t.command("uname -r").await, "4.9.0-illustrative\r\n");
    assert_eq!(t.command("echo alpha > /tmp/a.txt").await, "");
    assert_eq!(t.command("cat /tmp/a.txt").await, "alpha\r\n");
    assert_eq!(t.command("ls /dev").await.trim_end(), "null  zero");
    t.send(b"exit\r").await;
    assert!(t.wait_closed(10).await, "session 1 did not end");
    farm.wait_summaries(2).await;

    // Actor A again (same source address, another port): the file is still there.
    let mut t = telnet(&front, peer(7, 40002)).await;
    t.login(USER, PASSWORD)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t.command("cat /tmp/a.txt").await, "alpha\r\n");
    t.send(b"exit\r").await;
    assert!(t.wait_closed(10).await);

    // Actor B: its own world.
    let mut t = telnet(&front, peer(8, 40003)).await;
    t.login("operator", "battery-staple")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let out = t.command("cat /tmp/a.txt").await;
    assert!(out.contains("No such file or directory"), "{out:?}");
    t.send(b"exit\r").await;
    assert!(t.wait_closed(10).await);

    let events = farm.wait_summaries(4).await;
    assert_events_valid(&events);
    assert!(
        summaries(&events).len() >= 4,
        "{}",
        dump(&summaries(&events))
    );

    // Credentials: the refused one and the accepted honey and non-honey ones.
    let creds = of_dataset(&events, "rshoney.credential");
    let results: Vec<_> = creds
        .iter()
        .map(|c| {
            (
                str_at(c, "/user/name").unwrap_or(""),
                str_at(c, "/rshoney/credential/result").unwrap_or(""),
                c.pointer("/rshoney/credential/honey_account")
                    .and_then(serde_json::Value::as_bool),
                str_at(c, "/rshoney/credential/service").unwrap_or(""),
            )
        })
        .collect();
    assert!(
        results.contains(&("admin", "rejected", Some(true), "telnet")),
        "{results:?}"
    );
    assert!(
        results.contains(&("admin", "accepted", Some(true), "telnet")),
        "{results:?}"
    );
    assert!(
        results.contains(&("operator", "accepted", Some(false), "telnet")),
        "{results:?}"
    );

    // Commands, with their output stored.
    let commands = of_dataset(&events, "rshoney.command");
    let uname = commands
        .iter()
        .find(|c| str_at(c, "/process/command_line") == Some("uname -r"))
        .unwrap_or_else(|| panic!("no uname command event: {}", dump(&commands)));
    let out = str_at(uname, "/rshoney/command/output/sha256")
        .unwrap_or_else(|| panic!("no output object: {uname}"));
    assert_eq!(
        farm.object(out).as_deref(),
        Some(&b"4.9.0-illustrative\n"[..])
    );
    assert!(
        commands
            .iter()
            .any(|c| { str_at(c, "/process/command_line") == Some("echo alpha > /tmp/a.txt") })
    );

    // The written file, with its content stored.
    let files = of_dataset(&events, "rshoney.file");
    let f = files
        .iter()
        .find(|f| str_at(f, "/file/path") == Some("/tmp/a.txt"))
        .unwrap_or_else(|| panic!("no file event: {}", dump(&files)));
    let digest = sha_hex(b"alpha\n");
    assert_eq!(str_at(f, "/file/hash/sha256"), Some(digest.as_str()), "{f}");
    assert_eq!(farm.object(&digest).as_deref(), Some(&b"alpha\n"[..]));
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_login_exec_files_events_and_host_key_across_restart() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let state = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let state_dir = state.path().to_path_buf();
    let sd = state_dir.clone();
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            shell_catalog(c);
            c.node.state_dir = Some(sd);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();

    // A wrong password is refused.
    let r = ssh.exec(port, USER, "not-the-password", false, "id").await;
    assert_eq!(r.status, Some(255), "{r:?}");
    assert!(r.stderr.contains("Permission denied"), "{r:?}");

    // Honey login, exec: output from the descriptor's facts and the actor's filesystem.
    let r = ssh
        .exec(
            port,
            USER,
            PASSWORD,
            false,
            "uname -r; echo payload-1 > /tmp/dropped.sh; cat /tmp/dropped.sh",
        )
        .await;
    assert_eq!(r.status, Some(0), "{r:?}");
    assert_eq!(r.stdout, "4.9.0-illustrative\npayload-1\n", "{r:?}");

    // Same actor, next session: the file persisted.
    farm.wait_summaries(2).await;
    let r = ssh
        .exec(port, USER, PASSWORD, true, "cat /tmp/dropped.sh; id")
        .await;
    assert_eq!(r.status, Some(0), "{r:?}");
    assert_eq!(r.stdout, "payload-1\nuid=0(root) gid=0(root)\n", "{r:?}");

    let events = farm.wait_summaries(3).await;
    assert_events_valid(&events);
    let creds = of_dataset(&events, "rshoney.credential");
    let ssh_creds: Vec<_> = creds
        .iter()
        .filter(|c| str_at(c, "/rshoney/credential/service") == Some("ssh"))
        .collect();
    assert!(
        ssh_creds.iter().any(|c| {
            str_at(c, "/rshoney/credential/result") == Some("rejected")
                && c.pointer("/rshoney/credential/honey_account")
                    == Some(&serde_json::Value::Bool(true))
        }),
        "{}",
        dump(&ssh_creds.iter().map(|c| **c).collect::<Vec<_>>())
    );
    assert!(
        ssh_creds
            .iter()
            .filter(|c| str_at(c, "/rshoney/credential/result") == Some("accepted"))
            .count()
            >= 2
    );
    // Client fingerprint material: identification string and key-exchange proposal.
    let ssh_events = of_dataset(&events, "rshoney.ssh");
    let ident = ssh_events
        .iter()
        .find_map(|e| str_at(e, "/rshoney/ssh/client_version"))
        .unwrap_or_else(|| panic!("no client identification: {}", dump(&ssh_events)));
    assert!(ident.starts_with("SSH-2.0-OpenSSH"), "{ident}");
    let kex = ssh_events
        .iter()
        .find(|e| e.pointer("/rshoney/ssh/kex").is_some())
        .unwrap_or_else(|| panic!("no kex proposal: {}", dump(&ssh_events)));
    assert!(str_at(kex, "/rshoney/ssh/hassh").is_some_and(|h| h.len() == 32));
    let raw = str_at(kex, "/rshoney/ssh/kex/raw/sha256")
        .unwrap_or_else(|| panic!("kex proposal not stored: {kex}"));
    assert!(farm.object(raw).is_some_and(|b| b.first() == Some(&20)));
    // The command and the dropped file.
    let commands = of_dataset(&events, "rshoney.command");
    assert!(
        commands.iter().any(|c| str_at(c, "/process/command_line")
            == Some("uname -r; echo payload-1 > /tmp/dropped.sh; cat /tmp/dropped.sh")),
        "{}",
        dump(&commands)
    );
    let files = of_dataset(&events, "rshoney.file");
    let digest = sha_hex(b"payload-1\n");
    assert!(
        files
            .iter()
            .any(|f| str_at(f, "/file/path") == Some("/tmp/dropped.sh")
                && str_at(f, "/file/hash/sha256") == Some(digest.as_str())),
        "{}",
        dump(&files)
    );
    assert_eq!(farm.object(&digest).as_deref(), Some(&b"payload-1\n"[..]));
    let ssh_summaries: Vec<_> = summaries(&events)
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/connection/engine") == Some("ssh"))
        .collect();
    assert!(ssh_summaries.len() >= 3, "{}", dump(&summaries(&events)));

    // Restart the node on the same state directory: same host keys, accepted strictly.
    let kept = kept_host_keys(&state_dir);
    assert_eq!(
        kept.len(),
        3,
        "{:?}",
        kept.iter().map(|k| &k.0).collect::<Vec<_>>()
    );
    let decoy = shell_decoy(&farm.fleet);
    let persona = farm.fleet.persona.to_string();
    farm.stop().await;
    let sd = state_dir.clone();
    let mut farm = Farm::start(FarmOpts {
        decoys: Some(vec![decoy]),
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.catalog
                .personas
                .insert(persona, fixtures().join("illustrative-persona-shell.yaml"));
            shell_catalog(c);
            c.node.state_dir = Some(sd);
        })),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let r = ssh.exec(port, USER, PASSWORD, true, "hostname").await;
    eprintln!("openssh after restart (strict host key check): {r:?}");
    assert_eq!(r.status, Some(0), "host key changed? {r:?}");
    assert_eq!(r.stdout, "gw-edge-01\n");
    assert_eq!(kept_host_keys(&state_dir), kept);
    farm.stop().await;
}

/// `ssh -L` to a socket path (`/var/run/docker.sock` is a common first look): nothing is
/// connected, and the event names the path.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_forward_to_a_socket_path_is_recorded() {
    const TARGET: &str = "/var/run/docker.sock";
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let local = ssh.dir.path().join("l.sock");
    let forward = format!("{}:{TARGET}", local.display());
    let mut child = ssh
        .command(port, USER, PASSWORD, false, &["-N", "-L", &forward])
        .spawn()
        .unwrap_or_else(|e| panic!("ssh: {e}"));
    let mut stream = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(s) = tokio::net::UnixStream::connect(&local).await {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the client opened no local socket"));
    let _ = stream.write_all(b"GET /version HTTP/1.0\r\n\r\n").await;
    // Refused: the client closes our end.
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer)).await;
    assert!(read.is_ok(), "the forward was neither refused nor closed");
    let _ = child.kill().await;
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let ssh_events = of_dataset(&events, "rshoney.ssh");
    assert!(
        ssh_events
            .iter()
            .any(|e| str_at(e, "/rshoney/ssh/socket_path") == Some(TARGET)),
        "{}",
        dump(&ssh_events)
    );
    farm.stop().await;
}

/// A farm with the shell decoy and `payload` sent as the standard input of `command` over
/// the system OpenSSH client; the answer, or `None` without a client.
async fn send_as_input(command: &str, payload: &[u8]) -> Option<(Farm, OpenSsh, SshRun)> {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return None;
    };
    let farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let path = ssh.dir.path().join("payload");
    std::fs::write(&path, payload).unwrap_or_else(|e| panic!("{e}"));
    let input = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
    let mut c = ssh.command(port, USER, PASSWORD, false, &[]);
    c.arg(command).stdin(std::process::Stdio::from(input));
    let run = tokio::time::timeout(Duration::from_secs(60), c.output()).await;
    let out = run
        .unwrap_or_else(|_| panic!("ssh did not end"))
        .unwrap_or_else(|e| panic!("{e}"));
    let run = SshRun {
        status: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    Some((farm, ssh, run))
}

/// The `rshoney.ssh` events that carry `field` under `rshoney.ssh`.
fn ssh_events_with<'a>(events: &'a [serde_json::Value], field: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(events, "rshoney.ssh")
        .into_iter()
        .filter(|e| e.pointer(&format!("/rshoney/ssh/{field}")).is_some())
        .collect()
}

/// `ssh host 'cat > x' < payload`, the usual way to drop a file without `scp`: the file is
/// written in the actor's world and stored, the input is recorded once, and nothing of it
/// counts as refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_input_that_a_command_reads_becomes_the_file_it_writes() {
    let content = b"#!/bin/sh\necho dropped over stdin\n\x00\xff\r\n";
    let Some((mut farm, ssh, run)) = send_as_input("cat > /tmp/dropper.sh", content).await else {
        return;
    };
    assert_eq!(run.status, Some(0), "{run:?}");
    assert_eq!(run.stdout, "", "{run:?}");
    // The same actor, a later session: the file is there.
    farm.wait_summaries(1).await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let listed = ssh
        .exec(port, USER, PASSWORD, false, "wc -c /tmp/dropper.sh")
        .await;
    assert_eq!(listed.status, Some(0), "{listed:?}");
    assert!(
        listed
            .stdout
            .trim_start()
            .starts_with(&content.len().to_string()),
        "{listed:?}"
    );
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let digest = sha_hex(content);
    let files = of_dataset(&events, "rshoney.file");
    assert!(
        files
            .iter()
            .any(|f| str_at(f, "/file/path") == Some("/tmp/dropper.sh")
                && str_at(f, "/file/hash/sha256") == Some(digest.as_str())),
        "{}",
        dump(&files)
    );
    assert_eq!(farm.object(&digest).as_deref(), Some(&content[..]));
    let inputs = ssh_events_with(&events, "input_bytes");
    assert_eq!(inputs.len(), 1, "{}", dump(&inputs));
    assert_eq!(
        str_at(inputs[0], "/rshoney/ssh/input_data/sha256"),
        Some(digest.as_str()),
        "{}",
        dump(&inputs)
    );
    assert_eq!(
        inputs[0].pointer("/rshoney/ssh/input_bytes"),
        Some(&serde_json::json!(content.len()))
    );
    // The same bytes are the file's object, which is not marked: neither is this name of it.
    assert_eq!(str_at(inputs[0], "/rshoney/ssh/access"), None);
    for (sha, label) in artifact_labels(&farm, &events) {
        assert!(sha != digest || !label.contains("access="), "{label}");
    }
    let refused = ssh_events_with(&events, "refused_bytes");
    assert!(refused.is_empty(), "{}", dump(&refused));
    farm.stop().await;
}

/// A script piped to `sh` runs as it arrives and is recorded as the input it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_a_script_on_standard_input_runs() {
    let script = b"echo from-the-script > /tmp/s\ncat /tmp/s\nexit 3\necho never\n";
    let Some((mut farm, _ssh, run)) = send_as_input("sh", script).await else {
        return;
    };
    assert_eq!(run.status, Some(3), "{run:?}");
    assert_eq!(run.stdout, "from-the-script\n", "{run:?}");
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let inputs = ssh_events_with(&events, "input_bytes");
    assert_eq!(inputs.len(), 1, "{}", dump(&inputs));
    let digest = sha_hex(script);
    assert_eq!(
        str_at(inputs[0], "/rshoney/ssh/input_data/sha256"),
        Some(digest.as_str()),
        "{}",
        dump(&inputs)
    );
    assert_eq!(farm.object(&digest).as_deref(), Some(&script[..]));
    // A command can take a password from its input: only who may read those reads it.
    assert_eq!(str_at(inputs[0], "/rshoney/ssh/access"), Some("credential"));
    let labels = artifact_labels(&farm, &events);
    assert!(
        labels.contains(&(
            digest.clone(),
            "ssh-exec-input;access=credential".to_owned()
        )),
        "{labels:?}"
    );
    let commands = of_dataset(&events, "rshoney.command");
    assert!(
        commands.iter().any(
            |c| str_at(c, "/rshoney/command/execution_attempt/sha256") == Some(digest.as_str())
        ),
        "{}",
        dump(&commands)
    );
    farm.stop().await;
}

/// A client that is killed while `cat > x` reads: the file keeps what had arrived, as the
/// reference's does, and the input is on record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_input_cut_short_is_still_a_file_and_a_record() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let mut c = ssh.command(port, USER, PASSWORD, false, &[]);
    c.arg("echo started; cat > /tmp/partial")
        .stdin(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap_or_else(|e| panic!("{e}"));
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut started = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(30), stdout.read_exact(&mut started))
        .await
        .unwrap_or_else(|_| panic!("no answer"))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
    let content = b"half a payload";
    stdin
        .write_all(content)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    stdin.flush().await.unwrap_or_else(|e| panic!("{e}"));
    // The client has had time to send it; then it is gone without an end of file.
    tokio::time::sleep(Duration::from_millis(500)).await;
    child.kill().await.unwrap_or_else(|e| panic!("{e}"));
    drop(stdin);
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let digest = sha_hex(content);
    let files = of_dataset(&events, "rshoney.file");
    assert!(
        files
            .iter()
            .any(|f| str_at(f, "/file/path") == Some("/tmp/partial")
                && str_at(f, "/file/hash/sha256") == Some(digest.as_str())),
        "{}",
        dump(&files)
    );
    let inputs = ssh_events_with(&events, "input_bytes");
    assert_eq!(inputs.len(), 1, "{}", dump(&inputs));
    assert_eq!(
        str_at(inputs[0], "/rshoney/ssh/input_data/sha256"),
        Some(digest.as_str()),
        "{}",
        dump(&inputs)
    );
    farm.stop().await;
}

/// Starts `command` over OpenSSH and kills the client once it has said `started`.
async fn leave_after_start(ssh: &OpenSsh, port: u16, extra: &[&str], command: &str) {
    let mut c = ssh.command(port, USER, PASSWORD, false, extra);
    c.arg(command);
    let mut child = c.spawn().unwrap_or_else(|e| panic!("{e}"));
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut started = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(30), stdout.read_exact(&mut started))
        .await
        .unwrap_or_else(|_| panic!("no answer"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&started, b"started");
    child.kill().await.unwrap_or_else(|e| panic!("{e}"));
}

/// A client that leaves does not cancel what it started: without a terminal the reference
/// finishes the command, with one it is hung up (both observed on OpenSSH 10.0p1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_a_client_that_leaves_does_not_cancel_the_command() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    for (extra, file) in [(&[][..], "/tmp/late"), (&["-tt"][..], "/tmp/hung-up")] {
        let command =
            format!("echo started; sleep 2; echo left > {file}; wget http://203.0.113.9{file}");
        leave_after_start(&ssh, port, extra, &command).await;
    }
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    farm.stop().await;
    let files = of_dataset(&events, "rshoney.file");
    let written = |path: &str| files.iter().any(|f| str_at(f, "/file/path") == Some(path));
    assert!(written("/tmp/late"), "{}", dump(&files));
    assert!(!written("/tmp/hung-up"), "{}", dump(&files));
    // The command itself is on record for both; what it tried to fetch after, for one.
    let outbound = of_dataset(&events, "rshoney.outbound");
    let fetched: Vec<_> = outbound
        .iter()
        .filter_map(|e| str_at(e, "/url/original"))
        .collect();
    assert_eq!(
        fetched,
        ["http://203.0.113.9/tmp/late"],
        "{}",
        dump(&outbound)
    );
}

/// What a command does not read is kept as an object, in one event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_input_that_no_command_reads_is_kept() {
    let content = b"#!/bin/sh\necho dropped over stdin\n";
    let Some((mut farm, _ssh, run)) = send_as_input("true", content).await else {
        return;
    };
    assert_eq!(run.status, Some(0), "{run:?}");
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let digest = sha_hex(content);
    let refused = ssh_events_with(&events, "refused_bytes");
    assert_eq!(refused.len(), 1, "{}", dump(&refused));
    assert_eq!(
        str_at(refused[0], "/rshoney/ssh/refused_data/sha256"),
        Some(digest.as_str()),
        "{}",
        dump(&refused)
    );
    assert_eq!(farm.object(&digest).as_deref(), Some(&content[..]));
    let inputs = ssh_events_with(&events, "input_bytes");
    assert!(inputs.is_empty(), "{}", dump(&inputs));
    farm.stop().await;
}

/// The honey passwords typed at the Telnet login and inside commands, file names and
/// arguments never reach a published event or a log line at TRACE level.
#[tokio::test]
async fn telnet_honey_passwords_never_reach_an_event_or_a_log_line() {
    let logs = TraceLogs::start();
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = channel_farm(front.clone()).await;
    // A wrong password that holds the honey one.
    let mut t = telnet(&front, peer(9, 41000)).await;
    t.read_until("login: ")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    t.send(b"admin\r").await;
    t.read_until("Password: ")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    t.send(format!("x{PASSWORD}x\r").as_bytes()).await;
    t.read_until("Login incorrect")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    drop(t);
    // The honey login, then the passwords typed in commands.
    let mut t = telnet(&front, peer(7, 41001)).await;
    t.login(USER, PASSWORD)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = t
        .command(&format!("mysql -uroot -p{PASSWORD} -e 'show databases'"))
        .await;
    let _ = t
        .command(&format!("echo {PASSWORD} > /tmp/{PASSWORD}.txt"))
        .await;
    let _ = t.command("echo battery-staple | su operator").await;
    t.send(b"exit\r").await;
    assert!(t.wait_closed(10).await);
    let _ = farm.wait_summaries(2).await;
    farm.stop().await;
    assert!(
        published_contains(&farm, "[redacted]"),
        "nothing was redacted"
    );
    assert_secrets_absent(&farm, &logs, &[PASSWORD, "battery-staple"]);
}

/// The answer of a shell that refused to nest further (the fixture's wording).
const TOO_DEEP: &str = "nesting too deep";

/// Functions that call themselves until the shell refuses, with little and with much nested in
/// each level: 30 compounds is the most a function body may hold.
fn deepest_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for n in [1, 8, 30] {
        let nest = |open: &str, inner: &str, close: &str| {
            format!("{}{inner}{}", open.repeat(n), close.repeat(n))
        };
        for body in [
            nest("{ ", "f", "; }"),
            nest("( ", "f", " )"),
            nest("if true; then ", "f", "; fi"),
            nest("case a in a) ", "f", ";; esac"),
            format!("echo {}", nest("${a:-", "$(f)", "}")),
            format!("echo {}", nest("$((1+", "$(f)", "))")),
            format!("echo {}", nest("\"$(echo ", "$(f)", ")\"")),
            nest("{ ", "eval f", "; }"),
        ] {
            lines.push(format!("f() {{ {body}; }}; f"));
        }
    }
    lines
}

/// The shell stops nesting before a worker's 2 MiB stack ends, with the frames the node needs
/// to reach it (over SSH they are deeper; skipped when there is no OpenSSH client).
#[test]
fn the_deepest_recursion_fits_in_a_worker_stack() {
    on_worker_stacks(2 << 20, async {
        let front = Arc::new(ChannelFrontend::new(64));
        let mut farm = channel_farm(front.clone()).await;
        // A session each: some refusals end it, as a crashed shell would.
        for (port, line) in (41100..).zip(deepest_lines()) {
            let mut t = telnet(&front, peer(7, port)).await;
            t.login(USER, PASSWORD)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            t.send(format!("{line}\r").as_bytes()).await;
            t.read_until(TOO_DEEP)
                .await
                .unwrap_or_else(|e| panic!("{line}: {e}"));
        }
        farm.stop().await;

        let Some(ssh) = OpenSsh::find() else {
            eprintln!("SSH part skipped: no OpenSSH client on PATH");
            return;
        };
        let mut farm = Farm::start(FarmOpts {
            configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
            decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
            ..FarmOpts::default()
        })
        .await;
        let port = farm.addr(DECOY_IP, SSH_PORT).port();
        for line in deepest_lines() {
            let r = ssh.exec(port, USER, PASSWORD, false, &line).await;
            assert!(format!("{r:?}").contains(TOO_DEEP), "{line}: {r:?}");
        }
        farm.stop().await;
    });
}

/// The same over SSH, with the system OpenSSH client (skipped when absent).
#[tokio::test]
async fn ssh_honey_passwords_never_reach_an_event_or_a_log_line() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let logs = TraceLogs::start();
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let r = ssh
        .exec(port, USER, &format!("{PASSWORD}!"), false, "id")
        .await;
    assert_eq!(r.status, Some(255), "{r:?}");
    let r = ssh
        .exec(
            port,
            USER,
            PASSWORD,
            false,
            &format!(
                "echo {PASSWORD} > /tmp/{PASSWORD}; curl -u admin:{PASSWORD} http://203.0.113.9/"
            ),
        )
        .await;
    assert!(r.status.is_some(), "{r:?}");
    let _ = farm.wait_summaries(2).await;
    farm.stop().await;
    assert!(
        published_contains(&farm, "[redacted]"),
        "nothing was redacted"
    );
    assert_secrets_absent(&farm, &logs, &[PASSWORD]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_ends_open_sessions() {
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = channel_farm(front.clone()).await;
    let decoy = farm.fleet.decoy.to_string();

    // A logged-in Telnet session and a Telnet session still at the login prompt.
    let mut shell = telnet(&front, peer(20, 41000)).await;
    shell
        .login(USER, PASSWORD)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(shell.command("echo before").await, "before\r\n");
    let mut waiting = telnet(&front, peer(21, 41001)).await;
    waiting
        .read_until("login: ")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // An SSH connection that has sent nothing but its identification.
    let mut raw_ssh = front
        .connect(peer(22, 41002), ssh_ep(), 64 * 1024)
        .await
        .unwrap_or_else(|| panic!("ssh not served"));
    raw_ssh
        .write_all(b"SSH-2.0-OpenSSH_9.9\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // The server's identification: the session is being served.
    let mut seen = Vec::new();
    let served = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = [0u8; 1024];
        while !seen.windows(4).any(|w| w == b"SSH-") {
            match raw_ssh.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        true
    })
    .await;
    assert_eq!(served, Ok(true), "{:?}", String::from_utf8_lossy(&seen));

    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    assert!(shell.wait_closed(10).await, "shell session survived");
    assert!(waiting.wait_closed(10).await, "login session survived");
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = [0u8; 4096];
        loop {
            match raw_ssh.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "ssh session survived");
    let events = farm.wait_summaries(3).await;
    let s = summaries(&events);
    let cancelled = s
        .iter()
        .filter(|e| close_reason(e) == Some("cancelled"))
        .count();
    assert!(cancelled >= 3, "{}", dump(&s));
    assert_events_valid(&events);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_interactive_session_ends_when_cancelled() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let mut c = ssh.command(port, USER, PASSWORD, false, &["-tt"]);
    c.stdin(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap_or_else(|e| panic!("ssh: {e}"));
    let _stdin = child.stdin.take();
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    // Wait for the prompt.
    let mut seen = Vec::new();
    let got_prompt = tokio::time::timeout(Duration::from_secs(20), async {
        let mut buf = [0u8; 1024];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    seen.extend_from_slice(&buf[..n]);
                    if seen.windows(PROMPT.len()).any(|w| w == PROMPT.as_bytes()) {
                        return true;
                    }
                }
            }
        }
    })
    .await;
    assert_eq!(got_prompt, Ok(true), "{:?}", String::from_utf8_lossy(&seen));
    farm.node()
        .safety()
        .kill_decoy(farm.fleet.decoy.to_string(), "test");
    farm.node().sync_safety();
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    assert!(
        status.is_ok(),
        "ssh client still connected after cancellation"
    );
    let events = farm.wait_summaries(1).await;
    assert!(
        summaries(&events)
            .iter()
            .any(|e| close_reason(e) == Some("cancelled")),
        "{}",
        dump(&summaries(&events))
    );
    farm.stop().await;
}

fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        // Plausible prefixes followed by noise.
        proptest::collection::vec(any::<u8>(), 0..512).prop_map(|tail| [
            b"SSH-2.0-x\r\n".to_vec(),
            tail
        ]
        .concat()),
        proptest::collection::vec(any::<u8>(), 0..512).prop_map(|tail| [
            b"\xff\xfb\x18\xff\xfa\x18\x00".to_vec(),
            tail
        ]
        .concat()),
        proptest::collection::vec(any::<u8>(), 0..512).prop_map(|tail| [
            b"admin\rcorrect-horse\r".to_vec(),
            tail
        ]
        .concat()),
    ]
}

#[test]
fn arbitrary_bytes_never_panic_and_every_session_ends() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(channel_farm(front.clone()));
    let endpoints = [ssh_ep(), telnet_ep()];
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(input(), 0..endpoints.len()), |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a10_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        rt.block_on(async {
            let mut io = front
                .connect(peer, endpoints[which], 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut buf = [0u8; 4096];
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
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
                    .any(|e| str_at(e, "/source/ip") == Some(ip.as_str()))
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
    if let Err(e) = result {
        panic!("{e}");
    }

    // Floods: far more input than any bound, without reading. Each session ends (bounded
    // input) or keeps a bounded backlog, and the node stays healthy.
    rt.block_on(async {
        for (i, ep) in endpoints.iter().enumerate() {
            let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1 + i as u8)), 30_000);
            let mut io = front
                .connect(peer, *ep, 64 * 1024)
                .await
                .unwrap_or_else(|| panic!("not served"));
            let chunk = vec![b'A'; 64 * 1024];
            let wrote = tokio::time::timeout(Duration::from_secs(30), async {
                let mut total = 0usize;
                while total < 8 * 1024 * 1024 {
                    if io.write_all(&chunk).await.is_err() {
                        break;
                    }
                    total += chunk.len();
                }
                total
            })
            .await;
            // Either the server stopped reading (bounded buffer, write blocked) or it closed.
            let _ = wrote;
            let _ = io.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(30), async {
                let mut buf = [0u8; 4096];
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
            assert!(ended.is_ok(), "flooded session on {ep:?} did not end");
            let ip = peer.ip().to_string();
            farm.wait_for("flood summary", |v| {
                summaries(v)
                    .iter()
                    .any(|e| str_at(e, "/source/ip") == Some(ip.as_str()))
            })
            .await;
        }
    });

    let events = farm.event_values();
    assert_events_valid(&events);
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = farm;
    rt.block_on(farm.stop());
}

/// The farm with the SSH surface alone, its engine persona given `limits`.
async fn ssh_farm_with(limits: &str) -> (Farm, tempfile::TempDir) {
    ssh_farm_storing(limits, 8 << 20).await
}

/// [`ssh_farm_with`], a session of which stores `max_session_bytes` of content.
async fn ssh_farm_storing(limits: &str, max_session_bytes: u64) -> (Farm, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let shared = crate_dir().join("../rsh-proto-ssh/tests/fixtures/illustrative-modern.yaml");
    let text = std::fs::read_to_string(shared).unwrap_or_else(|e| panic!("{e}"));
    // Channel numbers are given again, as the captured server gives them.
    let numbered = "connection:\n  channel_numbering: lowest_free\n";
    assert!(text.contains("connection:\n"), "the fixture changed");
    let text = text.replacen("connection:\n", numbered, 1);
    let persona = dir.path().join("persona.yaml");
    std::fs::write(&persona, format!("{text}{limits}")).unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-ssh.yaml"))
        .unwrap_or_else(|e| panic!("{e}"));
    let stored = "max_session_bytes: 8388608";
    assert!(text.contains(stored), "the fixture changed");
    let descriptor = dir.path().join("ssh.yaml");
    let text = text.replace(stored, &format!("max_session_bytes: {max_session_bytes}"));
    std::fs::write(&descriptor, text).unwrap_or_else(|e| panic!("{e}"));
    let farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            shell_catalog(c);
            c.catalog
                .descriptors
                .entry("ssh-persona".to_owned())
                .or_default()
                .insert("illustrative-modern".to_owned(), persona);
            c.catalog
                .descriptors
                .entry("ssh".to_owned())
                .or_default()
                .insert(PROFILE_NAME.to_owned(), descriptor);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![surface(SSH_PORT, "ssh")])]
        })),
        ..FarmOpts::default()
    })
    .await;
    (farm, dir)
}

/// A scripted client logged in as the honey account, with `channels` sessions open: it and
/// the server's numbers for them.
async fn probed(farm: &Farm, channels: u32) -> (Probe, Vec<u32>) {
    let stream = TcpStream::connect(farm.addr(DECOY_IP, SSH_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut probe = Probe::new(Box::new(stream), "farm", ProbeConfig::default(), env);
    probe.handshake().await.unwrap_or_else(|e| panic!("{e}"));
    assert!(probe.userauth_service().await);
    let login = build::auth_password(USER, "ssh-connection", PASSWORD);
    let answer = probe.userauth(&login).await;
    assert_eq!(
        answer.as_ref().and_then(|a| a.first()),
        Some(&msg::USERAUTH_SUCCESS)
    );
    let mut peers = Vec::new();
    for channel in 0..channels {
        send(&mut probe, &build::open_session(channel, 2_097_152, 32_768)).await;
        let open = probe
            .recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], Duration::from_secs(10))
            .await
            .unwrap_or_else(|| panic!("no channel"));
        peers.push(u32::from_be_bytes([open[5], open[6], open[7], open[8]]));
    }
    (probe, peers)
}

async fn send(probe: &mut Probe, packet: &[u8]) {
    probe.send(packet).await.unwrap_or_else(|e| panic!("{e}"));
}

async fn start_exec(probe: &mut Probe, peer: u32, command: &str) {
    send(probe, &build::exec(peer, command)).await;
    probe
        .recv_until(&[msg::CHANNEL_SUCCESS], Duration::from_secs(10))
        .await
        .unwrap_or_else(|| panic!("{command} not started"));
}

/// The sum of a numeric field over the events that have it.
fn total(events: &[serde_json::Value], pointer: &str) -> u64 {
    events
        .iter()
        .filter_map(|e| e.pointer(pointer).and_then(serde_json::Value::as_u64))
        .sum()
}

/// What `exec` input the farm keeps, and what its command lines hold of it, comes out of the
/// persona's upload budget for the connection, over every channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_input_is_drawn_from_the_connections_upload_budget() {
    const BUDGET: u64 = 65_536;
    const EACH: u64 = 256 * 1024;
    let (mut farm, _dir) = ssh_farm_with("limits:\n  max_buffered_uploads: 65536\n").await;
    let (mut probe, peers) = probed(&farm, 4).await;
    for (i, peer) in peers.iter().enumerate() {
        start_exec(&mut probe, *peer, &format!("cat > /tmp/h{i}")).await;
    }
    let block = vec![b'h'; 16 * 1024];
    for _ in 0..EACH / 16_384 {
        for peer in &peers {
            send(&mut probe, &build::data(*peer, &block)).await;
        }
        let _ = probe
            .recv_idle(Duration::from_millis(10), Duration::from_millis(50))
            .await;
    }
    for peer in &peers {
        send(&mut probe, &build::eof(*peer)).await;
    }
    let _ = probe
        .recv_idle(Duration::from_millis(500), Duration::from_secs(5))
        .await;
    probe.shutdown().await;
    let events = farm.wait_summaries(1).await;
    let files = total(&events, "/file/size");
    assert!(files <= BUDGET, "{files} bytes written");
    let kept = total(&events, "/rshoney/ssh/input_data/size")
        + total(&events, "/rshoney/ssh/refused_data/size");
    assert!(kept > 0 && kept <= BUDGET, "{kept} bytes kept");
    assert_eq!(
        total(&events, "/rshoney/ssh/input_bytes") + total(&events, "/rshoney/ssh/refused_bytes"),
        4 * EACH,
        "every byte is counted, kept or not"
    );
    farm.stop().await;
}

/// Input that comes when the command has ended is kept as far as a file could hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_no_command_read_is_kept_whole() {
    const SENT: u64 = 300_000;
    let (mut farm, _dir) = ssh_farm_with("").await;
    let (mut probe, peers) = probed(&farm, 1).await;
    start_exec(&mut probe, peers[0], "true").await;
    probe
        .recv_until(&[msg::CHANNEL_CLOSE], Duration::from_secs(10))
        .await
        .unwrap_or_else(|| panic!("`true` did not end"));
    for part in vec![b'u'; SENT as usize].chunks(16 * 1024) {
        send(&mut probe, &build::data(peers[0], part)).await;
    }
    send(&mut probe, &build::eof(peers[0])).await;
    let _ = probe
        .recv_idle(Duration::from_millis(500), Duration::from_secs(5))
        .await;
    probe.shutdown().await;
    let events = farm.wait_summaries(1).await;
    let kept = total(&events, "/rshoney/ssh/input_data/size")
        + total(&events, "/rshoney/ssh/refused_data/size");
    assert_eq!(kept, SENT);
    farm.stop().await;
}

/// `cat > x`, its data, and the client is gone without waiting for anything: the file is
/// written whole, every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_whose_client_does_not_wait_is_written_whole() {
    const CLIENTS: usize = 12;
    const SIZE: usize = 100_000;
    // No time at all after the channel closes: what writes the file must not depend on it.
    let (mut farm, _dir) = ssh_farm_with("limits:\n  close_grace_ms: 0\n").await;
    for i in 0..CLIENTS {
        let (mut probe, peers) = probed(&farm, 1).await;
        start_exec(&mut probe, peers[0], &format!("cat > /tmp/g{i}")).await;
        for part in vec![b'x'; SIZE].chunks(16 * 1024) {
            send(&mut probe, &build::data(peers[0], part)).await;
        }
        send(&mut probe, &build::close(peers[0])).await;
        probe.shutdown().await;
    }
    let events = farm.wait_summaries(CLIENTS).await;
    let whole = of_dataset(&events, "rshoney.file")
        .iter()
        .filter(|e| {
            e.pointer("/file/size").and_then(serde_json::Value::as_u64) == Some(SIZE as u64)
        })
        .count();
    assert_eq!(whole, CLIENTS);
    farm.stop().await;
}

/// A channel number given again is a new channel's: what is sent on it is not the input of
/// the command that had the number before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_number_given_again_does_not_feed_the_command_before() {
    let (mut farm, _dir) = ssh_farm_with("").await;
    let (mut probe, peers) = probed(&farm, 1).await;
    start_exec(&mut probe, peers[0], "true").await;
    probe
        .recv_until(&[msg::CHANNEL_CLOSE], Duration::from_secs(10))
        .await
        .unwrap_or_else(|| panic!("`true` did not end"));
    send(&mut probe, &build::close(peers[0])).await;
    send(&mut probe, &build::open_session(1, 2_097_152, 32_768)).await;
    let open = probe
        .recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], Duration::from_secs(10))
        .await
        .unwrap_or_else(|| panic!("no channel"));
    let again = u32::from_be_bytes([open[5], open[6], open[7], open[8]]);
    assert_eq!(again, peers[0], "the number is given again");
    send(
        &mut probe,
        &build::channel_request(again, "shell", true, &[]),
    )
    .await;
    send(&mut probe, &build::data(again, b"echo again\n")).await;
    send(&mut probe, &build::eof(again)).await;
    let _ = probe
        .recv_idle(Duration::from_millis(500), Duration::from_secs(5))
        .await;
    probe.shutdown().await;
    let events = farm.wait_summaries(1).await;
    assert_eq!(total(&events, "/rshoney/ssh/refused_bytes"), 0);
    assert_eq!(total(&events, "/rshoney/ssh/input_bytes"), 0);
    farm.stop().await;
}

/// What of an input is not kept is said to be cut: past `capture.max_file_bytes`, and when
/// the session may store no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_that_is_not_kept_whole_is_flagged() {
    for (stored, sent, kept) in [(8 << 20, 1_200_000, Some(1 << 20)), (1000, 5000, None)] {
        let (mut farm, _dir) = ssh_farm_storing("", stored).await;
        let (mut probe, peers) = probed(&farm, 1).await;
        start_exec(&mut probe, peers[0], "wc -c").await;
        for part in vec![b'x'; sent].chunks(16 * 1024) {
            send(&mut probe, &build::data(peers[0], part)).await;
        }
        send(&mut probe, &build::eof(peers[0])).await;
        let _ = probe
            .recv_idle(Duration::from_millis(500), Duration::from_secs(5))
            .await;
        probe.shutdown().await;
        let events = farm.wait_summaries(1).await;
        let input = events
            .iter()
            .find(|e| e.pointer("/rshoney/ssh/input_bytes").is_some())
            .unwrap_or_else(|| panic!("no input event"));
        assert_eq!(total(&events, "/rshoney/ssh/input_bytes"), sent as u64);
        assert_eq!(
            input
                .pointer("/rshoney/ssh/input_data/size")
                .and_then(serde_json::Value::as_u64),
            kept
        );
        assert_eq!(
            input.pointer("/rshoney/ssh/input_truncated"),
            Some(&serde_json::Value::Bool(true))
        );
        farm.stop().await;
    }
}

/// The command events of a run, as `(command line, run)` in the order published.
fn commands_of(events: &[serde_json::Value]) -> Vec<(String, bool)> {
    of_dataset(events, "rshoney.command")
        .iter()
        .filter_map(|e| {
            let line = str_at(e, "/process/command_line")?.to_owned();
            let run = e.pointer("/rshoney/command/executed") != Some(&false.into());
            Some((line, run))
        })
        .collect()
}

/// What a client typed behind a slow command and then left is on record: with a terminal the
/// command line is hung up, so the lines are recorded as received and not run; without one
/// it goes on and runs them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_commands_typed_behind_a_slow_one_are_recorded_when_the_client_leaves() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| shell_catalog(c))),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    for (extra, marker) in [("-tt", "with-terminal"), ("-T", "no-terminal")] {
        let mut c = ssh.command(port, USER, PASSWORD, false, &[extra]);
        c.stdin(std::process::Stdio::piped());
        let mut child = c.spawn().unwrap_or_else(|e| panic!("{e}"));
        let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
        let end = if extra == "-tt" { "\r" } else { "\n" };
        // Blank Enters before the slow command: they are no command, and cost none of the
        // lines typed behind it their record.
        let typed = format!(
            "{end}{end}echo started-{marker}{end}{end}sleep 30{end}echo typed-{marker}{end}\
             wget http://203.0.113.9/{marker}{end}"
        );
        stdin
            .write_all(typed.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        stdin.flush().await.unwrap_or_else(|e| panic!("{e}"));
        // The client has had time to authenticate, to send it and to be running `sleep`.
        let mut seen = Vec::new();
        let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
        let wanted = format!("started-{marker}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut buf = [0u8; 256];
        while String::from_utf8_lossy(&seen)
            .matches(wanted.as_str())
            .count()
            < if extra == "-tt" { 2 } else { 1 }
        {
            let n = tokio::time::timeout_at(deadline, stdout.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("no answer: {:?}", String::from_utf8_lossy(&seen)))
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(n > 0, "closed: {:?}", String::from_utf8_lossy(&seen));
            seen.extend_from_slice(&buf[..n]);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        child.kill().await.unwrap_or_else(|e| panic!("{e}"));
        drop(stdin);
    }
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    farm.stop().await;
    let commands = commands_of(&events);
    let ran = |line: &str| {
        commands
            .iter()
            .filter(|(l, _)| l == line)
            .map(|(_, run)| *run)
            .collect::<Vec<_>>()
    };
    // The slow command was read and run in both; the lines behind it, once each.
    for marker in ["with-terminal", "no-terminal"] {
        assert_eq!(
            ran(&format!("echo started-{marker}")),
            [true],
            "{commands:?}"
        );
        let behind = [
            format!("echo typed-{marker}"),
            format!("wget http://203.0.113.9/{marker}"),
        ];
        for line in behind {
            assert_eq!(
                ran(&line),
                [marker == "no-terminal"],
                "{line}: {commands:?}"
            );
        }
    }
    assert_eq!(
        commands.iter().filter(|(l, _)| l == "sleep 30").count(),
        2,
        "{commands:?}"
    );
}

/// Two shells one after the other on one connection, both given the channel number of the
/// first, both left while a command ran: each is compared with what its own command line
/// ran, so a line that ran is not also reported as received and not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_shells_that_share_a_channel_number_keep_their_own_record() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: no OpenSSH client on PATH");
        return;
    };
    let (mut farm, _dir) = ssh_farm_with("").await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let control = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let socket = control.path().join("cm").display().to_string();
    let mut master = ssh
        .command(port, USER, PASSWORD, false, &["-M", "-S", &socket, "-N"])
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !std::path::Path::new(&socket).exists() {
        assert!(tokio::time::Instant::now() < deadline, "no control socket");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for marker in ["one", "two"] {
        let mut slave = ssh
            .command(port, USER, PASSWORD, false, &["-S", &socket, "-tt"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{e}"));
        let mut stdin = slave.stdin.take().unwrap_or_else(|| panic!("no stdin"));
        stdin
            .write_all(format!("echo {marker}-ran\rsleep 30\recho {marker}-behind\r").as_bytes())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut stdout = slave.stdout.take().unwrap_or_else(|| panic!("no stdout"));
        let mut seen = Vec::new();
        let mut buf = [0u8; 256];
        // Echoed as typed, then printed by the command: it ran, and `sleep` follows.
        while String::from_utf8_lossy(&seen)
            .matches(&format!("{marker}-ran"))
            .count()
            < 2
        {
            let n = tokio::time::timeout_at(deadline, stdout.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("no answer: {:?}", String::from_utf8_lossy(&seen)))
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(n > 0, "closed: {:?}", String::from_utf8_lossy(&seen));
            seen.extend_from_slice(&buf[..n]);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        slave.kill().await.unwrap_or_else(|e| panic!("{e}"));
        drop(stdin);
        // The channel is closed and its number free again before the next is opened.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    master.kill().await.unwrap_or_else(|e| panic!("{e}"));
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    farm.stop().await;
    let channels: Vec<u64> = of_dataset(&events, "rshoney.command")
        .iter()
        .filter_map(|e| e.pointer("/rshoney/command/channel")?.as_u64())
        .collect();
    assert!(
        !channels.is_empty() && channels.iter().all(|c| *c == channels[0]),
        "both shells had one channel number: {channels:?}"
    );
    let commands = commands_of(&events);
    let ran = |line: String| {
        commands
            .iter()
            .filter(|(l, _)| *l == line)
            .map(|(_, run)| *run)
            .collect::<Vec<_>>()
    };
    for marker in ["one", "two"] {
        assert_eq!(ran(format!("echo {marker}-ran")), [true], "{commands:?}");
        assert_eq!(
            ran(format!("echo {marker}-behind")),
            [false],
            "{commands:?}"
        );
    }
    assert_eq!(
        commands
            .iter()
            .filter(|(l, run)| l == "sleep 30" && !run)
            .count(),
        0,
        "{commands:?}"
    );
}

/// What goes over a forwarded channel, and what a shell writes to a file, is marked when it
/// holds a password of the persona.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_forwarded_and_written_bytes_that_hold_a_password_are_marked() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: no OpenSSH client on PATH");
        return;
    };
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &std::path::Path| {
            shell_catalog(c);
            let text = std::fs::read_to_string(fixtures().join("illustrative-ssh.yaml"))
                .unwrap_or_else(|e| panic!("{e}"));
            let copy = dir.join("ssh-discard.yaml");
            std::fs::write(
                &copy,
                format!("{text}\nforwarding:\n  direct_tcpip:\n    otherwise: discard\n"),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            c.catalog
                .descriptors
                .entry("ssh".into())
                .or_default()
                .insert(PROFILE_NAME.into(), copy);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| vec![shell_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();

    let secret = format!("AUTH LOGIN {PASSWORD}\r\n");
    let plain = "EHLO relay.example.net\r\n".to_owned();
    for payload in [&secret, &plain] {
        let mut child = ssh
            .command(port, USER, PASSWORD, false, &["-W", "mail.example.net:25"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("ssh: {e}"));
        let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
        stdin
            .write_all(payload.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        stdin.flush().await.unwrap_or_else(|e| panic!("{e}"));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        drop(stdin);
        // The decoy never answers a discarded channel: end the client.
        let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        let _ = child.kill().await;
    }
    let written = format!("printf '%s\\n' {PASSWORD} > /tmp/pw");
    let r = ssh.exec(port, USER, PASSWORD, false, &written).await;
    assert_eq!(r.status, Some(0), "{r:?}");

    let events = farm.wait_summaries(3).await;
    assert_events_valid(&events);
    let labels = artifact_labels(&farm, &events);
    let marked_of = |bytes: &[u8]| -> Vec<bool> {
        let digest = sha_hex(bytes);
        labels
            .iter()
            .filter(|(sha, _)| *sha == digest)
            .map(|(_, l)| l.ends_with(";access=credential"))
            .collect()
    };
    assert_eq!(marked_of(secret.as_bytes()), [true], "{labels:?}");
    assert_eq!(marked_of(plain.as_bytes()), [false], "{labels:?}");
    let file = format!("{PASSWORD}\n");
    let of_file = marked_of(file.as_bytes());
    assert!(!of_file.is_empty(), "{labels:?}");
    assert!(of_file.iter().all(|m| *m), "{labels:?}");
    for bytes in [secret.as_bytes(), file.as_bytes()] {
        let digest = sha_hex(bytes);
        let named: Vec<&serde_json::Value> = events
            .iter()
            .filter(|e| e.to_string().contains(&digest))
            .collect();
        assert!(!named.is_empty(), "no event names the object");
        assert!(
            named
                .iter()
                .any(|e| str_at(e, "/rshoney/ssh/access") == Some("credential")
                    || e.pointer("/rshoney/artifact/access").is_some()),
            "{}",
            dump(&named)
        );
    }
    farm.stop().await;
}
