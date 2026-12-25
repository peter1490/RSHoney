//! `imaplib`, `poplib`, `curl` and `openssl s_client` against the engines serving the captured
//! Dovecot persona over loopback sockets. `fixtures/captured-dovecot-2.4.1/clients.py` was run
//! against the lab reference to make `clients.txt`; here it runs against the engines and must
//! print the same. Skips when one of the three programs is not installed.

mod common;

#[path = "common/lab.rs"]
mod lab;

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;

use lab::{LabAccounts, LabEnv, fixture, fixture_path, imap_persona, pop3_persona};
use rsh_base::{BoxedIo, ConnInfo, Env, TlsUpgrader};
use rsh_proto_mailbox::{MailboxServices, MemoryStore, StoreLimits};
use tokio::net::TcpListener;

#[derive(Clone, Copy)]
enum Protocol {
    Imap,
    Pop3,
}

fn installed(program: &str, arg: &str) -> bool {
    Command::new(program)
        .arg(arg)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Accepts connections on a loopback port and serves each until the test ends.
async fn listen(
    protocol: Protocol,
    implicit_tls: bool,
    services: Arc<MailboxServices>,
    tls: Arc<dyn TlsUpgrader>,
    env: Arc<dyn Env>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port 0");
    let addr = listener.local_addr().expect("local address");
    let (imap, pop3) = (imap_persona(), pop3_persona());
    tokio::spawn(async move {
        loop {
            let Ok((socket, peer)) = listener.accept().await else {
                break;
            };
            let (services, tls, env) = (Arc::clone(&services), Arc::clone(&tls), Arc::clone(&env));
            let (imap, pop3) = (Arc::clone(&imap), Arc::clone(&pop3));
            tokio::spawn(async move {
                let mut conn = ConnInfo::for_test();
                conn.peer = peer;
                conn.local = addr;
                let mut io: BoxedIo = Box::new(socket);
                if implicit_tls {
                    let Ok((upgraded, summary)) = tls.upgrade(io, &conn).await else {
                        return;
                    };
                    io = upgraded;
                    conn.tls = Some(summary);
                }
                match protocol {
                    Protocol::Imap => {
                        rsh_proto_mailbox::imap::serve_connection(io, conn, imap, services, env)
                            .await
                            .map(drop)
                    }
                    Protocol::Pop3 => {
                        rsh_proto_mailbox::pop3::serve_connection(io, conn, pop3, services, env)
                            .await
                            .map(drop)
                    }
                }
                .expect("persona accepted");
            });
        }
    });
    addr
}

/// The output as blocks by their `== name` line.
fn blocks(text: &str) -> Vec<(&str, &str)> {
    text.split("== ")
        .filter(|b| !b.is_empty())
        .map(|b| b.split_once('\n').unwrap_or((b, "")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_clients_see_what_they_saw_on_the_reference() {
    for (program, arg) in [("python3", "-V"), ("curl", "-V"), ("openssl", "version")] {
        if !installed(program, arg) {
            println!("SKIPPED real_clients_see_what_they_saw_on_the_reference: no {program}");
            return;
        }
    }
    let tls: Arc<dyn TlsUpgrader> = Arc::new(common::RustlsTls::new());
    let store = Arc::new(MemoryStore::new(&lab::seed(), StoreLimits::default()).expect("store"));
    let services = Arc::new(
        MailboxServices::new(store)
            .with_auth_policy(Arc::new(LabAccounts))
            .with_tls(Arc::clone(&tls)),
    );
    let env = LabEnv::shared();
    let mut ports = Vec::new();
    for (protocol, implicit) in [
        (Protocol::Imap, false),
        (Protocol::Imap, true),
        (Protocol::Pop3, false),
        (Protocol::Pop3, true),
    ] {
        let addr = listen(
            protocol,
            implicit,
            Arc::clone(&services),
            Arc::clone(&tls),
            Arc::clone(&env),
        )
        .await;
        ports.push(addr.port().to_string());
    }
    let script = fixture_path("clients.py");
    let out = tokio::task::spawn_blocking(move || {
        Command::new("python3")
            .arg("-I")
            .arg(script)
            .arg("127.0.0.1")
            .args(ports)
            .output()
            .expect("python3 runs")
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "clients.py failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let got = String::from_utf8_lossy(&out.stdout).into_owned();
    let want = fixture("clients.txt");
    let (want, got) = (blocks(&want), blocks(&got));
    let differing: Vec<String> = want
        .iter()
        .zip(&got)
        .filter(|(w, g)| w != g)
        .map(|(w, g)| {
            format!(
                "{}\n    reference: {}\n    decoy:     {}",
                w.0,
                w.1.trim_end(),
                g.1.trim_end()
            )
        })
        .collect();
    assert!(
        differing.is_empty(),
        "{} of {} steps differ:\n  {}",
        differing.len(),
        want.len(),
        differing.join("\n  ")
    );
    assert_eq!(want.len(), got.len(), "number of steps");
    println!("{} client steps equal", want.len());
}
