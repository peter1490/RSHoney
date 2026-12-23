//! Multi-factor authentication and the capture of replication commands.
//!
//! The factor exchange is driven by the test client and, when the image is present, by
//! Oracle's own `mysql` 8.4.13 client with `--password2` (never pulls; skips otherwise).
//! The community server cannot configure a second factor, so nothing here is captured from
//! a reference: the tests show that a real client can answer the exchange.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{CapturedSecret, ConnInfo, Env, TestEnv};
use rsh_proto_mysql::codec::parse_replication;
use rsh_proto_mysql::{
    AnomalyKind, AuthFactor, CommandReply, EventLog, FactorAnswer, MyEvent, MyEventKind, MyPersona,
    MyServices, RecordedResponder, ReplicationReplies, serve_connection,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

const MFA: u32 = 1 << 28;
/// The illustrative persona's `access_denied`.
const ACCESS_DENIED: u16 = 7001;

fn factor(users: Option<&str>, plugin: &str, data_hex: &str, answer: FactorAnswer) -> AuthFactor {
    AuthFactor {
        users: users.map(|u| vec![u.to_owned()]),
        plugin: plugin.to_owned(),
        data_hex: data_hex.to_owned(),
        answer,
        error: "access_denied".to_owned(),
    }
}

/// `admin` needs a password and a token on top of the first factor.
fn two_factor_persona() -> MyPersona {
    let mut p = alpha();
    p.greeting
        .capabilities
        .push("multi_factor_authentication".to_owned());
    p.auth.factors = vec![
        factor(
            Some("admin"),
            "mysql_clear_password",
            "",
            FactorAnswer::Password,
        ),
        factor(
            Some("admin"),
            "illustrative_token_plugin",
            "0102",
            FactorAnswer::Token,
        ),
    ];
    p.validate().expect("valid");
    p
}

fn factor_packet(plugin: &str, data: &[u8]) -> Vec<u8> {
    let mut p = vec![0x02];
    p.extend_from_slice(plugin.as_bytes());
    p.push(0);
    p.extend_from_slice(data);
    p
}

fn factor_creds(ev: &[MyEvent]) -> Vec<(String, CapturedSecret, bool)> {
    ev.iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Credential {
                credential,
                decision,
                ..
            } if credential.mechanism.starts_with("mysql_factor:") => Some((
                credential.mechanism.clone(),
                credential.secret.clone(),
                matches!(decision, rsh_base::AuthDecision::Accept { .. }),
            )),
            _ => None,
        })
        .collect()
}

/// Logs in with the first factor and returns the greeting and what follows it (past the
/// `caching_sha2_password` fast-auth result), which may ask for the next factor.
async fn first_factor<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut Raw<S>,
    caps: u32,
    user: &str,
    pw: &str,
) -> (Greeting, Vec<u8>) {
    let (_, g) = raw.read().await.expect("greeting");
    let g = parse_greeting(&g);
    let hello = Hello {
        caps,
        user,
        auth: auth_for(&g.plugin, pw, &g.scramble),
        db: None,
        plugin: Some(&g.plugin),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let mut p = raw.read_payload().await;
    if p == [0x01, 0x03] {
        p = raw.read_payload().await;
    }
    (g, p)
}

#[tokio::test]
async fn further_factors_are_asked_in_order_and_captured() {
    let mut h = start(Opts::new(two_factor_persona()));
    let mut raw = Raw::new(&mut h.client);
    let (g, first) = first_factor(&mut raw, cap::BASE | MFA, "admin", "s3cret").await;
    assert_ne!(g.caps & MFA, 0, "advertised");
    assert_eq!(first, factor_packet("mysql_clear_password", b""));
    raw.write(b"s3cret\0").await;
    assert_eq!(
        raw.read_payload().await,
        factor_packet("illustrative_token_plugin", &[1, 2])
    );
    raw.write(&[0xde, 0xad, 0x00, 0xbe]).await;
    assert_eq!(raw.read_payload().await[0], 0, "OK after both factors");
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("admin"));
    assert_eq!(
        factor_creds(&ev),
        vec![
            (
                "mysql_factor:mysql_clear_password".to_owned(),
                CapturedSecret::Plaintext {
                    password: "s3cret".into()
                },
                true
            ),
            (
                "mysql_factor:illustrative_token_plugin".to_owned(),
                // Opaque bytes are kept whole, the NUL included.
                CapturedSecret::PlaintextBytes {
                    password: vec![0xde, 0xad, 0x00, 0xbe]
                },
                true
            ),
        ]
    );
}

#[tokio::test]
async fn a_refused_factor_ends_the_login() {
    for (second, third) in [("wrong", None), ("s3cret", Some(FactorAnswer::Refuse))] {
        let mut p = two_factor_persona();
        if let (Some(answer), Some(f)) = (third, p.auth.factors.get_mut(1)) {
            f.answer = answer;
        }
        let mut h = start(Opts::new(p));
        let mut raw = Raw::new(&mut h.client);
        let _ = first_factor(&mut raw, cap::BASE | MFA, "admin", "s3cret").await;
        raw.write(format!("{second}\0").as_bytes()).await;
        let mut reply = raw.read_payload().await;
        if third.is_some() {
            assert_eq!(reply[0], 0x02);
            raw.write(b"token").await;
            reply = raw.read_payload().await;
        }
        assert_eq!(reply[0], 0xff);
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), ACCESS_DENIED);
        let (s, ev) = finish(h).await;
        assert_eq!(s.authenticated_as, None);
        assert!(!factor_creds(&ev).last().unwrap().2);
    }
}

#[tokio::test]
async fn factors_apply_only_to_their_users_and_capable_clients() {
    for (user, pw, caps) in [
        ("legacy", "oldpass", cap::BASE | MFA),
        // Assumption, not checked against a server: without the capability, no factor.
        ("admin", "s3cret", cap::BASE),
    ] {
        let mut h = start(Opts::new(two_factor_persona()));
        let mut raw = Raw::new(&mut h.client);
        let (_, last) = login(&mut raw, caps, user, pw, None).await;
        assert_eq!(last[0], 0, "{user}: {last:?}");
        let (_, ev) = finish(h).await;
        assert!(factor_creds(&ev).is_empty());
    }
}

/// Changing to a user with further factors asks for them too: a login that skips them
/// would let `COM_CHANGE_USER` into an account that a new connection cannot enter.
#[tokio::test]
async fn change_user_asks_for_the_further_factors() {
    let mut h = start(Opts::new(two_factor_persona()));
    let mut raw = Raw::new(&mut h.client);
    let (g, last) = login(&mut raw, cap::BASE | MFA, "legacy", "oldpass", None).await;
    assert_eq!(last[0], 0);
    // `admin` uses caching_sha2_password: the server switches to it.
    let mut p = vec![0x11];
    p.extend_from_slice(b"admin\0");
    p.push(0);
    p.push(0);
    p.extend_from_slice(&45u16.to_le_bytes());
    p.extend_from_slice(b"mysql_native_password\0");
    raw.command(&p).await;
    let switch = raw.read_payload().await;
    assert_eq!(switch[0], 0xfe, "{switch:?}");
    let end = 1 + switch[1..].iter().position(|&b| b == 0).unwrap();
    let scramble = switch[end + 1..].strip_suffix(&[0]).unwrap();
    assert_eq!(scramble.len(), g.scramble.len());
    raw.write(&sha2_scramble("s3cret", scramble)).await;
    assert_eq!(raw.read_payload().await, [0x01, 0x03]);
    assert_eq!(
        raw.read_payload().await,
        factor_packet("mysql_clear_password", b"")
    );
    raw.write(b"not-it\0").await;
    assert_eq!(raw.read_payload().await[0], 0xff);
    let (_, ev) = finish(h).await;
    assert_eq!(factor_creds(&ev).len(), 1);
}

// ------------------------------------------------------------------------------------------
// Oracle's client
// ------------------------------------------------------------------------------------------

const MYSQL_IMAGE: &str =
    "mysql@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378";

/// Containers run one at a time (memory on the test machine is shared).
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serves `persona` on an ephemeral loopback port.
async fn listen(
    persona: MyPersona,
    responder: RecordedResponder,
) -> (u16, EventLog, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let log2 = log.clone();
    let persona = Arc::new(persona);
    let responder = Arc::new(responder);
    let accept = tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let services = MyServices::new(responder.clone())
                .with_observer(Arc::new(log2.clone()))
                .with_auth_policy(Arc::new(default_honey()));
            let persona = persona.clone();
            tokio::spawn(async move {
                let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 3));
                let _ = serve_connection(sock, conn, persona, Arc::new(services), env).await;
            });
        }
    });
    (port, log, accept)
}

fn docker(args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new("docker")
        .args(args)
        .output()
        .expect("docker runs");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// Removes the container and its anonymous volume when the test ends, however it ends.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.0]);
    }
}

/// A real MySQL 8.4.13 server told to replicate from the engine registers itself (with its
/// `report_*` settings, which the engine captures) and then asks for the binary log.
#[tokio::test]
async fn a_real_replica_registers_and_asks_for_the_log() {
    if !cfg!(target_os = "linux") || !image_present() {
        eprintln!("skipping: needs Linux, Docker and the image {MYSQL_IMAGE}");
        return;
    }
    let _guard = DOCKER.lock().await;
    let mut persona = captured();
    for code in [18, 21, 30] {
        persona.protocol.command_errors.remove(&code);
    }
    persona.protocol.replication = Some(ReplicationReplies {
        register: CommandReply::Ok,
        dump: CommandReply::Eof,
    });
    let (port, log, accept) = listen(persona, captured_responder()).await;
    // The replica's own port: ephemeral, released just before the server takes it.
    let own = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let container = Container(format!("rsh-proto-mysql-replica-{}", std::process::id()));
    let name = container.0.as_str();
    let (ok, text) = docker(&[
        "run",
        "-d",
        "--name",
        name,
        "--network",
        "host",
        "--memory",
        "1g",
        "-e",
        "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
        MYSQL_IMAGE,
        "--server-id=2",
        "--mysqlx=OFF",
        "--bind-address=127.0.0.1",
        &format!("--port={own}"),
        "--report-host=replica.example",
        "--report-user=report_user",
        "--report-password=report-pass",
        "--report-port=3399",
    ]);
    assert!(ok, "{text}");
    let source = format!(
        "CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1', SOURCE_PORT={port}, \
         SOURCE_USER='admin', SOURCE_PASSWORD='s3cret', GET_SOURCE_PUBLIC_KEY=1; \
         START REPLICA IO_THREAD"
    );
    let sql = |statement: &str| {
        docker(&[
            "exec",
            name,
            "mysql",
            "-h127.0.0.1",
            &format!("-P{own}"),
            "-uroot",
            "-e",
            statement,
        ])
    };
    // The temporary server of the image's initialisation does not listen on TCP.
    let mut last = String::new();
    let mut started = false;
    for _ in 0..180 {
        let (ok, text) = sql(&source);
        last = text;
        if ok {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(started, "replica never accepted the statement: {last}");
    let mut seen = Vec::new();
    for _ in 0..120 {
        seen = log.events();
        let asked = replication_events(&seen).iter().any(|k| {
            matches!(k, AnomalyKind::ReplicationCommand { command, .. } if command.starts_with("binlog_dump"))
        });
        if asked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let status = sql("SHOW REPLICA STATUS\\G").1;
    accept.abort();
    let commands = replication_events(&seen);
    assert!(
        matches!(
            commands.first(),
            Some(AnomalyKind::ReplicationCommand { command, server_id: 2, host: Some(h), user: Some(u), port: Some(3399), .. })
                if command == "register_replica" && h == "replica.example" && u == "report_user"
        ),
        "{commands:?}\n{status}"
    );
    assert!(
        matches!(
            commands.get(1),
            Some(AnomalyKind::ReplicationCommand { command, server_id: 2, position: Some(_), .. })
                if command == "binlog_dump"
        ),
        "{commands:?}\n{status}"
    );
    assert!(
        seen.iter().any(|e| matches!(
            &e.kind,
            MyEventKind::Credential { credential, .. }
                if credential.mechanism == "mysql_register_replica"
                    && credential.secret == CapturedSecret::Plaintext { password: "report-pass".into() }
        )),
        "registration password captured"
    );
}

fn image_present() -> bool {
    std::process::Command::new("docker")
        .args(["image", "inspect", MYSQL_IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[tokio::test]
async fn oracle_client_answers_a_second_factor() {
    if !cfg!(target_os = "linux") || !image_present() {
        eprintln!("skipping: needs Linux, Docker and the image {MYSQL_IMAGE}");
        return;
    }
    let _guard = DOCKER.lock().await;
    let mut persona = two_factor_persona();
    persona.auth.factors.truncate(1);
    let (port, log, accept) = listen(persona, responder()).await;
    for (password2, succeeds) in [("s3cret", true), ("guess2", false)] {
        let name = format!("rsh-proto-mysql-mfa-{}-{succeeds}", std::process::id());
        let out = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::process::Command::new("docker")
                .args(["run", "--rm", "--name", &name, "--network", "host"])
                .args(["--memory", "256m", "--entrypoint", "mysql", MYSQL_IMAGE])
                .args([
                    "--no-defaults",
                    "-h127.0.0.1",
                    "-uadmin",
                    "--ssl-mode=DISABLED",
                ])
                .arg(format!("-P{port}"))
                .arg("--password1=s3cret")
                .arg(format!("--password2={password2}"))
                .args([
                    "--enable-cleartext-plugin",
                    "-N",
                    "-e",
                    "SELECT CURRENT_USER(), DATABASE(), CONNECTION_ID()",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let out = out.expect("client ends").expect("docker runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), succeeds, "{password2}: {err}");
        if !succeeds {
            assert!(err.contains("ERROR 7001 (28000)"), "{err}");
        }
    }
    accept.abort();
    let seen: Vec<_> = factor_creds(&log.events())
        .into_iter()
        .map(|(_, secret, ok)| (secret, ok))
        .collect();
    let plain = |p: &str| CapturedSecret::Plaintext { password: p.into() };
    assert_eq!(
        seen,
        vec![(plain("s3cret"), true), (plain("guess2"), false)]
    );
}

// ------------------------------------------------------------------------------------------
// Replication commands
// ------------------------------------------------------------------------------------------

fn captured() -> MyPersona {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-mysql-8.4.13/persona.yaml"
    );
    let p: MyPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(path).expect("persona readable"))
            .expect("persona parses");
    p.validate().expect("persona valid");
    p
}

fn captured_responder() -> RecordedResponder {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-mysql-8.4.13/exchanges.yaml"
    );
    RecordedResponder::from_yaml(&std::fs::read_to_string(path).expect("exchanges readable"))
        .expect("exchanges load")
}

fn register(server_id: u32, host: &[u8], user: &[u8], password: &[u8], port: u16) -> Vec<u8> {
    let mut p = vec![0x15];
    p.extend_from_slice(&server_id.to_le_bytes());
    for f in [host, user, password] {
        p.push(u8::try_from(f.len()).unwrap());
        p.extend_from_slice(f);
    }
    p.extend_from_slice(&port.to_le_bytes());
    p.extend_from_slice(&[0; 8]);
    p
}

fn dump() -> Vec<u8> {
    let mut p = vec![0x12];
    p.extend_from_slice(&4u32.to_le_bytes());
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&77u32.to_le_bytes());
    p.extend_from_slice(b"binlog.000001");
    p
}

fn dump_gtid() -> Vec<u8> {
    let mut p = vec![0x1e];
    p.extend_from_slice(&0x04u16.to_le_bytes());
    p.extend_from_slice(&78u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&4u64.to_le_bytes());
    p.extend_from_slice(&8u32.to_le_bytes());
    p.extend_from_slice(&[0; 8]);
    p
}

fn replication_events(ev: &[MyEvent]) -> Vec<&AnomalyKind> {
    ev.iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Anomaly { kind }
                if matches!(kind, AnomalyKind::ReplicationCommand { .. }) =>
            {
                Some(kind)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn replication_commands_are_captured_and_answered_as_the_persona_says() {
    for (persona, register_code, dump_first) in [
        // The captured server refuses them to an account without the privilege.
        (captured(), Some(1045), 0xff),
        (
            {
                let mut p = alpha();
                p.protocol.replication = Some(ReplicationReplies {
                    register: CommandReply::Ok,
                    dump: CommandReply::Eof,
                });
                p
            },
            None,
            0xfe,
        ),
    ] {
        let mut h = start(Opts::new(persona));
        let mut raw = Raw::new(&mut h.client);
        let (_, last) = login(&mut raw, cap::BASE, "admin", "s3cret", None).await;
        assert_eq!(last[0], 0, "{last:?}");
        raw.command(&register(
            77,
            b"replica.example",
            b"repl",
            b"r3pl-pass",
            3307,
        ))
        .await;
        let r = raw.read_payload().await;
        match register_code {
            Some(code) => assert_eq!(u16::from_le_bytes([r[1], r[2]]), code),
            None => assert_eq!(r[0], 0),
        }
        for packet in [dump(), dump_gtid()] {
            raw.command(&packet).await;
            assert_eq!(raw.read_payload().await[0], dump_first);
        }
        let (_, ev) = finish(h).await;
        let seen = replication_events(&ev);
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_eq!(
            seen[0],
            &AnomalyKind::ReplicationCommand {
                command: "register_replica".into(),
                server_id: 77,
                flags: 0,
                file: None,
                position: None,
                gtid_bytes: None,
                host: Some("replica.example".into()),
                user: Some("repl".into()),
                port: Some(3307),
            }
        );
        assert!(matches!(
            seen[1],
            AnomalyKind::ReplicationCommand { command, file: Some(f), position: Some(4), server_id: 77, flags: 1, .. }
                if command == "binlog_dump" && f == "binlog.000001"
        ));
        assert!(matches!(
            seen[2],
            AnomalyKind::ReplicationCommand { command, position: Some(4), server_id: 78, gtid_bytes: Some(8), .. }
                if command == "binlog_dump_gtid"
        ));
        let registered = ev
            .iter()
            .find_map(|e| match &e.kind {
                MyEventKind::Credential { credential, .. }
                    if credential.mechanism == "mysql_register_replica" =>
                {
                    Some(credential)
                }
                _ => None,
            })
            .expect("registration password captured");
        assert_eq!(registered.username.as_deref(), Some("repl"));
        assert_eq!(
            registered.secret,
            CapturedSecret::Plaintext {
                password: "r3pl-pass".into()
            }
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn replication_parser_never_panics(code in prop::sample::select(vec![0x12u8, 0x15, 0x1e]), body in prop::collection::vec(any::<u8>(), 0..128)) {
        let _ = parse_replication(code, &body);
    }

    /// A truncated registration is not reported with made-up fields.
    #[test]
    fn truncated_registrations_parse_whole_or_not_at_all(cut in 0usize..30) {
        let full = register(1, b"h", b"user", b"password", 9);
        let body = full.get(1..).unwrap();
        let needed = body.len() - 8;
        let n = cut.min(body.len());
        prop_assert_eq!(parse_replication(0x15, &body[..n]).is_some(), n >= needed);
    }
}
