//! Certificate logins: certificates signed by `ssh-keygen -s`, presented by the OpenSSH `ssh`
//! and `sftp` clients. Skips cleanly when the tools are missing.

mod common;
#[path = "common/memfs.rs"]
mod memfs;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{HONEY_USER, TestHandler, TestServer};
use memfs::MemFs;
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo};
use rsh_proto_ssh::files::SshFileSystem;
use rsh_proto_ssh::persona::{RequestReply, StreamlocalForward};
use rsh_proto_ssh::userkey::{Certificate, SignatureCheck};
use rsh_proto_ssh::{
    BackendRefusal, ExitStatus, SessionBackend, SessionIo, SessionKind, SessionRequest, SshEvent,
    SshHandler, SshPersona,
};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tokio::io::AsyncWriteExt as _;

const SSH: &str = "/usr/bin/ssh";
const SFTP: &str = "/usr/bin/sftp";
const KEYGEN: &str = "/usr/bin/ssh-keygen";

fn have_tools() -> bool {
    let ok = [SSH, SFTP, KEYGEN].iter().all(|p| Path::new(p).exists());
    if !ok {
        eprintln!("skipping: ssh, sftp or ssh-keygen not found");
    }
    ok
}

/// Writes what it was asked to run.
struct Report;

impl SessionBackend for Report {
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let what = match &request.kind {
            SessionKind::Exec { command } => format!("exec {}", String::from_utf8_lossy(command)),
            SessionKind::Shell => "shell".to_owned(),
            SessionKind::Subsystem { name } => format!("subsystem {name}"),
        };
        let original: Vec<&str> = request
            .env
            .iter()
            .filter(|(name, _)| name == "SSH_ORIGINAL_COMMAND")
            .map(|(_, value)| value.as_str())
            .collect();
        let line = format!("{what} original={original:?}\n");
        let mut stdout = io.stdout;
        Ok(Box::pin(async move {
            let _ = stdout.write_all(line.as_bytes()).await;
            ExitStatus::Code { code: 0 }
        }))
    }
}

struct Handler {
    inner: Arc<TestHandler>,
    fs: Arc<MemFs>,
}

impl SshHandler for Handler {
    fn host_keys(&self) -> &rsh_proto_ssh::HostKeySet {
        self.inner.host_keys()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.inner.auth_policy()
    }
    fn backend(&self) -> &dyn SessionBackend {
        &Report
    }
    fn event(&self, conn: &ConnInfo, event: SshEvent) {
        self.inner.event(conn, event);
    }
    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        Some(self.fs.clone())
    }
}

fn keygen(args: &[&str]) {
    let ok = std::process::Command::new(KEYGEN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("ssh-keygen")
        .success();
    assert!(ok, "ssh-keygen {args:?}");
}

/// A new key pair without passphrase.
fn key(dir: &Path, name: &str, kind: &str, bits: Option<&str>) -> PathBuf {
    let path = dir.join(name);
    let file = path.display().to_string();
    let mut args = vec!["-q", "-t", kind, "-N", "", "-C", "test", "-f", &file];
    if let Some(b) = bits {
        args.extend(["-b", b]);
    }
    keygen(&args);
    path
}

/// The blob of a one-line public key or certificate file.
fn blob(path: &Path) -> Vec<u8> {
    let text = std::fs::read_to_string(path).expect("public file");
    let field = text.split_whitespace().nth(1).expect("base64 field");
    STANDARD.decode(field).expect("base64")
}

fn fingerprint(key: &Path) -> String {
    rsh_proto_ssh::hostkey::fingerprint_sha256(&blob(&key.with_extension("pub")))
}

fn certificate_path(key: &Path) -> PathBuf {
    let name = key.file_name().expect("name").to_string_lossy();
    key.with_file_name(format!("{name}-cert.pub"))
}

/// Signs `user` with `ca`; `options` are further `ssh-keygen` arguments.
fn sign(ca: &Path, user: &Path, options: &[&str]) {
    let ca = ca.display().to_string();
    let public = user.with_extension("pub").display().to_string();
    let mut args = vec!["-q", "-s", &ca, "-I", "the-id", "-z", "7"];
    args.extend(options);
    args.push(&public);
    keygen(&args);
}

fn persona(trusted: &[&Path]) -> SshPersona {
    let mut p = common::fixture("illustrative-modern.yaml");
    // Certificate algorithms only: the client's fallback to the bare key is refused.
    p.auth.publickey.accepted_algorithms = [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-256",
        "rsa-sha2-512",
    ]
    .iter()
    .map(|a| format!("{a}-cert-v01@openssh.com"))
    .collect();
    p.auth.publickey.certificates.trusted_ca_fingerprints =
        trusted.iter().map(|ca| fingerprint(ca)).collect();
    p.sftp = Some(
        serde_yaml_ng::from_str("{ version: 3, exit_status: 0, symlink_target_first: true }")
            .expect("sftp persona"),
    );
    p
}

struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    /// The certificates the server saw, queries included, with whether each was taken.
    attempts: Vec<(Certificate, bool)>,
}

async fn output(program: &str, args: Vec<String>) -> std::process::Output {
    tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("the client finished in time")
    .expect("client output")
}

/// One connection with `user`'s certificate. `request` follows the destination; with
/// `subsystem` it names a subsystem.
async fn login(persona: SshPersona, user: &Path, request: &[&str], subsystem: bool) -> Run {
    let inner = TestHandler::new(common::host_keys());
    inner
        .policy
        .keys
        .lock()
        .unwrap()
        .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&blob(
            &certificate_path(user),
        )));
    let handler = Arc::new(Handler {
        inner: inner.clone(),
        fs: Arc::new(MemFs::new()),
    });
    let mut server = TestServer::start(persona, handler).await;
    let mut args = options(user);
    args.extend(["-p".to_owned(), server.port.to_string()]);
    if subsystem {
        args.push("-s".to_owned());
    }
    args.push(format!("{HONEY_USER}@127.0.0.1"));
    args.extend(request.iter().map(|s| (*s).to_owned()));
    let out = output(SSH, args).await;
    let _ = server.next_summary().await;
    let attempts = inner
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SshEvent::Auth(a) => a.certificate.map(|c| (c, a.accepted)),
            _ => None,
        })
        .collect();
    Run {
        status: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        attempts,
    }
}

fn options(user: &Path) -> Vec<String> {
    let mut args = vec![
        "-F".to_owned(),
        "/dev/null".to_owned(),
        "-i".to_owned(),
        user.display().to_string(),
    ];
    for option in [
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null",
        "LogLevel=ERROR",
        "ConnectTimeout=10",
        "IdentityAgent=none",
        "IdentitiesOnly=yes",
        "UpdateHostKeys=no",
        "PreferredAuthentications=publickey",
    ] {
        args.push("-o".to_owned());
        args.push(option.to_owned());
    }
    args
}

async fn accepted(persona: SshPersona, user: &Path) -> Certificate {
    let run = login(persona, user, &["true"], false).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "exec true original=[]\n");
    let (certificate, ok) = run.attempts.last().expect("a certificate attempt").clone();
    assert!(ok);
    certificate
}

/// The login fails; a refusal at the query already ends the client's attempt.
async fn refused(persona: SshPersona, user: &Path) {
    let run = login(persona, user, &["true"], false).await;
    assert_eq!(run.status, Some(255), "{}{}", run.stdout, run.stderr);
    assert!(run.stderr.contains("Permission denied"), "{}", run.stderr);
    assert!(!run.attempts.is_empty() && run.attempts.iter().all(|(_, ok)| !ok));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificates_of_every_ca_and_user_key_type_authenticate() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let cas = [
        ("ca_ed", "ed25519", None, "ssh-ed25519"),
        ("ca_p256", "ecdsa", Some("256"), "ecdsa-sha2-nistp256"),
        ("ca_p384", "ecdsa", Some("384"), "ecdsa-sha2-nistp384"),
        ("ca_p521", "ecdsa", Some("521"), "ecdsa-sha2-nistp521"),
        ("ca_rsa", "rsa", Some("2048"), "rsa-sha2-512"),
    ];
    let user = key(d, "user", "ed25519", None);
    for (name, kind, bits, signature) in cas {
        let ca = key(d, name, kind, bits);
        sign(&ca, &user, &["-n", "root", "-V", "-5m:+1h"]);
        let c = accepted(persona(&[&ca]), &user).await;
        assert_eq!(c.signature_algorithm, signature, "{name}");
        assert_eq!(c.ca_signature, SignatureCheck::Valid);
        assert_eq!(c.ca_fingerprint_sha256, fingerprint(&ca));
        assert_eq!(c.key_fingerprint_sha256, fingerprint(&user));
        assert_eq!((c.key_id.as_str(), c.serial, c.kind), ("the-id", 7, 1));
        assert_eq!(c.principals, ["root"]);
    }
    // The RSA CA signing with another hash, and user keys of the other types.
    let ca = d.join("ca_rsa");
    for (name, kind, bits, algorithm) in [
        ("user_rsa", "rsa", Some("2048"), "ssh-rsa"),
        ("user_p256", "ecdsa", Some("256"), "ecdsa-sha2-nistp256"),
        ("user_p384", "ecdsa", Some("384"), "ecdsa-sha2-nistp384"),
        ("user_p521", "ecdsa", Some("521"), "ecdsa-sha2-nistp521"),
    ] {
        let user = key(d, name, kind, bits);
        sign(&ca, &user, &["-t", "rsa-sha2-256", "-n", "root"]);
        let c = accepted(persona(&[&ca]), &user).await;
        assert_eq!(c.key_type, algorithm);
        assert_eq!(c.signature_algorithm, "rsa-sha2-256");
        assert_eq!(c.ca_signature, SignatureCheck::Valid);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn principal_validity_and_ca_decide() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let other = key(d, "other", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    let trusting = || persona(&[&ca]);

    sign(&ca, &user, &["-n", "alice,root"]);
    accepted(trusting(), &user).await;
    refused(persona(&[&other]), &user).await;
    refused(persona(&[]), &user).await;

    sign(&ca, &user, &["-n", "alice"]);
    refused(trusting(), &user).await;
    let mut any_name = trusting();
    any_name.auth.publickey.certificates.require_principal = false;
    accepted(any_name, &user).await;

    // Without principals.
    sign(&ca, &user, &[]);
    refused(trusting(), &user).await;
    let mut lenient = trusting();
    lenient
        .auth
        .publickey
        .certificates
        .empty_principals_match_any = true;
    accepted(lenient, &user).await;

    for window in ["20200101:20200102", "+1h:+2h"] {
        sign(&ca, &user, &["-n", "root", "-V", window]);
        refused(trusting(), &user).await;
        let mut unchecked = trusting();
        unchecked.auth.publickey.certificates.check_validity = false;
        accepted(unchecked, &user).await;
    }
}

struct AnyHostKey;

impl russh::client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Presents the certificate with `russh`, which, unlike `ssh`, sends one it has not checked.
async fn russh_login(persona: SshPersona, user: &Path) -> (bool, Certificate) {
    let certificate = russh::keys::load_openssh_certificate(certificate_path(user)).expect("cert");
    let secret = russh::keys::load_secret_key(user, None).expect("key");
    let inner = TestHandler::new(common::host_keys());
    let handler = Arc::new(Handler {
        inner: inner.clone(),
        fs: Arc::new(MemFs::new()),
    });
    inner
        .policy
        .keys
        .lock()
        .unwrap()
        .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&blob(
            &certificate_path(user),
        )));
    let server = TestServer::start(persona, handler).await;
    let config = Arc::new(russh::client::Config::default());
    let mut session = russh::client::connect(config, ("127.0.0.1", server.port), AnyHostKey)
        .await
        .expect("connect");
    let result = session
        .authenticate_openssh_cert(
            HONEY_USER,
            PrivateKeyWithHashAlg::new(Arc::new(secret), None),
            certificate,
        )
        .await
        .expect("authentication exchange");
    // The last word on the certificate: a query comes first when the server takes it.
    let recorded = inner.events().into_iter().rev().find_map(|e| match e {
        SshEvent::Auth(a) => a.certificate.map(|c| (a.accepted, c)),
        _ => None,
    });
    let (accepted, certificate) = recorded.expect("a recorded certificate");
    assert_eq!(accepted, result.success());
    (accepted, certificate)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_altered_after_signing_or_for_a_host_is_refused() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    sign(&ca, &user, &["-n", "root"]);
    // As signed, russh gets in: the refusals below are about the certificate.
    let (ok, c) = russh_login(persona(&[&ca]), &user).await;
    assert!(ok);
    assert_eq!(c.ca_signature, SignatureCheck::Valid);

    let path = certificate_path(&user);
    let mut bytes = blob(&path);
    let at = bytes
        .windows(6)
        .position(|w| w == b"the-id")
        .expect("key id");
    bytes[at] = b'T';
    let text = std::fs::read_to_string(&path).unwrap();
    let kind = text.split_whitespace().next().unwrap();
    std::fs::write(&path, format!("{kind} {}\n", STANDARD.encode(bytes))).unwrap();
    let (ok, c) = russh_login(persona(&[&ca]), &user).await;
    assert_eq!(c.key_id, "The-id");
    assert_eq!((ok, c.ca_signature), (false, SignatureCheck::Invalid));

    sign(&ca, &user, &["-h", "-n", "root"]);
    let (ok, c) = russh_login(persona(&[&ca]), &user).await;
    assert_eq!(
        (ok, c.kind, c.ca_signature),
        (false, 2, SignatureCheck::Valid)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn critical_options_are_applied() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    let trusting = || persona(&[&ca]);

    sign(
        &ca,
        &user,
        &["-n", "root", "-O", "source-address=127.0.0.1/32"],
    );
    accepted(trusting(), &user).await;
    sign(
        &ca,
        &user,
        &["-n", "root", "-O", "source-address=10.0.0.0/8,::1"],
    );
    refused(trusting(), &user).await;

    sign(&ca, &user, &["-n", "root", "-O", "verify-required"]);
    refused(trusting(), &user).await;

    sign(
        &ca,
        &user,
        &["-n", "root", "-O", "critical:x@example.com=y"],
    );
    refused(trusting(), &user).await;
    let mut lenient = trusting();
    lenient
        .auth
        .publickey
        .certificates
        .refuse_unknown_critical_options = false;
    let c = accepted(lenient, &user).await;
    assert_eq!(c.critical_options[0].0, "x@example.com");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forced_command_replaces_what_the_client_asked_for() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    sign(
        &ca,
        &user,
        &["-n", "root", "-O", "force-command=/bin/only this"],
    );
    let forcing = || {
        let mut p = persona(&[&ca]);
        p.auth.publickey.certificates.apply_force_command = true;
        p
    };

    // Off by default: captured with the certificate, not applied.
    let run = login(persona(&[&ca]), &user, &["cat /etc/shadow"], false).await;
    assert_eq!(
        run.stdout, "exec cat /etc/shadow original=[]\n",
        "{}",
        run.stderr
    );
    assert_eq!(run.attempts[0].0.critical_options[0].0, "force-command");

    let run = login(forcing(), &user, &["cat /etc/shadow"], false).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(
        run.stdout,
        "exec /bin/only this original=[\"cat /etc/shadow\"]\n"
    );
    // A shell request.
    let run = login(forcing(), &user, &[], false).await;
    assert_eq!(
        run.stdout, "exec /bin/only this original=[]\n",
        "{}",
        run.stderr
    );
    // The engine's own SFTP does not answer in place of the forced command.
    let run = login(forcing(), &user, &["sftp"], true).await;
    assert_eq!(
        run.stdout, "exec /bin/only this original=[]\n",
        "{}",
        run.stderr
    );
    // Neither does the engine's scp.
    let mut p = forcing();
    p.scp = Some(serde_yaml_ng::from_str("{}").unwrap());
    let run = login(p, &user, &["scp -t /tmp"], false).await;
    assert_eq!(
        run.stdout,
        "exec /bin/only this original=[\"scp -t /tmp\"]\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forced_internal_sftp_keeps_the_sftp_subsystem() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    sign(
        &ca,
        &user,
        &["-n", "root", "-O", "force-command=internal-sftp"],
    );
    let mut p = persona(&[&ca]);
    p.auth.publickey.certificates.apply_force_command = true;

    let run = login(p.clone(), &user, &["id"], false).await;
    assert_eq!(run.stdout, "exec internal-sftp original=[\"id\"]\n");

    let inner = TestHandler::new(common::host_keys());
    inner
        .policy
        .keys
        .lock()
        .unwrap()
        .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&blob(
            &certificate_path(&user),
        )));
    let server = TestServer::start(
        p,
        Arc::new(Handler {
            inner,
            fs: Arc::new(MemFs::new()),
        }),
    )
    .await;
    let batch = d.join("batch");
    std::fs::write(&batch, "pwd\n").unwrap();
    let mut args = options(&user);
    args.extend([
        "-P".to_owned(),
        server.port.to_string(),
        "-b".to_owned(),
        batch.display().to_string(),
        format!("{HONEY_USER}@127.0.0.1"),
    ]);
    let out = output(SFTP, args).await;
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Remote working directory: /root"), "{text}");
}

/// What a session with `user`'s certificate shows the client at its debug level.
async fn verbose(persona: SshPersona, user: &Path, more: &[&str]) -> Run {
    let mut request = vec!["-v"];
    request.extend_from_slice(more);
    login(persona, user, &request, false).await
}

fn held_to_permissions(ca: &Path) -> SshPersona {
    let mut p = persona(&[ca]);
    p.auth.publickey.certificates.permissions = Some(
        serde_yaml_ng::from_str(
            "{ forwarding_refusal: { code: 1, description: open failed }, \
               x11_refusal_debug: X11 forwarding disabled by key options., \
               options_debug: 'cert: key options:{options}' }",
        )
        .expect("permissions"),
    );
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_held_to_what_the_certificate_permits() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "ed25519", None);
    let user = key(d, "user", "ed25519", None);
    let pty_refused = "PTY allocation request failed";
    let options = |run: &Run| -> Vec<String> {
        let line = run
            .stderr
            .lines()
            .find(|l| l.contains("cert: key options:"));
        let line = line.unwrap_or_else(|| panic!("no options line: {}", run.stderr));
        let (_, rest) = line.split_once("cert: key options:").expect("found");
        rest.split_whitespace().map(str::to_owned).collect()
    };

    sign(&ca, &user, &["-n", "root"]);
    let run = verbose(held_to_permissions(&ca), &user, &["-tt", "true"]).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert!(!run.stderr.contains(pty_refused), "{}", run.stderr);
    assert_eq!(
        options(&run),
        [
            "agent-forwarding",
            "port-forwarding",
            "pty",
            "user-rc",
            "x11-forwarding"
        ]
    );

    sign(&ca, &user, &["-n", "root", "-O", "clear"]);
    // The client gives up when a terminal it insisted on is refused.
    let run = verbose(held_to_permissions(&ca), &user, &["-tt", "true"]).await;
    assert_eq!(run.status, Some(255), "{}", run.stderr);
    assert!(run.stderr.contains(pty_refused), "{}", run.stderr);
    assert!(options(&run).is_empty());
    let run = verbose(held_to_permissions(&ca), &user, &["-W", "10.0.0.1:80"]).await;
    assert!(
        run.stderr
            .contains("administratively prohibited: open failed"),
        "{}",
        run.stderr
    );
    // A socket forward is a forward too, however the persona grants it.
    let socket = ["-R", "/tmp/rsh-proto-ssh-cert.sock:127.0.0.1:1", "true"];
    let socket_refused = "remote port forwarding failed for listen path";
    let granting = |modelled: bool| {
        let mut p = held_to_permissions(&ca);
        p.connection.streamlocal_forward = modelled.then_some(StreamlocalForward {
            max_path: 107,
            listener_channels: 1,
            rebind_after_cancel: false,
            check_path: false,
            grant_empty_path: false,
            loop_back: false,
        });
        p.connection.global_requests_success = vec!["streamlocal-forward@openssh.com".into()];
        p
    };
    for modelled in [true, false] {
        let run = verbose(granting(modelled), &user, &socket).await;
        assert!(run.stderr.contains(socket_refused), "{}", run.stderr);
    }
    sign(&ca, &user, &["-n", "root"]);
    for modelled in [true, false] {
        let run = verbose(granting(modelled), &user, &socket).await;
        assert!(!run.stderr.contains(socket_refused), "{}", run.stderr);
    }
    sign(&ca, &user, &["-n", "root", "-O", "clear"]);
    // So is a port forward, however the persona would answer it.
    let port = ["-R", "127.0.0.1:18999:127.0.0.1:1", "true"];
    let port_refused = "remote port forwarding failed for listen port 18999";
    let port_granted = "remote forward success";
    let granting = || {
        let mut p = held_to_permissions(&ca);
        p.connection.tcpip_forward.reply = RequestReply::Success;
        p
    };
    let run = verbose(granting(), &user, &port).await;
    assert!(run.stderr.contains(port_refused), "{}", run.stderr);
    sign(&ca, &user, &["-n", "root"]);
    let run = verbose(granting(), &user, &port).await;
    assert!(run.stderr.contains(port_granted), "{}", run.stderr);
    sign(&ca, &user, &["-n", "root", "-O", "clear"]);
    // A persona that does not say how to hold a session to them does not.
    let run = verbose(persona(&[&ca]), &user, &["-tt", "true"]).await;
    assert!(!run.stderr.contains(pty_refused), "{}", run.stderr);
    assert!(!run.stderr.contains("key options"), "{}", run.stderr);

    // Extensions past the 256 that are kept still count.
    let many: Vec<String> = (0..300)
        .map(|i| format!("extension:a{i:03}@example.com=v"))
        .collect();
    let mut arguments = vec!["-n", "root", "-O", "clear"];
    for extension in &many {
        arguments.extend(["-O", extension]);
    }
    arguments.extend(["-O", "permit-pty"]);
    sign(&ca, &user, &arguments);
    let run = verbose(held_to_permissions(&ca), &user, &["-tt", "true"]).await;
    assert!(!run.stderr.contains(pty_refused), "{}", run.stderr);
    assert_eq!(options(&run), ["pty"]);
    let c = &run.attempts.last().expect("a certificate").0;
    assert_eq!(c.extensions.len(), 256);
    assert!(c.permits.pty && !c.permits.port_forwarding);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ca_signature_algorithm_the_persona_leaves_out_is_refused() {
    if !have_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ca = key(d, "ca", "rsa", Some("2048"));
    let user = key(d, "user", "ed25519", None);
    let listed = || {
        let mut p = persona(&[&ca]);
        p.auth.publickey.certificates.ca_signature_algorithms =
            vec!["rsa-sha2-512".to_owned(), "rsa-sha2-256".to_owned()];
        p
    };
    sign(&ca, &user, &["-t", "ssh-rsa", "-n", "root"]);
    // Without a list, any signature the engine verifies will do.
    let c = accepted(persona(&[&ca]), &user).await;
    assert_eq!(c.signature_algorithm, "ssh-rsa");
    refused(listed(), &user).await;
    sign(&ca, &user, &["-t", "rsa-sha2-256", "-n", "root"]);
    accepted(listed(), &user).await;
}
