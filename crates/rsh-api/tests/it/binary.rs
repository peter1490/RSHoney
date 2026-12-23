//! The `rsh-api` program itself, started with stores configured but unreachable: what it
//! demands before it serves outside development, and what it says about its stand-ins. No
//! store, network or Docker is needed (port 9 of the loopback interface refuses connections).

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(120);

/// A fresh directory under the system's temporary directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "rsh-api-binary-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// A key file only its owner can read.
    fn key_file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SEAL: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SIGN: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f";

/// The program with unreachable stores and nothing inherited from the caller's environment.
fn program(vars: &[(&str, &Path)], extra: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rsh-api"));
    c.env_clear()
        .env("RSH_API_LISTEN", "127.0.0.1:0")
        .env("RSH_LOG_FORMAT", "json")
        .env("RSH_DATABASE_URL", "postgres://u:p@127.0.0.1:9/rsh")
        .env("RSH_CLICKHOUSE_URL", "http://127.0.0.1:9")
        .env("RSH_CLICKHOUSE_DATABASE", "rsh")
        .env("RSH_CLICKHOUSE_USER", "rsh")
        .env("RSH_CLICKHOUSE_PASSWORD", "p")
        .env("RSH_S3_ENDPOINT", "http://127.0.0.1:9")
        .env("RSH_S3_REGION", "us-east-1")
        .env("RSH_S3_ACCESS_KEY_ID", "k")
        .env("RSH_S3_SECRET_ACCESS_KEY", "s")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in vars {
        c.env(k, v);
    }
    for (k, v) in extra {
        c.env(k, v);
    }
    c
}

/// Runs to the end (the program refuses to start) and returns what it wrote.
fn refused(mut c: Command) -> String {
    let mut child = c.spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if started.elapsed() > WAIT {
            let _ = child.kill();
            panic!("the program served instead of refusing");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let mut text = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// Starts it, collects its log until it listens, then stops it.
fn listening(mut c: Command) -> String {
    let mut child = c.spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut log = String::new();
    let mut up = false;
    while started.elapsed() < WAIT && !up {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                up = line.contains("rsh-api listening");
                log.push_str(&line);
                log.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    drop(rx);
    let _ = reader.join();
    let mut errors = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut errors);
    }
    assert!(up, "never listened:\n{log}\n{errors}");
    log
}

#[test]
fn outside_development_it_refuses_to_start_without_its_keys() {
    let dir = Dir::new("refuse");
    let sealing = dir.key_file("sealing.keys", &format!("2026-01 {SEAL}\n"));
    let signing = dir.key_file("signing.key", SIGN);

    let text = refused(program(&[], &[]));
    assert!(text.contains("no sealing key"), "{text}");
    let text = refused(program(&[("RSH_API_SEALING_KEY_FILE", &sealing)], &[]));
    assert!(text.contains("no signing key"), "{text}");
    let text = refused(program(&[("RSH_API_SIGNING_KEY_FILE", &signing)], &[]));
    assert!(text.contains("no sealing key"), "{text}");

    // A key file that others can read is not used.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sealing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let text = refused(program(
            &[
                ("RSH_API_SEALING_KEY_FILE", &sealing),
                ("RSH_API_SIGNING_KEY_FILE", &signing),
            ],
            &[],
        ));
        assert!(text.contains("sealing.key_file"), "{text}");
        assert!(text.contains("0600"), "{text}");
        assert!(!text.contains(SEAL), "{text}");
    }
}

#[test]
fn with_its_keys_it_serves_and_names_every_stand_in() {
    let dir = Dir::new("serve");
    let sealing = dir.key_file("sealing.keys", &format!("2026-01 {SEAL}\n"));
    let signing = dir.key_file("signing.key", SIGN);
    let log = listening(program(
        &[
            ("RSH_API_SEALING_KEY_FILE", &sealing),
            ("RSH_API_SIGNING_KEY_FILE", &signing),
        ],
        &[],
    ));
    for capability in [
        "backups",
        "case_sync",
        "session_control",
        "retention",
        "single_sign_on",
    ] {
        assert!(
            log.lines().any(|l| l.contains("answers not_configured")
                && l.contains(&format!("\"capability\":\"{capability}\""))),
            "{capability} is not announced:\n{log}"
        );
    }
    // The audit forwarder comes with `[delivery]`, which is on unless it is turned off.
    assert!(!log.contains("audit_forwarding"), "{log}");
    // Lab replay has an adapter on the stores (it answers `not_configured` while no lab
    // worker key exists: `lab_worker`).
    assert!(!log.contains("\"capability\":\"lab_replay\""), "{log}");
    assert!(log.contains("reviewed stand-in"), "{log}");
    assert!(!log.contains("what it holds is lost on exit"), "{log}");
    assert!(
        !log.contains(SEAL) && !log.contains(SIGN),
        "a key was logged"
    );
}

#[test]
fn development_on_stores_starts_without_keys_and_says_what_that_costs() {
    let log = listening(program(&[], &[("RSH_API_DEV", "1")]));
    assert!(log.contains("no [sealing] key_file"), "{log}");
    assert!(log.contains("answers not_configured"), "{log}");
}
