//! The password prompt on a real (pseudo-)terminal: nothing typed is shown, Backspace erases,
//! and Ctrl-C or Ctrl-\ leave the terminal echoing again. `rsh` runs in its own session with
//! the pseudo-terminal as its controlling terminal (`setsid -c` of util-linux), so that the
//! keys act as they would for a person.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use serde_json::json;

use crate::harness::KEY;
use crate::server::{Server, json as reply};

/// Longest wait for the program to do something.
const PATIENCE: Duration = Duration::from_secs(60);

struct Terminal {
    master: File,
    slave: File,
    shown: Arc<Mutex<Vec<u8>>>,
}

impl Terminal {
    fn open() -> Terminal {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        grantpt(&master).expect("grantpt");
        unlockpt(&master).expect("unlockpt");
        let name = ptsname(&master, Vec::new()).expect("ptsname");
        let flags = i32::try_from(rustix::fs::OFlags::NOCTTY.bits()).expect("flag");
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(flags)
            .open(name.to_str().expect("name"))
            .expect("open the terminal");
        let master = File::from(master);
        let shown = Arc::new(Mutex::new(Vec::new()));
        let (mut from, into) = (master.try_clone().expect("clone"), shown.clone());
        // Ends with an error once the last handle of the terminal side is closed.
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = from.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let part = chunk.get(..n).unwrap_or_default();
                into.lock().expect("shown").extend_from_slice(part);
            }
        });
        Terminal {
            master,
            slave,
            shown,
        }
    }

    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().expect("shown")).into_owned()
    }

    fn echoes(&self) -> bool {
        tcgetattr(&self.slave)
            .expect("attributes")
            .local_modes
            .contains(LocalModes::ECHO)
    }

    /// Echo on and the kernel's line editing and signal keys back.
    fn is_as_it_was(&self) -> bool {
        tcgetattr(&self.slave)
            .expect("attributes")
            .local_modes
            .contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG)
    }

    #[track_caller]
    fn wait_for(&self, what: &str, done: impl Fn(&Terminal) -> bool) {
        let until = Instant::now() + PATIENCE;
        while !done(self) {
            assert!(
                Instant::now() < until,
                "no {what}; shown:\n{}",
                self.shown()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits for `prompt` with echo off, then types `keys`.
    #[track_caller]
    fn answer(&mut self, prompt: &str, keys: &[u8]) {
        self.wait_for(prompt, |t| t.shown().contains(prompt) && !t.echoes());
        self.master.write_all(keys).expect("type");
    }

    fn run(&self, url: &str, args: &[&str]) -> Child {
        let end = || Stdio::from(self.slave.try_clone().expect("clone"));
        Command::new("setsid")
            .args(["-c", "-w", env!("CARGO_BIN_EXE_rsh")])
            .args(args)
            .env_clear()
            .env("RSH_API_URL", url)
            .env("RSH_API_KEY", KEY)
            .stdin(end())
            .stdout(end())
            .stderr(end())
            .spawn()
            .expect("setsid")
    }

    #[track_caller]
    fn exit_code(&self, child: &mut Child) -> Option<i32> {
        let until = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = child.try_wait().expect("wait") {
                return status.code();
            }
            if Instant::now() >= until {
                let _ = child.kill();
                panic!("rsh did not end; shown:\n{}", self.shown());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Whether `setsid` is there to give a program a controlling terminal.
fn have_setsid() -> bool {
    let found = Command::new("setsid")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !found {
        println!("SKIPPED: the password prompt test needs setsid (util-linux)");
    }
    found
}

fn server() -> Server {
    Server::start(|_| {
        reply(
            202,
            json!({"status": "ready", "archive_sha256": "a".repeat(64), "password": "custom",
                "href": "/api/v1/objects/x", "job_id": "arc_0aaaaaaaaaaaaaaaaaaaaaaaaa"}),
        )
    })
}

fn archive() -> [String; 7] {
    let sample = "b".repeat(64);
    [
        "artifacts",
        "archive",
        &sample,
        "--reason",
        "case 1",
        "--ask-password",
        "--yes",
    ]
    .map(str::to_owned)
}

#[test]
fn a_typed_password_is_sent_as_edited_and_never_shown() {
    if !have_setsid() {
        return;
    }
    let s = server();
    let mut t = Terminal::open();
    assert!(t.echoes());
    let args = archive();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = t.run(&s.url(), &args);
    // A typo erased with Backspace, then the same password once more.
    t.answer("Archive password:", b"Sup3r-hidden-X\x7fpw\n");
    t.answer("Again:", b"Sup3r-hidden-pw\n");
    assert_eq!(t.exit_code(&mut child), Some(0), "{}", t.shown());
    assert!(t.is_as_it_was(), "the terminal was left changed");
    let sent = s.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].json()["password"], "Sup3r-hidden-pw");
    s.assert_valid();
    assert!(!t.shown().contains("Sup3r"), "{}", t.shown());
}

#[test]
fn ctrl_c_at_the_password_prompt_leaves_the_terminal_as_it_was() {
    if !have_setsid() {
        return;
    }
    // Ctrl-C and Ctrl-\, at the first prompt and at the second.
    for (keys, at_second) in [(b'\x03', false), (b'\x1c', false), (b'\x03', true)] {
        let s = server();
        let mut t = Terminal::open();
        let args = archive();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut child = t.run(&s.url(), &args);
        if at_second {
            t.answer("Archive password:", b"Sup3r-hidden-pw\n");
            t.answer("Again:", &[b'S', keys]);
        } else {
            t.answer("Archive password:", &[b'S', keys]);
        }
        assert_eq!(
            t.exit_code(&mut child),
            Some(2),
            "key {keys}: {}",
            t.shown()
        );
        assert!(
            t.is_as_it_was(),
            "key {keys}: the terminal was left changed"
        );
        t.wait_for("message", |t| {
            t.shown().contains("interrupted at the prompt")
        });
        assert!(s.requests().is_empty(), "key {keys}: a request was sent");
        assert!(!t.shown().contains("Sup3r"), "{}", t.shown());
    }
}
