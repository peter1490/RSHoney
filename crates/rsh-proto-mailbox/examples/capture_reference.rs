//! Runs the scenarios of a captured fixture against a live server (the lab reference, or this
//! crate's engines behind a listener) and writes the transcripts.
//!
//! ```sh
//! cargo run --example capture_reference -- \
//!   --scenarios tests/fixtures/captured-dovecot-2.4.1/scenarios.yaml --out ref.json \
//!   --imap 127.0.0.1:18210 --imaps 127.0.0.1:18211 \
//!   --pop3 127.0.0.1:18212 --pop3s 127.0.0.1:18213 \
//!   [--restart 'docker restart rshlab-dovecot-2-4-1-mail-1'] [--only id,id] [--slow]
//! ```
//!
//! With `--restart` the command runs before every scenario, so that each one starts from the
//! seeded mailbox and with no login penalty. Without it, scenarios run one after the other on
//! the server as it is.

#[path = "../tests/common/replay.rs"]
mod replay;

use std::process::Command;
use std::time::Duration;

use replay::{Scenarios, Service, Transcripts, run_scenario};
use tokio::net::TcpStream;

struct Args {
    scenarios: String,
    out: String,
    imap: String,
    imaps: String,
    pop3: String,
    pop3s: String,
    restart: Option<String>,
    only: Vec<String>,
    slow: bool,
}

fn args() -> Args {
    let mut a = Args {
        scenarios: String::new(),
        out: String::new(),
        imap: "127.0.0.1:18210".into(),
        imaps: "127.0.0.1:18211".into(),
        pop3: "127.0.0.1:18212".into(),
        pop3s: "127.0.0.1:18213".into(),
        restart: None,
        only: Vec::new(),
        slow: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        if flag == "--slow" {
            a.slow = true;
            continue;
        }
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--scenarios" => a.scenarios = value,
            "--out" => a.out = value,
            "--imap" => a.imap = value,
            "--imaps" => a.imaps = value,
            "--pop3" => a.pop3 = value,
            "--pop3s" => a.pop3s = value,
            "--restart" => a.restart = Some(value),
            "--only" => a.only = value.split(',').map(str::to_owned).collect(),
            other => panic!("unknown option {other}"),
        }
    }
    assert!(
        !a.scenarios.is_empty() && !a.out.is_empty(),
        "--scenarios and --out are needed"
    );
    a
}

/// Waits until the plaintext listeners greet again.
async fn wait_ready(a: &Args) {
    use tokio::io::AsyncReadExt;
    for _ in 0..300 {
        let mut ok = 0;
        for addr in [&a.imap, &a.pop3] {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                let mut b = [0u8; 1];
                if let Ok(Ok(1)) =
                    tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await
                {
                    ok += 1;
                }
            }
        }
        if ok == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the server did not come back");
}

#[tokio::main]
async fn main() {
    let a = args();
    let text = std::fs::read_to_string(&a.scenarios).expect("scenarios readable");
    let all: Scenarios = serde_yaml_ng::from_str(&text).expect("scenarios parse");
    let mut out = Transcripts::default();
    for sc in &all.scenarios {
        if (!a.only.is_empty() && !a.only.contains(&sc.id))
            || (sc.slow && !a.slow && a.only.is_empty())
        {
            continue;
        }
        if let Some(cmd) = &a.restart {
            let status = Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .stdout(std::process::Stdio::null())
                .status()
                .expect("restart command");
            assert!(status.success(), "restart command failed");
            wait_ready(&a).await;
        }
        let connect = async |service: Service| {
            let addr = match service {
                Service::Imap => &a.imap,
                Service::Imaps => &a.imaps,
                Service::Pop3 => &a.pop3,
                Service::Pop3s => &a.pop3s,
            };
            let stream = TcpStream::connect(addr).await?;
            Ok(Box::new(stream) as Box<dyn replay::Stream>)
        };
        let t = run_scenario(sc, connect).await.expect("scenario runs");
        eprintln!("captured {}", sc.id);
        out.transcripts.push(t);
        // Written after every scenario, so that an interrupted run keeps what it saw.
        std::fs::write(&a.out, serde_json::to_string_pretty(&out).expect("json"))
            .expect("write transcripts");
    }
}
