//! GNU inetutils `telnet` on a pseudo-terminal as an independent LINEMODE and BINARY client.
//! Skips when `telnet` (GNU inetutils) or `python3` is missing. Real TCP on 127.0.0.1.

mod common;

use std::process::Command;
use std::sync::Arc;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_telnet::{
    EventLog, LinemodeRules, OptionPolicy, SlcAnswer, SubnegInfo, TelnetEventKind, TelnetOption,
    TelnetPersona, TelnetServices, Terminator, serve_connection,
};
use tokio::net::TcpListener;

fn available() -> bool {
    let telnet = Command::new("telnet")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("GNU inetutils"));
    telnet
        && Command::new("python3")
            .args(["-I", "-c", "import pty, select"])
            .status()
            .is_ok_and(|s| s.success())
}

/// Logs in and runs a command, typing at the client's terminal one line at a time.
const SCRIPT: &str = r#"
import os, pty, select, sys, time

args = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp('telnet', ['telnet'] + args)

seen = b''
def until(pattern):
    global seen
    deadline = time.time() + 20
    while pattern not in seen:
        left = deadline - time.time()
        assert left > 0, (pattern, seen)
        if select.select([fd], [], [], left)[0]:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b''
            assert chunk, ('closed before', pattern, seen)
            seen += chunk
    cut = seen.index(pattern) + len(pattern)
    seen = seen[cut:]

def type_line(text):
    time.sleep(0.2)
    os.write(fd, text + b'\r')

until(b'login: ')
type_line(b'admim\x7fn')
until(b'Password: ')
type_line(b'hunter2')
until(b'$ ')
type_line(b'id')
until(b'gid=0(root)')
until(b'$ ')
type_line(b'exit')
until(b'signed off')
os.waitpid(pid, 0)
"#;

struct Session {
    log: EventLog,
    summary: rsh_proto_telnet::TelnetSummary,
}

async fn session(persona: TelnetPersona, flags: &[&str]) -> Session {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let log = EventLog::new(10_000);
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth::default()))
        .with_backend(Arc::new(shell()));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        serve_connection(
            stream,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            Arc::new(rsh_base::SystemEnv::new()),
        )
        .await
    });
    let mut args: Vec<String> = flags.iter().map(|f| (*f).to_owned()).collect();
    // `-port` makes the client open the negotiation itself, as it does on port 23.
    args.extend(["--".to_owned(), "127.0.0.1".to_owned(), format!("-{port}")]);
    let out = tokio::task::spawn_blocking(move || {
        Command::new("python3")
            .args(["-I", "-c", SCRIPT])
            .args(&args)
            .env("TERM", "vt100")
            // Keeps what the client tells about this host out of the results.
            .env_remove("DISPLAY")
            .output()
            .expect("python3 runs")
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "client failed:\n{}\n{:#?}",
        String::from_utf8_lossy(&out.stderr),
        log.events()
    );
    let summary = server.await.expect("joins").expect("engine ok");
    Session { log, summary }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linemode_with_the_gnu_client() {
    if !available() {
        eprintln!("SKIP: GNU inetutils telnet or python3 is not available");
        return;
    }
    let mut p = quick_heron();
    let linemode: OptionPolicy = serde_yaml_ng::from_str(
        "{ remote: accept, on_remote_enabled: [ { sb: { option: linemode, hex: \"0103\" } } ] }",
    )
    .expect("policy");
    p.negotiation
        .options
        .insert(TelnetOption::LINEMODE, linemode);
    p.negotiation
        .opening
        .push(serde_yaml_ng::from_str("send: [ { do: linemode } ]").expect("step"));
    p.negotiation.linemode = Some(LinemodeRules {
        mode_mask: Some(0x03),
        slc: SlcAnswer::Ack,
        max_answers: 8,
        ..LinemodeRules::default()
    });
    p.validate().expect("persona");
    let s = session(p, &[]).await;
    assert_eq!(s.summary.principal.as_deref(), Some("admin"));
    let events = s.log.events();
    let linemode: Vec<Vec<u8>> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Subnegotiation {
                info: SubnegInfo::Linemode { .. },
                raw,
                ..
            } => Some(raw.clone()),
            _ => None,
        })
        .collect();
    // The client offers its special characters and acknowledges the server's mode.
    assert!(
        linemode.iter().any(|p| p.first() == Some(&3)),
        "{linemode:?}"
    );
    assert!(linemode.iter().any(|p| p == &[1, 3 | 4]), "{linemode:?}");
    assert!(
        events.iter().any(|e| matches!(
            &e.kind,
            TelnetEventKind::SubnegAnswered { option, payload }
                if *option == TelnetOption::LINEMODE && payload.first() == Some(&3)
        )),
        "the SLC list was not acknowledged: {events:#?}"
    );
    // In linemode the client edits: the erased character never reaches the server.
    let typed: Vec<Vec<u8>> = events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Line { raw, .. } if !raw.is_empty() => Some(raw.clone()),
            _ => None,
        })
        .collect();
    assert!(typed.iter().any(|l| l.starts_with(b"admin\r")), "{typed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_with_the_gnu_client() {
    if !available() {
        eprintln!("SKIP: GNU inetutils telnet or python3 is not available");
        return;
    }
    let mut p = quick_heron();
    let binary: OptionPolicy =
        serde_yaml_ng::from_str("{ local: accept, remote: accept }").expect("policy");
    p.negotiation.options.insert(TelnetOption::BINARY, binary);
    p.input.binary_line_endings = Some(vec![
        Terminator::Crlf,
        Terminator::CrNul,
        Terminator::Cr,
        Terminator::Lf,
    ]);
    p.output.binary_unconverted = false;
    p.validate().expect("persona");
    let s = session(p, &["-8"]).await;
    assert_eq!(s.summary.principal.as_deref(), Some("admin"));
    assert!(
        s.summary
            .fingerprint
            .negotiation
            .iter()
            .any(|n| n.option == TelnetOption::BINARY),
        "{:?}",
        s.summary.fingerprint
    );
    let ends: Vec<String> = s
        .log
        .events()
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Line { end, .. } => Some(format!("{end:?}")),
            _ => None,
        })
        .collect();
    eprintln!("terminators of the GNU client in binary mode: {ends:?}");
    assert!(ends.len() >= 4, "{ends:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authentication_and_forwardmask_with_the_gnu_client() {
    if !available() {
        eprintln!("SKIP: GNU inetutils telnet or python3 is not available");
        return;
    }
    let mut p = quick_heron();
    // IAC SB AUTHENTICATION SEND kerberos5-mutual, ntlm.
    let auth: OptionPolicy = serde_yaml_ng::from_str(
        "{ remote: accept, on_remote_enabled: [ { sb: { option: authentication, hex: \"0102020f00\" } } ] }",
    )
    .expect("policy");
    p.negotiation
        .options
        .insert(TelnetOption::AUTHENTICATION, auth);
    // MODE, then DO FORWARDMASK with the TAB bit.
    let linemode: OptionPolicy = serde_yaml_ng::from_str(
        "{ remote: accept, on_remote_enabled: [ { sb: { option: linemode, hex: \"0103\" } }, { sb: { option: linemode, hex: \"fd020040\" } } ] }",
    )
    .expect("policy");
    p.negotiation
        .options
        .insert(TelnetOption::LINEMODE, linemode);
    p.negotiation.authentication = Some(rsh_proto_telnet::AuthenticationRules {
        reply: rsh_proto_telnet::HexBytes(vec![1]),
        max_answers: 1,
    });
    p.negotiation.opening.push(
        serde_yaml_ng::from_str("send: [ { do: authentication }, { do: linemode } ]")
            .expect("step"),
    );
    p.validate().expect("persona");
    let s = session(p, &[]).await;
    assert_eq!(s.summary.principal.as_deref(), Some("admin"));
    let infos: Vec<SubnegInfo> = s
        .log
        .events()
        .into_iter()
        .filter_map(|e| match e.kind {
            TelnetEventKind::Subnegotiation { info, .. } => Some(info),
            _ => None,
        })
        .collect();
    // This client knows FORWARDMASK and refuses it (`SB LINEMODE WONT FORWARDMASK`).
    assert!(
        infos.contains(&SubnegInfo::Linemode {
            command: 252,
            forwardmask: Some(Vec::new()),
        }),
        "{infos:#?}"
    );
    // This build of the client has no authentication: it refuses the option and nothing is
    // captured. The exchange itself is only tested with the bytes of RFC 2941.
    assert!(
        s.summary
            .fingerprint
            .negotiation
            .iter()
            .any(|n| n.option == TelnetOption::AUTHENTICATION && format!("{:?}", n.verb) == "Wont"),
        "{:?}",
        s.summary.fingerprint
    );
}
