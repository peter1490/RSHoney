//! Request forms and held-out probes, end to end against a local server whose status and
//! connection handling depend on the version, `Connection`, `Host`, `Expect` and body: the
//! compiled profile answers the captured forms as the server does, answers no other form with
//! what a captured one got, and the gate measures what it does with probes it never saw.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::ShiftEnv;
use rsh_base::{Env, SystemEnv};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::compiler::build::{BuildOptions, BuildOutcome, build};
use rsh_lab::compiler::{CompilerConfig, Source, compile, write_bundle};
use rsh_lab::corpus::load_set;
use rsh_lab::target::load_target;
use rsh_profile::{Bundle, CheckState, GateCheck, LoadOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Server {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn date(env: &ShiftEnv) -> String {
    let secs = env
        .now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap())
        .unwrap()
        .format(&fmt)
        .unwrap()
}

/// The next request head of the connection; `None` at its end.
async fn head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            buf.drain(..end + 4);
            return Some(head);
        }
        match sock.read(&mut tmp).await {
            Ok(n) if n > 0 && buf.len() < 16 * 1024 => buf.extend_from_slice(&tmp[..n]),
            _ => return None,
        }
    }
}

/// The answer to one request and whether the connection is then closed.
fn answer(request: &str, date: &str) -> (String, bool) {
    let mut lines = request.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("");
    let path = first.next().unwrap_or("");
    let version = first.next().unwrap_or("");
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let value = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    let declared: u64 = value("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let (status, body, refused) = if version == "HTTP/1.1" && value("host").is_none() {
        ("400 Bad Request", "no host\n", true)
    } else if value("expect").is_some_and(|e| e != "100-continue") {
        ("417 Expectation Failed", "no\n", true)
    } else if declared > 1000 {
        ("413 Content Too Large", "too large\n", true)
    } else if path == "/" {
        ("200 OK", "<p>It works</p>\n", false)
    } else {
        ("404 Not Found", "<p>Not Found</p>\n", false)
    };
    let asked_close = value("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"));
    let asked_keep = value("connection").is_some_and(|c| c.eq_ignore_ascii_case("keep-alive"));
    let close = refused || asked_close || (version == "HTTP/1.0" && !asked_keep);
    let connection = if close { "close" } else { "keep-alive" };
    let shown = if method == "HEAD" { "" } else { body };
    // Like a server that asks for the body only when it goes on to serve something.
    let interim = if value("expect") == Some("100-continue") && status.starts_with("200") {
        "HTTP/1.1 100 Continue\r\n\r\n"
    } else {
        ""
    };
    (
        format!(
            "{interim}HTTP/1.1 {status}\r\nDate: {date}\r\nServer: lab-forms/1.0\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{shown}",
            body.len()
        ),
        close,
    )
}

async fn server(env: Arc<ShiftEnv>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some(request) = head(&mut sock, &mut buf).await {
                    let (response, close) = answer(&request, &date(&env));
                    if sock.write_all(response.as_bytes()).await.is_err() || close {
                        break;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// One probe: its id, class tag, request line, headers (without the last blank line).
type P = (&'static str, &'static str, &'static str, &'static str);

const HOST: &str = "Host: {{target.host}}\\r\\n";

/// The forms the profile is made from: each of them for `/` and for several unknown paths, so
/// that a rule for unknown paths can be validated on paths it was not trained on.
fn corpus() -> Vec<P> {
    let mut probes: Vec<P> = Vec::new();
    let forms: [(&str, &str, &str, &str); 8] = [
        (
            "continue",
            "continue",
            "GET",
            "HOSTExpect: 100-continue\\r\\n",
        ),
        ("plain", "plain", "GET", "HOST"),
        ("close", "close", "GET", "HOSTConnection: close\\r\\n"),
        ("head", "head", "HEAD", "HOST"),
        (
            "head-close",
            "head-close",
            "HEAD",
            "HOSTConnection: close\\r\\n",
        ),
        ("nohost", "nohost", "GET", ""),
        ("expect", "expect", "GET", "HOSTExpect: x-unknown\\r\\n"),
        ("large", "large", "GET", "HOSTContent-Length: 5000\\r\\n"),
    ];
    for (name, class, method, headers) in forms {
        for (page, path) in [
            ("root", "/"),
            ("one", "/one"),
            ("two", "/two"),
            ("three", "/three"),
            ("four", "/four"),
        ] {
            let id: &str = Box::leak(format!("{name}-{page}").into_boxed_str());
            let tag: &str = if page == "root" {
                ""
            } else {
                Box::leak(format!("class:{class}").into_boxed_str())
            };
            let line: &str = Box::leak(format!("{method} {path} HTTP/1.1").into_boxed_str());
            probes.push((id, tag, line, headers));
        }
    }
    probes
}

/// Requests the compiler never sees: three of captured forms over new paths, two of forms
/// nobody captured.
fn held_out() -> Vec<P> {
    vec![
        ("new-path-plain", "", "GET /elsewhere HTTP/1.1", "HOST"),
        (
            "new-path-close",
            "",
            "GET /other/place HTTP/1.1",
            "HOSTConnection: close\\r\\n",
        ),
        (
            "keep-alive-token",
            "",
            "GET / HTTP/1.1",
            "HOSTConnection: keep-alive\\r\\n",
        ),
        ("version-one-zero", "", "GET / HTTP/1.0", "HOST"),
        (
            "new-path-continue",
            "",
            "GET /asking HTTP/1.1",
            "HOSTExpect: 100-continue\\r\\n",
        ),
    ]
}

fn write_set(root: &Path, name: &str, held: bool, probes: &[P]) -> PathBuf {
    let dir = root.join("corpus").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = format!(
        "set: {name}\nversion: 1\nheld_out: {held}\ndefaults: {{ transport: tcp, service: http }}\nprobes:\n"
    );
    for (id, tag, line, headers) in probes {
        let headers = headers.replace("HOST", HOST);
        let tags = if tag.is_empty() {
            "[]".to_owned()
        } else {
            format!("[\"{tag}\"]")
        };
        s.push_str(&format!(
            "  - id: {id}\n    tags: {tags}\n    steps:\n      - send: '{line}\\r\\n{headers}\\r\\n'\n      - recv: {{ until: idle, idle_ms: 150, timeout_ms: 3000 }}\n"
        ));
    }
    std::fs::write(dir.join("probes.yaml"), s).unwrap();
    dir
}

async fn captured(
    root: &Path,
    corpus: &Path,
    target: &Path,
    env: Arc<ShiftEnv>,
    label: &str,
    kind: ConditionKind,
) -> PathBuf {
    let set = load_set(corpus).unwrap();
    let target = load_target(target).unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind,
        label: label.into(),
        note: None,
    });
    opts.reps = 3;
    capture(&set, &target, &opts, env, &root.join("captures"))
        .await
        .unwrap()
}

/// Immediate and time-shifted captures of `corpus`.
async fn reference(root: &Path, corpus: &Path, target: &Path, env: Arc<ShiftEnv>) -> Vec<PathBuf> {
    let first = captured(
        root,
        corpus,
        target,
        env.clone(),
        "immediate",
        ConditionKind::Immediate,
    )
    .await;
    env.offset_ms.store(3 * 3_600_000, Ordering::SeqCst);
    let later = captured(
        root,
        corpus,
        target,
        env.clone(),
        "plus-3h",
        ConditionKind::TimeShift,
    )
    .await;
    env.offset_ms.store(0, Ordering::SeqCst);
    vec![first, later]
}

fn config() -> CompilerConfig {
    let mut c = CompilerConfig::default();
    c.profile.vendor = Some("lab".into());
    c.profile.name = Some("lab-forms".into());
    c.profile.version = Some("1.0".into());
    c.profile.build = Some("test".into());
    c.miss.answer = Some("forms/close-one".into());
    c
}

fn state(out: &BuildOutcome, check: GateCheck) -> (CheckState, String) {
    out.report
        .checks
        .iter()
        .find(|(c, _, _)| *c == check)
        .map(|(_, s, d)| (*s, d.clone()))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_forms_are_answered_others_are_misses_and_held_out_probes_tell() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let env = ShiftEnv::new();
    let seen = write_set(root, "forms", false, &corpus());
    let unseen = write_set(root, "forms-held-out", true, &held_out());
    let server = server(env.clone()).await;
    let target = common::write_target(root, "forms", "A", server.addr, "web-f01");

    let dirs = reference(root, &seen, &target, env.clone()).await;
    let analysis = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(analysis.verdict.ok, "{:#?}", analysis.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&analysis).unwrap()).unwrap();
    let source = Source::load(&path, &dirs).unwrap();
    let held = reference(root, &unseen, &target, env.clone()).await;

    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    // The compiler refuses what is held out.
    let held_analysis =
        analyze(&Captures::load(&held).unwrap(), &AnalyzeOptions::default()).unwrap();
    let held_path = root.join("held-analysis.json");
    std::fs::write(
        &held_path,
        serde_json::to_vec_pretty(&held_analysis).unwrap(),
    )
    .unwrap();
    let held_source = Source::load(&held_path, &held).unwrap();
    let refused = compile(std::slice::from_ref(&held_source), &config(), sys.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains("held out"), "{refused}");

    let compiled = compile(std::slice::from_ref(&source), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let bundle = root.join("bundle");
    write_bundle(&compiled, &bundle).unwrap();
    let loaded = Bundle::load_dir(&bundle, &LoadOptions::default()).unwrap();
    let profile = loaded.spec();
    assert!(!profile.head_as_get);
    assert!(profile.miss.fallback.is_some());
    assert_eq!(profile.fidelity_gate.held_out_parity, 1.0);
    // `100 Continue` precedes the answer for the file and not the one for a missing path: each
    // route says for itself, and the engine has no policy of its own.
    let interim = std::fs::read_to_string(bundle.join("interim/compiled.yaml")).unwrap();
    assert!(interim.contains("100 Continue"), "{interim}");
    let text = std::fs::read_to_string(bundle.join("profile.yaml")).unwrap();
    assert!(!text.contains("expect_continue"), "{text}");

    let mut opts = BuildOptions::new(vec![seen.clone(), unseen.clone()], root.join("replica"));
    opts.reps = 2;
    opts.held_out = held.clone();
    let out = build(&bundle, std::slice::from_ref(&source), &opts, sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let (bytes, detail) = state(&out, GateCheck::Bytes);
    assert_eq!(bytes, CheckState::Passed, "{detail}");

    // The rule for unknown paths holds for paths the compiler never saw; the forms nobody
    // captured are misses, answered by the persona's rule, and the gate says so.
    let differing: Vec<&str> = out
        .report
        .held_out_probes
        .iter()
        .filter(|p| p.first_difference.is_some())
        .map(|p| p.probe.as_str())
        .collect();
    assert_eq!(
        differing,
        ["keep-alive-token", "version-one-zero"],
        "{:#?}",
        out.report.held_out_probes
    );
    let (generalisation, detail) = state(&out, GateCheck::Generalisation);
    assert_eq!(generalisation, CheckState::Failed, "{detail}");
    assert!(detail.starts_with("3/5 held-out probes"), "{detail}");
    assert_eq!(out.report.release_gate, "failed");

    // Without the held-out captures the check is not measured, and never a pass.
    opts.held_out = Vec::new();
    let out = build(&bundle, std::slice::from_ref(&source), &opts, sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        state(&out, GateCheck::Generalisation).0,
        CheckState::NotMeasured
    );
    assert_eq!(out.report.release_gate, "not measured");

    // With only a part of the corpus captured, what matched is incomplete.
    let mut some = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "part".into(),
        note: None,
    });
    some.reps = 3;
    some.probes = corpus()
        .iter()
        .filter(|p| p.0.starts_with("close-"))
        .map(|p| p.0.to_owned())
        .collect();
    let part = capture(
        &load_set(&seen).unwrap(),
        &load_target(&target).unwrap(),
        &some,
        env.clone(),
        &root.join("captures"),
    )
    .await
    .unwrap();
    env.offset_ms.store(3 * 3_600_000, Ordering::SeqCst);
    some.condition.kind = ConditionKind::TimeShift;
    some.condition.label = "part-later".into();
    let part_later = capture(
        &load_set(&seen).unwrap(),
        &load_target(&target).unwrap(),
        &some,
        env.clone(),
        &root.join("captures"),
    )
    .await
    .unwrap();
    env.offset_ms.store(0, Ordering::SeqCst);
    let dirs = vec![part, part_later];
    let analysis = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    let path = root.join("part.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&analysis).unwrap()).unwrap();
    let source = Source::load(&path, &dirs).unwrap();
    let compiled = compile(std::slice::from_ref(&source), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let bundle = root.join("part-bundle");
    write_bundle(&compiled, &bundle).unwrap();
    let out = build(&bundle, std::slice::from_ref(&source), &opts, sys)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let (bytes, detail) = state(&out, GateCheck::Bytes);
    assert_eq!(bytes, CheckState::Incomplete, "{detail}");
    assert!(detail.contains("only 5 of the 40 probes"), "{detail}");
    assert_eq!(out.report.release_gate, "incomplete");
}
