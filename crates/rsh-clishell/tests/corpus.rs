//! The corpus comparison: command lines attackers type after login (`tests/corpus/*.yaml`,
//! and `tests/corpus-extra/*.yaml`), answered by real shells on a pinned system
//! (`tests/fixtures/captured-*/cases-*.json`, written by `tests/reference/capture.py`, and
//! `extra-*.json`, written by `tests/reference/probe.py`) and by the emulator with the captured dialect of
//! that shell, on the same files (`fs.json`) with the persona facts of that system
//! (`persona.json`). Standard output, standard error and exit status are compared.
//!
//! What differs is listed, with its reason, in `differences-<shell>.txt` beside the capture.
//! The test fails when a line that is not listed differs (a regression) and when a listed
//! one no longer does (the list is stale). Nothing here needs Docker or a network: the
//! reference's answers are in the repository.
//!
//! Before comparing, both sides are normalised the same way (see [`normalise`]): clock times
//! and epoch seconds, download speeds, and the random part of `mktemp` names. A line marked
//! in `tests/corpus-volatile.yaml` is compared more loosely, for the reason given there.
//!
//! `CORPUS_SHOW=1 cargo test --test corpus -- --nocapture` prints every difference;
//! `CORPUS_SHOW=<group>` only that group's; `CORPUS_WRITE_DIFFERENCES=1` rewrites the lists,
//! keeping the reasons given.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use regex::Regex;
use rsh_base::{BoxFuture, ConnInfo, TestEnv};
use rsh_clishell::hooks::{FetchHook, FetchOutcome, FetchRequest};
use rsh_clishell::shell::{CompiledShell, FsSpec, MemFs, ShellDialect, ShellPersona};
use rsh_clishell::{Hooks, Limits, SessionOptions, SessionParams, ShellSession};
use serde::Deserialize;

/// The shells compared, with the captured system each belongs to.
const SHELLS: &[(&str, &str)] = &[
    ("captured-debian-13", "bash"),
    ("captured-debian-13", "dash"),
    ("captured-busybox-1.37.0", "ash"),
];

#[derive(Deserialize)]
struct Text {
    text: Option<String>,
    base64: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    group: String,
    cmd: String,
    at: u64,
    status: i32,
    #[serde(default)]
    stdout: Option<Text>,
    #[serde(default)]
    stderr: Option<Text>,
}

/// How a volatile line is compared.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    /// The first line of standard output (a table header), standard error and status.
    Header,
    /// Every run of digits, and the padding around it, is one `N`.
    Numbers,
    /// The status and standard error only.
    Status,
    /// Lines of standard output in any order.
    Sorted,
}

#[derive(Deserialize)]
struct Volatile {
    cmd: String,
    mode: Mode,
    /// Why the line cannot be compared exactly (read by people).
    #[allow(dead_code)]
    why: String,
}

fn bytes(t: &Option<Text>) -> Vec<u8> {
    use base64::Engine as _;
    match t {
        Some(Text { text: Some(t), .. }) => t.clone().into_bytes(),
        Some(Text {
            base64: Some(b), ..
        }) => base64::engine::general_purpose::STANDARD
            .decode(b)
            .expect("base64"),
        _ => Vec::new(),
    }
}

/// The web server the capture ran (`tests/reference/runner.sh`), for the fetch hook.
struct Web;

fn served(path: &str) -> Option<Vec<u8>> {
    Some(match path {
        "/x.sh" | "/t.sh" | "/ftp.sh" => b"#!/bin/sh\necho x-ran\nid -un\n".to_vec(),
        "/y.sh" => b"#!/bin/sh\necho y-ran\n".to_vec(),
        "/bin/x86" | "/bin/arm" | "/bin/mips" => {
            let mut head = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
            head.resize(4096, 0);
            head
        }
        _ => return None,
    })
}

impl FetchHook for Web {
    fn fetch<'a>(&'a self, req: &'a FetchRequest) -> BoxFuture<'a, FetchOutcome> {
        let url = req.url.as_str();
        let rest = url.split_once("://").map_or(url, |(_, r)| r);
        let (host, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, "/"),
        };
        let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
        let host = host.split_once(':').map_or(host, |(h, _)| h);
        let outcome = match host {
            // Only HTTP is served: nothing listens for FTP, and no TFTP answer comes.
            "198.51.100.23" if url.starts_with("tftp:") => FetchOutcome::TimedOut,
            "198.51.100.23" if url.starts_with("ftp:") => FetchOutcome::ConnectionRefused,
            "198.51.100.23" => match served(path) {
                Some(body) => FetchOutcome::Fetched {
                    status: 200,
                    content_type: None,
                    body,
                },
                None => FetchOutcome::HttpError {
                    status: 404,
                    reason: "Not Found".to_owned(),
                },
            },
            "198.51.100.24" => FetchOutcome::ConnectionRefused,
            h if h.parse::<std::net::IpAddr>().is_ok() => FetchOutcome::TimedOut,
            _ => FetchOutcome::ResolveFailed,
        };
        Box::pin(async move { outcome })
    }
}

/// Removes what differs between two runs of the same system.
fn normalise(data: &[u8]) -> String {
    let s = String::from_utf8_lossy(data).into_owned();
    let rules: [(&str, &str); 6] = [
        (
            r"\b([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?\b",
            "HH:MM:SS",
        ),
        (r"\b([01][0-9]|2[0-3]):[0-5][0-9]\b", "HH:MM"),
        (r"\b1[6-9][0-9]{8}\b", "EPOCH"),
        (r"\([0-9.]+ [KMG]B/s\)", "(SPEED)"),
        (r"/tmp/tmp\.[A-Za-z0-9]{10}", "/tmp/tmp.XXXXXXXXXX"),
        (r"\bin [0-9.]+s\b", "in Ns"),
    ];
    rules.iter().fold(s, |s, (pattern, with)| {
        Regex::new(pattern)
            .expect("normalisation")
            .replace_all(&s, *with)
            .into_owned()
    })
}

struct Answer {
    stdout: String,
    stderr: String,
    status: i32,
}

fn digits(s: &str) -> String {
    let n = Regex::new(r"[ \t]*[0-9]+([.,][0-9]+)*[ \t]*").expect("digits");
    n.replace_all(s, " N ").into_owned()
}

fn same(mode: Option<Mode>, want: &Answer, got: &Answer) -> bool {
    if want.status != got.status {
        return false;
    }
    match mode {
        None => want.stdout == got.stdout && want.stderr == got.stderr,
        Some(Mode::Status) => want.stderr == got.stderr,
        Some(Mode::Header) => {
            want.stdout.lines().next() == got.stdout.lines().next() && want.stderr == got.stderr
        }
        Some(Mode::Numbers) => {
            digits(&want.stdout) == digits(&got.stdout)
                && digits(&want.stderr) == digits(&got.stderr)
        }
        Some(Mode::Sorted) => {
            let sorted = |s: &str| {
                let mut v: Vec<&str> = s.lines().collect();
                v.sort_unstable();
                v.join("\n")
            };
            sorted(&want.stdout) == sorted(&got.stdout) && want.stderr == got.stderr
        }
    }
}

struct Reference {
    dialect: Arc<CompiledShell>,
    fs: FsSpec,
    persona: ShellPersona,
    cases: Vec<Case>,
}

fn load(dir: &str, shell: &str) -> Reference {
    let read = |name: &str| common::fixture(&format!("{dir}/{name}"));
    let dialect = ShellDialect::from_yaml(&read(&format!("{shell}.yaml")))
        .unwrap_or_else(|e| panic!("{dir}/{shell}.yaml: {e}"));
    let mut persona: ShellPersona =
        serde_json::from_str(&read("persona.json")).expect("persona.json");
    // Each shell's login: the capture ran the others as root's shell for one command.
    persona.login = "root".to_owned();
    Reference {
        dialect: dialect
            .compile(Limits::default().template_fuel)
            .unwrap_or_else(|e| panic!("{dir}/{shell}.yaml: {e}")),
        fs: serde_json::from_str(&read("fs.json")).expect("fs.json"),
        persona,
        // The corpus, then the further lines `tests/reference/probe.py` captured.
        cases: ["cases", "extra"]
            .iter()
            .flat_map(|set| {
                serde_json::from_str::<Vec<Case>>(&read(&format!("{set}-{shell}.json")))
                    .unwrap_or_else(|e| panic!("{dir}/{set}-{shell}.json: {e}"))
            })
            .collect(),
    }
}

async fn answer(r: &Reference, case: &Case) -> Answer {
    let fs = MemFs::from_spec(&r.fs, 64 << 20, 100_000).expect("fs.json");
    let hooks = Hooks {
        fetch: Arc::new(Web),
        ..Hooks::default()
    };
    let params = SessionParams {
        conn: ConnInfo::for_test(),
        env: Arc::new(TestEnv::new(case.at, 7)),
        hooks,
        limits: Limits::default(),
    };
    let options = SessionOptions {
        pty: None,
        skip_delays: true,
        window: None,
    };
    let mut session = ShellSession::shell(
        r.dialect.clone(),
        r.persona.clone(),
        Box::new(fs),
        params,
        options,
    )
    .expect("session");
    let result = session.exec(case.cmd.as_bytes()).await;
    Answer {
        stdout: normalise(&result.stdout),
        stderr: normalise(&result.stderr),
        status: result.exit_status,
    }
}

/// A line of a differences file: the command as a JSON string, then ` # ` and the reason.
fn known(dir: &str, shell: &str) -> BTreeMap<String, String> {
    let path = format!(
        "{}/tests/fixtures/{dir}/differences-{shell}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let Ok(text) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut stream = serde_json::Deserializer::from_str(l).into_iter::<String>();
            let cmd = stream
                .next()
                .and_then(Result::ok)
                .unwrap_or_else(|| panic!("{path}: {l}"));
            let rest = l[stream.byte_offset()..].trim_start();
            (cmd, rest.trim_start_matches('#').trim().to_owned())
        })
        .collect()
}

#[tokio::test]
async fn corpus_answers_as_the_reference_shells() {
    let volatile: Vec<Volatile> = serde_yaml_ng::from_str(
        &std::fs::read_to_string(format!(
            "{}/tests/corpus-volatile.yaml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("corpus-volatile.yaml"),
    )
    .expect("corpus-volatile.yaml");
    let volatile: BTreeMap<&str, Mode> =
        volatile.iter().map(|v| (v.cmd.as_str(), v.mode)).collect();
    let show = std::env::var("CORPUS_SHOW").ok();
    // `CORPUS_ONLY=text` runs the lines holding it and prints what each answered.
    let only = std::env::var("CORPUS_ONLY").ok();
    let write = std::env::var("CORPUS_WRITE_DIFFERENCES").is_ok() && only.is_none();
    let mut summary = String::new();
    let mut problems = String::new();
    let mut seen_volatile = BTreeSet::new();
    for (dir, shell) in SHELLS {
        let r = load(dir, shell);
        let listed = known(dir, shell);
        let mut groups: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
        let mut differing = Vec::new();
        for case in &r.cases {
            if only.as_deref().is_some_and(|o| !case.cmd.contains(o)) {
                continue;
            }
            let want = Answer {
                stdout: normalise(&bytes(&case.stdout)),
                stderr: normalise(&bytes(&case.stderr)),
                status: case.status,
            };
            let got = answer(&r, case).await;
            if only.is_some() {
                println!(
                    "=== {shell} {:?}\n  want {} {:?} err {:?}\n  got  {} {:?} err {:?}",
                    case.cmd,
                    want.status,
                    want.stdout,
                    want.stderr,
                    got.status,
                    got.stdout,
                    got.stderr
                );
            }
            let mode = volatile.get(case.cmd.as_str()).copied();
            if mode.is_some() {
                seen_volatile.insert(case.cmd.clone());
            }
            let ok = same(mode, &want, &got);
            let entry = groups.entry(case.group.as_str()).or_default();
            entry.0 += 1;
            entry.1 += usize::from(ok);
            entry.2 += usize::from(ok && mode.is_none());
            if ok {
                if listed.contains_key(&case.cmd) && !write {
                    writeln!(problems, "{shell}: listed but now the same: {:?}", case.cmd).unwrap();
                }
                continue;
            }
            differing.push(case.cmd.clone());
            if show.as_deref().is_some_and(|g| g == "1" || g == case.group) {
                println!(
                    "--- {shell} [{}] {:?}\n  want {} {:?} err {:?}\n  got  {} {:?} err {:?}",
                    case.group,
                    case.cmd,
                    want.status,
                    want.stdout,
                    want.stderr,
                    got.status,
                    got.stdout,
                    got.stderr
                );
            }
            if !listed.contains_key(&case.cmd) && !write {
                writeln!(
                    problems,
                    "{shell}: differs and is not listed: {:?}\n  want {} {:?} err {:?}\n  got  {} {:?} err {:?}",
                    case.cmd,
                    want.status,
                    want.stdout,
                    want.stderr,
                    got.status,
                    got.stdout,
                    got.stderr
                )
                .unwrap();
            }
        }
        let (total, passed, exact) = groups
            .values()
            .fold((0, 0, 0), |a, g| (a.0 + g.0, a.1 + g.1, a.2 + g.2));
        writeln!(
            summary,
            "{shell}: {passed}/{total} the same ({:.1}%), {exact} of them compared exactly",
            100.0 * passed as f64 / total.max(1) as f64
        )
        .unwrap();
        for (group, (total, passed, _)) in &groups {
            writeln!(summary, "  {group}: {passed}/{total}").unwrap();
        }
        if write {
            let mut out = String::from(
                "# Lines of the corpus this shell answers differently from the reference, each\n\
                 # with the reason. Written by CORPUS_WRITE_DIFFERENCES=1 (see tests/corpus.rs),\n\
                 # which keeps the reasons already given.\n",
            );
            for cmd in &differing {
                let why = listed.get(cmd).map_or("unexplained", String::as_str);
                writeln!(out, "{} # {why}", serde_json::to_string(cmd).unwrap()).unwrap();
            }
            std::fs::write(
                format!(
                    "{}/tests/fixtures/{dir}/differences-{shell}.txt",
                    env!("CARGO_MANIFEST_DIR")
                ),
                out,
            )
            .expect("differences file");
        }
    }
    println!("{summary}");
    if only.is_some() {
        return;
    }
    for cmd in volatile.keys() {
        if !seen_volatile.contains(*cmd) {
            writeln!(
                problems,
                "corpus-volatile.yaml names no line of the corpus: {cmd:?}"
            )
            .unwrap();
        }
    }
    assert!(problems.is_empty(), "{problems}\n{summary}");
}
