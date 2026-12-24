//! The captured shell dialects under hostile command lines: every utility the engine builds
//! in, with options and operands in any shape, never panics and stays within its limits.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::fixture;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_clishell::meter::Exhausted;
use rsh_clishell::shell::{CompiledShell, FsSpec, MemFs, ShellDialect, ShellPersona};
use rsh_clishell::{Hooks, Limits, SessionOptions, SessionParams, ShellSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SHELLS: &[(&str, &str)] = &[
    ("captured-debian-13", "bash"),
    ("captured-debian-13", "dash"),
    ("captured-busybox-1.37.0", "ash"),
];

/// Utilities whose argument handling the corpus work added or changed.
const COMMANDS: &[&str] = &[
    "adduser", "awk", "base64", "busybox", "chattr", "clear", "crontab", "date", "dd", "df", "env",
    "find", "free", "grep", "groups", "head", "hexdump", "hostname", "id", "kill", "ls", "lsattr",
    "od", "openssl", "passwd", "printf", "ps", "read", "return", "sed", "set", "sh", "shopt",
    "sort", "source", "stat", "strings", "test", "time", "timeout", "times", "trap", "ulimit",
    "uname", "useradd", "users", "w", "wget", "curl", "who", "xargs", "xxd",
];

fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        "-[a-zA-Z0-9]{0,3}",
        "--[a-z-]{0,12}(=[a-z0-9]{0,4})?",
        "[0-9]{1,20}",
        "\\+[%a-zA-Z0-9:]{0,8}",
        "'[ -&(-~]{0,24}'",
        Just("/etc/passwd".to_owned()),
        Just("/proc/self/exe".to_owned()),
        Just("/dev/zero".to_owned()),
        Just("/dev/urandom".to_owned()),
        Just("/".to_owned()),
        Just("-".to_owned()),
        Just("--".to_owned()),
        Just("'{}'".to_owned()),
        Just("';'".to_owned()),
        Just("'%999999999s'".to_owned()),
        Just("-n999999999".to_owned()),
        Just("-s".to_owned()),
        Just("-e".to_owned()),
        Just("'1/1 \"%02x\"'".to_owned()),
        Just("bs=999999999999".to_owned()),
        Just("count=999999999".to_owned()),
        Just("if=/dev/zero".to_owned()),
        Just("http://198.51.100.23/x".to_owned()),
        Just("passwd".to_owned()),
        Just("-6".to_owned()),
        Just("'$6$rounds=999999999$x'".to_owned()),
    ]
}

fn line() -> impl Strategy<Value = String> {
    let simple = (
        prop::sample::select(COMMANDS),
        prop::collection::vec(word(), 0..7),
    )
        .prop_map(|(c, a)| format!("{c} {}", a.join(" ")));
    let joiner = prop_oneof![Just(" | "), Just("; "), Just(" && "), Just(" || ")];
    prop::collection::vec((simple, joiner), 1..4).prop_map(|parts| {
        let mut out = String::new();
        let last = parts.len() - 1;
        for (i, (command, join)) in parts.into_iter().enumerate() {
            out.push_str(&command);
            if i < last {
                out.push_str(join);
            }
        }
        out
    })
}

struct Captured {
    dialect: Arc<CompiledShell>,
    fs: FsSpec,
    persona: ShellPersona,
}

fn load(dir: &str, shell: &str) -> Captured {
    let read = |name: &str| fixture(&format!("{dir}/{name}"));
    let dialect = ShellDialect::from_yaml(&read(&format!("{shell}.yaml"))).expect("dialect");
    Captured {
        dialect: dialect
            .compile(Limits::default().template_fuel)
            .expect("compile"),
        fs: serde_json::from_str(&read("fs.json")).expect("fs.json"),
        persona: serde_json::from_str(&read("persona.json")).expect("persona.json"),
    }
}

fn limits() -> Limits {
    Limits {
        max_output_bytes: 64 * 1024,
        max_file_bytes: 256 * 1024,
        ..Limits::default()
    }
}

fn session(c: &Captured) -> ShellSession {
    session_with(c, limits())
}

fn session_with(c: &Captured, limits: Limits) -> ShellSession {
    let fs = MemFs::from_spec(&c.fs, 64 << 20, 100_000).expect("fs.json");
    let params = SessionParams {
        conn: ConnInfo::for_test(),
        env: Arc::new(TestEnv::new(1_798_000_000, 7)),
        hooks: Hooks::default(),
        limits,
    };
    let options = SessionOptions {
        pty: None,
        skip_delays: true,
        window: None,
    };
    ShellSession::shell(
        c.dialect.clone(),
        c.persona.clone(),
        Box::new(fs),
        params,
        options,
    )
    .expect("session")
}

fn run(c: &Captured, command: &[u8]) -> (usize, usize) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let mut session = session(c);
        let result = tokio::time::timeout(Duration::from_secs(60), session.exec(command))
            .await
            .expect("the line ends");
        (result.stdout.len(), result.stderr.len())
    })
}

#[test]
fn captured_dialects_say_where_they_come_from() {
    for (dir, shell) in SHELLS {
        let dialect = ShellDialect::from_yaml(&fixture(&format!("{dir}/{shell}.yaml")))
            .unwrap_or_else(|e| panic!("{dir}/{shell}.yaml: {e}"));
        let provenance = dialect.provenance;
        assert!(provenance.verified, "{shell}");
        assert!(
            fixture(&format!("{dir}/PROVENANCE.md")).contains("sha256:"),
            "{dir}"
        );
    }
}

/// What a login shell reads and everything it answers.
async fn interactive(c: &Captured, input: &str) -> String {
    let mut session = session(c);
    let (client, server) = tokio::io::duplex(1 << 18);
    let (mut from_shell, mut to_shell) = tokio::io::split(client);
    to_shell.write_all(input.as_bytes()).await.expect("input");
    session.serve(server).await;
    let mut out = Vec::new();
    from_shell.read_to_end(&mut out).await.expect("output");
    String::from_utf8_lossy(&out).into_owned()
}

/// A login shell names itself in front of its errors, with no line number but in dash, which
/// counts the lines it read (captured with `exec -a -bash bash -i` and the like).
#[tokio::test]
async fn interactive_shells_name_themselves() {
    for ((dir, shell), want) in SHELLS.iter().zip([
        "-bash: nosuchcmd: command not found\n",
        "-sh: 2: nosuchcmd: not found\n",
        "-sh: nosuchcmd: not found\n",
    ]) {
        let c = load(dir, shell);
        let out = interactive(&c, "true\nnosuchcmd\nexit\n").await;
        assert!(out.contains(want), "{shell}: {out:?}");
    }
}

/// An error inside a script names the script, in the words of the shell that runs it: `sh`
/// is dash for a bash login on Debian.
#[tokio::test]
async fn scripts_name_themselves() {
    for ((dir, shell), want) in SHELLS.iter().zip([
        "s.sh: 2: nosuchcmd: not found\n",
        "s.sh: 2: nosuchcmd: not found\n",
        "s.sh: line 2: nosuchcmd: not found\n",
    ]) {
        let c = load(dir, shell);
        let line = "cd /tmp; printf 'true\\nnosuchcmd\\n' > s.sh; sh s.sh";
        let result = session(&c).exec(line.as_bytes()).await;
        let err = String::from_utf8_lossy(&result.stderr).into_owned();
        assert_eq!(err, want, "{shell}");
    }
}

/// `sed` loops whose buffers only grow end the line: they are charged as they grow, so no
/// buffer reaches a size the process cannot allocate, and the session goes on.
#[tokio::test]
async fn sed_loops_that_grow_their_buffers_end_the_line() {
    let append = format!(
        "sed -e ':a' -e 'a {}' -e 'ba' /etc/hostname | wc -c",
        "A".repeat(3000)
    );
    let lines = [
        "sed ':a;H;G;h;ba' /etc/hostname | wc -c",
        "sed ':a;G;h;ba' /etc/hostname | wc -c",
        "sed ':a;h;G;ba' /etc/hostname | wc -c",
        append.as_str(),
    ];
    for (dir, shell) in SHELLS {
        let c = load(dir, shell);
        let mut s = session(&c);
        for line in lines {
            let result = s.exec(line.as_bytes()).await;
            assert!(
                result.stdout.len() <= limits().max_output_bytes,
                "{shell} {line}: {} bytes",
                result.stdout.len()
            );
            let after = s.exec(b"echo still here").await;
            assert_eq!(after.stdout, b"still here\n", "{shell} after {line}");
        }
    }
}

/// The `interpreters` of one captured Debian dialect give the other one: what a child shell
/// answers is what that shell answers when it is the login shell.
#[test]
fn child_shell_overlays_match_the_captured_dialects() {
    let bash = load("captured-debian-13", "bash").dialect;
    let dash = load("captured-debian-13", "dash").dialect;
    for (parent, name, child) in [
        (&bash, "sh", &dash),
        (&bash, "dash", &dash),
        (&dash, "bash", &bash),
    ] {
        let overlay = parent.interpreter(name).expect(name);
        let got = serde_json::to_value(&overlay.dialect).expect("serialise");
        let want = serde_json::to_value(&child.dialect).expect("serialise");
        for key in [
            "shell_name",
            "grammar",
            "variables",
            "readonly_variables",
            "computed",
            "echo",
            "commands",
            "templates",
            "texts",
            "statuses",
            "options",
        ] {
            assert_eq!(
                got.get(key),
                want.get(key),
                "{} -> {name}: {key}",
                parent.dialect.name
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn utilities_of_the_captured_dialects_stay_within_bounds(
        which in 0..SHELLS.len(),
        command in line(),
    ) {
        let (dir, shell) = SHELLS[which];
        let c = load(dir, shell);
        let (out, err) = run(&c, command.as_bytes());
        let bound = limits().max_output_bytes + 16 * 1024;
        prop_assert!(out <= bound, "{command:?}: {out} bytes of output");
        prop_assert!(err <= bound, "{command:?}: {err} bytes of errors");
    }

    #[test]
    fn captured_dialects_take_arbitrary_bytes(
        which in 0..SHELLS.len(),
        command in prop::sample::select(COMMANDS),
        rest in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        let (dir, shell) = SHELLS[which];
        let c = load(dir, shell);
        let mut bytes = format!("{command} ").into_bytes();
        bytes.extend_from_slice(&rest);
        let (out, err) = run(&c, &bytes);
        let bound = limits().max_output_bytes + 16 * 1024;
        prop_assert!(out <= bound && err <= bound);
    }
}

/// No program on the captured `PATH` succeeds and says nothing, unless that is what the real
/// one did without arguments: an emulator that answers status 0 and prints nothing for
/// whatever it lacks gives itself away at once.
#[tokio::test]
async fn programs_on_the_path_answer_something() {
    // Silent and successful on the reference systems themselves (Debian 13 and BusyBox
    // 1.37.0), run in /root without arguments and with nothing on standard input: filters,
    // shells, and reports that have nothing to list.
    const SILENT: &[&str] = &[
        "arp", "ash", "base32", "base64", "bash", "cat", "chpasswd", "crontab", "dash", "factor",
        "fold", "head", "hexdump", "ls", "lsattr", "more", "nl", "paste", "rev", "sh", "shuf",
        "sort", "strings", "su", "sync", "tac", "tail", "tee", "true", "uniq", "users", "who",
        "xxd",
    ];
    const PATH: &[&str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    for (dir, shell) in SHELLS {
        let c = load(dir, shell);
        let fs: serde_json::Value =
            serde_json::from_str(&fixture(&format!("{dir}/fs.json"))).expect("fs.json");
        let names: std::collections::BTreeSet<String> = fs["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter(|e| e["kind"] != "dir")
            .filter_map(|e| e["path"].as_str())
            .filter_map(|p| {
                let (parent, name) = p.rsplit_once('/')?;
                PATH.contains(&parent).then(|| name.to_owned())
            })
            .collect();
        assert!(names.len() > 100, "{shell}: {}", names.len());
        let mut silent = Vec::new();
        for name in &names {
            let line = format!("'{name}' </dev/null");
            let result = session(&c).exec(line.as_bytes()).await;
            if result.exit_status == 0 && result.stdout.is_empty() && result.stderr.is_empty() {
                silent.push(name.as_str());
            }
        }
        silent.retain(|n| !SILENT.contains(n));
        assert!(silent.is_empty(), "{shell}: {silent:?}");
    }
}

/// Operands chosen to make the tools allocate or loop without end: each line is over in
/// time and its output within the limit.
#[tokio::test]
async fn hostile_operands_stay_bounded() {
    const LINES: &[&str] = &[
        "printf 'ffffffffff: 41\\n' | xxd -r | wc -c",
        "printf '7fffffffffffffff: 41\\n' | xxd -r > /tmp/x; wc -c /tmp/x",
        "hexdump -e '999999999/999999999 \"%08x\"' /dev/zero | head -c 10",
        "xxd -s 999999999999999999 /dev/zero | head -1",
        "shuf -i 1-999999999999 | head -3",
        "shuf -r -n 999999999999 -e a b | head -c 100",
        "factor 18446744073709551615 170141183460469231731687303715884105727",
        "fold -w1 /dev/zero | head -1",
        "fold -w 999999999999 /dev/zero | head -c 10",
        "seq 200000 > /tmp/a; seq 200000 -1 1 > /tmp/b; diff /tmp/a /tmp/b | wc -l",
        "cmp -l /dev/zero /dev/urandom | head -3",
        "comm /dev/zero /dev/zero | head -c 10",
        "sysctl -a | wc -l",
        "install -d /tmp/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z",
        "tail -f /etc/passwd | head -1",
        "printf '%999999999s\\n' x | wc -c",
        "x=aaaaaaaaaaaaaaaa; for i in 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6; do x=$x$x; done; set -x; : $x $x $x",
        "set -x; eval eval eval eval eval eval eval eval eval eval eval eval echo deep",
        "awk 'BEGIN{print substr(\"a\", -1e300, 1e300), substr(\"a\", 1e300, -1e300)}'",
        "awk 'BEGIN{exit -1e300}'",
        "date -d @9223372036854775807 '+%G %V %U %W %C %r'",
        "date -d @-9223372036854775808 '+%G %g %V %U %W %C %x %X %P'",
    ];
    for (dir, shell) in SHELLS {
        let c = load(dir, shell);
        for line in LINES {
            let result =
                tokio::time::timeout(Duration::from_secs(60), session(&c).exec(line.as_bytes()))
                    .await
                    .unwrap_or_else(|_| panic!("{shell}: {line} goes on"));
            assert!(
                result.stdout.len() <= 64 * 1024 && result.stderr.len() <= 64 * 1024,
                "{shell}: {line}: {} {}",
                result.stdout.len(),
                result.stderr.len()
            );
        }
    }
}

/// Factoring a large semiprime costs far more than the few bytes that ask for it, so it is
/// charged by what it does. The counts are read, not the clock.
#[tokio::test]
async fn factoring_is_paid_for_by_the_work_it_causes() {
    for (dir, shell) in [
        ("captured-debian-13", "bash"),
        ("captured-debian-13", "dash"),
    ] {
        let c = load(dir, shell);
        let mut s = session_with(&c, Limits::default());

        // 3_648_605_227 * 4_163_086_133: tens of thousands of rounds of the search.
        let r = s.exec(b"factor 15189457825315017191").await;
        assert_eq!(
            r.stdout, b"15189457825315017191: 3648605227 4163086133\n",
            "{shell}"
        );
        let cost = s.ctx().meter.line_cost();
        assert!(cost.work > 500_000, "{shell}: {cost:?}");

        let r = s
            .exec(b"yes 15189457825315017191 | head -n 20000 | factor | wc -l")
            .await;
        let cost = s.ctx().meter.line_cost();
        assert_eq!(cost.exhausted, Some(Exhausted::Work), "{shell}: {cost:?}");
        assert_ne!(r.exit_status, 0, "{shell}");
    }
}

/// `compgen -W` splits a list of the client's on an `IFS` of the client's.
#[tokio::test]
async fn completion_is_paid_for_by_the_work_it_causes() {
    let c = load("captured-debian-13", "bash");
    let mut s = session_with(&c, Limits::default());
    s.exec(b"w=$(head -c 200000 /dev/zero | tr '\\0' a)").await;
    s.exec(b"IFS=$(head -c 200000 /dev/zero | tr '\\0' b)")
        .await;
    s.exec(b"compgen -W \"$w\" x").await;
    let cost = s.ctx().meter.line_cost();
    assert!(cost.work >= 400_000, "{cost:?}");
    let r = s
        .exec(b"for i in 1 2 3 4 5; do while :; do compgen -W \"$w\" x; done; done")
        .await;
    let cost = s.ctx().meter.line_cost();
    assert_eq!(cost.exhausted, Some(Exhausted::Work), "{cost:?}");
    assert_ne!(r.exit_status, 0);

    // Naming an action again adds nothing, so a line cannot multiply the list.
    let mut s = session_with(&c, Limits::default());
    let once = s.exec(b"compgen -b").await.stdout;
    let often = s.exec(b"compgen -b -b -A builtin -b").await.stdout;
    assert!(!once.is_empty());
    assert_eq!(once, often);
}

/// What is not emulated of a program never passes for a success that said nothing.
#[tokio::test]
async fn unemulated_forms_do_not_succeed_in_silence() {
    for (dir, shell) in SHELLS {
        let c = load(dir, shell);
        for line in [
            "diff -r /etc /tmp",
            "stty -g </dev/null",
            "ls --time-style=iso /",
            "grep -P x /etc/passwd",
            "sort --parallel=2 /etc/passwd",
            "ss -s",
            "tar czf /tmp/a.tgz /etc",
            "gzip /etc/passwd",
        ] {
            let r = session(&c).exec(line.as_bytes()).await;
            assert!(
                r.exit_status != 0 || !r.stdout.is_empty() || !r.stderr.is_empty(),
                "{shell}: {line}"
            );
        }
    }
}
