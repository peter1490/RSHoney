//! The captured shell dialects under hostile command lines: every utility the engine builds
//! in, with options and operands in any shape, never panics and stays within its limits.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::fixture;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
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
    let fs = MemFs::from_spec(&c.fs, 64 << 20, 100_000).expect("fs.json");
    let params = SessionParams {
        conn: ConnInfo::for_test(),
        env: Arc::new(TestEnv::new(1_798_000_000, 7)),
        hooks: Hooks::default(),
        limits: limits(),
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

/// An error inside a script names the script.
#[tokio::test]
async fn scripts_name_themselves() {
    for ((dir, shell), want) in SHELLS.iter().zip([
        "s.sh: line 2: nosuchcmd: command not found\n",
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
