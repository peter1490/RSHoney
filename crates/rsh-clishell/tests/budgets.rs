//! What one line may spend. The engines run to completion inside their task, so each of
//! these lines has to be bounded by what it charges itself. The tests read the counts, not
//! the clock.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use rsh_base::BoxFuture;
use rsh_clishell::cmd::{CmdDialect, CmdPersona};
use rsh_clishell::event::{CollectingObserver, ShellEvent};
use rsh_clishell::hooks::{FetchHook, FetchOutcome, FetchRequest};
use rsh_clishell::meter::{Exhausted, LineCost};
use rsh_clishell::shell::{FsSpec, MemFs, VPath};
use rsh_clishell::{Limits, ShellSession};
use sha2::{Digest, Sha256};

const WORK: u64 = 400_000;
const MEMORY: u64 = 2 << 20;

fn small() -> Limits {
    Limits {
        max_line_work: WORK,
        max_line_memory: MEMORY,
        max_variable_bytes: 64 * 1024,
        max_variable_memory: 256 * 1024,
        ..Limits::default()
    }
}

struct Run {
    s: ShellSession,
    obs: Arc<CollectingObserver>,
}

struct Line {
    out: Vec<u8>,
    status: i32,
    cost: LineCost,
}

impl Run {
    fn bash(limits: Limits) -> Self {
        Self::bash_with(limits, None)
    }

    fn bash_with(limits: Limits, fetch: Option<Arc<dyn FetchHook>>) -> Self {
        let (mut hooks, obs) = hooks();
        if let Some(f) = fetch {
            hooks.fetch = f;
        }
        let mut p = params(hooks);
        p.limits = limits;
        let s = ShellSession::shell(
            bash_like(),
            shell_persona("root"),
            Box::new(fs()),
            p,
            line_mode(),
        )
        .expect("shell session");
        Self { s, obs }
    }

    fn cmd(limits: Limits) -> Self {
        let dialect = CmdDialect::from_yaml(&fixture("illustrative-cmd.yaml"))
            .expect("parse cmd")
            .compile(Limits::default().template_fuel)
            .expect("compile cmd");
        let spec: FsSpec =
            serde_yaml_ng::from_str(&fixture("illustrative-windows-fs.yaml")).expect("fs spec");
        let persona = CmdPersona {
            facts: serde_json::json!({"hostname": "web01"}),
            user: "websvc".into(),
            cwd: r"C:\inetpub\wwwroot".into(),
            uid: 1000,
            gid: 1000,
        };
        let (hooks, obs) = hooks();
        let mut p = params(hooks);
        p.limits = limits;
        let fs = MemFs::from_spec(&spec, 64 << 20, 100_000).expect("fs");
        let s =
            ShellSession::cmd(dialect, persona, Box::new(fs), p, line_mode()).expect("cmd session");
        Self { s, obs }
    }

    async fn line(&mut self, text: &str) -> Line {
        let r = self.s.exec(text.as_bytes()).await;
        Line {
            out: r.chunks.iter().flat_map(|c| c.bytes.clone()).collect(),
            status: r.exit_status,
            cost: self.s.ctx().meter.line_cost(),
        }
    }

    fn anomalies(&self, kind: &str) -> usize {
        self.obs
            .events()
            .iter()
            .filter(|e| matches!(e, ShellEvent::Anomaly { kind: k, .. } if k == kind))
            .count()
    }

    /// The line was cut short for `why` and says so; the next one runs normally.
    async fn assert_cut(&mut self, line: &str, why: Exhausted) -> Line {
        let l = self.line(line).await;
        assert_eq!(l.cost.exhausted, Some(why), "{line}: {:?}", l.cost);
        assert!(self.anomalies(why.name()) >= 1, "{line}");
        // One charge may overshoot by what it asked for, never by a multiple of the bound.
        assert!(l.cost.work < WORK * 3, "{line}: {:?}", l.cost);
        let next = self.line("echo still-here").await;
        assert_eq!(next.cost.exhausted, None);
        assert!(show(&next.out).contains("still-here"), "{line}");
        l
    }
}

/// `name` holding `seed` repeated `2^doublings` times.
fn doubled(name: &str, seed: &str, doublings: usize) -> String {
    let mut s = format!("{name}={seed}");
    for _ in 0..doublings {
        s.push_str(&format!("; {name}=${name}${name}"));
    }
    s
}

#[tokio::test]
async fn a_cut_line_has_the_dialects_text_and_status() {
    let mut r = Run::bash(small());
    let l = r
        .line("echo before; while true; do :; done; echo after")
        .await;
    let out = show(&l.out);
    assert!(out.starts_with("before\n"), "{out:?}");
    assert!(!out.contains("after"), "{out:?}");
    assert!(out.ends_with("Killed\n"), "{out:?}");
    assert_eq!(l.status, 137);
    assert_eq!(r.line("echo $((1+1))").await.out, b"2\n");
}

#[tokio::test]
async fn a_spent_session_ends() {
    let mut r = Run::bash(Limits {
        max_session_work: WORK * 2,
        ..small()
    });
    let mut input = "while true; do :; done\n".repeat(8);
    input.push_str("echo ALIVE\n");
    let (out, _) = drive(&mut r.s, input.as_bytes()).await;
    assert!(!show(&out).contains("\nALIVE"), "{}", show(&out));
    assert_eq!(r.anomalies("session_budget"), 1);
    assert!(r.anomalies("work_budget") >= 1);
}

#[tokio::test]
async fn recursive_arithmetic_is_work() {
    let mut r = Run::bash(small());
    let mut set = String::new();
    for (a, b) in "abcdefg".chars().zip("bcdefgh".chars()) {
        set.push_str(&format!("{a}='{}'; ", vec![b.to_string(); 12].join("+")));
    }
    set.push_str("h=1");
    r.line(&set).await;
    r.assert_cut("echo $((a))", Exhausted::Work).await;
}

#[tokio::test]
async fn a_long_separator_does_not_multiply() {
    let mut r = Run::bash(small());
    r.line(&doubled("s", "xxxxxxxx", 13)).await;
    let l = r.line("seq -s \"$s\" 100000").await;
    assert!(l.out.len() <= Limits::default().max_output_bytes + (64 << 10));
    assert!(l.cost.memory < MEMORY * 2, "{:?}", l.cost);
}

#[tokio::test]
async fn an_unclosed_bracket_is_read_again_and_counted() {
    let mut r = Run::bash(small());
    // 64 KiB each, as much as the variables may hold.
    r.line(&format!(
        "{}; {}",
        doubled("p", "abcdefgh", 13),
        doubled("t", "abcdefgh", 13)
    ))
    .await;
    assert_eq!(r.line("echo ${#p} ${#t}").await.out, b"65536 65536\n");
    r.assert_cut("case \"$t\" in *[$p) echo y;; esac", Exhausted::Work)
        .await;
    r.assert_cut("[[ $t == *[$p ]] && echo y", Exhausted::Work)
        .await;
}

#[tokio::test]
async fn words_are_bytes_the_line_pays_for() {
    let mut r = Run::bash(small());
    r.line(&doubled("s", "abcdefgh", 12)).await;
    r.line("a=(\"$s\" \"$s\" \"$s\" \"$s\")").await;
    let many = vec!["\"${a[*]}\""; 300].join(" ");
    r.assert_cut(&format!("echo {many} >/dev/null"), Exhausted::Memory)
        .await;
    let l = r.line("x=${a[@]/?/$s}; echo ${#x}").await;
    assert!(l.cost.memory < MEMORY + (8 << 20), "{:?}", l.cost);
    r.assert_cut(": \"${s//?/$s}\"", Exhausted::Memory).await;
}

#[tokio::test]
async fn positional_parameters_stay_within_the_variable_bound() {
    let mut r = Run::bash(small());
    r.line(&format!("{}; set -- \"$s\"", doubled("s", "abcdefgh", 10)))
        .await;
    for _ in 0..16 {
        let l = r.line("set -- \"$@\" \"$@\"").await;
        assert!(l.cost.memory < MEMORY * 2, "{:?}", l.cost);
    }
    // 256 KiB of 8 KiB parameters.
    let l = r.line("echo $#").await;
    let n: usize = show(&l.out).trim().parse().expect("a count");
    assert!(n <= 32, "{n}");
    assert!(r.anomalies("variable_limit") >= 1);
}

#[tokio::test]
async fn long_keys_count_against_variable_memory() {
    let mut r = Run::bash(small());
    r.line(&format!(
        "declare -A m; {}",
        doubled("k", "0123456789abcdef", 10)
    ))
    .await;
    r.line("for i in {1..100}; do m[\"$k$i\"]=1; done").await;
    let l = r.line("echo ${#m[@]}").await;
    let n: usize = show(&l.out).trim().parse().expect("a count");
    assert!((1..=16).contains(&n), "{n} keys of 16 KiB in 256 KiB");
    // Removing the array gives back what it took and no more.
    for _ in 0..40 {
        r.line("unset m; declare -A m; m[$k]=1").await;
    }
    r.line("unset m").await;
    r.line("for i in {1..100}; do eval \"v$i=\\$k\"; done")
        .await;
    let l = r.line("n=0; for i in {1..100}; do eval \"[ -n \\\"\\$v$i\\\" ] && n=\\$((n+1))\"; done; echo $n").await;
    let n: usize = show(&l.out).trim().parse().expect("a count");
    assert!(n <= 16, "{n} values of 16 KiB in 256 KiB");
}

#[tokio::test]
async fn appends_are_checked_against_the_whole_file_and_hashed() {
    let mut r = Run::bash(Limits {
        max_file_bytes: 1100,
        ..small()
    });
    for _ in 0..105 {
        r.line("echo 0123456789 >> /tmp/f").await;
    }
    let l = r.line("echo 0123456789 >> /tmp/f").await;
    assert_ne!(l.status, 0);
    let l = r.line("wc -c < /tmp/f").await;
    assert_eq!(show(&l.out).trim(), "1100");
    let written: Vec<(u64, String)> = r
        .obs
        .events()
        .iter()
        .filter_map(|e| match e {
            ShellEvent::FileWritten {
                path,
                bytes,
                sha256,
                ..
            } if path == "/tmp/f" => Some((*bytes, sha256.clone())),
            _ => None,
        })
        .collect();
    // Every report has the file as it then is.
    for (bytes, sha) in &written {
        assert_eq!(bytes % 11, 0);
        let content = "0123456789\n".repeat(*bytes as usize / 11);
        assert_eq!(*sha, hex::encode(Sha256::digest(content.as_bytes())));
    }
    assert_eq!(written.last().map(|w| w.0), Some(1100));
    // The filesystem the session leaves behind holds what was reported.
    let fs = r.s.into_fs().expect("fs");
    let p = VPath::resolve(&VPath::root(), "/tmp/f", 8, 255).expect("path");
    assert_eq!(fs.read(&p, 2000).expect("read").len(), 1100);
}

#[tokio::test]
async fn cmd_loop_iterations_are_work() {
    let mut r = Run::cmd(small());
    r.assert_cut(
        "for /L %a in (1,1,2000) do @for /L %b in (1,1,2000) do @if 1==2 ver",
        Exhausted::Work,
    )
    .await;
}

#[tokio::test]
async fn cmd_substitution_results_are_bounded() {
    let mut r = Run::cmd(small());
    r.line("set x=aaaaaaaaaaaaaaaa").await;
    for _ in 0..12 {
        r.line("set x=%x%%x%").await;
    }
    for line in [
        "echo %x:a=%x%% >nul",
        "cmd /v:on /c \"set y=!x:a=%x%!\"",
        "echo %x:a=%x%% %x:a=%x%% %x:a=%x%% %x:a=%x%% >nul",
    ] {
        let l = r.line(line).await;
        // Never more than a few times the longest expansion, however it multiplies out.
        assert!(l.cost.memory < MEMORY + (1 << 20), "{line}: {:?}", l.cost);
        let next = r.line("echo still-here").await;
        assert!(show(&next.out).contains("still-here"));
    }
}

#[tokio::test]
async fn a_large_regular_expression_costs_what_it_expands_to() {
    for line in [
        "for i in 1 2 3 4; do [[ $s =~ .{2000}x ]]; done",
        "for i in 1 2 3 4; do grep -E '.{2000}x' /tmp/f; done",
        "for i in 1 2 3 4; do awk '/.{2000}x/' /tmp/f; done",
    ] {
        let mut r = Run::bash(small());
        r.line(&format!(
            "{}; printf '%s' \"$s\" > /tmp/f",
            doubled("s", "aaaaaaaa", 13)
        ))
        .await;
        r.assert_cut(line, Exhausted::Work).await;
    }
    // An ordinary pattern over the same bytes is not.
    let mut r = Run::bash(small());
    r.line(&doubled("s", "aaaaaaaa", 13)).await;
    let l = r.line("[[ $s =~ a{3}x ]]; echo $?").await;
    assert_eq!((l.out.as_slice(), l.cost.exhausted), (&b"1\n"[..], None));
}

#[tokio::test]
async fn lists_of_lines_are_paid_for() {
    // 64 KiB of line ends: 64 Ki entries of a list.
    let mut r = Run::bash(Limits {
        max_line_memory: 1 << 20,
        ..small()
    });
    r.line(&format!(
        "{}; printf '%s' \"$s\" > /tmp/f",
        doubled("s", "$'\\n\\n\\n\\n\\n\\n\\n\\n'", 13)
    ))
    .await;
    for line in ["sort /tmp/f", "uniq -c /tmp/f"] {
        let l = r.line(line).await;
        assert_eq!(l.cost.exhausted, Some(Exhausted::Memory), "{line}");
        assert!(l.cost.memory < 4 << 20, "{line}: {:?}", l.cost);
    }
}

// Second review: what was charged too late or not at all, and what real loaders need.

/// `n` lines that each append three bytes to `/tmp/l`, and what the file then holds.
fn loader(n: usize) -> (String, Vec<u8>) {
    let mut script = String::new();
    let mut bytes = Vec::new();
    for i in 0..n {
        let b = [(i % 251) as u8, (i / 251) as u8, 0xff];
        script.push_str("echo -ne '");
        for x in b {
            script.push_str(&format!("\\x{x:02x}"));
        }
        script.push_str("' >> /tmp/l\n");
        bytes.extend_from_slice(&b);
    }
    (script, bytes)
}

fn written(obs: &CollectingObserver, name: &str) -> Vec<(u64, String)> {
    obs.events()
        .iter()
        .filter_map(|e| match e {
            ShellEvent::FileWritten {
                path,
                bytes,
                sha256,
                ..
            } if path == name => Some((*bytes, sha256.clone())),
            _ => None,
        })
        .collect()
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A shell fed through its input stream, whose dialect has a continuation prompt.
async fn typed(input: &[u8]) -> Run {
    let mut d = bash_like().dialect.clone();
    d.continuation_prompt = Some("> ".into());
    let d = d
        .compile(Limits::default().template_fuel)
        .expect("compile shell");
    let (hooks, obs) = hooks();
    let mut s = ShellSession::shell(
        d,
        shell_persona("root"),
        Box::new(fs()),
        params(hooks),
        line_mode(),
    )
    .expect("shell session");
    let _ = drive(&mut s, input).await;
    Run { s, obs }
}

#[tokio::test]
async fn commands_that_run_commands_do_not_exhaust_the_stack() {
    for word in [
        "nohup",
        "command",
        "env",
        "busybox nohup",
        "nohup env command",
    ] {
        let mut r = Run::bash(Limits::default());
        let line = format!("{}echo hi", format!("{word} ").repeat(2000));
        r.line(&line).await;
        assert_eq!(r.anomalies("nesting_limit"), 1, "{word}");
        // As many as anybody types still work (the refusal ended that shell).
        let mut r = Run::bash(Limits::default());
        let line = format!("{}echo hi", format!("{word} ").repeat(5));
        assert!(show(&r.line(&line).await.out).contains("hi\n"), "{word}");
    }
    let mut r = Run::bash(Limits::default());
    r.line("echo 'nohup env command sh /tmp/r' > /tmp/r; sh /tmp/r")
        .await;
    assert_eq!(r.line("echo $((1+1))").await.out, b"2\n");
}

#[tokio::test]
async fn long_droppers_and_loaders_run_to_the_end() {
    // One line for twenty architectures, over a hundred commands.
    let mut r = Run::bash(Limits::default());
    let line: String = (0..20)
        .map(|i| format!("echo {i} > a{i}; cat a{i} > b; chmod 777 *; cat b; rm -f a{i} b;"))
        .collect();
    let want: String = (0..20).map(|i| format!("{i}\n")).collect();
    assert_eq!(show(&r.line(&format!("cd /tmp; {line}")).await.out), want);

    let (script, bytes) = loader(3000);
    for line in [
        script.clone(),
        format!("sh <<'E'\n{script}E\n"),
        format!("cat > /tmp/s <<'E'\n{script}E\nsh /tmp/s"),
    ] {
        let mut r = Run::bash(Limits::default());
        let l = r.line(&line).await;
        assert_eq!((l.status, l.cost.exhausted), (0, None));
        let w = written(&r.obs, "/tmp/l");
        assert_eq!(w.last(), Some(&(bytes.len() as u64, sha(&bytes))));
        // Created once, then one report for each append.
        assert_eq!(w.len(), 3001);
    }
}

/// A mebibyte written by `echo`, 32 bytes a command, in one command line: the older defaults
/// cut it (10 million units of work at 583168 bytes, then 30000 commands). The engine is
/// synchronous, so it gives the scheduler a turn between commands as it goes.
#[tokio::test]
async fn a_mebibyte_loader_sent_as_one_command_is_written_whole_and_in_turns() {
    let mut script = String::new();
    let mut bytes = Vec::new();
    for i in 0..32768usize {
        script.push_str("echo -ne '");
        for j in 0..32usize {
            let b = ((i + j) % 256) as u8;
            script.push_str(&format!("\\x{b:02x}"));
            bytes.push(b);
        }
        script.push_str("' >> /tmp/l\n");
    }
    let mut r = Run::bash(Limits::default());
    let mut turns = 0usize;
    let line = {
        let mut run = std::pin::pin!(r.line(&script));
        std::future::poll_fn(|cx| {
            let state = run.as_mut().poll(cx);
            turns += usize::from(state.is_pending());
            state
        })
        .await
    };
    assert_eq!((line.status, line.cost.exhausted), (0, None));
    assert_eq!(
        written(&r.obs, "/tmp/l").last(),
        Some(&(bytes.len() as u64, sha(&bytes)))
    );
    let due = line.cost.work / rsh_clishell::meter::TURN_WORK;
    assert!(turns as u64 >= due / 2 && due > 10, "{turns} of {due}");
}

/// Loops that never end give the scheduler its turns until a budget cuts them.
#[tokio::test]
async fn endless_loops_give_turns() {
    for (cmd, text) in [
        (true, "for /l %i in (1,0,2) do @rem"),
        (true, r"cd C:\Windows\Temp & echo @a.bat>a.bat & a.bat"),
        (false, "while :; do :; done"),
        (false, "while true; do x=1; done"),
    ] {
        let limits = Limits {
            max_line_work: 4_000_000,
            ..Limits::default()
        };
        let mut r = if cmd {
            Run::cmd(limits)
        } else {
            Run::bash(limits)
        };
        let mut turns = 0u64;
        let line = {
            let mut run = std::pin::pin!(r.line(text));
            std::future::poll_fn(|cx| {
                let state = run.as_mut().poll(cx);
                turns += u64::from(state.is_pending());
                state
            })
            .await
        };
        assert_ne!(line.status, 0, "{text}");
        let due = line.cost.work / rsh_clishell::meter::TURN_WORK;
        assert!(due > 1 && turns >= due / 2, "{text}: {turns} of {due}");
    }
}

#[tokio::test]
async fn a_line_cut_by_its_command_budget_says_so() {
    let limits = || Limits {
        max_script_commands: 50,
        ..Limits::default()
    };
    let mut r = Run::bash(limits());
    let l = r.line("for i in $(seq 1 100); do echo $i; done").await;
    assert_eq!(l.status, 137);
    assert!(show(&l.out).ends_with("Killed\n"), "{}", show(&l.out));
    assert_eq!(r.anomalies("command_budget"), 1);
    assert_eq!(r.line("echo $((1+1))").await.out, b"2\n");
    let mut r = Run::cmd(limits());
    let cut = r.line("for /l %i in (1,1,100) do @echo x%i").await;
    let spent = r.line("for /l %i in (1,0,2) do @rem").await;
    assert_eq!(cut.status, spent.status);
    assert_ne!(cut.status, 0);
    assert_eq!(r.anomalies("command_budget"), 2);
}

#[tokio::test]
async fn typed_input_is_read_whole() {
    // A long line without a terminal, and a here-document larger than the type-ahead.
    let data: Vec<u8> = (0..60_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let text: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let run = typed(format!("echo -n {text} > /tmp/x\n").as_bytes()).await;
    assert_eq!(
        written(&run.obs, "/tmp/x").last(),
        Some(&(text.len() as u64, sha(text.as_bytes())))
    );
    let lines: String = text
        .as_bytes()
        .chunks(76)
        .map(|c| format!("{}\n", show(c)))
        .collect();
    // Lines like the delimiter that do not end it.
    let body = format!("{lines}\tEOF\nEOF2\n");
    let run = typed(format!("cat > /tmp/x <<'EOF'\n{body}EOF\necho end\n").as_bytes()).await;
    assert_eq!(
        written(&run.obs, "/tmp/x").last(),
        Some(&(body.len() as u64, sha(body.as_bytes())))
    );
    let lines = run
        .obs
        .events()
        .iter()
        .filter(|e| matches!(e, ShellEvent::CommandLine { .. }))
        .count();
    assert_eq!(lines, 2);
}

#[tokio::test]
async fn a_line_too_long_even_without_a_terminal_is_reported() {
    let input = format!("echo {}\necho next\n", "a".repeat(2 << 20));
    let run = typed(input.as_bytes()).await;
    assert_eq!(run.anomalies("line_truncated"), 1);
}

#[tokio::test]
async fn standard_input_is_read_once() {
    let mut r = Run::bash(small());
    assert_eq!(r.line("echo a | cat - -").await.out, b"a\n");
    assert_eq!(r.line("echo a | cat - /dev/null -").await.out, b"a\n");
}

#[tokio::test]
async fn an_unknown_conversion_is_printed_once() {
    let mut r = Run::bash(small());
    assert_eq!(r.line(r"printf '%y\n' a b").await.out, b"%y\n");
    assert_eq!(r.line(r"printf '%q\n'").await.out, b"%q\n");
    assert_eq!(r.line("echo a1b2 | tr -dc 0-9").await.out, b"12");
    assert_eq!(r.line("echo a1 | tr -c '0-9\\n' _").await.out, b"_1\n");
}

#[tokio::test]
async fn listings_moves_and_texts_are_paid_for() {
    let make = "cd /tmp; for i in $(seq 1 400); do : > n$i; done";
    let mut r = Run::bash(Limits::default());
    r.line(make).await;
    let short = r.line("ls").await.cost.work;
    let long = r.line("ls -l").await.cost.work;
    assert!(short > 400 && long > 400 * 32, "{short} {long}");

    let big = format!(
        "{}; echo $x$x$x$x > /tmp/big",
        doubled("x", "0123456789abcdef", 12)
    );
    r.line(&big).await;
    let l = r.line("cd /tmp; mv big b2; mv b2 b3; mv b3 b4").await;
    assert!(l.cost.memory > 3 * 4 * 65_536, "{:?}", l.cost);

    // Every text sees the environment.
    r.line(&format!(
        "{}; export x",
        doubled("x", "0123456789abcdef", 12)
    ))
    .await;
    let one = r.line("rm /nope1").await.cost;
    let four = r.line("rm /nope1 /nope2 /nope3 /nope4").await.cost;
    assert!(one.memory > 65_536, "{one:?}");
    assert!(four.memory > 4 * 65_536, "{four:?}");
    let mut r = Run::bash(small());
    r.line(&format!(
        "{}; export x",
        doubled("x", "0123456789abcdef", 12)
    ))
    .await;
    let names: String = (0..60).map(|i| format!(" /nope{i}")).collect();
    r.assert_cut(&format!("rm{names}"), Exhausted::Memory).await;
}

#[tokio::test]
async fn cmd_lookups_are_paid_for_by_the_entry() {
    let mut r = Run::cmd(Limits::default());
    r.line(r"cd \inetpub\wwwroot & for /l %i in (1,1,300) do @echo x>f%i.txt")
        .await;
    let one = r.line("if exist f7.txt echo y").await;
    assert!(show(&one.out).contains('y'));
    let all = r.line("if exist *.txt echo y").await;
    assert!(one.cost.work > 300, "{:?}", one.cost);
    // Looking at every match once, not once per match.
    assert!(all.cost.work < 300 * 64, "{:?}", all.cost);
}

/// Counts the downloads it is asked for; every one fails.
struct Counting(Arc<AtomicUsize>);

impl FetchHook for Counting {
    fn fetch<'a>(&'a self, _: &'a FetchRequest) -> BoxFuture<'a, FetchOutcome> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { FetchOutcome::ConnectionRefused })
    }
}

#[tokio::test]
async fn an_endless_job_leaves_the_rest_of_the_line_alone() {
    for job in [
        "while :; do :; done",
        "(while true; do sleep 5; done)",
        "nohup sh -c 'while true; do sleep 60; done' >/dev/null 2>&1",
        "f() { while :; do echo x > /dev/null; done; }; f",
    ] {
        let mut r = Run::bash(Limits::default());
        let l = r.line(&format!("{job} & echo started")).await;
        assert_eq!((show(&l.out).as_str(), l.status), ("started\n", 0), "{job}");
        assert_eq!(l.cost.exhausted, None);
        // Several of them, too.
        let l = r.line(&format!("{0} & {0} & {0} & echo on", job)).await;
        assert!(show(&l.out).ends_with("on\n"), "{job}");
    }
    // Still running, as far as the shell can tell.
    let mut r = Run::bash(Limits::default());
    let l = r
        .line("while :; do sleep 9; done & sleep 1 & sleep 2; jobs")
        .await;
    assert!(show(&l.out).contains("Running"), "{}", show(&l.out));
}

#[tokio::test]
async fn one_line_asks_for_a_bounded_number_of_downloads() {
    let get = "wget -q http://198.51.100.7/x";
    for (line, most) in [
        // Ten minutes of one download a minute.
        (
            format!("(while true; do {get}; sleep 30; done) & echo up"),
            21,
        ),
        (format!("while true; do {get}; done & echo up"), 128),
        (format!("while true; do {get}; done; echo up"), 128),
    ] {
        let count = Arc::new(AtomicUsize::new(0));
        let mut r = Run::bash_with(Limits::default(), Some(Arc::new(Counting(count.clone()))));
        let l = r.line(&line).await;
        let n = count.load(Ordering::Relaxed);
        assert!((10..=most).contains(&n), "{line}: {n}");
        assert_eq!(show(&l.out).ends_with("up\n"), line.contains('&'), "{line}");
        assert_eq!(r.anomalies("fetch_budget"), usize::from(n == 128), "{line}");
        // The next line starts afresh.
        r.line(get).await;
        assert_eq!(count.load(Ordering::Relaxed), n + 1);
    }
}

#[tokio::test]
async fn completing_names_is_paid_for_by_the_session() {
    let make = "cd /tmp; for i in 1 2 3 4 5 6 7 8 9; do : > name$i; done\r";
    let run = async |tabs: usize| {
        let (hooks, _) = hooks();
        let mut p = params(hooks);
        p.limits.max_session_work = 100_000;
        let mut s =
            ShellSession::shell(bash_like(), shell_persona("root"), Box::new(fs()), p, pty())
                .expect("shell session");
        let input = format!("{make}ls n{}\r", "\t".repeat(tabs));
        let (out, _) = drive(&mut s, input.as_bytes()).await;
        (out.len(), s.ctx().meter.session_spent())
    };
    let (few, spent) = run(4).await;
    assert!(!spent);
    let (many, spent) = run(4000).await;
    assert!(spent);
    assert!(many < few * 200, "{few} {many}");
}

#[tokio::test]
async fn trees_are_paid_for_by_the_entry() {
    for (line, least) in [
        ("chmod -R 700 w", 400 * 64),
        ("cp -r w v", 400 * 64),
        ("grep -r zzz w", 400 * 32),
        ("ls -R w", 400 * 8),
    ] {
        let mut r = Run::bash(Limits::default());
        r.line("cd /tmp; mkdir w; cd w; touch $(seq 1 400); cd ..")
            .await;
        let l = r.line(line).await;
        assert!(l.cost.work > least, "{line}: {:?}", l.cost);
        // Each loop ends before the tree was walked a thousand times.
        let mut r = Run::bash(small());
        r.line("cd /tmp; mkdir w; cd w; touch $(seq 1 200); cd ..")
            .await;
        r.assert_cut(
            &format!("while :; do {line} > /dev/null; done"),
            Exhausted::Work,
        )
        .await;
        let changed = r.obs.events().len();
        assert!(changed < 20_000, "{line}: {changed}");
    }
    // What a copied tree holds is paid for like a copied file.
    let mut r = Run::bash(Limits::default());
    let x = doubled("x", "0123456789abcdef", 12);
    r.line(&format!("{x}; mkdir /tmp/w; echo $x$x > /tmp/w/a"))
        .await;
    let l = r.line("cp -r /tmp/w /tmp/v").await;
    assert!(l.cost.memory > 2 * 65_536, "{:?}", l.cost);
}
