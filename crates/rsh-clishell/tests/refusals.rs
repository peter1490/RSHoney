//! What the engines refuse or cut is said: a text and a status for the intruder, an anomaly
//! for the operator. Nothing is dropped in silence.

mod common;

use std::sync::Arc;

use common::*;
use rsh_clishell::cmd::{CmdDialect, CmdPersona};
use rsh_clishell::event::{CollectingObserver, ShellEvent};
use rsh_clishell::shell::{FsSpec, MemFs};
use rsh_clishell::{Limits, ShellSession};

fn bash(limits: Limits) -> (ShellSession, Arc<CollectingObserver>) {
    let (hooks, obs) = hooks();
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
    (s, obs)
}

fn cmd(limits: Limits) -> (ShellSession, Arc<CollectingObserver>) {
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
    let s = ShellSession::cmd(dialect, persona, Box::new(fs), p, line_mode()).expect("cmd session");
    (s, obs)
}

async fn line(s: &mut ShellSession, text: &str) -> (String, i32) {
    let r = s.exec(text.as_bytes()).await;
    let out: Vec<u8> = r.chunks.iter().flat_map(|c| c.bytes.clone()).collect();
    (show(&out), r.exit_status)
}

fn anomalies(obs: &CollectingObserver, kind: &str) -> usize {
    obs.events()
        .iter()
        .filter(|e| matches!(e, ShellEvent::Anomaly { kind: k, .. } if k == kind))
        .count()
}

#[tokio::test]
async fn output_cut_on_its_way_to_a_file_a_pipe_or_a_variable_is_reported() {
    // What goes to a file, a pipe or a variable is bounded by the file limit, not by what
    // the client is sent.
    let small = Limits {
        max_output_bytes: 4096,
        max_file_bytes: 4096,
        ..Limits::default()
    };
    let big = "printf '%03000d' 1; printf '%03000d' 1";
    for text in [
        format!("{{ {big}; }} > /tmp/out"),
        format!("for i in 1; do {big}; done > /tmp/out"),
        format!("( {big} ) | wc -c"),
        format!("x=$({big}); echo ${{#x}}"),
        format!("f() {{ {big}; }}; f > /tmp/out"),
        format!("echo \"{big}\" > /tmp/s; sh /tmp/s > /tmp/out"),
        format!("echo \"{big}\" > /tmp/s; . /tmp/s > /tmp/out"),
    ] {
        let (mut s, obs) = bash(small.clone());
        line(&mut s, &text).await;
        assert_eq!(anomalies(&obs, "output_truncated"), 1, "{text}");
        // The next line that fits says nothing.
        line(&mut s, "true > /tmp/out").await;
        assert_eq!(anomalies(&obs, "output_truncated"), 1, "{text}");
    }
    // What fits is not reported.
    let (mut s, obs) = bash(small);
    line(&mut s, "{ echo a; echo b; } > /tmp/out; echo $(echo c)").await;
    assert_eq!(anomalies(&obs, "output_truncated"), 0);
}

#[tokio::test]
async fn cmd_output_cut_inside_a_block_or_a_child_is_reported() {
    let small = Limits {
        max_output_bytes: 96,
        ..Limits::default()
    };
    let a = "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for text in [
        format!("({a}& {a}) > out.txt"),
        format!("({a}& {a}) | findstr a"),
        format!("cmd /c \"{a}& {a}\" > out.txt"),
    ] {
        let (mut s, obs) = cmd(small.clone());
        line(&mut s, &text).await;
        assert_eq!(anomalies(&obs, "output_truncated"), 1, "{text}");
    }
    let (mut s, obs) = cmd(small);
    line(&mut s, "(echo a& echo b) > out.txt").await;
    assert_eq!(anomalies(&obs, "output_truncated"), 0);
}

#[tokio::test]
async fn exec_runs_programs_and_no_word_of_the_shell() {
    // `bash -c 'exec exec echo hi'`: "exec: exec: not found", status 127.
    for word in ["exec", "command", "cd", "exit", "export", "."] {
        let (mut s, _) = bash(Limits::default());
        let (out, status) = line(&mut s, &format!("exec {word} echo hi")).await;
        assert_eq!(status, 127, "{word}: {out}");
        assert!(out.contains("not found"), "{word}: {out}");
        assert!(!out.contains("hi\n"), "{word}: {out}");
    }
    let (mut s, _) = bash(Limits::default());
    let (out, status) = line(&mut s, "exec echo hi").await;
    assert_eq!((out.as_str(), status), ("hi\n", 0));
}

#[tokio::test]
async fn nesting_past_the_limit_has_a_text_and_a_status() {
    let deep = Limits::default().max_nesting + 3;
    let substitution = format!("{}echo hi{}", "echo $(".repeat(deep), ")".repeat(deep));
    let mut script = String::from("echo 'echo hi' > /tmp/0");
    for i in 1..=deep {
        script.push_str(&format!("; echo 'sh /tmp/{}' > /tmp/{i}", i - 1));
    }
    script.push_str(&format!("; sh /tmp/{deep}"));
    for text in [
        format!("{}echo hi", "eval ".repeat(deep)),
        substitution,
        script,
    ] {
        let (mut s, obs) = bash(Limits::default());
        let (out, _) = line(&mut s, &text).await;
        assert!(out.contains("nesting too deep"), "{text}: {out:?}");
        assert!(!out.contains("hi"), "{text}: {out:?}");
        assert!(anomalies(&obs, "nesting_limit") >= 1, "{text}");
        // The shell goes on.
        assert_eq!(line(&mut s, "echo on").await.0, "on\n", "{text}");
    }
    let (mut s, _) = bash(Limits::default());
    let text = format!("{}false", "eval ".repeat(deep));
    assert_ne!(line(&mut s, &text).await.1, 0);

    for word in ["cmd /c ", "call ", "start /b "] {
        let (mut s, obs) = cmd(Limits::default());
        let (out, _) = line(&mut s, &format!("{}echo hi", word.repeat(deep))).await;
        // No `nesting_limit` text in the fixture: the one of an exhausted line.
        assert!(out.contains("Not enough memory"), "{word}: {out:?}");
        assert!(!out.contains("hi"), "{word}: {out:?}");
        assert!(anomalies(&obs, "nesting_limit") >= 1, "{word}");
        // `start` itself succeeded: what it started is another process's business.
        if word.starts_with("start") {
            continue;
        }
        let (mut s, _) = cmd(Limits::default());
        let text = format!("{}echo hi & call echo %^errorlevel%", word.repeat(deep));
        let (out, _) = line(&mut s, &text).await;
        assert!(out.trim_end().ends_with('1'), "{word}: {out:?}");
    }
}
