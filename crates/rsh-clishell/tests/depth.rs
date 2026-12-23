//! Recursion at its limits, on the stack a tokio worker has: 2 MiB, here in a debug build.
//! An overflow aborts the whole test binary, so a failure here names itself only by the
//! case printed last.

mod common;

use common::*;
use rsh_clishell::shell::{FsError, MemFs, ShellFs, VPath};
use rsh_clishell::{Limits, ShellSession};

/// Runs `body` on a thread with a worker's stack.
fn on_worker_stack(body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(body)
        .expect("thread")
        .join()
        .expect("no panic");
}

fn session(cmd: bool) -> ShellSession {
    let (hooks, _) = hooks();
    let mut p = params(hooks);
    p.limits = Limits::default();
    if cmd {
        let dialect = rsh_clishell::cmd::CmdDialect::from_yaml(&fixture("illustrative-cmd.yaml"))
            .expect("parse cmd")
            .compile(Limits::default().template_fuel)
            .expect("compile cmd");
        let spec: rsh_clishell::shell::FsSpec =
            serde_yaml_ng::from_str(&fixture("illustrative-windows-fs.yaml")).expect("fs spec");
        let persona = rsh_clishell::cmd::CmdPersona {
            facts: serde_json::json!({"hostname": "web01"}),
            user: "websvc".into(),
            cwd: r"C:\inetpub\wwwroot".into(),
            uid: 1000,
            gid: 1000,
        };
        let fs = MemFs::from_spec(&spec, 64 << 20, 100_000).expect("fs");
        ShellSession::cmd(dialect, persona, Box::new(fs), p, line_mode()).expect("cmd session")
    } else {
        ShellSession::shell(
            bash_like(),
            shell_persona("root"),
            Box::new(fs()),
            p,
            line_mode(),
        )
        .expect("shell session")
    }
}

/// Runs each line in a session of its own, then shows that the session still answers.
fn survive(cmd: bool, lines: Vec<String>) {
    on_worker_stack(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        rt.block_on(async {
            for line in lines {
                println!("{}", line.chars().take(120).collect::<String>());
                let mut s = session(cmd);
                let _ = s.exec(line.as_bytes()).await;
                // A new session, should the line have ended this one.
                let r = session(cmd).exec(b"echo alive").await;
                let out: Vec<u8> = r.chunks.iter().flat_map(|c| c.bytes.clone()).collect();
                assert!(show(&out).contains("alive"));
            }
        });
    });
}

fn nest(open: &str, inner: &str, close: &str, n: usize) -> String {
    format!("{}{inner}{}", open.repeat(n), close.repeat(n))
}

/// Parentheses `levels` deep, each holding a chain of `links`: a tree as deep as their
/// product, where each is bounded alone.
fn chains(atom: &str, op: &str, levels: usize, links: usize) -> String {
    let mut e = atom.to_owned();
    for _ in 0..levels {
        e = format!("( {e}{} )", format!("{op}{atom}").repeat(links));
    }
    e
}

#[test]
fn conditions_of_every_shape() {
    let mut lines = Vec::new();
    for (levels, links) in [(30, 7), (8, 120), (62, 3), (8, 250), (1, 255), (1, 100_000)] {
        lines.push(format!("[[ {} ]]", chains("a", " && ", levels, links)));
        lines.push(format!("[[ {} ]]", chains("-z a", " || ", levels, links)));
    }
    lines.push(format!("[[ {}a ]]", "! ".repeat(63)));
    lines.push(format!(
        "f() {{ [[ {} && $(f) ]]; }}; f",
        chains("a", " && ", 20, 3)
    ));
    survive(false, lines);
}

#[test]
fn compounds_words_and_operators_at_the_limits() {
    let mut lines = Vec::new();
    // As many commands that run a command as one line's words can name.
    for wrapper in ["xargs ", "busybox xargs ", "nohup env command busybox "] {
        for n in [200, 2000] {
            lines.push(format!("echo x | {}echo", wrapper.repeat(n)));
        }
    }
    for n in [31, 32, 63, 64, 100_000] {
        lines.push(nest("{ ", "echo", "; }", n));
        lines.push(nest("( ", "echo", " )", n));
        lines.push(nest("if true; then ", "echo", "; fi", n));
        lines.push(nest("case a in a) ", "echo", ";; esac", n));
        lines.push(format!("echo {}", nest("$(echo ", "hi", ")", n)));
        lines.push(format!("echo {}", nest("\"${a:-", "hi", "}\"", n)));
        lines.push(format!("echo $(( {} ))", nest("(", "1", ")", n)));
        lines.push(format!("echo $(( {}1 ))", "- ".repeat(n)));
        lines.push(format!("echo $(( {}1 ))", "1**".repeat(n)));
        lines.push(format!("echo $(( {}1 ))", "a=".repeat(n)));
        lines.push(format!("{}echo", "f() ".repeat(n)));
        lines.push(format!("{}echo", "eval ".repeat(n)));
        lines.push(format!("test {}a{}", "\\( ".repeat(n), " \\)".repeat(n)));
        lines.push(format!("echo {}", nest("{a,", "b", "}", n)));
    }
    survive(false, lines);
}

#[test]
fn recursion_with_as_much_in_each_level_as_the_parser_takes() {
    let mut lines = Vec::new();
    for n in [1, 20, 60] {
        for body in [
            nest("{ ", "f", "; }", n),
            nest("if true; then ", "f", "; fi", n),
            nest("case a in a) ", "f", ";; esac", n),
            format!("echo {}", nest("${a:-", "$(f)", "}", n)),
            format!("echo {}", nest("$((1+", "$(f)", "))", n)),
            format!("echo {}", nest("\"$(echo ", "$(f)", ")\"", n)),
            nest("{ ", "eval f", "; }", n),
            nest("{ ", "f | f", "; }", n),
            nest("{ ", "nohup env command f", "; }", n),
        ] {
            lines.push(format!("f() {{ {body}; }}; f"));
        }
    }
    for n in [1, 20] {
        lines.push(format!("x='x+{}'; echo $((x))", chains("1", "+", n, 3)));
        lines.push(format!("x='a[x]+{}'; echo $((x))", chains("1", "+", n, 3)));
    }
    survive(false, lines);
}

#[test]
fn awk_trees_and_recursion() {
    let mut lines = Vec::new();
    for (levels, links) in [(4, 110), (10, 110), (15, 60), (28, 10)] {
        let e = chains("1", "+", levels, links);
        lines.push(format!("awk 'BEGIN{{x={e}; print x}}'"));
        lines.push(format!(
            "awk 'function g(n){{return {e}+g(n+1)}} BEGIN{{g(0)}}'"
        ));
    }
    for n in [31, 32, 127, 129, 5000] {
        lines.push(format!("awk 'BEGIN{{x={}}}'", nest("(", "1", ")", n)));
        lines.push(format!("awk 'BEGIN{{x={}1}}'", "!".repeat(n)));
        lines.push(format!("awk 'BEGIN{{x={}1}}'", "$".repeat(n)));
        lines.push(format!("awk 'BEGIN{{x=1{}}}'", " 1".repeat(n)));
        lines.push(format!(
            "awk 'BEGIN{{if(0){{}}{}}}'",
            "else if(0){}".repeat(n)
        ));
        lines.push(format!("awk 'BEGIN{}'", nest("{", "x=1", "}", n)));
    }
    survive(false, lines);
}

#[test]
fn cmd_nesting_and_chains() {
    let mut lines = Vec::new();
    for n in [31, 32, 63, 64, 5000] {
        lines.push(nest("(", "echo hi", ")", n));
        lines.push(format!("{}echo hi", "if 1==1 ".repeat(n)));
        lines.push(format!("{}echo hi", "for %a in (x) do ".repeat(n)));
        lines.push(nest("if 1==1 (", "echo hi", ")", n));
        lines.push(format!("{}echo hi", "call ".repeat(n)));
        lines.push(format!("{}echo hi", "cmd /c ".repeat(n)));
        lines.push(format!("{}echo hi", "start /b ".repeat(n)));
        lines.push(format!("set /a x={}", nest("(", "1", ")", n)));
        lines.push(format!("set /a x={}1", "- ".repeat(n)));
        lines.push(format!("ver{}", " & ver".repeat(n)));
    }
    lines.push("echo @call a.bat>a.bat & a.bat".into());
    lines.push("echo @for %%a in (1) do @cmd /c a.bat>a.bat & a.bat".into());
    survive(true, lines);
}

#[test]
fn moving_and_copying_trees_cannot_deepen_them_without_end() {
    on_worker_stack(|| {
        let mut fs = MemFs::new(1 << 20, 100_000);
        let who = rsh_clishell::shell::Creator {
            uid: 0,
            gid: 0,
            mode: 0o755,
            now: 0,
        };
        let path = |p: &str| VPath::parse(p).expect("path");
        // Chains of 60 directories, each moved to the bottom of the next.
        let chain = |fs: &mut MemFs, root: &str| {
            let mut p = format!("/{root}");
            fs.mkdir(&path(&p), who).expect("mkdir");
            for _ in 0..60 {
                p.push_str("/d");
                fs.mkdir(&path(&p), who).expect("mkdir");
            }
            p
        };
        chain(&mut fs, "c0");
        let mut refused = 0;
        for i in 1..100 {
            let bottom = chain(&mut fs, &format!("c{i}"));
            let moved = fs.rename(
                &path(&format!("/c{}", i - 1)),
                &path(&format!("{bottom}/m")),
            );
            if moved == Err(FsError::Invalid) {
                refused += 1;
            }
        }
        assert!(refused > 0);
        // Nor does making directories behind a link to a deep one.
        let mut deep = chain(&mut fs, "l");
        for i in 0..8 {
            let link = format!("/s{i}");
            fs.symlink(&deep, &path(&link), who).expect("link");
            let mut p = link;
            let mut made = 0;
            for _ in 0..60 {
                p.push_str("/e");
                if fs.mkdir(&path(&p), who).is_err() {
                    break;
                }
                made += 1;
            }
            deep = p;
            if made == 0 {
                return;
            }
        }
        panic!("the tree grew past every bound");
    });
}
