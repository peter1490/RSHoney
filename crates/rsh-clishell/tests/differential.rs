//! Differential test of the shell language against the host's `/bin/sh` and `bash`.
//!
//! Every script below is fixed text written for this test: nothing generated, captured or
//! attacker-supplied is ever given to a host shell. Each one runs twice, in an empty
//! directory of the build's temporary area through the host shell (with a cleared
//! environment) and in the emulator over an in-memory filesystem; standard output and exit
//! status must agree. The emulator itself never calls the host: only this test does.
//!
//! A script marked [`Ref::Sh`] is compared with both `/bin/sh` and `bash`; [`Ref::Bash`]
//! uses bash extensions; [`Ref::Posix`] is compared with `/bin/sh` only, where bash
//! answers differently. The test is skipped when the host has no `bash`.

#![cfg(unix)]

mod common;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{NOW, fixture, params, shell_persona};
use rsh_clishell::shell::{CompiledShell, FsSpec, MemFs, ShellDialect};
use rsh_clishell::{Hooks, Limits, SessionOptions, ShellSession};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ref {
    /// POSIX: `/bin/sh` and `bash` agree.
    Sh,
    /// bash extensions.
    Bash,
    /// `/bin/sh` only (dash behaviour that bash does not share).
    Posix,
}

use Ref::{Bash, Posix, Sh};

/// The busybox fixture with every grammar switch on and the handful of output layouts set
/// to the GNU ones, so that the text utilities can be compared too.
fn dialect(bash: bool) -> std::sync::Arc<CompiledShell> {
    let mut d = ShellDialect::from_yaml(&fixture("illustrative-busybox.yaml")).expect("dialect");
    let g = &mut d.grammar;
    g.posix = true;
    g.ansi_c_quotes = true;
    g.background_jobs = true;
    g.bash_parameter_ops = bash;
    g.brace_expansion = bash;
    g.here_strings = bash;
    g.arith_command = bash;
    g.function_keyword = bash;
    g.case_fallthrough = bash;
    g.amp_redirect = bash;
    g.select = bash;
    if bash {
        g.double_bracket = true;
        g.arrays = true;
        g.process_substitution = true;
    }
    d.echo.escapes_by_default = !bash;
    if !bash {
        // What the host's dash does and bash does not.
        d.options.insert("getopts.early_optind".into(), true.into());
        d.options.insert("getopts.optarg_empty".into(), true.into());
    }
    d.texts.insert(
        "wc.line".to_owned(),
        concat!(
            "{% set n = (flags.l|int) + (flags.w|int) + (flags.c|int) %}",
            "{% if n == 1 %}{% if flags.l %}{{ counts.lines }}{% endif %}",
            "{% if flags.w %}{{ counts.words }}{% endif %}",
            "{% if flags.c %}{{ counts.bytes }}{% endif %}",
            "{% else %}{% if flags.l %}{{ (counts.lines|string)|rjust(7) }}{% endif %}",
            "{% if flags.w %} {{ (counts.words|string)|rjust(7) }}{% endif %}",
            "{% if flags.c %} {{ (counts.bytes|string)|rjust(7) }}{% endif %}{% endif %}",
            "{% if total %} total{% elif path %} {{ path }}{% endif %}{{ '\\n' }}",
        )
        .to_owned(),
    );
    for name in ["basename", "dirname"] {
        d.commands.shift_remove(name);
    }
    // Where the two shells differ, the difference is dialect data.
    let statuses: &[(&str, i32)] = if bash {
        &[
            ("ls.no_such_file", 2),
            ("parameter_unset", 127),
            ("parameter_null", 127),
            ("arith_division_by_zero", 1),
        ]
    } else {
        &[
            ("parameter_unset", 2),
            ("parameter_null", 2),
            ("arith_division_by_zero", 2),
            ("redirect.no_such_file", 2),
            ("redirect.not_a_directory", 2),
            ("redirect.permission_denied", 2),
            ("redirect.is_a_directory", 2),
            ("ls.no_such_file", 2),
        ]
    };
    for (key, status) in statuses {
        d.statuses.insert((*key).to_owned(), *status);
    }
    let options = if bash {
        serde_json::json!({
            "set.errexit_in_substitution": false,
            "set.nounset_in_arithmetic": true,
            "set.substitution_sets_status": true,
            "trap.err": true,
            "local.inherit": false,
        })
    } else {
        serde_json::json!({ "printf.hex_escapes": false })
    };
    for (key, value) in options.as_object().into_iter().flatten() {
        d.options.insert(key.clone(), value.clone());
    }
    d.compile(Limits::default().template_fuel).expect("compile")
}

struct Run {
    stdout: String,
    status: i32,
}

fn host(shell: &str, script: &str, dir: &Path) -> Run {
    let mut c = Command::new(shell);
    if shell.ends_with("bash") {
        c.args(["--norc", "--noprofile"]);
    }
    // The host's umask is the test runner's; the emulated session's is 022.
    c.arg("-c")
        .arg(format!("umask 022\n{script}"))
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = c.spawn().expect("spawn");
    let mut pipe = child.stdout.take().expect("stdout");
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = pipe.read_to_end(&mut v);
        v
    });
    let end = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break s.code().unwrap_or(-1);
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            break -2;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    Run {
        stdout: String::from_utf8_lossy(&reader.join().expect("reader")).into_owned(),
        status,
    }
}

async fn emulated(d: &std::sync::Arc<CompiledShell>, script: &str) -> Run {
    let mut spec: FsSpec = serde_yaml_ng::from_str(&fixture("illustrative-fs.yaml")).expect("fs");
    spec.entries.push(
        serde_yaml_ng::from_str(&format!("{{path: /work, mode: \"0755\", mtime: {NOW}}}"))
            .expect("entry"),
    );
    let fs = MemFs::from_spec(&spec, 64 << 20, 100_000).expect("fs");
    let mut persona = shell_persona("root");
    persona.cwd = Some("/work".to_owned());
    let mut s = ShellSession::shell(
        d.clone(),
        persona,
        Box::new(fs),
        params(Hooks::default()),
        SessionOptions {
            pty: None,
            skip_delays: true,
            window: None,
        },
    )
    .expect("session");
    let r = s.exec(script.as_bytes()).await;
    Run {
        stdout: String::from_utf8_lossy(&r.stdout).into_owned(),
        status: r.exit_status,
    }
}

/// A directory of its own for one group of cases (the groups run in parallel).
fn group_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "differential-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn scratch(group: &Path, n: usize) -> PathBuf {
    let dir = group.join(n.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn available(shell: &str) -> bool {
    Command::new(shell)
        .args(["-c", "exit 0"])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs every case and reports all the disagreements at once.
async fn compare(cases: &[(Ref, &str)]) {
    if !available("/bin/sh") || !available("bash") {
        eprintln!("skipped: /bin/sh or bash is missing");
        return;
    }
    let sh = dialect(false);
    let bash = dialect(true);
    let mut wrong = Vec::new();
    let group = group_dir();
    for (n, (which, script)) in cases.iter().enumerate() {
        let mut references: Vec<(&str, bool)> = Vec::new();
        if *which != Bash {
            references.push(("/bin/sh", false));
        }
        if *which != Posix {
            references.push(("bash", true));
        }
        for (shell, is_bash) in references {
            let dir = scratch(&group, n);
            let real = host(shell, script, &dir);
            let ours = emulated(if is_bash { &bash } else { &sh }, script).await;
            if real.stdout != ours.stdout || real.status != ours.status {
                wrong.push(format!(
                    "--- {shell}: {script:?}\n    host     {} {:?}\n    emulated {} {:?}",
                    real.status, real.stdout, ours.status, ours.stdout
                ));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&group);
    assert!(
        wrong.is_empty(),
        "{} of {} comparisons differ:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

#[tokio::test]
async fn quoting_and_words() {
    compare(&[
        (Sh, r#"echo 'a  b' "c  d" e\ f"#),
        (Sh, r#"printf '[%s]' "a\"b" 'c"d' "e'f" "\$x" "\\" "\a""#),
        (Sh, r#"x='a  b'; printf '[%s]' $x; printf '[%s]' "$x""#),
        (Sh, r#"printf '[%s]' $ a$ "$" "a$" '$x'"#),
        (Sh, "echo a\\\nb"),
        (Sh, "echo \"a\nb\""),
        (Sh, "echo \"a\\\nb\""),
        (Sh, r#"printf '[%s]' '' "" x''y"#),
        (Sh, r#"x=; printf '[%s]' a $x b "$x" $x''"#),
        (Sh, "echo a # comment ; echo b\necho c#d"),
        (Sh, "echo a;echo b\n\n\necho c ; "),
        (
            Sh,
            r#"x="a
b"; echo $x; echo "$x""#,
        ),
        (Sh, r#"echo "`echo \"q\"`" `echo \\\\`"#),
        (Sh, r#"a=1 b=$a; echo $a $b"#),
        (Sh, r#"x=a; x=b env | grep '^x='; echo $x"#),
        (Sh, r#"echo "${x-"a  b"}""#),
        (Sh, r#"echo ~+ 2>/dev/null | wc -l"#),
        (Sh, r#"x='*'; echo "$x" '*' \*"#),
        (Sh, r#"echo -n a; echo b"#),
        // A `)` or `}` in quotes does not close what is around it.
        (Sh, r#"echo ${x:-$(echo ")")} "${x:-$(echo ')')}""#),
        (Sh, r#"echo "${x:-$(echo ")")}" ${x:-$(echo "}")}"#),
        (
            Sh,
            r#"y='a)b'; echo ${y#$(echo "a)")} ${x:-"$(echo ")")" tail}"#,
        ),
        (Sh, "echo ${x:-$(echo \")\" # )\n)}"),
        (Sh, r#"echo $(echo ${x:-")"}) "$(echo "${x:-)}")""#),
        (Sh, r#"echo ${x:-$(echo $(echo "))"))} ${x:-$((1+(2)))}"#),
        (
            Bash,
            r#"printf '[%s]' $'a\tb' $'c\'d' $'\x41\102' $'\u0043'"#,
        ),
    ])
    .await;
}

#[tokio::test]
async fn parameter_expansion() {
    compare(&[
        (Sh, r#"unset x; echo "[${x:-d}][${x-d}]"; x=; echo "[${x:-d}][${x-d}]""#),
        (Sh, r#"unset x; echo "${x:=d}"; echo $x; x=; echo "[${x=e}]""#),
        (Sh, r#"unset x; echo "[${x:+a}][${x+a}]"; x=; echo "[${x:+a}][${x+a}]""#),
        (Sh, r#"x=hello; echo ${#x} "${#x}""#),
        (Sh, r#"p=/usr/local/bin/tool.tar.gz; echo ${p#*/} ${p##*/} ${p%.*} ${p%%.*}"#),
        (Sh, r#"p=abc; echo "[${p#x}][${p%x}][${p#abc}][${p%%*}][${p##*}]""#),
        (Sh, r#"x='*.c'; echo "${x#"*"}" "${x#\*}""#),
        (Sh, r#"x=aaa; echo "${x#a}" "${x#?}" "${x%[a]}" "${x##*a}""#),
        (Sh, r#"unset x y; echo "${x:-${y:-z}}""#),
        (Sh, r#"unset x; printf '[%s]' ${x:-a  b} "${x:-a  b}""#),
        (Sh, r#"x=v; echo "${x:-$(echo no)}"; unset x; echo "${x:-$(echo yes)}""#),
        (Sh, r#"unset x; : ${x:?}; echo not"#),
        (Sh, r#"unset x; : ${x:?gone}; echo not"#),
        (Sh, r#"x=1; echo ${x:?gone}"#),
        (Sh, r#"x=1; echo "${x}y" "$x"y $xy."#),
        (Sh, r#"set -- a b c d e f g h i j k; echo ${10} $10 ${#} $#"#),
        (Sh, r#"set -- a 'b c' d; for i in "$@"; do echo "[$i]"; done; for i in $@; do echo "<$i>"; done"#),
        (Sh, r#"set -- a 'b c'; for i in "$*"; do echo "[$i]"; done; for i in $*; do echo "<$i>"; done"#),
        (Sh, r#"set --; for i in "$@"; do echo "[$i]"; done; echo $#; printf '[%s]' "$@" ; echo"#),
        (Sh, r#"set --; printf '[%s]' "$*"; printf '(%s)' x$@y"#),
        (Sh, r#"set -- a b; printf '[%s]' "x$@y" "$@$@""#),
        (Sh, r#"IFS=:; set -- a 'b c' d; echo "$*"; x="$*"; echo "$x""#),
        (Sh, r#"IFS=; set -- a b c; echo "$*""#),
        (Sh, r#"x=abc; echo ${x:-"}"} "${x:+\}}""#),
        (Sh, r#"unset x; echo "${x:-a}b}""#),
        (Sh, r#"x=' a '; printf '[%s]' "${x# }" "${x% }""#),
        (Sh, r#"echo "$?"; false; echo $?; (exit 7); echo "${?}""#),
        (Bash, r#"x=banana; echo ${x/a/o} ${x//a/o} ${x/#b/B} ${x/%a/A} ${x/a} ${x//a}"#),
        (Bash, r#"x=banana; echo "${x/n?/_}" "${x//[an]/-}" "${x/z/y}""#),
        (Bash, r#"x=abcdef; echo ${x:2} ${x:2:3} ${x: -2} ${x:(-3):2} ${x:1:-1} "[${x:9}]""#),
        (Bash, r#"x=hello; echo ${x^} ${x^^} ${x^^[l]}; y=HELLO; echo ${y,} ${y,,}"#),
        (Bash, r#"a=b; b=c; echo ${!a}"#),
        (Bash, r#"set -- a b c d; echo ${@:2} ; echo ${@:2:2}; echo "${*:3}""#),
    ])
    .await;
}

#[tokio::test]
async fn field_splitting_and_read() {
    compare(&[
        (Sh, r#"IFS=:; x=a:b::c; printf '[%s]' $x; echo"#),
        (Sh, r#"IFS=' :'; x=' a : b :: c '; printf '[%s]' $x; echo"#),
        (Sh, r#"IFS=; x='a b'; printf '[%s]' $x; echo"#),
        (Sh, r#"IFS=:; x=':a:'; printf '[%s]' $x; echo"#),
        (Sh, r#"IFS=:; x='::'; printf '[%s]' $x; echo"#),
        (Sh, r#"x='  a   b  '; printf '[%s]' $x; echo"#),
        (Sh, r#"IFS=,; x=a,b; printf '[%s]' p${x}q; echo"#),
        (Sh, r#"IFS=:; x=a:b; for i in $x c:d; do echo "[$i]"; done"#),
        (Sh, r#"IFS=:; printf '[%s]' $(echo a:b); echo"#),
        (Sh, r#"unset IFS; x='a b'; printf '[%s]' $x; echo"#),
        (Sh, "x='a\tb\nc'; printf '[%s]' $x; echo"),
        (
            Sh,
            r#"echo a:b:c:d | { IFS=: read x y z; echo "$x|$y|$z"; }"#,
        ),
        (
            Sh,
            r#"echo '  a   b   c  ' | { read x y; echo "[$x][$y]"; }"#,
        ),
        (Sh, r#"echo '  a  b  ' | { read x; echo "[$x]"; }"#),
        (Sh, r#"echo '  a  b  ' | { IFS= read -r x; echo "[$x]"; }"#),
        (Sh, r#"printf 'a\\tb\\\nc\n' | { read x; echo "[$x]"; }"#),
        (
            Sh,
            r#"printf 'a\\tb\\\nc\n' | { read -r x; printf '[%s]\n' "$x"; }"#,
        ),
        (Sh, r#"printf 'a\\ b c\n' | { read x y; echo "[$x][$y]"; }"#),
        (Sh, r#"echo a | { read x y z; echo "[$x][$y][$z]"; }"#),
        (Sh, r#"printf 'no newline' | { read x; echo "$? [$x]"; }"#),
        (Sh, r#"printf '' | { read x; echo "$? [$x]"; }"#),
        (Sh, r#"echo a:b: | { IFS=: read x y; echo "[$x][$y]"; }"#),
        (Sh, r#"echo a:b:c: | { IFS=: read x y; echo "[$x][$y]"; }"#),
        (
            Sh,
            r#"echo 'k = v' | { IFS=' =' read k v; echo "[$k][$v]"; }"#,
        ),
        (Bash, r#"echo hi | { read; echo "[$REPLY]"; }"#),
        (
            Sh,
            "printf '1 2\\n3 4\\n' | while read a b; do echo $b$a; done",
        ),
        (
            Sh,
            "n=0; printf 'x\\ny\\n' | while read l; do n=$((n+1)); done; echo $n",
        ),
        (
            Sh,
            "n=0; while read l; do n=$((n+1)); done <<EOF\na\nb\nc\nEOF\necho $n",
        ),
        (
            Sh,
            "printf 'a\\nb\\n' > f; while read l; do echo \"<$l>\"; done < f",
        ),
    ])
    .await;
}

#[tokio::test]
async fn arithmetic() {
    compare(&[
        (Sh, "echo $((1+2*3)) $(( (1+2)*3 )) $((7/2)) $((7%3))"),
        (Sh, "echo $((-7/2)) $((-7%2)) $((7/-2)) $((7%-2))"),
        (
            Sh,
            "echo $((1<2)) $((2<=1)) $((3==3)) $((3!=3)) $((1&&0)) $((0||5))",
        ),
        (
            Sh,
            "echo $((6&3)) $((6|3)) $((6^3)) $((~5)) $((!5)) $((!0)) $((1<<4)) $((-16>>2))",
        ),
        (Sh, "echo $((5>3?10:20)) $((0?1:0?2:3))"),
        (Sh, "echo $((0x1f)) $((010)) $((0X10))"),
        (Sh, "x=5; echo $((x*2)) $(($x+1)) $((${x}+x))"),
        (Sh, "unset n; echo $((n+1)) $((n))"),
        (Sh, "x=1; echo $((x=x+1)); echo $x"),
        (
            Sh,
            "x=10; echo $((x+=5)) $((x-=3)) $((x*=2)) $((x/=4)) $((x%=4)) $x",
        ),
        (
            Sh,
            "x=1; echo $((x<<=4)) $((x>>=2)) $((x|=9)) $((x&=5)) $((x^=7))",
        ),
        (Sh, "echo $((9223372036854775807+1))"),
        (Sh, "echo $((-9223372036854775807-1))"),
        (Sh, "echo $((  1  +  2  )) \"$((3*3))\" a$((1))b"),
        (Sh, "x=3; y=$((x>2 && x<5)); echo $y"),
        (Sh, "echo $((1/0)); echo after"),
        (Sh, "echo $(( $(echo 2) + `echo 3` ))"),
        (Sh, "echo $((-x)) $((- -3)) $((+ +3))"),
        (Sh, "i=0; while [ $i -lt 3 ]; do echo $i; i=$((i+1)); done"),
        (Bash, "x=1; echo $((x++)) $x $((x--)) $x $((++x)) $((--x))"),
        (
            Bash,
            "echo $((2**10)) $((2**0)) $((2#101)) $((16#ff)) $((36#z))",
        ),
        (Bash, "a='1+2'; echo $((a*3))"),
        (
            Bash,
            "x=5; (( x > 3 )) && echo yes; (( x > 9 )) || echo no; (( 0 )); echo $?",
        ),
        (Bash, "for ((i=0;i<3;i++)); do echo $i; done"),
        (Bash, "for (( i=3; i; i-- )); do printf %s $i; done; echo"),
        (Bash, "let a=2+3 b=a*2; echo $a $b; let 0; echo $?"),
        (Bash, "echo $((1,2,3)); x=$((y=4, y+1)); echo $x $y"),
        (Bash, "i=0; while ((i<3)); do ((i++)); done; echo $i"),
    ])
    .await;
}

#[tokio::test]
async fn control_flow() {
    compare(&[
        (Sh, "if true; then echo a; else echo b; fi"),
        (Sh, "if false; then echo a; elif true; then echo b; else echo c; fi"),
        (Sh, "if false; then echo a; fi; echo $?"),
        (Sh, "false; while false; do :; done; echo $?"),
        (Sh, "i=0; until [ $i -ge 3 ]; do i=$((i+1)); echo $i; done"),
        (Sh, "for i in a b c; do echo -n $i; done; echo"),
        (Sh, "for i in; do echo no; done; echo $?"),
        (Sh, "set -- x y; for i do echo $i; done"),
        (Sh, "for i in 1 2 3; do if [ $i = 2 ]; then continue; fi; echo $i; done"),
        (Sh, "for i in 1 2 3; do [ $i = 2 ] && break; echo $i; done; echo $?"),
        (Sh, "for i in 1 2; do for j in a b; do [ $j = b ] && continue 2; echo $i$j; done; done"),
        (Sh, "for i in 1 2; do for j in a b; do break 2; done; echo in; done; echo out"),
        (Sh, "while true; do break 9; done; echo $?"),
        (Sh, "for f in abc def x.y -z ''; do case $f in abc) echo 1;; d*|zz) echo 2;; *.?) echo 3;; -*) echo 4;; '') echo 5;; esac; done"),
        (Sh, "x=5; case $x in [0-9]) echo digit;; *) echo other;; esac"),
        (Sh, "x='*'; case $x in '*') echo star;; *) echo other;; esac; case abc in \"$x\") echo lit;; $x) echo pat;; esac"),
        (Sh, "case x in y) false;; esac; echo $?"),
        (Sh, "false; case x in x) ;; esac; echo $?"),
        (Sh, "case a in (a) echo paren;; esac"),
        (Sh, "case b in a) echo 1;; b) echo 2; false;; esac; echo $?"),
        (Sh, "case [ in [) echo br;; esac"),
        (Bash, "case a in [!a]) echo no;; [^b]) echo yes;; esac"),
        (Sh, "! true; echo $?; ! false; echo $?"),
        (Sh, "true && false || echo c && echo d"),
        (Sh, "false || false; echo $?; true || false && echo y"),
        (Sh, "if ! false; then echo ok; fi"),
        (Sh, "if true\nthen\n echo multi\nfi"),
        (Sh, "for i in 1 2\ndo\n echo $i\ndone"),
        (Sh, "x=0; while [ $x -lt 2 ]; do x=$((x+1)); echo loop$x; done | wc -l"),
        (Sh, "for i in 3 1 2; do echo $i; done | sort"),
        (Sh, "if true; then echo a; fi > f; cat f"),
        (Sh, "while true; do echo once; break; done > f; cat f"),
        (Bash, "case ab in a*) echo 1;& zz) echo 2;; *) echo 3;; esac"),
        (Bash, "case ab in a*) echo 1;;& *b) echo 2;;& z) echo 3;; *) echo 4;; esac"),
    ])
    .await;
}

#[tokio::test]
async fn functions_subshells_and_substitution() {
    compare(&[
        (Sh, "f() { echo \"$1-$2-$#\"; }; f a b; f; f 'x y'"),
        (Sh, "f() { return 3; echo no; }; f; echo $?"),
        (Sh, "f() { false; }; f; echo $?; g() { false; return; }; g; echo $?"),
        (Sh, "x=g; f() { local x=l; echo $x; }; f; echo $x"),
        (Sh, "f() { x=changed; }; x=a; f; echo $x"),
        (Sh, "f() { local y; y=1; }; f; echo \"[$y]\""),
        (Sh, "fact() { if [ $1 -le 1 ]; then echo 1; else echo $(( $1 * $(fact $(($1-1))) )); fi; }; fact 5"),
        (Sh, "set -- o p; f() { echo $1 $#; }; f in; echo $1 $#"),
        (Sh, "set -- o; f() { shift; echo $#; }; f a b c; echo $1"),
        (Sh, "f() { echo out; } > f.txt; f; cat f.txt"),
        (Sh, "f() { cat; }; echo piped | f"),
        (Sh, "f() (x=2; echo $x); x=1; f; echo $x"),
        (Sh, "f() { echo redefined; }; f() { echo new; }; f"),
        (Sh, "f() { echo $1; }; unset -f f; f x; echo $?"),
        (Sh, "x=1; (x=2; echo $x); echo $x"),
        (Sh, "x=1; { x=2; }; echo $x"),
        (Sh, "(exit 3); echo $?"),
        (Sh, "(false); echo $?; ( true ) && echo t"),
        (Sh, "{ echo a; echo b; } | wc -l"),
        (Sh, "mkdir d; (cd d; : > inside); echo *; ls d"),
        (Sh, "(x=9; (x=8; echo $x); echo $x)"),
        (Sh, "x=1; echo | x=2; echo $x"),
        (Sh, "x=$(false); echo $?; x=$(exit 4); echo $?; echo $(false) $?"),
        (Sh, "x=$(printf 'a\\n\\n\\n'); echo \"[$x]\""),
        (Sh, "x=$(printf '\\n\\na\\n b'); echo \"[$x]\"; printf '[%s]' $x"),
        (Sh, "echo $(echo $(echo nested)) `echo back`"),
        (Sh, "echo \"$(echo 'a)b')\" $(echo \")\")"),
        (Sh, "echo $(case x in x) echo in-case;; esac)"),
        (Sh, "x=1; echo $(x=2; echo $x) $x"),
        (Sh, "v=$(echo a; echo b); echo \"$v\""),
        (Sh, "echo $(\n echo multi\n echo line\n)"),
        (Sh, "exit 5"),
        (Sh, "echo a; exit; echo b"),
        (Sh, "false; exit"),
        (Sh, "f() { exit 6; }; (f); echo $?; f; echo no"),
        (Sh, "eval 'x=5'; echo $x; y='echo $x'; eval $y; eval \"z=\\$y\"; echo \"$z\""),
        (Sh, "eval 'for i in 1 2; do echo $i; done'; eval; echo $?"),
        (Sh, "sh -c 'echo $0 $1 $#' name a b"),
        (Sh, "x=outer; sh -c 'echo \"[$x]\"'; export x; sh -c 'echo \"[$x]\"'"),
        (Sh, "sh -c 'exit 9'; echo $?"),
        (Sh, "echo 'echo sourced $x' > s.sh; x=1; . ./s.sh"),
        (Sh, "echo 'echo ran $#' > s.sh; chmod +x s.sh; ./s.sh a b"),
        (Sh, "printf '#!/bin/sh\\nexit 12\\n' > s.sh; chmod +x s.sh; ./s.sh; echo $?"),
        (Sh, "echo 'x=2; echo in' | sh; echo $x"),
        (Bash, "function f { echo kw; }; f"),
        (Bash, "function g() { echo both; }; g"),
    ])
    .await;
}

#[tokio::test]
async fn option_parsing_menus_and_array_reading() {
    let letters = "f() { OPTIND=1; while getopts ab:c o; do echo \"$o ${OPTARG-none} $OPTIND\"; done; echo \"$o $OPTIND\"; }\n";
    let quiet = "g() { OPTIND=1; while getopts :ab: o; do echo \"$o ${OPTARG-none} $OPTIND\"; done; echo $OPTIND; }\n";
    let cases = [
        format!("{letters}f -a -b val -c x y; f -abval -c; f -ac -- -a"),
        format!("{letters}f -a - -c; f x -a; f; f -z -a 2>/dev/null; f -b 2>/dev/null"),
        format!("{quiet}g -z -b; g -ab x"),
    ];
    let cases: Vec<(Ref, &str)> = cases.iter().map(|c| (Sh, c.as_str())).collect();
    compare(&cases).await;
    compare(&[
        (Bash, "printf '1\\n2\\n3\\n' > f; mapfile -t a < f; echo \"${#a[@]} ${a[1]}\""),
        (Bash, "printf '1\\n2\\n3\\n' > f; mapfile a < f; printf '[%s]' \"${a[@]}\""),
        (Bash, "printf '1\\n2\\n3\\n' > f; mapfile -t -n 1 -s 1 a < f; echo \"${a[@]}\""),
        (Bash, "x=(p q r); printf '1\\n' > f; mapfile -t -O 2 x < f; echo \"${x[@]}\""),
        (Bash, "printf 'a:b:c' | { readarray -d : -t v; echo \"${v[@]} ${#v[@]}\"; }"),
        (Bash, "printf '2\\n\\n1\\n9\\n' > in; select x in alpha beta; do echo \"$x:$REPLY\"; done < in; echo $?"),
        (Bash, "select y in one; do echo $y; break; done <<< 1; echo $?"),
    ])
    .await;
}

#[tokio::test]
async fn here_documents() {
    compare(&[
        (
            Sh,
            "x=v; cat <<EOF\na $x\n$(echo sub) $((1+1))\n\\$x \\\\ \\a\nEOF",
        ),
        (Sh, "x=v; cat <<'EOF'\na $x\n$(echo sub)\n\\$x\nEOF"),
        (Sh, "cat <<\"EOF\"\n$x\nEOF"),
        (Sh, "cat <<\\EOF\n$x `y`\nEOF"),
        (Sh, "cat <<-EOF\n\t\tindented\n\t  two\n\tEOF\necho after"),
        (Sh, "cat <<A; cat <<B\nfirst\nA\nsecond\nB"),
        (Sh, "cat <<A | tr a-z A-Z\nupper\nA"),
        (Sh, "cat > f <<EOF\nto file\nEOF\ncat f"),
        (Sh, "for i in 1 2; do cat <<EOF\nrow $i\nEOF\ndone"),
        (Sh, "f() { cat <<EOF\narg $1\nEOF\n}; f one; f two"),
        (Sh, "cat <<EOF\nEOF\necho empty"),
        (Sh, "cat <<EOF\nline\\\ncontinued\nEOF"),
        (Sh, "cat <<EOF\n\"q\" 'q' ~ *\nEOF"),
        (Sh, "x=$(cat <<EOF\nin subst\nEOF\n); echo \"$x\""),
        (Sh, "wc -l <<EOF\n1\n2\nEOF"),
        (Bash, "cat <<< word; x='a  b'; cat <<< $x; cat <<< \"$x\""),
        (Bash, "read a b <<< 'one two three'; echo \"$b|$a\""),
        (Bash, "tr a-z A-Z <<< $(echo hi)"),
    ])
    .await;
}

#[tokio::test]
async fn braces_and_globs() {
    compare(&[
        (Bash, "echo {a,b,c} pre{1,2}post {1..5} {5..1} {a..e} {e..a}"),
        (Bash, "echo {01..03} {1..10..3} {10..1..3} {-2..2} {a..k..3}"),
        (Bash, "echo {} {a} a{b,c{d,e}}f \"{a,b}\" \\{a,b} {a,}x x{,}"),
        (Bash, "x=1; echo {$x,2} ${x}{3,4} {a,b}$x"),
        (Bash, "echo {a,b}{1,2} {a..c}{x,y}"),
        (Bash, "echo a{ b }c {1..} {..2} {1..a} {a,b"),
        (Sh, "echo *; : > b.txt; : > a.txt; : > c.log; : > .hidden; echo *; echo *.txt ?.log [ab].txt [!a].txt"),
        (Sh, ": > a.txt; echo \"*\" '*.txt' \\*.txt *.none"),
        (Sh, ": > .h1; : > .h2; echo .h*"),
        (Sh, "mkdir d1 d2; : > d1/x; : > d2/y; echo d*/* ; echo */x; echo d1/*"),
        (Sh, ": > 'a b'; for f in *; do echo \"[$f]\"; done"),
        (Sh, ": > q.txt; p='*.txt'; echo $p; echo \"$p\""),
        (Sh, "set -f; : > z; echo *"),
        (Sh, "mkdir d; : > d/1; echo d/ */ d/./*"),
    ])
    .await;
}

#[tokio::test]
async fn options_and_traps() {
    compare(&[
        (Sh, "set -e; echo a; false; echo b"),
        (
            Sh,
            "set -e; if false; then :; fi; false || echo ok; ! true; echo $?",
        ),
        (Sh, "set -e; false && echo no; echo still"),
        (Sh, "set -e; while false; do :; done; echo after"),
        (Sh, "set -e; true && false; echo after-and"),
        (Sh, "set -e; (false; echo no); echo no"),
        (Sh, "set -e; x=$(false); echo no"),
        (Sh, "set -e; echo $(false; echo yes)"),
        (
            Sh,
            "set -e; f() { false; echo in; }; f || echo no; echo end",
        ),
        (Sh, "set -e; f() { return 1; }; f; echo no"),
        (Sh, "set -e; { false; } || echo g; echo h"),
        (Sh, "set -e; false | true; echo pipe-ok"),
        (Sh, "set -e; set +e; false; echo back"),
        (Sh, "set -e; if true; then false; echo no; fi"),
        (Sh, "set -e; for i in 1; do false; done; echo no"),
        (Sh, "set -e; case x in x) false;; esac; echo no"),
        (
            Sh,
            "set -u; x=1; echo $x; echo ${nope-d}; echo ${nope}; echo no",
        ),
        (Sh, "set -u; echo $# \"$@\" ok; echo $1; echo no"),
        (Sh, "set -u; : $((nope+1)); echo no"),
        (
            Bash,
            "set -o pipefail; false | true; echo $?; true | false | true; echo $?",
        ),
        (Bash, "set -eo pipefail; false | true; echo no"),
        (Sh, "set -x; echo traced; y=2; echo $y"),
        (Sh, "set -- -a b; echo $1 $2; set -- ; echo $#"),
        (
            Sh,
            "set -e -u; echo ok; set +eu; echo $none; false; echo end",
        ),
        (Sh, "trap 'echo bye' EXIT; echo hi"),
        (Sh, "trap 'echo bye' 0; exit 3"),
        (Sh, "trap 'echo first' EXIT; trap 'echo second' EXIT; :"),
        (Sh, "trap 'echo never' EXIT; trap - EXIT; echo done"),
        (Sh, "trap 'echo $?' EXIT; false"),
        (Sh, "trap 'exit 4' EXIT; true"),
        (Sh, "x=1; trap 'echo $x' EXIT; x=2"),
        (Sh, "set -e; trap 'echo cleanup' EXIT; false; echo no"),
        (Sh, "trap '' INT TERM; echo ignored"),
        (
            Sh,
            "trap 'echo usr' USR1; kill -USR1 $$ 2>/dev/null || :; echo after",
        ),
        (Sh, "(trap 'echo sub' EXIT; echo body); echo outer"),
        (
            Sh,
            "trap 'echo parent' EXIT; (echo child); echo $(echo grandchild)",
        ),
        (
            Bash,
            "trap 'echo err $?' ERR; false; true; (exit 2); echo end",
        ),
    ])
    .await;
}

#[tokio::test]
async fn redirections_and_pipelines() {
    compare(&[
        (
            Sh,
            "echo a > f; cat f; echo b >> f; cat f; echo c > f; cat f",
        ),
        (Sh, "> f; echo $?; wc -c < f"),
        (Sh, "echo a >| f; cat < f"),
        (Sh, "{ echo out; echo err >&2; } 2>&1 | wc -l"),
        (Sh, "{ echo out; echo err >&2; } 2>/dev/null"),
        (Sh, "{ echo out; echo err >&2; } >/dev/null 2>&1; echo $?"),
        (Sh, "{ echo out; echo err >&2; } 2>&1 >/dev/null"),
        (Sh, "ls none 2>/dev/null; echo $?"),
        (Sh, "cat none 2>/dev/null || echo missing"),
        (Sh, "cat < none 2>/dev/null; echo $?"),
        (Sh, "echo x > nodir/f; echo $?"),
        (Sh, "false | true; echo $?; true | false; echo $?"),
        (Sh, "echo a b c | cat | cat | tr ' ' '\\n' | wc -l"),
        (Sh, "echo one 1>f; echo two 2>>f; cat f"),
        (Sh, "cat <&- 2>/dev/null; echo done"),
        (Sh, "echo hi >&2; echo $?"),
        (Sh, "exec 2>/dev/null; echo x >&2; echo y"),
        (Sh, "exec > f; echo hidden; exec cat"),
        (Sh, "f=$(echo name); echo v > \"$f\"; cat name"),
        (Sh, "x='a b'; echo v > \"$x\"; cat 'a b'"),
        (Sh, "echo 123 > f; read v < f; echo $v"),
        // A file that is emptied by the same command reads as empty.
        (Sh, "echo a > f; cat < f > f; echo \"[$(cat f)]\""),
        (Sh, "echo b > f; { cat; } < f > f; echo \"[$(cat f)]\""),
        (Sh, "echo c > f; read x < f > f; echo \"[$x]\""),
        (Sh, "echo d > f; cat > f < f; echo \"[$(cat f)]\""),
        (
            Sh,
            "printf '3\\n1\\n2\\n' > f; sort f; sort -r f | head -n 1; sort f > f2; tail -n 1 f2",
        ),
        (
            Sh,
            "yes_no() { [ \"$1\" = y ]; }; yes_no y && echo Y; yes_no n || echo N",
        ),
    ])
    .await;
}

#[tokio::test]
async fn utilities() {
    compare(&[
        (Sh, "printf '%s\\n' a b c; printf '%d-%d\\n' 1 2 3"),
        (Sh, "printf '[%5s][%-5s]\\n' ab cd; printf '[%05d][%+d][%-4d]\\n' 42 5 7"),
        (Sh, "printf '%x %o %X %c%c %% \\n' 255 8 255 hello w"),
        (Sh, "printf '%b|' 'a\\tb' 'c\\nd'; echo"),
        (Sh, "printf 'no newline'; printf ' [%*d]\\n' 4 7"),
        (Sh, "printf '%.3s|%6.2s|\\n' abcdef xyz"),
        (Sh, "printf '%i %d %d\\n' 0x10 010 \"'A\""),
        (Sh, "printf 'x%s\\n'; printf '%d\\n'"),
        (Sh, "printf '\\101\\x41\\t|\\n'"),
        (Sh, "printf '%s\\n' \"a\\tb\" 'c\\nd'"),
        (Sh, "test -z ''; echo $?; test -n ''; echo $?; test x; echo $?; test ''; echo $?; test; echo $?"),
        (Sh, "[ a = a ]; echo $?; [ a != a ]; echo $?; [ 2 -gt 1 ]; echo $?; [ 1 -ge 2 ]; echo $?"),
        (Sh, ": > f; mkdir d; [ -e f ] && [ -f f ] && [ ! -s f ] && [ -d d ] && [ ! -f d ] && echo ok"),
        (Sh, "[ -r . -a -x . ]; echo $?; [ a = b -o c = c ]; echo $?; [ \\( a = a \\) ]; echo $?"),
        (Sh, "ln -s target l; [ -L l ] && [ -h l ] && [ ! -e l ] && echo dangling"),
        (Sh, "x=; [ -z $x ] && echo empty; [ \"$x\" = '' ] && echo eq"),
        (Sh, "[ ! ]; echo $?; [ ! '' ]; echo $?; [ -f ]; echo $?; [ = = = ]; echo $?; [ ! = x ]; echo $?"),
        (Sh, "[ 1 -eq a ] 2>/dev/null; echo $?; [ a b ] 2>/dev/null; echo $?; [ a = ] 2>/dev/null; echo $?"),
        (Sh, "seq 3; seq 2 4; seq 2 3 9; seq 3 -1 1; seq 0; echo $?"),
        (Sh, "expr 1 + 2; expr 5 '*' 3; expr 7 / 2; expr 7 % 2; expr 3 '>' 2; expr 3 = 4; echo $?"),
        (Sh, "expr abc : 'a\\(.\\)'; expr abc : '.*'; expr '' '|' x; expr 0 '&' 1; echo $?"),
        (Sh, "printf 'a\\nb\\nc\\n' | head -n 2; printf 'a\\nb\\nc\\n' | tail -n 2; seq 20 | head; seq 12 | tail"),
        (Sh, "seq 5 | head -2; seq 5 | tail -2; seq 5 | tail -n +4; printf abcdef | head -c 3; echo"),
        (Sh, "printf 'b\\na\\nb\\n10\\n9\\n' | sort; printf '10\\n9\\n2\\n' | sort -n; printf 'b\\na\\nb\\n' | sort -u"),
        (Sh, "printf 'a\\na\\nb\\na\\n' | uniq; printf 'a\\na\\nb\\n' | uniq -c; printf 'a\\na\\nb\\n' | uniq -d; printf 'a\\na\\nb\\n' | uniq -u"),
        (Sh, "echo a:b:c | cut -d: -f2; echo a:b:c | cut -d: -f1,3; echo abcdef | cut -c2-4; echo a:b:c | cut -d: -f2-"),
        (Sh, "echo hello | tr -d l; echo aaabbb | tr -s ab; echo hello | tr a-y b-z; echo Ab | tr '[:upper:]' '[:lower:]'"),
        (Sh, "printf 'foo\\nbar\\nFoo\\n' > f; grep foo f; grep -i foo f; grep -v foo f; grep -c o f; grep -n bar f"),
        (Sh, "printf 'foo\\nbar\\n' > f; grep -q foo f; echo $?; grep zz f; echo $?; grep -E 'fo+|ba' f"),
        (Sh, "printf 'a.b\\naxb\\n' | grep -F a.b; printf 'ab\\na\\n' | grep -x a; printf 'aa b\\n' | grep -o a"),
        (Sh, "printf 'ab\\n' > f; printf 'cd\\n' > g; grep . f g; grep -h . f g; grep -l b f g"),
        (Sh, "echo abc | wc -c; printf 'a b\\nc\\n' | wc -w; printf 'x\\ny\\n' | wc -l"),
        (Sh, "printf 'hello\\n' | base64; echo aGVsbG8K | base64 -d"),
        (Sh, "mkdir -p a/b/c; : > a/b/c/f; cp -r a z; ls z/b/c; mv z/b/c/f z/g; ls z; rm -r a; [ -e a ] || echo gone"),
        (Sh, "echo 1 > f; cp f g; echo 2 >> g; cat f; cat g"),
        (Sh, "mkdir d; rmdir d; echo $?; rmdir d 2>/dev/null; echo $?"),
        (Sh, "rm none 2>/dev/null; echo $?; rm -f none; echo $?"),
        (Sh, "command -v cat >/dev/null && echo has; command echo via-command"),
        (Sh, "type nosuchthing >/dev/null 2>&1 || echo missing"),
        (Sh, "cd /; pwd; cd /tmp; pwd; cd - >/dev/null; pwd"),
        (Sh, "mkdir -p x/y; cd x/y; cd ..; [ -d y ] && echo up"),
        (Sh, "export A=1 B; A=2; sh -c 'echo $A'; unset A; sh -c 'echo \"[$A]\"'"),
        (Sh, "readonly_test=1; unset readonly_test; echo \"[$readonly_test]\""),
        (Sh, "sleep 0 & wait; echo waited $?"),
        (Sh, "false & wait $!; echo $?"),
        (Sh, "(exit 3) & wait %1; echo $?"),
        (Sh, "echo bg > f & wait; cat f"),
    ])
    .await;
}

#[tokio::test]
async fn links_and_stat() {
    compare(&[
        (Sh, "echo a > f; ln f g; echo b >> g; cat f; stat -c %h f; rm f; cat g; stat -c %h g"),
        (Sh, "echo a > f; ln f g; echo new > f; cat g"),
        (Sh, "echo a > f; ln f g; echo c > h; mv h f; cat g; cat f; stat -c %h g"),
        (Sh, "echo a > f; ln f g; chmod 600 g; stat -c %a f"),
        (Sh, "mkdir d; ln d e 2>/dev/null; echo $?; ln none e 2>/dev/null; echo $?"),
        (Sh, "echo a > f; ln f f 2>/dev/null; echo $?; : > g; ln f g 2>/dev/null; echo $?; ln -f f g; cat g; stat -c %h f"),
        (Sh, "echo a > f; mkdir d; ln f d; cat d/f; stat -c %h d/f"),
        (Sh, "echo a > f; ln f g; mv f g 2>/dev/null; echo $?; ls"),
        (Sh, "echo a > f; ln f g; cp f g 2>/dev/null; echo $?"),
        (Sh, "echo a > f; ln -s f s; echo b >> s; cat f; ln s t; stat -c '%F %h' t"),
        (Sh, "printf abc > f; stat -c '%s %n %a %A %F' f"),
        (Sh, ": > f; chmod 4755 f; stat -c '%a %A' f; chmod 1700 f; stat -c '%a %A' f"),
        (Sh, ": > f; mkdir d; stat -c %F f d; ln -s f s; stat -c %F s; stat -L -c %F s"),
        (Sh, "printf ab > f; stat --printf='%s:%n' f; echo; stat -c '%%|%h' f"),
        (Sh, "ln -s aaaa s; stat -c '%s %N' s"),
        (Sh, ": > f; stat -c '%10s|%-6n|%06s' f"),
        (Sh, "stat -c %s none 2>/dev/null; echo $?"),
    ])
    .await;
}

#[tokio::test]
async fn awk_programs() {
    compare(&[
        (Sh, "echo 'a b c' | awk '{print $1, $3, NF, $NF}'"),
        (Sh, "echo '  a   b  ' | awk '{print $1 \"-\" $2; print NF; print $0}'"),
        (Sh, "printf 'a:1\\nb:2\\n' | awk -F: '{s+=$2; print NR\":\"$1} END {print s, NR}'"),
        (Sh, "awk 'BEGIN{print 1+2, 7/2, 7%3, 2^10, -3, !0, 1==1, \"a\"<\"b\"}'"),
        (Sh, "awk 'BEGIN{x=\"3\"; y=4; print x+y, x y, x*y}'"),
        (Sh, "awk 'BEGIN{printf \"%5.2f|%-4s|%04d|%x|%c%c|%%\\n\", 3.14159, \"ab\", 42, 255, 65, \"hi\"}'"),
        (Sh, "awk 'BEGIN{print 0.1+0.2, 1/3, 100000000, 3.0, 1e6, 1e-7, 123456.7}'"),
        (Sh, "awk 'BEGIN{OFS=\",\"; ORS=\";\\n\"; print 1,2,3}'"),
        (Sh, "echo 'a b c' | awk '{$2=\"X\"; print; print $0, NF}'"),
        (Sh, "echo 'a b c' | awk 'BEGIN{OFS=\"-\"} {$1=$1; print}'"),
        (Sh, "echo 'a b c' | awk '{NF=2; print; print NF}'"),
        (Sh, "echo 'a b' | awk '{$5=\"e\"; print; print NF}'"),
        (Sh, "printf '1\\n2\\n3\\n4\\n' | awk 'NR==2,NR==3'"),
        (Sh, "printf 'x\\nstart\\ny\\nstop\\nz\\n' | awk '/start/,/stop/{print NR, $0}'"),
        (Sh, "printf 'foo\\nbar\\nbaz\\n' | awk '/^ba/ {print} $0 ~ /o+$/ {print \"o:\" $0} $1 !~ /a/'"),
        (Sh, "awk 'BEGIN{print length(\"hello\"), substr(\"hello\",2,3), substr(\"hello\",3), index(\"hello\",\"ll\")}'"),
        (Sh, "awk 'BEGIN{print substr(\"hello\",4,99), \"[\" substr(\"hi\",5) \"]\"}'"),
        (Sh, "awk 'BEGIN{n=split(\"a:b:c\",p,\":\"); print n, p[1], p[3]; n=split(\"  x  y \",q); print n, q[1] q[2]}'"),
        (Sh, "echo aaa | awk '{n=gsub(/a/,\"b\"); print n, $0}'; echo aaa | awk '{sub(/a+/,\"[&]\"); print}'"),
        (Sh, "awk 'BEGIN{s=\"x.y.z\"; gsub(\".\", \"-\", s); print s; t=\"a&b\"; sub(/&/, \"\\\\&\", t); print t}'"),
        (Sh, "awk 'BEGIN{if (match(\"foobar\", /o+/)) print RSTART, RLENGTH; match(\"abc\", /z/); print RSTART, RLENGTH}'"),
        (Sh, "awk 'BEGIN{s=sprintf(\"%s-%d\", \"a\", 5); print toupper(s), tolower(\"ABC\"), int(3.9), int(-3.9), sqrt(16)}'"),
        (Sh, "printf 'a\\nb\\na\\n' | awk '{c[$1]++} END {for (k in c) print k, c[k]}' | sort"),
        (Sh, "awk 'BEGIN{a[1]=1; a[2]=2; delete a[1]; print (1 in a), (2 in a); for (k in a) n++; print n}'"),
        (Sh, "awk 'BEGIN{i=0; do { i++ } while (i<3); print i; while (i>0) i--; print i; for(j=0;j<3;j++){ if(j==1) continue; print j}}'"),
        (Sh, "awk -v n=5 -v s=hi 'BEGIN{print n*2, s}'"),
        (Sh, "printf '1\\n2\\n3\\n' | awk '$1==2{next} {print}'"),
        (Sh, "printf '1\\n2\\n3\\n' | awk '{print; exit 3} END {print \"end\"}'; echo $?"),
        (Sh, "awk 'BEGIN{exit 2}'; echo $?"),
        (Sh, "echo '10 9' | awk '{print ($1>$2), ($1 \"\" > $2 \"\")}'"),
        (Sh, "echo 'abc abd' | awk '{print ($1<$2), ($1==\"abc\")}'"),
        (Sh, "awk 'BEGIN{print (x==\"\"), (x==0), length(x), x+0, \"[\" x \"]\"}'"),
        (Sh, "awk 'BEGIN{print (2>1 ? \"y\" : \"n\"); a=b=3; print a, b; a+=2; a*=3; a-=1; a/=2; a%=4; a^=3; print a}'"),
        (Sh, "awk 'BEGIN{i=5; print i++, ++i, i--, --i}'"),
        (Sh, "printf 'a b\\n' > f; awk '{print FILENAME, FNR, $2}' f f"),
        (Sh, "printf 'p1\\n\\np2a\\np2b\\n' | awk 'BEGIN{RS=\"\"} {print NR\": \"NF}'"),
        (Sh, "echo a1b2c | awk -F'[0-9]' '{print $1 $2 $3, NF}'"),
        (Sh, "echo 'a.b.c' | awk -F. '{print $2, NF}'; echo 'a|b' | awk -F'|' '{print $2}'"),
        (Sh, "printf 'a\\tb c\\n' | awk -F'\\t' '{print $2}'"),
        (Sh, "awk 'BEGIN{x[\"a\",\"b\"]=1; for(k in x){split(k,p,SUBSEP); print p[1] p[2]}; print ((\"a\",\"b\") in x)}'"),
        (Sh, "awk 'BEGIN{printf \"%d %d %s %s\\n\", \"3abc\", \"abc\", 3.5, 3}'"),
        (Sh, "awk 'BEGIN{print \"a\" 1 2, 1 \" \" -1, -2^2}'"),
        (Sh, "echo '3 4' | awk '{printf \"%.1f\\n\", sqrt($1*$1+$2*$2)}'"),
        (Sh, "seq 10 | awk '{s+=$1; if ($1>m) m=$1} END {printf \"%d %d %.1f\\n\", s, m, s/NR}'"),
        (Sh, "awk 'BEGIN{print ENVIRON[\"HOME\"] != \"\"}'"),
    ])
    .await;
}

#[tokio::test]
async fn small_behaviours_droppers_meet() {
    compare(&[
        (Sh, "printf 'a\\0b' > z; x=$(cat z); echo ${#x}"),
        (Sh, "cd \"\"; echo $?"),
        (
            Sh,
            "printf '%d\\n' abc 2>/dev/null; echo $?; printf '%d %d\\n' 0x1f 010",
        ),
        (
            Sh,
            "printf '%.3e|%g|%G|%g\\n' 12345 0.0000123 100000000000000000000 3.5",
        ),
        (Sh, "unset PATH; ls / >/dev/null 2>&1; echo $?"),
        (Bash, "echo a |& cat; { echo o; echo e >&2; } |& sort"),
        (
            Bash,
            "x=q; echo ${x/#/p} ${x/%/s}; a=(x y); echo \"${a[@]/#/p}\" \"${a[@]/%/s}\"",
        ),
    ])
    .await;
}

#[tokio::test]
async fn awk_functions_and_getline() {
    compare(&[
        (Sh, "awk 'function sq(x) { return x * x } BEGIN { print sq(3), sq(sq(2)) }'"),
        (Sh, "awk 'function f(n) { return n < 2 ? n : f(n-1) + f(n-2) } BEGIN { print f(15) }'"),
        (Sh, "awk 'function fill(a, n,   i) { for (i = 1; i <= n; i++) a[i] = i; return n } BEGIN { fill(v, 3); for (i in v) s += v[i]; print s }'"),
        (Sh, "awk 'function f(x) { x = 9; return x } BEGIN { a = 1; print f(a), a, x \"|\" }'"),
        (Sh, "awk 'BEGIN { print twice(\"ab\") } function twice(s) { return s s }'"),
        (Sh, "echo 'b a' | awk 'function swap(   t) { t = $1; $1 = $2; $2 = t } { swap(); print }'"),
        (Sh, "awk 'function die() { print \"dying\"; exit 4 } BEGIN { die(); print \"no\" } END { print \"end\" }'; echo $?"),
        (Sh, "awk 'function outer(a) { inner(a) } function inner(b) { b[\"k\"] = 7 } BEGIN { outer(z); print z[\"k\"] }'"),
        (Sh, "printf 'a b\\nc d\\n' > f; awk 'BEGIN { while ((getline line < \"f\") > 0) n++; print n, line, NR }'"),
        (Sh, "printf 'a b\\nc d\\n' > f; awk 'BEGIN { getline < \"f\"; print $2, NF; close(\"f\"); getline x < \"f\"; print x }'"),
        (Sh, "awk 'BEGIN { r = (getline x < \"/nonexistent\"); print r }'"),
        (Sh, "printf '1\\n2\\n3\\n4\\n' | awk '{ getline y; print $1 \"+\" y, NR }'"),
        (Sh, "printf '1\\n2\\n3\\n' | awk '$1 == 1 { getline; print \"got \" $0 } END { print NR }'"),
        (Sh, "printf '1\\n2\\n' | awk 'BEGIN { getline first; print \"b\", first } { print }'"),
    ])
    .await;
}

#[tokio::test]
async fn bash_arrays_and_tests() {
    compare(&[
        (Bash, "a=(x y z); echo $a ${a[1]} ${a[2]} ${a[@]} ${#a[@]} ${#a[*]}"),
        (Bash, "a=(x 'y z' w); for i in \"${a[@]}\"; do echo \"[$i]\"; done; for i in ${a[*]}; do echo \"<$i>\"; done; echo \"${a[*]}\""),
        (Bash, "a=(); echo ${#a[@]}; a+=(1); a+=(2 3); echo ${a[@]} ${#a[@]}"),
        (Bash, "a[0]=p; a[2]=r; echo ${a[@]} ${!a[@]} ${#a[@]} [${a[1]}]"),
        (Bash, "a=(1 2 3); a[1]=two; a[5]=six; echo ${a[*]}; echo ${!a[*]}; unset 'a[0]'; echo ${a[@]}; unset a; echo ${#a[@]}"),
        (Bash, "a=(a b c d); echo ${a[@]:1:2}; echo ${a[-1]}; i=2; echo ${a[i]} ${a[i+1]} ${a[$i-1]}"),
        (Bash, "a=(abc def); echo ${#a[0]} ${#a[1]} ${a[0]#a} ${a[@]^^} ${a[@]/e/E}"),
        (Bash, "a=($(echo 1 2 3)); echo ${#a[@]} ${a[2]}; b=(\"${a[@]}\" 4); echo ${b[@]}"),
        (Bash, "s=scalar; echo ${s[0]} ${#s[@]}; s[1]=more; echo ${s[@]}"),
        (Bash, "declare -a a; a=(q r); echo ${a[1]}"),
        (Bash, "declare -A m; m[k]=v; m[two]=2; echo ${m[k]} ${m[two]} ${#m[@]}"),
        (Bash, "a=([2]=c [0]=a); echo ${a[@]} ${!a[@]}"),
        (Bash, "read -a r <<< 'u v w'; echo ${r[1]} ${#r[@]}"),
        (Bash, "a=(3 1 2); for i in \"${a[@]}\"; do echo $i; done | sort"),
        (Bash, "set -u; a=(1); echo ${a[0]}; echo ${a[3]}; echo no"),
        (Bash, "x=abc; [[ $x == abc ]] && echo eq; [[ $x == a* ]] && echo glob; [[ $x == \"a*\" ]] || echo lit; [[ $x != b* ]] && echo ne"),
        (Bash, "[[ -z '' && -n a ]] && echo ok; [[ -f none || -d . ]] && echo dir; [[ ! -e none ]] && echo noent"),
        (Bash, "[[ 2 -lt 10 ]] && echo num; [[ 2 < 10 ]] || echo str; [[ b > a ]] && echo gt"),
        (Bash, "v='a b'; [[ $v == 'a b' ]] && echo nosplit; u=; [[ $u == '' ]] && echo empty; [[ $u ]] || echo unset"),
        (Bash, "[[ abc123 =~ ^([a-z]+)([0-9]+)$ ]] && echo ${BASH_REMATCH[0]} ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"),
        (Bash, "re='a.c'; [[ xabcx =~ $re ]] && echo re; [[ xabcx =~ \"$re\" ]] || echo quoted"),
        (Bash, "[[ ( a == a || b == c ) && d == d ]]; echo $?; [[ a == b ]]; echo $?"),
        (Bash, "x=5; [[ $x -eq 2+3 ]] && echo arith; [[ -v x ]] && echo set; [[ -v nope ]] || echo not"),
        (Bash, "p='*'; [[ anything == $p ]] && echo pat; [[ anything == \"$p\" ]] || echo quoted"),
        (Bash, "if [[ -d . &&\n -d / ]]; then echo multi; fi"),
        (Bash, "cat <(echo sub) <(echo two)"),
        (Bash, "diff_ignored=1; while read l; do echo \"got $l\"; done < <(printf 'a\\nb\\n')"),
        (Bash, "wc -l < <(seq 4)"),
        (Bash, "n=0; while read l; do n=$((n+1)); done < <(seq 3); echo $n"),
        (Bash, "echo data > >(cat > out); wait $! 2>/dev/null; sleep 0.2; cat out"),
    ])
    .await;
}
