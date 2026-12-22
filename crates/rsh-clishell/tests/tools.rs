//! The utilities droppers lean on: `dd`, `tee`, `xargs`, `sed`, the digests, `umask`,
//! `ulimit`, `alias`, `date`, `od` and `hexdump`. Expected outputs marked "as BusyBox" or
//! "as GNU" were taken from BusyBox 1.37.0 (alpine:3.22) and coreutils 9.7 / GNU sed
//! (debian:trixie-slim).

mod common;

use std::sync::Arc;

use common::*;
use rsh_clishell::engine::Stream;
use rsh_clishell::event::{CollectingObserver, ShellEvent};
use rsh_clishell::{Limits, ShellSession};

/// `\x7fELF\x02\x01\x01\0abcdefghij`, as `printf` writes it.
const ELFISH: &str = r"printf '\177ELF\002\001\001\000abcdefghij'";

fn sh(limits: Limits) -> (ShellSession, Arc<CollectingObserver>) {
    let (hooks, obs) = hooks();
    let mut p = params(hooks);
    p.limits = limits;
    let s = ShellSession::shell(
        busybox(),
        shell_persona("root"),
        Box::new(fs()),
        p,
        line_mode(),
    )
    .expect("shell session");
    (s, obs)
}

struct Sh(ShellSession, Arc<CollectingObserver>);

impl Sh {
    fn new() -> Self {
        let (s, o) = sh(Limits::default());
        Self(s, o)
    }

    /// Standard output, standard error and the status of one line.
    async fn run(&mut self, line: &str) -> (Vec<u8>, String, i32) {
        let r = self.0.exec(line.as_bytes()).await;
        let of = |stream: Stream| -> Vec<u8> {
            r.chunks
                .iter()
                .filter(|c| c.stream == stream)
                .flat_map(|c| c.bytes.clone())
                .collect()
        };
        (of(Stream::Stdout), show(&of(Stream::Stderr)), r.exit_status)
    }

    async fn out(&mut self, line: &str) -> String {
        show(&self.run(line).await.0)
    }

    fn anomalies(&self, kind: &str) -> usize {
        self.1
            .events()
            .iter()
            .filter(|e| matches!(e, ShellEvent::Anomaly { kind: k, .. } if k == kind))
            .count()
    }
}

/// The lines of `dd`'s report that do not depend on time.
fn records(stderr: &str) -> String {
    stderr
        .lines()
        .take_while(|l| !l.contains(" copied, "))
        .map(|l| format!("{l}\n"))
        .collect()
}

#[tokio::test]
async fn dd_copies_the_exact_bytes_and_says_what_busybox_says() {
    let mut s = Sh::new();
    s.run(&format!("{ELFISH} > /tmp/elf")).await;
    let (out, err, status) = s.run("dd if=/tmp/elf bs=8 count=1").await;
    assert_eq!(out, b"\x7fELF\x02\x01\x01\x00");
    assert_eq!(status, 0);
    assert_eq!(records(&err), "1+0 records in\n1+0 records out\n");
    assert!(err.contains("\n8 bytes (8B) copied, 0.00"), "{err}");
    assert!(err.ends_with("B/s\n"), "{err}");
    // A short block is a partial record.
    let (out, err, _) = s.run("dd bs=52 count=1 if=/tmp/elf").await;
    assert_eq!(out.len(), 18);
    assert_eq!(records(&err), "0+1 records in\n0+1 records out\n");
    // `conv=sync` pads it, as BusyBox does: "2+1 records in, 3+0 records out".
    s.run(r"printf 'hello\nworld\n' > /tmp/f").await;
    let (out, err, _) = s.run("dd if=/tmp/f bs=5 conv=sync").await;
    assert_eq!(out, b"hello\nworld\n\0\0\0");
    assert_eq!(records(&err), "2+1 records in\n3+0 records out\n");
    let (_, err, _) = s.run("dd if=/tmp/f of=/dev/null status=noxfer").await;
    assert_eq!(err, "0+1 records in\n0+1 records out\n");
    assert_eq!(s.run("dd if=/tmp/f status=none").await.1, "");
    // The program reading its own file: what bots do to learn the architecture.
    s.run("cp /tmp/elf /bin/dd; chmod 755 /bin/dd").await;
    let (out, _, _) = s.run("dd if=/proc/self/exe bs=6 count=1").await;
    assert_eq!(out, b"\x7fELF\x02\x01");
    // A file of the persona, through its links.
    let (out, _, status) = s.run("dd bs=52 count=1 if=/bin/ls").await;
    assert_eq!((out.len(), status), (52, 0));
    assert_eq!(out, s.run("head -c 52 /bin/busybox").await.0);
}

#[tokio::test]
async fn dd_places_blocks_and_refuses_what_busybox_refuses() {
    let mut s = Sh::new();
    s.run("printf abcdefgh > /tmp/f; cp /tmp/f /tmp/g").await;
    s.run("printf XY | dd of=/tmp/f bs=1 seek=2 conv=notrunc status=none")
        .await;
    assert_eq!(s.out("cat /tmp/f").await, "abXYefgh");
    s.run("printf XY | dd of=/tmp/g bs=1 seek=2 status=none")
        .await;
    assert_eq!(s.out("cat /tmp/g").await, "abXY");
    assert_eq!(
        s.out("dd if=/tmp/g bs=1 skip=1 count=2 status=none").await,
        "bX"
    );
    s.run("dd if=/dev/zero of=/tmp/z bs=1k count=4 status=none")
        .await;
    assert_eq!(s.out("wc -c < /tmp/z").await.trim(), "4096");
    assert_eq!(
        s.run("dd if=/dev/urandom bs=8 count=2 status=none")
            .await
            .0
            .len(),
        16
    );
    let (_, err, status) = s.run("dd if=/nonexistent of=/tmp/o").await;
    assert_eq!(
        err,
        "dd: can't open '/nonexistent': No such file or directory\n"
    );
    assert_eq!(status, 1);
    let (_, err, _) = s.run("dd bs=x").await;
    assert_eq!(err, "dd: invalid number 'x'\n");
    let (_, err, _) = s.run("dd if=/tmp/f conv=bogus").await;
    assert_eq!(err, "dd: invalid argument 'bogus' to 'conv'\n");
    assert!(s.run("dd foo=1").await.1.contains("Usage: dd"));
    // Endless input without a count, and a place past every file, end in a refusal.
    for line in [
        "dd if=/dev/zero of=/tmp/all status=none",
        "printf x | dd of=/tmp/far bs=1G seek=999999999 status=none",
        "dd if=/dev/zero of=/tmp/big bs=1000000000000 count=1000000000 status=none",
    ] {
        let (_, err, status) = s.run(line).await;
        assert_eq!(status, 1, "{line}");
        assert!(err.contains("No space left on device"), "{line}: {err}");
    }
}

#[tokio::test]
async fn tee_writes_every_file_and_passes_its_input_on() {
    let mut s = Sh::new();
    assert_eq!(s.out("echo x | tee /tmp/a /tmp/b").await, "x\n");
    assert_eq!(s.out("cat /tmp/a /tmp/b").await, "x\nx\n");
    s.run("echo y | tee -a /tmp/a > /dev/null").await;
    assert_eq!(s.out("cat /tmp/a").await, "x\ny\n");
    let (out, err, status) = s.run("echo z | tee /nonexistent/q").await;
    assert_eq!((show(&out).as_str(), status), ("z\n", 1));
    assert!(err.contains("/nonexistent/q"), "{err}");
    let written =
        s.1.events()
            .iter()
            .filter(|e| matches!(e, ShellEvent::FileWritten { path, .. } if path == "/tmp/a"))
            .count();
    assert_eq!(written, 2);
}

#[tokio::test]
async fn xargs_splits_its_input_as_busybox_does() {
    let mut s = Sh::new();
    let input = r#"printf 'a b\n c\n'"#;
    assert_eq!(s.out(&format!("{input} | xargs")).await, "a b c\n");
    assert_eq!(s.out(&format!("{input} | xargs -n1")).await, "a\nb\nc\n");
    assert_eq!(
        s.out(&format!("{input} | xargs -I{{}} echo '<{{}}>'"))
            .await,
        "<a b>\n<c>\n"
    );
    assert_eq!(s.out(r"printf 'a\0b c\0' | xargs -0 -n1").await, "a\nb c\n");
    assert_eq!(
        s.out(r#"printf '"a b" c\\ d' | xargs -n1"#).await,
        "a b\nc d\n"
    );
    assert_eq!(s.out("true | xargs; echo --").await, "\n--\n");
    assert_eq!(s.out("true | xargs -r; echo --").await, "--\n");
    let (_, err, status) = s.run("echo a | xargs nosuchcmd").await;
    assert_eq!(err, "xargs: nosuchcmd: No such file or directory\n");
    assert_eq!(status, 127);
    let (_, err, status) = s.run("echo \"a'\" | xargs").await;
    assert_eq!(err, "xargs: unmatched single quote\n");
    assert_eq!(status, 1);
    // What droppers do with it.
    s.run("cd /tmp; echo one two | xargs touch").await;
    assert_eq!(s.out("ls /tmp/one /tmp/two").await, "/tmp/one\n/tmp/two\n");
    s.run("echo /tmp/one /tmp/two | xargs rm -f").await;
    assert_eq!(s.run("ls /tmp/one").await.2, 1);
    assert_eq!(s.run("echo x | xargs false").await.2, 123);
    // Its own command cannot loop without end, and it pays for each run.
    assert_eq!(s.out("echo a | xargs xargs xargs echo").await, "a\n");
    let mut s = Sh::new();
    s.run("seq 1 100000 | xargs -n1 echo > /tmp/n").await;
    let lines = s.out("wc -l < /tmp/n").await;
    let lines: usize = lines.trim().parse().expect("a count");
    assert!(lines < 100_000, "{lines}");
}

#[tokio::test]
async fn sed_edits_as_the_real_ones_do() {
    let mut s = Sh::new();
    s.run(r"printf '1\n2\n3\n' > /tmp/n").await;
    for (script, expected) in [
        ("-n 2p", "2\n"),
        ("2d", "1\n3\n"),
        ("-n '2,$p'", "2\n3\n"),
        ("'/2/,/3/d'", "1\n"),
        ("-n '/[13]/p'", "1\n3\n"),
        ("'$!d'", "3\n"),
        (r"'s/\([0-9]\)/\1\1/;s/11/x/'", "x\n22\n33\n"),
        ("'s|2|two|;2q'", "1\ntwo\n"),
        (r"-E 's/([0-9]+)/<\1>/'", "<1>\n<2>\n<3>\n"),
        (r"'s/2/a\nb/'", "1\na\nb\n3\n"),
        ("'1i first'", "first\n1\n2\n3\n"),
        ("'1a after'", "1\nafter\n2\n3\n"),
        ("'2c changed'", "1\nchanged\n3\n"),
        ("'1,2c both'", "both\n3\n"),
        ("-e s/1/x/ -e s/3/z/", "x\n2\nz\n"),
        ("-n '='", "1\n2\n3\n"),
        ("'2!d'", "2\n"),
    ] {
        assert_eq!(
            s.out(&format!("sed {script} /tmp/n")).await,
            expected,
            "{script}"
        );
    }
    assert_eq!(s.out("echo abc | sed 's/B/x/i'").await, "axc\n");
    assert_eq!(s.out(r"echo 'a.b' | sed 's/\./\//'").await, "a/b\n");
    assert_eq!(s.out("echo aaa | sed s/a/b/2").await, "aba\n");
    assert_eq!(s.out(r"echo abc | sed 's/\(b\)/<\1&>/'").await, "a<bb>c\n");
    assert_eq!(s.out("echo abc | sed 's/x*/-/g'").await, "-a-b-c-\n");
    // A missing last newline stays missing.
    assert_eq!(s.out("printf abc | sed s/a/x/").await, "xbc");
    s.run(r"printf 'hello\nworld\n' > /tmp/f; sed -i.bak s/hello/bye/ /tmp/f")
        .await;
    assert_eq!(
        s.out("cat /tmp/f /tmp/f.bak").await,
        "bye\nworld\nhello\nworld\n"
    );
    // Errors as BusyBox words them.
    for (line, text) in [
        (
            "echo x | sed s/x/y/k",
            "sed: bad option in substitution expression\n",
        ),
        ("echo x | sed k", "sed: unsupported command k\n"),
        ("echo x | sed 's/x/y'", "sed: unmatched '/'\n"),
        (
            "sed -i s/a/b/ /nonexistent",
            "sed: /nonexistent: No such file or directory\n",
        ),
    ] {
        let (_, err, status) = s.run(line).await;
        assert_eq!((err.as_str(), status), (text, 1), "{line}");
    }
}

#[tokio::test]
async fn sed_commands_it_does_not_have_are_misses() {
    let mut s = Sh::new();
    let misses = |s: &Sh| {
        s.1.events()
            .iter()
            .filter(|e| matches!(e, ShellEvent::Miss { .. }))
            .count()
    };
    // One that no sed has is answered; one that a real one has is a miss.
    s.run("echo x | sed k").await;
    assert_eq!(misses(&s), 0);
    for (n, line) in ["sed y/x/z/", "sed 'N;P'", "sed 's/x/y/w /tmp/o'"]
        .iter()
        .enumerate()
    {
        s.run(&format!("echo x | {line}")).await;
        assert_eq!(misses(&s), n + 1, "{line}");
    }
}

#[tokio::test]
async fn sed_is_bounded_by_the_line() {
    let small = Limits {
        max_line_work: 2_000_000,
        max_line_memory: 4 << 20,
        ..Limits::default()
    };
    let (s, o) = sh(small);
    let mut s = Sh(s, o);
    s.run("x=aaaaaaaaaaaaaaaa; x=$x$x$x$x$x$x$x$x; x=$x$x$x$x$x$x$x$x; echo $x > /tmp/a")
        .await;
    // Each match grows the line many times over.
    s.run(r"sed 's/a/&&&&&&&&&&&&&&&&/g;s/a/&&&&&&&&&&&&&&&&/g;s/a/&&&&&&&&&&&&&&&&/g' /tmp/a")
        .await;
    assert_eq!(s.out("echo on").await, "on\n");
}

#[tokio::test]
async fn digests_are_of_the_virtual_files() {
    let mut s = Sh::new();
    s.run(r"printf 'bye\nworld\n' > /tmp/f").await;
    assert_eq!(
        s.out("cd /tmp; md5sum f").await,
        "156487e831362264d9a2c4b08a46cfd7  f\n"
    );
    assert_eq!(
        s.out("echo abc | sha1sum; echo abc | sha256sum -").await,
        "03cfd743661f07975fa2f1220c5194cbaff48451  -\n\
         edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb  -\n"
    );
    let (out, err, status) = s.run("md5sum /nonexistent /tmp/f").await;
    assert_eq!(
        err,
        "md5sum: can't open '/nonexistent': No such file or directory\n"
    );
    assert_eq!(status, 1);
    assert!(show(&out).starts_with("156487e8"));
    assert_eq!(
        s.run("md5sum /tmp").await.1,
        "md5sum: can't read '/tmp': Is a directory\n"
    );
}

#[tokio::test]
async fn umask_and_ulimit_are_kept_by_the_shell() {
    let mut s = Sh::new();
    assert_eq!(s.out("umask; umask -S").await, "0022\nu=rwx,g=rx,o=rx\n");
    s.run("umask 077").await;
    assert_eq!(
        s.out("umask; touch /tmp/p; stat -c %a /tmp/p").await,
        "0077\n600\n"
    );
    s.run("umask u=rwx,g=rx,o=").await;
    assert_eq!(s.out("umask").await, "0027\n");
    // A subshell's mask ends with it.
    assert_eq!(s.out("(umask 0); umask").await, "0027\n");
    let (_, err, status) = s.run("umask 999").await;
    assert_eq!(err, "-sh: umask: line 0: illegal mode: 999\n");
    assert_eq!(status, 2);
    assert_eq!(
        s.out("ulimit; ulimit -n; ulimit -c").await,
        "unlimited\n1024\n0\n"
    );
    s.run("ulimit -n 4096").await;
    assert_eq!(s.out("ulimit -n").await, "4096\n");
    assert!(
        s.out("ulimit -a")
            .await
            .contains("open files                      (-n) 4096\n")
    );
    let (_, err, status) = s.run("ulimit -n 100000000").await;
    assert_eq!(err, "-sh: error setting limit: Operation not permitted\n");
    assert_eq!(status, 1);
}

#[tokio::test]
async fn aliases_are_expanded_as_ash_expands_them() {
    let mut s = Sh::new();
    // Not on the line that made it: that line was read before it ran.
    let (_, err, _) = s.run("alias p='echo aliased'; p one").await;
    assert_eq!(err, "-sh: p: not found\n");
    assert_eq!(s.out("p one").await, "aliased one\n");
    for line in [r"\p two", "\"p\" three", "x=p; $x four", "command p five"] {
        assert!(s.run(line).await.1.contains("p: not found"), "{line}");
    }
    assert_eq!(s.out("type p").await, "p is an alias for echo aliased\n");
    assert_eq!(s.out("command -v p").await, "alias p='echo aliased'\n");
    assert_eq!(s.out("alias p").await, "p='echo aliased'\n");
    // A value ending in a blank lets the next word be one too.
    s.run("alias e='echo ' w=WORD").await;
    assert_eq!(s.out("e w").await, "WORD\n");
    // One that names itself is expanded once; operators work.
    s.run("alias ls='ls -d' two='echo a; echo b'").await;
    assert_eq!(s.out("ls /tmp").await, "/tmp\n");
    assert_eq!(s.out("two c").await, "a\nb c\n");
    // A child shell has none of them.
    s.run("echo 'p x' > /tmp/s").await;
    assert!(s.run("sh /tmp/s").await.1.contains("p: not found"));
    assert_eq!(s.out(". /tmp/s").await, "aliased x\n");
    s.run("unalias p").await;
    assert!(s.run("p").await.1.contains("not found"));
    assert_eq!(s.run("unalias nope").await.1, "unalias: nope not found\n");
    s.run("unalias -a").await;
    assert_eq!(s.out("alias").await, "");
    // A loop of two ends.
    s.run("alias a=b b=a").await;
    assert!(s.run("a").await.1.contains("not found"));
}

#[tokio::test]
async fn aliases_are_bounded() {
    let (s, obs) = sh(Limits {
        max_functions: 2,
        ..Limits::default()
    });
    let mut s = Sh(s, obs);
    assert_eq!(s.run("alias a=1 b=2 c=3").await.2, 1);
    assert_eq!(s.anomalies("alias_limit"), 1);
    assert_eq!(s.out("alias").await, "a='1'\nb='2'\n");
}

#[tokio::test]
async fn date_reads_the_clock_of_the_environment() {
    let mut s = Sh::new();
    let secs: i64 = s.out("date +%s").await.trim().parse().expect("seconds");
    assert!(secs > 0);
    let year = s.out("date -u +%Y").await;
    assert_eq!(year.trim().len(), 4, "{year}");
    let whole = s.out("date -u").await;
    assert!(whole.contains(" UTC "), "{whole}");
    assert!(whole.trim_end().ends_with(year.trim()), "{whole}");
    assert!(s.run("date --bogus").await.2 != 0);
}

#[tokio::test]
async fn od_and_hexdump_dump_as_the_real_ones() {
    let mut s = Sh::new();
    for (cmd, expected) in [
        (
            "hexdump -C",
            "00000000  7f 45 4c 46 02 01 01 00  61 62 63 64 65 66 67 68  |.ELF....abcdefgh|\n\
             00000010  69 6a                                             |ij|\n\
             00000012\n",
        ),
        (
            "od",
            "0000000 042577 043114 000402 000001 061141 062143 063145 064147\n\
             0000020 065151\n0000022\n",
        ),
        (
            "od -An -tx1",
            " 7f 45 4c 46 02 01 01 00 61 62 63 64 65 66 67 68\n 69 6a\n",
        ),
        (
            "od -c",
            "0000000 177   E   L   F 002 001 001  \\0   a   b   c   d   e   f   g   h\n\
             0000020   i   j\n0000022\n",
        ),
        (
            "od -t x1",
            "0000000 7f 45 4c 46 02 01 01 00 61 62 63 64 65 66 67 68\n\
             0000020 69 6a\n0000022\n",
        ),
        ("od -An -tx1 -N4 -j1", " 45 4c 46 02\n"),
        (
            "hexdump -n 2 -C",
            "00000000  7f 45                                             |.E|\n00000002\n",
        ),
    ] {
        assert_eq!(s.out(&format!("{ELFISH} | {cmd}")).await, expected, "{cmd}");
    }
    // Repeated lines fold into one `*`.
    s.run("x=aaaaaaaaaaaaaaaa; printf %s $x$x$x$x X > /tmp/r")
        .await;
    assert_eq!(
        s.out("hexdump -C /tmp/r").await,
        "00000000  61 61 61 61 61 61 61 61  61 61 61 61 61 61 61 61  |aaaaaaaaaaaaaaaa|\n\
         *\n\
         00000040  58                                                |X|\n\
         00000041\n"
    );
    assert_eq!(s.out("printf '' | hexdump -C").await, "");
}

mod hostile {
    use proptest::prelude::*;

    use super::Sh;

    /// Words these commands read, and bytes that are syntax to them.
    fn word() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z0-9/.,$!;{}|&^*+?()\\[\\]\\\\=_-]{0,12}",
            Just("s/a/b/g".to_owned()),
            Just("1,$".to_owned()),
            Just("-n".to_owned()),
            Just("-i".to_owned()),
            Just("-e".to_owned()),
            Just("-I".to_owned()),
            Just("-0".to_owned()),
            Just("-C".to_owned()),
            Just("-t".to_owned()),
            Just("x1".to_owned()),
            Just("bs=99999999999999999999".to_owned()),
            Just("bs=1kx1kx1kx1k".to_owned()),
            Just("count=18446744073709551615".to_owned()),
            Just("skip=18446744073709551615".to_owned()),
            Just("seek=18446744073709551615".to_owned()),
            Just("if=/tmp/d".to_owned()),
            Just("of=/tmp/e".to_owned()),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(192))]

        #[test]
        fn no_arguments_or_input_break_the_utilities(
            command in prop_oneof![
                Just("dd"), Just("tee"), Just("xargs"), Just("sed"), Just("md5sum"),
                Just("od"), Just("hexdump"), Just("umask"), Just("ulimit"), Just("alias"),
                Just("unalias"), Just("date"),
            ],
            words in proptest::collection::vec(word(), 0..6),
            input in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let mut s = Sh::new();
                let bytes: String = input.iter().map(|b| format!("\\{b:03o}")).collect();
                s.run(&format!("cd /tmp; printf '{bytes}' > d")).await;
                let quoted: Vec<String> = words.iter().map(|w| format!("'{w}'")).collect();
                s.run(&format!("cat d | {command} {}", quoted.join(" "))).await;
                let (out, _, _) = s.run("echo on").await;
                assert_eq!(out, b"on\n");
            });
        }
    }
}
