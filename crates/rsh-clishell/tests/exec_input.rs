//! `exec` with standard input. What each case shows was observed on OpenSSH 10.0p1 (Debian
//! 13.4, `sh` is dash, the login shell bash) with `ssh host <command>`: what the commands
//! read and what is left for the script. The texts are the illustrative busybox dialect's.

mod common;

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use common::*;
use rsh_clishell::shell::{CompiledShell, ShellDialect};
use rsh_clishell::{ExecResult, Limits, SessionOptions, ShellSession};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Client bytes that arrive one block per read, as SSH data packets do.
struct Blocks(VecDeque<Vec<u8>>);

impl AsyncRead for Blocks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(mut block) = self.0.pop_front() {
            let n = block.len().min(buf.remaining());
            buf.put_slice(&block[..n]);
            if n < block.len() {
                self.0.push_front(block.split_off(n));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// A client that never stops sending `block`.
struct Endless {
    block: &'static [u8],
    sent: usize,
}

impl AsyncRead for Endless {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while buf.remaining() >= self.block.len() {
            buf.put_slice(self.block);
            self.sent += self.block.len();
        }
        Poll::Ready(Ok(()))
    }
}

/// A client that reads no output: every write fails.
struct Closed;

impl AsyncWrite for Closed {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The busybox dialect with a `bash` that reads its script a line at a time.
fn dialect() -> Arc<CompiledShell> {
    let text = fixture("illustrative-busybox.yaml")
        .replacen(
            "  ash: {kind: builtin, impl: sh}\n",
            "  ash: {kind: builtin, impl: sh}\n  bash: {kind: builtin, impl: sh}\n",
            1,
        )
        .replacen("options:\n", "options:\n  bash.script_input: line\n", 1);
    ShellDialect::from_yaml(&text)
        .expect("parse")
        .compile(Limits::default().template_fuel)
        .expect("compile")
}

fn session_with(options: SessionOptions, limits: Limits) -> ShellSession {
    let (h, _) = hooks();
    let mut p = params(h);
    p.limits = limits;
    ShellSession::shell(dialect(), shell_persona("root"), Box::new(fs()), p, options)
        .expect("session")
}

fn session() -> ShellSession {
    let options = SessionOptions {
        pty: None,
        skip_delays: true,
        window: None,
    };
    session_with(options, Limits::default())
}

fn blocks(parts: &[&[u8]]) -> Blocks {
    Blocks(parts.iter().map(|p| p.to_vec()).collect())
}

struct Ran {
    result: ExecResult,
    /// What reached the two streams.
    out: Vec<u8>,
    err: Vec<u8>,
    /// Client bytes no command took.
    left: Vec<u8>,
}

impl Ran {
    fn out(&self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
    fn err(&self) -> String {
        String::from_utf8_lossy(&self.err).into_owned()
    }
}

async fn run_in(s: &mut ShellSession, command: &str, parts: &[&[u8]]) -> Ran {
    let mut input = blocks(parts);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = s
        .exec_with_input(command.as_bytes(), &mut input, &mut out, &mut err)
        .await;
    Ran {
        result,
        out,
        err,
        left: input.0.into_iter().flatten().collect(),
    }
}

async fn run(command: &str, parts: &[&[u8]]) -> Ran {
    run_in(&mut session(), command, parts).await
}

fn file(s: ShellSession, path: &str) -> Option<Vec<u8>> {
    let fs = s.into_fs().expect("a shell");
    let p = rsh_clishell::shell::VPath::resolve(&rsh_clishell::shell::VPath::root(), path, 64, 255)
        .expect("path");
    fs.read(&p, 1 << 20).ok()
}

fn file_of_any_size(s: ShellSession, path: &str) -> Option<Vec<u8>> {
    let fs = s.into_fs().expect("a shell");
    let p = rsh_clishell::shell::VPath::resolve(&rsh_clishell::shell::VPath::root(), path, 64, 255)
        .expect("path");
    fs.read(&p, 1 << 26).ok()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn cat_writes_what_it_reads() {
    let r = run("cat", &[b"rsh-stdin\n", b"a\0b\r\n"]).await;
    assert_eq!(r.out, b"rsh-stdin\na\0b\r\n");
    assert_eq!(r.result.exit_status, 0);
    assert!(r.left.is_empty());
    // Then whatever follows.
    let r = run("cat; echo z", &[b"a\n"]).await;
    assert_eq!(r.out(), "a\nz\n");
}

#[tokio::test]
async fn cat_echoes_before_the_input_ends() {
    let mut s = session();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let (server_out, mut client_out) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(async move {
        let mut err = Vec::new();
        s.exec_with_input(b"cat", server, server_out, &mut err)
            .await
    });
    let mut got = [0u8; 6];
    client.write_all(b"first\n").await.expect("write");
    client_out.read_exact(&mut got).await.expect("echo");
    assert_eq!(&got, b"first\n");
    client.shutdown().await.expect("eof");
    assert_eq!(task.await.expect("join").exit_status, 0);
}

/// A client that counts the writes it gets.
#[derive(Default)]
struct Counted {
    data: Vec<u8>,
    writes: usize,
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.data.extend_from_slice(buf);
        self.writes += 1;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What arrives in one piece is written in one piece, not byte by byte.
#[tokio::test]
async fn cat_writes_the_blocks_it_reads() {
    let line: Vec<u8> = b"0123456789abcdef\n".repeat(1000);
    let mut s = session();
    let mut input = blocks(&[&line, b"tail\n"]);
    let (mut out, mut err) = (Counted::default(), Vec::new());
    let r = s
        .exec_with_input(b"cat", &mut input, &mut out, &mut err)
        .await;
    assert_eq!(r.exit_status, 0);
    assert_eq!(out.data.len(), line.len() + 5);
    assert!(out.data.ends_with(b"tail\n"));
    assert!(out.writes <= 2, "{} writes", out.writes);
}

/// Many short lines in one block cost what they hold, not the block for each of them.
#[tokio::test]
async fn short_lines_in_one_block_are_each_read_once() {
    let mut script = b"while read x; do n=$((n+1)); done; echo $n\n".to_vec();
    script.extend_from_slice(&b"a\n".repeat(2000));
    let mut s = session_with(
        SessionOptions::default(),
        Limits {
            max_session_memory: 1 << 20,
            ..Limits::default()
        },
    );
    let r = run_in(&mut s, "bash", &[&script]).await;
    assert_eq!(r.out(), "2000\n", "{}", r.err());
}

#[tokio::test]
async fn cat_to_a_file_keeps_the_bytes() {
    let mut s = session();
    let data: &[u8] = b"a\0b\r\nc";
    let r = run_in(&mut s, "cat > /tmp/b", &[data]).await;
    assert_eq!(r.result.exit_status, 0);
    assert!(r.out.is_empty());
    assert_eq!(file(s, "/tmp/b").as_deref(), Some(data));
}

#[tokio::test]
async fn a_script_in_one_block_leaves_read_nothing() {
    let script: &[u8] = b"echo one\nread x\necho got $x\nnext\necho end\n";
    let r = run("sh", &[script]).await;
    assert_eq!(r.out(), "one\ngot\nend\n", "{}", r.err());
    assert!(r.err().contains("next: not found"), "{}", r.err());
    assert_eq!(r.result.exit_status, 0);
}

#[tokio::test]
async fn a_script_arriving_line_by_line_is_read_by_its_commands() {
    let lines: &[&[u8]] = &[b"echo one\n", b"read x\n", b"next\n", b"echo got $x\n"];
    let r = run("sh", lines).await;
    assert_eq!(r.out(), "one\ngot next\n", "{}", r.err());
    assert!(r.err().is_empty());
}

#[tokio::test]
async fn bash_reads_its_script_line_by_line() {
    let script: &[u8] = b"echo one\nread x\nnext\necho got $x\nfoo_nosuch\necho end\n";
    let r = run("bash -s", &[script]).await;
    assert_eq!(r.out(), "one\ngot next\nend\n", "{}", r.err());
    assert!(r.err().contains("foo_nosuch: not found"));
}

#[tokio::test]
async fn cat_in_a_script_takes_what_follows_it() {
    // dash had read the whole block: `cat` gets nothing, and the lines are commands.
    let script: &[u8] = b"cat > /tmp/x\nl1\nl2\n";
    let mut s = session();
    let r = run_in(&mut s, "sh", &[script]).await;
    assert!(r.err().contains("l1: not found") && r.err().contains("l2: not found"));
    assert_eq!(file(s, "/tmp/x").as_deref(), Some(&b""[..]));
    // bash had read one line: `cat` gets the rest.
    let mut s = session();
    let r = run_in(&mut s, "bash", &[script]).await;
    assert!(r.err.is_empty(), "{}", r.err());
    assert_eq!(file(s, "/tmp/x").as_deref(), Some(&b"l1\nl2\n"[..]));
}

#[tokio::test]
async fn scripts_end_as_dash_ends_them() {
    let r = run("sh -s -- a b", &[b"echo $2 $1 $#\n"]).await;
    assert_eq!(r.out(), "b a 2\n");
    let r = run("sh", &[b"echo a\nexit 7\necho no\n"]).await;
    assert_eq!((r.out().as_str(), r.result.exit_status), ("a\n", 7));
    // No final newline: the last line runs at the end of input.
    let r = run("sh", &[b"echo a\necho b"]).await;
    assert_eq!(r.out(), "a\nb\n");
    let r = run("sh", &[b"echo a\nif true; then )\necho no\n"]).await;
    assert_eq!(
        (r.out().as_str(), r.result.exit_status),
        ("a\n", 2),
        "{}",
        r.err()
    );
    assert!(r.err().contains("syntax error"));
    let r = run("sh", &[b"echo a\nif true; then\necho no\n"]).await;
    assert_eq!(
        (r.out().as_str(), r.result.exit_status),
        ("a\n", 2),
        "{}",
        r.err()
    );
    let r = run("sh", &[b"echo a\nnosuch\n"]).await;
    assert_eq!(r.result.exit_status, 127);
    let r = run("sh", &[]).await;
    assert_eq!((r.out.len(), r.result.exit_status), (0, 0));
    let r = run("sh -e", &[b"false\necho no\n"]).await;
    assert_eq!((r.out.len(), r.result.exit_status), (0, 1));
}

#[tokio::test]
async fn compound_commands_may_arrive_in_pieces() {
    let pieces: &[&[u8]] = &[
        b"echo start\nfor i in 1 2; do\n",
        b"  echo $i\ndo",
        b"ne\ncat <<EOF\nin the doc",
        b"ument\nEOF\necho end\n",
    ];
    let r = run("sh", pieces).await;
    assert_eq!(
        r.out(),
        "start\n1\n2\nin the document\nend\n",
        "{}",
        r.err()
    );
}

#[tokio::test]
async fn output_redirections_of_the_child_shell_hold_its_output() {
    let mut s = session();
    let r = run_in(&mut s, "sh > /tmp/o 2>&1", &[b"echo in\nnosuch\n"]).await;
    assert!(
        r.out.is_empty() && r.err.is_empty(),
        "{}{}",
        r.out(),
        r.err()
    );
    let o = file(s, "/tmp/o").expect("written");
    assert!(o.starts_with(b"in\n") && o.len() > 3);
    let r = run("sh | wc -l", &[b"echo 1\necho 2\n"]).await;
    assert_eq!(r.out().trim(), "2");
}

#[tokio::test]
async fn filters_read_what_they_need() {
    let r = run("read x; cat", &[b"a\nb\nc\n"]).await;
    assert_eq!(r.out(), "b\nc\n");
    // `head` takes the block that holds its lines, so `wc` finds nothing.
    let r = run("head -n 1; wc -c", &[b"1\n2\n3\n"]).await;
    let out = r.out();
    assert_eq!(out.split_whitespace().collect::<Vec<_>>(), ["1", "0"]);
    let r = run("head -c 3; cat", &[b"abcdef\n"]).await;
    assert_eq!(r.out(), "abcdef\n");
    let r = run("cat | wc -c", &[b"ab", b"cd"]).await;
    assert_eq!(r.out().trim(), "4");
    let r = run("cat | sh", &[b"echo piped\n"]).await;
    assert_eq!(r.out(), "piped\n");
    let r = run("sh -c cat", &[b"x\n"]).await;
    assert_eq!(r.out(), "x\n");
    let r = run("x=$(cat); echo \"[$x]\"", &[b"v\n"]).await;
    assert_eq!(r.out(), "[v]\n");
    // A last line without its newline ends the loop.
    let r = run("while read x; do echo got $x; done; echo done", &[b"a\nb"]).await;
    assert_eq!(r.out(), "got a\ndone\n");
}

#[tokio::test]
async fn what_no_command_reads_stays_in_the_input() {
    for command in ["true", "echo hi", "cat /etc/passwd", "sh -c 'echo c'"] {
        let r = run(command, &[b"for nobody\n"]).await;
        assert_eq!(r.left, b"for nobody\n", "{command}");
    }
    let r = run("sh", &[b"exit 0\n", b"never read\n"]).await;
    assert_eq!(r.left, b"never read\n");
}

#[tokio::test]
async fn input_without_end_is_not_read_without_end() {
    let limits = Limits {
        max_file_bytes: 256 * 1024,
        max_output_bytes: 64 * 1024,
        ..Limits::default()
    };
    for command in [
        "cat",
        "cat > /tmp/big",
        "cat >/dev/null",
        "wc -l",
        "while read x; do :; done",
        "head -n 999999999",
        "sh",
        "bash",
    ] {
        let options = SessionOptions {
            pty: None,
            skip_delays: true,
            window: None,
        };
        let mut s = session_with(options, limits.clone());
        let mut input = Endless {
            block: b"echo x\n",
            sent: 0,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ran = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            s.exec_with_input(command.as_bytes(), &mut input, &mut out, &mut err),
        )
        .await;
        assert!(ran.is_ok(), "{command} did not end");
        assert!(input.sent <= 128 << 20, "{command}: {} bytes", input.sent);
        assert!(out.len() <= 2 * limits.max_output_bytes, "{command}");
    }
}

#[tokio::test]
async fn a_file_over_the_limit_is_not_reported_written() {
    let limits = Limits {
        max_file_bytes: 4096,
        ..Limits::default()
    };
    let options = SessionOptions {
        pty: None,
        skip_delays: true,
        window: None,
    };
    let mut s = session_with(options, limits);
    let r = run_in(&mut s, "cat > /tmp/big", &[&[b'a'; 4000], &[b'b'; 4000]]).await;
    assert_ne!(r.result.exit_status, 0, "{}", r.err());
    assert!(!r.err.is_empty());
    assert!(r.err().contains("No space left on device"), "{}", r.err());
    // As on a full disk, what fitted is there.
    assert_eq!(file(s, "/tmp/big").map(|f| f.len()), Some(4096));
}

#[tokio::test]
async fn a_client_that_reads_nothing_stops_no_command() {
    let mut s = session();
    let mut input = blocks(&[b"echo a\n", b"echo kept > /tmp/k\n"]);
    let r = s.exec_with_input(b"sh", &mut input, Closed, Closed).await;
    assert_eq!(r.stdout, b"a\n");
    assert_eq!(file(s, "/tmp/k").as_deref(), Some(&b"kept\n"[..]));
}

#[tokio::test]
async fn a_terminal_echoes_and_ends_input_on_the_key() {
    let mut s = session_with(pty(), Limits::default());
    let r = run_in(&mut s, "cat; echo after", &[b"hello\r\x04"]).await;
    assert_eq!(r.out(), "hello\r\nhello\r\nafter\r\n");
    assert!(r.err.is_empty());
    // The stream closing is a hang-up: the file is written, nothing after it runs.
    let mut s = session_with(pty(), Limits::default());
    let r = run_in(&mut s, "cat > /tmp/pt; echo after > /tmp/no", &[b"typed\r"]).await;
    assert_eq!(r.out(), "typed\r\n");
    let fs = s.into_fs().expect("a shell");
    let root = rsh_clishell::shell::VPath::root();
    let at = |p: &str| rsh_clishell::shell::VPath::resolve(&root, p, 64, 255).expect("path");
    assert_eq!(
        fs.read(&at("/tmp/pt"), 64).ok().as_deref(),
        Some(&b"typed\n"[..])
    );
    assert!(fs.read(&at("/tmp/no"), 64).is_err());
}

#[tokio::test]
async fn a_shell_reached_by_another_name_reads_its_script_too() {
    for command in ["/bin/sh", "exec sh", "env sh", "nohup sh", "cd /tmp && sh"] {
        let r = run(command, &[b"echo reached\n"]).await;
        assert_eq!(r.out(), "reached\n", "{command}: {}", r.err());
        assert!(r.left.is_empty(), "{command}");
    }
}

/// What a client started goes on after it leaves (without a terminal the reference finishes
/// the command): from then nothing is slept and nothing is written.
#[tokio::test(start_paused = true)]
async fn work_goes_on_without_delays_once_the_client_has_left() {
    let options = || SessionOptions {
        pty: None,
        skip_delays: false,
        window: None,
    };
    let mut s = session_with(options(), Limits::default());
    let (gone, left) = tokio::sync::watch::channel(false);
    s.outlive(left);
    let start = tokio::time::Instant::now();
    let mut input = blocks(&[]);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let command = b"echo started; sleep 20; echo after; sleep 20; echo x > /tmp/late";
    let run = s.exec_with_input(command, &mut input, &mut out, &mut err);
    let leave = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        gone.send_replace(true);
    };
    let (r, ()) = tokio::join!(run, leave);
    assert_eq!(start.elapsed(), std::time::Duration::from_secs(1));
    assert_eq!(out, b"started\n", "nobody is there for the rest");
    assert_eq!(r.stdout, b"started\nafter\n", "which is still on record");
    assert_eq!(file(s, "/tmp/late").as_deref(), Some(&b"x\n"[..]));

    // A shell that reads its commands from the client, without a terminal, does the same
    // with what it had received.
    let mut s = session_with(options(), Limits::default());
    let (gone, left) = tokio::sync::watch::channel(false);
    s.outlive(left);
    gone.send_replace(true);
    drop(gone);
    let start = tokio::time::Instant::now();
    let mut out = Vec::new();
    s.run(blocks(&[b"sleep 20\necho x > /tmp/late\n"]), &mut out)
        .await;
    assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(file(s, "/tmp/late").as_deref(), Some(&b"x\n"[..]));
}

/// The bytes of `n` mebibytes, in blocks as SSH packets bring them.
fn mebibytes(n: usize) -> Blocks {
    Blocks(
        (0..n * 32)
            .map(|i| vec![b'a' + (i % 26) as u8; 32 * 1024])
            .collect(),
    )
}

/// What goes to a file, a pipe or a substitution is held up to the file limit, not cut at
/// the output limit of what goes to the client.
#[tokio::test]
async fn a_file_longer_than_the_output_limit_is_written_whole() {
    const SIZE: usize = 3 << 20;
    assert!(SIZE > Limits::default().max_output_bytes);
    for command in [
        "cat > /tmp/x",
        "cat | cat > /tmp/x",
        "(cat) > /tmp/x",
        "{ cat; } > /tmp/x",
        "sh -c 'cat > /tmp/x'",
        "tee /tmp/x > /dev/null",
    ] {
        let mut s = session();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let r = s
            .exec_with_input(command.as_bytes(), mebibytes(3), &mut out, &mut err)
            .await;
        assert_eq!(
            r.exit_status,
            0,
            "{command}: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(
            file_of_any_size(s, "/tmp/x").map(|f| f.len()),
            Some(SIZE),
            "{command}"
        );
    }
}

/// Past the file limit the write fails as on a full disk and what fits is in the file.
#[tokio::test]
async fn a_file_past_the_file_limit_fails_like_a_full_disk() {
    let limit = Limits::default().max_file_bytes;
    let more = (limit >> 20) + 2;
    for command in [
        "cat > /tmp/x",
        "cat | cat > /tmp/x",
        "(cat) > /tmp/x",
        "sh -c 'cat > /tmp/x'",
        "tee /tmp/x > /dev/null",
    ] {
        let mut s = session();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let r = s
            .exec_with_input(command.as_bytes(), mebibytes(more), &mut out, &mut err)
            .await;
        let err = String::from_utf8_lossy(&err).into_owned();
        assert_ne!(r.exit_status, 0, "{command}: {err}");
        assert!(err.contains("No space left on device"), "{command}: {err}");
        assert_eq!(
            file_of_any_size(s, "/tmp/x").map(|f| f.len()),
            Some(limit),
            "{command}"
        );
    }
}

/// A count or a checksum of the client's bytes is of all of them, whatever their number;
/// where that cannot be, the command ends as killed. A wrong result is never printed.
/// A word, a substitution or a line longer than a variable holds ends the command line: no
/// command runs on its first part.
#[tokio::test]
async fn what_does_not_fit_a_word_is_not_used_in_part() {
    let max = Limits::default().max_variable_bytes;
    let data = vec![b'a'; max + 1];
    let long = "b".repeat(max + 1);
    for command in [
        "echo \"$(cat)\" > /tmp/out".to_owned(),
        "x=$(cat); echo ${#x} > /tmp/out".to_owned(),
        "for w in $(cat); do echo $w > /tmp/out; done".to_owned(),
        "read x; echo $x > /tmp/out".to_owned(),
        format!("echo {long} > /tmp/out"),
    ] {
        let mut s = session();
        let r = run_in(&mut s, &command, &[&data]).await;
        let short = &command[..command.len().min(40)];
        assert_eq!(r.result.exit_status, 137, "{short}: {}", r.err());
        assert_eq!(file_of_any_size(s, "/tmp/out"), None, "{short}");
    }
    // What just fits is all there.
    let r = run("x=$(cat); echo ${#x}", &[&data[..max]]).await;
    assert_eq!(r.out().trim(), max.to_string(), "{}", r.err());
    let r = run("read x; echo ${#x}", &[&data[..max]]).await;
    assert_eq!(r.out().trim(), max.to_string(), "{}", r.err());
}

#[tokio::test]
async fn counts_and_checksums_are_of_everything_or_not_given() {
    let limit = Limits::default().max_file_bytes;
    let over = (limit >> 20) + 2;
    let mut s = session();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let r = s
        .exec_with_input(b"wc -c", mebibytes(over), &mut out, &mut err)
        .await;
    assert_eq!(r.exit_status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(
        String::from_utf8_lossy(&out).trim(),
        (over << 20).to_string()
    );

    let mut all = Vec::new();
    mebibytes(over).read_to_end(&mut all).await.expect("read");
    let mut s = session();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    s.exec_with_input(b"sha256sum", mebibytes(over), &mut out, &mut err)
        .await;
    let digest = sha256_hex(&all);
    assert!(
        String::from_utf8_lossy(&out).starts_with(&digest),
        "{}",
        String::from_utf8_lossy(&out)
    );

    // Through a pipe the count is right below the file limit, and not given above it.
    let mut s = session();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    s.exec_with_input(b"cat | wc -c", mebibytes(3), &mut out, &mut err)
        .await;
    assert_eq!(
        String::from_utf8_lossy(&out).trim(),
        (3usize << 20).to_string()
    );
    for command in ["cat | wc -c", "cat | md5sum", "grep -c a", "sort | wc -l"] {
        let mut s = session();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let r = s
            .exec_with_input(command.as_bytes(), mebibytes(over), &mut out, &mut err)
            .await;
        assert_eq!(
            r.exit_status,
            137,
            "{command}: {}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            out.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// A line ending in a backslash is one with the next, whatever block it ends (observed on
/// the reference for `sh` and `bash`, the client also waiting between the two).
#[tokio::test]
async fn a_continued_line_is_joined_however_the_script_arrives() {
    const SCRIPT: &[u8] = b"echo first\necho a \\\n  b\necho end\n";
    let whole: Vec<Vec<u8>> = vec![SCRIPT.to_vec()];
    let cut = SCRIPT.len() - 14;
    let split: Vec<Vec<u8>> = vec![SCRIPT[..cut].to_vec(), SCRIPT[cut..].to_vec()];
    let bytes: Vec<Vec<u8>> = SCRIPT.iter().map(|b| vec![*b]).collect();
    for shell in ["sh", "bash"] {
        for parts in [&whole, &split, &bytes] {
            let mut s = session();
            let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let r = run_in(&mut s, shell, &parts).await;
            assert_eq!(r.out(), "first\na b\nend\n", "{shell}: {parts:?}");
        }
        // Where no line follows, the command runs as it is at the end of the input.
        let mut s = session();
        let r = run_in(&mut s, shell, &[b"echo a \\\n"]).await;
        assert_eq!(r.out(), "a\n", "{shell}");
        // Quoted, the two characters are text.
        let mut s = session();
        let r = run_in(&mut s, shell, &[b"echo 'a\\\n", b"b'\n"]).await;
        assert_eq!(r.out(), "a\\\nb\n", "{shell}");
    }
}

/// A command longer than a block, or than the typed input a terminal holds, waits whole:
/// none of its data is ever run.
#[tokio::test]
async fn a_long_here_document_is_run_whole() {
    let line = "echo not-a-command >> /tmp/no; AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let body = line.repeat(120_000 / line.len());
    // Also longer than a variable may be: a here-document is data, bounded as a file.
    let longer = line.repeat(3 * Limits::default().max_variable_bytes / line.len());
    for (quoted, body) in [("'EOF'", &body), ("'EOF'", &longer), ("EOF", &longer)] {
        let script = format!("cat > /tmp/payload <<{quoted}\n{body}EOF\necho done\n");
        for shell in ["sh", "bash"] {
            let mut s = session();
            let parts: Vec<&[u8]> = script.as_bytes().chunks(32 * 1024).collect();
            let r = run_in(&mut s, shell, &parts).await;
            assert_eq!(r.out(), "done\n", "{shell}: {}", r.err());
            assert_eq!(r.result.exit_status, 0, "{shell}");
            assert_eq!(
                file_of_any_size(s, "/tmp/payload").map(|f| f.len()),
                Some(body.len()),
                "{shell}"
            );
        }
    }
    // Longer than what can be held: the shell is killed and runs none of it.
    let limits = Limits {
        max_file_bytes: 64 * 1024,
        ..Limits::default()
    };
    let script = format!("echo before\ncat > /tmp/payload <<'EOF'\n{body}EOF\necho done\n");
    for shell in ["sh", "bash"] {
        let options = SessionOptions {
            pty: None,
            skip_delays: true,
            window: None,
        };
        let mut s = session_with(options, limits.clone());
        let parts: Vec<&[u8]> = script.as_bytes().chunks(4096).collect();
        let r = run_in(&mut s, shell, &parts).await;
        assert_eq!(r.result.exit_status, 137, "{shell}: {}", r.err());
        assert_eq!(r.out(), "before\n", "{shell}");
        let fs = s.into_fs().expect("a shell");
        let root = rsh_clishell::shell::VPath::root();
        for name in ["/tmp/payload", "/tmp/no"] {
            let at = rsh_clishell::shell::VPath::resolve(&root, name, 64, 255).expect("path");
            assert!(fs.read(&at, 1 << 20).is_err(), "{shell}: {name}");
        }
    }
}

/// An allowance of `limit` bytes a command line, counting how often it was released.
#[derive(Debug)]
struct Allow {
    left: usize,
    limit: usize,
    released: Arc<std::sync::atomic::AtomicUsize>,
}

impl rsh_clishell::hooks::InputAllowance for Allow {
    fn hold(&mut self, more: usize) -> bool {
        let fits = more <= self.left;
        if fits {
            self.left -= more;
        }
        fits
    }
    fn release(&mut self) {
        self.left = self.limit;
        self.released
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What the caller allows bounds every place input is held: a file in the making, a script.
/// Tools that only measure it, and `cat` to the client, hold nothing.
#[tokio::test]
async fn input_held_is_accounted_to_the_caller() {
    const ALLOWED: usize = 4096;
    let script = b"echo a line of the script\n".repeat(400);
    for (command, sent, killed) in [
        ("cat > /tmp/x", vec![b'x'; 2000], false),
        ("cat > /tmp/x", vec![b'x'; 10_000], true),
        ("cat | cat > /tmp/x", vec![b'x'; 10_000], true),
        ("tee /tmp/x > /dev/null", vec![b'x'; 10_000], true),
        ("v=$(cat); echo ${#v}", vec![b'x'; 10_000], true),
        ("sh", script.clone(), true),
        ("wc -c", vec![b'x'; 10_000], false),
        ("cat", vec![b'x'; 10_000], false),
    ] {
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut s = session();
        s.allow_input(Box::new(Allow {
            left: ALLOWED,
            limit: ALLOWED,
            released: released.clone(),
        }));
        let parts: Vec<&[u8]> = sent.chunks(512).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let result = s
            .exec_with_input(command.as_bytes(), blocks(&parts), &mut out, &mut err)
            .await;
        assert_eq!(
            result.exit_status == 137,
            killed,
            "{command} of {}: {} {:?}",
            sent.len(),
            result.exit_status,
            String::from_utf8_lossy(&err)
        );
        assert!(released.load(std::sync::atomic::Ordering::Relaxed) > 0);
        if let Some(written) = file_of_any_size(s, "/tmp/x") {
            assert!(written.len() <= ALLOWED, "{command}: {}", written.len());
        }
        if command == "wc -c" {
            assert_eq!(String::from_utf8_lossy(&out).trim(), "10000");
        }
    }
}

/// `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` are the input, as on the reference.
#[tokio::test]
async fn standard_input_is_read_by_its_names() {
    for (command, sent, want) in [
        ("cat /dev/stdin", "abc\n", "abc\n"),
        ("cat /dev/fd/0 /proc/self/fd/0", "abc\n", "abc\n"),
        (
            "md5sum /dev/stdin",
            "abc\n",
            "0bee89b07a248e27c83fc3d5951213c1  /dev/stdin\n",
        ),
        (
            "sh /dev/stdin a b",
            "echo \"$0 $1 $2\"\n",
            "/dev/stdin a b\n",
        ),
        (". /dev/stdin; echo $X", "X=9\n", "9\n"),
        ("read x < /dev/stdin; echo $x", "line\nrest\n", "line\n"),
        ("cat < /dev/stdin", "abc\n", "abc\n"),
        ("echo x > /dev/stdin; echo $?", "abc\n", "0\n"),
        ("echo 'echo piped' | sh /dev/stdin", "", "piped\n"),
        ("cat /dev/stdin > /tmp/x; cat /tmp/x", "abc\n", "abc\n"),
        (
            "dd if=/dev/stdin of=/tmp/y 2>/dev/null; cat /tmp/y",
            "abc\n",
            "abc\n",
        ),
    ] {
        let r = run(command, &[sent.as_bytes()]).await;
        assert_eq!(r.out(), want, "{command}");
    }
    let r = run("wc -c /dev/stdin", &[b"abc\n"]).await;
    assert_eq!(
        r.out().split_whitespace().collect::<Vec<_>>(),
        ["4", "/dev/stdin"]
    );
}

/// What is read is charged to the line's memory budget, even by a tool that holds none of it:
/// an input without end is not read without end, and no count is given of a part.
#[tokio::test]
async fn an_endless_input_is_not_read_without_end() {
    let limits = Limits {
        max_line_memory: 1 << 20,
        ..Limits::default()
    };
    let mut s = session_with(
        SessionOptions {
            pty: None,
            skip_delays: true,
            window: None,
        },
        limits,
    );
    let mut endless = Endless {
        block: &[b'x'; 1024],
        sent: 0,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = s
        .exec_with_input(b"wc -c", &mut endless, &mut out, &mut err)
        .await;
    assert_eq!(result.exit_status, 137);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert!(endless.sent < 1 << 22, "{} bytes read", endless.sent);
}

/// The work of reading a script is charged, whether its lines are commands to run or one
/// that never ends.
#[tokio::test]
async fn a_script_without_end_spends_the_work_budget() {
    let limits = Limits {
        max_line_work: 100_000,
        ..Limits::default()
    };
    for block in [&[b'\n'; 1024], &[b'x'; 1024]] {
        let options = SessionOptions {
            pty: None,
            skip_delays: true,
            window: None,
        };
        let mut s = session_with(options, limits.clone());
        let mut endless = Endless { block, sent: 0 };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = s
            .exec_with_input(b"sh", &mut endless, &mut out, &mut err)
            .await;
        assert_eq!(result.exit_status, 137);
        assert!(endless.sent < 1 << 20, "{} bytes read", endless.sent);
    }
}

/// A job put in the background does not read the client's input (as on the reference).
#[tokio::test]
async fn a_background_job_leaves_the_input_alone() {
    let r = run("cat & wait; echo --; cat", &[b"abc\n"]).await;
    assert_eq!(r.out(), "--\nabc\n");
}

/// `exec` sleeps the delays of what it writes, unless told not to.
#[tokio::test(start_paused = true)]
async fn delays_are_slept_between_what_is_written() {
    let mut s = session_with(
        SessionOptions {
            pty: None,
            skip_delays: false,
            window: None,
        },
        Limits::default(),
    );
    let began = tokio::time::Instant::now();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    s.exec_with_input(b"echo a; sleep 3; echo b", blocks(&[]), &mut out, &mut err)
        .await;
    assert_eq!(out, b"a\nb\n");
    assert!(
        began.elapsed() >= std::time::Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
}

/// A client whose first write fails, and then takes the next ones.
struct FailsOnce {
    failed: bool,
    taken: Vec<u8>,
}

impl AsyncWrite for FailsOnce {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !std::mem::replace(&mut self.failed, true) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.taken.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// After a failed write nothing more is written: what came next would follow a gap.
#[tokio::test]
async fn nothing_is_written_after_a_failed_write() {
    let mut s = session();
    let mut output = FailsOnce {
        failed: false,
        taken: Vec::new(),
    };
    let mut err = Vec::new();
    s.exec_with_input(
        b"echo first; read x; echo second",
        blocks(&[b"line\n"]),
        &mut output,
        &mut err,
    )
    .await;
    assert!(output.failed);
    assert!(
        output.taken.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.taken)
    );
}
