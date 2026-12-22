//! Where the real shells of the differential test run.
//!
//! The emulator is written for a Linux reference: dash as `/bin/sh`, bash 5 or later and GNU
//! utilities (awk: mawk or GNU awk, as Debian and Ubuntu ship). The host is used only when it
//! answers like that. Otherwise the same scripts run in one container of a pinned Debian
//! image, started for the whole test binary.
//!
//! The container has no network and no mounts. It runs one loop that reads scripts from its
//! standard input, so it ends, and Docker removes it, when the test binary does.
//!
//! Only the fixed scripts of the differential test may be given to [`Reference::run`].

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Debian 13: dash 0.5.12, bash 5.2, coreutils 9.7, grep 3.11, sed 4.9, mawk 1.3.4.
const IMAGE: &str = "debian:trixie-20261123-slim@sha256:\
                     8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0";

/// The longest answer taken from the container; every script writes far less.
const MAX_OUTPUT: usize = 1 << 20;

/// The loop inside the container. A request is a line `<shell> <length>` followed by the
/// script; the answer is a line `<status> <length>` followed by its standard output. Each
/// script runs as on the host: in a new empty directory that is also `HOME`, with that
/// environment and no other, no input, errors discarded, and 20 seconds to finish.
const SERVER: &str = r#"
export LC_ALL=C
umask 022
cd /tmp || exit 1
echo ready
n=0
while IFS=' ' read -r -t 600 shell length; do
    IFS= read -r -N "$length" script || exit 1
    n=$((n + 1))
    dir=/tmp/case-$n
    mkdir "$dir" && cd "$dir" || exit 1
    options=()
    [ "$shell" = bash ] && options=(--norc --noprofile)
    timeout -s KILL 20 env -i PATH=/usr/bin:/bin HOME="$dir" LC_ALL=C \
        "$shell" "${options[@]}" -c "$script" </dev/null 2>/dev/null | cat >/tmp/stdout
    status=${PIPESTATUS[0]}
    cd /tmp && rm -rf "$dir"
    printf '%s %s\n' "$status" "$(stat -c %s /tmp/stdout)"
    cat /tmp/stdout
done
"#;

/// What a real shell did.
pub struct Run {
    pub stdout: String,
    pub status: i32,
}

/// Where the real shells are.
pub enum Reference {
    /// The host's own.
    Host,
    /// Those of a container of [`IMAGE`].
    Container(Mutex<Container>),
    /// Nowhere: why.
    Missing(String),
}

impl Reference {
    /// The reference of this test binary, chosen at the first call.
    pub fn get() -> &'static Self {
        static CHOSEN: OnceLock<Reference> = OnceLock::new();
        CHOSEN.get_or_init(Self::choose)
    }

    fn choose() -> Self {
        let Some(why) = host_gap() else {
            eprintln!("reference: the host's dash, bash and utilities");
            return Self::Host;
        };
        match Container::start() {
            Ok(c) => {
                eprintln!("reference: {IMAGE}, because {why}");
                Self::Container(Mutex::new(c))
            }
            // Worded so that CI, whose runner is a reference, does not accept this skip
            // (.github/ci/allowed-skips.txt) if the runner ever stops being one.
            Err(e) => Self::Missing(format!("{why}, and {e}")),
        }
    }

    /// Runs `script` with `shell` (`/bin/sh` or `bash`) under umask 022, in an empty
    /// directory. `scratch` is where that directory goes on the host.
    pub fn run(&self, shell: &str, script: &str, scratch: &Path) -> Run {
        // The test runner's umask is not the emulated session's.
        let script = format!("umask 022\n{script}");
        match self {
            Self::Host => {
                let _ = std::fs::remove_dir_all(scratch);
                std::fs::create_dir_all(scratch).expect("scratch directory");
                on_host(shell, &script, scratch)
            }
            Self::Container(c) => c
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .run(shell, &script)
                .expect("the reference container"),
            Self::Missing(why) => unreachable!("no reference: {why}"),
        }
    }
}

/// A directory of its own for one group of cases (the groups run in parallel).
pub fn group_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "differential-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn on_host(shell: &str, script: &str, dir: &Path) -> Run {
    let mut c = Command::new(shell);
    if shell.ends_with("bash") {
        c.args(["--norc", "--noprofile"]);
    }
    c.arg("-c")
        .arg(script)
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
            // As a shell reports it, and as the container does.
            break s
                .code()
                .or_else(|| s.signal().map(|n| 128 + n))
                .unwrap_or(-1);
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            // SIGKILL, as `timeout -s KILL` reports it in the container.
            break 137;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    Run {
        stdout: String::from_utf8_lossy(&reader.join().expect("reader")).into_owned(),
        status,
    }
}

/// Why the host's shells and utilities are not the reference; `None` when they are. The host
/// is asked, with the `PATH` the scripts get: its name says nothing about what it has.
fn host_gap() -> Option<String> {
    let sh = std::fs::canonicalize("/bin/sh").ok();
    if sh.as_deref().and_then(Path::file_name) != Some("dash".as_ref()) {
        return Some("/bin/sh is not dash".to_owned());
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(dir).expect("temporary directory");
    let ask = |script: &str| on_host("/bin/sh", script, dir).stdout;

    let bash = ask("bash --norc --noprofile -c 'echo $BASH_VERSINFO' 2>/dev/null");
    if bash.trim().parse::<u32>().map_or(true, |major| major < 5) {
        return Some("bash is missing or older than 5".to_owned());
    }
    // `(GNU ` and not `GNU`: BSD grep calls itself "GNU compatible".
    for tool in ["cat", "env", "sort", "wc", "seq", "stat", "grep", "sed"] {
        if !ask(&format!("{tool} --version 2>/dev/null")).contains("(GNU ") {
            return Some(format!("{tool} is not the GNU one"));
        }
    }
    let awk = ask("awk -W version 2>&1");
    if !awk.contains("mawk") && !awk.contains("GNU Awk") {
        return Some("awk is neither mawk nor GNU awk".to_owned());
    }
    None
}

/// The running container, spoken to through the `docker` client attached to it.
pub struct Container {
    /// Never waited for: it lives until the test binary closes `stdin` by ending.
    _client: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Container {
    /// `Err` when this machine has no Docker or not the image, which is a reason to skip. With
    /// both there, a container that does not start is a failure, not a skip.
    fn start() -> Result<Self, String> {
        let succeeds = |args: &[&str]| {
            Command::new("docker")
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        if !succeeds(&["version", "--format", "{{.Server.Version}}"]) {
            return Err("Docker is not available".to_owned());
        }
        // Tests never pull: they must not need the internet.
        if !succeeds(&["image", "inspect", IMAGE]) {
            return Err(format!("Docker does not hold {IMAGE} (docker pull it)"));
        }
        let name = format!("rsh-clishell-differential-{}", std::process::id());
        let mut client = Command::new("docker")
            .args(["run", "--rm", "--interactive", "--pull=never"])
            .args(["--network=none", "--user=1000:1000", "--cap-drop=ALL"])
            .args(["--security-opt=no-new-privileges", "--memory=256m"])
            .args(["--pids-limit=256", "--name", &name, IMAGE])
            .args(["bash", "--norc", "--noprofile", "-c", SERVER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("docker run");
        let stdin = client.stdin.take().expect("stdin");
        let stdout = client.stdout.take().expect("stdout");
        let mut container = Self {
            _client: client,
            stdin,
            stdout: BufReader::new(stdout),
        };
        let mut line = String::new();
        let read = container.stdout.read_line(&mut line);
        assert!(
            read.is_ok() && line == "ready\n",
            "Docker holds {IMAGE}, but the container {name} did not start: {read:?} {line:?}"
        );
        Ok(container)
    }

    fn run(&mut self, shell: &str, script: &str) -> io::Result<Run> {
        write!(self.stdin, "{shell} {}\n{script}", script.len())?;
        self.stdin.flush()?;
        let mut head = String::new();
        self.stdout.read_line(&mut head)?;
        let answer = head
            .trim_end()
            .split_once(' ')
            .and_then(|(status, length)| {
                Some((status.parse::<i32>().ok()?, length.parse::<usize>().ok()?))
            });
        let Some((status, length)) = answer.filter(|(_, length)| *length <= MAX_OUTPUT) else {
            return Err(io::Error::other(format!("unexpected answer {head:?}")));
        };
        let mut stdout = vec![0; length];
        self.stdout.read_exact(&mut stdout)?;
        Ok(Run {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            status,
        })
    }
}
