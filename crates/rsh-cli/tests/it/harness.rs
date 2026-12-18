//! Runs `rsh` in process (the library entry point with captured streams) or as a subprocess
//! (the built binary, with a cleared environment).

use std::io::Cursor;
use std::path::Path;
use std::process::{Command, Stdio};

use rsh_cli::output::sanitize::is_unsafe_char;
use rsh_cli::{Env, Io};

/// A canary API key: it must never appear in any output.
pub const KEY: &str = "rshk-CANARY-q8Zt3vW1xY5nB7mK2pL9";

/// Identifiers that match the contract's patterns.
pub const ALERT: &str = "alr_0aaaaaaaaaaaaaaaaaaaaaaaaa";
pub const DECOY: &str = "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa";
pub const DECOY2: &str = "dcy_0bbbbbbbbbbbbbbbbbbbbbbbbb";
pub const APPROVAL: &str = "apv_0aaaaaaaaaaaaaaaaaaaaaaaaa";

/// What a run produced.
#[derive(Debug)]
pub struct Outcome {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl Outcome {
    pub fn all(&self) -> String {
        format!("{}\n{}", self.out, self.err)
    }

    /// Asserts the exit code, printing the streams when it differs.
    #[track_caller]
    pub fn expect(&self, code: i32) -> &Self {
        assert_eq!(
            self.code, code,
            "exit code\n--- stdout\n{}\n--- stderr\n{}",
            self.out, self.err
        );
        self
    }

    /// Neither stream contains the canary key nor a recognisable part of it.
    #[track_caller]
    pub fn assert_no_key(&self) {
        let all = self.all();
        assert!(!all.contains(KEY), "key printed:\n{all}");
        assert!(
            !all.contains("CANARY-q8Zt3vW1"),
            "part of the key printed:\n{all}"
        );
    }

    /// No terminal control character other than a newline reaches either stream.
    #[track_caller]
    pub fn assert_terminal_safe(&self) {
        for (name, s) in [("stdout", &self.out), ("stderr", &self.err)] {
            if let Some(c) = s.chars().find(|c| *c != '\n' && is_unsafe_char(*c)) {
                panic!("{name} carries U+{:04X}:\n{s:?}", c as u32);
            }
        }
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}):\n{}", self.out))
    }
}

/// A run being prepared.
pub struct Rsh {
    args: Vec<String>,
    vars: Vec<(String, String)>,
    stdin: Vec<u8>,
}

/// A run against `url` with the canary key in `RSH_API_KEY`.
pub fn rsh(url: &str) -> Rsh {
    Rsh {
        args: Vec::new(),
        vars: vec![
            ("RSH_API_URL".into(), url.to_owned()),
            ("RSH_API_KEY".into(), KEY.to_owned()),
        ],
        stdin: Vec::new(),
    }
}

/// A run without any variable.
pub fn bare() -> Rsh {
    Rsh {
        args: Vec::new(),
        vars: Vec::new(),
        stdin: Vec::new(),
    }
}

impl Rsh {
    pub fn args<S: AsRef<str>>(mut self, a: impl IntoIterator<Item = S>) -> Self {
        self.args
            .extend(a.into_iter().map(|s| s.as_ref().to_owned()));
        self
    }

    pub fn path_arg(mut self, p: &Path) -> Self {
        self.args.push(p.display().to_string());
        self
    }

    pub fn var(mut self, k: &str, v: &str) -> Self {
        self.vars.retain(|(n, _)| n != k);
        self.vars.push((k.to_owned(), v.to_owned()));
        self
    }

    pub fn unset(mut self, k: &str) -> Self {
        self.vars.retain(|(n, _)| n != k);
        self
    }

    pub fn stdin(mut self, b: &[u8]) -> Self {
        self.stdin = b.to_vec();
        self
    }

    /// Runs the library entry point on a fresh runtime.
    pub fn run(self) -> Outcome {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let env = Env::with_vars(self.vars);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = Cursor::new(self.stdin);
        let mut argv = vec!["rsh".to_owned()];
        argv.extend(self.args);
        let code = rt.block_on(rsh_cli::run(
            argv,
            &env,
            Io {
                out: &mut out,
                err: &mut err,
                input: &mut input,
            },
        ));
        Outcome {
            code,
            out: String::from_utf8_lossy(&out).into_owned(),
            err: String::from_utf8_lossy(&err).into_owned(),
        }
    }

    /// Runs the built binary with only these variables (and `RSH_LOG`, when given).
    pub fn run_bin(self) -> Outcome {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsh"));
        cmd.args(&self.args)
            .env_clear()
            .envs(self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn rsh");
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&self.stdin);
        }
        let o = child.wait_with_output().expect("wait rsh");
        Outcome {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&o.stdout).into_owned(),
            err: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }
}

/// A file with mode 0600 (or `mode`) in a fresh directory.
pub fn file_with(
    dir: &tempfile::TempDir,
    name: &str,
    body: &[u8],
    mode: u32,
) -> std::path::PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, body).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = mode;
    p
}

/// A port with nothing listening (bound then released).
pub fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    port
}
