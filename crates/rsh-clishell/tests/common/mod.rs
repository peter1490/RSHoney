//! Shared test helpers: fixture loading and scripted sessions.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TestEnv,
};
use rsh_clishell::cli::{CliDialect, CliPersona, CompiledCli};
use rsh_clishell::event::{CollectingObserver, ShellEvent, TermSize};
use rsh_clishell::hooks::StaticHoneytokens;
use rsh_clishell::shell::{CompiledShell, FsSpec, MemFs, ShellDialect, ShellPersona};
use rsh_clishell::{Hooks, Limits, SessionOptions, SessionParams, SessionSummary, ShellSession};

/// 2026-02-01T00:00:00Z.
pub const NOW: u64 = 1_769_904_000;

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn netos() -> Arc<CompiledCli> {
    let d = CliDialect::from_yaml(&fixture("illustrative-netos.yaml")).expect("parse netos");
    d.compile(Limits::default().template_fuel)
        .expect("compile netos")
}

pub fn netos_persona() -> CliPersona {
    serde_json::from_str(&fixture("illustrative-netos-persona.json")).expect("persona")
}

pub fn busybox() -> Arc<CompiledShell> {
    let d = ShellDialect::from_yaml(&fixture("illustrative-busybox.yaml")).expect("parse busybox");
    d.compile(Limits::default().template_fuel)
        .expect("compile busybox")
}

pub fn fs() -> MemFs {
    let spec: FsSpec = serde_yaml_ng::from_str(&fixture("illustrative-fs.yaml")).expect("fs spec");
    MemFs::from_spec(&spec, 64 << 20, 100_000).expect("fs")
}

pub fn shell_persona(login: &str) -> ShellPersona {
    ShellPersona {
        facts: serde_json::json!({
            "hostname": "cam-0042",
            "machine": "armv7l",
            "kernel": "3.10.14-illustrative",
            "kernel_build": "#1 PREEMPT Mon Jan 1 00:00:00 UTC 2024",
            "tz_offset": 0,
            "tz_name": "UTC",
            "elf_machine": 40,
            "boot_time": NOW - 86_400 * 3,
            "load": "0.08, 0.03, 0.01",
            "processes": [
                {"pid": 1, "user": "root", "vsz": 1234, "stat": "S", "cmd": "init"},
                {"pid": 412, "user": "root", "vsz": 2048, "stat": "S", "cmd": "/usr/sbin/httpd -p 80"}
            ],
            "sockets": [
                {"proto": "tcp", "local": "0.0.0.0:80", "remote": "0.0.0.0:*", "state": "LISTEN"}
            ]
        }),
        login: login.to_owned(),
        cwd: None,
        umask: 0o022,
        pid: Some(1234),
    }
}

/// Accepts one password for every service.
#[derive(Debug)]
pub struct OnePassword(pub String);

impl AuthPolicy for OnePassword {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = matches!(&credential.secret, CapturedSecret::Plaintext { password } if *password == self.0);
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "enable".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(
        &self,
        _service: &str,
        _username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        Some(self.0.clone())
    }
}

pub fn honeytokens() -> Arc<StaticHoneytokens> {
    let mut m = BTreeMap::new();
    m.insert(
        "netos.enable_secret".to_owned(),
        "$1$HNY1$enableTOKENvalue000001".to_owned(),
    );
    m.insert(
        "netos.user.admin".to_owned(),
        "$1$HNY2$adminTOKENvalue0000002".to_owned(),
    );
    Arc::new(StaticHoneytokens(m))
}

pub fn hooks() -> (Hooks, Arc<CollectingObserver>) {
    let (mut h, obs) = Hooks::collecting();
    h.honeytokens = honeytokens();
    h.auth = Arc::new(OnePassword("s3cret".into()));
    (h, obs)
}

pub fn params(hooks: Hooks) -> SessionParams {
    SessionParams {
        conn: ConnInfo::for_test(),
        env: Arc::new(TestEnv::new(NOW, 7)),
        hooks,
        limits: Limits::default(),
    }
}

pub fn pty() -> SessionOptions {
    SessionOptions {
        pty: Some(TermSize { cols: 80, rows: 24 }),
        skip_delays: true,
        window: None,
    }
}

pub fn line_mode() -> SessionOptions {
    SessionOptions {
        pty: None,
        skip_delays: true,
        window: None,
    }
}

pub fn cli_session(hooks: Hooks, opts: SessionOptions) -> ShellSession {
    ShellSession::cli(netos(), netos_persona(), "admin", params(hooks), opts)
}

pub fn shell_session(hooks: Hooks, opts: SessionOptions, login: &str) -> ShellSession {
    ShellSession::shell(
        busybox(),
        shell_persona(login),
        Box::new(fs()),
        params(hooks),
        opts,
    )
    .expect("shell session")
}

/// Plays `input` through a session and returns everything written.
pub async fn drive(s: &mut ShellSession, input: &[u8]) -> (Vec<u8>, SessionSummary) {
    let mut out: Vec<u8> = Vec::new();
    let summary = s.run(input, &mut out).await;
    (out, summary)
}

pub fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub fn events_of(obs: &CollectingObserver) -> Vec<ShellEvent> {
    obs.events()
}

/// The busybox fixture with every grammar switch on.
pub fn bash_like() -> Arc<CompiledShell> {
    let mut d = ShellDialect::from_yaml(&fixture("illustrative-busybox.yaml")).expect("parse");
    let g = &mut d.grammar;
    g.posix = true;
    g.ansi_c_quotes = true;
    g.background_jobs = true;
    g.bash_parameter_ops = true;
    g.brace_expansion = true;
    g.here_strings = true;
    g.arith_command = true;
    g.function_keyword = true;
    g.case_fallthrough = true;
    g.double_bracket = true;
    g.arrays = true;
    g.process_substitution = true;
    g.amp_redirect = true;
    g.select = true;
    // bash's `echo` wants the leading 0.
    d.echo.octal_without_zero = false;
    // bash goes on after a read-only variable refused a change, with status 1.
    d.options.insert("readonly_exits".into(), false.into());
    d.statuses.insert("readonly_variable".into(), 1);
    d.compile(Limits::default().template_fuel).expect("compile")
}
