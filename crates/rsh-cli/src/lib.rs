//! `rsh`, the command line of RSHoney: a client of the REST API and nothing else (no store,
//! bus or node access). See `README.md` for the command reference, the fleet definition format
//! and the exit codes.
//!
//! The library exposes [`run`] so the binary and the tests drive the same code with their own
//! streams and environment.

#![forbid(unsafe_code)]

pub mod cli;
pub mod client;
pub mod commands;
pub mod contract;
pub mod credentials;
pub mod exit;
pub mod files;
pub mod filter;
pub mod fleet;
pub mod output;
pub mod problem;
mod terminal;

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use zeroize::Zeroizing;

use crate::cli::{Cli, Global};
use crate::client::{Client, ClientConfig};
use crate::contract::{Contract, Operation};
use crate::exit::{CliError, Exit};
use crate::output::Out;
use crate::output::sanitize::sanitize;

/// Environment variable with the base URL.
pub const ENV_URL: &str = "RSH_API_URL";
/// Environment variable with a PEM file of extra roots.
pub const ENV_CA_FILE: &str = "RSH_CA_FILE";
/// Environment variable with the proxy URL.
pub const ENV_PROXY: &str = "RSH_PROXY";
/// Environment variable with the hosts reached without the proxy.
pub const ENV_NO_PROXY: &str = "RSH_NO_PROXY";
/// Largest file or stdin input read (`--body`, definitions, entries).
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// What the process provides: `RSH_*` environment variables and whether a person is at a
/// terminal.
#[derive(Clone, Debug, Default)]
pub struct Env {
    vars: HashMap<String, String>,
    /// Standard input and standard error are terminals (confirmations can be asked).
    pub interactive: bool,
}

impl Env {
    /// The process environment (`RSH_*` variables only).
    pub fn from_process() -> Self {
        use std::io::IsTerminal;
        let vars = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .filter(|(k, _)| k.starts_with("RSH_"))
            .collect();
        Self {
            vars,
            interactive: std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        }
    }

    /// An environment with these variables, not interactive (tests).
    pub fn with_vars<K: Into<String>, V: Into<String>>(
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        Self {
            vars: vars
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            interactive: false,
        }
    }

    /// A variable.
    pub fn var(&self, k: &str) -> Option<String> {
        self.vars.get(k).cloned()
    }
}

/// The streams a run uses.
pub struct Io<'a> {
    /// Standard output.
    pub out: &'a mut dyn Write,
    /// Standard error.
    pub err: &'a mut dyn Write,
    /// Standard input (`--body -`, confirmations).
    pub input: &'a mut dyn BufRead,
}

/// State of one run, shared by the commands.
pub struct Ctx<'a> {
    /// The contract.
    pub contract: &'static Contract,
    /// The environment.
    pub env: &'a Env,
    /// Output streams.
    pub out: Out<'a>,
    /// Global options.
    pub global: Global,
    input: &'a mut dyn BufRead,
    client: Option<Arc<Client>>,
}

impl<'a> Ctx<'a> {
    /// The API client, built on first use (reads the credential, checks the URL).
    pub fn client(&mut self) -> Result<Arc<Client>, CliError> {
        if let Some(c) = &self.client {
            return Ok(c.clone());
        }
        let url = self
            .global
            .url
            .clone()
            .or_else(|| self.env.var(ENV_URL))
            .filter(|u| !u.is_empty())
            .ok_or_else(|| CliError::usage(format!("no API URL: pass --url or set {ENV_URL}")))?;
        // The URL is checked before the key is read, so a refused URL never touches it.
        client::check_base_url(&url).map_err(CliError::Usage)?;
        let env = self.env;
        let var = |k: &str| env.var(k);
        let proxy = match self
            .global
            .proxy
            .clone()
            .or_else(|| self.env.var(ENV_PROXY))
            .filter(|p| !p.trim().is_empty())
        {
            Some(p) => Some(client::ProxyConfig {
                url: client::check_proxy_url(&p).map_err(CliError::Usage)?,
                no_proxy: client::parse_no_proxy(&self.env.var(ENV_NO_PROXY).unwrap_or_default())
                    .map_err(CliError::Usage)?,
                credentials: credentials::load_proxy_credentials(&var)
                    .map_err(|e| CliError::Usage(e.to_string()))?,
            }),
            None => None,
        };
        let key = credentials::load(&var, self.global.api_key_file.as_deref())
            .map_err(|e| CliError::Usage(e.to_string()))?;
        let cfg = ClientConfig {
            base_url: url,
            timeout: Duration::from_secs(self.global.timeout),
            max_body_bytes: usize::try_from(
                self.global.max_response_mib.saturating_mul(1024 * 1024),
            )
            .unwrap_or(usize::MAX),
            ca_file: self.global.ca_file.clone().or_else(|| {
                self.env
                    .var(ENV_CA_FILE)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            }),
            proxy,
            ..ClientConfig::default()
        };
        let c = Arc::new(Client::new(cfg, key)?);
        self.client = Some(c.clone());
        Ok(c)
    }

    /// The operation `id` of the contract.
    pub fn op(&self, id: &str) -> Result<&'static Operation, CliError> {
        self.contract.require(id).map_err(CliError::Usage)
    }

    /// Asks for confirmation of `what` on a terminal; without one, requires `--yes`.
    pub fn confirm(&mut self, what: &str) -> Result<(), CliError> {
        if self.global.yes {
            return Ok(());
        }
        if !self.env.interactive {
            return Err(CliError::usage(format!(
                "refusing to {} without confirmation: not on a terminal; pass --yes",
                sanitize(what)
            )));
        }
        self.out.note(&format!("About to {what}."));
        self.out.note_raw("Type `yes` to continue:");
        self.out.flush();
        use std::io::Read;
        let mut line = String::new();
        let mut limited = Read::take(&mut *self.input, 1024);
        limited
            .read_line(&mut line)
            .map_err(|e| CliError::local(format!("cannot read the answer: {}", e.kind())))?;
        if line.trim() == "yes" {
            Ok(())
        } else {
            Err(CliError::Aborted)
        }
    }

    /// Asks for a secret on the terminal, without echo; Ctrl-C gives up and leaves the
    /// terminal as it was. Refused when not on a terminal (name a file instead).
    pub fn prompt_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, CliError> {
        if !self.env.interactive {
            return Err(CliError::usage(
                "cannot ask for a secret: not on a terminal; name a file instead",
            ));
        }
        // Silent before the prompt shows: nothing typed after it can be echoed or discarded.
        let guard = terminal::Silent::new()
            .map_err(|e| CliError::local(format!("cannot turn echo off: {e}")))?;
        self.out.note_raw(prompt);
        self.out.flush();
        let read = terminal::read_secret_line(self.input, credentials::MAX_SECRET_BYTES + 1);
        drop(guard);
        self.out.note("");
        let line = read.map_err(|e| match e {
            terminal::LineError::Interrupted => CliError::usage("interrupted at the prompt"),
            terminal::LineError::TooLong => CliError::usage("the secret is too long"),
            terminal::LineError::Io(kind) => {
                CliError::local(format!("cannot read the secret: {kind}"))
            }
        })?;
        let value = Zeroizing::new(credentials::chomp(&line).to_owned());
        if value.is_empty() {
            return Err(CliError::usage("an empty secret is not accepted"));
        }
        if value.len() > credentials::MAX_SECRET_BYTES {
            return Err(CliError::usage("the secret is too long"));
        }
        Ok(value)
    }

    /// Reads `@FILE` or `-` (stdin), at most [`MAX_INPUT_BYTES`].
    pub fn read_input(&mut self, spec: &str) -> Result<Vec<u8>, CliError> {
        use std::io::Read;
        let mut buf = Vec::new();
        if spec == "-" {
            (&mut *self.input)
                .take(MAX_INPUT_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| CliError::local(format!("cannot read stdin: {}", e.kind())))?;
        } else if let Some(path) = spec.strip_prefix('@') {
            let shown = sanitize(path);
            let f = std::fs::File::open(path)
                .map_err(|e| CliError::usage(format!("cannot read {shown}: {}", e.kind())))?;
            f.take(MAX_INPUT_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| CliError::usage(format!("cannot read {shown}: {}", e.kind())))?;
        } else {
            return Err(CliError::usage(
                "expected `@FILE` or `-` (inline values are not accepted: they would show in the \
                 process list)",
            ));
        }
        if buf.len() as u64 > MAX_INPUT_BYTES {
            return Err(CliError::usage(format!(
                "input larger than {MAX_INPUT_BYTES} bytes"
            )));
        }
        Ok(buf)
    }
}

/// Prints an error on stderr: text for people, one JSON line in the JSON formats.
fn report(out: &mut Out<'_>, err: &CliError) {
    let exit = err.exit().code();
    if out.is_json() {
        let v = match err {
            CliError::Api(p) => {
                serde_json::json!({"error": {"kind": "api", "problem": p}, "exit_code": exit})
            }
            CliError::Approval {
                message,
                approval_id,
            } => serde_json::json!({
                "error": {"kind": "approval", "message": message, "approval_id": approval_id},
                "exit_code": exit
            }),
            other => {
                let kind = match other {
                    CliError::Usage(_) | CliError::Aborted => "usage",
                    CliError::Network(_) => "network",
                    _ => "local",
                };
                serde_json::json!({"error": {"kind": kind, "message": other.to_string()}, "exit_code": exit})
            }
        };
        out.note_json(&v);
        return;
    }
    match err {
        CliError::Api(p) => {
            let title = p.title.as_deref().unwrap_or("");
            out.note(&format!("error: {} (HTTP {}): {title}", p.code, p.status));
            if let Some(d) = &p.detail {
                out.note(&format!("  {d}"));
            }
            for e in &p.errors {
                let at = match (e.start, e.end) {
                    (Some(s), Some(t)) => format!(" [{s}..{t}]"),
                    _ => String::new(),
                };
                out.note(&format!("  {} {}{at}: {}", e.location, e.field, e.message));
            }
            if let Some(perm) = &p.required_permission {
                out.note(&format!("  required permission: {perm}"));
            }
            if let Some(a) = &p.approval_id {
                out.note(&format!("  approval: {a}"));
            }
            if let Some(m) = &p.module {
                out.note(&format!("  module: {m}"));
            }
            if let Some(r) = &p.request_id {
                out.note(&format!("  request id: {r}"));
            }
        }
        CliError::Approval {
            message,
            approval_id,
        } => {
            out.note(&format!("pending: {message}"));
            if let Some(a) = approval_id {
                out.note(&format!("  approval: {a}"));
            }
        }
        other => {
            // Our own messages may span lines; anything they quote was sanitised when quoted
            // (newlines included), so each line is ours and is printed on its own.
            for line in format!("error: {other}").split('\n') {
                out.note(line);
            }
        }
    }
}

/// Runs `rsh` with `args` (the first is the program name). Returns the exit status.
pub async fn run<I, T>(args: I, env: &Env, io: Io<'_>) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let Io { out, err, input } = io;
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let text = e.render().to_string();
            if e.use_stderr() {
                let _ = err.write_all(text.as_bytes());
                return Exit::Usage.code();
            }
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
            return Exit::Success.code();
        }
    };
    let contract = match contract::contract() {
        Ok(c) => c,
        Err(m) => {
            let _ = writeln!(err, "error: {}", sanitize(&m));
            return Exit::Failure.code();
        }
    };
    let mut ctx = Ctx {
        contract,
        env,
        out: Out::new(out, err, cli.global.output, cli.global.wide),
        global: cli.global,
        input,
        client: None,
    };
    let result = commands::dispatch(&mut ctx, cli.command).await;
    let code = match result {
        Ok(exit) => exit.code(),
        Err(e) => {
            report(&mut ctx.out, &e);
            e.exit().code()
        }
    };
    ctx.out.flush();
    code
}
