//! `certutil`, `bitsadmin` and the download idioms of `powershell`. None of them connects
//! anywhere: every URL becomes a [`FetchRequest`] for the fetch hook, as with `curl` and
//! `wget` in the Unix shell, and only what the hook returns is written.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use minijinja::value::Value;
use sha2::{Digest, Sha256};

use super::builtins::x1;
use super::engine::{CmdEngine, Res};
use super::parse::split_args;
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::hooks::{FetchOutcome, FetchRequest};
use crate::shell::{FsError, VPath, net};

/// URLs one command may have fetched.
const MAX_URLS: usize = 8;
/// Characters of a decoded `-EncodedCommand` kept in the event.
const MAX_DECODED: usize = 8192;

/// What became of one download.
struct Download {
    outcome: FetchOutcome,
    /// The hook returned a body and it was stored where asked (or nothing was to be stored).
    ok: bool,
    /// Bytes of the body.
    size: usize,
}

fn unsupported() -> Res {
    Res {
        missing: Some(MissReason::UnsupportedArguments),
        ..Res::default()
    }
}

/// A switch name in lower case, if the word is one (`-x` or `/x`).
fn switch(word: &str) -> Option<String> {
    word.strip_prefix(['-', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn is_url(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    ["http://", "https://", "ftp://"]
        .iter()
        .any(|p| lower.starts_with(p))
}

impl CmdEngine {
    /// Reports `url` to the fetch hook and stores the body at `save`.
    async fn download(
        &mut self,
        tool: &str,
        argv: &[String],
        url: &str,
        save: Option<&str>,
    ) -> Option<Download> {
        let parsed = net::parse_url(url, "http")?;
        let cwd = self
            .locate(&self.cwd_path())
            .map(|(vp, _)| vp.to_string())
            .unwrap_or_default();
        let request = FetchRequest {
            decoy_id: self.ctx.conn.decoy_id.clone(),
            session_id: self.ctx.conn.session_id.clone(),
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: parsed.full.clone(),
            method: "GET".to_owned(),
            cwd,
            body: None,
        };
        let mut outcome = if self.may_fetch() {
            self.ctx.hooks.fetch.fetch(&request).await
        } else {
            FetchOutcome::TimedOut
        };
        let mut saved_as = None;
        let mut size = 0;
        let mut ok = false;
        let mut status = None;
        let mut digest = None;
        if let FetchOutcome::Fetched {
            status: code, body, ..
        } = &mut outcome
        {
            body.truncate(self.ctx.limits.max_fetch_bytes);
            status = Some(*code);
            size = body.len();
            digest = Some(hex::encode(Sha256::digest(&*body)));
            ok = match save {
                None => true,
                Some(path) => {
                    let written = self.resolve(path).and_then(|(vp, _)| {
                        self.write_file(&vp, body, false, WriteCause::Download)?;
                        Ok(vp)
                    });
                    saved_as = written.as_ref().ok().map(VPath::to_string);
                    written.is_ok()
                }
            };
        } else if let FetchOutcome::HttpError { status: code, .. } = &outcome {
            status = Some(*code);
        }
        self.ctx.emit(ShellEvent::DownloadAttempt {
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: parsed.full,
            outcome: outcome.name().to_owned(),
            status,
            bytes: digest.is_some().then_some(size as u64),
            sha256: digest,
            saved_as,
        });
        Some(Download { outcome, ok, size })
    }

    fn download_context(url: &str, d: &Download) -> BTreeMap<&'static str, Value> {
        let mut x = x1("url", url.to_owned());
        x.insert("outcome", Value::from(d.outcome.name()));
        x.insert("size", Value::from(d.size));
        if let FetchOutcome::HttpError { status, reason } = &d.outcome {
            x.insert("status", Value::from(*status));
            x.insert("reason", Value::from(reason.clone()));
        }
        x
    }

    // ---------------------------------------------------------------------------------------
    // certutil
    // ---------------------------------------------------------------------------------------

    pub(super) async fn b_certutil(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let mut flags = Vec::new();
        let mut ops = Vec::new();
        for a in &args {
            match switch(a) {
                Some(s) => flags.push(s),
                None => ops.push(a.clone()),
            }
        }
        let has = |f: &str| flags.iter().any(|s| s == f);
        let force = has("f");
        if has("urlcache") {
            return self.certutil_fetch(name, &args, &ops).await;
        }
        if has("verifyctl") {
            return match ops.iter().find(|o| is_url(o)) {
                Some(_) => self.certutil_fetch(name, &args, &ops).await,
                None => unsupported(),
            };
        }
        let mut r = Res::default();
        match ops.as_slice() {
            [input, output] if has("decode") || has("encode") => {
                self.certutil_recode(&mut r, name, has("decode"), input, output, force);
            }
            [input, rest @ ..] if has("hashfile") => {
                if rest
                    .first()
                    .is_some_and(|a| !a.eq_ignore_ascii_case("sha256"))
                    || rest.len() > 1
                {
                    return unsupported();
                }
                match self.resolve(input).and_then(|(vp, _)| self.read_file(&vp)) {
                    Ok(data) => {
                        let mut x = x1("path", input.clone());
                        x.insert("hash", Value::from(hex::encode(Sha256::digest(&data))));
                        x.insert("algorithm", Value::from("SHA256"));
                        self.say(&mut r, name, "hash", x);
                    }
                    Err(e) => self.fail_path(&mut r, name, Self::err_key(e, true), input, 1),
                }
            }
            _ => return unsupported(),
        }
        r
    }

    /// `certutil -urlcache [-split] [-f] URL [file]`, and `-urlcache … delete`.
    async fn certutil_fetch(&mut self, name: &str, args: &[String], ops: &[String]) -> Res {
        let mut r = Res::default();
        if ops.iter().any(|o| o.eq_ignore_ascii_case("delete")) {
            self.say(&mut r, name, "ok", BTreeMap::new());
            return r;
        }
        let Some(at) = ops.iter().position(|o| is_url(o)) else {
            return unsupported();
        };
        let Some(url) = ops.get(at).cloned() else {
            return unsupported();
        };
        // Without a name the file takes the URL's.
        let Some(save) = ops
            .get(at + 1)
            .cloned()
            .or_else(|| net::parse_url(&url, "http").and_then(|u| u.file_name()))
        else {
            return unsupported();
        };
        let mut argv = vec![name.to_owned()];
        argv.extend(args.iter().cloned());
        self.say(&mut r, name, "online", BTreeMap::new());
        let Some(d) = self.download("certutil", &argv, &url, Some(&save)).await else {
            return unsupported();
        };
        let x = Self::download_context(&url, &d);
        if d.ok {
            self.say(&mut r, name, "ok", x);
        } else {
            self.fail(&mut r, name, "failed", x, 1);
        }
        r
    }

    /// `certutil -decode|-encode input output`: Base64, between the dialect's header and
    /// footer lines.
    fn certutil_recode(
        &mut self,
        r: &mut Res,
        name: &str,
        decode: bool,
        input: &str,
        output: &str,
        force: bool,
    ) {
        let data = match self.resolve(input).and_then(|(vp, _)| self.read_file(&vp)) {
            Ok(d) => d,
            Err(e) => return self.fail_path(r, name, Self::err_key(e, true), input, 1),
        };
        let Ok((vp, shown)) = self.resolve(output) else {
            return self.fail_path(r, name, "path_not_found", output, 1);
        };
        if !force && self.fs.lstat(&vp).is_ok() {
            return self.fail_path(r, name, "exists", &shown.show(), 1);
        }
        let result = if decode {
            let text: Vec<u8> = data
                .split(|b| *b == b'\n')
                .filter(|l| !l.starts_with(b"-----"))
                .flatten()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            match STANDARD.decode(text) {
                Ok(v) => v,
                Err(_) => return self.fail_path(r, name, "bad_data", input, 1),
            }
        } else {
            let mut out = Vec::new();
            if let Some(h) = self.text(name, "encode_header", BTreeMap::new()) {
                out.extend_from_slice(h.as_bytes());
            }
            let encoded = STANDARD.encode(&data);
            for line in encoded.as_bytes().chunks(64) {
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
            if let Some(f) = self.text(name, "encode_footer", BTreeMap::new()) {
                out.extend_from_slice(f.as_bytes());
            }
            out
        };
        match self.write_file(&vp, &result, false, WriteCause::Builtin) {
            Ok(()) => {
                let mut x = x1("input_length", data.len());
                x.insert("output_length", Value::from(result.len()));
                self.say(r, name, if decode { "decoded" } else { "encoded" }, x);
            }
            Err(FsError::TooLarge) => self.fail_path(r, name, "disk_full", output, 1),
            Err(e) => self.fail_path(r, name, Self::err_key(e, false), output, 1),
        }
    }

    // ---------------------------------------------------------------------------------------
    // bitsadmin
    // ---------------------------------------------------------------------------------------

    /// `bitsadmin /transfer job [options] URL file …` and `/addfile job URL file`.
    pub(super) async fn b_bitsadmin(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let transfer = args
            .iter()
            .any(|a| matches!(switch(a).as_deref(), Some("transfer" | "addfile")));
        if !transfer {
            return unsupported();
        }
        let pairs: Vec<(String, String)> = args
            .iter()
            .zip(args.iter().skip(1))
            .filter(|(url, _)| is_url(url))
            .take(MAX_URLS)
            .map(|(url, file)| (url.clone(), file.clone()))
            .collect();
        if pairs.is_empty() {
            return unsupported();
        }
        let mut argv = vec![name.to_owned()];
        argv.extend(args.iter().cloned());
        let mut r = Res::default();
        for (url, file) in pairs {
            let Some(d) = self.download("bitsadmin", &argv, &url, Some(&file)).await else {
                return unsupported();
            };
            let x = Self::download_context(&url, &d);
            if d.ok {
                self.say(&mut r, name, "complete", x);
            } else {
                self.fail(&mut r, name, "failed", x, 1);
            }
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // powershell
    // ---------------------------------------------------------------------------------------

    /// Finds what a `powershell` command line would download. Nothing is interpreted: a
    /// command that downloads nothing is a miss.
    pub(super) async fn b_powershell(&mut self, name: &str, rest: &str) -> Res {
        let Some((script, encoded)) = powershell_script(rest) else {
            return unsupported();
        };
        if encoded {
            self.ctx.emit(ShellEvent::ExecutionAttempt {
                path: name.to_owned(),
                argv: vec![
                    name.to_owned(),
                    "-EncodedCommand".to_owned(),
                    script.chars().take(MAX_DECODED).collect(),
                ],
                sha256: Some(hex::encode(Sha256::digest(script.as_bytes()))),
                kind: "script".to_owned(),
                detail: Some("powershell".to_owned()),
                outcome: "outcome".to_owned(),
            });
        }
        let found = downloads(&script);
        if found.is_empty() {
            return unsupported();
        }
        let argv: Vec<String> = std::iter::once(name.to_owned())
            .chain(split_args(rest, false))
            .collect();
        let mut r = Res::default();
        for (url, save) in found {
            let Some(d) = self
                .download("powershell", &argv, &url, save.as_deref())
                .await
            else {
                continue;
            };
            if !d.ok {
                let x = Self::download_context(&url, &d);
                self.fail(&mut r, name, "download_failed", x, 1);
            }
        }
        r
    }
}

/// The script a `powershell` argument line runs, and whether it was Base64-encoded.
fn powershell_script(rest: &str) -> Option<(String, bool)> {
    let mut t = rest.trim_start();
    // Options before the script, some with a value.
    const VALUED: &[&str] = &[
        "windowstyle",
        "executionpolicy",
        "ep",
        "version",
        "inputformat",
        "outputformat",
        "workingdirectory",
        "configurationname",
    ];
    for _ in 0..32 {
        if !t.starts_with(['-', '/']) {
            break;
        }
        let end = t.find(char::is_whitespace).unwrap_or(t.len());
        let option = switch(t.get(..end)?)?;
        let value = t.get(end..)?.trim_start();
        // Any unambiguous beginning of a name is accepted.
        if "encodedcommand".starts_with(&option) || option == "ec" {
            let word = value.split_whitespace().next()?.trim_matches('"');
            let bytes = STANDARD.decode(word).ok()?;
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|p| {
                    u16::from_le_bytes([
                        p.first().copied().unwrap_or(0),
                        p.get(1).copied().unwrap_or(0),
                    ])
                })
                .collect();
            return Some((String::from_utf16_lossy(&units), true));
        }
        if "command".starts_with(&option) {
            return Some((unquote(value), false));
        }
        if VALUED
            .iter()
            .any(|v| v.starts_with(&option) && option.len() > 1 || option == *v)
            || option == "w"
            || option == "ex"
        {
            let skip = value.find(char::is_whitespace).unwrap_or(value.len());
            t = value.get(skip..)?.trim_start();
        } else {
            t = value;
        }
    }
    (!t.is_empty()).then(|| (unquote(t), false))
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    match s.strip_prefix('"').and_then(|q| q.strip_suffix('"')) {
        Some(inner) => inner.replace("\\\"", "\""),
        None => s.to_owned(),
    }
}

/// The URLs a script fetches, each with the file it asks to keep them in.
fn downloads(script: &str) -> Vec<(String, Option<String>)> {
    const VERBS: &[&str] = &[
        "downloadfile",
        "downloadstring",
        "downloaddata",
        "openread",
        "invoke-webrequest",
        "invoke-restmethod",
        "start-bitstransfer",
        "iwr ",
        "irm ",
        "wget ",
        "curl ",
    ];
    let lower = script.to_ascii_lowercase();
    if !VERBS.iter().any(|v| lower.contains(v)) {
        return Vec::new();
    }
    let ends = |c: char| c.is_whitespace() || "'\"`);,|<>{}".contains(c);
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut from = 0usize;
    while out.len() < MAX_URLS {
        let Some(at) = ["http://", "https://", "ftp://"]
            .iter()
            .filter_map(|p| lower.get(from..).and_then(|l| l.find(p)))
            .min()
            .map(|i| from + i)
        else {
            break;
        };
        let tail = script.get(at..).unwrap_or_default();
        let end = tail.find(ends).unwrap_or(tail.len());
        let url = tail.get(..end).unwrap_or_default().to_owned();
        from = at + end.max(1);
        // The statement the URL is in says where the body goes.
        let after = script.get(from..).unwrap_or_default();
        let statement = after.split([';', '\n', '|']).next().unwrap_or_default();
        let save = saved_to(&lower, at, statement);
        out.push((url, save));
    }
    out
}

/// The destination named after a URL: `-OutFile f`, `-o f`, `-Destination f`, or the second
/// argument of `DownloadFile(url, f)`.
fn saved_to(lower: &str, at: usize, statement: &str) -> Option<String> {
    let mut words = statement.split_whitespace();
    while let Some(w) = words.next() {
        let flag = w.to_ascii_lowercase();
        if flag.starts_with('-')
            && flag.len() > 1
            && ["-outfile", "-destination"]
                .iter()
                .any(|f| f.starts_with(&flag))
        {
            return words
                .next()
                .map(|f| f.trim_matches(['\'', '"', ')']).to_owned());
        }
    }
    let before = lower.get(..at)?;
    let call = before.rfind("downloadfile")?;
    if before.get(call..)?.contains(';') {
        return None;
    }
    let arguments = statement.split_once(',')?.1;
    let target = arguments
        .trim_start()
        .trim_start_matches(['\'', '"'])
        .split(['\'', '"', ')'])
        .next()?;
    (!target.is_empty()).then(|| target.to_owned())
}
