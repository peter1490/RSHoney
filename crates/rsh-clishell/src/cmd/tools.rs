//! `find`, `sort` and the administration tools (`reg`, `sc`, `schtasks`, `wmic`).
//!
//! The administration tools change nothing: what they were asked to change is reported as a
//! [`ShellEvent::ConfigChanged`], and the answer is the dialect's text for the tool and the
//! action (`reg.add`, `sc.query`, `schtasks.create`, `wmic.process_call_create`), rendered
//! with `target`, `verb`, `args` and `params`. Without that text the answer is a miss.

use std::collections::BTreeMap;

use minijinja::value::Value;
use serde_json::{Map, Value as Json};

use super::builtins::{switches, x1};
use super::engine::{CmdEngine, Res};
use super::parse::split_args;
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::template::to_value;

/// Arguments and switch values of one call that are reported and given to templates.
const MAX_REPORTED: usize = 64;

/// What one call of an administration tool asked for.
struct Request {
    /// The action, naming the text of the answer.
    action: String,
    /// What it is about: a key, a service, a task, a `wmic` alias.
    target: String,
    params: Map<String, Json>,
    changes: bool,
}

fn unsupported() -> Res {
    Res {
        missing: Some(MissReason::UnsupportedArguments),
        ..Res::default()
    }
}

/// The lines of a text file, without their ends.
fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.strip_suffix(b"\n")
        .unwrap_or(data)
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .take(if data.is_empty() { 0 } else { usize::MAX })
}

/// The quoted search string of `find` at the start of `text`, and what follows it.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mut rest = text.strip_prefix('"')?;
    let mut out = String::new();
    loop {
        let end = rest.find('"')?;
        out.push_str(rest.get(..end)?);
        rest = rest.get(end + 1..)?;
        // A doubled quote stands for one.
        let Some(more) = rest.strip_prefix('"') else {
            return Some((out, rest));
        };
        out.push('"');
        rest = more;
    }
}

/// `reg <verb> <key> [/v name] [/t type] [/d data] …`
fn reg_request(args: &[String]) -> Option<Request> {
    let verb = args.first()?.to_ascii_lowercase();
    let changes = match verb.as_str() {
        "add" | "delete" | "copy" | "restore" | "load" | "unload" | "import" => true,
        "query" | "save" | "export" | "compare" => false,
        _ => return None,
    };
    Some(Request {
        target: args.get(1)?.clone(),
        params: switch_values(args.get(2..).unwrap_or_default()),
        action: verb,
        changes,
    })
}

/// `sc [\\server] <verb> [service] [key= value]…`
fn sc_request(args: &[String]) -> Option<Request> {
    let skip = usize::from(args.first().is_some_and(|a| a.starts_with("\\\\")));
    let args = args.get(skip..)?;
    let verb = args.first()?.to_ascii_lowercase();
    let changes = match verb.as_str() {
        "create" | "delete" | "start" | "stop" | "config" | "description" | "failure" | "sdset"
        | "pause" | "continue" => true,
        "query" | "queryex" | "qc" | "qdescription" | "qfailure" | "sdshow" => false,
        _ => return None,
    };
    let target = args.get(1).filter(|a| !a.ends_with('='));
    let mut params = Map::new();
    let mut rest = args.get(1..).unwrap_or_default().iter();
    while let Some(a) = rest.next() {
        if params.len() >= MAX_REPORTED {
            break;
        }
        if let Some((key, value)) = a.split_once('=') {
            let value = if value.is_empty() {
                rest.next().cloned().unwrap_or_default()
            } else {
                value.to_owned()
            };
            params.insert(key.to_ascii_lowercase(), value.into());
        }
    }
    Some(Request {
        target: target.cloned().unwrap_or_default(),
        action: verb,
        params,
        changes,
    })
}

/// `schtasks /create|/query|/delete|/run|/change|/end /tn name …`
fn schtasks_request(args: &[String]) -> Option<Request> {
    let action = args.iter().find_map(|a| {
        let v = a.strip_prefix('/')?.to_ascii_lowercase();
        matches!(
            v.as_str(),
            "create" | "query" | "delete" | "run" | "change" | "end"
        )
        .then_some(v)
    })?;
    let params = switch_values(args);
    let target = params
        .get("tn")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    Some(Request {
        changes: action != "query",
        action,
        target,
        params,
    })
}

/// `wmic [/switch…] <alias> [where …] <get|list|call|create|delete|set> …`
fn wmic_request(args: &[String]) -> Option<Request> {
    let start = args.iter().position(|a| !a.starts_with('/'))?;
    let alias = args.get(start)?.to_ascii_lowercase();
    let rest = args.get(start + 1..).unwrap_or_default();
    let at = rest.iter().position(|a| {
        matches!(
            a.to_ascii_lowercase().as_str(),
            "get" | "list" | "call" | "create" | "delete" | "set"
        )
    })?;
    let verb = rest.get(at)?.to_ascii_lowercase();
    let mut after = rest.get(at + 1..).unwrap_or_default();
    let changes = matches!(verb.as_str(), "call" | "create" | "delete" | "set");
    let mut action = format!("{alias}_{verb}");
    if verb == "call" {
        let method = after.first()?.to_ascii_lowercase();
        action = format!("{action}_{method}");
        after = after.get(1..).unwrap_or_default();
    }
    let mut params = Map::new();
    params.insert(
        "values".into(),
        after.iter().take(MAX_REPORTED).cloned().collect(),
    );
    // The part before the verb selects what is acted on.
    let selector = rest.get(..at).unwrap_or_default().join(" ");
    params.insert("where".into(), selector.into());
    Some(Request {
        action,
        target: alias,
        params,
        changes,
    })
}

/// `/name value` pairs; a switch without a value is present with an empty one.
fn switch_values(args: &[String]) -> Map<String, Json> {
    let mut params = Map::new();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let Some(name) = a.strip_prefix('/') else {
            continue;
        };
        if params.len() >= MAX_REPORTED {
            break;
        }
        let value = it
            .next_if(|v| !v.starts_with('/'))
            .cloned()
            .unwrap_or_default();
        params.insert(name.to_ascii_lowercase(), value.into());
    }
    params
}

impl CmdEngine {
    pub(super) fn b_admin(&mut self, imp: &str, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let request = match imp {
            "reg" => reg_request(&args),
            "sc" => sc_request(&args),
            "schtasks" => schtasks_request(&args),
            _ => wmic_request(&args),
        };
        let mut r = Res::default();
        let Some(q) = request else {
            self.fail(&mut r, name, "usage", x1("args", to_value(&args)), 1);
            return r;
        };
        let shown: Vec<&String> = args.iter().take(MAX_REPORTED).collect();
        if q.changes {
            self.ctx.emit(ShellEvent::ConfigChanged {
                path: vec![imp.to_owned(), q.target.clone()],
                op: q.action.clone(),
                old: None,
                new: Some(serde_json::json!({ "args": shown, "params": q.params })),
            });
        }
        // A program `wmic` is told to start is an attempt to run it.
        if imp == "wmic"
            && q.action == "process_call_create"
            && let Some(command) = q
                .params
                .get("values")
                .and_then(Json::as_array)
                .and_then(|v| v.first())
                .and_then(Json::as_str)
        {
            self.ctx.emit(ShellEvent::ExecutionAttempt {
                path: command
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                argv: vec![command.to_owned()],
                sha256: None,
                kind: "other".into(),
                detail: Some("wmic".into()),
                outcome: "outcome".into(),
            });
        }
        let mut x = BTreeMap::new();
        x.insert("target", Value::from(q.target));
        x.insert("verb", Value::from(q.action.clone()));
        x.insert("args", to_value(&shown));
        x.insert("params", to_value(&q.params));
        self.say(&mut r, name, &q.action, x);
        r.status = self.d.status(name, &q.action).unwrap_or(0);
        r
    }

    /// `find [/v] [/c] [/n] [/i] "string" [file…]`
    pub(super) fn b_find(&mut self, name: &str, rest: &str, stdin: Option<Vec<u8>>) -> Res {
        let (mut invert, mut count_only, mut number, mut icase) = (false, false, false, false);
        let mut text = rest.trim_start();
        while let Some(t) = text.strip_prefix('/') {
            let end = t
                .find(|c: char| c.is_whitespace() || c == '"' || c == '/')
                .unwrap_or(t.len());
            match t
                .get(..end)
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "v" => invert = true,
                "c" => count_only = true,
                "n" => number = true,
                "i" => icase = true,
                "off" | "offline" => {}
                _ => return unsupported(),
            }
            text = t.get(end..).unwrap_or_default().trim_start();
        }
        let mut r = Res::default();
        let Some((needle, after)) = quoted(text) else {
            self.fail(&mut r, name, "bad_format", BTreeMap::new(), 2);
            return r;
        };
        // An empty string is in no line, so `find /c /v ""` counts them all.
        let empty = needle.is_empty();
        // A linear search, whatever the needle.
        let Ok(needle) = regex::bytes::RegexBuilder::new(&regex::escape(&needle))
            .case_insensitive(icase)
            .size_limit(1 << 20)
            .build()
        else {
            return unsupported();
        };
        let files = split_args(after, false);
        let mut inputs: Vec<(Option<String>, Vec<u8>)> = Vec::new();
        if files.is_empty() {
            inputs.push((None, stdin.unwrap_or_default()));
        }
        for f in &files {
            match self.resolve(f).and_then(|(vp, _)| self.read_file(&vp)) {
                Ok(d) => inputs.push((Some(f.clone()), d)),
                Err(e) => self.fail_path(&mut r, name, Self::err_key(e, true), f, 1),
            }
        }
        let mut found = false;
        for (file, data) in inputs {
            if let Some(f) = &file
                && !count_only
            {
                self.say(&mut r, name, "header", x1("path", f.clone()));
            }
            let mut count = 0u64;
            for (i, line) in lines(&data).enumerate() {
                if !self.ctx.meter.work(1 + line.len() as u64 / 64) {
                    return r;
                }
                if (!empty && needle.is_match(line)) == invert {
                    continue;
                }
                count += 1;
                if count_only {
                    continue;
                }
                let mut x = x1("line", String::from_utf8_lossy(line).into_owned());
                x.insert("number", Value::from(if number { i as u64 + 1 } else { 0 }));
                self.say(&mut r, name, "line", x);
                if r.missing.is_some() || r.stdout.len() > self.ctx.limits.max_output_bytes {
                    return r;
                }
            }
            found |= count > 0;
            if count_only {
                let mut x = x1("count", count);
                match file {
                    Some(f) => {
                        x.insert("path", Value::from(f));
                        self.say(&mut r, name, "count_header", x);
                    }
                    None => self.say(&mut r, name, "count", x),
                }
            }
        }
        if r.status == 0 && !found {
            r.status = 1;
        }
        r
    }

    /// `sort [/r] [/+n] [/unique] [/o out] [file]`
    pub(super) fn b_sort(&mut self, name: &str, rest: &str, stdin: Option<Vec<u8>>) -> Res {
        let mut args = split_args(rest, false);
        let mut output = None;
        if let Some(i) = args
            .iter()
            .position(|a| a.eq_ignore_ascii_case("/o") || a.eq_ignore_ascii_case("/output"))
        {
            if i + 1 >= args.len() {
                return unsupported();
            }
            output = Some(args.remove(i + 1));
            args.remove(i);
        }
        let (sw, ops) = switches(&args);
        let (mut reverse, mut unique, mut column) = (false, false, 0usize);
        for s in &sw {
            match s.as_str() {
                "r" | "reverse" => reverse = true,
                "uniq" | "unique" => unique = true,
                s => match s.strip_prefix('+').and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) => column = n.saturating_sub(1),
                    None => return unsupported(),
                },
            }
        }
        let mut r = Res::default();
        let data = match ops.as_slice() {
            [] => stdin.unwrap_or_default(),
            [f] => match self.resolve(f).and_then(|(vp, _)| self.read_file(&vp)) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, true), f, 1);
                    return r;
                }
            },
            _ => return unsupported(),
        };
        let icase = self.opt_bool(name, "ignore_case");
        // The keys are a second copy of the lines, and each line has an entry in the list.
        let entries = crate::shell::text::line_count(&data).saturating_mul(80);
        if !self
            .ctx
            .meter
            .build(data.len().saturating_mul(2).saturating_add(entries))
            || !self.ctx.meter.work(data.len() as u64 / 8 + 1)
        {
            return r;
        }
        let mut rows: Vec<(Vec<u8>, &[u8])> = lines(&data)
            .map(|l| {
                let key = l.get(column..).unwrap_or_default();
                let key = if icase {
                    key.to_ascii_lowercase()
                } else {
                    key.to_vec()
                };
                (key, l)
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if unique {
            rows.dedup_by(|a, b| a.0 == b.0);
        }
        if reverse {
            rows.reverse();
        }
        let mut out = Vec::new();
        for (_, line) in rows {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        match output {
            None => r.stdout = out,
            Some(f) => {
                let written = self
                    .resolve(&f)
                    .and_then(|(vp, _)| self.write_file(&vp, &out, false, WriteCause::Redirect));
                if let Err(e) = written {
                    self.fail_path(&mut r, name, Self::err_key(e, false), &f, 1);
                }
            }
        }
        r
    }
}
