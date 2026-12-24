//! The slow log (`data_types.slowlog`): commands that took at least
//! `slowlog-log-slower-than` microseconds, newest first, with secrets hidden and long
//! arguments cut. The decoy's commands are not timed: each is given a duration drawn from
//! the persona's ranges.

use bytes::Bytes;

use super::{Done, Reply, Session, arg, int, parse_int, upper};
use crate::data_types::SlowlogSpec;
use crate::resp::Value;
use crate::state::SlowEntry;

/// Entries kept whatever `slowlog-max-len` says. The bytes of a scope's log are bounded by
/// `limits.max_slowlog_bytes`.
const MAX_ENTRIES: usize = 1024;
/// Arguments of one entry and bytes of one argument (and of a client name), whatever the
/// parameters say.
const MAX_ARGC: usize = 64;
const MAX_ARG: usize = 1024;

/// Which arguments of a command are secrets.
fn hidden(spec: &SlowlogSpec, args: &[Bytes]) -> Vec<usize> {
    let is = |i: usize, word: &str| {
        args.get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(word.as_bytes()))
    };
    let all_from = |i: usize| (i..args.len()).collect();
    if is(0, "auth") {
        all_from(1)
    } else if is(0, "acl") && spec.sensitive_acl.iter().any(|s| is(1, s)) {
        all_from(2)
    } else if is(0, "hello") {
        match (1..args.len()).find(|&i| is(i, "auth")) {
            Some(i) => (i.saturating_add(1)..args.len()).take(2).collect(),
            None => Vec::new(),
        }
    } else if is(0, "config") && is(1, "set") {
        (2..args.len())
            .step_by(2)
            .filter(|&i| spec.sensitive_config.iter().any(|s| is(i, s)))
            .map(|i| i.saturating_add(1))
            .collect()
    } else if is(0, "migrate") {
        let mut out = Vec::new();
        for i in 6..args.len() {
            if is(i, "auth") {
                out.push(i.saturating_add(1));
            } else if is(i, "auth2") {
                out.extend([i.saturating_add(1), i.saturating_add(2)]);
            }
        }
        out
    } else {
        Vec::new()
    }
}

/// The arguments as the log keeps them.
fn kept(spec: &SlowlogSpec, args: &[Bytes], max_argc: usize, max_len: usize) -> Vec<Bytes> {
    let secret = hidden(spec, args);
    let max_argc = max_argc.clamp(2, MAX_ARGC);
    let max_len = max_len.clamp(1, MAX_ARG);
    let shown = if args.len() > max_argc {
        max_argc.saturating_sub(1)
    } else {
        args.len()
    };
    let mut out: Vec<Bytes> = args
        .iter()
        .take(shown)
        .enumerate()
        .map(|(i, a)| {
            if secret.contains(&i) {
                Bytes::from(spec.redacted.clone())
            } else if a.len() > max_len {
                let more = a.len().saturating_sub(max_len);
                let mut cut = a.get(..max_len).unwrap_or(a).to_vec();
                cut.extend(
                    spec.more_bytes
                        .replace("{count}", &more.to_string())
                        .into_bytes(),
                );
                Bytes::from(cut)
            } else {
                Bytes::copy_from_slice(a)
            }
        })
        .collect();
    if shown < args.len() {
        let more = args.len().saturating_sub(shown);
        out.push(Bytes::from(
            spec.more_args.replace("{count}", &more.to_string()),
        ));
    }
    out
}

impl Session {
    fn config_number(&self, name: &str) -> Option<i64> {
        self.config_value(name)?.parse().ok()
    }

    /// Logs a command that ran, when it was slow enough. `script`: it was run by a script,
    /// which has no address and no name. `waited`: time the command is known to have held the
    /// server.
    pub(super) fn log_slow(
        &mut self,
        command: &str,
        args: &[Bytes],
        script: bool,
        waited: Option<std::time::Duration>,
    ) {
        let p = std::sync::Arc::clone(&self.p);
        let Some(spec) = p.data_types.slowlog.as_deref() else {
            return;
        };
        let (Some(slower_than), Some(max_len)) = (
            self.config_number("slowlog-log-slower-than"),
            self.config_number("slowlog-max-len"),
        ) else {
            return;
        };
        let max_len = usize::try_from(max_len).unwrap_or(0).min(MAX_ENTRIES);
        let Ok(slower_than) = u64::try_from(slower_than) else {
            return;
        };
        let [low, high] = *spec
            .command_duration_us
            .get(command)
            .unwrap_or(&spec.duration_us);
        let waited = waited.map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
        if max_len == 0 || slower_than > high.max(low).saturating_add(waited) {
            return;
        }
        let mut random = [0u8; 8];
        self.env.fill_random(&mut random);
        let span = high.saturating_sub(low).saturating_add(1);
        let micros = low
            .saturating_add(u64::from_le_bytes(random) % span.max(1))
            .saturating_add(waited);
        if micros < slower_than {
            return;
        }
        let number = |s: &Self, name: &str| {
            s.config_number(name)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(MAX_ARGC)
        };
        let max_argc = number(self, "slowlog-entry-max-argc");
        let max_string = number(self, "slowlog-entry-max-string-len");
        let (addr, name) = if script {
            (String::new(), Bytes::new())
        } else {
            let name = self.client_name.as_deref().unwrap_or_default();
            (
                self.conn.peer.to_string(),
                Bytes::copy_from_slice(name.get(..MAX_ARG).unwrap_or(name)),
            )
        };
        let entry = SlowEntry {
            id: 0,
            secs: self.now_ms() / 1000,
            micros,
            args: kept(spec, args, max_argc, max_string),
            addr,
            name,
            argc: u64::try_from(args.len()).unwrap_or(u64::MAX),
        };
        let max_bytes = self.p.limits.max_slowlog_bytes;
        self.with_state(|s| {
            let id = s.slowlog_next;
            s.slowlog_next = id.saturating_add(1);
            s.slowlog_bytes = s.slowlog_bytes.saturating_add(entry.weight());
            s.slowlog.push_front(SlowEntry { id, ..entry });
            while s.slowlog.len() > max_len || s.slowlog_bytes > max_bytes {
                let Some(old) = s.slowlog.pop_back() else {
                    break;
                };
                s.slowlog_bytes = s.slowlog_bytes.saturating_sub(old.weight());
            }
        });
    }

    /// `SLOWLOG GET|LEN|RESET` with arguments they take; `None`: not answered here.
    pub(super) fn slowlog_cmd(&mut self, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.slowlog.as_deref()?;
        let extended = spec.extended;
        match (upper(arg(args, 1)).as_str(), args.len()) {
            ("LEN", 2) => {
                let n = self.with_state(|s| s.slowlog.len());
                Some(Done::reply(int(i64::try_from(n).unwrap_or(i64::MAX))))
            }
            ("RESET", 2) => {
                self.with_state(|s| {
                    s.slowlog.clear();
                    s.slowlog_bytes = 0;
                });
                Some(Done::reply(self.ok()))
            }
            ("GET", 2 | 3) => {
                let count = match args.get(2) {
                    None => 10,
                    Some(a) => parse_int(a).filter(|n| *n >= -1)?,
                };
                let count = usize::try_from(count).unwrap_or(MAX_ENTRIES);
                let entries =
                    self.with_state(|s| s.slowlog.iter().take(count).cloned().collect::<Vec<_>>());
                let number = |n: u64| Value::Integer(i64::try_from(n).unwrap_or(i64::MAX));
                let items = entries
                    .into_iter()
                    .map(|e| {
                        let mut fields = vec![
                            number(e.id),
                            number(e.secs),
                            number(e.micros),
                            Value::Array(e.args.into_iter().map(Value::Bulk).collect()),
                            Value::Bulk(Bytes::from(e.addr)),
                            Value::Bulk(e.name),
                        ];
                        if extended {
                            fields.push(number(e.argc));
                            // CPU time, which is measured for long commands only.
                            fields.push(Value::Integer(0));
                        }
                        Value::Array(fields)
                    })
                    .collect();
                Some(Done::reply(Reply::V(Value::Array(items))))
            }
            _ => None,
        }
    }
}
