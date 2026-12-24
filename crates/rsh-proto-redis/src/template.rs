//! Persona text templates: literal text with `{name}` or `{name:N}` placeholders and `{{` /
//! `}}` escapes. Unknown names are rejected when the persona is validated.
//!
//! `N` is the length of `rand_hex` / `rand_digits` (at most 64), the upper bound of `rand_int`,
//! and for every other placeholder the most characters of its value kept. `{dyn.NAME}` names a
//! persona dynamic value.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Placeholder names a persona may use.
pub const KNOWN: &[&str] = &[
    "version",
    "run_id",
    "index",
    "ip",
    "lag",
    "connected_slaves",
    "replica_lines",
    "repl_backlog_active",
    "repl_backlog_first",
    "repl_backlog_histlen",
    "port",
    "proto",
    "client_id",
    "client_name",
    "client_ip",
    "client_port",
    "local_ip",
    "local_port",
    "user",
    "command",
    "subcommand",
    "args",
    "arg",
    "arg2",
    "arg3",
    "db",
    "keys",
    "expires",
    "subexpiry",
    "longitude",
    "latitude",
    "param",
    "sha",
    "uptime_in_seconds",
    "uptime_in_days",
    "connected_clients",
    "used_memory",
    "used_memory_human",
    "total_commands_processed",
    "total_connections_received",
    "keyspace_hits",
    "keyspace_misses",
    "unix_time",
    "unix_time_ms",
    "rand_hex",
    "rand_digits",
    "rand_int",
    "name",
    "name_upper",
    "unix_time_us",
    "lru_clock",
    "start_time",
    "monitor_time",
    "monitor_args",
    "age",
    "idle",
    "cmd",
    "qbuf",
    "qbuf_free",
    "argv_mem",
    "tot_mem",
    "rbs",
    "rbp",
    "tot_net_in",
    "tot_net_out",
    "tot_cmds",
    "read_events",
    "pipeline_sum",
    "pipeline_cnt",
    "multi",
    "sub",
    "psub",
    "ssub",
    "lib_name",
    "lib_ver",
    "client_flags",
    "total_error_replies",
    "auth_failures",
    "multi_mem",
    "calls",
    "usec",
    "usec_per_call",
    "rejected",
    "failed",
    "count",
    "p50",
    "p99",
    "p999",
    "master_host",
    "master_port",
    "replid",
    "offset",
    "master_replid",
    "master_repl_offset",
    "sync_full",
    "rdb_saves",
    "rdb_last_save_time",
    "rdb_bgsave_in_progress",
    "rdb_changes_since_last_save",
    "aof_rewrite_scheduled",
    "aof_rewrites",
    "total_forks",
    "acl_rules",
    "reason",
    "context",
    "object",
    "username",
    "age_seconds",
    "client_info",
    "entry_id",
    "created_ms",
    "updated_ms",
];

/// Placeholders whose argument is a length, not a clip.
const RANDOM: &[&str] = &["rand_hex", "rand_digits"];

fn known(name: &str) -> bool {
    KNOWN.contains(&name)
        || name.strip_prefix("dyn.").is_some_and(|n| {
            !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Lit(String),
    Var(String, Option<usize>),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    source: String,
    parts: Vec<Part>,
}

/// A template that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("template `{source_text}`: {reason}")]
pub struct TemplateError {
    /// The template text.
    pub source_text: String,
    /// What is wrong.
    pub reason: String,
}

impl Template {
    /// Parses `text`.
    pub fn parse(text: &str) -> Result<Self, TemplateError> {
        let err = |r: &str| TemplateError {
            source_text: text.to_owned(),
            reason: r.to_owned(),
        };
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut it = text.chars().peekable();
        while let Some(c) = it.next() {
            match c {
                '{' if it.peek() == Some(&'{') => {
                    it.next();
                    lit.push('{');
                }
                '}' if it.peek() == Some(&'}') => {
                    it.next();
                    lit.push('}');
                }
                '{' => {
                    let mut name = String::new();
                    loop {
                        match it.next() {
                            Some('}') => break,
                            Some(ch) => name.push(ch),
                            None => return Err(err("unterminated placeholder")),
                        }
                    }
                    let (n, arg) = match name.split_once(':') {
                        Some((n, a)) => (
                            n.to_owned(),
                            Some(
                                a.parse::<usize>()
                                    .map_err(|_| err("bad placeholder argument"))?,
                            ),
                        ),
                        None => (name, None),
                    };
                    if !known(&n) {
                        return Err(err(&format!("unknown placeholder `{n}`")));
                    }
                    if RANDOM.contains(&n.as_str()) && arg.is_some_and(|a| a > 64) {
                        return Err(err("placeholder argument over 64"));
                    }
                    if arg.is_some_and(|a| a > 1 << 20) {
                        return Err(err("placeholder argument over 2^20"));
                    }
                    if !lit.is_empty() {
                        parts.push(Part::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Var(n, arg));
                }
                '}' => return Err(err("unmatched `}`")),
                other => lit.push(other),
            }
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Ok(Self {
            source: text.to_owned(),
            parts,
        })
    }

    /// Template text as written.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Placeholder names, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Var(n, _) => Some(n.as_str()),
            Part::Lit(_) => None,
        })
    }

    /// Renders with `lookup(name, arg)`; unresolved placeholders render empty.
    pub fn render(&self, lookup: &dyn Fn(&str, Option<usize>) -> Option<String>) -> String {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Var(n, a) => out.push_str(&lookup(n, *a).unwrap_or_default()),
            }
        }
        out
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl Serialize for Template {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Template::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders() {
        let t = Template::parse("v{version} {{x}} {rand_hex:4}").unwrap();
        let s = t.render(&|n, a| match (n, a) {
            ("version", None) => Some("1.2".into()),
            ("rand_hex", Some(4)) => Some("abcd".into()),
            _ => None,
        });
        assert_eq!(s, "v1.2 {x} abcd");
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{version").is_err());
        assert!(Template::parse("a}").is_err());
    }
}
