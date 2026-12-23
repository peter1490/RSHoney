//! The passwords a command line carries, wherever it carries them: one rule, used to report
//! each as a credential and to withhold what was reported, and nothing else, from the other
//! events.

use std::ops::Range;

use bytes::Bytes;

/// Wrappers nested in wrappers that are followed.
const MAX_NESTING: usize = 8;
/// Most `redis.call`s of one script that are read, and most arguments of each.
const MAX_SCRIPT_CALLS: usize = 64;
const MAX_SCRIPT_ARGS: usize = 16;

/// A password or a password hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Value {
    Password(Bytes),
    Sha256(String),
}

/// An argument that carries a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Secret {
    /// Index among the arguments after the command name.
    pub at: usize,
    /// The user the secret is for, when the command line names one.
    pub user: Option<Bytes>,
    /// What the argument holds (an ACL rule may hold several, or none worth reporting), and
    /// where each stands in it: `None` for the whole argument.
    pub values: Vec<(Value, Option<Range<usize>>)>,
    /// The command that carries it, its wrappers first.
    pub via: String,
    /// The login of the connection itself (`AUTH`, `HELLO … AUTH`): reported by the login
    /// when it is carried out.
    pub login: bool,
}

/// Configuration parameters whose value is a password.
pub(super) fn secret_config(param: &[u8]) -> bool {
    [
        "requirepass",
        "masterauth",
        "tls-key-file-pass",
        "tls-client-key-file-pass",
    ]
    .iter()
    .any(|p| param.eq_ignore_ascii_case(p.as_bytes()))
}

/// Every secret of `argv` (the command name first).
pub(super) fn find(argv: &[Bytes]) -> Vec<Secret> {
    let mut out = Vec::new();
    walk(argv, 0, "", MAX_NESTING, &mut out);
    out
}

/// The password rules of one ACL argument: `>pw`, `<pw`, `#hash`, `!hash`, also inside a
/// selector. `None`: no such rule in it. `selector`: a selector opened in an earlier argument.
fn acl_rules(arg: &[u8], selector: bool) -> Option<Vec<(Value, Option<Range<usize>>)>> {
    let mut found = false;
    let mut values = Vec::new();
    let is_rule = |c: u8| matches!(c, b'>' | b'<' | b'#' | b'!');
    // `rule` starts at `at` in the argument.
    let mut take = |rule: &[u8], at: usize| {
        let Some((&first, rest)) = rule.split_first() else {
            return;
        };
        if !is_rule(first) {
            return;
        }
        found = true;
        if rest.is_empty() {
            return;
        }
        let place = Some(at + 1..at + rule.len());
        if first == b'>' || first == b'<' {
            values.push((Value::Password(Bytes::copy_from_slice(rest)), place));
        } else if let Ok(hash) = std::str::from_utf8(rest) {
            values.push((Value::Sha256(hash.to_owned()), place));
        }
    };
    if arg.first().is_some_and(|&c| is_rule(c)) {
        // A password may hold spaces: the whole argument is the rule.
        take(
            match arg.strip_suffix(b")") {
                Some(rest) if selector => rest,
                _ => arg,
            },
            0,
        );
    } else {
        let mut at = 0;
        for token in arg.split(u8::is_ascii_whitespace) {
            let from = token.iter().position(|&c| c != b'(').unwrap_or(token.len());
            let rule = token.get(from..).unwrap_or(&[]);
            take(rule.strip_suffix(b")").unwrap_or(rule), at + from);
            at += token.len() + 1;
        }
    }
    found.then_some(values)
}

/// One argument of a `redis.call` in a script.
#[derive(Debug)]
enum ScriptArg {
    /// A string literal: what it stands for, and where its content is in the script.
    Literal(Bytes, Range<usize>),
    /// `ARGV[n]`.
    Argv(usize),
    /// `KEYS[n]`.
    Keys(usize),
    Other,
}

/// The string literal of Lua that starts at `at`: its value, its content's place and the
/// position after it.
fn lua_string(s: &[u8], at: usize) -> Option<(Vec<u8>, Range<usize>, usize)> {
    let quote = *s.get(at)?;
    if quote == b'[' && s.get(at + 1) == Some(&b'[') {
        let from = at + 2;
        let len = s.get(from..)?.windows(2).position(|w| w == b"]]")?;
        return Some((
            s.get(from..from + len)?.to_vec(),
            from..from + len,
            from + len + 2,
        ));
    }
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut out = Vec::new();
    let mut i = at + 1;
    loop {
        let c = *s.get(i)?;
        if c == quote {
            return Some((out, at + 1..i, i + 1));
        }
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let e = *s.get(i + 1)?;
        i += 2;
        match e {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'x' => {
                let hex = std::str::from_utf8(s.get(i..i + 2)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b'0'..=b'9' => {
                let mut n = u32::from(e - b'0');
                for _ in 0..2 {
                    match s.get(i) {
                        Some(d @ b'0'..=b'9') => {
                            n = n * 10 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                out.push(u8::try_from(n).ok()?);
            }
            other => out.push(other),
        }
    }
}

/// The arguments of the `redis.call` / `redis.pcall` calls of a script.
fn script_calls(script: &[u8]) -> Vec<Vec<ScriptArg>> {
    let mut calls = Vec::new();
    let space = |mut i: usize| {
        while script.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    let mut from = 0;
    while calls.len() < MAX_SCRIPT_CALLS {
        let Some(found) = script
            .get(from..)
            .and_then(|r| r.windows(5).position(|w| w == b"call("))
        else {
            break;
        };
        let mut i = from + found + 5;
        from = i;
        let mut args = Vec::new();
        while args.len() < MAX_SCRIPT_ARGS {
            i = space(i);
            if let Some((value, place, after)) = lua_string(script, i) {
                args.push(ScriptArg::Literal(value.into(), place));
                i = after;
            } else {
                let rest = script.get(i..).unwrap_or_default();
                let index = |name: &[u8]| {
                    let inner = rest.strip_prefix(name)?.strip_prefix(b"[")?;
                    let digits = inner.iter().take_while(|b| b.is_ascii_digit()).count();
                    let n: usize = std::str::from_utf8(inner.get(..digits)?)
                        .ok()?
                        .parse()
                        .ok()?;
                    (inner.get(digits) == Some(&b']')).then_some((n, name.len() + digits + 2))
                };
                if let Some((n, used)) = index(b"ARGV") {
                    args.push(ScriptArg::Argv(n));
                    i += used;
                } else if let Some((n, used)) = index(b"KEYS") {
                    args.push(ScriptArg::Keys(n));
                    i += used;
                } else {
                    args.push(ScriptArg::Other);
                    // To the next argument or the end of the call.
                    i += rest
                        .iter()
                        .position(|&b| b == b',' || b == b')')
                        .unwrap_or(rest.len());
                }
            }
            i = space(i);
            if script.get(i) != Some(&b',') {
                break;
            }
            i += 1;
        }
        calls.push(args);
    }
    calls
}

/// The secrets of the calls a script makes: `script` is the argument `script_at` of the
/// command, whose keys and arguments are `keys` and `argv` (`keys_at`: the first key).
fn script_secrets(
    script: &[u8],
    script_at: usize,
    (keys, argv, keys_at): (&[Bytes], &[Bytes], usize),
    via: &str,
    depth: usize,
    out: &mut Vec<Secret>,
) {
    for call in script_calls(script) {
        let line: Vec<Bytes> = call
            .iter()
            .map(|a| match a {
                ScriptArg::Literal(v, _) => v.clone(),
                ScriptArg::Argv(n) => n
                    .checked_sub(1)
                    .and_then(|i| argv.get(i))
                    .cloned()
                    .unwrap_or_default(),
                ScriptArg::Keys(n) => n
                    .checked_sub(1)
                    .and_then(|i| keys.get(i))
                    .cloned()
                    .unwrap_or_default(),
                ScriptArg::Other => Bytes::new(),
            })
            .collect();
        let mut inner = Vec::new();
        walk(&line, 0, via, depth, &mut inner);
        for mut secret in inner {
            let at = match call.get(secret.at + 1) {
                Some(ScriptArg::Literal(value, place)) => {
                    for (_, part) in &mut secret.values {
                        // A part of the literal, when the literal is written as it reads.
                        *part = Some(match part.take() {
                            Some(r) if value.len() == place.len() => {
                                place.start + r.start..place.start + r.end
                            }
                            _ => place.clone(),
                        });
                    }
                    script_at
                }
                Some(ScriptArg::Argv(n)) if (1..=argv.len()).contains(n) => {
                    keys_at + keys.len() + n - 1
                }
                Some(ScriptArg::Keys(n)) if (1..=keys.len()).contains(n) => keys_at + n - 1,
                _ => continue,
            };
            // The connection's own login is not what a script does.
            out.push(Secret {
                at,
                login: false,
                ..secret
            });
        }
    }
}

fn walk(argv: &[Bytes], offset: usize, prefix: &str, depth: usize, out: &mut Vec<Secret>) {
    let Some(first) = argv.first() else {
        return;
    };
    let name = String::from_utf8_lossy(first).to_ascii_uppercase();
    let rest = argv.get(1..).unwrap_or(&[]);
    let is = |i: usize, w: &str| {
        rest.get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(w.as_bytes()))
    };
    let mut add = |at: usize,
                   user: Option<Bytes>,
                   values: Vec<(Value, Option<Range<usize>>)>,
                   via: &str,
                   login: bool| {
        out.push(Secret {
            at: offset + at,
            user,
            values,
            via: format!("{prefix}{via}"),
            login,
        });
    };
    let password = |i: usize| -> Vec<(Value, Option<Range<usize>>)> {
        rest.get(i)
            .map(|a| vec![(Value::Password(a.clone()), None)])
            .unwrap_or_default()
    };
    match name.as_str() {
        "AUTH" => match rest.len() {
            0 => {}
            1 => add(0, None, password(0), "AUTH", true),
            2 => add(1, rest.first().cloned(), password(1), "AUTH", true),
            n => (0..n).for_each(|i| add(i, None, password(i), "AUTH", false)),
        },
        "HELLO" => {
            // `HELLO [version [AUTH user password] [SETNAME name]]`; the version may have been
            // forgotten, and a client name may be `AUTH`.
            let mut i = usize::from(!is(0, "AUTH"));
            while i < rest.len() {
                if is(i, "AUTH") {
                    if i + 2 < rest.len() {
                        add(
                            i + 2,
                            rest.get(i + 1).cloned(),
                            password(i + 2),
                            "HELLO",
                            true,
                        );
                    }
                    i += 3;
                } else if is(i, "SETNAME") {
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
        "MIGRATE" => {
            // The options follow the five fixed arguments; a key may be named `auth`.
            let mut i = 5;
            while i < rest.len() {
                if is(i, "AUTH") && i + 1 < rest.len() {
                    add(i + 1, None, password(i + 1), "MIGRATE", false);
                    i += 2;
                } else if is(i, "AUTH2") && i + 2 < rest.len() {
                    add(
                        i + 2,
                        rest.get(i + 1).cloned(),
                        password(i + 2),
                        "MIGRATE",
                        false,
                    );
                    i += 3;
                } else if is(i, "KEYS") {
                    break;
                } else {
                    i += 1;
                }
            }
        }
        "ACL" if is(0, "SETUSER") => {
            let user = rest.get(1).cloned();
            let mut selector = false;
            for (i, a) in rest.iter().enumerate().skip(2) {
                if let Some(values) = acl_rules(a, selector) {
                    add(i, user.clone(), values, "ACL SETUSER", false);
                }
                selector = (selector || a.starts_with(b"(")) && !a.ends_with(b")");
            }
        }
        "CONFIG" if is(0, "SET") => {
            for i in (1..rest.len()).step_by(2) {
                if rest.get(i).is_some_and(|p| secret_config(p)) && i + 1 < rest.len() {
                    let via = format!(
                        "CONFIG SET {}",
                        String::from_utf8_lossy(arg(rest, i)).to_ascii_lowercase()
                    );
                    add(i + 1, None, password(i + 1), &via, false);
                }
            }
        }
        // `SENTINEL SET <master> <option> <value> …`, `SENTINEL CONFIG SET <name> <value>`.
        "SENTINEL" if is(0, "SET") => {
            let user = (2..rest.len())
                .step_by(2)
                .find(|&i| is(i, "auth-user"))
                .and_then(|i| rest.get(i + 1))
                .cloned();
            for i in (2..rest.len()).step_by(2) {
                if is(i, "auth-pass") && i + 1 < rest.len() {
                    add(
                        i + 1,
                        user.clone(),
                        password(i + 1),
                        "SENTINEL SET auth-pass",
                        false,
                    );
                }
            }
        }
        "SENTINEL" if is(0, "CONFIG") && is(1, "SET") => {
            for i in (2..rest.len()).step_by(2) {
                if is(i, "sentinel-pass") && i + 1 < rest.len() {
                    add(
                        i + 1,
                        None,
                        password(i + 1),
                        "SENTINEL CONFIG SET sentinel-pass",
                        false,
                    );
                }
            }
        }
        // What a script does with `redis.call`.
        "EVAL" | "EVAL_RO" if depth > 0 => {
            let script = rest.first().map_or(&[][..], |b| &b[..]);
            let numkeys = rest
                .get(1)
                .and_then(|n| std::str::from_utf8(n).ok()?.parse::<usize>().ok())
                .unwrap_or(0);
            let tail = rest.get(2..).unwrap_or(&[]);
            let (keys, argv) = tail.split_at(numkeys.min(tail.len()));
            let via = format!("{prefix}{name}: ");
            let mut inner = Vec::new();
            script_secrets(script, 0, (keys, argv, 2), &via, depth - 1, &mut inner);
            out.extend(inner.into_iter().map(|s| Secret {
                at: offset + s.at,
                ..s
            }));
        }
        "SCRIPT" if depth > 0 && is(0, "LOAD") => {
            let script = rest.get(1).map_or(&[][..], |b| &b[..]);
            let via = format!("{prefix}SCRIPT LOAD: ");
            let mut inner = Vec::new();
            script_secrets(script, 1, (&[], &[], 2), &via, depth - 1, &mut inner);
            out.extend(inner.into_iter().map(|s| Secret {
                at: offset + s.at,
                ..s
            }));
        }
        "FUNCTION" if depth > 0 && is(0, "LOAD") && rest.len() > 1 => {
            let last = rest.len() - 1;
            let script = rest.get(last).map_or(&[][..], |b| &b[..]);
            let via = format!("{prefix}FUNCTION LOAD: ");
            let mut inner = Vec::new();
            script_secrets(
                script,
                last,
                (&[], &[], last + 1),
                &via,
                depth - 1,
                &mut inner,
            );
            out.extend(inner.into_iter().map(|s| Secret {
                at: offset + s.at,
                ..s
            }));
        }
        // The wrappers: what follows is a command line of its own.
        "ACL" if depth > 0 && is(0, "DRYRUN") => {
            let via = format!("{prefix}ACL DRYRUN: ");
            walk(
                argv.get(3..).unwrap_or(&[]),
                offset + 3,
                &via,
                depth - 1,
                out,
            );
        }
        "COMMAND" if depth > 0 && (is(0, "GETKEYS") || is(0, "GETKEYSANDFLAGS")) => {
            let via = format!("{prefix}COMMAND GETKEYS: ");
            walk(
                argv.get(2..).unwrap_or(&[]),
                offset + 2,
                &via,
                depth - 1,
                out,
            );
        }
        _ => {}
    }
}

fn arg(args: &[Bytes], i: usize) -> &[u8] {
    args.get(i).map_or(&[][..], |b| &b[..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn line(s: &str) -> Vec<Bytes> {
        s.split(' ').map(|w| Bytes::from(w.to_owned())).collect()
    }

    fn positions(argv: &[Bytes]) -> Vec<usize> {
        find(argv).iter().map(|s| s.at).collect()
    }

    fn passwords(argv: &[Bytes]) -> Vec<(String, String)> {
        find(argv)
            .into_iter()
            .flat_map(|s| {
                let via = s.via.clone();
                s.values.into_iter().map(move |(v, _)| {
                    let v = match v {
                        Value::Password(p) => String::from_utf8_lossy(&p).into_owned(),
                        Value::Sha256(h) => h,
                    };
                    (via.clone(), v)
                })
            })
            .collect()
    }

    #[test]
    fn wrapped_command_lines_are_searched() {
        let one = |s: &str| (positions(&line(s)), passwords(&line(s)));
        let got = |p: usize, via: &str, pw: &str| (vec![p], vec![(via.to_owned(), pw.to_owned())]);
        assert_eq!(one("auth hunter2"), got(0, "AUTH", "hunter2"));
        assert_eq!(
            one("command getkeys auth hunter2"),
            got(2, "COMMAND GETKEYS: AUTH", "hunter2")
        );
        assert_eq!(
            one("ACL DRYRUN default AUTH bob hunter2"),
            got(4, "ACL DRYRUN: AUTH", "hunter2")
        );
        assert_eq!(
            one("acl dryrun default command getkeys config set requirepass pw1"),
            got(
                7,
                "ACL DRYRUN: COMMAND GETKEYS: CONFIG SET requirepass",
                "pw1"
            )
        );
        assert_eq!(
            one("ACL SETUSER eve on (+get ~a >pw2)"),
            (vec![5], vec![("ACL SETUSER".to_owned(), "pw2".to_owned())])
        );
        assert_eq!(
            one("MIGRATE h 6379 k 0 100 AUTH2 bob pw3"),
            got(7, "MIGRATE", "pw3")
        );
        // A key named `auth` is not an option.
        assert_eq!(one("MIGRATE h 6379 auth 0 100"), (vec![], vec![]));
    }

    #[test]
    fn sentinel_options_and_script_calls_are_searched() {
        let argv = |parts: &[&str]| -> Vec<Bytes> {
            parts.iter().map(|p| Bytes::from((*p).to_owned())).collect()
        };
        assert_eq!(
            passwords(&line("SENTINEL SET mymaster auth-user bob auth-pass pw4")),
            vec![("SENTINEL SET auth-pass".to_owned(), "pw4".to_owned())]
        );
        assert_eq!(
            passwords(&line("sentinel config set sentinel-pass pw5")),
            vec![(
                "SENTINEL CONFIG SET sentinel-pass".to_owned(),
                "pw5".to_owned()
            )]
        );
        let script = "redis.call('config', 'set', 'requirepass', 'pw6') return redis.pcall(\"auth\", ARGV[1])";
        let found = find(&argv(&["EVAL", script, "1", "k", "pw7"]));
        let got: Vec<(usize, Vec<String>)> = found
            .iter()
            .map(|s| {
                let values = s
                    .values
                    .iter()
                    .map(|(v, part)| match (v, part) {
                        (Value::Password(p), Some(r)) => {
                            assert_eq!(&script.as_bytes()[r.clone()], &p[..]);
                            String::from_utf8_lossy(p).into_owned()
                        }
                        (Value::Password(p), None) => String::from_utf8_lossy(p).into_owned(),
                        (Value::Sha256(h), _) => h.clone(),
                    })
                    .collect();
                (s.at, values)
            })
            .collect();
        assert_eq!(
            got,
            vec![(0, vec!["pw6".to_owned()]), (3, vec!["pw7".to_owned()])]
        );
        assert_eq!(
            passwords(&argv(&["SCRIPT", "LOAD", "redis.call('AUTH','pw8')"])),
            vec![("SCRIPT LOAD: AUTH".to_owned(), "pw8".to_owned())]
        );
    }

    #[test]
    fn a_selector_in_one_argument_is_searched() {
        let argv = vec![
            Bytes::from_static(b"ACL"),
            Bytes::from_static(b"SETUSER"),
            Bytes::from_static(b"eve"),
            Bytes::from_static(b"(+get >pw)"),
        ];
        assert_eq!(passwords(&argv), vec![("ACL SETUSER".into(), "pw".into())]);
    }

    proptest! {
        #[test]
        fn never_panics_and_points_at_arguments(
            args in proptest::collection::vec(
                prop_oneof![
                    Just(b"AUTH".to_vec()), Just(b"AUTH2".to_vec()), Just(b"HELLO".to_vec()),
                    Just(b"ACL".to_vec()), Just(b"DRYRUN".to_vec()), Just(b"SETUSER".to_vec()),
                    Just(b"COMMAND".to_vec()), Just(b"GETKEYS".to_vec()),
                    Just(b"CONFIG".to_vec()), Just(b"SET".to_vec()),
                    Just(b"requirepass".to_vec()), Just(b"MIGRATE".to_vec()),
                    Just(b"EVAL".to_vec()), Just(b"SENTINEL".to_vec()), Just(b"LOAD".to_vec()),
                    Just(b"redis.call('auth', ARGV[2], 'x\\".to_vec()), Just(b"2".to_vec()),
                    Just(b"(>x".to_vec()), proptest::collection::vec(any::<u8>(), 0..6),
                ],
                0..24,
            )
        ) {
            let argv: Vec<Bytes> = args.into_iter().map(Bytes::from).collect();
            for s in find(&argv) {
                prop_assert!(s.at + 1 < argv.len());
            }
        }
    }
}
