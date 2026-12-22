//! The passwords a command line carries, wherever it carries them: one rule, used to withhold
//! them from events and to report each as a credential.

use bytes::Bytes;

/// Wrappers nested in wrappers that are followed.
const MAX_NESTING: usize = 8;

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
    /// What the argument holds (an ACL rule may hold several, or none worth reporting).
    pub values: Vec<Value>,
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
fn acl_rules(arg: &[u8], selector: bool) -> Option<Vec<Value>> {
    let mut found = false;
    let mut values = Vec::new();
    let is_rule = |c: u8| matches!(c, b'>' | b'<' | b'#' | b'!');
    let mut take = |rule: &[u8]| {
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
        if first == b'>' || first == b'<' {
            values.push(Value::Password(Bytes::copy_from_slice(rest)));
        } else if let Ok(hash) = std::str::from_utf8(rest) {
            values.push(Value::Sha256(hash.to_owned()));
        }
    };
    if arg.first().is_some_and(|&c| is_rule(c)) {
        // A password may hold spaces: the whole argument is the rule.
        take(match arg.strip_suffix(b")") {
            Some(rest) if selector => rest,
            _ => arg,
        });
    } else {
        for token in arg.split(u8::is_ascii_whitespace) {
            let from = token.iter().position(|&c| c != b'(').unwrap_or(token.len());
            let token = token.get(from..).unwrap_or(&[]);
            take(token.strip_suffix(b")").unwrap_or(token));
        }
    }
    found.then_some(values)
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
    let mut add = |at: usize, user: Option<Bytes>, values: Vec<Value>, via: &str, login: bool| {
        out.push(Secret {
            at: offset + at,
            user,
            values,
            via: format!("{prefix}{via}"),
            login,
        });
    };
    let password = |i: usize| -> Vec<Value> {
        rest.get(i)
            .map(|a| vec![Value::Password(a.clone())])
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
                s.values.into_iter().map(move |v| {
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
