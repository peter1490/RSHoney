//! Which of a client's lines can hold a secret, and which attempt it belongs to.
//!
//! One reading of a line serves all uses: the lines the engine processes as commands, the
//! input it drops without processing, and the bytes an anomaly would carry. It does no I/O.

use rsh_base::CapturedSecret;

use crate::auth;

/// SASL mechanisms an `AUTH` line can name, served or not.
const MECHANISMS: [&str; 14] = [
    "PLAIN",
    "LOGIN",
    "CRAM-MD5",
    "DIGEST-MD5",
    "NTLM",
    "GSSAPI",
    "GSS-SPNEGO",
    "XOAUTH2",
    "OAUTHBEARER",
    "EXTERNAL",
    "SCRAM-SHA-1",
    "SCRAM-SHA-256",
    "SCRAM-SHA-1-PLUS",
    "SCRAM-SHA-256-PLUS",
];

/// Commands: a line that starts with one is not a SASL response, even where it would decode.
const VERBS: [&str; 20] = [
    "HELO", "EHLO", "LHLO", "MAIL", "RCPT", "DATA", "BDAT", "RSET", "NOOP", "HELP", "QUIT", "VRFY",
    "EXPN", "AUTH", "STARTTLS", "ETRN", "TURN", "ATRN", "XCLIENT", "XFORWARD",
];

/// Shortest response recorded after `AUTH` with a mechanism that has no name in SASL: the
/// base64 of a user and a password with their separators.
const MIN_UNNAMED_RESPONSE: usize = 8;

/// What the next response of an attempt is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Awaits {
    Username,
    Password,
    Response,
}

/// An authentication attempt whose secret the client has not sent yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attempt {
    /// Upper case.
    pub mechanism: String,
    pub user: Option<String>,
    pub awaits: Awaits,
    /// The user name is in an event already, or needs none.
    pub reported: bool,
}

/// A secret read from a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    /// Lower case.
    pub mechanism: String,
    pub username: Option<String>,
    pub secret: CapturedSecret,
}

/// How much of a line can be carried by other events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Nothing secret.
    Plain,
    /// An `AUTH` command with a secret: only its first `keep` words are carried.
    Auth { keep: usize },
    /// A SASL response: none of it is carried.
    Response,
}

#[derive(Debug)]
pub(crate) struct Reading {
    pub found: Option<Found>,
    pub role: Role,
    /// The attempt still open after the line.
    pub next: Option<Attempt>,
}

impl Reading {
    fn plain(next: Option<Attempt>) -> Self {
        Self {
            found: None,
            role: Role::Plain,
            next,
        }
    }

    pub fn secret(&self) -> bool {
        self.role != Role::Plain
    }
}

/// A line, or what there is of it.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    pub bytes: &'a [u8],
    /// Its terminator arrived.
    pub terminated: bool,
    /// Cut at a length limit: more of it exists than `bytes`.
    pub truncated: bool,
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0)
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if !is_blank(*first) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., last] = s {
        if !is_blank(*last) {
            break;
        }
        s = rest;
    }
    s
}

fn words(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| is_blank(b)).filter(|w| !w.is_empty())
}

/// What follows `AUTH` on a line that starts with it.
fn auth_arguments(line: &[u8]) -> Option<&[u8]> {
    let line = trim(line);
    let (verb, rest) = line.split_at_checked(4)?;
    (verb.eq_ignore_ascii_case(b"AUTH") && rest.first().is_none_or(|&b| is_blank(b)))
        .then(|| trim(rest))
}

/// The line starts with `AUTH`.
pub(crate) fn is_auth(line: &[u8]) -> bool {
    auth_arguments(line).is_some()
}

/// The line is `AUTH` with something after: anomalies never carry such a line, whether or not
/// a credential is made of it.
pub(crate) fn has_argument(line: &[u8]) -> bool {
    auth_arguments(line).is_some_and(|a| !a.is_empty())
}

/// The line is `AUTH <mechanism>` with something after.
pub(crate) fn has_auth_argument(line: &[u8]) -> bool {
    auth_arguments(line).is_some_and(|a| words(a).nth(1).is_some())
}

/// The line starts with a command verb.
pub(crate) fn is_verb(line: &[u8]) -> bool {
    words(line)
        .next()
        .is_some_and(|w| VERBS.iter().any(|v| w.eq_ignore_ascii_case(v.as_bytes())))
}

fn base64_alphabet(line: &[u8]) -> bool {
    line.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn found(mechanism: &str, username: Option<String>, secret: CapturedSecret) -> Option<Found> {
    Some(Found {
        mechanism: mechanism.to_ascii_lowercase(),
        username,
        secret,
    })
}

/// Bytes that were not read as anything: kept as sent.
fn as_sent(bytes: &[u8]) -> CapturedSecret {
    CapturedSecret::PlaintextBytes {
        password: bytes.to_vec(),
    }
}

/// The mechanism takes more than one response.
fn multi_leg(mechanism: &str) -> bool {
    !matches!(
        mechanism,
        "PLAIN" | "LOGIN" | "XOAUTH2" | "OAUTHBEARER" | "CRAM-MD5"
    )
}

/// Reads an `AUTH` command that the engine has not turned into a credential itself.
fn read_auth(arguments: &[u8], line: &Text<'_>) -> Reading {
    // A cut line never decodes: a password read from part of it would look whole.
    let decode = |w: &[u8]| {
        (!line.truncated)
            .then(|| auth::decode_b64(w).ok())
            .flatten()
    };
    let mut all = words(arguments);
    let Some(mechanism) = all.next() else {
        return Reading::plain(None);
    };
    let first = all.next();
    let second = all.next();
    let after = trim(arguments.get(mechanism.len()..).unwrap_or(&[]));
    let name: String = String::from_utf8_lossy(mechanism)
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_uppercase();
    if !MECHANISMS.contains(&name.as_str()) {
        // `AUTH <response>` with the mechanism left out.
        if first.is_none()
            && let Some(p) = decode(mechanism).and_then(|d| auth::parse_plain(&d))
        {
            return Reading {
                found: found(
                    "plain",
                    Some(auth::text(&p.authcid)),
                    auth::secret_from_bytes(p.password),
                ),
                role: Role::Auth { keep: 1 },
                next: None,
            };
        }
        let response = first.filter(|w| {
            second.is_none()
                && w.len() >= MIN_UNNAMED_RESPONSE
                && (decode(w).is_some() || (line.truncated && base64_alphabet(w)))
        });
        return match response {
            Some(w) => Reading {
                found: found(&name, None, as_sent(w)),
                role: Role::Auth { keep: 2 },
                next: None,
            },
            None => Reading::plain(None),
        };
    }
    let open = |user: Option<String>, awaits| {
        Some(Attempt {
            mechanism: name.clone(),
            user,
            awaits,
            reported: true,
        })
    };
    let Some(first) = first else {
        let awaits = if name == "LOGIN" {
            Awaits::Username
        } else {
            Awaits::Response
        };
        return Reading::plain(open(None, awaits));
    };
    let secret = Role::Auth { keep: 2 };
    match name.as_str() {
        "LOGIN" => {
            let user = decode(first).map(|u| auth::text(&u));
            match (user, second) {
                (Some(user), None) => Reading::plain(open(Some(user), Awaits::Password)),
                (Some(user), Some(password)) => Reading {
                    found: found(
                        "login",
                        Some(user),
                        decode(password).map_or_else(
                            || as_sent(trim(after.get(first.len()..).unwrap_or(&[]))),
                            auth::secret_from_bytes,
                        ),
                    ),
                    role: secret,
                    next: None,
                },
                // Not a user name: the password may still follow.
                (None, second) => Reading {
                    found: found("login", None, as_sent(after)),
                    role: secret,
                    next: second
                        .is_none()
                        .then(|| open(None, Awaits::Password))
                        .flatten(),
                },
            }
        }
        _ => {
            let carried = decode(first).and_then(|d| auth::carried_secret(&name, &d));
            let found = match carried {
                Some((user, s)) => found(&name, user, auth::secret_from_bytes(s)),
                None => found(&name, None, as_sent(after)),
            };
            // A token mechanism goes on: what follows its first token is a secret too.
            Reading {
                found,
                role: secret,
                next: multi_leg(&name)
                    .then(|| open(None, Awaits::Response))
                    .flatten(),
            }
        }
    }
}

/// Reads one line with `open` the attempt under way. A line that is not a command is the
/// response awaited: a word of its own, whether it reads as base64 or not. With more words
/// than one it is only that for a LOGIN password, or with `dropped`: the engine never
/// processes the line, so nothing else would record it.
pub(crate) fn read(open: Option<&Attempt>, line: &Text<'_>, dropped: bool) -> Reading {
    if let Some(arguments) = auth_arguments(line.bytes) {
        return read_auth(arguments, line);
    }
    let Some(open) = open else {
        return Reading::plain(None);
    };
    let bytes = trim(line.bytes);
    if bytes.is_empty() {
        return Reading::plain(Some(open.clone()));
    }
    if bytes == b"*" || is_verb(bytes) {
        return Reading::plain(None);
    }
    let one_word = !bytes.iter().any(|&b| is_blank(b));
    if !one_word && !dropped && open.awaits != Awaits::Password {
        return Reading::plain(None);
    }
    let whole = line.terminated && !line.truncated;
    let decoded = whole.then(|| auth::decode_b64(bytes).ok()).flatten();
    let response = |found, next| Reading {
        found,
        role: Role::Response,
        next,
    };
    match open.awaits {
        Awaits::Username => {
            let user = auth::text(decoded.as_deref().unwrap_or(bytes));
            response(
                None,
                Some(Attempt {
                    user: Some(user),
                    awaits: Awaits::Password,
                    reported: false,
                    ..open.clone()
                }),
            )
        }
        Awaits::Password => {
            let secret = decoded.map_or_else(|| as_sent(bytes), auth::secret_from_bytes);
            response(found(&open.mechanism, open.user.clone(), secret), None)
        }
        Awaits::Response => {
            let carried = decoded.and_then(|d| auth::carried_secret(&open.mechanism, &d));
            let found = match carried {
                Some((user, s)) => found(&open.mechanism, user, auth::secret_from_bytes(s)),
                None => found(&open.mechanism, open.user.clone(), as_sent(bytes)),
            };
            response(found, multi_leg(&open.mechanism).then(|| open.clone()))
        }
    }
}

/// The lines of `bytes`, and whether each one is terminated.
pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = Text<'_>> {
    bytes
        .split_inclusive(|&b| matches!(b, b'\r' | b'\n'))
        .map(|raw| {
            let terminated = matches!(raw.last(), Some(b'\r' | b'\n'));
            let end = raw.len().saturating_sub(usize::from(terminated));
            Text {
                bytes: raw.get(..end).unwrap_or(&[]),
                terminated,
                truncated: false,
            }
        })
}

/// Some line of `bytes`, read with `open` under way, may hold a secret.
pub(crate) fn holds(open: Option<&Attempt>, bytes: &[u8]) -> bool {
    let mut open = open.cloned();
    lines(bytes).any(|line| {
        let reading = read(open.as_ref(), &line, true);
        open = reading.next.clone();
        reading.secret() || has_argument(line.bytes)
    })
}

/// The first `keep` words of a line, as written.
pub(crate) fn kept(line: &[u8], keep: usize) -> Vec<u8> {
    let mut end = 0usize;
    let mut seen = 0usize;
    let mut inside = false;
    for (i, &b) in line.iter().enumerate() {
        if is_blank(b) {
            inside = false;
        } else {
            if !inside {
                if seen == keep {
                    break;
                }
                seen = seen.saturating_add(1);
                inside = true;
            }
            end = i.saturating_add(1);
        }
    }
    line.get(..end).unwrap_or(&[]).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn whole(bytes: &[u8]) -> Text<'_> {
        Text {
            bytes,
            terminated: true,
            truncated: false,
        }
    }

    #[test]
    fn lines_that_only_look_like_auth_hold_nothing() {
        for line in [
            "Auth me please",
            "Auth tokens are great",
            "Authentication-Results: none",
            "AUTHOR x",
            "AUTH",
            "AUTH PLAIN",
        ] {
            let r = read(None, &whole(line.as_bytes()), false);
            assert!(r.found.is_none() && !r.secret(), "{line}");
        }
    }

    #[test]
    fn a_command_ends_an_attempt_and_is_not_its_response() {
        let open = read(None, &whole(b"AUTH LOGIN"), false).next;
        for line in ["EHLO x", "DATA", "quit", "*"] {
            let r = read(open.as_ref(), &whole(line.as_bytes()), true);
            assert!(!r.secret() && r.next.is_none(), "{line}");
        }
    }

    #[test]
    fn words_are_kept_as_written() {
        assert_eq!(kept(b"  AUTH  plain  secret", 2), b"  AUTH  plain");
        assert_eq!(kept(b"AUTH secret", 1), b"AUTH");
        assert_eq!(kept(b"AUTH", 2), b"AUTH");
    }

    proptest! {
        #[test]
        fn reading_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300), cut: bool) {
            let mut open = None;
            for line in lines(&bytes) {
                let r = read(open.as_ref(), &Text { truncated: cut, ..line }, cut);
                open = r.next;
            }
            let _ = holds(open.as_ref(), &bytes);
            let _ = kept(&bytes, 2);
        }
    }
}
