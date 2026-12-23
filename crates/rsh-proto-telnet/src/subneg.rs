//! Parsing of client subnegotiations: terminal type, window size, terminal speed, X display,
//! environment (RFC 1572 and the older RFC 1408), linemode, authentication (RFC 2941) and
//! encryption (RFC 2946).

use serde::{Deserialize, Serialize};

use crate::option::TelnetOption;

/// Most environment variables kept from one subnegotiation.
pub const MAX_ENV_VARS: usize = 64;
/// Longest name or value kept.
pub const MAX_ENV_TEXT: usize = 512;

/// Kind of an environment entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvKind {
    /// `VAR` (well-known variable).
    Var,
    /// `USERVAR`.
    Uservar,
}

/// One environment entry as sent (raw bytes; values may be absent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    /// `VAR` or `USERVAR`.
    pub kind: EnvKind,
    /// Name bytes.
    pub name: Vec<u8>,
    /// Value bytes, when a `VALUE` followed.
    pub value: Option<Vec<u8>>,
}

/// The environment subnegotiation command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvCommand {
    /// `IS` (answer to `SEND`).
    Is,
    /// `SEND` (a request: unusual from a client).
    Send,
    /// `INFO` (unsolicited update).
    Info,
    /// Anything else.
    Other(u8),
}

/// Most type pairs or encryption types kept from one subnegotiation.
pub const MAX_MECHANISMS: usize = 32;
/// Longest forward mask (RFC 1184 §2.3).
const MAX_FORWARDMASK: usize = 32;

/// An authentication command (RFC 2941 §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthCommand {
    /// `IS`: the client's choice and its token.
    Is,
    /// `SEND` (the server's list: unusual from a client).
    Send,
    /// `REPLY`.
    Reply,
    /// `NAME`: the remote user.
    Name,
    /// Anything else.
    Other(u8),
}

/// An authentication type and its modifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPair {
    /// Type byte.
    pub kind: u8,
    /// Name of the type in RFC 2941 (`type-N` for others).
    pub mechanism: String,
    /// Modifier byte (direction, mutual, encryption, credential forwarding).
    pub modifiers: u8,
}

/// An encryption command (RFC 2946 §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptCommand {
    /// `IS`.
    Is,
    /// `SUPPORT`: the types the sender can use.
    Support,
    /// `REPLY`.
    Reply,
    /// `START`.
    Start,
    /// `END`.
    End,
    /// `REQUEST-START`.
    RequestStart,
    /// `REQUEST-END`.
    RequestEnd,
    /// `ENC_KEYID`.
    EncKeyid,
    /// `DEC_KEYID`.
    DecKeyid,
    /// Anything else.
    Other(u8),
}

/// The name of an authentication type.
pub fn auth_type_name(kind: u8) -> String {
    let name = match kind {
        0 => "null",
        1 => "kerberos4",
        2 => "kerberos5",
        3 => "spx",
        4 => "mink",
        5 => "srp",
        6 => "rsa",
        7 => "ssl",
        10 => "loki",
        11 => "ssa",
        12 => "kea_sj",
        13 => "kea_sj_integ",
        14 => "dss",
        15 => "ntlm",
        other => return format!("type-{other}"),
    };
    name.to_owned()
}

fn encrypt_type_name(kind: u8) -> String {
    let name = match kind {
        0 => "null",
        1 => "des_cfb64",
        2 => "des_ofb64",
        3 => "des3_cfb64",
        4 => "des3_ofb64",
        8 => "cast5_40_cfb64",
        9 => "cast5_40_ofb64",
        10 => "cast128_cfb64",
        11 => "cast128_ofb64",
        other => return format!("type-{other}"),
    };
    name.to_owned()
}

/// What a subnegotiation said.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SubnegInfo {
    /// `TERMINAL-TYPE IS name` (RFC 1091).
    TerminalType {
        /// `IS` is 0, `SEND` 1.
        command: u8,
        /// Name (lossy UTF-8).
        name: String,
    },
    /// `NAWS` (RFC 1073).
    WindowSize {
        /// Columns.
        cols: u16,
        /// Rows.
        rows: u16,
    },
    /// `TERMINAL-SPEED IS tx,rx` (RFC 1079).
    TerminalSpeed {
        /// `IS` is 0.
        command: u8,
        /// Text as sent.
        text: String,
    },
    /// `X-DISPLAY-LOCATION IS host:display` (RFC 1096).
    XDisplay {
        /// `IS` is 0.
        command: u8,
        /// Text as sent.
        text: String,
    },
    /// `NEW-ENVIRON` (RFC 1572) or old `ENVIRON` (RFC 1408).
    Environment {
        /// The old option (36) rather than `NEW-ENVIRON` (39).
        old: bool,
        /// Command.
        command: EnvCommand,
        /// Entries, at most [`MAX_ENV_VARS`].
        vars: Vec<EnvVar>,
    },
    /// `LINEMODE` (RFC 1184): the sub-command byte.
    Linemode {
        /// First payload byte (`MODE` 1, `SLC` 3, or the `DO`/`DONT`/`WILL`/`WONT` of
        /// `FORWARDMASK`).
        command: u8,
        /// The mask (at most 32 octets, empty in an answer) when this is about
        /// `FORWARDMASK`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forwardmask: Option<Vec<u8>>,
    },
    /// `AUTHENTICATION` (RFC 2941). The whole payload is in the event.
    Authentication {
        /// Command.
        command: AuthCommand,
        /// The type pair of `IS` and `REPLY`, the list of `SEND` (at most
        /// [`MAX_MECHANISMS`]).
        pairs: Vec<AuthPair>,
        /// The user of `NAME`.
        name: Option<String>,
        /// Bytes of mechanism data after the pair.
        data_len: usize,
    },
    /// `ENCRYPT` (RFC 2946). The whole payload is in the event.
    Encryption {
        /// Command.
        command: EncryptCommand,
        /// The types of `SUPPORT`, the type of `IS` and `REPLY` (at most
        /// [`MAX_MECHANISMS`]).
        types: Vec<String>,
        /// Bytes after the command and type: initial data or a key identifier.
        data_len: usize,
    },
    /// Malformed or unknown.
    Other,
}

fn text(b: &[u8]) -> String {
    let b = b.get(..b.len().min(MAX_ENV_TEXT)).unwrap_or(&[]);
    String::from_utf8_lossy(b).into_owned()
}

/// Parses a subnegotiation payload.
pub fn parse(option: TelnetOption, data: &[u8]) -> SubnegInfo {
    match option {
        TelnetOption::TTYPE => match data.split_first() {
            Some((&cmd, rest)) => SubnegInfo::TerminalType {
                command: cmd,
                name: text(rest),
            },
            None => SubnegInfo::Other,
        },
        TelnetOption::NAWS => match data {
            [c1, c2, r1, r2] => SubnegInfo::WindowSize {
                cols: u16::from_be_bytes([*c1, *c2]),
                rows: u16::from_be_bytes([*r1, *r2]),
            },
            _ => SubnegInfo::Other,
        },
        TelnetOption::TSPEED => match data.split_first() {
            Some((&cmd, rest)) => SubnegInfo::TerminalSpeed {
                command: cmd,
                text: text(rest),
            },
            None => SubnegInfo::Other,
        },
        TelnetOption::XDISPLOC => match data.split_first() {
            Some((&cmd, rest)) => SubnegInfo::XDisplay {
                command: cmd,
                text: text(rest),
            },
            None => SubnegInfo::Other,
        },
        TelnetOption::NEW_ENVIRON | TelnetOption::ENVIRON => match data.split_first() {
            Some((&cmd, rest)) => SubnegInfo::Environment {
                old: option == TelnetOption::ENVIRON,
                command: match cmd {
                    0 => EnvCommand::Is,
                    1 => EnvCommand::Send,
                    2 => EnvCommand::Info,
                    c => EnvCommand::Other(c),
                },
                vars: parse_env(rest),
            },
            None => SubnegInfo::Other,
        },
        TelnetOption::LINEMODE => match data {
            [
                verb @ crate::option::WILL..=crate::option::DONT,
                2,
                mask @ ..,
            ] => SubnegInfo::Linemode {
                command: *verb,
                forwardmask: Some(mask.get(..MAX_FORWARDMASK).unwrap_or(mask).to_vec()),
            },
            [c, ..] => SubnegInfo::Linemode {
                command: *c,
                forwardmask: None,
            },
            [] => SubnegInfo::Other,
        },
        TelnetOption::AUTHENTICATION => parse_authentication(data),
        TelnetOption::ENCRYPT => parse_encryption(data),
        _ => SubnegInfo::Other,
    }
}

fn parse_authentication(data: &[u8]) -> SubnegInfo {
    let Some((&byte, rest)) = data.split_first() else {
        return SubnegInfo::Other;
    };
    let command = match byte {
        0 => AuthCommand::Is,
        1 => AuthCommand::Send,
        2 => AuthCommand::Reply,
        3 => AuthCommand::Name,
        other => AuthCommand::Other(other),
    };
    let pair = |p: &[u8]| match p {
        [kind, modifiers] => Some(AuthPair {
            kind: *kind,
            mechanism: auth_type_name(*kind),
            modifiers: *modifiers,
        }),
        _ => None,
    };
    let (pairs, name, data_len) = match command {
        AuthCommand::Is | AuthCommand::Reply => (
            rest.get(..2).and_then(pair).into_iter().collect(),
            None,
            rest.len().saturating_sub(2),
        ),
        AuthCommand::Send => (
            rest.chunks_exact(2)
                .take(MAX_MECHANISMS)
                .filter_map(pair)
                .collect(),
            None,
            0,
        ),
        AuthCommand::Name => (Vec::new(), Some(text(rest)), 0),
        AuthCommand::Other(_) => (Vec::new(), None, rest.len()),
    };
    SubnegInfo::Authentication {
        command,
        pairs,
        name,
        data_len,
    }
}

fn parse_encryption(data: &[u8]) -> SubnegInfo {
    let Some((&byte, rest)) = data.split_first() else {
        return SubnegInfo::Other;
    };
    let command = match byte {
        0 => EncryptCommand::Is,
        1 => EncryptCommand::Support,
        2 => EncryptCommand::Reply,
        3 => EncryptCommand::Start,
        4 => EncryptCommand::End,
        5 => EncryptCommand::RequestStart,
        6 => EncryptCommand::RequestEnd,
        7 => EncryptCommand::EncKeyid,
        8 => EncryptCommand::DecKeyid,
        other => EncryptCommand::Other(other),
    };
    let (types, data_len) = match command {
        EncryptCommand::Support => (
            rest.iter()
                .take(MAX_MECHANISMS)
                .map(|&t| encrypt_type_name(t))
                .collect(),
            0,
        ),
        EncryptCommand::Is | EncryptCommand::Reply => (
            rest.first()
                .map(|&t| encrypt_type_name(t))
                .into_iter()
                .collect(),
            rest.len().saturating_sub(1),
        ),
        _ => (Vec::new(), rest.len()),
    };
    SubnegInfo::Encryption {
        command,
        types,
        data_len,
    }
}

const VAR: u8 = 0;
const VALUE: u8 = 1;
const ESC: u8 = 2;
const USERVAR: u8 = 3;

/// Parses `(VAR|USERVAR name [VALUE value])*` with `ESC` quoting. Bytes before the first type
/// byte are ignored. Old-`ENVIRON` clients that swap `VAR` and `VALUE` (RFC 1571) are parsed
/// with the RFC 1572 codes; the raw payload is kept in the event for re-interpretation.
fn parse_env(data: &[u8]) -> Vec<EnvVar> {
    let mut vars: Vec<EnvVar> = Vec::new();
    // 0 = before any entry, 1 = in a name, 2 = in a value.
    let mut field = 0u8;
    let mut cur: Option<EnvVar> = None;
    let mut i = 0usize;
    let push = |vars: &mut Vec<EnvVar>, cur: &mut Option<EnvVar>| {
        if let Some(v) = cur.take()
            && vars.len() < MAX_ENV_VARS
        {
            vars.push(v);
        }
    };
    while let Some(&b) = data.get(i) {
        i = i.saturating_add(1);
        match b {
            VAR | USERVAR => {
                push(&mut vars, &mut cur);
                cur = Some(EnvVar {
                    kind: if b == VAR {
                        EnvKind::Var
                    } else {
                        EnvKind::Uservar
                    },
                    name: Vec::new(),
                    value: None,
                });
                field = 1;
            }
            VALUE => {
                if let Some(v) = cur.as_mut() {
                    v.value = Some(Vec::new());
                    field = 2;
                }
            }
            _ => {
                let byte = if b == ESC {
                    let Some(&n) = data.get(i) else { break };
                    i = i.saturating_add(1);
                    n
                } else {
                    b
                };
                if let Some(v) = cur.as_mut() {
                    let target = match field {
                        1 => Some(&mut v.name),
                        2 => v.value.as_mut(),
                        _ => None,
                    };
                    if let Some(t) = target
                        && t.len() < MAX_ENV_TEXT
                    {
                        t.push(byte);
                    }
                }
            }
        }
    }
    push(&mut vars, &mut cur);
    vars
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_type_and_window() {
        assert_eq!(
            parse(TelnetOption::TTYPE, b"\x00XTERM-256COLOR"),
            SubnegInfo::TerminalType {
                command: 0,
                name: "XTERM-256COLOR".into()
            }
        );
        assert_eq!(
            parse(TelnetOption::NAWS, &[0, 80, 0, 24]),
            SubnegInfo::WindowSize { cols: 80, rows: 24 }
        );
        assert_eq!(parse(TelnetOption::NAWS, &[0, 80, 0]), SubnegInfo::Other);
        assert_eq!(
            parse(TelnetOption::TSPEED, b"\x0038400,38400"),
            SubnegInfo::TerminalSpeed {
                command: 0,
                text: "38400,38400".into()
            }
        );
    }

    #[test]
    fn environment() {
        let data =
            b"\x00\x00USER\x01-froot\x03TZ\x01UTC\x00DISPLAY\x00EMPTY\x01\x00A\x02\x01B\x01v";
        let SubnegInfo::Environment { old, command, vars } = parse(TelnetOption::NEW_ENVIRON, data)
        else {
            panic!("not env");
        };
        assert!(!old);
        assert_eq!(command, EnvCommand::Is);
        type Flat<'a> = (EnvKind, &'a [u8], Option<&'a [u8]>);
        let flat: Vec<Flat<'_>> = vars
            .iter()
            .map(|v| (v.kind, v.name.as_slice(), v.value.as_deref()))
            .collect();
        assert_eq!(
            flat,
            vec![
                (EnvKind::Var, &b"USER"[..], Some(&b"-froot"[..])),
                (EnvKind::Uservar, &b"TZ"[..], Some(&b"UTC"[..])),
                (EnvKind::Var, &b"DISPLAY"[..], None),
                (EnvKind::Var, &b"EMPTY"[..], Some(&b""[..])),
                (EnvKind::Var, &b"A\x01B"[..], Some(&b"v"[..])),
            ]
        );
    }

    /// The command and type codes of RFC 2941 §1 and RFC 2946 §1.
    #[test]
    fn authentication_and_encryption() {
        // SEND with two pairs, as in RFC 2941: Kerberos 5 mutual, then Kerberos 4.
        let SubnegInfo::Authentication { command, pairs, .. } =
            parse(TelnetOption::AUTHENTICATION, &[1, 2, 2, 1, 0])
        else {
            panic!("not authentication");
        };
        assert_eq!(command, AuthCommand::Send);
        let flat: Vec<(&str, u8)> = pairs
            .iter()
            .map(|p| (p.mechanism.as_str(), p.modifiers))
            .collect();
        assert_eq!(flat, [("kerberos5", 2), ("kerberos4", 0)]);
        assert_eq!(
            parse(TelnetOption::AUTHENTICATION, b"\x03joe"),
            SubnegInfo::Authentication {
                command: AuthCommand::Name,
                pairs: Vec::new(),
                name: Some("joe".into()),
                data_len: 0,
            }
        );
        assert_eq!(
            parse(TelnetOption::ENCRYPT, &[1, 1, 2, 9, 200]),
            SubnegInfo::Encryption {
                command: EncryptCommand::Support,
                types: ["des_cfb64", "des_ofb64", "cast5_40_ofb64", "type-200"]
                    .map(String::from)
                    .to_vec(),
                data_len: 0,
            }
        );
        // LINEMODE WILL FORWARDMASK, and a DO with a mask that is cut at 32 octets.
        assert_eq!(
            parse(TelnetOption::LINEMODE, &[251, 2]),
            SubnegInfo::Linemode {
                command: 251,
                forwardmask: Some(Vec::new()),
            }
        );
        let mut long = vec![253, 2];
        long.extend([0xff; 40]);
        let SubnegInfo::Linemode { forwardmask, .. } = parse(TelnetOption::LINEMODE, &long) else {
            panic!("not linemode");
        };
        assert_eq!(forwardmask.map(|m| m.len()), Some(32));
    }

    #[test]
    fn environment_is_bounded() {
        let mut data = vec![0u8];
        for _ in 0..1000 {
            data.extend_from_slice(b"\x00N\x01V");
        }
        let SubnegInfo::Environment { vars, .. } = parse(TelnetOption::ENVIRON, &data) else {
            panic!()
        };
        assert_eq!(vars.len(), MAX_ENV_VARS);
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_parse_within_bounds(option in proptest::prelude::any::<u8>(), data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300)) {
            match parse(TelnetOption(option), &data) {
                SubnegInfo::Authentication { pairs, data_len, .. } => {
                    proptest::prop_assert!(pairs.len() <= MAX_MECHANISMS);
                    proptest::prop_assert!(data_len <= data.len());
                }
                SubnegInfo::Encryption { types, data_len, .. } => {
                    proptest::prop_assert!(types.len() <= MAX_MECHANISMS);
                    proptest::prop_assert!(data_len <= data.len());
                }
                SubnegInfo::Linemode { forwardmask: Some(mask), .. } => {
                    proptest::prop_assert!(mask.len() <= MAX_FORWARDMASK);
                }
                _ => {}
            }
        }
    }
}
