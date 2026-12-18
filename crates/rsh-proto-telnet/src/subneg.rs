//! Parsing of client subnegotiations: terminal type, window size, terminal speed, X display,
//! environment (RFC 1572 and the older RFC 1408), linemode.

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
        /// First payload byte (`MODE` 1, `FORWARDMASK` 2, `SLC` 3, or a `DO`/`WILL`...).
        command: u8,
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
        TelnetOption::LINEMODE => match data.first() {
            Some(&c) => SubnegInfo::Linemode { command: c },
            None => SubnegInfo::Other,
        },
        _ => SubnegInfo::Other,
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
}
