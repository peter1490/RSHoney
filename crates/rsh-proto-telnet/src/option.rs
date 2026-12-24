//! Telnet option codes and the RFC 1143 "Q method" negotiation state machine.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `IAC`.
pub const IAC: u8 = 255;
/// `DONT`.
pub const DONT: u8 = 254;
/// `DO`.
pub const DO: u8 = 253;
/// `WONT`.
pub const WONT: u8 = 252;
/// `WILL`.
pub const WILL: u8 = 251;
/// `SB`.
pub const SB: u8 = 250;
/// `GA`.
pub const GA: u8 = 249;
/// `EL`.
pub const EL: u8 = 248;
/// `EC`.
pub const EC: u8 = 247;
/// `AYT`.
pub const AYT: u8 = 246;
/// `AO`.
pub const AO: u8 = 245;
/// `IP`.
pub const IP: u8 = 244;
/// `BRK`.
pub const BRK: u8 = 243;
/// `DM`.
pub const DM: u8 = 242;
/// `NOP`.
pub const NOP: u8 = 241;
/// `SE`.
pub const SE: u8 = 240;
/// `EOR` (RFC 885).
pub const EOR: u8 = 239;
/// `ABORT` (RFC 1184).
pub const ABORT: u8 = 238;
/// `SUSP` (RFC 1184).
pub const SUSP: u8 = 237;
/// `xEOF` (RFC 1184).
pub const XEOF: u8 = 236;

/// IANA names of Telnet options, as written in personas.
const NAMES: &[(u8, &str)] = &[
    (0, "binary"),
    (1, "echo"),
    (2, "rcp"),
    (3, "sga"),
    (4, "nams"),
    (5, "status"),
    (6, "timing_mark"),
    (7, "rcte"),
    (8, "naol"),
    (9, "naop"),
    (10, "naocrd"),
    (11, "naohts"),
    (12, "naohtd"),
    (13, "naoffd"),
    (14, "naovts"),
    (15, "naovtd"),
    (16, "naolfd"),
    (17, "extend_ascii"),
    (18, "logout"),
    (19, "bm"),
    (20, "det"),
    (21, "supdup"),
    (22, "supdup_output"),
    (23, "send_location"),
    (24, "ttype"),
    (25, "eor"),
    (26, "tuid"),
    (27, "outmrk"),
    (28, "ttyloc"),
    (29, "regime_3270"),
    (30, "x3_pad"),
    (31, "naws"),
    (32, "tspeed"),
    (33, "lflow"),
    (34, "linemode"),
    (35, "xdisploc"),
    (36, "environ"),
    (37, "authentication"),
    (38, "encrypt"),
    (39, "new_environ"),
    (40, "tn3270e"),
    (41, "xauth"),
    (42, "charset"),
    (43, "rsp"),
    (44, "com_port"),
    (45, "suppress_local_echo"),
    (46, "start_tls"),
    (47, "kermit"),
    (48, "send_url"),
    (49, "forward_x"),
    (138, "pragma_logon"),
    (139, "sspi_logon"),
    (140, "pragma_heartbeat"),
    (255, "exopl"),
];

/// A Telnet option, written in personas by IANA name (`echo`, `ttype`, `new_environ`) or number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TelnetOption(pub u8);

impl TelnetOption {
    /// `BINARY` (RFC 856).
    pub const BINARY: Self = Self(0);
    /// `ECHO`.
    pub const ECHO: Self = Self(1);
    pub const STATUS: Self = Self(5);
    /// `SUPPRESS-GO-AHEAD`.
    pub const SGA: Self = Self(3);
    /// `TERMINAL-TYPE`.
    pub const TTYPE: Self = Self(24);
    /// `NAWS`.
    pub const NAWS: Self = Self(31);
    /// `TERMINAL-SPEED`.
    pub const TSPEED: Self = Self(32);
    /// `LINEMODE`.
    pub const LINEMODE: Self = Self(34);
    /// `X-DISPLAY-LOCATION`.
    pub const XDISPLOC: Self = Self(35);
    /// Old `ENVIRON` (RFC 1408).
    pub const ENVIRON: Self = Self(36);
    /// `AUTHENTICATION` (RFC 2941).
    pub const AUTHENTICATION: Self = Self(37);
    /// `ENCRYPT` (RFC 2946).
    pub const ENCRYPT: Self = Self(38);
    /// `NEW-ENVIRON` (RFC 1572).
    pub const NEW_ENVIRON: Self = Self(39);
    /// `CHARSET` (RFC 2066).
    pub const CHARSET: Self = Self(42);
    /// `START_TLS` (draft-altman-telnet-starttls).
    pub const START_TLS: Self = Self(46);

    /// The IANA name, if the option has one.
    pub fn name(self) -> Option<&'static str> {
        NAMES.iter().find(|(c, _)| *c == self.0).map(|(_, n)| *n)
    }

    /// Parses a name or a decimal number.
    pub fn parse(s: &str) -> Option<Self> {
        if let Some((c, _)) = NAMES.iter().find(|(_, n)| *n == s) {
            return Some(Self(*c));
        }
        s.parse::<u8>().ok().map(Self)
    }
}

impl fmt::Debug for TelnetOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for TelnetOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "{}", self.0),
        }
    }
}

impl Serialize for TelnetOption {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.name() {
            Some(n) => s.serialize_str(n),
            None => s.serialize_u8(self.0),
        }
    }
}

impl<'de> Deserialize<'de> for TelnetOption {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(u8),
            Name(String),
        }
        match Raw::deserialize(d)? {
            Raw::Num(n) => Ok(Self(n)),
            Raw::Name(s) => Self::parse(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown Telnet option {s:?}"))),
        }
    }
}

/// A negotiation verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    /// `WILL`.
    Will,
    /// `WONT`.
    Wont,
    /// `DO`.
    Do,
    /// `DONT`.
    Dont,
}

impl Verb {
    /// The command byte.
    pub fn byte(self) -> u8 {
        match self {
            Self::Will => WILL,
            Self::Wont => WONT,
            Self::Do => DO,
            Self::Dont => DONT,
        }
    }

    /// From a command byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            WILL => Some(Self::Will),
            WONT => Some(Self::Wont),
            DO => Some(Self::Do),
            DONT => Some(Self::Dont),
            _ => None,
        }
    }
}

/// How the product answers a request for an option.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// Agree (`DO` to `WILL`, `WILL` to `DO`).
    Accept,
    /// Refuse (`DONT` / `WONT`).
    #[default]
    Refuse,
    /// Send nothing (some embedded stacks never answer).
    Ignore,
    /// Answered positively every time and never kept as enabled: the client's `DO` gets
    /// `WILL`, its `WILL` gets `DO`, again and again (a timing mark). The option's
    /// `on_*_enabled` items are sent too.
    Always,
    /// No answer and no change of state, but the option's `on_*_enabled` items are sent
    /// each time (a server that reacts to an option without agreeing to it).
    Silent,
}

/// Which side of an option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// The server performs the option (`WILL`/`WONT` sent by us, `DO`/`DONT` received).
    Local,
    /// The client performs the option (`WILL`/`WONT` received, `DO`/`DONT` sent by us).
    Remote,
}

/// RFC 1143 option state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QState {
    /// Disabled.
    #[default]
    No,
    /// Enabled.
    Yes,
    /// We asked to disable and wait for the answer.
    WantNo,
    /// We asked to enable and wait for the answer.
    WantYes,
}

#[derive(Clone, Copy, Debug, Default)]
struct Q {
    state: QState,
    opposite: bool,
    /// Taken as agreed without an answer (see [`OptionTable::assume_remote`]).
    assumed: bool,
}

/// What a received negotiation produced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Verb to send back for the same option.
    pub reply: Option<Verb>,
    /// The option became enabled (`Some(true)`) or disabled (`Some(false)`).
    pub changed: Option<bool>,
    /// The peer violated the protocol (answered a request it should not have).
    pub violation: bool,
}

/// RFC 1143 state for all 256 options on both sides.
pub(crate) struct OptionTable {
    local: [Q; 256],
    remote: [Q; 256],
}

impl Default for OptionTable {
    fn default() -> Self {
        Self {
            local: [Q::default(); 256],
            remote: [Q::default(); 256],
        }
    }
}

fn positive(side: Side) -> Verb {
    match side {
        Side::Local => Verb::Will,
        Side::Remote => Verb::Do,
    }
}

fn negative(side: Side) -> Verb {
    match side {
        Side::Local => Verb::Wont,
        Side::Remote => Verb::Dont,
    }
}

impl OptionTable {
    fn q(&mut self, side: Side, opt: u8) -> &mut Q {
        match side {
            Side::Local => &mut self.local[usize::from(opt)],
            Side::Remote => &mut self.remote[usize::from(opt)],
        }
    }

    /// State of an option.
    pub fn state(&self, side: Side, opt: u8) -> QState {
        match side {
            Side::Local => self.local[usize::from(opt)].state,
            Side::Remote => self.remote[usize::from(opt)].state,
        }
    }

    /// Whether an option is enabled.
    pub fn enabled(&self, side: Side, opt: u8) -> bool {
        self.state(side, opt) == QState::Yes
    }

    /// Whether an option still applies to what the peer sends: enabled, or asked to be
    /// disabled and not yet confirmed.
    pub fn in_force(&self, side: Side, opt: u8) -> bool {
        matches!(self.state(side, opt), QState::Yes | QState::WantNo)
    }

    /// A `WILL`/`WONT`/`DO`/`DONT` received from the peer; `answer` is the policy for a new
    /// request.
    pub fn receive(&mut self, verb: Verb, opt: u8, answer: Answer) -> Outcome {
        let (side, enable) = match verb {
            Verb::Will => (Side::Remote, true),
            Verb::Wont => (Side::Remote, false),
            Verb::Do => (Side::Local, true),
            Verb::Dont => (Side::Local, false),
        };
        let q = self.q(side, opt);
        let mut o = Outcome::default();
        if std::mem::take(&mut q.assumed) && enable {
            // The offer comes after the server went on without it: refused.
            q.state = QState::No;
            o.reply = Some(negative(side));
            o.changed = Some(false);
            return o;
        }
        if enable {
            match (q.state, q.opposite) {
                (QState::No, _) => match answer {
                    Answer::Accept => {
                        q.state = QState::Yes;
                        o.reply = Some(positive(side));
                        o.changed = Some(true);
                    }
                    Answer::Refuse => o.reply = Some(negative(side)),
                    // Handled by the engine before the table is asked.
                    Answer::Ignore | Answer::Always | Answer::Silent => {}
                },
                (QState::Yes, _) => {}
                (QState::WantNo, false) => {
                    q.state = QState::No;
                    o.violation = true;
                }
                (QState::WantNo, true) => {
                    q.state = QState::Yes;
                    q.opposite = false;
                    o.violation = true;
                    o.changed = Some(true);
                }
                (QState::WantYes, false) => {
                    q.state = QState::Yes;
                    o.changed = Some(true);
                }
                (QState::WantYes, true) => {
                    q.state = QState::WantNo;
                    q.opposite = false;
                    o.reply = Some(negative(side));
                }
            }
        } else {
            match (q.state, q.opposite) {
                (QState::No, _) => {}
                (QState::Yes, _) => {
                    q.state = QState::No;
                    o.reply = Some(negative(side));
                    o.changed = Some(false);
                }
                (QState::WantNo, false) => {
                    q.state = QState::No;
                    o.changed = Some(false);
                }
                (QState::WantNo, true) => {
                    q.state = QState::WantYes;
                    q.opposite = false;
                    o.reply = Some(positive(side));
                }
                (QState::WantYes, _) => {
                    q.state = QState::No;
                    q.opposite = false;
                }
            }
        }
        o
    }

    /// Takes a remote option that is still being asked for as agreed, with nothing sent.
    /// Its `WILL`, if it comes after all, is refused.
    pub fn assume_remote(&mut self, opt: u8) {
        let q = self.q(Side::Remote, opt);
        if q.state == QState::WantYes && !q.opposite {
            q.state = QState::Yes;
            q.assumed = true;
        }
    }

    /// We ask to enable (`true`) or disable an option on one side. Returns the verb to send,
    /// if the state machine sends one.
    pub fn request(&mut self, side: Side, opt: u8, enable: bool) -> Option<Verb> {
        let q = self.q(side, opt);
        q.assumed = false;
        if enable {
            match (q.state, q.opposite) {
                (QState::No, _) => {
                    q.state = QState::WantYes;
                    Some(positive(side))
                }
                (QState::WantNo, false) => {
                    q.opposite = true;
                    None
                }
                (QState::WantYes, true) => {
                    q.opposite = false;
                    None
                }
                _ => None,
            }
        } else {
            match (q.state, q.opposite) {
                (QState::Yes, _) => {
                    q.state = QState::WantNo;
                    Some(negative(side))
                }
                (QState::WantNo, true) => {
                    q.opposite = false;
                    None
                }
                (QState::WantYes, false) => {
                    q.opposite = true;
                    None
                }
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        assert_eq!(TelnetOption::parse("ttype"), Some(TelnetOption(24)));
        assert_eq!(TelnetOption::parse("200"), Some(TelnetOption(200)));
        assert_eq!(TelnetOption(39).to_string(), "new_environ");
        assert_eq!(TelnetOption(200).to_string(), "200");
        assert!(TelnetOption::parse("nope").is_none());
    }

    #[test]
    fn an_assumed_option_is_refused_when_offered_late() {
        let mut t = OptionTable::default();
        assert_eq!(t.request(Side::Remote, 1, true), Some(Verb::Do));
        t.assume_remote(1);
        assert!(t.enabled(Side::Remote, 1));
        let o = t.receive(Verb::Will, 1, Answer::Refuse);
        assert_eq!(o.reply, Some(Verb::Dont));
        assert!(!t.enabled(Side::Remote, 1));
        assert_eq!(
            t.receive(Verb::Will, 1, Answer::Refuse).reply,
            Some(Verb::Dont)
        );

        let mut t = OptionTable::default();
        t.request(Side::Remote, 1, true);
        t.assume_remote(1);
        assert_eq!(
            t.receive(Verb::Wont, 1, Answer::Refuse).reply,
            Some(Verb::Dont)
        );
        assert_eq!(t.receive(Verb::Wont, 1, Answer::Refuse).reply, None);

        // Nothing was asked: nothing is assumed.
        let mut t = OptionTable::default();
        t.assume_remote(1);
        assert!(!t.enabled(Side::Remote, 1));
    }

    #[test]
    fn our_request_then_acceptance() {
        let mut t = OptionTable::default();
        assert_eq!(t.request(Side::Local, 1, true), Some(Verb::Will));
        assert_eq!(t.state(Side::Local, 1), QState::WantYes);
        // A second request while waiting sends nothing.
        assert_eq!(t.request(Side::Local, 1, true), None);
        let o = t.receive(Verb::Do, 1, Answer::Refuse);
        assert_eq!(
            o,
            Outcome {
                reply: None,
                changed: Some(true),
                violation: false
            }
        );
        assert!(t.enabled(Side::Local, 1));
        // Repeated DO: no answer (no loop).
        assert_eq!(t.receive(Verb::Do, 1, Answer::Refuse), Outcome::default());
    }

    #[test]
    fn peer_request_by_policy() {
        let mut t = OptionTable::default();
        assert_eq!(
            t.receive(Verb::Will, 24, Answer::Accept).reply,
            Some(Verb::Do)
        );
        assert!(t.enabled(Side::Remote, 24));
        assert_eq!(
            t.receive(Verb::Will, 31, Answer::Refuse).reply,
            Some(Verb::Dont)
        );
        assert!(!t.enabled(Side::Remote, 31));
        assert_eq!(t.receive(Verb::Will, 32, Answer::Ignore).reply, None);
        // WONT for an enabled option is acknowledged with DONT.
        let o = t.receive(Verb::Wont, 24, Answer::Accept);
        assert_eq!((o.reply, o.changed), (Some(Verb::Dont), Some(false)));
        // WONT for a disabled option is ignored.
        assert_eq!(
            t.receive(Verb::Wont, 24, Answer::Accept),
            Outcome::default()
        );
    }

    #[test]
    fn refused_request_and_queue() {
        let mut t = OptionTable::default();
        assert_eq!(t.request(Side::Remote, 31, true), Some(Verb::Do));
        let o = t.receive(Verb::Wont, 31, Answer::Accept);
        assert_eq!(o, Outcome::default());
        assert_eq!(t.state(Side::Remote, 31), QState::No);
        // Enable, then ask to disable and re-enable while waiting: the queue bit.
        t.request(Side::Remote, 3, true);
        t.receive(Verb::Will, 3, Answer::Accept);
        assert_eq!(t.request(Side::Remote, 3, false), Some(Verb::Dont));
        assert_eq!(t.request(Side::Remote, 3, true), None);
        let o = t.receive(Verb::Wont, 3, Answer::Accept);
        assert_eq!(o.reply, Some(Verb::Do));
        assert_eq!(t.state(Side::Remote, 3), QState::WantYes);
    }

    #[test]
    fn protocol_violations() {
        let mut t = OptionTable::default();
        t.request(Side::Local, 1, true);
        t.receive(Verb::Do, 1, Answer::Accept);
        t.request(Side::Local, 1, false);
        // DO while we wait for DONT: a violation, option ends disabled.
        let o = t.receive(Verb::Do, 1, Answer::Accept);
        assert!(o.violation);
        assert_eq!(t.state(Side::Local, 1), QState::No);
    }
}
