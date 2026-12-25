//! The Telnet persona: every byte, ordering, timing and limit an attacker could fingerprint.
//!
//! Fields are required unless documented otherwise, so a persona states the product's
//! behaviour instead of inheriting a default.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::option::{Answer, TelnetOption};
use crate::template::Template;

/// An inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid Telnet persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the field.
    pub path: String,
    /// What is wrong.
    pub reason: String,
}

fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Bytes written in a persona as a hex string (`"ff fb 01"`, spaces allowed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

impl Serialize for HexBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(&compact)
            .map(HexBytes)
            .map_err(|e| serde::de::Error::custom(format!("bad hex {s:?}: {e}")))
    }
}

/// Complete description of one Telnet service as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelnetPersona {
    /// Host identity.
    pub identity: Identity,
    /// Format of `{date}`. Absent: `{date}` renders empty.
    #[serde(default)]
    pub date_format: Option<DateFormat>,
    /// Option negotiation.
    pub negotiation: Negotiation,
    /// Line input and editing.
    pub input: InputRules,
    /// Output conversions.
    pub output: OutputRules,
    /// Text sent after the opening negotiation, before the first prompt. Absent: none.
    #[serde(default)]
    pub banner: Option<Template>,
    /// The login script.
    pub login: LoginRules,
    /// After login.
    pub session: SessionRules,
    /// In-band Telnet commands.
    pub commands: InbandRules,
    /// Limits.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
}

/// Host identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// `{hostname}`.
    pub hostname: String,
}

/// A `time` format description (version 1) and the host clock's offset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DateFormat {
    /// For example `[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] [year]`.
    pub format: String,
    /// Offset from UTC in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl DateFormat {
    /// Renders `now`; empty when the format is invalid (rejected by `validate`).
    pub fn render(&self, now: SystemTime) -> String {
        let secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        let Ok(items) = time::format_description::parse_borrowed::<1>(&self.format) else {
            return String::new();
        };
        let Ok(off) = time::UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
        else {
            return String::new();
        };
        time::OffsetDateTime::from_unix_timestamp(secs)
            .map(|t| t.to_offset(off).format(&items).unwrap_or_default())
            .unwrap_or_default()
    }
}

/// One element sent by the server. Written as a one-key map: `will: echo`,
/// `sb: { option: ttype, hex: "01" }`, `raw: { hex: "fff1" }`, `text: "..."`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OutItemRepr", into = "OutItemRepr")]
pub enum OutItem {
    /// `IAC WILL option` (through the RFC 1143 state machine).
    Will(TelnetOption),
    /// `IAC WONT option`.
    Wont(TelnetOption),
    /// `IAC DO option`.
    Do(TelnetOption),
    /// `IAC DONT option`.
    Dont(TelnetOption),
    /// `IAC SB option <data> IAC SE` (data escaped).
    Sb {
        /// Option.
        option: TelnetOption,
        /// Payload.
        hex: HexBytes,
    },
    /// Bytes sent verbatim (no escaping, no state change).
    Raw {
        /// The bytes.
        hex: HexBytes,
    },
    /// Text (IAC bytes escaped).
    Text(Template),
    /// Items sent only when the options are in the states named. Written
    /// `when: { remote: [tspeed], not_local: [linemode], send: [...] }`.
    When(Box<When>),
    /// The `LINEMODE SLC` answer held back by `linemode.defer_slc`, if there is one.
    DeferredSlc,
}

/// A condition on the option states, and the items sent when it holds. Every list must hold:
/// each `local`/`remote` option enabled, each `not_local`/`not_remote` option not enabled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// Options the server performs (`WILL` agreed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local: Vec<TelnetOption>,
    /// Options the server does not perform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_local: Vec<TelnetOption>,
    /// Options the client performs (`DO` agreed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote: Vec<TelnetOption>,
    /// Options the client does not perform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_remote: Vec<TelnetOption>,
    /// Options the client performs and had offered before the server asked for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_unasked: Vec<TelnetOption>,
    /// Options the client did not offer before the server asked for them (asked and agreed,
    /// or not performed at all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_remote_unasked: Vec<TelnetOption>,
    /// Options the client has not said `WILL` for, whether or not the server agreed to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_will_received: Vec<TelnetOption>,
    /// What is sent.
    pub send: Vec<OutItem>,
}

/// One step of the opening sequence, before the banner. Written as a one-key map: `send: [..]`,
/// `pause_ms: 250`, `await_replies: { quiet_ms: 200, max_ms: 1000 }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OpeningStepRepr", into = "OpeningStepRepr")]
pub enum OpeningStep {
    /// Items sent in one write, in order.
    Send(Vec<OutItem>),
    /// Waits, still answering the client's negotiation.
    PauseMs(u64),
    /// Waits until the client is quiet for `quiet_ms`, at most `max_ms`.
    AwaitReplies {
        /// Silence that ends the wait.
        quiet_ms: u64,
        /// Longest wait.
        max_ms: u64,
    },
    /// Waits until the client has answered what was asked of it.
    AwaitNegotiation {
        /// Options whose offer or request (`WILL`/`DO`) must have been answered.
        answers: Vec<TelnetOption>,
        /// Options that, if the client performs them, must have sent their subnegotiation
        /// (the terminal type: the whole cycle of `ttype_cycle` must have ended).
        subnegotiations: Vec<TelnetOption>,
        /// Wait only if the client performs every one of these; otherwise go on at once.
        if_remote: Vec<TelnetOption>,
        /// Longest wait; absent, only `limits.session_secs` bounds it.
        max_ms: Option<u64>,
    },
    /// Options asked of the client with `DO` and still unanswered are taken as agreed,
    /// with nothing sent: the server goes on as if the client had said `WILL`. A `WILL` that
    /// arrives later is refused with `DONT` each time; a `WONT` is answered with `DONT` once.
    AssumeRemote(Vec<TelnetOption>),
    /// The login program starts here and runs beside the rest of the opening. Input reaches
    /// it only once the opening is over, and `flush_ms` after this step it throws away what it
    /// has been handed (`login.discard_typeahead.first_prompt`): a client that takes longer
    /// than that to finish the opening loses nothing. The first prompt follows the opening by
    /// `prompt_ms` when the opening ended within `flush_ms`, at once otherwise.
    /// `timeouts.login_secs` counts from this step.
    StartLogin {
        /// From this step to the program throwing its input away, in milliseconds.
        flush_ms: u64,
        /// From the end of a quick opening to the first prompt, in milliseconds.
        prompt_ms: u64,
    },
}

/// `sb` item body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SbRepr {
    option: TelnetOption,
    hex: HexBytes,
}

/// `raw` item body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepr {
    hex: HexBytes,
}

/// Serde form of [`OutItem`]: exactly one field set (format-neutral, unlike enum tagging).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutItemRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    will: Option<TelnetOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wont: Option<TelnetOption>,
    #[serde(default, rename = "do", skip_serializing_if = "Option::is_none")]
    do_: Option<TelnetOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dont: Option<TelnetOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sb: Option<SbRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw: Option<RawRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<Template>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    when: Option<Box<When>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deferred_slc: Option<bool>,
}

impl TryFrom<OutItemRepr> for OutItem {
    type Error = String;
    fn try_from(r: OutItemRepr) -> Result<Self, String> {
        let mut found: Vec<OutItem> = Vec::new();
        found.extend(r.will.map(OutItem::Will));
        found.extend(r.wont.map(OutItem::Wont));
        found.extend(r.do_.map(OutItem::Do));
        found.extend(r.dont.map(OutItem::Dont));
        found.extend(r.sb.map(|s| OutItem::Sb {
            option: s.option,
            hex: s.hex,
        }));
        found.extend(r.raw.map(|x| OutItem::Raw { hex: x.hex }));
        found.extend(r.text.map(OutItem::Text));
        found.extend(r.when.map(OutItem::When));
        found.extend(r.deferred_slc.filter(|v| *v).map(|_| OutItem::DeferredSlc));
        match (found.pop(), found.is_empty()) {
            (Some(item), true) => Ok(item),
            _ => Err(
                "an output item needs exactly one of will, wont, do, dont, sb, raw, text, when, \
                 deferred_slc"
                    .into(),
            ),
        }
    }
}

impl From<OutItem> for OutItemRepr {
    fn from(i: OutItem) -> Self {
        let mut r = Self::default();
        match i {
            OutItem::Will(o) => r.will = Some(o),
            OutItem::Wont(o) => r.wont = Some(o),
            OutItem::Do(o) => r.do_ = Some(o),
            OutItem::Dont(o) => r.dont = Some(o),
            OutItem::Sb { option, hex } => r.sb = Some(SbRepr { option, hex }),
            OutItem::Raw { hex } => r.raw = Some(RawRepr { hex }),
            OutItem::Text(t) => r.text = Some(t),
            OutItem::When(w) => r.when = Some(w),
            OutItem::DeferredSlc => r.deferred_slc = Some(true),
        }
        r
    }
}

/// `await_replies` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwaitRepr {
    quiet_ms: u64,
    max_ms: u64,
}

/// `await_negotiation` body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwaitNegotiationRepr {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    answers: Vec<TelnetOption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subnegotiations: Vec<TelnetOption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    if_remote: Vec<TelnetOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_ms: Option<u64>,
}

/// `start_login` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartLoginRepr {
    flush_ms: u64,
    prompt_ms: u64,
}

/// Serde form of [`OpeningStep`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpeningStepRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    send: Option<Vec<OutItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pause_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    await_replies: Option<AwaitRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    await_negotiation: Option<AwaitNegotiationRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assume_remote: Option<Vec<TelnetOption>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_login: Option<StartLoginRepr>,
}

impl TryFrom<OpeningStepRepr> for OpeningStep {
    type Error = String;
    fn try_from(r: OpeningStepRepr) -> Result<Self, String> {
        let mut found: Vec<OpeningStep> = Vec::new();
        found.extend(r.send.map(Self::Send));
        found.extend(r.pause_ms.map(Self::PauseMs));
        found.extend(r.await_replies.map(|a| Self::AwaitReplies {
            quiet_ms: a.quiet_ms,
            max_ms: a.max_ms,
        }));
        found.extend(r.await_negotiation.map(|a| Self::AwaitNegotiation {
            answers: a.answers,
            subnegotiations: a.subnegotiations,
            if_remote: a.if_remote,
            max_ms: a.max_ms,
        }));
        found.extend(r.assume_remote.map(Self::AssumeRemote));
        found.extend(r.start_login.map(|a| Self::StartLogin {
            flush_ms: a.flush_ms,
            prompt_ms: a.prompt_ms,
        }));
        match (found.pop(), found.is_empty()) {
            (Some(step), true) => Ok(step),
            _ => Err(
                "an opening step needs exactly one of send, pause_ms, await_replies, \
                 await_negotiation, assume_remote, start_login"
                    .into(),
            ),
        }
    }
}

impl From<OpeningStep> for OpeningStepRepr {
    fn from(s: OpeningStep) -> Self {
        let mut r = Self::default();
        match s {
            OpeningStep::Send(items) => r.send = Some(items),
            OpeningStep::PauseMs(ms) => r.pause_ms = Some(ms),
            OpeningStep::AwaitReplies { quiet_ms, max_ms } => {
                r.await_replies = Some(AwaitRepr { quiet_ms, max_ms });
            }
            OpeningStep::AwaitNegotiation {
                answers,
                subnegotiations,
                if_remote,
                max_ms,
            } => {
                r.await_negotiation = Some(AwaitNegotiationRepr {
                    answers,
                    subnegotiations,
                    if_remote,
                    max_ms,
                });
            }
            OpeningStep::AssumeRemote(options) => r.assume_remote = Some(options),
            OpeningStep::StartLogin {
                flush_ms,
                prompt_ms,
            } => {
                r.start_login = Some(StartLoginRepr {
                    flush_ms,
                    prompt_ms,
                });
            }
        }
        r
    }
}

/// How one option is answered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionPolicy {
    /// Answer to the client's `DO` (the server performing the option).
    #[serde(default)]
    pub local: Answer,
    /// Answer to the client's `WILL` (the client performing the option).
    #[serde(default)]
    pub remote: Answer,
    /// Sent once the server side becomes enabled.
    #[serde(default)]
    pub on_local_enabled: Vec<OutItem>,
    /// Sent once the client side becomes enabled (e.g. `SB TTYPE SEND`).
    #[serde(default)]
    pub on_remote_enabled: Vec<OutItem>,
    /// Sent instead of `on_remote_enabled` when the client performs the option before the
    /// server has asked for it (a client that speaks first).
    #[serde(default)]
    pub on_remote_enabled_unasked: Option<Vec<OutItem>>,
    /// Sent for each `WONT` of the option from the client, after what the negotiation itself
    /// answers (inetutils offers `SGA` and `ECHO` again when `TIMING-MARK` is refused).
    #[serde(default)]
    pub on_remote_refused: Vec<OutItem>,
    /// The connection ends once the server side becomes enabled (`DO LOGOUT`).
    #[serde(default)]
    pub close_on_local_enabled: bool,
}

/// Option negotiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Negotiation {
    /// The opening sequence, in exact order and grouping.
    pub opening: Vec<OpeningStep>,
    /// Per-option answers.
    pub options: BTreeMap<TelnetOption, OptionPolicy>,
    /// Answers for options not listed.
    pub unlisted: OptionPolicy,
    /// `SB TTYPE SEND` requests sent in total: after each `IS` that differs from the previous
    /// one, the server asks again until this count (RFC 1091 cycling). 0 disables re-asking.
    pub ttype_requests: u8,
    /// `IAC x` (other than `IAC SE` and `IAC IAC`) inside a subnegotiation.
    #[serde(default)]
    pub subneg_iac: SubnegIac,
    /// Subnegotiations for options that are not enabled.
    #[serde(default)]
    pub subneg_when_disabled: DisabledSubneg,
    /// Negotiation beyond `limits.negotiations_per_option`.
    #[serde(default)]
    pub over_budget: OverBudget,
    /// For `await_negotiation.subnegotiations`: the option has answered only once a payload of
    /// it starts with these bytes (e.g. `00`, `IS`). Unlisted: any payload answers.
    #[serde(default)]
    pub answer_prefix: BTreeMap<TelnetOption, HexBytes>,
    /// Fixed answers to client subnegotiations, by payload prefix.
    #[serde(default)]
    pub subneg_replies: Vec<SubnegReply>,
    /// `CHARSET` (RFC 2066) requests from the client. Absent: recorded only.
    #[serde(default)]
    pub charset: Option<CharsetRules>,
    /// `LINEMODE` (RFC 1184) answers. Absent: recorded only.
    #[serde(default)]
    pub linemode: Option<LinemodeRules>,
    /// `START_TLS`: absent, the option's subnegotiations are recorded only.
    #[serde(default)]
    pub start_tls: Option<StartTlsRules>,
    /// `AUTHENTICATION` (RFC 2941) answers. Absent: recorded only.
    #[serde(default)]
    pub authentication: Option<AuthenticationRules>,
    /// The client's negotiation is followed but never answered (the server's own requests
    /// are still sent).
    #[serde(default)]
    pub silent: bool,
    /// How terminal types are asked for. When present, `ttype_requests` is not used.
    #[serde(default)]
    pub ttype_cycle: Option<TtypeCycle>,
    /// Answers to `SB STATUS SEND` (RFC 859). Absent: recorded only.
    #[serde(default)]
    pub status: Option<StatusRules>,
    /// A command framing that differs from RFC 854. Absent: RFC 854.
    #[serde(default)]
    pub framing: Option<SimpleFraming>,
}

/// Terminal type cycling as a server does it: a name it knows ends the cycle; a new unknown
/// name is followed by another `SEND`; a repeated name ends it, after one more `SEND` when the
/// repeated name is not the first one received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtypeCycle {
    /// Terminal type names the server knows, compared without regard to case.
    pub known: Vec<String>,
    /// `SEND` requests at most, the first one included (a bound the server may not have).
    #[serde(default = "default_ttype_max")]
    pub max_requests: u8,
    /// A `TERMINAL-TYPE` payload that is not `IS` ends the cycle, as an answer the server
    /// stops waiting at. Otherwise it is ignored.
    #[serde(default)]
    pub other_answer_ends: bool,
}

fn default_ttype_max() -> u8 {
    64
}

/// `SB STATUS IS`: `WILL n` for each option the server performs and `DO n` for each the client
/// performs, in ascending option order, then the suffixes whose condition holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRules {
    /// Extra entries, sent verbatim inside the subnegotiation.
    #[serde(default)]
    pub suffixes: Vec<StatusSuffix>,
    /// Options asked for and not yet answered are listed as if they were agreed.
    #[serde(default)]
    pub pending: bool,
    /// Options never listed as the client's, whatever their state (inetutils does not keep
    /// `TIMING-MARK` as agreed).
    #[serde(default)]
    pub omit_remote: Vec<TelnetOption>,
}

/// Bytes added to `SB STATUS IS` while an option is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSuffix {
    /// The client performs this option.
    #[serde(default)]
    pub remote: Option<TelnetOption>,
    /// The server performs this option.
    #[serde(default)]
    pub local: Option<TelnetOption>,
    /// The bytes.
    pub hex: HexBytes,
}

/// A framing simpler than RFC 854's, as some small servers parse the stream: `IAC IAC` is a
/// data byte; the listed commands take two bytes; `IAC SB NAWS` takes `naws_payload` bytes
/// more and needs no `IAC SE`; everything else takes three bytes (so the payload of another
/// subnegotiation is data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleFraming {
    /// Command bytes that are followed by nothing.
    pub two_byte_commands: Vec<u8>,
    /// Payload bytes of a window size subnegotiation.
    pub naws_payload: u8,
    /// A sequence of which only part is in a network read is dropped at the end of the read,
    /// except an `IAC` alone, which waits for the next one.
    #[serde(default)]
    pub drop_partial_at_read_end: bool,
}

/// `IAC x` inside a subnegotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubnegIac {
    /// It ends the subnegotiation (reported as malformed) and `x` is processed as a command.
    #[default]
    EndAndProcess,
    /// It ends the subnegotiation (malformed); `x` is dropped.
    EndAndDrop,
    /// Both bytes stay in the payload and the subnegotiation goes on to `IAC SE` (reported
    /// as malformed).
    Keep,
}

/// Subnegotiations for options that are not enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisabledSubneg {
    /// Parsed, recorded, flagged and used (terminal type, window size, environment).
    #[default]
    Use,
    /// Parsed, recorded and flagged, but not used and not answered.
    RecordOnly,
}

/// Negotiation beyond the per-option budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverBudget {
    /// Ignored, no reply.
    #[default]
    Ignore,
    /// `WILL` gets `DONT`, `DO` gets `WONT` (no state change); `WONT` and `DONT` nothing.
    Refuse,
}

/// A fixed answer to a client subnegotiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnegReply {
    /// Option of the client's subnegotiation.
    pub option: TelnetOption,
    /// Payload prefix that selects this answer (empty: any payload).
    #[serde(default)]
    pub prefix: HexBytes,
    /// What is sent.
    pub reply: Vec<OutItem>,
    /// Times it may fire per connection.
    #[serde(default = "one_u32")]
    pub max_times: u32,
}

fn one_u32() -> u32 {
    1
}

/// The answer to a client that sends an authentication token. Nothing is verified: the server
/// asks with `SB AUTHENTICATION SEND` (an `on_remote_enabled` item), records what comes back
/// and answers this.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationRules {
    /// What follows the client's type pair in `SB AUTHENTICATION REPLY`, typically the
    /// mechanism's refusal code and a reason.
    pub reply: HexBytes,
    /// `IS` messages answered per connection.
    #[serde(default = "one_u32")]
    pub max_answers: u32,
}

/// Answers to `CHARSET REQUEST`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharsetRules {
    /// Character sets the server accepts, in its order of preference (compared without
    /// case). The first one the client offers is `ACCEPTED`; none: `REJECTED`.
    pub accept: Vec<String>,
    /// Requests answered per connection (later ones are recorded only).
    #[serde(default = "one_u32")]
    pub max_answers: u32,
}

/// Answers to the client's `LINEMODE` subnegotiations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinemodeRules {
    /// A client `MODE mask` without `MODE_ACK` is answered with `MODE (mask & mode_mask)`.
    /// Absent: not answered.
    #[serde(default)]
    pub mode_mask: Option<u8>,
    /// The client's `SLC` list.
    #[serde(default)]
    pub slc: SlcAnswer,
    /// Answers sent per connection, all kinds together (loop guard).
    #[serde(default = "default_linemode_answers")]
    pub max_answers: u32,
    /// The answer to the client's `SLC` is held until a `deferred_slc` item sends it.
    #[serde(default)]
    pub defer_slc: bool,
    /// The `MODE` answer is always `(mask & mode_mask) | MODE_ACK`, whatever bits were
    /// dropped, and a mode that equals the current one after masking is not answered. Unset:
    /// a mask with bits outside `mode_mask` gets `MODE (mask & mode_mask)` without `MODE_ACK`.
    #[serde(default)]
    pub mode_ack_masked: bool,
    /// Bytes sent after each `MODE` answer (inetutils sends one NUL).
    #[serde(default)]
    pub mode_trailer: HexBytes,
    /// The server's own special characters: `SLC` requests for the whole list (function 0)
    /// and functions the server does not know.
    #[serde(default)]
    pub slc_table: Option<SlcTable>,
}

/// What a server knows of the `LINEMODE SLC` functions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlcTable {
    /// Highest function known. A triplet above it is answered `function 0 0`.
    pub max_function: u8,
    /// Triplets sent for `0 SLC_DEFAULT 0`, and for `0 SLC_VARIABLE 0` after that.
    pub defaults: HexBytes,
    /// Triplets sent for `0 SLC_VARIABLE 0` before any `0 SLC_DEFAULT 0`.
    pub initial: HexBytes,
    /// Triplets in one answer at most; the rest is left out.
    pub max_triplets: u8,
}

fn default_linemode_answers() -> u32 {
    16
}

/// Answer to an `SLC` list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlcAnswer {
    /// Not answered.
    #[default]
    Ignore,
    /// Every triplet without `SLC_ACK` is sent back with `SLC_ACK` set (the client's values
    /// agreed).
    Ack,
    /// Like `ack`, but triplets whose level is "not supported" (0) are not echoed.
    AckSupported,
    /// `SB LINEMODE SLC <hex>` (the server's own values).
    Fixed {
        /// Triplets.
        hex: HexBytes,
    },
}

/// `START_TLS`: once the client sends `SB START_TLS FOLLOWS`, the TLS handshake runs through
/// the handler's `TlsUpgrader`. The server's own `DO START_TLS` and `SB START_TLS FOLLOWS`
/// come from the opening and the option's `on_remote_enabled`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartTlsRules {
    /// The client's FOLLOWS starts the handshake only after the server sent its own.
    #[serde(default)]
    pub require_server_follows: bool,
    /// After the handshake, every option is back to its initial (disabled) state.
    #[serde(default)]
    pub reset_options: bool,
    /// Sent over TLS right after the handshake (for example the opening negotiation again).
    #[serde(default)]
    pub after_handshake: Vec<OutItem>,
    /// The handshake may happen only before login completes.
    #[serde(default)]
    pub only_before_login: bool,
    /// Longest handshake.
    #[serde(default = "default_tls_timeout")]
    pub handshake_timeout_secs: u64,
}

fn default_tls_timeout() -> u64 {
    30
}

/// A line terminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Terminator {
    /// CR LF.
    Crlf,
    /// CR NUL (the NVT form of a bare carriage return).
    CrNul,
    /// A bare LF.
    Lf,
    /// A bare CR (a following LF or NUL is swallowed).
    Cr,
}

/// Non-printable input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonPrintable {
    /// Kept in the line (not echoed).
    Keep,
    /// Dropped.
    Drop,
}

/// Line input and editing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputRules {
    /// Accepted terminators.
    pub line_endings: Vec<Terminator>,
    /// Bytes that erase the last character (e.g. 0x08, 0x7f).
    pub erase: Vec<u8>,
    /// Echo of an erase.
    pub erase_echo: HexBytes,
    /// Bytes that erase the whole line (e.g. 0x15).
    pub kill: Vec<u8>,
    /// Non-printable bytes.
    pub non_printable: NonPrintable,
    /// Echo of a terminator when echo is on.
    pub echo_newline: HexBytes,
    /// `echo_newline` is sent even when echo is `none` (for example after a password).
    #[serde(default)]
    pub echo_newline_without_echo: bool,
    /// Echo of `kill`, sent once. Absent: `erase_echo` once per erased character.
    #[serde(default)]
    pub kill_echo: Option<HexBytes>,
    /// Bytes ≥ 0x80 are printable (echoed). Otherwise they are non-printable.
    #[serde(default = "yes")]
    pub high_bytes_printable: bool,
    /// ESC marks a line as binary (like other control bytes).
    #[serde(default)]
    pub escape_marks_binary: bool,
    /// Terminators accepted while the client's `BINARY` is enabled. Absent: `line_endings`.
    #[serde(default)]
    pub binary_line_endings: Option<Vec<Terminator>>,
    /// Behaviour of a Unix terminal line discipline in front of the login program.
    #[serde(default)]
    pub tty: Option<TtyRules>,
    /// The eighth bit of input bytes is cleared unless the client performs `BINARY`.
    #[serde(default)]
    pub strip_high_bit_unless_binary: bool,
    /// The `LF` or `NUL` after a `CR` ending is swallowed only when it arrives with the `CR`.
    #[serde(default)]
    pub cr_swallow_same_read_only: bool,
    /// Under `BINARY`, what follows a `CR` ending is input like any other.
    #[serde(default)]
    pub binary_cr_keeps_next: bool,
    /// Bytes beyond `limits.line_max` (with `over_long: truncate`) are still echoed.
    #[serde(default)]
    pub echo_beyond_limit: bool,
    /// A `NUL` that is the last byte of a network read is dropped before anything sees it,
    /// as BusyBox `telnetd` does.
    #[serde(default)]
    pub drop_trailing_nul_per_read: bool,
    /// An `IAC` sequence after a `CR` ending cancels the swallowing of the `LF` or `NUL`
    /// behind it: what follows the sequence is input like any other.
    #[serde(default)]
    pub command_ends_cr_swallow: bool,
}

/// What a terminal driver does with the input of a canonical line. `erase`, `kill` and
/// `erase_echo` of [`InputRules`] still apply; erasing takes back as many columns as the echo
/// of a character used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtyRules {
    /// Control bytes are echoed as `^X` (`ECHOCTL`), tab excepted.
    #[serde(default)]
    pub echo_control: bool,
    /// Bytes that erase a word (`VWERASE`).
    #[serde(default)]
    pub word_erase: Vec<u8>,
    /// Bytes that write the line again (`VREPRINT`).
    #[serde(default)]
    pub reprint: Vec<u8>,
    /// Bytes that make the next byte literal (`VLNEXT`).
    #[serde(default)]
    pub literal_next: Vec<u8>,
    /// Bytes that stop output (`VSTOP`): echo is held back.
    #[serde(default)]
    pub stop: Vec<u8>,
    /// Bytes that start output again (`VSTART`).
    #[serde(default)]
    pub start: Vec<u8>,
    /// End-of-file bytes (`VEOF`); what they do is set per login step.
    #[serde(default)]
    pub eof: Vec<u8>,
    /// Bytes that raise a signal: the pending line is thrown away.
    #[serde(default)]
    pub signals: Vec<SignalChar>,
    /// Sent, verbatim and whether or not anything is echoed, when a signal flushes the line
    /// (a Telnet server telling the client: `IAC DM`).
    #[serde(default)]
    pub flush_mark: HexBytes,
    /// A signal leaves the echo of what preceded it in the same read in place
    /// (`stty noflsh`). By default it is thrown away with the line.
    #[serde(default)]
    pub no_flush: bool,
    /// Bytes of reprinted text the terminal's echo buffer holds. What reprinting (`reprint`)
    /// produces in one read beyond it overwrites the oldest, as Linux's 4096-byte buffer
    /// does: only the last `total mod echo_buffer` bytes are written.
    #[serde(default = "default_echo_buffer")]
    pub echo_buffer: usize,
    /// Tabs are written as spaces to the next multiple of eight columns, in echo and in the
    /// session's output (`stty tab3`).
    #[serde(default)]
    pub expand_tabs: bool,
    /// After what one key produces has overrun `echo_buffer` (a reprint, or erasing a long
    /// line), the newest this many operations are written once more, before the next echo or
    /// program output. A signal throws them away. 0: nothing.
    #[serde(default = "default_echo_replay")]
    pub echo_replay: usize,
    /// Bytes 0xc0 to 0xff, multiplication and division signs excepted, count as letters for
    /// `word_erase`, as in Linux's Latin-1 character table.
    #[serde(default)]
    pub latin1_words: bool,
}

impl Default for TtyRules {
    fn default() -> Self {
        Self {
            echo_control: false,
            word_erase: Vec::new(),
            reprint: Vec::new(),
            literal_next: Vec::new(),
            stop: Vec::new(),
            start: Vec::new(),
            eof: Vec::new(),
            signals: Vec::new(),
            flush_mark: HexBytes::default(),
            no_flush: false,
            echo_buffer: default_echo_buffer(),
            expand_tabs: false,
            echo_replay: default_echo_replay(),
            latin1_words: false,
        }
    }
}

/// One signal character.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalChar {
    /// The input byte (`VINTR`, `VQUIT`, `VSUSP`).
    pub byte: u8,
    /// Its echo (`"^C"` as hex `5e43`), when input is echoed.
    pub echo: HexBytes,
}

fn yes() -> bool {
    true
}

fn default_echo_buffer() -> usize {
    4096
}

/// Linux: the 4096-byte buffer less the 288 it keeps free, less one.
fn default_echo_replay() -> usize {
    3807
}

/// Conversion of bare line breaks in backend output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BareLf {
    /// Sent unchanged.
    AsIs,
    /// LF not preceded by CR is sent as CR LF.
    Crlf,
}

/// Conversion of bare carriage returns in backend output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BareCr {
    /// Sent unchanged.
    AsIs,
    /// CR not followed by LF is sent as CR NUL (NVT rule).
    CrNul,
}

/// Output conversions (persona texts are always sent verbatim).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRules {
    /// Bare LF in backend output.
    pub bare_lf: BareLf,
    /// Bare CR in backend output.
    pub bare_cr: BareCr,
    /// A CR at the end of a backend chunk waits for the next chunk to choose between CR LF and
    /// CR NUL. Otherwise it is completed at once.
    #[serde(default = "yes")]
    pub hold_cr_across_chunks: bool,
    /// While the server's `BINARY` is enabled, backend output is sent unconverted (only `IAC`
    /// doubled).
    #[serde(default)]
    pub binary_unconverted: bool,
    /// While the server's `BINARY` is enabled the terminal does not turn LF into CR LF, for
    /// echo and for every program on it.
    #[serde(default)]
    pub binary_raw_newlines: bool,
    /// A program that reads a line puts back the terminal modes it saved at its prompt, so a
    /// change of `binary_raw_newlines` made while it waited is undone once the line is read.
    #[serde(default)]
    pub read_restores_modes: bool,
}

/// What a login step collects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// A user name.
    Username,
    /// A secret, checked through `AuthPolicy` when entered.
    Password,
}

/// Echo of typed characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Echo {
    /// The characters themselves.
    Chars,
    /// One `*` per character.
    Asterisks,
    /// Nothing.
    None,
}

/// One prompt of the login script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStep {
    /// Prompt text.
    pub prompt: Template,
    /// What is collected.
    pub field: Field,
    /// Echo while typing.
    pub echo: Echo,
    /// Mechanism reported for a password step (default `password`; e.g. `enable`).
    #[serde(default)]
    pub mechanism: Option<String>,
    /// Sent before the prompt (for example `will: echo` before a password prompt).
    #[serde(default)]
    pub before_prompt: Vec<OutItem>,
    /// Sent once the line is entered, before it is processed (for example `wont: echo`).
    #[serde(default)]
    pub after_line: Vec<OutItem>,
    /// `input.echo_newline_without_echo` for this step. Absent: the input rule.
    #[serde(default)]
    pub newline_without_echo: Option<bool>,
    /// What a `tty.eof` byte does here. Absent: it is data like any other.
    #[serde(default)]
    pub eof: Option<EofRules>,
    /// What a `tty.signals` byte does here. Unlisted signals only throw the line away.
    #[serde(default)]
    pub signals: Vec<StepSignal>,
    /// A line with at least this many bytes left in it gets one more newline after its
    /// echo, as util-linux `login` answers a name that filled the terminal's buffer.
    #[serde(default)]
    pub extra_newline_at: Option<usize>,
    /// The prompt is written before the terminal is switched to this step's echo and signal
    /// handling: while a stopped terminal holds the prompt, those of the step before still
    /// apply to what is typed.
    #[serde(default)]
    pub prompt_before_setup: bool,
}

/// What an end-of-file byte does at a login step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EofRules {
    /// With something typed: whether the line is handed over.
    pub with_text: EofText,
    /// With nothing typed.
    pub empty: EofEmpty,
    /// With nothing typed since a `hold`.
    #[serde(default)]
    pub after_hold: Option<EofEmpty>,
}

/// End of file on a line with text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EofText {
    /// The line ends, as at Enter.
    Submit,
    /// The program keeps waiting for the end of the line.
    Hold,
}

/// End of file on an empty line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EofEmpty {
    /// An empty line is entered.
    Submit,
    /// A failed attempt, counted, without the failure delay.
    FailNow,
    /// The connection ends.
    Disconnect,
}

/// What a signal does at a login step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepSignal {
    /// The signal character.
    pub byte: u8,
    /// The reaction.
    pub action: SignalAction,
}

/// The reaction to a signal at a login step (the pending line is always thrown away).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalAction {
    /// Waiting goes on.
    Flush,
    /// The connection ends.
    Disconnect,
    /// A failed attempt, after the failure delay; a newline is written first.
    Fail,
}

/// What an empty user name does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyUsername {
    /// The user-name prompt is shown again (not an attempt).
    Reprompt,
    /// Accepted as an empty name.
    Accept,
}

/// The login script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRules {
    /// Steps in order. Empty: no login, the session opens as `open_principal`.
    pub steps: Vec<LoginStep>,
    /// Sent after the last step succeeded. Absent: nothing.
    #[serde(default)]
    pub success: Option<Template>,
    /// Sent after a rejected password.
    pub failure: Template,
    /// Delay before `failure`, in milliseconds.
    pub failure_delay_ms: u64,
    /// Failed attempts before the connection closes.
    pub max_attempts: u32,
    /// Sent after the last failure, before closing. Absent: nothing more.
    #[serde(default)]
    pub at_limit: Option<Template>,
    /// Step index the script restarts from after a failure.
    pub restart_from: usize,
    /// A `USER` variable from `NEW-ENVIRON`/`ENVIRON` fills the first user-name step.
    pub username_from_environ: bool,
    /// Empty user name.
    pub empty_username: EmptyUsername,
    /// Echo only once the client agreed to `WILL ECHO` (otherwise the client echoes).
    pub echo_requires_will_echo: bool,
    /// Principal when `steps` is empty.
    #[serde(default)]
    pub open_principal: String,
    /// The environment's `USER` also fills the user-name step on later attempts.
    #[serde(default)]
    pub environ_user_on_retry: bool,
    /// Names and passwords are C strings to the login program: a `NUL` ends them for the
    /// policy. The events keep every byte.
    #[serde(default)]
    pub c_strings: bool,
    /// A `USER` that arrives while the first user-name prompt waits (nothing typed yet) fills
    /// it and the script moves on. Otherwise only a `USER` received before the prompt counts.
    #[serde(default)]
    pub environ_user_late: bool,
    /// A line discarded as over-long shows the current prompt again.
    #[serde(default = "yes")]
    pub reprompt_after_discard: bool,
    /// Sent once, before the first prompt.
    #[serde(default)]
    pub before_first_prompt: Vec<OutItem>,
    /// The failure delay varies by up to this share of `failure_delay_ms` either way, bell
    /// shaped (the mean of three uniform draws).
    #[serde(default)]
    pub failure_delay_spread_pct: u8,
    /// Sent instead of `failure` for the attempt that reaches `max_attempts`.
    #[serde(default)]
    pub final_failure: Option<Template>,
    /// Waited between the last failure text and the close.
    #[serde(default)]
    pub at_limit_delay_ms: u64,
    /// With `empty_username: reprompt`, the connection ends at this many empty names in one
    /// attempt.
    #[serde(default)]
    pub max_empty_usernames: Option<u32>,
    /// A longer user name ends the connection.
    #[serde(default)]
    pub username_max: Option<usize>,
    /// The user name is the first word of the line: leading blanks are skipped and it ends at
    /// the first byte of 0x20 or below. A `NUL` in the line ends the connection.
    #[serde(default)]
    pub username_first_word: bool,
    /// A user name starting with this is refused at once (no delay), counting as an
    /// attempt, without the later steps: util-linux `login` with a name starting `-`.
    #[serde(default)]
    pub reject_username_prefix: Option<String>,
    /// Input received but not yet read that is thrown away (echoed as typed, recorded, never
    /// used to log in).
    #[serde(default)]
    pub discard_typeahead: DiscardTypeahead,
    /// Once a password has been read the program puts back the terminal's echo as it found it
    /// when it started: a `DONT ECHO` sent since is undone, at the prompts and in the session,
    /// until another one. A client that had refused `ECHO` when the program started stays
    /// without it. Matters with `echo_requires_will_echo`.
    #[serde(default)]
    pub restores_echo: bool,
    /// With `echo_requires_will_echo`: input is echoed until the client says `DONT ECHO`,
    /// whether or not it has said `DO ECHO` (the pty of inetutils has echo on until then).
    #[serde(default)]
    pub echo_while_unanswered: bool,
    /// Once the client has said `WILL LINEMODE` (offered or agreed, and also if it has said
    /// `WONT` since), a `DONT ECHO` no longer turns the terminal's echo off. Matters with
    /// `echo_requires_will_echo`.
    #[serde(default)]
    pub linemode_keeps_echo: bool,
    /// After a failed attempt the program puts back the terminal's modes as it found them
    /// when it started: the eighth bit is stripped again (`strip_high_bit_unless_binary`) if
    /// the client turned `BINARY` on later, until it does so anew.
    #[serde(default)]
    pub restores_strip: bool,
}

/// When pending input is thrown away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscardTypeahead {
    /// Before the first prompt.
    #[serde(default)]
    pub first_prompt: bool,
    /// When a user name line has been read, before the next prompt.
    #[serde(default)]
    pub username: bool,
    /// After a failed attempt, before the next prompt.
    #[serde(default)]
    pub failure: bool,
    /// Once the last step succeeded: what was typed beyond it is recorded and thrown away,
    /// without echo, and the session never sees it. Off: the session reads it.
    #[serde(default)]
    pub success: bool,
    /// Once a password has been read: what was typed behind it and had arrived is recorded
    /// and thrown away, without echo (the program restores its terminal with a flush).
    #[serde(default)]
    pub password: bool,
}

/// Input handling in the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputMode {
    /// The engine edits lines and hands complete lines to the backend.
    Line,
    /// Bytes go to the backend as typed; the backend echoes.
    Raw,
}

/// After login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRules {
    /// Input handling.
    pub input_mode: InputMode,
    /// Echo in line mode.
    pub echo: Echo,
    /// Sent once logged in, before the backend starts. Absent: nothing.
    #[serde(default)]
    pub motd: Option<Template>,
    /// Sent when the backend ends, before closing. Absent: nothing.
    #[serde(default)]
    pub exit_text: Option<Template>,
    /// Session echo only once `WILL ECHO` is agreed. Absent: `login.echo_requires_will_echo`.
    #[serde(default)]
    pub echo_requires_will_echo: Option<bool>,
    /// Input that arrives before the backend has written anything is taken up (and echoed)
    /// only once it has, or after this long: a shell that edits its own line echoes what was
    /// typed ahead after its first prompt. Absent: taken up at once.
    #[serde(default)]
    pub typeahead_after_output_ms: Option<u64>,
}

/// Effect of `IAC IP` or `IAC BRK` during login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterruptAction {
    /// Nothing.
    Ignore,
    /// The current line is discarded and the current prompt shown again.
    Restart,
    /// The connection closes.
    Disconnect,
}

/// In-band Telnet commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InbandRules {
    /// Answer to `IAC AYT`. Absent: ignored.
    #[serde(default)]
    pub ayt: Option<Template>,
    /// `IAC IP` (and `IAC BRK` unless `break_at_login` is set) during login.
    pub interrupt_at_login: InterruptAction,
    /// `IAC BRK` during login. Absent: `interrupt_at_login`.
    #[serde(default)]
    pub break_at_login: Option<InterruptAction>,
    /// `IAC EC` and `IAC EL` edit the current line.
    pub erase_commands: bool,
    /// The `AYT` answer as raw bytes (`ayt` is text). Used when present.
    #[serde(default)]
    pub ayt_raw: Option<HexBytes>,
    /// An `AYT` directly behind one that was answered, in the same read, is not answered.
    #[serde(default)]
    pub ayt_skips_adjacent: bool,
    /// Commands the server turns into terminal input, or answers with fixed bytes.
    #[serde(default)]
    pub as_input: Vec<CommandInput>,
}

/// One command turned into terminal input (`IAC IP` types `^C`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandInput {
    /// The command byte (244 is `IP`).
    pub command: u8,
    /// Input bytes it is typed as.
    #[serde(default)]
    pub input: HexBytes,
    /// Bytes sent verbatim.
    #[serde(default)]
    pub send: HexBytes,
}

/// Behaviour for an over-long line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverLong {
    /// Characters beyond the limit are dropped (not echoed); the line keeps its start.
    Truncate,
    /// The whole line is discarded when it ends.
    Discard,
    /// `text` is sent, then the connection closes.
    Disconnect {
        /// Text sent before closing.
        #[serde(default)]
        text: Option<Template>,
    },
}

/// Limits, all enforced in bounded memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Longest line (after editing).
    pub line_max: usize,
    /// Over-long lines.
    pub over_long: OverLong,
    /// Largest subnegotiation payload kept.
    pub subneg_max: usize,
    /// Negotiation commands accepted per option; beyond, they are ignored (loop guard).
    pub negotiations_per_option: u16,
    /// Control sequences (negotiations, subnegotiations, in-band commands) accepted in total;
    /// beyond, they are ignored and no longer reported.
    pub negotiations_total: u32,
    /// Bytes read before the connection is dropped.
    pub max_input_bytes: u64,
    /// Total connection time in seconds.
    pub session_secs: u64,
    /// Seconds a write may take.
    pub write_timeout_secs: u64,
    /// Inputs queued to the backend before reading pauses.
    pub backend_queue: usize,
    /// Largest data chunk handed to the backend.
    pub backend_chunk: usize,
    /// Keystroke gaps recorded per line event.
    pub max_keystroke_gaps: usize,
    /// Line events emitted per connection (later lines are counted only).
    pub max_line_events: u32,
    /// Anomaly events emitted per connection (later ones are counted only).
    pub max_anomaly_events: u32,
    /// Input bytes held while the engine waits (opening, failure delay, backend backlog);
    /// beyond, input is dropped. At least 4096.
    pub held_input_max: usize,
    /// Bytes read from the connection at a time (512 to 65536).
    #[serde(default = "default_read_buffer")]
    pub read_buffer: usize,
    /// How long, in milliseconds, what a client that takes nothing more had sent is still
    /// read, and the password policy waited for, so that it is recorded. Zero reads nothing
    /// more. At most 60 000. Not visible to the client.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// How long, in milliseconds, the session backend may still run once the client has hung
    /// up. A real terminal's hang-up ends the shell (`SIGHUP`): this leaves it the time to
    /// finish what takes none, then the backend is dropped. At most 60 000.
    #[serde(default = "default_hang_up_ms")]
    pub hang_up_ms: u64,
    /// Bytes read at most from such a client, past what had been read. At most 16 MiB.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
    /// Passwords reported once the server serves nothing more (a client that is gone past its
    /// login attempts, or input behind the end of the dialogue). The lines past this are
    /// recorded as they were typed.
    #[serde(default = "default_unserved_credentials_max")]
    pub unserved_credentials_max: u32,
    /// Bytes of reprinted text (`tty.reprint`) produced per connection; further reprints
    /// write the key and the newline only. At most 16 MiB.
    #[serde(default = "default_reprint_max_bytes")]
    pub reprint_max_bytes: u64,
    /// Output waiting to be written past which no more input is processed (or read) until it
    /// has been written; also the backend output held while the terminal is stopped. 1024 to
    /// 1 MiB.
    #[serde(default = "default_output_buffer_max")]
    pub output_buffer_max: usize,
}

fn default_close_grace_ms() -> u64 {
    2000
}
fn default_hang_up_ms() -> u64 {
    100
}
fn default_close_grace_bytes() -> u64 {
    1 << 18
}
fn default_unserved_credentials_max() -> u32 {
    64
}

fn default_reprint_max_bytes() -> u64 {
    1 << 21
}
fn default_output_buffer_max() -> usize {
    1 << 14
}

fn default_read_buffer() -> usize {
    4096
}

/// Timeouts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Time to complete login from connection start. Absent: no limit.
    #[serde(default)]
    pub login_secs: Option<u64>,
    /// Text sent when it expires.
    #[serde(default)]
    pub login_text: Option<Template>,
    /// Silence allowed during login.
    pub idle_secs: u64,
    /// Text sent when it expires.
    #[serde(default)]
    pub idle_text: Option<Template>,
    /// Silence allowed in the session. Absent: none (the backend decides).
    #[serde(default)]
    pub session_idle_secs: Option<u64>,
    /// Text sent when it expires.
    #[serde(default)]
    pub session_idle_text: Option<Template>,
    /// `login_secs` is counted from the first prompt, not from the connection start. A
    /// `start_login` opening step counts it from that step instead.
    #[serde(default)]
    pub login_from_prompt: bool,
    /// At the login limit the connection closes even while the terminal is stopped, and the
    /// text is lost with what was held; otherwise the program ends once it could write.
    #[serde(default)]
    pub login_ends_stopped: bool,
}

fn range(path: &str, v: u64, min: u64, max: u64) -> Result<(), PersonaError> {
    if v < min || v > max {
        return Err(perr(path, format!("{v} is outside {min}..={max}")));
    }
    Ok(())
}

fn check_items(path: &str, items: &[OutItem], subneg_max: usize) -> Result<(), PersonaError> {
    for (i, it) in items.iter().enumerate() {
        match it {
            OutItem::Sb { hex, .. } if hex.0.len() > subneg_max.max(64) => {
                return Err(perr(
                    format!("{path}[{i}]"),
                    "subnegotiation payload too long",
                ));
            }
            OutItem::Raw { hex } if hex.0.is_empty() => {
                return Err(perr(format!("{path}[{i}]"), "empty raw item"));
            }
            OutItem::When(w) => {
                let inner = format!("{path}[{i}].when.send");
                if inner.matches(".when.send").count() > 3 {
                    return Err(perr(inner, "conditions nested too deeply"));
                }
                check_items(&inner, &w.send, subneg_max)?;
            }
            _ => {}
        }
    }
    Ok(())
}

impl TelnetPersona {
    /// The policy for an option.
    pub fn policy(&self, option: u8) -> &OptionPolicy {
        self.negotiation
            .options
            .get(&TelnetOption(option))
            .unwrap_or(&self.negotiation.unlisted)
    }

    /// Checks the persona for consistency. Called by `serve_connection`.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let h = &self.identity.hostname;
        if h.is_empty() || h.chars().any(char::is_control) {
            return Err(perr(
                "identity.hostname",
                "empty or contains control characters",
            ));
        }
        if let Some(d) = &self.date_format {
            time::format_description::parse_borrowed::<1>(&d.format)
                .map_err(|e| perr("date_format.format", e.to_string()))?;
            time::UtcOffset::from_whole_seconds(i32::from(d.utc_offset_minutes) * 60)
                .map_err(|e| perr("date_format.utc_offset_minutes", e.to_string()))?;
        }
        let l = &self.limits;
        range("limits.line_max", l.line_max as u64, 8, 1 << 16)?;
        range("limits.subneg_max", l.subneg_max as u64, 16, 1 << 16)?;
        range(
            "limits.negotiations_per_option",
            u64::from(l.negotiations_per_option),
            1,
            10_000,
        )?;
        range(
            "limits.negotiations_total",
            u64::from(l.negotiations_total),
            1,
            1_000_000,
        )?;
        range("limits.max_input_bytes", l.max_input_bytes, 1, u64::MAX)?;
        range("limits.session_secs", l.session_secs, 1, 7 * 86_400)?;
        range("limits.write_timeout_secs", l.write_timeout_secs, 1, 86_400)?;
        range("limits.backend_queue", l.backend_queue as u64, 1, 4096)?;
        range("limits.backend_chunk", l.backend_chunk as u64, 1, 1 << 20)?;
        range(
            "limits.max_keystroke_gaps",
            l.max_keystroke_gaps as u64,
            0,
            1 << 16,
        )?;
        range(
            "limits.held_input_max",
            l.held_input_max as u64,
            4096,
            1 << 24,
        )?;
        range("limits.read_buffer", l.read_buffer as u64, 512, 65_536)?;
        range("limits.close_grace_ms", l.close_grace_ms, 0, 60_000)?;
        range("limits.hang_up_ms", l.hang_up_ms, 0, 60_000)?;
        range("limits.close_grace_bytes", l.close_grace_bytes, 0, 1 << 24)?;
        range(
            "limits.unserved_credentials_max",
            u64::from(l.unserved_credentials_max),
            0,
            1 << 16,
        )?;
        range("limits.reprint_max_bytes", l.reprint_max_bytes, 0, 1 << 24)?;
        range(
            "limits.output_buffer_max",
            l.output_buffer_max as u64,
            1024,
            1 << 20,
        )?;
        let n = &self.negotiation;
        if n.answer_prefix.values().any(|x| x.0.len() > 16) {
            return Err(perr("negotiation.answer_prefix", "at most 16 bytes"));
        }
        for (k, r) in n.subneg_replies.iter().enumerate() {
            check_items(
                &format!("negotiation.subneg_replies[{k}].reply"),
                &r.reply,
                l.subneg_max,
            )?;
        }
        if let Some(c) = &n.ttype_cycle {
            range(
                "negotiation.ttype_cycle.max_requests",
                u64::from(c.max_requests),
                1,
                200,
            )?;
            if c.known.len() > 4096 || c.known.iter().any(|k| k.len() > 128) {
                return Err(perr(
                    "negotiation.ttype_cycle.known",
                    "too many or too long names",
                ));
            }
        }
        if let Some(st) = &n.status {
            for (k, x) in st.suffixes.iter().enumerate() {
                if x.hex.0.len() > l.subneg_max {
                    return Err(perr(
                        format!("negotiation.status.suffixes[{k}].hex"),
                        "longer than limits.subneg_max",
                    ));
                }
            }
        }
        if let Some(f) = &n.framing {
            range(
                "negotiation.framing.naws_payload",
                u64::from(f.naws_payload),
                0,
                16,
            )?;
        }
        if let Some(c) = &n.charset {
            for (k, name) in c.accept.iter().enumerate() {
                if name.is_empty() || name.len() > 64 || !name.is_ascii() {
                    return Err(perr(
                        format!("negotiation.charset.accept[{k}]"),
                        "1 to 64 ASCII characters",
                    ));
                }
            }
        }
        if let Some(a) = &n.authentication
            && (a.reply.0.is_empty() || a.reply.0.len() > l.subneg_max)
        {
            return Err(perr(
                "negotiation.authentication.reply",
                "must not be empty, within limits.subneg_max",
            ));
        }
        if let Some(lm) = &n.linemode
            && let SlcAnswer::Fixed { hex } = &lm.slc
            && (hex.0.is_empty() || hex.0.len() % 3 != 0 || hex.0.len() > l.subneg_max.max(64))
        {
            return Err(perr(
                "negotiation.linemode.slc.hex",
                "whole triplets, within limits.subneg_max",
            ));
        }
        if let Some(t) = n.linemode.as_ref().and_then(|x| x.slc_table.as_ref()) {
            for (name, hex) in [("defaults", &t.defaults), ("initial", &t.initial)] {
                if hex.0.len() % 3 != 0 || hex.0.len() > usize::from(t.max_triplets) * 3 {
                    return Err(perr(
                        format!("negotiation.linemode.slc_table.{name}"),
                        "whole triplets, at most max_triplets",
                    ));
                }
            }
        }
        if n.linemode
            .as_ref()
            .is_some_and(|x| x.mode_trailer.0.len() > 16)
        {
            return Err(perr(
                "negotiation.linemode.mode_trailer",
                "at most 16 bytes",
            ));
        }
        if let Some(t) = &n.start_tls {
            check_items(
                "negotiation.start_tls.after_handshake",
                &t.after_handshake,
                l.subneg_max,
            )?;
        }
        if let Some(e) = &self.input.binary_line_endings
            && e.is_empty()
        {
            return Err(perr("input.binary_line_endings", "at least one terminator"));
        }
        let t = &self.timeouts;
        range("timeouts.idle_secs", t.idle_secs, 1, 86_400)?;
        if let Some(v) = t.login_secs {
            range("timeouts.login_secs", v, 1, 86_400)?;
        }
        if let Some(v) = t.session_idle_secs {
            range("timeouts.session_idle_secs", v, 1, 7 * 86_400)?;
        }
        let mut total_ms = 0u64;
        for (i, s) in self.negotiation.opening.iter().enumerate() {
            let p = format!("negotiation.opening[{i}]");
            match s {
                OpeningStep::Send(items) => check_items(&p, items, l.subneg_max)?,
                OpeningStep::PauseMs(ms) => total_ms = total_ms.saturating_add(*ms),
                OpeningStep::AwaitNegotiation { max_ms, .. } => {
                    total_ms = total_ms.saturating_add(max_ms.unwrap_or(0));
                }
                OpeningStep::AwaitReplies { quiet_ms, max_ms } => {
                    if quiet_ms > max_ms {
                        return Err(perr(p, "quiet_ms must not exceed max_ms"));
                    }
                    total_ms = total_ms.saturating_add(*max_ms);
                }
                OpeningStep::AssumeRemote(_) => {}
                OpeningStep::StartLogin {
                    flush_ms,
                    prompt_ms,
                } => {
                    total_ms = total_ms
                        .saturating_add(*flush_ms)
                        .saturating_add(*prompt_ms);
                }
            }
        }
        if total_ms > 120_000 {
            return Err(perr("negotiation.opening", "opening waits exceed 120 s"));
        }
        for (opt, pol) in &self.negotiation.options {
            check_items(
                &format!("negotiation.options.{opt}.on_local_enabled"),
                &pol.on_local_enabled,
                l.subneg_max,
            )?;
            check_items(
                &format!("negotiation.options.{opt}.on_remote_enabled"),
                &pol.on_remote_enabled,
                l.subneg_max,
            )?;
            check_items(
                &format!("negotiation.options.{opt}.on_remote_refused"),
                &pol.on_remote_refused,
                l.subneg_max,
            )?;
            if let Some(items) = &pol.on_remote_enabled_unasked {
                check_items(
                    &format!("negotiation.options.{opt}.on_remote_enabled_unasked"),
                    items,
                    l.subneg_max,
                )?;
            }
        }
        let i = &self.input;
        if i.line_endings.is_empty() {
            return Err(perr("input.line_endings", "at least one terminator"));
        }
        for (n, b) in i.erase.iter().chain(i.kill.iter()).enumerate() {
            if matches!(b, b'\r' | b'\n' | 0) || *b >= 0x20 && *b != 0x7f {
                return Err(perr(
                    format!("input.erase/kill[{n}]"),
                    "must be a control byte other than CR, LF and NUL",
                ));
            }
        }
        if let Some(t) = &i.tty {
            range("input.tty.echo_buffer", t.echo_buffer as u64, 64, 65_536)?;
            let chars = t
                .word_erase
                .iter()
                .chain(&t.reprint)
                .chain(&t.literal_next)
                .chain(&t.stop)
                .chain(&t.start)
                .chain(&t.eof)
                .chain(t.signals.iter().map(|s| &s.byte));
            for (n, b) in chars.enumerate() {
                if matches!(b, b'\r' | b'\n' | 0) || *b >= 0x20 && *b != 0x7f {
                    return Err(perr(
                        format!("input.tty[{n}]"),
                        "control characters must be control bytes other than CR, LF and NUL",
                    ));
                }
            }
            if t.signals.iter().any(|s| s.echo.0.len() > 16) || t.flush_mark.0.len() > 16 {
                return Err(perr("input.tty", "echo and flush_mark of at most 16 bytes"));
            }
        }
        for (n, c) in self.commands.as_input.iter().enumerate() {
            if c.input.0.len() > 16 || c.send.0.len() > 64 {
                return Err(perr(
                    format!("commands.as_input[{n}]"),
                    "input of at most 16 bytes, send of at most 64",
                ));
            }
        }
        if let Some(a) = &self.commands.ayt_raw
            && (a.0.is_empty() || a.0.len() > 256)
        {
            return Err(perr("commands.ayt_raw", "1 to 256 bytes"));
        }
        let lg = &self.login;
        check_items(
            "login.before_first_prompt",
            &lg.before_first_prompt,
            l.subneg_max,
        )?;
        range(
            "login.failure_delay_spread_pct",
            u64::from(lg.failure_delay_spread_pct),
            0,
            100,
        )?;
        range("login.at_limit_delay_ms", lg.at_limit_delay_ms, 0, 600_000)?;
        if let Some(n) = lg.max_empty_usernames {
            range("login.max_empty_usernames", u64::from(n), 1, 10_000)?;
        }
        if let Some(n) = lg.username_max {
            range("login.username_max", n as u64, 1, 1 << 16)?;
        }
        range("login.failure_delay_ms", lg.failure_delay_ms, 0, 600_000)?;
        if !lg.steps.is_empty() {
            if lg.max_attempts == 0 {
                return Err(perr("login.max_attempts", "at least 1"));
            }
            if lg.restart_from >= lg.steps.len() {
                return Err(perr("login.restart_from", "not a step index"));
            }
            if !lg.steps.iter().any(|s| s.field == Field::Password) {
                return Err(perr("login.steps", "at least one password step"));
            }
            for (n, s) in lg.steps.iter().enumerate() {
                check_items(
                    &format!("login.steps[{n}].before_prompt"),
                    &s.before_prompt,
                    l.subneg_max,
                )?;
                check_items(
                    &format!("login.steps[{n}].after_line"),
                    &s.after_line,
                    l.subneg_max,
                )?;
            }
        } else if lg.open_principal.is_empty() {
            return Err(perr("login.open_principal", "empty"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_parse() {
        let y = r#"
- will: echo
- do: 31
- sb: { option: ttype, hex: "01" }
- raw: { hex: "ff f1" }
- text: "\r\nhi {hostname}\r\n"
"#;
        let items: Vec<OutItem> = serde_yaml_ng::from_str(y).unwrap();
        assert_eq!(items[0], OutItem::Will(TelnetOption::ECHO));
        assert_eq!(items[1], OutItem::Do(TelnetOption::NAWS));
        assert_eq!(
            items[2],
            OutItem::Sb {
                option: TelnetOption::TTYPE,
                hex: HexBytes(vec![1])
            }
        );
        assert_eq!(
            items[3],
            OutItem::Raw {
                hex: HexBytes(vec![0xff, 0xf1])
            }
        );
        assert!(serde_yaml_ng::from_str::<Vec<OutItem>>("- will: nosuch").is_err());
        assert!(serde_yaml_ng::from_str::<Vec<OutItem>>("- raw: { hex: zz }").is_err());
        assert!(serde_yaml_ng::from_str::<Vec<OutItem>>("- { will: echo, do: echo }").is_err());
        let json = serde_json::to_string(&items).unwrap();
        let back: Vec<OutItem> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, items);
        let steps: Vec<OpeningStep> = serde_yaml_ng::from_str(
            "- send: [ { will: echo } ]\n- pause_ms: 20\n- await_replies: { quiet_ms: 5, max_ms: 9 }",
        )
        .unwrap();
        assert_eq!(steps[1], OpeningStep::PauseMs(20));
        assert!(serde_yaml_ng::from_str::<Vec<OpeningStep>>("- pause_ms: 1\n  send: []").is_err());
    }
}
