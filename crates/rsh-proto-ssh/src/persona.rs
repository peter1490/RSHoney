//! The SSH persona: everything an SSH client can observe, as data.
//!
//! The engine is a mechanism. Identification string, KEXINIT name-lists, authentication
//! behaviour, texts, codes, delays, limits and reactions to protocol violations all come from
//! an [`SshPersona`]. Fields with a `serde(default)` fall back to *neutral mechanism defaults*
//! that are not modelled on any product; a persona that has passed the fidelity gate sets
//! every one of them explicitly from captures of the reference build.
//!
//! Host-key *material* is not part of the persona (it is per-decoy and secret); see
//! [`crate::HostKeySet`].

use serde::{Deserialize, Serialize};

use crate::algorithms;

/// Complete wire-visible behaviour of one SSH server build.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshPersona {
    /// Free-form label (never sent on the wire).
    #[serde(default)]
    pub name: String,
    /// Identification exchange (RFC 4253 §4.2).
    pub identification: Identification,
    /// The server's KEXINIT, byte-exact.
    pub kexinit: KexInitProposal,
    /// RFC 8308 extension negotiation.
    #[serde(default)]
    pub ext_info: ExtInfoPolicy,
    /// Binary packet details.
    #[serde(default)]
    pub packet: PacketPolicy,
    /// Diffie–Hellman group exchange moduli (`diffie-hellman-group-exchange-*`).
    #[serde(default)]
    pub gex: GexPolicy,
    /// User authentication behaviour.
    pub auth: AuthBehaviour,
    /// Connection-protocol behaviour (channels, requests, forwarding).
    #[serde(default)]
    pub connection: ConnectionBehaviour,
    /// Timers.
    #[serde(default)]
    pub timeouts: Timeouts,
    /// Server-initiated keep-alive probes.
    #[serde(default)]
    pub keepalive: Option<KeepAlive>,
    /// Re-key policy.
    #[serde(default)]
    pub rekey: RekeyPolicy,
    /// Reaction to each protocol violation.
    #[serde(default)]
    pub violations: ViolationPolicy,
    /// Resource limits.
    #[serde(default)]
    pub limits: Limits,
    /// Allow the proposal to advertise algorithms this engine cannot run. When a client then
    /// selects one, the engine reacts with `violations.unimplemented_algorithm`. Off by
    /// default: [`SshPersona::validate`] rejects such proposals.
    #[serde(default)]
    pub allow_unimplemented_algorithms: bool,
}

/// Line terminator of lines the server sends before the binary protocol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    /// `\r\n`, as RFC 4253 requires.
    #[default]
    Crlf,
    /// A bare `\n`.
    Lf,
}

impl LineEnding {
    /// The terminator bytes.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            LineEnding::Crlf => b"\r\n",
            LineEnding::Lf => b"\n",
        }
    }
}

/// When the server sends its identification string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentificationTiming {
    /// As soon as the connection is accepted.
    #[default]
    Immediately,
    /// Only after the client's identification line has been received.
    AfterClientIdentification,
}

/// When the server sends its first KEXINIT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KexInitTiming {
    /// Right after the server's own identification string, in the same write.
    WithIdentification,
    /// After the client's identification line has been received.
    #[default]
    AfterClientIdentification,
    /// Only in answer to the client's KEXINIT.
    AfterClientKexInit,
}

/// Identification exchange.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identification {
    /// The identification line without terminator, e.g. `SSH-2.0-Example_1.0 comment`.
    pub version: String,
    /// Lines sent before the identification line (RFC 4253 §4.2 allows them).
    #[serde(default)]
    pub pre_banner_lines: Vec<String>,
    /// Terminator for the identification and pre-banner lines.
    #[serde(default)]
    pub line_ending: LineEnding,
    /// When the identification line is sent.
    #[serde(default)]
    pub timing: IdentificationTiming,
    /// When the first KEXINIT is sent.
    #[serde(default)]
    pub kexinit_timing: KexInitTiming,
    /// Protocol versions accepted in the client identification (`2.0`, and `1.99` for
    /// compatibility clients). Anything else triggers `violations.unsupported_version`.
    #[serde(default = "default_accepted_versions")]
    pub accepted_client_versions: Vec<String>,
}

fn default_accepted_versions() -> Vec<String> {
    vec!["2.0".to_owned(), "1.99".to_owned()]
}

/// The server's KEXINIT name-lists, sent in exactly this order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexInitProposal {
    /// `kex_algorithms`, including markers such as `ext-info-s` or
    /// `kex-strict-s-v00@openssh.com`.
    pub kex_algorithms: Vec<String>,
    /// `server_host_key_algorithms`. Each needs matching key material at run time.
    pub server_host_key_algorithms: Vec<String>,
    /// `encryption_algorithms_client_to_server`.
    pub encryption_client_to_server: Vec<String>,
    /// `encryption_algorithms_server_to_client`.
    pub encryption_server_to_client: Vec<String>,
    /// `mac_algorithms_client_to_server`.
    pub mac_client_to_server: Vec<String>,
    /// `mac_algorithms_server_to_client`.
    pub mac_server_to_client: Vec<String>,
    /// `compression_algorithms_client_to_server`.
    pub compression_client_to_server: Vec<String>,
    /// `compression_algorithms_server_to_client`.
    pub compression_server_to_client: Vec<String>,
    /// `languages_client_to_server`.
    #[serde(default)]
    pub languages_client_to_server: Vec<String>,
    /// `languages_server_to_client`.
    #[serde(default)]
    pub languages_server_to_client: Vec<String>,
    /// `first_kex_packet_follows` as sent. The server never sends a guessed packet.
    #[serde(default)]
    pub first_kex_packet_follows: bool,
    /// The reserved `uint32` (0 in RFC 4253).
    #[serde(default)]
    pub reserved: u32,
}

/// One RFC 8308 extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extension {
    /// Extension name, e.g. `server-sig-algs`.
    pub name: String,
    /// Extension value as text (sent as an SSH `string`).
    pub value: String,
}

/// RFC 8308 extension negotiation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtInfoPolicy {
    /// Extensions sent right after the first NEWKEYS when the client offered `ext-info-c`
    /// and the server's kex list contains `ext-info-s`. Empty: no EXT_INFO is sent.
    #[serde(default)]
    pub after_first_newkeys: Vec<Extension>,
    /// Extensions sent immediately before USERAUTH_SUCCESS (RFC 8308 §2.4). Empty: none.
    #[serde(default)]
    pub before_auth_success: Vec<Extension>,
}

/// How padding bytes are filled in unencrypted packets (encrypted padding is always random).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaddingFill {
    /// Random bytes from the environment.
    #[default]
    Random,
    /// Zero bytes.
    Zero,
}

/// Binary packet details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketPolicy {
    /// Padding fill for packets sent before encryption starts.
    #[serde(default)]
    pub padding_fill: PaddingFill,
    /// Extra whole cipher blocks of padding added to every packet (0 = minimal padding).
    #[serde(default)]
    pub extra_padding_blocks: u8,
    /// Largest `packet_length` accepted from the client (excluding the length field and MAC).
    #[serde(default = "default_max_packet")]
    pub max_incoming_packet_length: u32,
}

fn default_max_packet() -> u32 {
    262_144
}

impl Default for PacketPolicy {
    fn default() -> Self {
        Self {
            padding_fill: PaddingFill::default(),
            extra_padding_blocks: 0,
            max_incoming_packet_length: default_max_packet(),
        }
    }
}

/// A Diffie–Hellman group for group exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GexGroup {
    /// The safe prime, big-endian hexadecimal.
    pub prime_hex: String,
    /// The generator.
    pub generator: u32,
}

/// Group-exchange moduli. OpenSSH-style servers pick from a moduli file; the persona
/// supplies that file's content.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GexPolicy {
    /// Candidate groups. The engine picks the smallest group whose size is at least the
    /// client's preferred size and within its bounds, else the largest within bounds; ties
    /// are broken by environment randomness.
    #[serde(default)]
    pub groups: Vec<GexGroup>,
}

/// A delay drawn uniformly from `[min_ms, max_ms]` with environment randomness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayRange {
    /// Lower bound in milliseconds.
    #[serde(default)]
    pub min_ms: u64,
    /// Upper bound in milliseconds (values below `min_ms` mean exactly `min_ms`).
    #[serde(default)]
    pub max_ms: u64,
}

/// How the engine reacts to an event it must not tolerate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// Send SSH_MSG_DISCONNECT and close. `description` may contain the placeholders
    /// `{user}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}` and `{detail}`.
    Disconnect {
        /// Reason code (RFC 4253 §11.1).
        code: u32,
        /// Description text.
        description: String,
        /// Language tag.
        #[serde(default)]
        language: String,
    },
    /// Send a raw text line (with the identification line ending) and close. Only
    /// meaningful before the binary protocol starts; afterwards it behaves like `close`.
    Line {
        /// The text, same placeholders as `disconnect`.
        text: String,
    },
    /// Close the TCP connection without a word.
    #[default]
    Close,
    /// Carry on as if nothing happened (where the protocol allows it).
    Ignore,
    /// Answer SSH_MSG_UNIMPLEMENTED with the offending sequence number and carry on. Only
    /// meaningful for unknown message numbers; elsewhere it behaves like `ignore`.
    Unimplemented,
}

/// Where the authentication banner is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BannerTiming {
    /// Right after SERVICE_ACCEPT for `ssh-userauth`.
    AfterServiceAccept,
    /// Before the reply to the first USERAUTH_REQUEST.
    #[default]
    BeforeFirstReply,
}

/// The SSH_MSG_USERAUTH_BANNER message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBanner {
    /// Banner text, sent byte-exact.
    pub text: String,
    /// Language tag.
    #[serde(default)]
    pub language: String,
    /// When it is sent.
    #[serde(default)]
    pub timing: BannerTiming,
}

/// What happens when the attempt limit is reached.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitAction {
    /// Send the normal USERAUTH_FAILURE for the last attempt before reacting.
    #[serde(default)]
    pub send_failure_first: bool,
    /// The reaction.
    #[serde(default)]
    pub reaction: Reaction,
}

/// One keyboard-interactive prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    /// Prompt text, e.g. `Password: `.
    pub text: String,
    /// Whether the client should echo the response.
    #[serde(default)]
    pub echo: bool,
}

/// The keyboard-interactive INFO_REQUEST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboardInteractive {
    /// `name` field.
    #[serde(default)]
    pub name: String,
    /// `instruction` field.
    #[serde(default)]
    pub instruction: String,
    /// `language tag` field.
    #[serde(default)]
    pub language: String,
    /// Prompts, in order.
    #[serde(default)]
    pub prompts: Vec<Prompt>,
    /// Index of the prompt whose response is the secret captured as the password.
    #[serde(default)]
    pub secret_prompt: usize,
}

impl Default for KeyboardInteractive {
    fn default() -> Self {
        Self {
            name: String::new(),
            instruction: String::new(),
            language: String::new(),
            prompts: vec![Prompt {
                text: "Password: ".to_owned(),
                echo: false,
            }],
            secret_prompt: 0,
        }
    }
}

/// Public-key authentication behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyPolicy {
    /// Signature algorithms the server accepts (empty = every algorithm the engine can
    /// verify). Others are captured and rejected.
    #[serde(default)]
    pub accepted_algorithms: Vec<String>,
    /// Answer USERAUTH_PK_OK to a query (no signature) for a key the policy accepts.
    #[serde(default = "yes")]
    pub answer_queries: bool,
    /// Whether a rejected query counts towards `max_attempts`.
    #[serde(default = "yes")]
    pub count_queries: bool,
}

fn yes() -> bool {
    true
}

impl Default for PublicKeyPolicy {
    fn default() -> Self {
        Self {
            accepted_algorithms: Vec::new(),
            answer_queries: true,
            count_queries: true,
        }
    }
}

/// User authentication behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBehaviour {
    /// Methods listed in USERAUTH_FAILURE, in this order. Only these can succeed.
    pub methods: Vec<String>,
    /// Failed attempts allowed before `on_max_attempts`.
    pub max_attempts: u32,
    /// Whether a `none` request counts as a failed attempt.
    #[serde(default)]
    pub count_none: bool,
    /// Delay before each failure response.
    #[serde(default)]
    pub failure_delay: DelayRange,
    /// Methods the failure delay applies to (empty = all).
    #[serde(default)]
    pub failure_delay_methods: Vec<String>,
    /// Delay before USERAUTH_SUCCESS.
    #[serde(default)]
    pub success_delay: DelayRange,
    /// Banner message, if any.
    #[serde(default)]
    pub banner: Option<AuthBanner>,
    /// Reaction when `max_attempts` failures have happened.
    #[serde(default)]
    pub on_max_attempts: LimitAction,
    /// Reaction when the user name or service changes between requests (`ignore` allows it).
    #[serde(default = "reaction_ignore")]
    pub on_user_change: Reaction,
    /// Reaction to a service other than `ssh-connection` in USERAUTH_REQUEST.
    #[serde(default)]
    pub on_unknown_service: Reaction,
    /// Keyboard-interactive prompts.
    #[serde(default)]
    pub keyboard_interactive: KeyboardInteractive,
    /// Public-key behaviour.
    #[serde(default)]
    pub publickey: PublicKeyPolicy,
}

fn reaction_ignore() -> Reaction {
    Reaction::Ignore
}

/// Reply to a request that only needs success or failure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestReply {
    /// Reply success.
    Success,
    /// Reply failure.
    #[default]
    Failure,
}

/// A channel-open refusal (RFC 4254 §5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    /// Reason code (1 administratively prohibited, 2 connect failed, 3 unknown channel type,
    /// 4 resource shortage).
    pub code: u32,
    /// Description text.
    #[serde(default)]
    pub description: String,
    /// Language tag.
    #[serde(default)]
    pub language: String,
}

impl Refusal {
    fn prohibited() -> Self {
        Self {
            code: 1,
            description: String::new(),
            language: String::new(),
        }
    }
}

/// What to do with a `direct-tcpip` channel. Nothing is ever connected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ForwardReaction {
    /// Refuse the channel.
    Refuse {
        /// The refusal.
        #[serde(flatten)]
        refusal: Refusal,
    },
    /// Confirm the channel, capture what the client sends, never answer.
    AcceptAndDiscard,
    /// Confirm the channel, then close it at once (looks like the target hung up).
    AcceptAndClose,
}

impl Default for ForwardReaction {
    fn default() -> Self {
        ForwardReaction::Refuse {
            refusal: Refusal::prohibited(),
        }
    }
}

/// One step of the sequence that ends a session channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseStep {
    /// CHANNEL_EOF.
    Eof,
    /// `exit-status` or `exit-signal` request.
    ExitStatus,
    /// CHANNEL_CLOSE.
    Close,
}

/// Session-channel behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    /// Reply to `pty-req`.
    #[serde(default = "reply_success")]
    pub pty_req: RequestReply,
    /// Reply to `x11-req`.
    #[serde(default)]
    pub x11_req: RequestReply,
    /// Reply to `auth-agent-req@openssh.com`.
    #[serde(default)]
    pub agent_req: RequestReply,
    /// Environment variable names accepted by `env` (`*` and `?` wildcards). Others fail.
    #[serde(default)]
    pub env_accept: Vec<String>,
    /// Order of the messages that end a session channel.
    #[serde(default = "default_close_sequence")]
    pub close_sequence: Vec<CloseStep>,
}

fn reply_success() -> RequestReply {
    RequestReply::Success
}

fn default_close_sequence() -> Vec<CloseStep> {
    vec![CloseStep::ExitStatus, CloseStep::Eof, CloseStep::Close]
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            pty_req: RequestReply::Success,
            x11_req: RequestReply::Failure,
            agent_req: RequestReply::Failure,
            env_accept: Vec::new(),
            close_sequence: default_close_sequence(),
        }
    }
}

/// Reply to `tcpip-forward`. Nothing is ever bound.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteForwardPolicy {
    /// Success or failure.
    #[serde(default)]
    pub reply: RequestReply,
    /// On success with port 0, the port reported back (random in this range if set).
    #[serde(default)]
    pub assigned_port_range: Option<(u16, u16)>,
}

/// Connection-protocol behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionBehaviour {
    /// Initial window advertised in OPEN_CONFIRMATION.
    #[serde(default = "default_window")]
    pub initial_window_size: u32,
    /// Maximum packet size advertised in OPEN_CONFIRMATION.
    #[serde(default = "default_max_channel_packet")]
    pub max_packet_size: u32,
    /// Send WINDOW_ADJUST once this many bytes have been consumed (0 = half the window).
    #[serde(default)]
    pub window_adjust_threshold: u32,
    /// Open channels allowed at once.
    #[serde(default = "default_max_channels")]
    pub max_channels: u32,
    /// Session channel details.
    #[serde(default)]
    pub session: SessionPolicy,
    /// `direct-tcpip` (local forwarding) behaviour.
    #[serde(default)]
    pub direct_tcpip: ForwardReaction,
    /// `tcpip-forward` (remote forwarding) behaviour.
    #[serde(default)]
    pub tcpip_forward: RemoteForwardPolicy,
    /// Refusal for unknown channel types (and `x11`, `auth-agent@openssh.com`,
    /// `forwarded-tcpip` opened by a client).
    #[serde(default = "unknown_channel_refusal")]
    pub unknown_channel_type: Refusal,
    /// Refusal when `max_channels` are open, or after `no-more-sessions@openssh.com`.
    #[serde(default = "resource_refusal")]
    pub too_many_channels: Refusal,
    /// Global requests answered with success (all others fail when a reply is wanted).
    #[serde(default)]
    pub global_requests_success: Vec<String>,
}

fn default_window() -> u32 {
    2_097_152
}
fn default_max_channel_packet() -> u32 {
    32_768
}
fn default_max_channels() -> u32 {
    10
}
fn unknown_channel_refusal() -> Refusal {
    Refusal {
        code: 3,
        description: String::new(),
        language: String::new(),
    }
}
fn resource_refusal() -> Refusal {
    Refusal {
        code: 4,
        description: String::new(),
        language: String::new(),
    }
}

impl Default for ConnectionBehaviour {
    fn default() -> Self {
        Self {
            initial_window_size: default_window(),
            max_packet_size: default_max_channel_packet(),
            window_adjust_threshold: 0,
            max_channels: default_max_channels(),
            session: SessionPolicy::default(),
            direct_tcpip: ForwardReaction::default(),
            tcpip_forward: RemoteForwardPolicy::default(),
            unknown_channel_type: unknown_channel_refusal(),
            too_many_channels: resource_refusal(),
            global_requests_success: Vec::new(),
        }
    }
}

/// Timers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Time allowed for the client identification line.
    #[serde(default)]
    pub identification_ms: Option<u64>,
    /// Reaction when it expires (before the binary protocol: `line` or `close`).
    #[serde(default)]
    pub on_identification_timeout: Reaction,
    /// Time allowed from connection to successful authentication.
    #[serde(default = "default_grace")]
    pub login_grace_ms: Option<u64>,
    /// Reaction when it expires.
    #[serde(default)]
    pub on_login_grace: Reaction,
    /// Time without any client packet after authentication.
    #[serde(default)]
    pub idle_ms: Option<u64>,
    /// Reaction when it expires.
    #[serde(default)]
    pub on_idle: Reaction,
}

fn default_grace() -> Option<u64> {
    Some(120_000)
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            identification_ms: None,
            on_identification_timeout: Reaction::Close,
            login_grace_ms: default_grace(),
            on_login_grace: Reaction::Close,
            idle_ms: None,
            on_idle: Reaction::Close,
        }
    }
}

/// Server-initiated keep-alive (after authentication).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepAlive {
    /// Interval without client traffic before a probe is sent.
    pub interval_ms: u64,
    /// Unanswered probes tolerated before `on_unanswered`.
    pub max_unanswered: u32,
    /// Request name, e.g. a vendor `keepalive@…` name.
    pub request: String,
    /// Send as a channel request on the first open channel when there is one (else global).
    #[serde(default)]
    pub prefer_channel: bool,
    /// Reaction when the client stops answering.
    #[serde(default)]
    pub on_unanswered: Reaction,
}

/// Re-key policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RekeyPolicy {
    /// Start a re-key after this many bytes in either direction.
    #[serde(default)]
    pub after_bytes: Option<u64>,
    /// Start a re-key after this many packets in either direction.
    #[serde(default)]
    pub after_packets: Option<u64>,
    /// Start a re-key after this much time since the last key exchange.
    #[serde(default)]
    pub after_ms: Option<u64>,
    /// Whether a client-initiated re-key is accepted (else `violations.unexpected_message`).
    #[serde(default = "yes")]
    pub accept_client_rekey: bool,
    /// Proposal for re-keys, if different from the initial one.
    #[serde(default)]
    pub rekey_kexinit: Option<KexInitProposal>,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            after_bytes: None,
            after_packets: None,
            after_ms: None,
            accept_client_rekey: true,
            rekey_kexinit: None,
        }
    }
}

/// Reaction to each class of protocol violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViolationPolicy {
    /// The client line is not an SSH identification.
    #[serde(default)]
    pub bad_identification: Reaction,
    /// The client speaks a protocol version not in `accepted_client_versions`.
    #[serde(default)]
    pub unsupported_version: Reaction,
    /// The client identification (or a line before it) is longer than the limit, or too
    /// many lines precede it.
    #[serde(default)]
    pub identification_too_long: Reaction,
    /// Impossible or oversized `packet_length`, or a length not aligned to the block size.
    #[serde(default)]
    pub bad_packet_length: Reaction,
    /// Invalid `padding_length`.
    #[serde(default)]
    pub bad_padding: Reaction,
    /// MAC or AEAD tag mismatch.
    #[serde(default)]
    pub mac_error: Reaction,
    /// No common algorithm in a category. Placeholder `{detail}` is the category.
    #[serde(default)]
    pub no_common_algorithm: Reaction,
    /// The client selected an algorithm the persona advertises but the engine cannot run.
    #[serde(default)]
    pub unimplemented_algorithm: Reaction,
    /// Invalid key-exchange public value.
    #[serde(default)]
    pub bad_kex_value: Reaction,
    /// Message out of sequence during key exchange.
    #[serde(default)]
    pub kex_unexpected_message: Reaction,
    /// Violation of strict key exchange (`kex-strict-*-v00@openssh.com`).
    #[serde(default)]
    pub strict_kex: Reaction,
    /// Valid message number at the wrong time (e.g. CHANNEL_OPEN before authentication).
    #[serde(default)]
    pub unexpected_message: Reaction,
    /// Unknown message number.
    #[serde(default = "reaction_unimplemented")]
    pub unknown_message: Reaction,
    /// Message that cannot be parsed.
    #[serde(default)]
    pub malformed_message: Reaction,
    /// SERVICE_REQUEST for a service other than `ssh-userauth`.
    #[serde(default)]
    pub unknown_service: Reaction,
    /// Data beyond the advertised window or maximum packet size.
    #[serde(default)]
    pub window_exceeded: Reaction,
    /// Reference to a channel that does not exist.
    #[serde(default)]
    pub unknown_channel: Reaction,
    /// Decompression failure or bomb.
    #[serde(default)]
    pub compression_error: Reaction,
    /// A hard resource limit was hit (`limits`).
    #[serde(default)]
    pub resource_limit: Reaction,
}

fn reaction_unimplemented() -> Reaction {
    Reaction::Unimplemented
}

impl Default for ViolationPolicy {
    fn default() -> Self {
        Self {
            bad_identification: Reaction::Close,
            unsupported_version: Reaction::Close,
            identification_too_long: Reaction::Close,
            bad_packet_length: Reaction::Close,
            bad_padding: Reaction::Close,
            mac_error: Reaction::Close,
            no_common_algorithm: Reaction::Close,
            unimplemented_algorithm: Reaction::Close,
            bad_kex_value: Reaction::Close,
            kex_unexpected_message: Reaction::Close,
            strict_kex: Reaction::Close,
            unexpected_message: Reaction::Close,
            unknown_message: Reaction::Unimplemented,
            malformed_message: Reaction::Close,
            unknown_service: Reaction::Close,
            window_exceeded: Reaction::Close,
            unknown_channel: Reaction::Close,
            compression_error: Reaction::Close,
            resource_limit: Reaction::Close,
        }
    }
}

/// Resource limits. Hitting one triggers `violations.resource_limit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Longest client identification line, terminator included.
    #[serde(default = "default_ident_len")]
    pub max_identification_line: usize,
    /// Lines the client may send before its identification line.
    #[serde(default)]
    pub max_pre_identification_lines: usize,
    /// Entries allowed in one name-list.
    #[serde(default = "default_names")]
    pub max_names_per_list: usize,
    /// USERAUTH_REQUEST messages per connection, whatever the outcome.
    #[serde(default = "default_auth_requests")]
    pub max_auth_requests: u32,
    /// Key exchanges per connection (initial included).
    #[serde(default = "default_kex_count")]
    pub max_key_exchanges: u32,
    /// `env` requests kept per channel.
    #[serde(default = "default_env")]
    pub max_env_per_channel: usize,
    /// Channels opened over the whole connection.
    #[serde(default = "default_total_channels")]
    pub max_channels_total: u32,
    /// Bytes of a forwarded channel captured in events.
    #[serde(default = "default_capture")]
    pub max_forward_capture: usize,
    /// Backend output buffered per channel while the client's window is closed.
    #[serde(default = "default_pending")]
    pub max_pending_output: usize,
    /// Time a write to the client may stall before the connection is dropped.
    #[serde(default = "default_write_stall")]
    pub write_stall_ms: u64,
}

fn default_ident_len() -> usize {
    255
}
fn default_names() -> usize {
    1024
}
fn default_auth_requests() -> u32 {
    64
}
fn default_kex_count() -> u32 {
    64
}
fn default_env() -> usize {
    64
}
fn default_total_channels() -> u32 {
    256
}
fn default_capture() -> usize {
    65_536
}
fn default_pending() -> usize {
    1_048_576
}
fn default_write_stall() -> u64 {
    60_000
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_identification_line: default_ident_len(),
            max_pre_identification_lines: 0,
            max_names_per_list: default_names(),
            max_auth_requests: default_auth_requests(),
            max_key_exchanges: default_kex_count(),
            max_env_per_channel: default_env(),
            max_channels_total: default_total_channels(),
            max_forward_capture: default_capture(),
            max_pending_output: default_pending(),
            write_stall_ms: default_write_stall(),
        }
    }
}

/// A problem found by [`SshPersona::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaIssue {
    /// Dotted path of the offending field.
    pub field: String,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for PersonaIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl SshPersona {
    /// Checks the persona for problems that would make the engine misbehave: advertised
    /// algorithms it cannot run (unless `allow_unimplemented_algorithms`), names that cannot
    /// be encoded, impossible limits.
    pub fn validate(&self) -> Result<(), Vec<PersonaIssue>> {
        let mut issues = Vec::new();
        let mut issue = |field: &str, message: String| {
            issues.push(PersonaIssue {
                field: field.to_owned(),
                message,
            });
        };
        let id = &self.identification.version;
        if !id.starts_with("SSH-") {
            issue(
                "identification.version",
                "must start with \"SSH-\"".to_owned(),
            );
        }
        if id.contains('\r') || id.contains('\n') {
            issue(
                "identification.version",
                "must not contain line breaks".to_owned(),
            );
        }
        if id.len().saturating_add(2) > 255 {
            issue(
                "identification.version",
                "longer than 253 bytes (RFC 4253 §4.2)".to_owned(),
            );
        }
        for (i, line) in self.identification.pre_banner_lines.iter().enumerate() {
            if line.starts_with("SSH-") || line.contains('\n') {
                issue(
                    &format!("identification.pre_banner_lines[{i}]"),
                    "must not start with \"SSH-\" or contain line breaks".to_owned(),
                );
            }
        }
        let mut proposals = vec![("kexinit", &self.kexinit)];
        if let Some(rekey) = &self.rekey.rekey_kexinit {
            proposals.push(("rekey.rekey_kexinit", rekey));
        }
        for (prefix, p) in proposals {
            check_proposal(prefix, p, self.allow_unimplemented_algorithms, &mut issue);
        }
        if self.auth.methods.is_empty() {
            issue("auth.methods", "at least one method is needed".to_owned());
        }
        for m in &self.auth.methods {
            if !algorithms::is_valid_name(m) {
                issue("auth.methods", format!("invalid method name {m:?}"));
            }
        }
        let kbd = &self.auth.keyboard_interactive;
        if self
            .auth
            .methods
            .iter()
            .any(|m| m == "keyboard-interactive")
            && kbd.secret_prompt >= kbd.prompts.len()
        {
            issue(
                "auth.keyboard_interactive.secret_prompt",
                "must index one of the prompts".to_owned(),
            );
        }
        if self.packet.max_incoming_packet_length < 4096 {
            issue(
                "packet.max_incoming_packet_length",
                "must be at least 4096".to_owned(),
            );
        }
        if self.packet.max_incoming_packet_length > 4 * 1024 * 1024 {
            issue(
                "packet.max_incoming_packet_length",
                "must be at most 4 MiB".to_owned(),
            );
        }
        let c = &self.connection;
        if c.max_packet_size < 512 || c.initial_window_size == 0 {
            issue(
                "connection",
                "max_packet_size must be >= 512 and initial_window_size > 0".to_owned(),
            );
        }
        for (i, g) in self.gex.groups.iter().enumerate() {
            if crate::kex::parse_gex_group(g).is_none() {
                issue(
                    &format!("gex.groups[{i}]"),
                    "prime must be odd hexadecimal of 1024..=8192 bits, generator >= 2".to_owned(),
                );
            }
        }
        let gex_advertised = self
            .kexinit
            .kex_algorithms
            .iter()
            .any(|k| k.starts_with("diffie-hellman-group-exchange-"));
        if gex_advertised && self.gex.groups.is_empty() && !self.allow_unimplemented_algorithms {
            issue(
                "gex.groups",
                "group exchange is advertised but no groups are configured".to_owned(),
            );
        }
        if let Some(ka) = &self.keepalive
            && ka.interval_ms == 0
        {
            issue("keepalive.interval_ms", "must be positive".to_owned());
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }
}

/// Field name, its name-list, and the predicate saying whether a name is implemented.
type ListCheck<'a> = (&'a str, &'a Vec<String>, fn(&str) -> bool);

fn check_proposal(
    prefix: &str,
    p: &KexInitProposal,
    allow_unimplemented: bool,
    issue: &mut impl FnMut(&str, String),
) {
    let lists: [ListCheck<'_>; 10] = [
        (
            "kex_algorithms",
            &p.kex_algorithms,
            algorithms::kex_supported_or_marker,
        ),
        (
            "server_host_key_algorithms",
            &p.server_host_key_algorithms,
            algorithms::host_key_supported,
        ),
        (
            "encryption_client_to_server",
            &p.encryption_client_to_server,
            algorithms::cipher_supported,
        ),
        (
            "encryption_server_to_client",
            &p.encryption_server_to_client,
            algorithms::cipher_supported,
        ),
        (
            "mac_client_to_server",
            &p.mac_client_to_server,
            algorithms::mac_supported,
        ),
        (
            "mac_server_to_client",
            &p.mac_server_to_client,
            algorithms::mac_supported,
        ),
        (
            "compression_client_to_server",
            &p.compression_client_to_server,
            algorithms::compression_supported,
        ),
        (
            "compression_server_to_client",
            &p.compression_server_to_client,
            algorithms::compression_supported,
        ),
        (
            "languages_client_to_server",
            &p.languages_client_to_server,
            |_| true,
        ),
        (
            "languages_server_to_client",
            &p.languages_server_to_client,
            |_| true,
        ),
    ];
    for (name, list, supported) in lists {
        let field = format!("{prefix}.{name}");
        for alg in list {
            if !algorithms::is_valid_name(alg) {
                issue(&field, format!("invalid name {alg:?}"));
            } else if !allow_unimplemented && !supported(alg) {
                issue(
                    &field,
                    format!("{alg} is advertised but not implemented by this engine"),
                );
            }
        }
    }
    if p.kex_algorithms
        .iter()
        .all(|k| algorithms::is_kex_marker(k))
    {
        issue(
            &format!("{prefix}.kex_algorithms"),
            "no key-exchange method".to_owned(),
        );
    }
    for (name, list) in [
        ("server_host_key_algorithms", &p.server_host_key_algorithms),
        (
            "encryption_client_to_server",
            &p.encryption_client_to_server,
        ),
        (
            "encryption_server_to_client",
            &p.encryption_server_to_client,
        ),
        (
            "compression_client_to_server",
            &p.compression_client_to_server,
        ),
        (
            "compression_server_to_client",
            &p.compression_server_to_client,
        ),
    ] {
        if list.is_empty() {
            issue(&format!("{prefix}.{name}"), "must not be empty".to_owned());
        }
    }
}

/// Matches `name` against a pattern with `*` (any run) and `?` (one character).
pub(crate) fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    // Iterative matcher with single backtrack point: linear in practice, no recursion.
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ni));
                pi = pi.saturating_add(1);
            }
            Some(c) if *c == '?' || Some(c) == n.get(ni) => {
                pi = pi.saturating_add(1);
                ni = ni.saturating_add(1);
            }
            _ => match star {
                Some((sp, sn)) => {
                    pi = sp.saturating_add(1);
                    ni = sn.saturating_add(1);
                    star = Some((sp, ni));
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard() {
        assert!(wildcard_match("LC_*", "LC_ALL"));
        assert!(wildcard_match("LANG", "LANG"));
        assert!(!wildcard_match("LANG", "LANGUAGE"));
        assert!(wildcard_match("L?NG*", "LANGUAGE"));
        assert!(wildcard_match("*", ""));
        assert!(!wildcard_match("a*b", "acd"));
    }
}
