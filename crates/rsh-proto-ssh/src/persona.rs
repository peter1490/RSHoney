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

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::algorithms;
use crate::files::FsError;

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
    /// Transport-layer extras (`ping@openssh.com`).
    #[serde(default)]
    pub transport: TransportBehaviour,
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
    /// SFTP served by the engine against the handler's [`crate::files::SshFileSystem`].
    /// `None` (or a handler without a file system): `subsystem sftp` goes to the backend.
    #[serde(default)]
    pub sftp: Option<SftpPersona>,
    /// Legacy SCP (`exec scp -t|-f …`) served by the engine against the handler's file
    /// system. `None` (or no file system): the command goes to the backend.
    #[serde(default)]
    pub scp: Option<ScpPersona>,
    /// The umask of an account's sessions, by the name of the account they run as, as
    /// observed on the reference: the permission bits a file or directory a session creates
    /// loses. The engine creates nothing itself; the file system it is given (SFTP, SCP)
    /// and the shell apply it. An account not named was not observed, and they keep their
    /// own for it.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub account_umasks: std::collections::BTreeMap<String, u32>,
    /// Which connections the server takes at all, as observed on the reference. The engine
    /// is given one connection and does not apply it: whoever accepts connections does, with
    /// [`Admission`](crate::admission::Admission).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::admission::AdmissionPolicy>,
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
    /// Entries may use `*` and `?` wildcards (`2.*`).
    #[serde(default = "default_accepted_versions")]
    pub accepted_client_versions: Vec<String>,
    /// Client software versions (what follows `SSH-2.0-`, comments included) that are
    /// disconnected without a word, such as known scanners. Entries may use `*` and `?`.
    #[serde(default)]
    pub refused_client_software: Vec<String>,
    /// Delay before the identification line is sent (a forking server's start-up time).
    #[serde(default)]
    pub delay: DelayRange,
    /// Delay before the first KEXINIT when it follows the client identification.
    #[serde(default)]
    pub kexinit_delay: DelayRange,
    /// Replaces `delay` when the server has been idle before the connection arrived. Idle
    /// means: no connection served with this persona (same `Arc`) arrived or reached its first
    /// KEXINIT in that time.
    #[serde(default)]
    pub delay_after_idle: Option<IdleDelay>,
    /// Replaces `kexinit_delay` when the server has been idle (as above) before the client
    /// identification arrived.
    #[serde(default)]
    pub kexinit_delay_after_idle: Option<IdleDelay>,
    /// How strictly the client identification line is validated.
    #[serde(default)]
    pub client_line: ClientLinePolicy,
}

/// Validation of the client identification line. The defaults accept any line that starts
/// with `SSH-` and split it at the first `-` after the protocol version.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientLinePolicy {
    /// A NUL byte in a client line is `violations.bad_identification` (checked as bytes
    /// arrive, before the line is complete).
    #[serde(default)]
    pub reject_nul: bool,
    /// A CR not immediately followed by LF is `violations.bad_identification`.
    #[serde(default)]
    pub reject_bare_cr: bool,
    /// Parse the line the way C's `sscanf(line, "SSH-%d.%d-%[^\n]")` does: two decimal
    /// integers (leading blanks and a sign allowed), a `-`, then at least one character. A
    /// line that does not parse is `violations.bad_identification`; the version compared
    /// with `accepted_client_versions` is the normalised `major.minor`.
    #[serde(default)]
    pub numeric_version: bool,
    /// An empty software version (`SSH-2.0-`) is `violations.bad_identification`.
    #[serde(default)]
    pub require_software: bool,
    /// Longest line content, terminator excluded; longer is
    /// `violations.identification_too_long` (checked as bytes arrive). `limits.max_identification_line`
    /// still bounds the buffer.
    #[serde(default)]
    pub max_content_length: Option<usize>,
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
    /// `first_kex_packet_follows` as sent. A guessed packet follows only with
    /// `transport.server_guess`.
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
    /// Extensions sent before the answer to the first USERAUTH_REQUEST (OpenSSH's
    /// `ext-info-in-auth@openssh.com`). Empty: none.
    #[serde(default)]
    pub at_first_auth_request: Vec<Extension>,
    /// When set, `at_first_auth_request` and `before_auth_success` are sent only to a client
    /// whose own EXT_INFO named this extension.
    #[serde(default)]
    pub in_auth_requires_client_extension: Option<String>,
    /// The client's EXT_INFO is read only before its SERVICE_REQUEST; a later one gets
    /// `violations.unexpected_message` (else it is read at any time).
    #[serde(default)]
    pub client_only_before_service: bool,
    /// A client's EXT_INFO that announces more extensions than this gets
    /// `violations.unexpected_message`. `None`: no count is refused.
    #[serde(default)]
    pub client_max_extensions: Option<u32>,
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

/// A delay drawn from `[min_ms, max_ms]` (microsecond resolution) with environment
/// randomness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayRange {
    /// Lower bound in milliseconds.
    #[serde(default)]
    pub min_ms: u64,
    /// Upper bound in milliseconds (values below `min_ms` mean exactly `min_ms`).
    #[serde(default)]
    pub max_ms: u64,
    /// Distribution over the range.
    #[serde(default)]
    pub shape: DelayShape,
}

/// A delay that replaces the usual one after the server has been idle: a forking server
/// starts its per-connection processes more slowly when nothing ran for a while. Below
/// `from_ms` of idleness the usual delay applies; from `to_ms` on this one always does; in
/// between this one applies with a probability rising linearly. A server that has not been
/// active yet counts as idle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdleDelay {
    /// Idle time (ms) below which the usual delay applies.
    #[serde(default)]
    pub from_ms: u64,
    /// Idle time (ms) from which this delay always applies.
    #[serde(default)]
    pub to_ms: u64,
    /// The delay.
    pub delay: DelayRange,
}

/// Distribution of a [`DelayRange`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelayShape {
    /// Uniform over the range.
    #[default]
    Uniform,
    /// Mean of three uniform draws: bell-shaped, centred on the middle of the range (the
    /// shape of Linux-PAM's fail-delay randomisation).
    MeanOfThree,
}

/// Per-user minimum response time for unsuccessful authentication requests, as servers use
/// to hide which user names exist: `base_us` plus a per-user part derived from a per-server
/// secret, stretched when the request itself took longer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserDelay {
    /// Fixed part, microseconds.
    pub base_us: u64,
    /// Range of the per-user part, microseconds (`H(secret, user) mod spread_us`).
    #[serde(default)]
    pub spread_us: u64,
    /// Methods answered without the minimum (e.g. `none`).
    #[serde(default)]
    pub exempt_methods: Vec<String>,
    /// When the request already took longer than the minimum, double the minimum until it
    /// exceeds the elapsed time and wait for the difference (else no extra wait).
    #[serde(default)]
    pub double_until_elapsed: bool,
    /// No wait at all once the request took longer than this, microseconds (0: no cap).
    #[serde(default)]
    pub max_elapsed_us: u64,
}

/// How the engine reacts to an event it must not tolerate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// Send SSH_MSG_DISCONNECT and close. `description` may contain the placeholders
    /// `{user}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}`, `{detail}`,
    /// `{msg_type}` and `{seqnr}` (number and sequence number of the packet being handled),
    /// `{channel_id}` (channel number named by the packet being handled),
    /// `{service}` (service of the last USERAUTH_REQUEST), and `{old_user}` / `{old_service}`
    /// (user and service of the first USERAUTH_REQUEST).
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

impl Reaction {
    /// Whether the connection ends with it.
    pub(crate) fn ends_connection(&self) -> bool {
        matches!(
            self,
            Self::Disconnect { .. } | Self::Line { .. } | Self::Close
        )
    }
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
    /// Shortest RSA modulus, in bits, a key may have (sshd's `RequiredRSASize`). A shorter
    /// key is captured and refused, and its request is no login attempt.
    #[serde(default = "default_rsa_bits")]
    pub minimum_rsa_bits: u32,
    /// Answer USERAUTH_PK_OK to a query (no signature) for a key the policy accepts.
    #[serde(default = "yes")]
    pub answer_queries: bool,
    /// Whether a rejected query counts towards `max_attempts`.
    #[serde(default = "yes")]
    pub count_queries: bool,
    /// OpenSSH certificates (`*-cert-v01@openssh.com`; the algorithms must also be in
    /// `accepted_algorithms`).
    #[serde(default)]
    pub certificates: CertificatePolicy,
    /// Security keys (`sk-*`; the algorithms must also be in `accepted_algorithms`).
    #[serde(default)]
    pub security_keys: SecurityKeyPolicy,
    /// SSH_MSG_DEBUG the client gets after USERAUTH_SUCCESS, once for each of its earlier
    /// publickey requests (queries included) whose plain key the policy accepted, as a
    /// server that reads `authorized_keys` notes what a line permits. `{user}`: the account.
    #[serde(default)]
    pub accepted_key_debug: Option<String>,
}

/// When a user certificate may authenticate (besides the policy's verdict and a valid
/// signature by the certified key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicy {
    /// SHA-256 fingerprints (`SHA256:…`) of the CA keys trusted to sign user certificates.
    /// Empty: no certificate authenticates (they are still parsed and captured).
    #[serde(default)]
    pub trusted_ca_fingerprints: Vec<String>,
    /// The user name must be one of the certificate's principals.
    #[serde(default = "yes")]
    pub require_principal: bool,
    /// A certificate without principals matches any user name (else none).
    #[serde(default)]
    pub empty_principals_match_any: bool,
    /// The validity window is checked against the environment clock.
    #[serde(default = "yes")]
    pub check_validity: bool,
    /// A critical option other than `force-command`, `source-address` and `verify-required`
    /// refuses the certificate. `source-address` is checked against the peer address,
    /// `verify-required` against the security-key flags.
    #[serde(default = "yes")]
    pub refuse_unknown_critical_options: bool,
    /// A certificate's `force-command` replaces what the client asks to run (else it is only
    /// captured): `exec`, `shell` and `sftp` subsystem requests reach the backend as `exec`
    /// of the forced command, with the client's command in `SSH_ORIGINAL_COMMAND`. A forced
    /// `internal-sftp` leaves the `sftp` subsystem with the engine.
    #[serde(default)]
    pub apply_force_command: bool,
    /// Signature algorithms a CA may use (sshd's `CASignatureAlgorithms`). Empty: any the
    /// engine verifies.
    #[serde(default)]
    pub ca_signature_algorithms: Vec<String>,
    /// How a session opened with a certificate is held to its `permit-*` extensions. `None`:
    /// they are only captured.
    #[serde(default)]
    pub permissions: Option<CertificatePermissions>,
}

/// What a certificate without a `permit-*` extension is refused, and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePermissions {
    /// Answer to `direct-tcpip` without `permit-port-forwarding` (`tcpip-forward` and its
    /// cancel get REQUEST_FAILURE).
    pub forwarding_refusal: Refusal,
    /// DEBUG sent with the refusal of `x11-req` without `permit-X11-forwarding`.
    #[serde(default)]
    pub x11_refusal_debug: Option<String>,
    /// DEBUG sent after a certificate has logged in; `{options}` is each granted one with a
    /// space before it (`agent-forwarding`, `command`, `no-touch-required`,
    /// `port-forwarding`, `pty`, `user-rc`, `x11-forwarding`).
    #[serde(default)]
    pub options_debug: Option<String>,
}

impl Default for CertificatePolicy {
    fn default() -> Self {
        Self {
            trusted_ca_fingerprints: Vec::new(),
            require_principal: true,
            empty_principals_match_any: false,
            check_validity: true,
            refuse_unknown_critical_options: true,
            apply_force_command: false,
            ca_signature_algorithms: Vec::new(),
            permissions: None,
        }
    }
}

/// When a security-key signature may authenticate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityKeyPolicy {
    /// The user-presence flag must be set.
    #[serde(default)]
    pub require_user_presence: bool,
    /// The user-verification flag must be set.
    #[serde(default)]
    pub require_user_verification: bool,
}

fn yes() -> bool {
    true
}

fn default_rsa_bits() -> u32 {
    1024
}

impl Default for PublicKeyPolicy {
    fn default() -> Self {
        Self {
            accepted_algorithms: Vec::new(),
            minimum_rsa_bits: default_rsa_bits(),
            answer_queries: true,
            count_queries: true,
            certificates: CertificatePolicy::default(),
            security_keys: SecurityKeyPolicy::default(),
            accepted_key_debug: None,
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
    /// GSSAPI mechanisms the server takes up, as hexadecimal DER object identifiers. With
    /// `gssapi-with-mic` among `methods` and one of these offered, the client's token is
    /// asked for, captured and refused. Empty: the method is refused at once.
    #[serde(default)]
    pub gssapi_mechanisms: Vec<String>,
    /// Public-key behaviour.
    #[serde(default)]
    pub publickey: PublicKeyPolicy,
    /// A `none` request that is the connection's first USERAUTH_REQUEST never counts, even
    /// with `count_none`.
    #[serde(default)]
    pub none_free_on_first_request: bool,
    /// Per-user minimum response time for failed (and postponed) requests.
    #[serde(default)]
    pub user_delay: Option<UserDelay>,
    /// A password-change request (`change` flag set) never authenticates and fails without
    /// `failure_delay` (no verification takes place).
    #[serde(default)]
    pub refuse_password_change: bool,
    /// An empty password never authenticates and fails without `failure_delay`, as with a
    /// server that does not permit empty passwords and refuses one before it verifies
    /// anything.
    #[serde(default)]
    pub refuse_empty_password: bool,
    /// Reaction to SERVICE_REQUEST and USERAUTH_REQUEST after authentication. `None`:
    /// USERAUTH_REQUEST is ignored and SERVICE_REQUEST gets `violations.unknown_service`.
    #[serde(default)]
    pub after_success: Option<Reaction>,
    /// A USERAUTH_REQUEST naming a service other than `ssh-connection` proceeds as for an
    /// invalid user: it can only fail, with the usual delays; when the credential would have
    /// been accepted, `on_unknown_service` applies after `success_delay`. Off:
    /// `on_unknown_service` applies as soon as the request arrives.
    #[serde(default)]
    pub unknown_service_fails_auth: bool,
    /// The user name is followed by optional suffixes the account lookup ignores
    /// (`user:style`, `user/role`, as OpenSSH reads them). `None`: the name is the account.
    #[serde(default)]
    pub user_name_suffixes: Option<UserNameSuffixes>,
    /// A `gssapi-with-mic` request that lists mechanisms, none of which is taken up, fails
    /// without counting towards `max_attempts`.
    #[serde(default)]
    pub unusable_gssapi_uncounted: bool,
    /// The accounts whose `gssapi-with-mic` exchange is taken up: a server takes one up
    /// only for an account that exists. Empty: any name.
    #[serde(default)]
    pub gssapi_accounts: Vec<String>,
    /// The accounts that exist, as far as a source is held to account: a `publickey` or
    /// `hostbased` request for another name fails like any other but is not an attempt
    /// ([`crate::admission::Outcome`]), as with a server that never looks at the key of an
    /// account it does not have. Empty: every name exists.
    #[serde(default)]
    pub accounts: Vec<String>,
    /// Numbers of the authentication method range (60 to 79) that end the connection,
    /// without a word, when they arrive after the first USERAUTH_REQUEST and no exchange is
    /// waiting for them: the reference has taken their handlers away. Others get
    /// `violations.unexpected_message`.
    #[serde(default)]
    pub close_on_stray_messages: Vec<u8>,
}

/// Suffixes of a user name. The account is the name up to the first `role` character and,
/// before it, the first `style` character. A public-key signature covers the account, with
/// the style of the connection's first request when it had one; a role is never covered.
/// An empty style (`user:`) on a signature that would be accepted closes the connection, as
/// the reference's two processes then disagree about the signed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserNameSuffixes {
    /// Introduces the style (`:`).
    pub style: char,
    /// Introduces the role (`/`).
    pub role: char,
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
    /// `eow@openssh.com` request ("no more input will be read"), sent only when the client
    /// has not sent CHANNEL_EOF and its software matches `eow_client_software`.
    Eow,
}

/// One possible order of the messages that end a session channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseOrder {
    /// Only for sessions with (`true`) or without (`false`) a pty; absent: both.
    #[serde(default)]
    pub pty: Option<bool>,
    /// Only for sessions started with (`true`) or without (`false`) `subsystem`; absent:
    /// both.
    #[serde(default)]
    pub subsystem: Option<bool>,
    /// Only when the client had (`true`) or had not (`false`) sent CHANNEL_EOF when the
    /// session ended; absent: both.
    #[serde(default)]
    pub client_eof: Option<bool>,
    /// Only when the client's CHANNEL_EOF came at most this long after the session started
    /// (before it counts too); absent: any time.
    #[serde(default)]
    pub client_eof_within_ms: Option<u64>,
    /// Only when the program's last output came (`true`) or did not come (`false`) within
    /// [`SessionPolicy::output_at_end_ms`] of its end, so that it was still on its way when
    /// the program exited; a program that wrote nothing did not. Absent: both.
    #[serde(default)]
    pub output_at_end: Option<bool>,
    /// Relative weight among the matching orders.
    #[serde(default = "weight_one")]
    pub weight: u32,
    /// The order.
    pub sequence: Vec<CloseStep>,
}

fn default_output_at_end_ms() -> u64 {
    5
}

fn weight_one() -> u32 {
    1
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
    /// Order for sessions that have a pty (`None`: `close_sequence`).
    #[serde(default)]
    pub close_sequence_pty: Option<Vec<CloseStep>>,
    /// Alternative orders, for a reference that races the end of the child's output against
    /// its exit status: one is drawn by weight among those whose conditions match the
    /// session. None matching (or empty): `close_sequence_pty` / `close_sequence`.
    #[serde(default)]
    pub close_orders: Vec<CloseOrder>,
    /// How long before its end a program's output still counts as written at the end, for
    /// [`CloseOrder::output_at_end`].
    #[serde(default = "default_output_at_end_ms")]
    pub output_at_end_ms: u64,
    /// Client software patterns (`*`, `?`; matched against the identification text after
    /// `SSH-x.y-`) that receive `CloseStep::Eow`. Empty: every client.
    #[serde(default)]
    pub eow_client_software: Vec<String>,
    /// WINDOW_ADJUST sent when `shell`, `exec` or `subsystem` starts, before its success
    /// reply. With it, `initial_window_size` may be 0.
    #[serde(default)]
    pub window_on_start: Option<u32>,
    /// SSH_MSG_DEBUG text (always_display false) sent before refusing `x11-req`.
    #[serde(default)]
    pub x11_refusal_debug: Option<String>,
    /// Delay before an accepted `shell`, `exec` or `subsystem` is acknowledged (a forking
    /// server creating the session process).
    #[serde(default)]
    pub start_delay: DelayRange,
    /// Delay between that acknowledgement and the backend starting (the product executing
    /// the user's shell). Decides, for instance, whether a client's early EOF arrives before
    /// a short command ends.
    #[serde(default)]
    pub backend_delay: DelayRange,
    /// Request types refused once the channel has started its program, without a look at
    /// what follows their name (a server that hands them to no one by then, so that nothing
    /// in them can end the connection). What can be read of them is reported all the same.
    #[serde(default)]
    pub refuse_after_start: Vec<String>,
    /// Request types the server knows and reads to their end, so that bytes after the last
    /// field are a violation, but refuses.
    #[serde(default)]
    pub read_and_refused: Vec<String>,
    /// A client's `eow@openssh.com` stops the program's standard output: what waits for the
    /// window is dropped, no EOF follows, and a program without a terminal that writes
    /// afterwards is ended by `close_while_running.broken_pipe_signal`. The request itself is
    /// answered as refused.
    #[serde(default)]
    pub eow_stops_output: bool,
    /// Reaction to a second `pty-req` on one channel. `None`: it is answered like the first.
    #[serde(default)]
    pub second_pty: Option<Reaction>,
    /// `auth-agent-req@openssh.com` succeeds once per connection; asked again, on any
    /// channel, it fails.
    #[serde(default)]
    pub agent_once: bool,
    /// The names `signal` takes; it then succeeds only for one of them, on a channel that
    /// runs its program. Empty: every `signal` succeeds and is handed to the backend.
    #[serde(default)]
    pub signal_names: Vec<String>,
    /// `break` succeeds only on a running program with a terminal.
    #[serde(default)]
    pub break_needs_pty: bool,
    /// Channel numbers a granted agent forwarding holds for the rest of the connection (the
    /// server's listening socket is a channel).
    #[serde(default)]
    pub agent_listener_channels: u32,
    /// What a client's CLOSE does to a session whose program still runs. `None`: the CLOSE
    /// is answered at once and the program wound down (`limits.close_grace_ms`).
    #[serde(default)]
    pub close_while_running: Option<CloseWhileRunning>,
    /// What precedes EOF in the close sequence (`exit_status`, `eow`) goes out as soon as
    /// the program returns, while output of its still waits for the client's window; EOF and
    /// CLOSE follow that output.
    #[serde(default)]
    pub exit_status_before_held_output: bool,
    /// A session whose output used up the client's window to the last byte keeps its EOF
    /// and CLOSE until the window is opened again, as it does while output waits.
    #[serde(default)]
    pub eof_waits_for_window: bool,
}

/// A server that keeps a session after the client's CLOSE until its program has ended: the
/// program's input ends, what it writes goes nowhere, and `exit-status` (or `exit-signal`)
/// then CLOSE are sent, without EOF.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseWhileRunning {
    /// A session with a terminal is hung up at once and reports this signal (`HUP`); its
    /// program is wound down. `None`: it is treated as one without a terminal.
    #[serde(default)]
    pub terminal_signal: Option<String>,
    /// Signal reported by a program that wrote after the CLOSE (`PIPE`). `None`: its own
    /// status.
    #[serde(default)]
    pub broken_pipe_signal: Option<String>,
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
            close_sequence_pty: None,
            close_orders: Vec::new(),
            output_at_end_ms: default_output_at_end_ms(),
            eow_client_software: Vec::new(),
            window_on_start: None,
            x11_refusal_debug: None,
            start_delay: DelayRange::default(),
            backend_delay: DelayRange::default(),
            refuse_after_start: Vec::new(),
            read_and_refused: Vec::new(),
            eow_stops_output: false,
            second_pty: None,
            agent_once: false,
            signal_names: Vec::new(),
            break_needs_pty: false,
            agent_listener_channels: 0,
            close_while_running: None,
            exit_status_before_held_output: false,
            eof_waits_for_window: false,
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
    /// `cancel-tcpip-forward` succeeds only for an address and port granted earlier on the
    /// connection (else it follows `reply`). A granted forward, whoever granted it, is always
    /// cancelled.
    #[serde(default)]
    pub cancel_requires_forward: bool,
    /// Ports below this are refused (non-root users cannot bind them); 0: none.
    #[serde(default)]
    pub refuse_ports_below: u16,
    /// A port already granted on the connection is refused when asked for again with the
    /// same address, or after an address that listens on every socket (one not listed in
    /// `listener_channels`).
    #[serde(default)]
    pub refuse_port_in_use: bool,
    /// Channel numbers a granted forward holds, as a server that listens with one channel
    /// per socket takes them. `None`: none.
    #[serde(default)]
    pub listener_channels: Option<ListenerChannels>,
}

/// A server that grants socket forwards: a path goes to one forward at a time, and a cancel
/// succeeds for a granted one only. Nothing listens and no file is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamlocalForward {
    /// Longest path granted, in bytes.
    pub max_path: usize,
    /// Channel numbers a granted forward holds until it is cancelled.
    #[serde(default)]
    pub listener_channels: u32,
    /// Whether the path of a cancelled forward can be granted again (`false`: the server
    /// leaves its socket file behind).
    #[serde(default)]
    pub rebind_after_cancel: bool,
    /// The path is looked up before it is granted: it is given to
    /// [`crate::files::SshFileSystem::bind_socket`], or, where that is not implemented, its
    /// directory must exist and be writable by the user and nothing may be there. Relative
    /// paths start from `/`. Without a file system every path passes.
    #[serde(default)]
    pub check_path: bool,
    /// An empty path is granted (Linux takes it for an abstract socket, which goes with the
    /// connection).
    #[serde(default)]
    pub grant_empty_path: bool,
    /// A `direct-streamlocal@openssh.com` open of a path this connection forwards reaches
    /// that forward: the server opens `forwarded-streamlocal@openssh.com` to the client and
    /// joins the two channels.
    #[serde(default)]
    pub loop_back: bool,
}

/// Channel numbers held by the listeners of one granted remote forward, by the address the
/// client asked for. A dual-stack server binds two sockets for a name or a wildcard and one
/// for a numeric loopback address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerChannels {
    /// For an address not listed.
    pub default: u32,
    /// For particular addresses, as the client wrote them.
    #[serde(default)]
    pub addresses: Vec<ListenerAddress>,
}

/// The listeners of a forward asked for one address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerAddress {
    /// The requested address, compared byte for byte.
    pub address: String,
    /// Channel numbers it takes.
    pub channels: u32,
}

impl ListenerChannels {
    /// Most numbers one forward may hold.
    pub const MAX: u32 = 8;

    /// Numbers a forward asked for `address` holds.
    pub(crate) fn for_address(&self, address: &str) -> u32 {
        self.addresses
            .iter()
            .find(|a| a.address == address)
            .map_or(self.default, |a| a.channels)
            .min(Self::MAX)
    }
}

/// How the server numbers the channels it confirms or opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelNumbering {
    /// The lowest number not in use: a closed channel's number is given again.
    LowestFree,
    /// Counting up, no number given twice.
    #[default]
    Sequential,
}

/// Which channels `max_channels` limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelLimit {
    /// Every channel open at once.
    #[default]
    All,
    /// Only `session` channels, forwarding channels being neither counted nor refused
    /// (a server whose limit is on sessions).
    Sessions,
}

/// What the server's resolver makes of the host of a `direct-tcpip` request. Nothing is
/// looked up: addresses written as numbers and the names listed here resolve, and get the
/// persona's `direct_tcpip` reaction; anything else is refused as the reference refuses it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectTcpipNames {
    /// Names that resolve (compared without case): `localhost` and the decoy's own.
    #[serde(default)]
    pub resolvable: Vec<String>,
    /// A name that does not resolve.
    pub unknown_name: Refusal,
    /// An empty host.
    pub empty_name: Refusal,
    /// A port above 65535 (refused before anything else is looked at).
    pub bad_port: Refusal,
}

impl DirectTcpipNames {
    /// The refusal for `host`; `None` when it resolves.
    pub(crate) fn refusal(&self, host: &str) -> Option<&Refusal> {
        if host.is_empty() {
            return Some(&self.empty_name);
        }
        let resolves = inet_aton(host)
            || host.parse::<std::net::Ipv6Addr>().is_ok()
            || self.resolvable.iter().any(|n| n.eq_ignore_ascii_case(host));
        (!resolves).then_some(&self.unknown_name)
    }
}

/// Whether `host` is an IPv4 address as `inet_aton` reads one: one to four numbers, decimal,
/// octal or hexadecimal, the last filling the bytes that are left.
fn inet_aton(host: &str) -> bool {
    let number = |part: &str| -> Option<u32> {
        let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
        let (digits, radix) = match hex {
            Some(d) => (d, 16),
            None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
            None => (part, 10),
        };
        // `from_str_radix` would take a sign.
        if !digits.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        u32::from_str_radix(digits, radix).ok()
    };
    let parts: Vec<&str> = host.split('.').take(5).collect();
    let Some((last, first)) = parts.split_last() else {
        return false;
    };
    let room = match first.len() {
        0 => u32::MAX,
        1 => 0x00ff_ffff,
        2 => 0xffff,
        3 => 0xff,
        _ => return false,
    };
    first.iter().all(|p| number(p).is_some_and(|n| n <= 0xff))
        && number(last).is_some_and(|n| n <= room)
}

impl ConnectionBehaviour {
    /// The initial window of a forwarding channel.
    pub(crate) fn forwarding_window(&self) -> u32 {
        self.forwarding_window_size
            .unwrap_or(self.initial_window_size)
    }
}

/// Connection-protocol behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionBehaviour {
    /// Initial window advertised in OPEN_CONFIRMATION of a session channel.
    #[serde(default = "default_window")]
    pub initial_window_size: u32,
    /// Initial window of a forwarding channel: advertised in the OPEN_CONFIRMATION of a
    /// `direct-tcpip` channel and in the `forwarded-tcpip` channels we open. Absent:
    /// `initial_window_size`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding_window_size: Option<u32>,
    /// Maximum packet size advertised in OPEN_CONFIRMATION.
    #[serde(default = "default_max_channel_packet")]
    pub max_packet_size: u32,
    /// Send WINDOW_ADJUST once this many bytes have been consumed (0 = half the window).
    #[serde(default)]
    pub window_adjust_threshold: u32,
    /// Open channels allowed at once (which ones: `max_channels_scope`).
    #[serde(default = "default_max_channels")]
    pub max_channels: u32,
    /// Which channels `max_channels` limits.
    #[serde(default)]
    pub max_channels_scope: ChannelLimit,
    /// How channels are numbered.
    #[serde(default)]
    pub channel_numbering: ChannelNumbering,
    /// Session channel details.
    #[serde(default)]
    pub session: SessionPolicy,
    /// `direct-tcpip` (local forwarding) behaviour.
    #[serde(default)]
    pub direct_tcpip: ForwardReaction,
    /// Which hosts of a `direct-tcpip` request resolve. `None`: the host is not looked at.
    #[serde(default)]
    pub direct_tcpip_names: Option<DirectTcpipNames>,
    /// `tcpip-forward` (remote forwarding) behaviour.
    #[serde(default)]
    pub tcpip_forward: RemoteForwardPolicy,
    /// `streamlocal-forward@openssh.com` and its cancel. `None`: answered from
    /// `global_requests_success` like any other request.
    #[serde(default)]
    pub streamlocal_forward: Option<StreamlocalForward>,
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
    /// Reaction to a session CHANNEL_OPEN after `no-more-sessions@openssh.com`. `None`: the
    /// `too_many_channels` refusal.
    #[serde(default)]
    pub session_after_no_more_sessions: Option<Reaction>,
    /// Host-key announcement sent after authentication (`hostkeys-00@openssh.com`).
    #[serde(default)]
    pub hostkeys_announcement: Option<HostKeysAnnouncement>,
    /// Data beyond the window is taken up to a share of the window before the reaction
    /// (`violations.window_exceeded`), and a packet larger than `max_packet_size` is dropped
    /// without one. Data for a session with no program yet is dropped. `None`: any excess,
    /// and any oversized packet, gets the reaction.
    #[serde(default)]
    pub window_overrun: Option<WindowOverrun>,
    /// Bytes a program's input takes before the program reads them (a pipe's buffer): they
    /// count as consumed for window adjustments.
    #[serde(default)]
    pub program_input_buffer: u32,
    /// Adjust as OpenSSH does: once `window_adjust_threshold` of the window is used, or less
    /// than half of it is left, with whatever has been consumed by then. Off: once that much
    /// has been consumed.
    #[serde(default)]
    pub adjust_window_by_use: bool,
    /// Refusal of `direct-streamlocal@openssh.com` opens, which the engine never connects.
    /// `None`: `unknown_channel_type`.
    #[serde(default)]
    pub direct_streamlocal: Option<Refusal>,
    /// A forwarding channel whose far end has ended gets EOF only: CLOSE follows once the
    /// client has sent EOF, sends data there is nobody to take, or closes the channel, as
    /// with a server that closes a channel when both its directions are done. Off: EOF and
    /// CLOSE go together.
    #[serde(default)]
    pub relay_close_waits_for_client: bool,
    /// Extended data the client sends on an open channel goes nowhere, is not read past its
    /// type and costs no window (a server that writes standard error and never takes it).
    /// Off: it is input like any other data on a forwarding channel, and discarded on a
    /// session.
    #[serde(default)]
    pub ignore_client_extended_data: bool,
}

/// The slack a server gives a client that sends more than the window allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowOverrun {
    /// Excess tolerated, in percent of the channel's largest window. The count starts again
    /// with each packet that fits.
    pub grace_percent: u32,
    /// What the server holds for a channel, in bytes its program or relay has not read
    /// (beyond a pipe's worth, `program_input_buffer`), before it ends the connection
    /// without a word: OpenSSH's channel output buffer, 128 MiB. `None`: the connection
    /// goes on. The engine itself keeps no more than the window, a pipe and the grace for
    /// a channel; what a client sends beyond that is counted here and dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_bytes: Option<u64>,
}

/// Global request listing the server's host keys, sent after USERAUTH_SUCCESS (OpenSSH
/// `UpdateHostKeys` support).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeysAnnouncement {
    /// Request name, e.g. `hostkeys-00@openssh.com`.
    pub request: String,
    /// Key types announced, in this order (`ssh-rsa`, `ecdsa-sha2-nistp256`, `ssh-ed25519`…);
    /// types without key material are skipped.
    pub key_types: Vec<String>,
    /// Delay after USERAUTH_SUCCESS.
    #[serde(default)]
    pub delay: DelayRange,
    /// Request name of the client's proof request (`hostkeys-prove-00@openssh.com`),
    /// answered with one signature per requested key. `None`: treated as any other request.
    #[serde(default)]
    pub prove_request: Option<String>,
    /// Signature algorithm for an RSA proof when the negotiated host-key algorithm is not
    /// an RSA one: the first of these the client's first KEXINIT offered…
    #[serde(default = "default_rsa_proof_preference")]
    pub rsa_proof_preference: Vec<String>,
    /// …else this one.
    #[serde(default = "default_rsa_proof_fallback")]
    pub rsa_proof_fallback: String,
}

fn default_rsa_proof_preference() -> Vec<String> {
    vec!["rsa-sha2-512".to_owned(), "rsa-sha2-256".to_owned()]
}

fn default_rsa_proof_fallback() -> String {
    "ssh-rsa".to_owned()
}

/// Transport-layer extras.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportBehaviour {
    /// `ping@openssh.com` handling. `None`: the PING number is an unknown message.
    #[serde(default)]
    pub ping: Option<PingPolicy>,
    /// What happens to the packet a client sends after a KEXINIT with
    /// `first_kex_packet_follows` set.
    #[serde(default)]
    pub client_guess: ClientGuess,
    /// A guessed key-exchange packet the server sends right after its KEXINIT when the
    /// proposal has `first_kex_packet_follows` set. `None`: nothing follows.
    #[serde(default)]
    pub server_guess: Option<ServerGuess>,
}

/// Treatment of a client's guessed key-exchange packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientGuess {
    /// RFC 4253 §7: a guess is right when the two sides' first key-exchange methods are the
    /// same and so are their first host-key algorithms; a wrong one is ignored, whatever its
    /// message number.
    #[default]
    Rfc,
    /// The packet after a flagged KEXINIT is always ignored, right guess or not.
    AlwaysIgnore,
    /// The flag is not honoured: the packet is processed as if no guess had been announced.
    NeverIgnore,
}

/// The server's guessed key-exchange packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerGuess {
    /// The packet payload (message number first), hex.
    pub payload_hex: String,
    /// Also after re-key KEXINITs (else only the first).
    #[serde(default)]
    pub on_rekey: bool,
}

/// Decodes hex (either case, no separators).
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    b.chunks(2)
        .map(|pair| match pair {
            [h, l] => Some(digit(*h)? << 4 | digit(*l)?),
            _ => None,
        })
        .collect()
}

/// `ping@openssh.com` (OpenSSH PROTOCOL §1.9): PING carries a string echoed in PONG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingPolicy {
    /// Message number of PING.
    pub request: u8,
    /// Message number of PONG (a PONG from the client is ignored).
    pub reply: u8,
    /// Answer before authentication (else ignore).
    #[serde(default)]
    pub before_auth: bool,
    /// Answer while a key exchange is in progress (else ignore).
    #[serde(default)]
    pub during_kex: bool,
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
            forwarding_window_size: None,
            max_packet_size: default_max_channel_packet(),
            window_adjust_threshold: 0,
            max_channels: default_max_channels(),
            max_channels_scope: ChannelLimit::default(),
            channel_numbering: ChannelNumbering::default(),
            session: SessionPolicy::default(),
            direct_tcpip: ForwardReaction::default(),
            direct_tcpip_names: None,
            tcpip_forward: RemoteForwardPolicy::default(),
            streamlocal_forward: None,
            unknown_channel_type: unknown_channel_refusal(),
            too_many_channels: resource_refusal(),
            global_requests_success: Vec::new(),
            session_after_no_more_sessions: None,
            hostkeys_announcement: None,
            window_overrun: None,
            program_input_buffer: 0,
            adjust_window_by_use: false,
            direct_streamlocal: None,
            relay_close_waits_for_client: false,
            ignore_client_extended_data: false,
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
    /// Added to `login_grace_ms` for each connection: a uniform value below this.
    #[serde(default)]
    pub login_grace_jitter_ms: u64,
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
            login_grace_jitter_ms: 0,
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
    /// Reaction to a client's KEXINIT after the first key exchange but before it has
    /// authenticated; the connection then carries on with the keys it has. `None`: as after
    /// authentication.
    #[serde(default)]
    pub before_auth: Option<Reaction>,
    /// A client's re-key with no algorithm in common ends before the server's KEXINIT is
    /// sent (it was queued and never flushed).
    #[serde(default)]
    pub silent_on_no_common_algorithm: bool,
    /// While a re-key is under way, connection messages are served as at any time and what
    /// they call for is held until NEWKEYS; a program's output waits in the channel, so its
    /// `exit-status` goes first; a `ping@openssh.com` gets no answer.
    #[serde(default)]
    pub serve_during_kex: bool,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            after_bytes: None,
            after_packets: None,
            after_ms: None,
            accept_client_rekey: true,
            rekey_kexinit: None,
            before_auth: None,
            silent_on_no_common_algorithm: false,
            serve_during_kex: false,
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
    /// Reference to a channel that does not exist (see also `unknown_channel_by_message`).
    #[serde(default)]
    pub unknown_channel: Reaction,
    /// Per message number, the reaction to a reference to a channel that does not exist
    /// (placeholder `{channel_id}`); numbers not listed use `unknown_channel`.
    #[serde(default)]
    pub unknown_channel_by_message: std::collections::BTreeMap<u8, Reaction>,
    /// Decompression failure or bomb.
    #[serde(default)]
    pub compression_error: Reaction,
    /// A hard resource limit was hit (`limits`).
    #[serde(default)]
    pub resource_limit: Reaction,
    /// A message number outside the transport range (1–49) before the first key exchange
    /// has completed. `None`: `unexpected_message` or `unknown_message` as for any message.
    #[serde(default)]
    pub non_transport_before_kex: Option<Reaction>,
    /// Strict KEX: the client's KEXINIT was not its first packet. `None`: `strict_kex`.
    #[serde(default)]
    pub strict_kex_not_first: Option<Reaction>,
    /// During a strict initial key exchange, out-of-sequence key-exchange messages (a second
    /// KEXINIT, an early NEWKEYS, another method's message) get `strict_kex` instead of
    /// `kex_unexpected_message`.
    #[serde(default)]
    pub strict_kex_covers_sequence: bool,
    /// After a MAC error, keep reading and discarding what the client sends before applying
    /// `mac_error` (a server that hides where the corruption was found). `None`: at once.
    #[serde(default)]
    pub read_on_mac_error: Option<ReadOn>,
    /// The same after a bad packet length (`bad_packet_length`).
    #[serde(default)]
    pub read_on_bad_length: Option<ReadOn>,
    /// Per message number, the reaction that replaces every other treatment of it (numbers the
    /// server refuses before looking at them).
    #[serde(default)]
    pub refused_messages: std::collections::BTreeMap<u8, Reaction>,
    /// A `padding_length` below the minimum of 4 (placeholder `{detail}`: the value).
    /// `None`: `bad_padding`.
    #[serde(default)]
    pub short_padding: Option<Reaction>,
    /// Bytes left after the last field of KEXINIT, of the client's key-exchange value, of
    /// SERVICE_REQUEST, of a `none`, `password`, `keyboard-interactive` or `publickey`
    /// request (the last only once the algorithm is known and the key readable) and of
    /// INFO_RESPONSE. `None`: they are overlooked (those of KEXINIT are reported in its
    /// event).
    #[serde(default)]
    pub trailing_bytes: Option<Reaction>,
    /// Per message number (93 window adjust, 96 EOF, 97 CLOSE…), the reaction to bytes
    /// after the last field, instead of `trailing_bytes`.
    #[serde(default)]
    pub trailing_bytes_by_message: std::collections::BTreeMap<u8, Reaction>,
    /// Channel requests that go on after their last field and are answered with a failure,
    /// instead of getting `trailing_bytes`.
    #[serde(default)]
    pub trailing_bytes_refused_requests: Vec<String>,
    /// Per message number, the reaction to a channel message that cannot be read, instead
    /// of `malformed_message` (93 window adjust, 95 extended data without its type).
    #[serde(default)]
    pub malformed_by_message: std::collections::BTreeMap<u8, Reaction>,
    /// Per message number, the reaction to an open answer (91, 92) for a channel that was
    /// not waiting for one, instead of `unexpected_message` (placeholder `{channel_id}`).
    #[serde(default)]
    pub unexpected_by_message: std::collections::BTreeMap<u8, Reaction>,
    /// Extended data on an open channel after the client's EOF (placeholder
    /// `{channel_id}`). `None`: it is treated like any other.
    #[serde(default)]
    pub extended_data_after_eof: Option<Reaction>,
    /// A WINDOW_ADJUST that takes the window beyond 2^32 - 1 (`None`: the window stays
    /// there).
    #[serde(default)]
    pub window_overflow: Option<Reaction>,
    /// A `publickey-hostbound-v00@openssh.com` request that names another host key than the
    /// server's (`None`: the attempt fails like any other).
    #[serde(default)]
    pub hostbound_mismatch: Option<Reaction>,
    /// Strings the reference reads as C strings (service, user and method names, passwords,
    /// keyboard-interactive responses, algorithm names, terminal, command, subsystem,
    /// environment and signal names, forwarding addresses): with a reaction here, one NUL at
    /// the end is not part of the string and a NUL anywhere else gets the reaction. `None`:
    /// the bytes are taken as they are.
    #[serde(default)]
    pub embedded_nul: Option<Reaction>,
}

/// Reading on after a framing error, before the reaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOn {
    /// Bytes to have read, counted from the start of the offending packet.
    pub bytes: u64,
    /// React anyway after this long.
    #[serde(default = "default_read_on_ms")]
    pub max_ms: u64,
}

fn default_read_on_ms() -> u64 {
    60_000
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
            unknown_channel_by_message: std::collections::BTreeMap::new(),
            malformed_by_message: std::collections::BTreeMap::new(),
            unexpected_by_message: std::collections::BTreeMap::new(),
            extended_data_after_eof: None,
            compression_error: Reaction::Close,
            resource_limit: Reaction::Close,
            non_transport_before_kex: None,
            strict_kex_not_first: None,
            strict_kex_covers_sequence: false,
            read_on_mac_error: None,
            read_on_bad_length: None,
            refused_messages: std::collections::BTreeMap::new(),
            short_padding: None,
            trailing_bytes: None,
            trailing_bytes_by_message: std::collections::BTreeMap::new(),
            trailing_bytes_refused_requests: Vec::new(),
            window_overflow: None,
            hostbound_mismatch: None,
            embedded_nul: None,
        }
    }
}

/// SFTP requests extended with `SSH_FXP_EXTENDED` that the engine can answer. Others may be
/// advertised only with `allow_unimplemented_extensions` (they are then answered as
/// unsupported).
pub const SFTP_EXTENSIONS_IMPLEMENTED: &[&str] = &[
    "posix-rename@openssh.com",
    "statvfs@openssh.com",
    "fstatvfs@openssh.com",
    "hardlink@openssh.com",
    "fsync@openssh.com",
    "lsetstat@openssh.com",
    "limits@openssh.com",
    "expand-path@openssh.com",
    "home-directory",
    "copy-data",
    "users-groups-by-id@openssh.com",
];

/// SFTP (protocol version 3 wire format) served by the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpPersona {
    /// Subsystem names the engine serves itself.
    #[serde(default = "default_sftp_subsystems")]
    pub subsystems: Vec<String>,
    /// Version announced in SSH_FXP_VERSION (1 to 3; the wire format is version 3's).
    #[serde(default = "default_sftp_version")]
    pub version: u32,
    /// Announce the client's version when it is lower than `version` (else always
    /// `version`).
    #[serde(default)]
    pub answer_lower_client_version: bool,
    /// Extension pairs of SSH_FXP_VERSION, in order (`value` is the data string). Requests
    /// for extensions not listed here are unsupported.
    #[serde(default)]
    pub extensions: Vec<Extension>,
    /// Allow `extensions` to name requests the engine cannot answer.
    #[serde(default)]
    pub allow_unimplemented_extensions: bool,
    /// Linux `fs.protected_hardlinks`: a user other than root hard-links another's file only
    /// when it is a regular file, not set-uid or set-gid-executable, that the user can read
    /// and write; a directory is never linked. Refused with the permission status.
    #[serde(default)]
    pub protected_hardlinks: bool,
    /// Message text of SSH_FXP_STATUS by status code (absent: empty).
    #[serde(default)]
    pub status_messages: BTreeMap<u32, String>,
    /// Language tag of SSH_FXP_STATUS.
    #[serde(default)]
    pub status_language: String,
    /// Status code per file-system failure (absent: `not_found` 2, `permission_denied` 3,
    /// `unsupported` 8, every other kind 4).
    #[serde(default)]
    pub error_status: BTreeMap<FsError, u32>,
    /// Status code of a request that cannot be parsed (`close_on_malformed` off).
    #[serde(default = "default_bad_message")]
    pub malformed_status: u32,
    /// A request that cannot be parsed ends the subsystem instead of being answered.
    #[serde(default)]
    pub close_on_malformed: bool,
    /// Long-listing lines of SSH_FXP_NAME replies to READDIR.
    #[serde(default)]
    pub longname: LongnameFormat,
    /// Handle strings.
    #[serde(default)]
    pub handles: HandleFormat,
    /// Entries per READDIR reply.
    #[serde(default = "default_readdir_batch")]
    pub readdir_batch: u32,
    /// READDIR lists `.` and `..` first.
    #[serde(default)]
    pub readdir_dot_entries: bool,
    /// REALPATH of a path that does not exist fails (else the normalised path is returned).
    #[serde(default)]
    pub realpath_must_exist: bool,
    /// Long name of REALPATH and READLINK replies; placeholder `{path}`.
    #[serde(default)]
    pub realpath_longname: String,
    /// REALPATH replies carry the target's attributes (else an empty attribute set).
    #[serde(default)]
    pub realpath_attributes: bool,
    /// SSH_FXP_SYMLINK carries the target first and the link second (else link, target).
    #[serde(default)]
    pub symlink_target_first: bool,
    /// Mode reported for a file being uploaded before it exists in the file system.
    #[serde(default = "default_created_mode")]
    pub created_mode: u32,
    /// `exit-status` when the client ends the subsystem (`None`: no exit status).
    #[serde(default)]
    pub exit_status: Option<u32>,
    /// `exit-status` when a request that cannot be served ends it (`None`: `exit_status`).
    #[serde(default)]
    pub malformed_exit_status: Option<u32>,
    /// A message of a type the engine does not serve gets no reply (else it is answered as
    /// unsupported).
    #[serde(default)]
    pub ignore_unknown_requests: bool,
    /// Status for what an operating system reports as a bad descriptor: reading a handle
    /// opened for writing or the reverse, CLOSE or fsync of a handle that is not open
    /// (`None`: the `bad_handle` status, which every other use of such a handle gets).
    #[serde(default)]
    pub bad_descriptor_status: Option<u32>,
    /// FSTAT and FSETSTAT of a directory handle fail as an unknown handle does.
    #[serde(default)]
    pub fstat_needs_file_handle: bool,
    /// A READ of zero bytes is answered with empty data (else end of file).
    #[serde(default)]
    pub empty_read_is_data: bool,
    /// Paths reach the operating system as C strings: one with a NUL byte cannot be parsed, an
    /// empty one names nothing (except to REALPATH), and one that ends in `/` names a
    /// directory only. Else NUL is a character, and an empty path is the home directory.
    #[serde(default)]
    pub posix_paths: bool,
    /// Status of a READ, a WRITE or a size that reaches beyond offset 2^63 - 1, where a
    /// signed offset ends (`None`: they are served as any other).
    #[serde(default)]
    pub offset_overflow_status: Option<u32>,
    /// Values of the `limits@openssh.com` reply (`None`: from `limits`).
    #[serde(default)]
    pub limits_reply: Option<SftpLimitsReply>,
    /// Open handles behave as Unix file descriptors: they follow a rename and go on reading a
    /// removed file, and what is being uploaded shows in `stat` and reads of its path. Else
    /// each request is served from the file system alone.
    #[serde(default)]
    pub posix_files: bool,
    /// A second SSH_FXP_INIT is answered with SSH_FXP_VERSION again (else it gets nothing).
    #[serde(default)]
    pub answer_second_init: bool,
    /// `exit-status` when a packet longer than `limits.max_packet` ends the subsystem
    /// (`None`: `malformed_exit_status`).
    #[serde(default)]
    pub oversized_exit_status: Option<u32>,
    /// `copy-data` moves this many bytes at a time and counts each piece off the stated
    /// length, however much of it there was; what goes wrong with the last piece is not
    /// reported (`None`: every failure is).
    #[serde(default)]
    pub copy_data_piece: Option<u32>,
    /// `expand-path` and `home-directory` look other users up in the decoy's `/etc/passwd`
    /// (`None`: they know only the session's user).
    #[serde(default)]
    pub user_homes: Option<UserHomes>,
    /// Bounds.
    #[serde(default)]
    pub limits: SftpLimits,
}

/// What a server that looks users up says of one it does not find.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserHomes {
    /// `expand-path` of `~name`.
    pub expand_unknown: SftpStatusReply,
    /// `home-directory`.
    pub directory_unknown: SftpStatusReply,
}

/// An SSH_FXP_STATUS with a text of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpStatusReply {
    /// Status code.
    pub code: u32,
    /// Message text (absent: that of `status_messages` for the code).
    #[serde(default)]
    pub message: Option<String>,
}

fn default_sftp_subsystems() -> Vec<String> {
    vec!["sftp".to_owned()]
}
fn default_sftp_version() -> u32 {
    3
}
fn default_bad_message() -> u32 {
    5
}
fn default_readdir_batch() -> u32 {
    100
}
fn default_created_mode() -> u32 {
    0o100_644
}

/// The four values of a `limits@openssh.com` reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpLimitsReply {
    /// Longest packet.
    pub max_packet_length: u64,
    /// Longest READ.
    pub max_read_length: u64,
    /// Longest WRITE.
    pub max_write_length: u64,
    /// Open handles.
    pub max_open_handles: u64,
}

/// SFTP bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpLimits {
    /// Longest request packet accepted (longer ends the subsystem).
    #[serde(default = "default_sftp_packet")]
    pub max_packet: u32,
    /// READ lengths are clamped to this.
    #[serde(default = "default_sftp_read")]
    pub max_read: u32,
    /// Open handles at once (more: failure status).
    #[serde(default = "default_sftp_handles")]
    pub max_handles: u32,
    /// Bytes of one upload captured.
    #[serde(default = "default_upload_capture")]
    pub max_upload_capture: usize,
    /// Bytes held for all uploads open at once; a write that would go past it is accepted
    /// and left out of the capture, as past `max_upload_capture`.
    #[serde(default = "default_buffered_capture")]
    pub max_buffered_capture: usize,
    /// Longest path.
    #[serde(default = "default_max_path")]
    pub max_path: usize,
    /// Directory entries read from the file system for one listing.
    #[serde(default = "default_dir_entries")]
    pub max_dir_entries: usize,
    /// Bound on each file-system call, milliseconds.
    #[serde(default = "default_fs_timeout")]
    pub fs_timeout_ms: u64,
}

fn default_sftp_packet() -> u32 {
    262_144
}
fn default_sftp_read() -> u32 {
    65_536
}
fn default_sftp_handles() -> u32 {
    256
}
fn default_upload_capture() -> usize {
    16 * 1024 * 1024
}
fn default_buffered_capture() -> usize {
    64 * 1024 * 1024
}
fn default_max_path() -> usize {
    4096
}
fn default_dir_entries() -> usize {
    10_000
}
fn default_fs_timeout() -> u64 {
    10_000
}

impl Default for SftpLimits {
    fn default() -> Self {
        Self {
            max_packet: default_sftp_packet(),
            max_read: default_sftp_read(),
            max_handles: default_sftp_handles(),
            max_upload_capture: default_upload_capture(),
            max_buffered_capture: default_buffered_capture(),
            max_path: default_max_path(),
            max_dir_entries: default_dir_entries(),
            fs_timeout_ms: default_fs_timeout(),
        }
    }
}

/// How handle strings look.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleFormat {
    /// Encoding of the handle number.
    #[serde(default)]
    pub encoding: HandleEncoding,
    /// Number of the first handle.
    #[serde(default)]
    pub first: u32,
    /// The number of the handle closed last is given out again first (else numbers only
    /// count up).
    #[serde(default)]
    pub reuse_last_closed: bool,
}

/// Encoding of a handle number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandleEncoding {
    /// Four bytes, big-endian.
    #[default]
    U32Be,
    /// ASCII decimal digits.
    Decimal,
}

/// Long-listing line template. Placeholders `{perms} {nlink} {owner} {group} {uid} {gid}
/// {size} {mtime} {name}`, each optionally aligned in N columns: `{owner:<8}`, `{size:>8}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LongnameFormat {
    /// The line.
    #[serde(default = "default_longname")]
    pub template: String,
    /// `{mtime}` format (`%Y %y %m %d %e %H %M %S %b`) for times within `recent_seconds` of
    /// now.
    #[serde(default = "default_old_time")]
    pub recent_time: String,
    /// `{mtime}` format otherwise.
    #[serde(default = "default_old_time")]
    pub old_time: String,
    /// Window for `recent_time` (0: always `old_time`).
    #[serde(default)]
    pub recent_seconds: u64,
    /// Times in the future use `old_time` even inside the window.
    #[serde(default)]
    pub future_is_old: bool,
    /// Offset of the displayed times from UTC.
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

fn default_longname() -> String {
    "{perms} {nlink} {owner} {group} {size} {mtime} {name}".to_owned()
}
fn default_old_time() -> String {
    "%Y-%m-%d %H:%M".to_owned()
}

impl Default for LongnameFormat {
    fn default() -> Self {
        Self {
            template: default_longname(),
            recent_time: default_old_time(),
            old_time: default_old_time(),
            recent_seconds: 0,
            future_is_old: false,
            utc_offset_minutes: 0,
        }
    }
}

/// Legacy SCP served by the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScpPersona {
    /// Program names recognised as the first word of an `exec` command (a leading path is
    /// ignored: `/usr/bin/scp` matches `scp`).
    #[serde(default = "default_scp_programs")]
    pub programs: Vec<String>,
    /// Text of a per-file error, sent as an SCP warning (`\x01`, newline appended).
    /// Placeholders `{program} {path} {reason}`.
    #[serde(default = "default_scp_error")]
    pub error_template: String,
    /// `{reason}` per failure kind (absent: neutral English).
    #[serde(default)]
    pub reasons: BTreeMap<FsError, String>,
    /// Text of a fatal protocol error (`\x02`); placeholders `{program} {detail}`.
    #[serde(default = "default_scp_protocol_error")]
    pub protocol_error: String,
    /// The whole line for one kind of protocol error, in place of `protocol_error` with the
    /// engine's wording; placeholders `{program} {detail} {line}` (`line`: the record, or
    /// the refused file name).
    #[serde(default)]
    pub protocol_error_lines: BTreeMap<ScpProtocolError, String>,
    /// Protocol errors are sent as warnings (`\x01`); they end the transfer all the same.
    #[serde(default)]
    pub protocol_errors_are_warnings: bool,
    /// A file record's mode must be exactly four octal digits (else up to six are taken).
    #[serde(default)]
    pub four_digit_modes: bool,
    /// An `E` record outside any directory is acknowledged and ends the transfer (else it is
    /// a protocol error).
    #[serde(default)]
    pub end_without_directory_ends: bool,
    /// Error messages name paths as the command did (else the absolute paths they stand
    /// for).
    #[serde(default)]
    pub report_paths_as_given: bool,
    /// An upload to a path that ends in `/` and is not a directory fails (`is_a_directory`),
    /// as opening it would. Else the `/` is overlooked.
    #[serde(default)]
    pub posix_paths: bool,
    /// The remote shell expands `~` and `{a,b}` in the command's paths, and `[…]` among its
    /// wildcards, as `bash` does. Else only `*` and `?` are expanded.
    #[serde(default)]
    pub shell_expansion: bool,
    /// Source mode, a directory named without `-r`: `{reason}` (absent: `is_a_directory`).
    #[serde(default)]
    pub not_regular_file: Option<String>,
    /// Sink mode, a directory received without `-r`: `{reason}` (absent:
    /// `is_a_directory`).
    #[serde(default)]
    pub directory_without_recursive: Option<String>,
    /// Source mode, a wildcard that needs more than `limits.max_expansion_steps`: the
    /// `{reason}` of this kind of failure is reported for the word. The default is what a
    /// shell leads to when it cannot expand a word: no file has that name.
    #[serde(default = "default_expansion_limit_error")]
    pub expansion_limit_error: FsError,
    /// Standard-error text for a command whose options cannot be served (newline appended
    /// when not empty).
    #[serde(default)]
    pub usage: String,
    /// Exit status after a transfer without errors.
    #[serde(default)]
    pub exit_success: u32,
    /// Exit status after errors.
    #[serde(default = "default_scp_failure")]
    pub exit_failure: u32,
    /// What the command does when its input ends before the transfer does. `None`: it ends
    /// as after a transfer.
    #[serde(default)]
    pub lost_connection: Option<ScpLostConnection>,
    /// Bounds.
    #[serde(default)]
    pub limits: ScpLimits,
}

/// An `scp` whose input ends while it waits for an acknowledgement or inside a file's data:
/// it exits with `exit_failure`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScpLostConnection {
    /// Warning sent when the input ends inside the data of a file being received
    /// (`\x01`, newline appended); placeholder `{program}`. Empty: nothing is sent.
    #[serde(default)]
    pub file_cut: String,
}

impl ScpPersona {
    /// The byte that starts a protocol-error line.
    pub(crate) fn error_code(&self) -> u8 {
        if self.protocol_errors_are_warnings {
            1
        } else {
            2
        }
    }
}

/// The protocol errors `protocol_error_lines` can word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScpProtocolError {
    /// The first message of an upload is no record.
    UnrecognisedFirstRecord,
    /// A later message is no record.
    ExpectedControlRecord,
    /// An empty line where a record belongs.
    EmptyLine,
    /// A file or directory record: the mode is not octal.
    BadMode,
    /// No space after the mode.
    ModeNotDelimited,
    /// No digit where the size belongs.
    SizeNotPresent,
    /// No space after the size.
    SizeNotDelimited,
    /// The size does not fit.
    SizeOutOfRange,
    /// The name is empty, `.`, `..` or has a `/`.
    UnexpectedFilename,
    /// A time record: no modification time.
    MtimeNotPresent,
    /// No space after the modification time.
    MtimeNotDelimited,
    /// The modification time's microseconds are wrong.
    MtimeMicrosecondsNotDelimited,
    /// No access time.
    AtimeNotPresent,
    /// No space after the access time.
    AtimeNotDelimited,
    /// The access time's microseconds are wrong.
    AtimeMicrosecondsNotDelimited,
    /// A directory record in a transfer without `-r`.
    DirectoryWithoutRecursive,
    /// An upload command naming more than one target.
    AmbiguousTarget,
}

fn default_scp_programs() -> Vec<String> {
    vec!["scp".to_owned()]
}
fn default_scp_error() -> String {
    "{program}: {path}: {reason}".to_owned()
}
fn default_scp_protocol_error() -> String {
    "{program}: protocol error: {detail}".to_owned()
}
fn default_scp_failure() -> u32 {
    1
}
fn default_expansion_limit_error() -> FsError {
    FsError::NotFound
}

/// SCP bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScpLimits {
    /// Longest control line.
    #[serde(default = "default_scp_line")]
    pub max_line: usize,
    /// Bytes of one upload captured (the rest is read and dropped).
    #[serde(default = "default_upload_capture")]
    pub max_file_capture: usize,
    /// Largest size a `C` line may announce (larger: protocol error).
    #[serde(default = "default_scp_file_size")]
    pub max_file_size: u64,
    /// Files per command, either direction.
    #[serde(default = "default_scp_files")]
    pub max_files: u32,
    /// Directory depth.
    #[serde(default = "default_scp_depth")]
    pub max_depth: u32,
    /// Bytes per read from the file system when sending.
    #[serde(default = "default_scp_chunk")]
    pub read_chunk: u32,
    /// Longest path.
    #[serde(default = "default_max_path")]
    pub max_path: usize,
    /// Work one command may put into its wildcards and braces, all words together: a
    /// directory listed, a name examined and a name looked up are a step each, and every 32
    /// characters read, matched or written are one more. A wildcard that needs more fails
    /// (`expansion_limit_error`); braces draw on it too.
    #[serde(default = "default_scp_expansion")]
    pub max_expansion_steps: u64,
    /// Paths the braces of one command may make, all its words together. A word past it
    /// stands as it was written.
    #[serde(default = "default_brace_words")]
    pub max_brace_words: usize,
    /// Characters read and written to expand the braces of one command. A word that would
    /// take more stands as it was written. The work is done as the command is read, before
    /// anything can yield, so it is kept small.
    #[serde(default = "default_brace_work")]
    pub max_brace_work: u64,
    /// Bound on each file-system call and on each wait for the client, milliseconds.
    #[serde(default = "default_fs_timeout")]
    pub timeout_ms: u64,
}

fn default_scp_line() -> usize {
    4096
}
fn default_scp_file_size() -> u64 {
    1 << 32
}
fn default_scp_files() -> u32 {
    1024
}
fn default_scp_depth() -> u32 {
    32
}
fn default_scp_expansion() -> u64 {
    65_536
}
fn default_brace_words() -> usize {
    256
}
fn default_brace_work() -> u64 {
    1 << 18
}
fn default_scp_chunk() -> u32 {
    16_384
}

impl Default for ScpLimits {
    fn default() -> Self {
        Self {
            max_line: default_scp_line(),
            max_file_capture: default_upload_capture(),
            max_file_size: default_scp_file_size(),
            max_files: default_scp_files(),
            max_depth: default_scp_depth(),
            read_chunk: default_scp_chunk(),
            max_path: default_max_path(),
            max_expansion_steps: default_scp_expansion(),
            max_brace_words: default_brace_words(),
            max_brace_work: default_brace_work(),
            timeout_ms: default_fs_timeout(),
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
    /// Bytes of accepted environment names and values kept per channel; a variable that
    /// would pass it is refused.
    #[serde(default = "default_env_bytes")]
    pub max_env_bytes_per_channel: usize,
    /// Channels opened over the whole connection.
    #[serde(default = "default_total_channels")]
    pub max_channels_total: u32,
    /// Bytes of a forwarded channel captured in events.
    #[serde(default = "default_capture")]
    pub max_forward_capture: usize,
    /// Bytes of channel data the server does not take (past a window or a packet limit, or
    /// for no channel) that are recorded all the same, over the connection.
    #[serde(default = "default_capture")]
    pub max_refused_capture: usize,
    /// `direct-tcpip` targets recorded over the connection for opens refused at a channel
    /// limit; further ones are only counted, in an anomaly when the connection ends.
    #[serde(default = "default_refused_targets")]
    pub max_refused_targets: u32,
    /// Backend output buffered per channel while the client's window is closed.
    #[serde(default = "default_pending")]
    pub max_pending_output: usize,
    /// Time a write to the client may stall before the connection is dropped.
    #[serde(default = "default_write_stall")]
    pub write_stall_ms: u64,
    /// Time the handler's forwarding policy may take to decide (then the persona decides).
    #[serde(default = "default_forward_decision")]
    pub forward_decision_ms: u64,
    /// Bytes of upload content the connection holds in memory at once, over every SFTP
    /// session, SCP transfer and shell session (`sftp.limits.max_buffered_capture` bounds
    /// one SFTP session); what would pass it is accepted and left out of the capture.
    #[serde(default = "default_buffered_uploads")]
    pub max_buffered_uploads: usize,
    /// Bytes the connection holds in memory for directory listings not yet sent, over
    /// every SFTP handle and session. A listing that would pass it fails its READDIR.
    #[serde(default = "default_buffered_listings")]
    pub max_buffered_listings: usize,
    /// Bytes the connection may make the server fill, copy or read that the client did not
    /// send, over every SFTP session: the zeros up to a write past the end of an upload,
    /// what `copy-data` copies, and the content kept for open handles when a file loses its
    /// name. Each byte of it is also hashed when its upload is recorded. Past it a request
    /// is answered the same and the upload's capture is marked truncated.
    #[serde(default = "default_generated_bytes")]
    pub max_generated_bytes: usize,
    /// Time a program still running when the client closes its channel, or the connection
    /// ends, gets to take the input already received, milliseconds. It gets no new input
    /// and what it writes goes nowhere. It only matters to a program that waits for
    /// something else (a delay of its own, a slow file system); the connection's other
    /// messages wait for it meanwhile.
    #[serde(default = "default_close_grace")]
    pub close_grace_ms: u64,
    /// Bytes recorded of each name a client gives for a channel or a forward: the channel
    /// type, host and originator of a `direct-tcpip` open, the address of a remote forward
    /// and a socket path. The rest of the name is left out of the events.
    #[serde(default = "default_recorded_name")]
    pub max_recorded_name: usize,
    /// Socket paths recorded over the connection (channel opens and forward requests); the
    /// events of later ones carry none, and an anomaly counts them when the connection ends.
    #[serde(default = "default_refused_targets")]
    pub max_recorded_sockets: u32,
}

fn default_generated_bytes() -> usize {
    64 * 1024 * 1024
}
fn default_close_grace() -> u64 {
    100
}
fn default_recorded_name() -> usize {
    4096
}

fn default_forward_decision() -> u64 {
    10_000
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
fn default_refused_targets() -> u32 {
    256
}
fn default_buffered_listings() -> usize {
    16 * 1024 * 1024
}
fn default_buffered_uploads() -> usize {
    64 * 1024 * 1024
}
fn default_env_bytes() -> usize {
    262_144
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
            max_env_bytes_per_channel: default_env_bytes(),
            max_channels_total: default_total_channels(),
            max_forward_capture: default_capture(),
            max_refused_capture: default_capture(),
            max_refused_targets: default_refused_targets(),
            max_pending_output: default_pending(),
            write_stall_ms: default_write_stall(),
            forward_decision_ms: default_forward_decision(),
            max_buffered_uploads: default_buffered_uploads(),
            max_buffered_listings: default_buffered_listings(),
            max_generated_bytes: default_generated_bytes(),
            close_grace_ms: default_close_grace(),
            max_recorded_name: default_recorded_name(),
            max_recorded_sockets: default_refused_targets(),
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
        if let Some(admission) = &self.admission
            && let Err(e) = admission.check()
        {
            issue("admission", e.to_string());
        }
        if self
            .account_umasks
            .iter()
            .any(|(name, mask)| name.is_empty() || *mask > 0o777)
        {
            issue(
                "account_umasks",
                "must map account names to permission bits (0 to 0o777)".to_owned(),
            );
        }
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
        for (i, oid) in self.auth.gssapi_mechanisms.iter().enumerate() {
            if oid.is_empty() || oid.len() % 2 != 0 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                issue(
                    &format!("auth.gssapi_mechanisms[{i}]"),
                    "must be a DER object identifier in hexadecimal".to_owned(),
                );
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
        let opens_later = c.session.window_on_start.is_some_and(|w| w > 0);
        if c.max_packet_size < 512 || (c.initial_window_size == 0 && !opens_later) {
            issue(
                "connection",
                "max_packet_size must be >= 512 and initial_window_size > 0 (or \
                 session.window_on_start set)"
                    .to_owned(),
            );
        }
        if c.forwarding_window() == 0 {
            issue(
                "connection.forwarding_window_size",
                "a forwarding channel needs a window: set this, or initial_window_size".to_owned(),
            );
        }
        let most = ListenerChannels::MAX;
        if c.tcpip_forward
            .listener_channels
            .as_ref()
            .is_some_and(|l| l.default > most || l.addresses.iter().any(|a| a.channels > most))
        {
            issue(
                "connection.tcpip_forward.listener_channels",
                format!("a forward holds at most {most} channel numbers"),
            );
        }
        if c.streamlocal_forward
            .is_some_and(|s| s.listener_channels > most)
        {
            issue(
                "connection.streamlocal_forward.listener_channels",
                format!("at most {most}"),
            );
        }
        if c.session.agent_listener_channels > most {
            issue(
                "connection.session.agent_listener_channels",
                format!("at most {most}"),
            );
        }
        if let Some(g) = &self.transport.server_guess
            && decode_hex(&g.payload_hex).is_none_or(|b| b.is_empty() || b.len() > 32_768)
        {
            issue(
                "transport.server_guess.payload_hex",
                "must be 1 to 32768 bytes of hex".to_owned(),
            );
        }
        if let Some(p) = &self.transport.ping
            && (p.request < 50 || p.reply < 50 || p.request == p.reply)
        {
            issue(
                "transport.ping",
                "request and reply must be distinct message numbers >= 50".to_owned(),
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
        if let Some(s) = &self.sftp {
            if s.subsystems.is_empty() {
                issue("sftp.subsystems", "at least one name is needed".to_owned());
            }
            if !(1..=3).contains(&s.version) {
                issue("sftp.version", "must be 1, 2 or 3".to_owned());
            }
            if s.readdir_batch == 0 || s.limits.max_read == 0 || s.limits.max_handles == 0 {
                issue(
                    "sftp",
                    "readdir_batch, limits.max_read and limits.max_handles must be positive"
                        .to_owned(),
                );
            }
            if s.limits.max_packet < 1024 || s.limits.max_path < 2 {
                issue(
                    "sftp.limits",
                    "max_packet must be >= 1024 and max_path >= 2".to_owned(),
                );
            }
            for e in &s.extensions {
                if e.name.is_empty() {
                    issue("sftp.extensions", "empty extension name".to_owned());
                } else if !s.allow_unimplemented_extensions
                    && !SFTP_EXTENSIONS_IMPLEMENTED.contains(&e.name.as_str())
                {
                    issue(
                        "sftp.extensions",
                        format!(
                            "{} is advertised but not implemented by this engine",
                            e.name
                        ),
                    );
                }
            }
        }
        if let Some(s) = &self.scp {
            if s.programs.is_empty() {
                issue("scp.programs", "at least one name is needed".to_owned());
            }
            if s.limits.max_line < 64 || s.limits.read_chunk == 0 || s.limits.max_path < 2 {
                issue(
                    "scp.limits",
                    "max_line must be >= 64, read_chunk positive, max_path >= 2".to_owned(),
                );
            }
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

    #[test]
    fn listener_channel_counts_are_bounded() {
        let mut p = crate::testclient::persona();
        let fields = |p: &SshPersona| -> Vec<String> {
            match p.validate() {
                Ok(()) => Vec::new(),
                Err(issues) => issues.into_iter().map(|i| i.field).collect(),
            }
        };
        assert!(fields(&p).is_empty());
        let over = ListenerChannels::MAX + 1;
        p.connection.session.agent_listener_channels = over;
        p.connection.tcpip_forward.listener_channels = Some(ListenerChannels {
            default: 1,
            addresses: vec![ListenerAddress {
                address: "::1".to_owned(),
                channels: over,
            }],
        });
        assert_eq!(
            fields(&p),
            [
                "connection.tcpip_forward.listener_channels",
                "connection.session.agent_listener_channels"
            ]
        );
    }
}

#[cfg(test)]
mod direct_tcpip_names {
    use super::*;
    use proptest::prelude::*;

    fn names() -> DirectTcpipNames {
        let refusal = |description: &str| Refusal {
            code: 2,
            description: description.to_owned(),
            language: String::new(),
        };
        DirectTcpipNames {
            resolvable: vec!["localhost".to_owned(), "nwt-bastion01".to_owned()],
            unknown_name: refusal("unknown"),
            empty_name: refusal("empty"),
            bad_port: refusal("port"),
        }
    }

    #[test]
    fn what_the_reference_resolved_and_what_it_did_not() {
        let names = names();
        for host in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "010.0.0.1",
            "::1",
            "localhost",
            "LocalHost",
            "nwt-bastion01",
            "0",
        ] {
            assert_eq!(names.refusal(host), None, "{host}");
        }
        for host in [
            "[::1]",
            "::1%lo",
            "nosuchhost.invalid",
            "a b",
            "1.2.3.4.5",
            "256.0.0.1",
            "+1",
            "1.+2",
            "08",
            "0x",
            "1..2",
            "127.0.0.1.",
        ] {
            assert_eq!(names.refusal(host), Some(&names.unknown_name), "{host}");
        }
        assert_eq!(names.refusal(""), Some(&names.empty_name));
    }

    proptest! {
        #[test]
        fn any_host_is_classified(host in ".{0,64}") {
            let _ = names().refusal(&host);
        }
    }
}
