//! The IMAP persona.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use super::{
    DateFormat, FinalToken, Identity, ImapReply, LineEnding, MechanismKind, PersonaError,
    SessionLimits, StartTlsPipelined, ViolationAction, check_mechanisms, check_range, check_verbs,
    perr,
};
use crate::template::Template;

/// Verbs the IMAP engine implements. A persona enables them per state in
/// [`CommandStates`]; `UID` covers `UID FETCH|SEARCH|STORE|COPY|MOVE|EXPUNGE`.
pub const IMAP_VERBS: &[&str] = &[
    "CAPABILITY",
    "NOOP",
    "LOGOUT",
    "STARTTLS",
    "LOGIN",
    "AUTHENTICATE",
    "ID",
    "ENABLE",
    "NAMESPACE",
    "LIST",
    "LSUB",
    "STATUS",
    "SELECT",
    "EXAMINE",
    "CREATE",
    "DELETE",
    "RENAME",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "APPEND",
    "IDLE",
    "CHECK",
    "CLOSE",
    "UNSELECT",
    "EXPUNGE",
    "SEARCH",
    "SORT",
    "THREAD",
    "FETCH",
    "STORE",
    "COPY",
    "MOVE",
    "UID",
    "GETQUOTA",
    "GETQUOTAROOT",
    "SETQUOTA",
    "COMPRESS",
    "GETACL",
    "SETACL",
    "DELETEACL",
    "LISTRIGHTS",
    "MYRIGHTS",
    "GETMETADATA",
    "SETMETADATA",
    "NOTIFY",
];

/// Complete description of one IMAP product build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapPersona {
    /// Who the host is.
    pub identity: Identity,
    /// Format of `{date}`. Absent: `{date}` renders empty.
    #[serde(default)]
    pub date_format: Option<DateFormat>,
    /// The connection greeting.
    pub greeting: ImapGreeting,
    /// Capability lists per state, in the exact order sent.
    pub capabilities: CapabilitySets,
    /// Parsing tolerance and output string style.
    pub syntax: ImapSyntax,
    /// Size and count limits.
    pub limits: ImapLimits,
    /// Idle and auto-logout timers.
    pub timeouts: ImapTimeouts,
    /// Which verbs are accepted in which state.
    pub commands: CommandStates,
    /// Generic error responses.
    pub errors: ImapErrors,
    /// Literal handling.
    pub literals: ImapLiterals,
    /// STARTTLS.
    pub starttls: ImapStartTls,
    /// LOGIN and AUTHENTICATE.
    pub auth: ImapAuth,
    /// ID (RFC 2971).
    pub id: ImapId,
    /// ENABLE (RFC 5161).
    pub enable: ImapEnable,
    /// NAMESPACE (RFC 2342).
    pub namespace: ImapNamespace,
    /// LIST and LSUB.
    pub list: ImapList,
    /// STATUS.
    pub status: ImapStatusCommand,
    /// SELECT and EXAMINE.
    pub select: ImapSelect,
    /// CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE.
    pub mailboxes: ImapMailboxCommands,
    /// FETCH layout.
    pub fetch: ImapFetch,
    /// SEARCH.
    pub search: ImapSearch,
    /// STORE.
    pub store: ImapStoreCommand,
    /// COPY and MOVE.
    pub copy: ImapCopy,
    /// APPEND.
    pub append: ImapAppend,
    /// IDLE (RFC 2177).
    pub idle: ImapIdle,
    /// Flag lists.
    pub flags: ImapFlags,
    /// Responses of commands with a single outcome.
    pub replies: ImapReplies,
    /// CONDSTORE and QRESYNC (RFC 7162). Required when either capability is advertised.
    #[serde(default)]
    pub condstore: Option<ImapCondstore>,
    /// GETQUOTA, GETQUOTAROOT, SETQUOTA (RFC 9208). Required when QUOTA is advertised.
    #[serde(default)]
    pub quota: Option<ImapQuota>,
    /// COMPRESS (RFC 4978). Required when COMPRESS=DEFLATE is advertised.
    #[serde(default)]
    pub compress: Option<ImapCompress>,
    /// SORT and THREAD (RFC 5256). Required when SORT or THREAD= is advertised.
    #[serde(default)]
    pub sort: Option<ImapSort>,
    /// Access control lists (RFC 4314). Required when ACL is advertised.
    #[serde(default)]
    pub acl: Option<ImapAcl>,
    /// Annotations (RFC 5464). Required when METADATA or METADATA-SERVER is advertised.
    #[serde(default)]
    pub metadata: Option<ImapMetadata>,
    /// Notifications (RFC 5465). Required when NOTIFY is advertised.
    #[serde(default)]
    pub notify: Option<ImapNotify>,
}

/// NOTIFY (RFC 5465).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapNotify {
    /// The event types the server offers, as BADEVENT lists them.
    pub events: Vec<String>,
    /// How often the store is looked at while the client is silent.
    pub poll_secs: u64,
    /// Tagged OK of NOTIFY.
    pub ok: ImapReply,
    /// An event type the server does not offer (`{arg}`: those it does).
    pub bad_event: ImapReply,
    /// Events that may not be asked for together (RFC 5465 §5).
    pub bad_arguments: ImapReply,
    /// More mailboxes than `limits.notify_mailboxes_max`.
    pub too_complex: ImapReply,
}

/// METADATA (RFC 5464): the server annotations the product has, what a client may change, and
/// the responses. With `METADATA-SERVER` alone there are no mailbox annotations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapMetadata {
    /// Annotations of the server, e.g. `/shared/admin`.
    #[serde(default)]
    pub server_entries: BTreeMap<String, String>,
    /// Whether a client may set server annotations (they stay with its principal).
    pub server_writable: bool,
    /// Entries no client may set.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Whether `/private` entries can be set.
    pub private: bool,
    /// Whether GETMETADATA reports a named entry without a value as `NIL` (otherwise it is
    /// left out).
    pub absent_as_nil: bool,
    /// Largest value in octets.
    pub max_value: u64,
    /// Most entries of one mailbox (or of the server) a client may hold.
    pub max_entries: usize,
    /// Tagged OK of GETMETADATA.
    pub get_ok: ImapReply,
    /// Tagged OK of a GETMETADATA that left values out because of MAXSIZE (`{limit}`: the
    /// largest of them).
    pub get_longentries: ImapReply,
    /// Tagged OK of SETMETADATA.
    pub set_ok: ImapReply,
    /// An entry name that is not valid.
    pub bad_entry: ImapReply,
    /// An entry, or the server, that may not be changed.
    pub denied: ImapReply,
    /// A value above `max_value` (`{limit}`).
    pub too_big: ImapReply,
    /// More entries than `max_entries`.
    pub too_many: ImapReply,
    /// A `/private` entry where `private` is false.
    pub no_private: ImapReply,
    /// The store cannot keep the change.
    pub refused: ImapReply,
}

/// ACL (RFC 4314): which rights the server knows, what the owner of a mailbox has, and the
/// responses. Rights are single lowercase letters or digits. `RIGHTS=` is part of the
/// capability list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapAcl {
    /// Every right the server accepts, in the order it lists them.
    pub rights: String,
    /// Virtual rights of RFC 2086 (RFC 4314 §2.1.1), each with the rights it stands for,
    /// e.g. `c: kx`.
    #[serde(default)]
    pub virtual_rights: BTreeMap<String, String>,
    /// The owner's rights on a mailbox whose list was never changed.
    pub owner_rights: String,
    /// Rights the owner always has, whatever the list says.
    #[serde(default)]
    pub owner_always: String,
    /// Rights any other identifier is always granted.
    #[serde(default)]
    pub others_always: String,
    /// The groups LISTRIGHTS offers; the rights of one group are granted only together.
    pub listrights_optional: Vec<String>,
    /// Keep the entry of an identifier left without any right.
    #[serde(default)]
    pub keep_empty_entries: bool,
    /// Tagged OK of GETACL.
    pub getacl_ok: ImapReply,
    /// Tagged OK of SETACL.
    pub setacl_ok: ImapReply,
    /// Tagged OK of DELETEACL.
    pub deleteacl_ok: ImapReply,
    /// Tagged OK of LISTRIGHTS.
    pub listrights_ok: ImapReply,
    /// Tagged OK of MYRIGHTS.
    pub myrights_ok: ImapReply,
    /// SETACL with a right the server does not know (`{arg}`).
    pub bad_rights: ImapReply,
    /// An identifier that is empty, too long or not text.
    pub bad_identifier: ImapReply,
    /// A command lacking a right on a mailbox the user can list. Without the `l` right the
    /// reply is `errors.no_such_mailbox`.
    pub denied: ImapReply,
    /// The list cannot be stored (too many entries, or the store keeps none).
    pub refused: ImapReply,
}

/// SORT and THREAD responses (RFC 5256). Which of the commands and threading algorithms exist
/// is decided by the capability list (`SORT`, `THREAD=ORDEREDSUBJECT`, `THREAD=REFERENCES`);
/// charsets are those of `search`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapSort {
    /// Tagged OK of SORT.
    pub sort_ok: ImapReply,
    /// Tagged OK of THREAD.
    pub thread_ok: ImapReply,
}

impl ImapAcl {
    fn validate(&self) -> Result<(), PersonaError> {
        let right = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        let mut seen = String::new();
        for c in self.rights.chars() {
            if !right(c) || seen.contains(c) {
                return Err(perr(
                    "acl.rights",
                    "lowercase letters and digits, each once",
                ));
            }
            seen.push(c);
        }
        if seen.is_empty() {
            return Err(perr("acl.rights", "must not be empty"));
        }
        for (name, members) in &self.virtual_rights {
            let known = name.chars().count() == 1 && self.rights.contains(name.as_str());
            let real = !members.is_empty()
                && members.chars().all(|c| {
                    self.rights.contains(c) && !self.virtual_rights.contains_key(&c.to_string())
                });
            if !known || !real {
                return Err(perr(
                    "acl.virtual_rights",
                    "one right of `rights` standing for others that are not virtual",
                ));
            }
        }
        let listed = [
            ("acl.owner_rights", &self.owner_rights),
            ("acl.owner_always", &self.owner_always),
            ("acl.others_always", &self.others_always),
        ];
        let groups = self
            .listrights_optional
            .iter()
            .map(|g| ("acl.listrights_optional", g));
        for (path, s) in listed.into_iter().chain(groups) {
            if !s.chars().all(|c| self.rights.contains(c)) {
                return Err(perr(path, "names a right that `rights` does not list"));
            }
        }
        Ok(())
    }
}

/// QUOTA responses (RFC 9208). The store reports usage and the limit
/// ([`crate::MailStore::storage_quota`]); STORAGE is sent in units of 1024 octets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapQuota {
    /// Name of the principal's single quota root as sent (often `""`).
    pub root: String,
    /// Tagged OK of GETQUOTA and GETQUOTAROOT.
    pub ok: ImapReply,
    /// GETQUOTA of a root other than `root`, or of a principal without quota.
    pub no_such_root: ImapReply,
    /// SETQUOTA, which a decoy never allows.
    pub set_refused: ImapReply,
}

/// COMPRESS responses (RFC 4978).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapCompress {
    /// Tagged OK; compression starts after it.
    pub ok: ImapReply,
    /// Compression is already active.
    pub already_active: ImapReply,
    /// An algorithm other than DEFLATE.
    pub unknown_algorithm: ImapReply,
}

/// CONDSTORE and QRESYNC responses (RFC 7162). The extensions are active only where the
/// capability list of the state advertises them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapCondstore {
    /// Untagged line (after `* `) that SELECT and EXAMINE add once CONDSTORE is enabled,
    /// after the `select.untagged` lines (`{modseq}`).
    pub highest_modseq: Template,
    /// Untagged line (after `* `) sent when a QRESYNC session selects a mailbox while
    /// another one is selected.
    pub closed: Template,
    /// Tagged response of a STORE whose UNCHANGEDSINCE test failed for some messages
    /// (`{set}`: their UIDs for UID STORE, their numbers otherwise).
    pub modified: ImapReply,
    /// Most ranges listed in one VANISHED response; the rest of the list is dropped.
    #[serde(default = "default_vanished_ranges")]
    pub vanished_ranges_max: usize,
    /// Tagged OK of an EXPUNGE or UID EXPUNGE that removed messages once QRESYNC is enabled
    /// (`{modseq}`: the new highest mod-sequence, RFC 7162 §3.2.7). Absent:
    /// `replies.expunge_ok`.
    #[serde(default)]
    pub expunge_ok: Option<ImapReply>,
}

fn default_vanished_ranges() -> usize {
    1024
}

/// The greeting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapGreeting {
    /// Untagged OK (or PREAUTH/BYE). Put `CAPABILITY {capabilities}` in its code to advertise
    /// capabilities in the greeting.
    pub reply: ImapReply,
    /// Time before the greeting is sent, in milliseconds.
    #[serde(default)]
    pub delay_ms: u64,
    /// Behaviour for a client that talks before the greeting (only detectable with a delay).
    pub early_talker: ViolationAction<ImapReply>,
    /// Principal of a session greeted with PREAUTH (the store's mailbox it opens). Default:
    /// the empty principal.
    #[serde(default)]
    pub preauth_principal: String,
}

/// Capability lists, each in the exact order sent. The engine derives what it supports from
/// the list of the current state: `STARTTLS`, `LOGINDISABLED`, `AUTH=…`, `SASL-IR`,
/// `LITERAL+`, `LITERAL-`, `IDLE`, `NAMESPACE`, `ID`, `ENABLE`, `UNSELECT`, `UIDPLUS`, `MOVE`,
/// `CHILDREN`, `SPECIAL-USE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySets {
    /// Clear text, not authenticated.
    pub plain: Vec<String>,
    /// TLS (after STARTTLS or on an implicit-TLS port), not authenticated.
    pub tls: Vec<String>,
    /// Authenticated (clear text, or TLS when `tls_authenticated` is absent).
    pub authenticated: Vec<String>,
    /// Authenticated over TLS. Absent: `authenticated`.
    #[serde(default)]
    pub tls_authenticated: Option<Vec<String>>,
}

impl CapabilitySets {
    /// The list advertised in a given state.
    pub fn for_state(&self, tls: bool, authenticated: bool) -> &[String] {
        match (tls, authenticated) {
            (false, false) => &self.plain,
            (true, false) => &self.tls,
            (false, true) => &self.authenticated,
            (true, true) => self
                .tls_authenticated
                .as_deref()
                .unwrap_or(&self.authenticated),
        }
    }
}

/// Mailbox-name encoding on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxEncoding {
    /// RFC 3501 modified UTF-7.
    ModifiedUtf7,
    /// Raw UTF-8.
    Utf8,
}

/// How mailbox names are written in LIST, LSUB and STATUS responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxQuoting {
    /// As an atom when possible, quoted otherwise.
    WhenNeeded,
    /// Always as a quoted string.
    Always,
}

/// Parsing tolerance and output string style.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapSyntax {
    /// Line endings accepted.
    pub line_ending: LineEnding,
    /// Verbs and keywords are matched case-insensitively (RFC behaviour). If false, only
    /// upper case is recognised.
    pub verbs_case_insensitive: bool,
    /// Mailbox-name encoding.
    pub mailbox_encoding: MailboxEncoding,
    /// Mailbox-name quoting in responses.
    pub mailbox_quoting: MailboxQuoting,
    /// Strings in responses (envelope fields, ID values) longer than this are sent as
    /// literals; strings with CR, LF, NUL or 8-bit bytes always are.
    pub max_quoted_len: usize,
    /// Order of the checks a tagged command goes through after its verb is recognised.
    /// Each check appears once. Default: `[enabled, state, arguments]`.
    #[serde(default = "default_imap_checks")]
    pub check_order: Vec<ImapCheck>,
    /// Order of the untagged EXPUNGE responses when several messages go at once.
    #[serde(default)]
    pub expunge_order: ExpungeOrder,
}

/// One check before an IMAP command runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImapCheck {
    /// The verb is enabled by the persona (`errors.unknown_command`).
    Enabled,
    /// The verb is allowed in the current state (`errors.needs_auth`, …).
    State,
    /// The arguments parse (`errors.syntax_error`, `errors.command_too_large`).
    Arguments,
}

fn default_imap_checks() -> Vec<ImapCheck> {
    vec![ImapCheck::Enabled, ImapCheck::State, ImapCheck::Arguments]
}

/// Order of untagged EXPUNGE responses for several messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpungeOrder {
    /// Lowest first, each number adjusted for the messages expunged before it
    /// (`* 3 EXPUNGE`, `* 3 EXPUNGE` for messages 3 and 4).
    #[default]
    Ascending,
    /// Highest first, numbers as they were (`* 4 EXPUNGE`, `* 3 EXPUNGE`).
    Descending,
}

/// How BODY[…] section data is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionStrings {
    /// Always as a literal.
    #[default]
    Literal,
    /// As a quoted string when `syntax.max_quoted_len` and the bytes allow, else a literal.
    Quoted,
}

/// How a BODY[…] section of a part that does not exist is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingSection {
    /// `NIL`.
    #[default]
    Nil,
    /// An empty string, in the form `section_strings` gives.
    Empty,
}

/// Size and count limits. Every buffer and list the engine builds from input is bounded here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapLimits {
    /// Longest line (literal data excluded), terminator excluded.
    pub line_max: usize,
    /// Largest command, literals included (APPEND message data excluded).
    pub command_max: usize,
    /// Largest literal inside a command (APPEND message data excluded).
    pub literal_max: u64,
    /// Literals per command.
    pub literals_per_command: u32,
    /// Largest APPEND message (`{limit}` in `append.too_big`).
    pub append_max: u64,
    /// Ranges in one sequence set.
    pub sequence_ranges_max: usize,
    /// Keys in one SEARCH.
    pub search_keys_max: usize,
    /// Parenthesis nesting depth in one command.
    pub nesting_max: usize,
    /// Items in one FETCH.
    pub fetch_items_max: usize,
    /// Field pairs in one ID.
    pub id_fields_max: usize,
    /// Flags in one STORE or APPEND.
    pub flags_max: usize,
    /// MIME nesting depth parsed for BODYSTRUCTURE and sections.
    pub mime_depth_max: usize,
    /// MIME parts parsed per message.
    pub mime_parts_max: usize,
    /// Message bytes one SEARCH may scan for text keys, and header bytes one SORT or THREAD
    /// may read.
    pub search_scan_bytes_max: u64,
    /// Messages one SORT or THREAD orders; further matches are left out.
    #[serde(default = "default_sort_messages")]
    pub sort_messages_max: usize,
    /// Bytes read of each message for its header by SORT and THREAD.
    #[serde(default = "default_sort_header_bytes")]
    pub sort_header_bytes_max: u64,
    /// Entries of one access control list (ACL).
    #[serde(default = "default_acl_entries")]
    pub acl_entries_max: usize,
    /// Mailboxes one NOTIFY may watch.
    #[serde(default = "default_notify_mailboxes")]
    pub notify_mailboxes_max: usize,
    /// Longest METADATA entry name in bytes.
    #[serde(default = "default_metadata_entry")]
    pub metadata_entry_max: usize,
    /// Longest ACL identifier in bytes.
    #[serde(default = "default_acl_identifier")]
    pub acl_identifier_max: usize,
    /// Results of one LIST or LSUB.
    pub list_results_max: usize,
    /// Longest SASL response line.
    pub auth_line_max: usize,
    /// Round trips in one multi-leg AUTHENTICATE.
    pub auth_legs_max: u32,
    /// Connection-wide bounds.
    pub session: SessionLimits,
}

/// Timers, in seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapTimeouts {
    /// Waiting for a command before authentication.
    pub not_authenticated_secs: u64,
    /// Waiting for a command after authentication (auto-logout).
    pub authenticated_secs: u64,
    /// Longest IDLE.
    pub idle_secs: u64,
    /// Waiting for literal data after a continuation.
    pub literal_secs: u64,
    /// Waiting for a SASL response.
    pub auth_secs: u64,
    /// Waiting for the TLS handshake after STARTTLS.
    pub tls_handshake_secs: u64,
    /// Untagged BYE sent when a timer expires. Absent: silent close.
    #[serde(default)]
    pub autologout: Option<ImapReply>,
}

/// Verbs accepted per state, upper case. A verb the engine implements but no state lists is an
/// unknown command. A listed verb used in the wrong state gets `errors.needs_auth`,
/// `errors.needs_selected` or `errors.already_authenticated`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandStates {
    /// Not authenticated.
    pub not_authenticated: Vec<String>,
    /// Authenticated, no mailbox selected.
    pub authenticated: Vec<String>,
    /// A mailbox is selected.
    pub selected: Vec<String>,
}

/// Response to a line longer than `limits.line_max`. The rest of the line is read and dropped
/// in bounded memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverLongLine {
    /// The response (use `close` to disconnect).
    pub reply: ImapReply,
    /// Prefix it with the command's tag when one could be read; otherwise `*`.
    pub tagged: bool,
}

/// Generic error responses. Tagged unless stated otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapErrors {
    /// Unknown or disabled verb (`{command}`).
    pub unknown_command: ImapReply,
    /// Malformed arguments (`{command}`).
    pub syntax_error: ImapReply,
    /// A line without a usable tag (untagged).
    pub missing_tag: ImapReply,
    /// Empty line (untagged). Absent: ignored silently.
    #[serde(default)]
    pub empty_line: Option<ImapReply>,
    /// Command valid only after authentication.
    pub needs_auth: ImapReply,
    /// Command valid only with a selected mailbox.
    pub needs_selected: ImapReply,
    /// Command valid only before authentication.
    pub already_authenticated: ImapReply,
    /// Mailbox does not exist (`{mailbox}`).
    pub no_such_mailbox: ImapReply,
    /// Write attempted on a mailbox opened with EXAMINE.
    pub read_only: ImapReply,
    /// Message sequence number beyond the mailbox.
    pub invalid_sequence: ImapReply,
    /// The mail store failed.
    pub server_failure: ImapReply,
    /// Line longer than the limit.
    pub over_long_line: OverLongLine,
    /// Command (with its literals) larger than `limits.command_max` or with too many
    /// literals or nested lists (untagged; normally closing).
    pub command_too_large: ImapReply,
    /// BAD responses allowed before the connection is closed. Absent: no limit.
    #[serde(default)]
    pub bad_limit: Option<u32>,
    /// Untagged response sent when the BAD limit is reached (normally BYE, closing).
    pub bad_limit_reply: ImapReply,
    /// Untagged response sent when the service shuts down.
    pub shutdown: ImapReply,
}

/// What to do with a non-synchronising literal above the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OversizeNonSync {
    /// Read and drop its data, then answer `literals.too_large`.
    Discard,
    /// Answer `literals.too_large` and close.
    Disconnect,
}

/// Literal handling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapLiterals {
    /// Text of the `+ …` continuation sent after a synchronising literal marker.
    pub continuation: Template,
    /// Literal above `limits.literal_max` (`{limit}`): tagged, no continuation is sent.
    pub too_large: ImapReply,
    /// Non-synchronising literal above the limit.
    pub nonsync_too_large: OversizeNonSync,
    /// Non-synchronising literal (`{n+}`) when neither LITERAL+ nor LITERAL- is advertised,
    /// or above 4096 bytes under LITERAL-. `reject` reads and drops the data, then sends the
    /// (tagged) reply.
    pub nonsync_unadvertised: ViolationAction<ImapReply>,
}

/// STARTTLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapStartTls {
    /// Tagged OK before the handshake.
    pub ok: ImapReply,
    /// STARTTLS not advertised, or no TLS upgrader wired in.
    pub unavailable: ImapReply,
    /// STARTTLS inside TLS.
    pub already_active: ImapReply,
    /// Bytes pipelined after STARTTLS.
    pub pipelined_input: StartTlsPipelined<ImapReply>,
}

/// LOGIN and AUTHENTICATE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapAuth {
    /// Successful LOGIN (`CAPABILITY {capabilities}` in the code advertises the new list).
    pub login_ok: ImapReply,
    /// Successful AUTHENTICATE.
    pub authenticate_ok: ImapReply,
    /// Send `* CAPABILITY …` before a successful LOGIN/AUTHENTICATE response.
    pub untagged_capability_on_success: bool,
    /// Failed LOGIN (`delay_ms` reproduces the product's failure delay).
    pub login_failed: ImapReply,
    /// Failed AUTHENTICATE.
    pub authenticate_failed: ImapReply,
    /// LOGIN while LOGINDISABLED is advertised.
    pub login_disabled: ImapReply,
    /// Upper-case mechanism name → how it is served. Usable when advertised as `AUTH=<name>`
    /// in the current list (or always, with `accept_unadvertised`).
    pub mechanisms: BTreeMap<String, MechanismKind>,
    /// Accept a mechanism of `mechanisms` even when the current list does not advertise it.
    pub accept_unadvertised: bool,
    /// CRAM-MD5 challenge before base64 (for example `<{rand_digits:10}.{unix_time}@{hostname}>`).
    #[serde(default)]
    pub cram_md5_challenge: Option<Template>,
    /// LOGIN mechanism user-name prompt, before base64 (usually `Username:`).
    pub login_username_prompt: Template,
    /// LOGIN mechanism password prompt, before base64 (usually `Password:`).
    pub login_password_prompt: Template,
    /// Text of the continuation sent when the server has no challenge to send (`+ ` + text).
    pub empty_continuation: Template,
    /// JSON error sent base64-encoded in a continuation before a failed XOAUTH2/OAUTHBEARER
    /// (the client then sends an empty line). Absent: the failure is sent at once.
    #[serde(default)]
    pub oauth_failure: Option<Template>,
    /// What to do with a final token of a successful token exchange.
    pub final_token: FinalToken,
    /// Mechanism unknown, not offered, or initial response without SASL-IR.
    pub unsupported: ImapReply,
    /// Client cancelled with `*`.
    pub cancelled: ImapReply,
    /// SASL response that is not valid base64.
    pub bad_base64: ImapReply,
    /// Failed logins allowed per connection. Absent: no limit.
    #[serde(default)]
    pub max_failures: Option<u32>,
    /// Untagged response sent after the failure that reaches the limit (normally BYE,
    /// closing). Absent: silent close.
    #[serde(default)]
    pub too_many_failures: Option<ImapReply>,
}

/// One field of the ID response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdField {
    /// Field name, such as `name` or `vendor`.
    pub name: String,
    /// Value; absent renders `NIL`.
    #[serde(default)]
    pub value: Option<Template>,
}

/// ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapId {
    /// Fields of `* ID (…)`, in order. Absent: `* ID NIL`.
    #[serde(default)]
    pub fields: Option<Vec<IdField>>,
    /// Tagged OK.
    pub ok: ImapReply,
}

/// ENABLE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapEnable {
    /// Capabilities ENABLE reports as enabled when asked (upper case).
    pub enableable: Vec<String>,
    /// Tagged OK.
    pub ok: ImapReply,
}

/// One namespace of the NAMESPACE response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceEntry {
    /// Prefix, such as `""` or `INBOX.`.
    pub prefix: String,
    /// Write `NIL` instead of the store's hierarchy delimiter.
    #[serde(default)]
    pub nil_delimiter: bool,
}

/// NAMESPACE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapNamespace {
    /// Personal namespaces. Absent: `NIL`.
    #[serde(default)]
    pub personal: Option<Vec<NamespaceEntry>>,
    /// Other users' namespaces. Absent: `NIL`.
    #[serde(default)]
    pub other: Option<Vec<NamespaceEntry>>,
    /// Shared namespaces. Absent: `NIL`.
    #[serde(default)]
    pub shared: Option<Vec<NamespaceEntry>>,
    /// Tagged OK.
    pub ok: ImapReply,
}

/// LIST and LSUB.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapList {
    /// Tagged OK of LIST.
    pub ok: ImapReply,
    /// Tagged OK of LSUB.
    pub lsub_ok: ImapReply,
    /// Add `\HasChildren` / `\HasNoChildren`.
    pub children_attributes: bool,
    /// Add special-use attributes (`\Sent`, `\Trash`…).
    pub special_use_attributes: bool,
    /// Special-use attributes come before the others.
    pub special_use_first: bool,
    /// Attributes of the reply to `LIST "" ""` (the hierarchy delimiter query).
    #[serde(default = "default_root_attributes")]
    pub root_attributes: Vec<String>,
}

fn default_notify_mailboxes() -> usize {
    256
}

fn default_metadata_entry() -> usize {
    256
}

fn default_acl_entries() -> usize {
    64
}

fn default_acl_identifier() -> usize {
    128
}

fn default_sort_messages() -> usize {
    10_000
}

fn default_sort_header_bytes() -> u64 {
    32 * 1024
}

fn default_root_attributes() -> Vec<String> {
    vec!["\\Noselect".into()]
}

/// STATUS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapStatusCommand {
    /// Tagged OK.
    pub ok: ImapReply,
}

/// When an untagged SELECT line is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectCondition {
    /// Always.
    #[default]
    Always,
    /// Only when the mailbox has an unseen message (for `[UNSEEN n]`).
    HasUnseen,
    /// Only for SELECT.
    ReadWrite,
    /// Only for EXAMINE.
    ReadOnly,
    /// Only while IMAP4rev2 is not enabled (for `{recent} RECENT`).
    Imap4rev1,
    /// Only once the client enabled IMAP4rev2 (RFC 9051).
    Imap4rev2,
}

/// One untagged SELECT line: the text after `* `, with `{flags}`, `{permanent_flags}`,
/// `{exists}`, `{recent}`, `{first_unseen}`, `{uid_validity}`, `{uid_next}`, `{mailbox}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectLine {
    /// The line.
    pub line: Template,
    /// When it is sent.
    pub when: SelectCondition,
}

impl<'de> Deserialize<'de> for SelectLine {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Line(Template),
            Full {
                line: Template,
                #[serde(default)]
                when: SelectCondition,
            },
        }
        Ok(match Repr::deserialize(d)? {
            Repr::Line(line) => SelectLine {
                line,
                when: SelectCondition::Always,
            },
            Repr::Full { line, when } => SelectLine { line, when },
        })
    }
}

/// SELECT and EXAMINE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapSelect {
    /// Untagged lines, in order.
    pub untagged: Vec<SelectLine>,
    /// Tagged OK of SELECT.
    pub ok_read_write: ImapReply,
    /// Tagged OK of EXAMINE.
    pub ok_read_only: ImapReply,
}

/// CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapMailboxCommands {
    /// CREATE succeeded.
    pub create_ok: ImapReply,
    /// DELETE succeeded.
    pub delete_ok: ImapReply,
    /// RENAME succeeded.
    pub rename_ok: ImapReply,
    /// SUBSCRIBE succeeded.
    pub subscribe_ok: ImapReply,
    /// UNSUBSCRIBE succeeded.
    pub unsubscribe_ok: ImapReply,
    /// The target mailbox already exists.
    pub already_exists: ImapReply,
    /// DELETE or RENAME of INBOX refused.
    pub inbox_refused: ImapReply,
    /// DELETE of a mailbox that has children.
    pub has_children: ImapReply,
    /// Name not acceptable (empty, too long, bad characters).
    pub invalid_name: ImapReply,
    /// The store's folder limit is reached.
    pub limit_reached: ImapReply,
}

/// Where the implicit UID of a UID FETCH goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UidPlacement {
    /// First item.
    First,
    /// Last item.
    Last,
}

/// Case of field names echoed in `BODY[HEADER.FIELDS (…)]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldCase {
    /// As the client wrote them.
    AsRequested,
    /// Upper case.
    Upper,
}

/// Day-of-month padding in INTERNALDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DayPadding {
    /// `" 7-Jul-2026"`.
    Space,
    /// `"07-Jul-2026"`.
    Zero,
}

/// Case of MIME types, subtypes, encodings and parameter names in BODYSTRUCTURE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyCase {
    /// As in the message (defaults as in the RFC: `"text" "plain"`).
    Preserve,
    /// Upper case.
    Upper,
    /// Lower case.
    Lower,
}

/// How RFC 2231 parameters (`name*0=…; name*1=…`, `name*=utf-8''%E2%82%AC`) appear in
/// BODYSTRUCTURE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rfc2231Mode {
    /// As in the message, one parameter per segment.
    #[default]
    Raw,
    /// Continuations joined into one parameter; an extended value keeps its `name*` form
    /// (`charset'language'percent-encoded`).
    Merge,
    /// Continuations joined and the value decoded to text (UTF-8, US-ASCII and ISO-8859-1;
    /// other charsets stay merged, as with `merge`).
    Decode,
}

/// FETCH layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapFetch {
    /// Tagged OK.
    pub ok: ImapReply,
    /// Position of the implicit UID item of UID FETCH.
    pub uid_placement: UidPlacement,
    /// Case of echoed header-field names.
    pub header_fields_case: FieldCase,
    /// Append `FLAGS (…)` to a FETCH response that set `\Seen` implicitly.
    pub report_implicit_seen: bool,
    /// INTERNALDATE day padding.
    pub internaldate_day: DayPadding,
    /// BODYSTRUCTURE case.
    pub bodystructure_case: BodyCase,
    /// Tagged reply of a FETCH whose BINARY item met a transfer encoding the engine cannot
    /// remove (`NO [UNKNOWN-CTE] …`, RFC 3516); the item is sent as NIL. Required when
    /// BINARY is advertised.
    #[serde(default)]
    pub unknown_cte: Option<ImapReply>,
    /// RFC 2231 parameters in BODYSTRUCTURE.
    #[serde(default)]
    pub rfc2231_params: Rfc2231Mode,
    /// Host of an ENVELOPE address without a domain (`""` by default; a NIL host would read
    /// as group syntax).
    #[serde(default)]
    pub envelope_missing_host: String,
    /// How BODY[…] data is sent.
    #[serde(default)]
    pub section_strings: SectionStrings,
    /// How a BODY[…] section of a missing part is sent.
    #[serde(default)]
    pub missing_section: MissingSection,
}

/// SEARCH.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapSearch {
    /// Tagged OK.
    pub ok: ImapReply,
    /// Accepted CHARSET values (upper case).
    pub charsets: Vec<String>,
    /// Unsupported CHARSET.
    pub bad_charset: ImapReply,
    /// Write `* SEARCH ` (trailing space) for an empty result instead of `* SEARCH`.
    pub empty_trailing_space: bool,
    /// Order of the ESEARCH result items (`MIN`, `MAX`, `COUNT`, `ALL`; RFC 4731). Absent:
    /// the order the client asked for them.
    #[serde(default)]
    pub esearch_order: Option<Vec<String>>,
}

/// STORE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapStoreCommand {
    /// Tagged OK.
    pub ok: ImapReply,
}

/// COPY and MOVE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapCopy {
    /// COPY succeeded, UIDPLUS not advertised.
    pub copy_ok: ImapReply,
    /// COPY succeeded, UIDPLUS advertised (`{uid_validity}`, `{source_uids}`, `{dest_uids}`).
    pub copy_ok_uidplus: ImapReply,
    /// MOVE succeeded.
    pub move_ok: ImapReply,
    /// Untagged response sent before the EXPUNGEs of a MOVE when UIDPLUS is advertised.
    /// Absent: none.
    #[serde(default)]
    pub move_copyuid: Option<ImapReply>,
    /// Destination does not exist.
    pub trycreate: ImapReply,
}

/// APPEND.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapAppend {
    /// Appended, UIDPLUS not advertised.
    pub ok: ImapReply,
    /// Appended, UIDPLUS advertised (`{uid_validity}`, `{uid}`).
    pub ok_uidplus: ImapReply,
    /// Destination does not exist.
    pub trycreate: ImapReply,
    /// Message above `limits.append_max` (`{limit}`); no continuation is sent.
    pub too_big: ImapReply,
    /// The store's overlay budget for the principal is exhausted.
    pub over_quota: ImapReply,
    /// Check the destination and the quota before sending the continuation.
    pub early_checks: bool,
    /// Tagged OK of a MULTIAPPEND of several messages when UIDPLUS is advertised
    /// (`{uid_validity}`, `{set}`: the new UIDs). Required when both MULTIAPPEND and UIDPLUS
    /// are advertised.
    #[serde(default)]
    pub multi_ok_uidplus: Option<ImapReply>,
    /// A zero-length message: the whole APPEND is cancelled and nothing is stored
    /// (RFC 3502 §6.3.11). Required when MULTIAPPEND is advertised. Absent: an empty message
    /// is stored like any other.
    #[serde(default)]
    pub empty_message: Option<ImapReply>,
}

/// Periodic untagged response during IDLE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdleKeepalive {
    /// Interval.
    pub every_secs: u64,
    /// Untagged response (usually `OK Still here`).
    pub reply: ImapReply,
}

/// IDLE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapIdle {
    /// Text of the `+ …` continuation.
    pub continuation: Template,
    /// Tagged OK after DONE.
    pub done_ok: ImapReply,
    /// Tagged response to a line other than DONE (IDLE ends).
    pub bad_done: ImapReply,
    /// Periodic untagged response. Absent: none.
    #[serde(default)]
    pub keepalive: Option<IdleKeepalive>,
    /// How often the store is polled for changes made by other sessions.
    pub poll_secs: u64,
}

/// Flag lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapFlags {
    /// Flags of the `{flags}` list (keywords present in the mailbox are appended).
    pub mailbox: Vec<String>,
    /// Flags of the `{permanent_flags}` list (keywords are inserted before `\*`). Clients
    /// may create new keywords only when `\*` is present.
    pub permanent: Vec<String>,
}

/// Responses of commands with a single outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapReplies {
    /// CAPABILITY.
    pub capability_ok: ImapReply,
    /// NOOP.
    pub noop_ok: ImapReply,
    /// CHECK.
    pub check_ok: ImapReply,
    /// CLOSE.
    pub close_ok: ImapReply,
    /// UNSELECT.
    pub unselect_ok: ImapReply,
    /// EXPUNGE and UID EXPUNGE.
    pub expunge_ok: ImapReply,
    /// Untagged BYE of LOGOUT.
    pub logout_bye: ImapReply,
    /// Tagged OK of LOGOUT.
    pub logout_ok: ImapReply,
}

impl ImapPersona {
    /// Checks everything serde cannot. [`crate::imap::serve_connection`] calls it before
    /// sending a byte.
    pub fn validate(&self) -> Result<(), PersonaError> {
        self.identity.check()?;
        if let Some(df) = &self.date_format {
            df.check().map_err(|e| perr("date_format", e))?;
        }
        let mut result = Ok(());
        self.visit_replies(&mut |path, tagged, r| {
            if result.is_ok()
                && let Err(e) = r.check(tagged)
            {
                result = Err(perr(path, e));
            }
        });
        result?;

        for (state, list) in [
            ("plain", Some(&self.capabilities.plain)),
            ("tls", Some(&self.capabilities.tls)),
            ("authenticated", Some(&self.capabilities.authenticated)),
            (
                "tls_authenticated",
                self.capabilities.tls_authenticated.as_ref(),
            ),
        ] {
            for (i, c) in list.into_iter().flatten().enumerate() {
                if !is_atom(c) {
                    return Err(perr(
                        format!("capabilities.{state}[{i}]"),
                        "capabilities must be non-empty atoms",
                    ));
                }
            }
        }
        check_verbs(
            "commands.not_authenticated",
            &self.commands.not_authenticated,
            IMAP_VERBS,
        )?;
        check_verbs(
            "commands.authenticated",
            &self.commands.authenticated,
            IMAP_VERBS,
        )?;
        check_verbs("commands.selected", &self.commands.selected, IMAP_VERBS)?;
        check_mechanisms(
            "auth.mechanisms",
            &self.auth.mechanisms,
            self.auth.cram_md5_challenge.is_some(),
        )?;

        let l = &self.limits;
        check_range("limits.line_max", l.line_max as u64, 64, 1 << 20)?;
        check_range(
            "limits.command_max",
            l.command_max as u64,
            l.line_max as u64,
            64 << 20,
        )?;
        check_range("limits.literal_max", l.literal_max, 1, 64 << 20)?;
        check_range(
            "limits.literals_per_command",
            u64::from(l.literals_per_command),
            1,
            4096,
        )?;
        check_range("limits.append_max", l.append_max, 1, 1 << 30)?;
        check_range(
            "limits.sequence_ranges_max",
            l.sequence_ranges_max as u64,
            1,
            1 << 16,
        )?;
        check_range(
            "limits.search_keys_max",
            l.search_keys_max as u64,
            1,
            1 << 16,
        )?;
        check_range("limits.nesting_max", l.nesting_max as u64, 1, 256)?;
        check_range("limits.fetch_items_max", l.fetch_items_max as u64, 1, 4096)?;
        check_range("limits.id_fields_max", l.id_fields_max as u64, 1, 1024)?;
        check_range("limits.flags_max", l.flags_max as u64, 1, 4096)?;
        check_range("limits.mime_depth_max", l.mime_depth_max as u64, 1, 256)?;
        check_range("limits.mime_parts_max", l.mime_parts_max as u64, 1, 65_536)?;
        check_range(
            "limits.search_scan_bytes_max",
            l.search_scan_bytes_max,
            0,
            1 << 34,
        )?;
        check_range(
            "limits.sort_messages_max",
            l.sort_messages_max as u64,
            1,
            1 << 17,
        )?;
        check_range(
            "limits.sort_header_bytes_max",
            l.sort_header_bytes_max,
            256,
            1 << 20,
        )?;
        check_range("limits.acl_entries_max", l.acl_entries_max as u64, 1, 1024)?;
        check_range(
            "limits.notify_mailboxes_max",
            l.notify_mailboxes_max as u64,
            1,
            1024,
        )?;
        check_range(
            "limits.metadata_entry_max",
            l.metadata_entry_max as u64,
            16,
            1024,
        )?;
        check_range(
            "limits.acl_identifier_max",
            l.acl_identifier_max as u64,
            1,
            1024,
        )?;
        check_range(
            "limits.list_results_max",
            l.list_results_max as u64,
            1,
            1 << 20,
        )?;
        check_range("limits.auth_line_max", l.auth_line_max as u64, 64, 1 << 20)?;
        check_range("limits.auth_legs_max", u64::from(l.auth_legs_max), 1, 64)?;
        l.session.check("limits.session")?;
        let t = &self.timeouts;
        for (p, v) in [
            ("timeouts.not_authenticated_secs", t.not_authenticated_secs),
            ("timeouts.authenticated_secs", t.authenticated_secs),
            ("timeouts.idle_secs", t.idle_secs),
            ("timeouts.literal_secs", t.literal_secs),
            ("timeouts.auth_secs", t.auth_secs),
            ("timeouts.tls_handshake_secs", t.tls_handshake_secs),
            ("idle.poll_secs", self.idle.poll_secs),
        ] {
            check_range(p, v, 1, 86_400)?;
        }
        if let Some(k) = &self.idle.keepalive {
            check_range("idle.keepalive.every_secs", k.every_secs, 1, 86_400)?;
        }
        check_range("greeting.delay_ms", self.greeting.delay_ms, 0, 600_000)?;
        check_range(
            "syntax.max_quoted_len",
            self.syntax.max_quoted_len as u64,
            1,
            1 << 20,
        )?;
        for (i, f) in self
            .flags
            .mailbox
            .iter()
            .chain(self.flags.permanent.iter())
            .enumerate()
        {
            let ok = f == "\\*" || f.strip_prefix('\\').is_some_and(is_atom) || is_atom(f);
            if !ok {
                return Err(perr(
                    format!("flags[{i}]"),
                    "flags must be atoms or \\atoms",
                ));
            }
        }
        for (i, l) in self.select.untagged.iter().enumerate() {
            if l.line.source().is_empty() || l.line.source().contains(['\r', '\n']) {
                return Err(perr(
                    format!("select.untagged[{i}]"),
                    "lines must be non-empty single lines",
                ));
            }
        }
        for (i, c) in self.enable.enableable.iter().enumerate() {
            if !is_atom(c) {
                return Err(perr(format!("enable.enableable[{i}]"), "must be an atom"));
            }
        }
        let advertises = |c: &str| {
            [
                Some(&self.capabilities.plain),
                Some(&self.capabilities.tls),
                Some(&self.capabilities.authenticated),
                self.capabilities.tls_authenticated.as_ref(),
            ]
            .into_iter()
            .flatten()
            .flatten()
            .any(|x| x.eq_ignore_ascii_case(c))
        };
        if advertises("BINARY") && self.fetch.unknown_cte.is_none() {
            return Err(perr(
                "fetch.unknown_cte",
                "required when BINARY is advertised",
            ));
        }
        if advertises("MULTIAPPEND")
            && advertises("UIDPLUS")
            && self.append.multi_ok_uidplus.is_none()
        {
            return Err(perr(
                "append.multi_ok_uidplus",
                "required when MULTIAPPEND and UIDPLUS are advertised",
            ));
        }
        if advertises("MULTIAPPEND") && self.append.empty_message.is_none() {
            return Err(perr(
                "append.empty_message",
                "required when MULTIAPPEND is advertised",
            ));
        }
        let checks = &self.syntax.check_order;
        for c in [ImapCheck::Enabled, ImapCheck::State, ImapCheck::Arguments] {
            if checks.iter().filter(|x| **x == c).count() != 1 {
                return Err(perr(
                    "syntax.check_order",
                    "must list enabled, state and arguments once each",
                ));
            }
        }
        if self
            .fetch
            .envelope_missing_host
            .bytes()
            .any(|b| b.is_ascii_control())
        {
            return Err(perr(
                "fetch.envelope_missing_host",
                "must not contain control characters",
            ));
        }
        for a in &self.list.root_attributes {
            if a.is_empty()
                || a.len() > 64
                || !a
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"()\"".contains(&b))
            {
                return Err(perr(
                    "list.root_attributes",
                    format!("{a:?} is not a mailbox attribute"),
                ));
            }
        }
        if self.greeting.preauth_principal.len() > 256
            || self
                .greeting
                .preauth_principal
                .bytes()
                .any(|b| b.is_ascii_control())
        {
            return Err(perr(
                "greeting.preauth_principal",
                "at most 256 bytes, no control characters",
            ));
        }
        if (advertises("QUOTA") || advertises("QUOTA=RES-STORAGE")) && self.quota.is_none() {
            return Err(perr("quota", "required when QUOTA is advertised"));
        }
        if advertises("COMPRESS=DEFLATE") && self.compress.is_none() {
            return Err(perr(
                "compress",
                "required when COMPRESS=DEFLATE is advertised",
            ));
        }
        let sorts = advertises("SORT")
            || advertises("THREAD=ORDEREDSUBJECT")
            || advertises("THREAD=REFERENCES");
        if sorts && self.sort.is_none() {
            return Err(perr("sort", "required when SORT or THREAD= is advertised"));
        }
        if advertises("ACL") && self.acl.is_none() {
            return Err(perr("acl", "required when ACL is advertised"));
        }
        if let Some(a) = &self.acl {
            a.validate()?;
        }
        if (advertises("METADATA") || advertises("METADATA-SERVER")) && self.metadata.is_none() {
            return Err(perr(
                "metadata",
                "required when METADATA or METADATA-SERVER is advertised",
            ));
        }
        if advertises("NOTIFY") && self.notify.is_none() {
            return Err(perr("notify", "required when NOTIFY is advertised"));
        }
        if let Some(n) = &self.notify {
            check_range("notify.poll_secs", n.poll_secs, 1, 3600)?;
            let mut mask = 0u8;
            for (i, e) in n.events.iter().enumerate() {
                let Some(bit) = crate::imap::event_bit(e) else {
                    return Err(perr(
                        format!("notify.events[{i}]"),
                        "not an event type of RFC 5465",
                    ));
                };
                mask |= bit;
            }
            if (mask & 1 != 0) != (mask & 2 != 0) {
                return Err(perr(
                    "notify.events",
                    "MessageNew and MessageExpunge go together",
                ));
            }
        }
        if let Some(m) = &self.metadata {
            check_range("metadata.max_value", m.max_value, 1, 1 << 20)?;
            check_range("metadata.max_entries", m.max_entries as u64, 1, 1024)?;
        }
        if let Some(q) = &self.quota
            && q.root.contains(['\r', '\n', '"', '\\'])
        {
            return Err(perr(
                "quota.root",
                "must not contain CR, LF, quote or backslash",
            ));
        }
        if (advertises("CONDSTORE") || advertises("QRESYNC")) && self.condstore.is_none() {
            return Err(perr(
                "condstore",
                "required when CONDSTORE or QRESYNC is advertised",
            ));
        }
        if let Some(c) = &self.condstore {
            for (p, t) in [
                ("condstore.highest_modseq", &c.highest_modseq),
                ("condstore.closed", &c.closed),
            ] {
                if t.source().is_empty() || t.source().contains(['\r', '\n']) {
                    return Err(perr(p, "must be a non-empty single line"));
                }
            }
            check_range(
                "condstore.vanished_ranges_max",
                c.vanished_ranges_max as u64,
                1,
                1 << 20,
            )?;
        }
        for (i, o) in self.search.esearch_order.iter().flatten().enumerate() {
            if !matches!(o.as_str(), "MIN" | "MAX" | "COUNT" | "ALL") {
                return Err(perr(
                    format!("search.esearch_order[{i}]"),
                    "must be MIN, MAX, COUNT or ALL",
                ));
            }
        }
        if let Some(fields) = &self.id.fields {
            for (i, f) in fields.iter().enumerate() {
                if f.name.is_empty() || f.name.contains(['\r', '\n', '"', '\\']) {
                    return Err(perr(format!("id.fields[{i}].name"), "bad field name"));
                }
            }
        }
        for t in [
            &self.literals.continuation,
            &self.idle.continuation,
            &self.auth.empty_continuation,
        ] {
            if t.source().contains(['\r', '\n']) {
                return Err(perr("continuation", "continuation text contains CR or LF"));
            }
        }
        Ok(())
    }

    /// Calls `f` for every response in the persona, with its path and whether it is tagged.
    pub fn visit_replies(&self, f: &mut dyn FnMut(&str, bool, &ImapReply)) {
        f("greeting.reply", false, &self.greeting.reply);
        if let ViolationAction::Reject { reply } = &self.greeting.early_talker {
            f("greeting.early_talker.reply", false, reply);
        }
        if let Some(r) = &self.timeouts.autologout {
            f("timeouts.autologout", false, r);
        }
        let e = &self.errors;
        for (p, t, r) in [
            ("errors.unknown_command", true, &e.unknown_command),
            ("errors.syntax_error", true, &e.syntax_error),
            ("errors.missing_tag", false, &e.missing_tag),
            ("errors.needs_auth", true, &e.needs_auth),
            ("errors.needs_selected", true, &e.needs_selected),
            (
                "errors.already_authenticated",
                true,
                &e.already_authenticated,
            ),
            ("errors.no_such_mailbox", true, &e.no_such_mailbox),
            ("errors.read_only", true, &e.read_only),
            ("errors.invalid_sequence", true, &e.invalid_sequence),
            ("errors.server_failure", true, &e.server_failure),
            (
                "errors.over_long_line.reply",
                e.over_long_line.tagged,
                &e.over_long_line.reply,
            ),
            ("errors.command_too_large", false, &e.command_too_large),
            ("errors.bad_limit_reply", false, &e.bad_limit_reply),
            ("errors.shutdown", false, &e.shutdown),
            ("literals.too_large", true, &self.literals.too_large),
            ("starttls.ok", true, &self.starttls.ok),
            ("starttls.unavailable", true, &self.starttls.unavailable),
            (
                "starttls.already_active",
                true,
                &self.starttls.already_active,
            ),
        ] {
            f(p, t, r);
        }
        if let Some(r) = &e.empty_line {
            f("errors.empty_line", false, r);
        }
        if let ViolationAction::Reject { reply } = &self.literals.nonsync_unadvertised {
            f("literals.nonsync_unadvertised.reply", true, reply);
        }
        if let StartTlsPipelined::Reject { reply } = &self.starttls.pipelined_input {
            f("starttls.pipelined_input.reply", true, reply);
        }
        let a = &self.auth;
        for (p, r) in [
            ("auth.login_ok", &a.login_ok),
            ("auth.authenticate_ok", &a.authenticate_ok),
            ("auth.login_failed", &a.login_failed),
            ("auth.authenticate_failed", &a.authenticate_failed),
            ("auth.login_disabled", &a.login_disabled),
            ("auth.unsupported", &a.unsupported),
            ("auth.cancelled", &a.cancelled),
            ("auth.bad_base64", &a.bad_base64),
            ("id.ok", &self.id.ok),
            ("enable.ok", &self.enable.ok),
            ("namespace.ok", &self.namespace.ok),
            ("list.ok", &self.list.ok),
            ("list.lsub_ok", &self.list.lsub_ok),
            ("status.ok", &self.status.ok),
            ("select.ok_read_write", &self.select.ok_read_write),
            ("select.ok_read_only", &self.select.ok_read_only),
            ("mailboxes.create_ok", &self.mailboxes.create_ok),
            ("mailboxes.delete_ok", &self.mailboxes.delete_ok),
            ("mailboxes.rename_ok", &self.mailboxes.rename_ok),
            ("mailboxes.subscribe_ok", &self.mailboxes.subscribe_ok),
            ("mailboxes.unsubscribe_ok", &self.mailboxes.unsubscribe_ok),
            ("mailboxes.already_exists", &self.mailboxes.already_exists),
            ("mailboxes.inbox_refused", &self.mailboxes.inbox_refused),
            ("mailboxes.has_children", &self.mailboxes.has_children),
            ("mailboxes.invalid_name", &self.mailboxes.invalid_name),
            ("mailboxes.limit_reached", &self.mailboxes.limit_reached),
            ("fetch.ok", &self.fetch.ok),
            ("search.ok", &self.search.ok),
            ("search.bad_charset", &self.search.bad_charset),
            ("store.ok", &self.store.ok),
            ("copy.copy_ok", &self.copy.copy_ok),
            ("copy.copy_ok_uidplus", &self.copy.copy_ok_uidplus),
            ("copy.move_ok", &self.copy.move_ok),
            ("copy.trycreate", &self.copy.trycreate),
            ("append.ok", &self.append.ok),
            ("append.ok_uidplus", &self.append.ok_uidplus),
            ("append.trycreate", &self.append.trycreate),
            ("append.too_big", &self.append.too_big),
            ("append.over_quota", &self.append.over_quota),
            ("idle.done_ok", &self.idle.done_ok),
            ("idle.bad_done", &self.idle.bad_done),
            ("replies.capability_ok", &self.replies.capability_ok),
            ("replies.noop_ok", &self.replies.noop_ok),
            ("replies.check_ok", &self.replies.check_ok),
            ("replies.close_ok", &self.replies.close_ok),
            ("replies.unselect_ok", &self.replies.unselect_ok),
            ("replies.expunge_ok", &self.replies.expunge_ok),
            ("replies.logout_ok", &self.replies.logout_ok),
        ] {
            f(p, true, r);
        }
        if let Some(r) = &a.too_many_failures {
            f("auth.too_many_failures", false, r);
        }
        if let Some(r) = &self.copy.move_copyuid {
            f("copy.move_copyuid", false, r);
        }
        if let Some(c) = &self.condstore {
            f("condstore.modified", true, &c.modified);
            if let Some(r) = &c.expunge_ok {
                f("condstore.expunge_ok", true, r);
            }
        }
        if let Some(r) = &self.fetch.unknown_cte {
            f("fetch.unknown_cte", true, r);
        }
        if let Some(r) = &self.append.multi_ok_uidplus {
            f("append.multi_ok_uidplus", true, r);
        }
        if let Some(r) = &self.append.empty_message {
            f("append.empty_message", true, r);
        }
        if let Some(s) = &self.sort {
            f("sort.sort_ok", true, &s.sort_ok);
            f("sort.thread_ok", true, &s.thread_ok);
        }
        if let Some(a) = &self.acl {
            f("acl.getacl_ok", true, &a.getacl_ok);
            f("acl.setacl_ok", true, &a.setacl_ok);
            f("acl.deleteacl_ok", true, &a.deleteacl_ok);
            f("acl.listrights_ok", true, &a.listrights_ok);
            f("acl.myrights_ok", true, &a.myrights_ok);
            f("acl.bad_rights", true, &a.bad_rights);
            f("acl.bad_identifier", true, &a.bad_identifier);
            f("acl.denied", true, &a.denied);
            f("acl.refused", true, &a.refused);
        }
        if let Some(m) = &self.metadata {
            f("metadata.get_ok", true, &m.get_ok);
            f("metadata.get_longentries", true, &m.get_longentries);
            f("metadata.set_ok", true, &m.set_ok);
            f("metadata.bad_entry", true, &m.bad_entry);
            f("metadata.denied", true, &m.denied);
            f("metadata.too_big", true, &m.too_big);
            f("metadata.too_many", true, &m.too_many);
            f("metadata.no_private", true, &m.no_private);
            f("metadata.refused", true, &m.refused);
        }
        if let Some(n) = &self.notify {
            f("notify.ok", true, &n.ok);
            f("notify.bad_event", true, &n.bad_event);
            f("notify.bad_arguments", true, &n.bad_arguments);
            f("notify.too_complex", true, &n.too_complex);
        }
        if let Some(q) = &self.quota {
            f("quota.ok", true, &q.ok);
            f("quota.no_such_root", true, &q.no_such_root);
            f("quota.set_refused", true, &q.set_refused);
        }
        if let Some(c) = &self.compress {
            f("compress.ok", true, &c.ok);
            f("compress.already_active", true, &c.already_active);
            f("compress.unknown_algorithm", true, &c.unknown_algorithm);
        }
        if let Some(k) = &self.idle.keepalive {
            f("idle.keepalive.reply", false, &k.reply);
        }
        f("replies.logout_bye", false, &self.replies.logout_bye);
    }
}

/// An IMAP atom: non-empty, printable ASCII without `(){ %*"\]` or space.
pub(crate) fn is_atom(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'(' | b')' | b'{' | b' ' | b'%' | b'*' | b'"' | b'\\' | b']'
                )
        })
}
