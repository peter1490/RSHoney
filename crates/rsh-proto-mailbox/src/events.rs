//! Typed telemetry emitted by both engines.

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

/// Protocol of the connection an event belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// IMAP4rev1.
    Imap,
    /// POP3.
    Pop3,
}

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// Protocol of the connection.
    pub protocol: Protocol,
    /// What happened.
    #[serde(flatten)]
    pub kind: MailboxEventKind,
}

/// How a line was terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEndingSeen {
    /// CR LF.
    Crlf,
    /// LF without CR.
    Lf,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent LOGOUT (IMAP) or QUIT (POP3).
    Logout,
    /// The client closed the connection.
    ClientClosed,
    /// A timer expired.
    Timeout {
        /// `not_authenticated`, `authenticated`, `idle`, `literal`, `auth`, `tls`,
        /// `authorization`, `transaction` or `write`.
        state: String,
    },
    /// The total connection time limit was reached.
    SessionLimit,
    /// The client sent more than the input limit.
    InputLimit,
    /// The BAD (IMAP) or -ERR (POP3) limit was reached.
    ErrorLimit,
    /// The failed-login limit was reached.
    AuthFailureLimit,
    /// A persona response with `close: true` was sent.
    PolicyClose,
    /// The STARTTLS/STLS handshake failed.
    TlsFailed {
        /// Error from the upgrader.
        error: String,
    },
    /// The caller asked the engine to stop.
    Shutdown,
    /// A transport error.
    Io {
        /// Error text.
        error: String,
    },
}

/// Outcome of a STARTTLS or STLS command that reached the handshake or was refused for
/// injection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StartTlsOutcome {
    /// TLS is up.
    Upgraded {
        /// Negotiated parameters.
        tls: TlsSummary,
        /// Plain-text bytes pipelined after the command that were discarded.
        discarded_bytes: u64,
        /// Plain-text bytes pipelined after the command that will be processed as TLS input.
        carried_bytes: u64,
    },
    /// The handshake failed; the connection is closed.
    Failed {
        /// Error from the upgrader.
        error: String,
    },
    /// The persona refused the command because input was pipelined after it.
    Refused,
}

/// Protocol anomalies worth recording for client fingerprinting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Input before the greeting.
    EarlyTalker,
    /// Line ended by LF without CR.
    BareLfLineEnding,
    /// NUL byte in a command.
    NulByte,
    /// Line longer than the persona limit.
    OverLongLine,
    /// Command larger than the persona limit, or with too many literals.
    CommandTooLarge,
    /// Literal larger than the persona limit.
    OversizedLiteral,
    /// Non-synchronising literal without LITERAL+/LITERAL- (or above 4096 under LITERAL-).
    UnadvertisedNonSyncLiteral,
    /// A line without a usable tag.
    InvalidTag,
    /// Arguments that do not parse.
    SyntaxError,
    /// Parentheses nested deeper than the limit, or too many items.
    NestingTooDeep,
    /// Mailbox name that is not valid modified UTF-7.
    InvalidMailboxName,
    /// Bytes pipelined after STARTTLS/STLS.
    StartTlsInjection,
    /// Connection closed in the middle of a line.
    UnterminatedLine,
    /// Connection closed in the middle of literal data.
    LiteralInterrupted,
    /// SASL payload not decodable or not of the mechanism's shape.
    MalformedSasl,
    /// The token exchange rejected a token.
    TokenExchangeFailed,
    /// Input sent while the server was answering (POP3 without PIPELINING advertised).
    Pipelining,
    /// A command other than DONE during IDLE.
    IdleViolation,
    /// SETQUOTA: an attempt to change the storage limits.
    QuotaChangeAttempt,
    /// SETACL or DELETEACL: an attempt to change who may access a mailbox.
    AclChangeAttempt,
    /// SETMETADATA: a client stored or removed an annotation.
    MetadataChange,
    /// A POP3 login refused because another session holds the maildrop.
    MaildropLocked,
    /// A command which spent `limits.command_work_max` and was given up.
    WorkBudgetSpent,
    /// Commands that came behind the point where the server ended the session: counted, and
    /// not recorded one by one.
    UnrecordedCommands,
}

/// Change applied to flags by STORE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagOp {
    /// `FLAGS`: replace.
    Replace,
    /// `+FLAGS`: add.
    Add,
    /// `-FLAGS`: remove.
    Remove,
}

/// A closed range of UIDs, for compact "what was touched" reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidRange {
    /// First UID.
    pub first: u32,
    /// Last UID (inclusive).
    pub last: u32,
}

/// Compresses sorted or unsorted UIDs into ranges (at most `cap` ranges; the rest is merged
/// into the last one).
pub(crate) fn uid_ranges(uids: &[u32], cap: usize) -> Vec<UidRange> {
    let mut v: Vec<u32> = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out: Vec<UidRange> = Vec::new();
    for u in v {
        let full = out.len() >= cap.max(1);
        match out.last_mut() {
            Some(r) if r.last.checked_add(1) == Some(u) || full => r.last = u,
            _ => out.push(UidRange { first: u, last: u }),
        }
    }
    out
}

/// Mailbox-level operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderOp {
    /// CREATE.
    Create,
    /// DELETE.
    Delete,
    /// RENAME.
    Rename,
    /// SUBSCRIBE.
    Subscribe,
    /// UNSUBSCRIBE.
    Unsubscribe,
}

/// Raw material for a client fingerprint, emitted once at the end of a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProfile {
    /// The first tags the client used (IMAP), in order.
    pub tags: Vec<String>,
    /// Verbs sent before authentication, in order (capability probing order).
    pub pre_auth_verbs: Vec<String>,
    /// The first verbs sent after authentication, in order.
    pub post_auth_verbs: Vec<String>,
    /// ID parameters the client sent, if any.
    pub id: Option<Vec<(String, Option<String>)>>,
    /// Capabilities the client enabled.
    pub enabled: Vec<String>,
    /// Verbs were sent in lower or mixed case at least once.
    pub lowercase_verbs: bool,
    /// Lines ended with a bare LF at least once.
    pub bare_lf: bool,
    /// The client used non-synchronising literals.
    pub nonsync_literals: bool,
    /// The client used SASL initial responses.
    pub sasl_ir: bool,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MailboxEventKind {
    /// What follows was received and is not served: a reply could not be written, or the
    /// session is over. Nothing behind this is answered or run, and the passwords in it were
    /// not put to the policy.
    Unanswered {
        /// Why.
        reason: EndReason,
    },
    /// The engine took the connection.
    SessionStart {
        /// The connection was already TLS (implicit-TLS port).
        tls: bool,
    },
    /// One command and its outcome. Secrets (LOGIN and PASS passwords, SASL initial
    /// responses) are removed from `raw`; `redacted` says so.
    Command {
        /// IMAP tag (lossy text); absent for POP3.
        tag: Option<String>,
        /// Upper-case verb (`UID FETCH` for UID commands), empty for an empty line.
        verb: String,
        /// Raw command bytes without the final terminator, literals included, capped.
        raw: Vec<u8>,
        /// Full length of the command in bytes.
        length: u64,
        /// Whether a secret was removed from `raw`.
        redacted: bool,
        /// Literals in the command.
        literals: u32,
        /// Final status: `OK`, `NO`, `BAD`, `+OK`, `-ERR`, or absent when the connection
        /// ended first.
        status: Option<String>,
        /// Response code of the tagged response, if any.
        code: Option<String>,
    },
    /// ID parameters sent by the client.
    ClientId {
        /// Field pairs in order (`None` for NIL values), or `None` for `ID NIL`.
        fields: Option<Vec<(String, Option<String>)>>,
    },
    /// ENABLE.
    Enabled {
        /// Capabilities requested.
        requested: Vec<String>,
        /// Capabilities reported as enabled.
        enabled: Vec<String>,
    },
    /// An authentication attempt and its verdict.
    Credential {
        /// What was presented.
        credential: CapturedCredential,
        /// SASL authorisation identity, if any.
        authzid: Option<String>,
        /// The verdict applied.
        decision: AuthDecision,
    },
    /// The client cancelled authentication or stopped before a credential was complete.
    AuthAborted {
        /// Upper-case mechanism.
        mechanism: String,
        /// User name received before the abort, if any.
        username: Option<String>,
    },
    /// STARTTLS/STLS outcome.
    StartTls(StartTlsOutcome),
    /// LIST or LSUB.
    FolderList {
        /// `LIST` or `LSUB`.
        command: String,
        /// Reference argument (decoded).
        reference: String,
        /// Pattern argument (decoded).
        pattern: String,
        /// Names returned.
        returned: u32,
    },
    /// STATUS.
    FolderStatus {
        /// Mailbox.
        folder: String,
        /// Items asked for.
        items: Vec<String>,
    },
    /// SELECT or EXAMINE succeeded (POP3: the maildrop was opened).
    FolderSelected {
        /// Mailbox.
        folder: String,
        /// EXAMINE.
        read_only: bool,
        /// Messages in it.
        exists: u32,
        /// Its UIDVALIDITY.
        uid_validity: u32,
    },
    /// Message content or metadata sent to the client: the answer to "what did they take?".
    MessagesRead {
        /// Mailbox.
        folder: String,
        /// UIDs touched.
        uids: Vec<UidRange>,
        /// Messages touched.
        messages: u32,
        /// Distinct items sent (`BODY[]`, `ENVELOPE`, `RETR`, `TOP 10`…).
        items: Vec<String>,
        /// Bytes of message content sent (headers, bodies, sections).
        content_bytes: u64,
        /// Whole messages sent (`BODY[]`, `RFC822`, `RETR`).
        full_messages: u32,
    },
    /// SEARCH.
    Search {
        /// Mailbox.
        folder: String,
        /// Canonical rendering of the parsed criteria.
        criteria: String,
        /// Raw criteria bytes as sent (capped).
        raw: Vec<u8>,
        /// Matches returned.
        matches: u32,
        /// The text scan budget ran out; text keys did not match beyond it.
        budget_exhausted: bool,
    },
    /// Flags changed by STORE (or implicitly by a read).
    FlagsChanged {
        /// Mailbox.
        folder: String,
        /// UIDs changed.
        uids: Vec<UidRange>,
        /// Operation.
        op: FlagOp,
        /// Flags given.
        flags: Vec<String>,
    },
    /// Messages expunged (IMAP EXPUNGE/CLOSE/MOVE, POP3 DELE applied at QUIT).
    Expunged {
        /// Mailbox.
        folder: String,
        /// UIDs removed.
        uids: Vec<UidRange>,
    },
    /// COPY or MOVE.
    Copied {
        /// Source mailbox.
        from: String,
        /// Destination mailbox.
        to: String,
        /// Source UIDs.
        uids: Vec<UidRange>,
        /// MOVE rather than COPY.
        moved: bool,
    },
    /// APPEND finished (accepted or not).
    Appended {
        /// Destination mailbox.
        folder: String,
        /// Declared literal size.
        size: u64,
        /// Bytes received.
        received: u64,
        /// SHA-256 of the received bytes, lower-case hex.
        sha256: String,
        /// Flags given.
        flags: Vec<String>,
        /// Date-time given.
        internal_date: Option<String>,
        /// Kept in the store's overlay (visible to later sessions of the principal).
        stored: bool,
        /// The client got a tagged OK.
        accepted: bool,
    },
    /// CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE that succeeded.
    FolderChanged {
        /// Operation.
        op: FolderOp,
        /// Mailbox.
        name: String,
        /// New name (RENAME).
        new_name: Option<String>,
    },
    /// IDLE ended.
    Idle {
        /// Duration in milliseconds.
        duration_ms: u64,
        /// `done`, `timeout`, `violation`, `closed`.
        ended_by: String,
    },
    /// A protocol anomaly.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Human-readable detail.
        detail: String,
        /// Offending bytes (capped), when relevant.
        raw: Option<Vec<u8>>,
    },
    /// The BAD/-ERR limit was reached.
    ErrorLimitReached {
        /// Errors counted.
        errors: u32,
    },
    /// Raw material for a client fingerprint.
    ClientProfile(ClientProfile),
    /// The connection ended.
    SessionEnd(EndReason),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_compress() {
        let r = uid_ranges(&[5, 1, 2, 3, 9, 10], 16);
        assert_eq!(
            r,
            vec![
                UidRange { first: 1, last: 3 },
                UidRange { first: 5, last: 5 },
                UidRange { first: 9, last: 10 }
            ]
        );
        let r = uid_ranges(&[1, 3, 5, 7], 2);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1], UidRange { first: 3, last: 7 });
    }
}
