//! The mailbox backend: a trait the engines read and write through, scoped by session
//! principal, and a complete in-memory implementation loaded from a serde description.
//!
//! Every operation names the principal (the honey account the authentication policy accepted).
//! Implementations keep an attacker's mutations per principal, so a returning attacker sees
//! their own changes while the seeded content stays untouched.

mod memory;
mod seed;

use std::ops::Range;
use std::time::SystemTime;

use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::events::FlagOp;
use crate::search::SearchKey;

pub use memory::{MemoryStore, StoreLimits};
pub use seed::{FolderSeed, MailboxSeed, MessageSeed, StoreSeed};

/// A message's internal date: seconds since the epoch and the zone it is shown in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDate {
    /// Seconds since the Unix epoch (UTC).
    pub unix: i64,
    /// Offset from UTC used when rendering, in minutes.
    pub offset_minutes: i16,
}

impl MailDate {
    /// The date of `now` shown with `offset_minutes`.
    pub fn from_system(now: SystemTime, offset_minutes: i16) -> Self {
        let unix = match now.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            Err(_) => 0,
        };
        Self {
            unix,
            offset_minutes,
        }
    }
}

/// One folder as listed to a principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderInfo {
    /// Full name in UTF-8, levels separated by the store's delimiter. `INBOX` is spelled so.
    pub name: String,
    /// Name attributes other than children and special use (`\Noselect`, `\Noinferiors`,
    /// `\Marked`, `\Unmarked`).
    pub attributes: Vec<String>,
    /// Special-use attribute (`\Sent`, `\Trash`, `\Drafts`, `\Junk`, `\Archive`, `\All`,
    /// `\Flagged`).
    pub special_use: Option<String>,
    /// Subscribed (LSUB).
    pub subscribed: bool,
}

impl FolderInfo {
    /// Whether the folder can be selected.
    pub fn selectable(&self) -> bool {
        !self.attributes.iter().any(|a| {
            a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
        })
    }
}

/// Counters of one folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderStatus {
    /// UIDVALIDITY.
    pub uid_validity: u32,
    /// Predicted next UID.
    pub uid_next: u32,
    /// Messages.
    pub messages: u32,
    /// Messages with the recent mark.
    pub recent: u32,
    /// Messages without `\Seen`.
    pub unseen: u32,
    /// Keywords used by messages of the folder, in first-seen order.
    pub keywords: Vec<String>,
    /// Highest modification sequence of the folder (CONDSTORE); 0 when the store does not
    /// keep modification sequences.
    #[serde(default)]
    pub highest_modseq: u64,
}

/// Metadata of one message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMeta {
    /// UID within the folder.
    pub uid: u32,
    /// Flags (system flags spelled `\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`)
    /// and keywords. `\Recent` is never stored here.
    pub flags: Vec<String>,
    /// Internal date.
    pub internal_date: MailDate,
    /// Size in octets.
    pub size: u64,
    /// Store-wide identifier (for POP3 unique-ids).
    pub guid: String,
    /// Modification sequence of the last change to the message (CONDSTORE); 0 when the store
    /// does not keep modification sequences.
    #[serde(default)]
    pub modseq: u64,
}

impl MessageMeta {
    /// Whether the message has `flag` (case-insensitive).
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
    }
}

/// A folder opened for a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSnapshot {
    /// Counters.
    pub status: FolderStatus,
    /// Messages in UID order.
    pub messages: Vec<MessageMeta>,
    /// UIDs that are recent for this session.
    pub recent: Vec<u32>,
}

/// Result of COPY, MOVE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyResult {
    /// UIDVALIDITY of the destination.
    pub uid_validity: u32,
    /// (source UID, destination UID) pairs in source order.
    pub mapping: Vec<(u32, u32)>,
}

/// Result of APPEND.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendResult {
    /// UIDVALIDITY of the destination.
    pub uid_validity: u32,
    /// UID given to the message.
    pub uid: u32,
}

/// Bounds of one search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchLimits {
    /// Message bytes text keys may scan in total.
    pub scan_bytes: u64,
    /// MIME depth parsed per message.
    pub mime_depth: usize,
    /// MIME parts parsed per message.
    pub mime_parts: usize,
}

/// Result of a search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchOutcome {
    /// Matching UIDs in ascending order.
    pub uids: Vec<u32>,
    /// The scan budget ran out; text keys stopped matching.
    pub budget_exhausted: bool,
}

/// Failure of a store operation. The engines map each to a persona response.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The folder does not exist.
    #[error("no such folder")]
    NoSuchFolder,
    /// The folder exists but cannot be selected or written to.
    #[error("folder not selectable")]
    NotSelectable,
    /// The target name already exists.
    #[error("folder already exists")]
    AlreadyExists,
    /// The folder has children and cannot be deleted.
    #[error("folder has children")]
    HasChildren,
    /// The operation is not allowed on INBOX.
    #[error("operation not allowed on INBOX")]
    InboxRefused,
    /// The name is not acceptable.
    #[error("invalid folder name")]
    InvalidName,
    /// The principal's overlay budget is exhausted.
    #[error("over quota")]
    OverQuota,
    /// A count limit of the store is reached.
    #[error("store limit reached: {0}")]
    LimitReached(String),
    /// The message no longer exists.
    #[error("no such message")]
    NoSuchMessage,
    /// Anything else.
    #[error("store backend error: {0}")]
    Backend(String),
}

/// Result type of store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// New flag lists after a flag change, by UID.
pub type FlagUpdates = Vec<(u32, Vec<String>)>;

/// The mailbox backend. Methods take the session principal; implementations keep each
/// principal's mutations apart from the seeded content and from other principals.
pub trait MailStore: Send + Sync + 'static {
    /// The hierarchy delimiter.
    fn delimiter(&self) -> char;

    /// Folders visible to `principal`, in display order.
    fn folders<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, StoreResult<Vec<FolderInfo>>>;

    /// Counters of a folder.
    fn status<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<FolderStatus>>;

    /// Opens a folder. With `claim_recent`, the recent marks are handed to this session and
    /// cleared in the store (SELECT); without, they are only reported (EXAMINE, POP3).
    fn open<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        claim_recent: bool,
    ) -> BoxFuture<'a, StoreResult<FolderSnapshot>>;

    /// Current messages of a folder in UID order (to resynchronise an open session).
    fn messages<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<Vec<MessageMeta>>>;

    /// Raw message bytes in `range` (clamped to the message).
    fn read<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uid: u32,
        range: Range<u64>,
    ) -> BoxFuture<'a, StoreResult<Bytes>>;

    /// UIDs of the messages matching `key`. Session-relative keys (sequence numbers,
    /// `RECENT`, `NEW`, `OLD`) are resolved by the engine before the call.
    fn search<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        key: &'a SearchKey,
        limits: SearchLimits,
    ) -> BoxFuture<'a, StoreResult<SearchOutcome>>;

    /// Changes flags of `uids`; returns the new flags of each message changed or not.
    /// Keywords not yet used in the folder are dropped unless `allow_new_keywords`.
    fn set_flags<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uids: &'a [u32],
        op: FlagOp,
        flags: &'a [String],
        allow_new_keywords: bool,
    ) -> BoxFuture<'a, StoreResult<FlagUpdates>>;

    /// Removes messages flagged `\Deleted` (only among `only`, when given); returns their
    /// UIDs in ascending order.
    fn expunge<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        only: Option<&'a [u32]>,
    ) -> BoxFuture<'a, StoreResult<Vec<u32>>>;

    /// Copies messages (with their flags) to another folder.
    fn copy<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        uids: &'a [u32],
        to: &'a str,
    ) -> BoxFuture<'a, StoreResult<CopyResult>>;

    /// Moves messages to another folder.
    fn move_messages<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        uids: &'a [u32],
        to: &'a str,
    ) -> BoxFuture<'a, StoreResult<CopyResult>>;

    /// Bytes the principal may still append.
    fn append_budget<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, u64>;

    /// Appends a message.
    fn append<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        flags: &'a [String],
        internal_date: MailDate,
        message: Bytes,
    ) -> BoxFuture<'a, StoreResult<AppendResult>>;

    /// Creates a folder (and missing parents).
    fn create<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, StoreResult<()>>;

    /// Deletes a folder.
    fn delete<'a>(&'a self, principal: &'a str, name: &'a str) -> BoxFuture<'a, StoreResult<()>>;

    /// Renames a folder and its children.
    fn rename<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        to: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, StoreResult<()>>;

    /// Subscribes or unsubscribes a name.
    fn subscribe<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
        subscribed: bool,
    ) -> BoxFuture<'a, StoreResult<()>>;

    /// UIDs expunged from `folder` with a modification sequence above `since`, ascending
    /// (QRESYNC). `None` when the store does not know; the engine then reports every UID of
    /// the client's known range that no longer exists, as RFC 7162 §3.2.5.1 allows.
    fn expunged_since<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        since: u64,
    ) -> BoxFuture<'a, StoreResult<Option<Vec<u32>>>> {
        let _ = (principal, folder, since);
        Box::pin(async { Ok(None) })
    }

    /// Storage used by the principal and the limit, in octets (QUOTA, RFC 9208). `None`
    /// when the store has no limit to report.
    fn storage_quota<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Option<(u64, u64)>> {
        let _ = principal;
        Box::pin(async { None })
    }

    /// Takes the exclusive maildrop lock of `principal` for `holder` (POP3, RFC 1939 §8).
    /// Returns `false` when another holder has it. Stores without locking always grant it.
    fn lock_maildrop<'a>(&'a self, principal: &'a str, holder: u64) -> BoxFuture<'a, bool> {
        let _ = (principal, holder);
        Box::pin(async { true })
    }

    /// Releases a maildrop lock taken by `holder`; a lock held by someone else is left alone.
    fn unlock_maildrop<'a>(&'a self, principal: &'a str, holder: u64) -> BoxFuture<'a, ()> {
        let _ = (principal, holder);
        Box::pin(async {})
    }
}

/// Canonical spelling of system flags; keywords are kept as given.
pub(crate) fn canonical_flag(f: &str) -> String {
    for sys in [
        "\\Seen",
        "\\Answered",
        "\\Flagged",
        "\\Deleted",
        "\\Draft",
        "\\Recent",
    ] {
        if f.eq_ignore_ascii_case(sys) {
            return sys.to_owned();
        }
    }
    f.to_owned()
}

/// Whether two folder names designate the same folder (`INBOX` is case-insensitive).
pub(crate) fn same_folder(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX") {
        return true;
    }
    a == b
}
