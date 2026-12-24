//! The mailbox backend: a trait the engines read and write through, scoped by session
//! principal, and a complete in-memory implementation loaded from a serde description.
//!
//! Every operation names the principal (the honey account the authentication policy accepted).
//! Implementations keep an attacker's mutations per principal, so a returning attacker sees
//! their own changes while the seeded content stays untouched.

mod memory;
mod seed;

use std::ops::{Deref, Range};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::events::FlagOp;
use crate::search::SearchKey;

pub use memory::{MemoryStore, StoreLimits};
pub use seed::{AccountHistory, FolderHistory, FolderSeed, MailboxSeed, MessageSeed, StoreSeed};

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
    pub flags: Flags,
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
    /// When the message was put into the folder, if the store saw it happen (RFC 8514).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<MailDate>,
}

/// The flags of one message. Copies of a message, and the views sessions hold of a mailbox,
/// share one list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flags(Arc<[String]>);

impl Flags {
    /// Whether both are one list in memory.
    pub(crate) fn shares(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Deref for Flags {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.0
    }
}

impl From<Vec<String>> for Flags {
    fn from(flags: Vec<String>) -> Self {
        Self(flags.into())
    }
}

impl<'a> IntoIterator for &'a Flags {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl Serialize for Flags {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for Flags {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::deserialize(d).map(Self::from)
    }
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
    /// Work the whole search may do, in units of about one octet looked at: keys taken up
    /// per message, flags compared, octets parsed and decoded.
    pub work: u64,
    /// MIME depth parsed per message.
    pub mime_depth: usize,
    /// MIME parts parsed per message.
    pub mime_parts: usize,
    /// A message without a usable `Date` field counts as sent at the epoch for the SENT
    /// keys; else none of them matches it.
    pub dateless_sent_at_epoch: bool,
}

/// Result of a search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchOutcome {
    /// Matching UIDs in ascending order.
    pub uids: Vec<u32>,
    /// The scan budget or the work budget ran out; the search stopped where it was.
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
pub type FlagUpdates = Vec<(u32, Flags)>;

/// One message of [`MailStore::append_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendMessage {
    /// Flags to set.
    pub flags: Vec<String>,
    /// INTERNALDATE.
    pub internal_date: MailDate,
    /// The message bytes.
    pub message: Bytes,
}

/// An access control list (RFC 4314): identifier and rights, in the order they are listed.
pub type Acl = Vec<(String, String)>;

/// Annotations by entry name.
pub type Annotations = std::collections::BTreeMap<String, Bytes>;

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

    /// Appends several messages as one operation: all are stored or none is (MULTIAPPEND,
    /// RFC 3502). Returns one result per message, in order. The default appends one by one and
    /// expunges what it had stored when a later message is refused; a store that can do this
    /// in one step should override it.
    fn append_all<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        messages: Vec<AppendMessage>,
    ) -> BoxFuture<'a, StoreResult<Vec<AppendResult>>> {
        Box::pin(async move {
            let mut done: Vec<AppendResult> = Vec::new();
            for m in messages {
                let stored = self
                    .append(principal, folder, &m.flags, m.internal_date, m.message)
                    .await;
                match stored {
                    Ok(r) => done.push(r),
                    Err(e) => {
                        let uids: Vec<u32> = done.iter().map(|r| r.uid).collect();
                        let deleted = ["\\Deleted".to_owned()];
                        if !uids.is_empty()
                            && self
                                .set_flags(principal, folder, &uids, FlagOp::Add, &deleted, true)
                                .await
                                .is_ok()
                        {
                            // Best effort: the refusal is reported either way.
                            let _ = self.expunge(principal, folder, Some(&uids)).await;
                        }
                        return Err(e);
                    }
                }
            }
            Ok(done)
        })
    }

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

    /// The flags and mod-sequence a message had when it was removed, where the store
    /// remembers them: a session which has not been told of the removal may still be shown
    /// them.
    fn expunged_state<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uid: u32,
    ) -> BoxFuture<'a, Option<(Flags, u64)>> {
        let _ = (principal, folder, uid);
        Box::pin(async { None })
    }

    /// Storage used by the principal and the limit, in octets (QUOTA, RFC 9208). `None`
    /// when the store has no limit to report.
    fn storage_quota<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Option<(u64, u64)>> {
        let _ = principal;
        Box::pin(async { None })
    }

    /// The access control list of a folder (ACL, RFC 4314) as last stored for the principal;
    /// `None` when it was never changed. Stores without lists answer `None`.
    fn acl<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<Acl>>> {
        let _ = (principal, folder);
        Box::pin(async { Ok(None) })
    }

    /// Replaces the access control list of a folder. The default refuses.
    fn set_acl<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        acl: Acl,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let _ = (principal, folder, acl);
        Box::pin(async { Err(StoreError::LimitReached("acl".into())) })
    }

    /// Annotations (METADATA, RFC 5464) a principal holds on a folder, or on the server when
    /// `folder` is `None`. Entry names are lower case.
    fn metadata<'a>(
        &'a self,
        principal: &'a str,
        folder: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Annotations>> {
        let _ = (principal, folder);
        Box::pin(async { Ok(Annotations::new()) })
    }

    /// Sets (or, with `None`, removes) annotations, all or none. The default refuses.
    fn set_metadata<'a>(
        &'a self,
        principal: &'a str,
        folder: Option<&'a str>,
        changes: Vec<(String, Option<Bytes>)>,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let _ = (principal, folder, changes);
        Box::pin(async { Err(StoreError::LimitReached("annotations".into())) })
    }

    /// A receiver which sees a new value whenever the mailboxes of `principal` may have
    /// changed, so that a session which waits (IDLE, NOTIFY) can look at once. `None`, the
    /// default: the store cannot tell, and waiting sessions look every so often.
    fn changes(&self, principal: &str) -> Option<tokio::sync::watch::Receiver<u64>> {
        let _ = principal;
        None
    }

    /// Names which are subscribed although no mailbox has them, each with the special use
    /// its mailbox had: a store which keeps subscriptions by name. None by default.
    fn absent_subscriptions<'a>(
        &'a self,
        principal: &'a str,
    ) -> BoxFuture<'a, Vec<(String, Option<String>)>> {
        let _ = principal;
        Box::pin(async { Vec::new() })
    }

    /// Mailboxes deleted while they had children and not made since. A parent without a
    /// mailbox which is not named here was never one. None by default.
    fn emptied_parents<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Vec<String>> {
        let _ = principal;
        Box::pin(async { Vec::new() })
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

    /// The failed-login penalty table of this decoy, shared by every connection and protocol
    /// served from the store. Stores without one never delay a login.
    fn login_penalties(&self) -> Option<&crate::LoginPenalties> {
        None
    }

    /// The subscribed mailboxes of `principal` in the order LSUB lists them. Empty: the order
    /// of [`MailStore::folders`].
    fn subscription_order<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Vec<String>> {
        let _ = principal;
        Box::pin(async { Vec::new() })
    }

    /// Deletes a mailbox that has children, keeping them. The default refuses.
    fn delete_keeping_children<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let _ = (principal, name);
        Box::pin(async { Err(StoreError::HasChildren) })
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
