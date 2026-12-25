//! Serde description of seeded mailboxes, loaded into [`super::MemoryStore`].

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Flags, MailDate, canonical_flag, same_folder};
use crate::persona::{PersonaError, perr};

/// Every seeded mailbox of a decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSeed {
    /// Hierarchy delimiter (usually `/` or `.`).
    pub delimiter: char,
    /// Principal (as returned by the authentication policy) → mailbox.
    pub accounts: BTreeMap<String, MailboxSeed>,
    /// Account whose mailbox is shown to principals not listed in `accounts`. Absent: they
    /// get an empty INBOX.
    #[serde(default)]
    pub default_account: Option<String>,
    /// UIDVALIDITY of the empty INBOX given to unlisted principals without a default.
    pub empty_uid_validity: u32,
    /// What the seeded mailboxes show of their past, by account. Absent: every mailbox looks
    /// freshly filled.
    #[serde(default)]
    pub history: BTreeMap<String, AccountHistory>,
    /// A mailbox made with CREATE (and its missing parents) is not subscribed. By default
    /// it is.
    #[serde(default)]
    pub new_folders_unsubscribed: bool,
    /// A mailbox name may hold the LIST wildcards `%` and `*`. By default CREATE and RENAME
    /// refuse them.
    #[serde(default)]
    pub wildcard_names: bool,
    /// CREATE makes the named mailbox only: parents which did not exist are only implied by
    /// it (they cannot be selected, and go with their last child). By default they are
    /// created too.
    #[serde(default)]
    pub parents_implied: bool,
    /// A subscription belongs to the name: it stays when the mailbox is renamed or deleted,
    /// and holds again when a mailbox of that name is made. By default it follows the
    /// mailbox.
    #[serde(default)]
    pub subscriptions_by_name: bool,
    /// An uploaded message is kept with CRLF line endings: a line feed alone gets its
    /// carriage return, so that sizes and contents are those of the CRLF form.
    #[serde(default)]
    pub bare_lf_as_crlf: bool,
    /// An uploaded message is read back as from a store with LF line endings: of the CRs
    /// before the LF of a line one is dropped where there are two or more, and a CR at the
    /// very end of the message is dropped. Used with `bare_lf_as_crlf`.
    #[serde(default)]
    pub cr_as_from_lf_store: bool,
    /// The keywords of a message are listed in the order its folder first saw them. By
    /// default in the order they were given to the message.
    #[serde(default)]
    pub keywords_in_folder_order: bool,
    /// HIGHESTMODSEQ counts what a change does, not the command: a change of system flags
    /// once, each keyword it names once, a replacement of the flags twice over and once a
    /// keyword, a new message once and once a keyword. By default every change counts once.
    #[serde(default)]
    pub modseq_per_keyword: bool,
    /// A special use belongs to the name: a renamed mailbox loses it, and a mailbox which
    /// gets the name of a seeded one takes its use. By default it follows the mailbox.
    #[serde(default)]
    pub special_use_by_name: bool,
}

/// The past of one account's mailboxes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountHistory {
    /// The order LSUB lists subscribed mailboxes in (the order they were subscribed in).
    /// Every name must be a subscribed folder of the account. Empty: folder order.
    #[serde(default)]
    pub subscription_order: Vec<String>,
    /// Modification sequences (RFC 7162) by folder name.
    #[serde(default)]
    pub folders: BTreeMap<String, FolderHistory>,
}

/// The modification sequences of one folder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderHistory {
    /// HIGHESTMODSEQ of the folder. Absent: the highest of `modseq`, or 1.
    #[serde(default)]
    pub highest_modseq: Option<u64>,
    /// MODSEQ by UID. A message not listed has `default_modseq`.
    #[serde(default)]
    pub modseq: BTreeMap<u32, u64>,
    /// MODSEQ of the messages not listed (1 if absent).
    #[serde(default)]
    pub default_modseq: Option<u64>,
}

/// One account's folders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxSeed {
    /// Folders in display order. INBOX is added first when missing.
    pub folders: Vec<FolderSeed>,
    /// Storage limit reported by IMAP QUOTA, in octets. Absent: no quota is reported.
    #[serde(default)]
    pub quota_bytes: Option<u64>,
}

fn yes() -> bool {
    true
}

/// One folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderSeed {
    /// Full name in UTF-8 with the store's delimiter.
    pub name: String,
    /// Special-use attribute (`\Sent`, `\Trash`…).
    #[serde(default)]
    pub special_use: Option<String>,
    /// Other attributes (`\Noselect`, `\Marked`…).
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Subscribed.
    #[serde(default = "yes")]
    pub subscribed: bool,
    /// UIDVALIDITY.
    pub uid_validity: u32,
    /// UIDNEXT. Absent: one more than the highest UID.
    #[serde(default)]
    pub uid_next: Option<u32>,
    /// Messages in UID order.
    #[serde(default)]
    pub messages: Vec<MessageSeed>,
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSeed {
    /// UID. Absent: one more than the previous message's.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Flags and keywords.
    #[serde(default)]
    pub flags: Vec<String>,
    /// Internal date, RFC 3339 (`2026-03-04T09:12:00+01:00`); the offset is kept.
    pub internal_date: String,
    /// Recent until a principal first selects the folder.
    #[serde(default)]
    pub recent: bool,
    /// Message text; bare LF line endings are converted to CRLF.
    #[serde(default)]
    pub raw: Option<String>,
    /// Exact message bytes in base64 (used as is).
    #[serde(default)]
    pub raw_base64: Option<String>,
    /// Store-wide identifier. Absent: derived from the content.
    #[serde(default)]
    pub guid: Option<String>,
}

/// Compiled form used by the memory store.
#[derive(Clone, Debug)]
pub(crate) struct MailboxState {
    pub folders: Vec<FolderState>,
    pub quota_bytes: Option<u64>,
    /// Annotations of the server set by this principal.
    pub metadata: super::Annotations,
    /// Subscribed mailboxes in subscription order; empty when folder order applies.
    pub subscription_order: Vec<String>,
    /// The names the account was seeded with which have a special use.
    pub special_names: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub(crate) struct FolderState {
    pub name: String,
    pub attributes: Vec<String>,
    pub special_use: Option<String>,
    pub subscribed: bool,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub messages: Vec<Msg>,
    pub keywords: Vec<String>,
    /// Highest modification sequence (seeded content is at 1).
    pub highest_modseq: u64,
    /// Expunged UIDs with the modification sequence of their removal, oldest first, bounded.
    pub vanished: Vec<(u32, u64)>,
    /// Modification sequences at or below this one are no longer covered by `vanished`.
    pub vanished_floor: u64,
    /// The flags and mod-sequence recently removed messages had, oldest first, bounded.
    pub gone_flags: Vec<(u32, Flags, u64)>,
    /// Access control list, once a client has changed it.
    pub acl: Option<super::Acl>,
    /// Annotations set by clients.
    pub metadata: super::Annotations,
}

#[derive(Clone, Debug)]
pub(crate) struct Msg {
    pub uid: u32,
    pub flags: Flags,
    pub internal_date: MailDate,
    pub raw: Bytes,
    pub guid: String,
    pub recent: bool,
    pub modseq: u64,
    /// Set for a message that was appended while the store served.
    pub saved: Option<MailDate>,
}

impl FolderState {
    pub(crate) fn empty(name: &str, uid_validity: u32) -> Self {
        Self {
            name: name.to_owned(),
            attributes: Vec::new(),
            special_use: None,
            subscribed: true,
            uid_validity,
            uid_next: 1,
            messages: Vec::new(),
            keywords: Vec::new(),
            highest_modseq: 1,
            vanished: Vec::new(),
            vanished_floor: 0,
            gone_flags: Vec::new(),
            acl: None,
            metadata: Default::default(),
        }
    }

    /// The next modification sequence, recorded as the folder's highest.
    pub(crate) fn bump_modseq(&mut self) -> u64 {
        self.highest_modseq = self.highest_modseq.saturating_add(1);
        self.highest_modseq
    }
}

/// Converts bare LF to CRLF.
fn crlf(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_add(text.len() / 32));
    let mut prev = 0u8;
    for &b in text.as_bytes() {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

fn parse_date(s: &str) -> Option<MailDate> {
    let dt = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    Some(MailDate {
        unix: dt.unix_timestamp(),
        offset_minutes: dt.offset().whole_minutes(),
    })
}

pub(crate) fn derive_guid(uid_validity: u32, uid: u32, raw: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(uid_validity.to_be_bytes());
    h.update(uid.to_be_bytes());
    h.update(raw);
    let d = h.finalize();
    hex::encode(d.get(..16).unwrap_or(&[]))
}

impl MailboxSeed {
    pub(crate) fn compile(&self, path: &str) -> Result<MailboxState, PersonaError> {
        let mut folders: Vec<FolderState> = Vec::new();
        for (fi, f) in self.folders.iter().enumerate() {
            let fpath = format!("{path}.folders[{fi}]");
            if f.name.is_empty() || f.name.chars().any(char::is_control) {
                return Err(perr(&fpath, "folder name empty or with control characters"));
            }
            if folders.iter().any(|x| same_folder(&x.name, &f.name)) {
                return Err(perr(&fpath, format!("duplicate folder {:?}", f.name)));
            }
            let name = if f.name.eq_ignore_ascii_case("INBOX") {
                "INBOX".to_owned()
            } else {
                f.name.clone()
            };
            let mut state = FolderState::empty(&name, f.uid_validity);
            state.attributes = f.attributes.clone();
            state.special_use = f.special_use.clone();
            state.subscribed = f.subscribed;
            if f.uid_validity == 0 {
                return Err(perr(&fpath, "uid_validity must be non-zero"));
            }
            let mut last_uid = 0u32;
            for (mi, m) in f.messages.iter().enumerate() {
                let mpath = format!("{fpath}.messages[{mi}]");
                let uid = match m.uid {
                    Some(u) => u,
                    None => last_uid
                        .checked_add(1)
                        .ok_or_else(|| perr(&mpath, "UID overflow"))?,
                };
                if uid <= last_uid {
                    return Err(perr(&mpath, "UIDs must be strictly ascending and non-zero"));
                }
                last_uid = uid;
                let raw = match (&m.raw, &m.raw_base64) {
                    (Some(t), None) => crlf(t),
                    (None, Some(b)) => STANDARD
                        .decode(b.trim())
                        .map_err(|e| perr(&mpath, format!("bad raw_base64: {e}")))?,
                    _ => return Err(perr(&mpath, "exactly one of `raw` or `raw_base64`")),
                };
                let internal_date = parse_date(&m.internal_date)
                    .ok_or_else(|| perr(&mpath, "internal_date must be RFC 3339"))?;
                let mut flags: Vec<String> = Vec::new();
                for fl in &m.flags {
                    let c = canonical_flag(fl);
                    if c == "\\Recent" {
                        continue;
                    }
                    if !c.starts_with('\\') && !state.keywords.contains(&c) {
                        state.keywords.push(c.clone());
                    }
                    if !flags.contains(&c) {
                        flags.push(c);
                    }
                }
                let guid = m
                    .guid
                    .clone()
                    .unwrap_or_else(|| derive_guid(f.uid_validity, uid, &raw));
                state.messages.push(Msg {
                    uid,
                    flags: flags.into(),
                    internal_date,
                    raw: Bytes::from(raw),
                    guid,
                    recent: m.recent,
                    modseq: 1,
                    saved: None,
                });
            }
            let next = last_uid.saturating_add(1);
            state.uid_next = match f.uid_next {
                Some(n) if n >= next => n,
                Some(_) => return Err(perr(&fpath, "uid_next must exceed every UID")),
                None => next,
            };
            folders.push(state);
        }
        if !folders.iter().any(|f| f.name == "INBOX") {
            let uv = folders.first().map(|f| f.uid_validity).unwrap_or(1);
            folders.insert(0, FolderState::empty("INBOX", uv));
        }
        let special_names = (folders.iter())
            .filter_map(|f| Some((f.name.clone(), f.special_use.clone()?)))
            .collect();
        Ok(MailboxState {
            special_names,
            folders,
            quota_bytes: self.quota_bytes,
            metadata: Default::default(),
            subscription_order: Vec::new(),
        })
    }
}

impl AccountHistory {
    pub(crate) fn apply(&self, mb: &mut MailboxState, path: &str) -> Result<(), PersonaError> {
        let mut order: Vec<String> = Vec::new();
        for name in &self.subscription_order {
            let Some(f) = mb.folders.iter().find(|f| same_folder(&f.name, name)) else {
                return Err(perr(
                    format!("{path}.subscription_order"),
                    format!("unknown folder {name:?}"),
                ));
            };
            if !f.subscribed || order.contains(&f.name) {
                return Err(perr(
                    format!("{path}.subscription_order"),
                    format!("{name:?} is not subscribed or is listed twice"),
                ));
            }
            order.push(f.name.clone());
        }
        mb.subscription_order = order;
        for (name, h) in &self.folders {
            let fpath = format!("{path}.folders.{name}");
            let Some(f) = mb.folders.iter_mut().find(|f| same_folder(&f.name, name)) else {
                return Err(perr(fpath, "unknown folder"));
            };
            let default = h.default_modseq.unwrap_or(1);
            let mut highest = 1;
            for m in &mut f.messages {
                m.modseq = h.modseq.get(&m.uid).copied().unwrap_or(default).max(1);
                highest = highest.max(m.modseq);
            }
            f.highest_modseq = match h.highest_modseq {
                Some(n) if n >= highest => n,
                Some(_) => return Err(perr(fpath, "highest_modseq is below a message's")),
                None => highest,
            };
        }
        Ok(())
    }
}
