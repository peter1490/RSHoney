//! Serde description of seeded mailboxes, loaded into [`super::MemoryStore`].

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{MailDate, canonical_flag, same_folder};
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
    /// Access control list, once a client has changed it.
    pub acl: Option<super::Acl>,
    /// Annotations set by clients.
    pub metadata: super::Annotations,
}

#[derive(Clone, Debug)]
pub(crate) struct Msg {
    pub uid: u32,
    pub flags: Vec<String>,
    pub internal_date: MailDate,
    pub raw: Bytes,
    pub guid: String,
    pub recent: bool,
    pub modseq: u64,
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
                    flags,
                    internal_date,
                    raw: Bytes::from(raw),
                    guid,
                    recent: m.recent,
                    modseq: 1,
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
        Ok(MailboxState {
            folders,
            quota_bytes: self.quota_bytes,
            metadata: Default::default(),
        })
    }
}
