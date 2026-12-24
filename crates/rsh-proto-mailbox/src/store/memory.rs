//! In-memory [`MailStore`] with a bounded per-principal overlay.
//!
//! The seed is compiled once and never modified. The first time a principal is seen, a
//! copy-on-write view of its seeded mailbox is made: folder and message metadata are copied,
//! message bodies are shared (`Bytes`). Every mutation lands in that view, so a returning
//! attacker sees their own changes and other principals see theirs. At most
//! `max_principals` views are kept; when full, the least recently used view without changes
//! is dropped first (it is rebuilt identically from the seed), then the least recently used
//! one with changes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::seed::{FolderState, MailboxState, Msg, derive_guid};
use super::{
    Acl, Annotations, AppendMessage, AppendResult, CopyResult, FlagUpdates, Flags, FolderInfo,
    FolderSnapshot, FolderStatus, MailDate, MailStore, MessageMeta, SearchLimits, SearchOutcome,
    StoreError, StoreResult, StoreSeed, canonical_flag, same_folder,
};
use crate::events::FlagOp;
use crate::penalty::LoginPenalties;
use crate::persona::{PersonaError, perr};
use crate::search::{Meter, SearchKey, evaluate};

/// Bounds of the memory store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreLimits {
    /// Principal views kept.
    pub max_principals: usize,
    /// Bytes one principal may append in total.
    pub append_bytes_per_principal: u64,
    /// Folders per principal.
    pub folders_per_principal: usize,
    /// Messages per folder.
    pub messages_per_folder: usize,
    /// Distinct keywords per folder.
    pub keywords_per_folder: usize,
    /// Flags per message.
    pub flags_per_message: usize,
    /// Longest folder name in bytes.
    pub folder_name_max: usize,
    /// Memory what sessions do may make one principal's view hold: every message added by
    /// APPEND or COPY counts [`MESSAGE_COST`] octets, every flag of it or set on it 48 and
    /// its length, every keyword new to a mailbox the same again. What EXPUNGE, DELETE and
    /// STORE take away is given back. Beyond it the command is refused as over quota.
    #[serde(default = "default_overlay_bytes")]
    pub overlay_bytes_per_principal: u64,
}

fn default_overlay_bytes() -> u64 {
    32 << 20
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_principals: 1024,
            append_bytes_per_principal: 50 << 20,
            folders_per_principal: 256,
            messages_per_folder: 10_000,
            keywords_per_folder: 256,
            flags_per_message: 128,
            folder_name_max: 255,
            overlay_bytes_per_principal: default_overlay_bytes(),
        }
    }
}

/// A flag a task running apart looks at, set when the future which waits for it is gone.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Compiled {
    accounts: HashMap<String, MailboxState>,
    default: Option<String>,
    empty: MailboxState,
}

struct Principal {
    mailbox: MailboxState,
    last_used: u64,
    dirty: bool,
    /// Counts the changes made to the view.
    version: u64,
    appended: u64,
    /// What sessions have made the view hold, against `overlay_bytes_per_principal`.
    held: u64,
    names: Names,
}

/// What is remembered of names which have no mailbox.
#[derive(Default)]
struct Names {
    /// Subscribed names without a mailbox, with the special use they had, oldest first
    /// (no more than the mailboxes one principal may have).
    absent: Vec<(String, Option<String>)>,
    /// Mailboxes deleted while they had children.
    emptied: Vec<String>,
}

impl Principal {
    /// Notes that the view differs from what it was.
    fn changed(&mut self) {
        self.dirty = true;
        self.version = self.version.wrapping_add(1);
    }
}

struct Inner {
    principals: HashMap<String, Principal>,
    tick: u64,
    /// POP3 maildrop locks: principal → holder.
    locks: HashMap<String, u64>,
    /// Sessions waiting to hear of changes (IDLE, NOTIFY), by principal. Only principals
    /// with such a session have an entry.
    watchers: HashMap<String, watch::Sender<u64>>,
}

/// The in-memory store. Cheap to share behind an `Arc`.
pub struct MemoryStore {
    delimiter: char,
    seed: Compiled,
    new_folders_subscribed: bool,
    wildcard_names: bool,
    parents_implied: bool,
    subscriptions_by_name: bool,
    bare_lf_as_crlf: bool,
    cr_as_from_lf_store: bool,
    keywords_in_folder_order: bool,
    modseq_per_keyword: bool,
    special_use_by_name: bool,
    limits: StoreLimits,
    inner: Mutex<Inner>,
    penalties: LoginPenalties,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore")
            .field("delimiter", &self.delimiter)
            .field("accounts", &self.seed.accounts.len())
            .field("limits", &self.limits)
            .finish()
    }
}

impl MemoryStore {
    /// Compiles `seed`. Fails on inconsistent seeds (duplicate folders, UIDs out of order,
    /// bad dates or base64).
    pub fn new(seed: &StoreSeed, limits: StoreLimits) -> Result<Self, PersonaError> {
        if seed.delimiter.is_control() || seed.delimiter.is_alphanumeric() {
            return Err(perr(
                "delimiter",
                "must be a printable non-alphanumeric character",
            ));
        }
        if seed.empty_uid_validity == 0 {
            return Err(perr("empty_uid_validity", "must be non-zero"));
        }
        let mut accounts = HashMap::new();
        for (name, mb) in &seed.accounts {
            accounts.insert(name.clone(), mb.compile(&format!("accounts.{name}"))?);
        }
        for (name, history) in &seed.history {
            let path = format!("history.{name}");
            let Some(mb) = accounts.get_mut(name) else {
                return Err(perr(path, "unknown account"));
            };
            history.apply(mb, &path)?;
        }
        if seed.keywords_in_folder_order {
            for f in accounts.values_mut().flat_map(|mb| &mut mb.folders) {
                let places = keyword_places(&f.keywords);
                for m in &mut f.messages {
                    let mut flags = m.flags.to_vec();
                    order_keywords(&mut flags, &places);
                    m.flags = flags.into();
                }
            }
        }
        if let Some(d) = &seed.default_account
            && !accounts.contains_key(d)
        {
            return Err(perr("default_account", format!("unknown account {d:?}")));
        }
        Ok(Self {
            delimiter: seed.delimiter,
            new_folders_subscribed: !seed.new_folders_unsubscribed,
            parents_implied: seed.parents_implied,
            subscriptions_by_name: seed.subscriptions_by_name,
            bare_lf_as_crlf: seed.bare_lf_as_crlf,
            cr_as_from_lf_store: seed.cr_as_from_lf_store,
            keywords_in_folder_order: seed.keywords_in_folder_order,
            modseq_per_keyword: seed.modseq_per_keyword,
            special_use_by_name: seed.special_use_by_name,
            wildcard_names: seed.wildcard_names,
            seed: Compiled {
                accounts,
                default: seed.default_account.clone(),
                empty: MailboxState {
                    folders: vec![FolderState::empty("INBOX", seed.empty_uid_validity)],
                    quota_bytes: None,
                    metadata: Default::default(),
                    subscription_order: Vec::new(),
                    special_names: Vec::new(),
                },
            },
            limits,
            inner: Mutex::new(Inner {
                principals: HashMap::new(),
                tick: 0,
                locks: HashMap::new(),
                watchers: HashMap::new(),
            }),
            penalties: LoginPenalties::new(),
        })
    }

    /// Number of principal views currently kept.
    pub fn principals_in_memory(&self) -> usize {
        self.lock().principals.len()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed_for(&self, principal: &str) -> &MailboxState {
        if let Some(m) = self.seed.accounts.get(principal) {
            return m;
        }
        if let Some(d) = &self.seed.default
            && let Some(m) = self.seed.accounts.get(d)
        {
            return m;
        }
        &self.seed.empty
    }

    /// Runs `f` on the principal's view, creating it from the seed if needed.
    fn with<R>(&self, principal: &str, f: impl FnOnce(&mut Principal, &StoreLimits) -> R) -> R {
        let mut g = self.lock();
        g.tick = g.tick.wrapping_add(1);
        let tick = g.tick;
        if !g.principals.contains_key(principal) {
            if g.principals.len() >= self.limits.max_principals.max(1) {
                let victim = g
                    .principals
                    .iter()
                    .min_by_key(|(_, p)| (p.dirty, p.last_used))
                    .map(|(k, _)| k.clone());
                if let Some(v) = victim {
                    g.principals.remove(&v);
                }
            }
            let mailbox = self.seed_for(principal).clone();
            g.principals.insert(
                principal.to_owned(),
                Principal {
                    mailbox,
                    last_used: tick,
                    dirty: false,
                    version: 0,
                    appended: 0,
                    held: 0,
                    names: Names::default(),
                },
            );
        }
        let inner = &mut *g;
        match inner.principals.get_mut(principal) {
            Some(p) => {
                p.last_used = tick;
                let before = p.version;
                let out = f(p, &self.limits);
                if p.version != before
                    && let Some(w) = inner.watchers.get(principal)
                {
                    w.send_modify(|n| *n = n.wrapping_add(1));
                }
                out
            }
            // Unreachable: inserted above. Run on a throw-away view rather than panic.
            None => {
                let mut p = Principal {
                    mailbox: self.seed_for(principal).clone(),
                    last_used: tick,
                    dirty: false,
                    version: 0,
                    appended: 0,
                    held: 0,
                    names: Names::default(),
                };
                f(&mut p, &self.limits)
            }
        }
    }

    fn line_ends(&self) -> LineEnds {
        LineEnds {
            crlf: self.bare_lf_as_crlf,
            as_from_lf: self.cr_as_from_lf_store,
        }
    }

    fn valid_name(&self, name: &str) -> bool {
        let d = self.delimiter;
        !name.is_empty()
            && name.len() <= self.limits.folder_name_max
            && !name
                .chars()
                .any(|c| c.is_control() || (!self.wildcard_names && matches!(c, '*' | '%')))
            && !name.starts_with(d)
            && !name.split(d).any(str::is_empty)
    }
}

/// The special use the account was seeded with for a mailbox of this name.
fn special_of(mb: &MailboxState, name: &str) -> Option<String> {
    mb.special_names
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, s)| s.clone())
}

/// Keeps the subscription of a name which no longer has a mailbox, within bounds.
fn keep_name(p: &mut Principal, name: String, special: Option<String>, limits: &StoreLimits) {
    p.names.absent.retain(|(a, _)| *a != name);
    p.names.absent.push((name, special));
    while p.names.absent.len() > limits.folders_per_principal {
        let (oldest, _) = p.names.absent.remove(0);
        p.mailbox.subscription_order.retain(|n| *n != oldest);
    }
}

/// What happens to the subscription of a mailbox which was removed.
fn forget(p: &mut Principal, gone: &FolderState, by_name: bool, limits: &StoreLimits) {
    if by_name && gone.subscribed {
        keep_name(p, gone.name.clone(), gone.special_use.clone(), limits);
    } else {
        p.mailbox.subscription_order.retain(|n| *n != gone.name);
    }
}

/// Forgets emptied parents whose last child is gone.
fn prune_emptied(p: &mut Principal, delimiter: char) {
    let folders = &p.mailbox.folders;
    p.names.emptied.retain(|e| {
        let prefix = format!("{e}{delimiter}");
        folders.iter().any(|f| f.name.starts_with(&prefix))
    });
}

/// How the line endings of an uploaded message are kept.
#[derive(Clone, Copy)]
struct LineEnds {
    crlf: bool,
    as_from_lf: bool,
}

/// The form an uploaded message is kept in.
fn kept_form(message: Bytes, ends: LineEnds) -> Bytes {
    let message = match ends.as_from_lf.then(|| as_lf_stored(&message)).flatten() {
        Some(converted) => converted,
        None => message,
    };
    match ends.crlf.then(|| with_crlf(&message)).flatten() {
        Some(converted) => converted,
        None => message,
    }
}

/// `message` without the CR which a store of LF line endings takes from a CRLF: `CR LF`
/// becomes `LF`, a run of CRs before an LF loses one of them, and a CR at the very end goes.
/// `None` when nothing would change.
fn as_lf_stored(message: &[u8]) -> Option<Bytes> {
    let mut out = Vec::with_capacity(message.len());
    let mut held = false;
    for &b in message {
        match b {
            b'\r' if held => out.push(b'\r'),
            b'\r' => held = true,
            b'\n' => {
                held = false;
                out.push(b'\n');
            }
            _ => {
                if std::mem::take(&mut held) {
                    out.push(b'\r');
                }
                out.push(b);
            }
        }
    }
    (out.len() != message.len()).then(|| Bytes::from(out))
}

/// `message` with a CR before every LF which had none; `None` when there is no such LF.
fn with_crlf(message: &[u8]) -> Option<Bytes> {
    let bare = |i: usize| i == 0 || message.get(i - 1) != Some(&b'\r');
    let count = message
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'\n' && bare(i))
        .count();
    if count == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(message.len().saturating_add(count));
    for (i, &b) in message.iter().enumerate() {
        if b == b'\n' && bare(i) {
            out.push(b'\r');
        }
        out.push(b);
    }
    Some(Bytes::from(out))
}

fn find(mb: &MailboxState, name: &str) -> Option<usize> {
    mb.folders.iter().position(|f| same_folder(&f.name, name))
}

fn find_mut<'a>(mb: &'a mut MailboxState, name: &str) -> StoreResult<&'a mut FolderState> {
    mb.folders
        .iter_mut()
        .find(|f| same_folder(&f.name, name))
        .ok_or(StoreError::NoSuchFolder)
}

fn selectable(f: &FolderState) -> bool {
    !f.attributes
        .iter()
        .any(|a| a.eq_ignore_ascii_case("\\Noselect"))
}

/// Expunged UIDs remembered per folder for QRESYNC.
const VANISHED_LOG: usize = 4096;

/// What a message costs of the overlay budget, flags aside.
pub const MESSAGE_COST: u64 = 256;

/// What a flag of a message, or a keyword of a mailbox, costs.
fn flag_cost(flag: &str) -> u64 {
    48 + flag.len() as u64
}

fn flags_cost(flags: &[String]) -> u64 {
    flags.iter().map(|f| flag_cost(f)).sum()
}

fn message_cost(m: &Msg) -> u64 {
    MESSAGE_COST + flags_cost(&m.flags)
}

/// What a mailbox and everything in it costs.
fn folder_cost(f: &FolderState) -> u64 {
    let messages: u64 = f.messages.iter().map(message_cost).sum();
    messages + flags_cost(&f.keywords)
}

/// Takes `grows` from what the view may still hold, after giving back `freed`; refused when
/// the change adds more than it takes away and does not fit.
fn hold(held: &mut u64, grows: u64, freed: u64, limits: &StoreLimits) -> StoreResult<()> {
    let next = held.saturating_add(grows).saturating_sub(freed);
    if grows > freed && next > limits.overlay_bytes_per_principal {
        return Err(StoreError::OverQuota);
    }
    *held = next;
    Ok(())
}

fn meta(m: &Msg) -> MessageMeta {
    MessageMeta {
        uid: m.uid,
        flags: m.flags.clone(),
        internal_date: m.internal_date,
        size: m.raw.len() as u64,
        guid: m.guid.clone(),
        modseq: m.modseq,
        saved: m.saved,
    }
}

/// Removed messages whose flags are remembered per folder, for a session which has not
/// been told of the removal.
const GONE_FLAGS: usize = 256;

/// Most cost of the flags remembered so, per folder.
const GONE_FLAGS_COST: u64 = 64 << 10;

/// Records the flags of messages about to be removed, newest first to be kept.
fn log_flags<'a>(f: &mut Vec<(u32, Flags, u64)>, gone: impl Iterator<Item = &'a Msg>) {
    f.extend(gone.map(|m| (m.uid, m.flags.clone(), m.modseq)));
    let mut cost = 0;
    let kept = f
        .iter()
        .rev()
        .take(GONE_FLAGS)
        .take_while(|(_, flags, _)| {
            cost += MESSAGE_COST / 4 + flags_cost(flags);
            cost <= GONE_FLAGS_COST
        })
        .count();
    f.drain(..f.len() - kept);
}

/// Records expunged UIDs at modification sequence `modseq`, forgetting the oldest beyond
/// the log size.
fn log_vanished(f: &mut FolderState, uids: &[u32], modseq: u64) {
    f.vanished.extend(uids.iter().map(|&u| (u, modseq)));
    if f.vanished.len() > VANISHED_LOG {
        let drop = f.vanished.len() - VANISHED_LOG;
        if let Some(&(_, m)) = f.vanished.get(drop.saturating_sub(1)) {
            f.vanished_floor = f.vanished_floor.max(m);
        }
        f.vanished.drain(..drop);
    }
}

fn status_of(f: &FolderState) -> FolderStatus {
    let mut unseen = 0u32;
    let mut recent = 0u32;
    for m in &f.messages {
        if !m.flags.iter().any(|x| x == "\\Seen") {
            unseen = unseen.saturating_add(1);
        }
        if m.recent {
            recent = recent.saturating_add(1);
        }
    }
    FolderStatus {
        uid_validity: f.uid_validity,
        uid_next: f.uid_next,
        messages: u32::try_from(f.messages.len()).unwrap_or(u32::MAX),
        recent,
        unseen,
        keywords: f.keywords.clone(),
        highest_modseq: f.highest_modseq,
    }
}

/// Where each keyword of a mailbox stands in its list, by its lower-case spelling.
fn keyword_places(keywords: &[String]) -> HashMap<String, usize> {
    let mut places = HashMap::with_capacity(keywords.len());
    for (at, k) in keywords.iter().enumerate() {
        places.entry(k.to_ascii_lowercase()).or_insert(at);
    }
    places
}

/// The flags of `flags` which apply, in the spelling of the folder, and the keywords new to
/// it which may be added to its list.
fn admit_flags(
    keywords: &[String],
    flags: &[String],
    allow_new: bool,
    limits: &StoreLimits,
) -> (Vec<String>, Vec<String>) {
    let places = keyword_places(keywords);
    let mut taken = HashSet::new();
    let (mut out, mut new) = (Vec::new(), Vec::new());
    for f in flags {
        let c = canonical_flag(f);
        let lower = c.to_ascii_lowercase();
        if c == "\\Recent" || taken.contains(&lower) {
            continue;
        }
        if c.starts_with('\\') {
            if matches!(
                c.as_str(),
                "\\Seen" | "\\Answered" | "\\Flagged" | "\\Deleted" | "\\Draft"
            ) {
                taken.insert(lower);
                out.push(c);
            }
            continue;
        }
        // The folder's spelling of a keyword is the one it keeps.
        if let Some(k) = places.get(&lower).and_then(|&at| keywords.get(at)) {
            out.push(k.clone());
        } else if allow_new && keywords.len() + new.len() < limits.keywords_per_folder {
            new.push(c.clone());
            out.push(c);
        } else {
            continue;
        }
        taken.insert(lower);
    }
    (out, new)
}

/// Puts the keywords of a message, after its system flags, in the order its folder saw
/// them first.
fn order_keywords(flags: &mut [String], places: &HashMap<String, usize>) {
    flags.sort_by_cached_key(|f| {
        if f.starts_with('\\') {
            0
        } else {
            let at = places.get(&f.to_ascii_lowercase());
            at.map_or(usize::MAX, |i| i.saturating_add(1))
        }
    });
}

/// Keywords among `flags`.
fn keywords_of(flags: &[String]) -> impl Iterator<Item = &String> {
    flags.iter().filter(|f| !f.starts_with('\\'))
}

/// The system flags of `flags`, in no particular order.
fn system_flags(flags: &[String]) -> BTreeSet<&str> {
    flags
        .iter()
        .filter(|f| f.starts_with('\\'))
        .map(String::as_str)
        .collect()
}

fn next_uid(folder: &mut FolderState) -> StoreResult<u32> {
    let uid = folder.uid_next;
    folder.uid_next = uid
        .checked_add(1)
        .ok_or_else(|| StoreError::LimitReached("UID space exhausted".into()))?;
    Ok(uid)
}

/// Adds one message at the end of a folder whose limits the caller has checked, the overlay
/// budget among them; returns also what it costs of that budget.
fn push_message(
    f: &mut FolderState,
    flags: &[String],
    internal_date: MailDate,
    message: Bytes,
    limits: &StoreLimits,
    (per_keyword, in_folder_order): (bool, bool),
) -> StoreResult<(AppendResult, u64)> {
    let (mut admitted, new) = admit_flags(&f.keywords, flags, true, limits);
    admitted.truncate(limits.flags_per_message);
    let cost = MESSAGE_COST + flags_cost(&admitted) + flags_cost(&new);
    f.keywords.extend(new);
    let uid = next_uid(f)?;
    let guid = derive_guid(f.uid_validity, uid, &message);
    let uid_validity = f.uid_validity;
    let mut modseq = f.bump_modseq();
    if per_keyword {
        let named = u64::try_from(keywords_of(&admitted).count()).unwrap_or(u64::MAX);
        modseq = modseq.saturating_add(named);
        f.highest_modseq = modseq;
    }
    if in_folder_order {
        order_keywords(&mut admitted, &keyword_places(&f.keywords));
    }
    f.messages.push(Msg {
        uid,
        flags: admitted.into(),
        internal_date,
        raw: message,
        guid,
        recent: true,
        modseq,
        saved: Some(internal_date),
    });
    Ok((AppendResult { uid_validity, uid }, cost))
}

/// The most [`push_message`] can cost for `flags`.
fn most_cost(flags: &[String]) -> u64 {
    MESSAGE_COST + 2 * flags_cost(flags)
}

fn uid_validity_for_new(mb: &MailboxState, now: SystemTime) -> u32 {
    let mut uv = match now.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => u32::try_from(d.as_secs()).unwrap_or(u32::MAX),
        Err(_) => 1,
    }
    .max(1);
    while mb.folders.iter().any(|f| f.uid_validity == uv) {
        uv = uv.wrapping_add(1).max(1);
    }
    uv
}

impl MemoryStore {
    fn copy_impl(
        &self,
        principal: &str,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> StoreResult<CopyResult> {
        let in_folder_order = self.keywords_in_folder_order;
        self.with(principal, |p, limits| {
            let src_i = find(&p.mailbox, from).ok_or(StoreError::NoSuchFolder)?;
            let dst_i = find(&p.mailbox, to).ok_or(StoreError::NoSuchFolder)?;
            if !p.mailbox.folders.get(dst_i).is_some_and(selectable) {
                return Err(StoreError::NotSelectable);
            }
            let wanted: HashSet<u32> = uids.iter().copied().collect();
            let picked: Vec<Msg> = p
                .mailbox
                .folders
                .get(src_i)
                .map(|f| {
                    f.messages
                        .iter()
                        .filter(|m| wanted.contains(&m.uid))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let dst = p
                .mailbox
                .folders
                .get_mut(dst_i)
                .ok_or(StoreError::NoSuchFolder)?;
            // Only a MOVE into the same mailbox adds no message to it.
            let same = src_i == dst_i;
            if !(remove && same)
                && dst.messages.len().saturating_add(picked.len()) > limits.messages_per_folder
            {
                return Err(StoreError::LimitReached("messages per folder".into()));
            }
            // The most the copies and the keywords they bring can cost, taken before
            // anything changes.
            let mut places = keyword_places(&dst.keywords);
            let mut brought = HashSet::new();
            let mut new_keywords = 0;
            let mut copies = 0;
            for m in &picked {
                copies += message_cost(m);
                for k in keywords_of(&m.flags) {
                    let lower = k.to_ascii_lowercase();
                    if !places.contains_key(&lower) && brought.insert(lower) {
                        new_keywords += flag_cost(k);
                    }
                }
            }
            let freed = if remove { copies } else { 0 };
            hold(&mut p.held, copies + new_keywords, freed, limits)?;
            let mut mapping = Vec::with_capacity(picked.len());
            let mut added = Vec::with_capacity(picked.len());
            let modseq = if picked.is_empty() {
                dst.highest_modseq
            } else {
                dst.bump_modseq()
            };
            // Messages with one list of flags stay with one.
            let mut last: Option<(Flags, Flags)> = None;
            for mut m in picked {
                let uid = next_uid(dst)?;
                match &last {
                    Some((from, to)) if from.shares(&m.flags) => m.flags = to.clone(),
                    _ => {
                        let mut flags = m.flags.to_vec();
                        for k in flags.iter_mut().filter(|f| !f.starts_with('\\')) {
                            let lower = k.to_ascii_lowercase();
                            match places.get(&lower).and_then(|&at| dst.keywords.get(at)) {
                                Some(known) => k.clone_from(known),
                                None if dst.keywords.len() < limits.keywords_per_folder => {
                                    places.insert(lower, dst.keywords.len());
                                    dst.keywords.push(k.clone());
                                }
                                None => {}
                            }
                        }
                        if in_folder_order {
                            order_keywords(&mut flags, &places);
                        }
                        let from = m.flags.clone();
                        if *m.flags != *flags {
                            m.flags = flags.into();
                        }
                        last = Some((from, m.flags.clone()));
                    }
                }
                mapping.push((m.uid, uid));
                added.push(Msg {
                    uid,
                    recent: true,
                    modseq,
                    ..m
                });
            }
            dst.messages.extend(added);
            let uid_validity = dst.uid_validity;
            if remove && let Some(src) = p.mailbox.folders.get_mut(src_i) {
                // New UIDs are above every existing one, so this drops only the originals,
                // also when moving into the same folder.
                let moved: Vec<u32> = mapping.iter().map(|(s, _)| *s).collect();
                let gone: HashSet<u32> = moved.iter().copied().collect();
                log_flags(
                    &mut src.gone_flags,
                    src.messages.iter().filter(|m| gone.contains(&m.uid)),
                );
                src.messages.retain(|m| !gone.contains(&m.uid));
                if !moved.is_empty() {
                    let at = src.bump_modseq();
                    log_vanished(src, &moved, at);
                }
            }
            p.changed();
            Ok(CopyResult {
                uid_validity,
                mapping,
            })
        })
    }
}

impl MailStore for MemoryStore {
    fn delimiter(&self) -> char {
        self.delimiter
    }

    fn folders<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, StoreResult<Vec<FolderInfo>>> {
        let r = self.with(principal, |p, _| {
            p.mailbox
                .folders
                .iter()
                .map(|f| FolderInfo {
                    name: f.name.clone(),
                    attributes: f.attributes.clone(),
                    special_use: f.special_use.clone(),
                    subscribed: f.subscribed,
                })
                .collect()
        });
        Box::pin(async move { Ok(r) })
    }

    fn status<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<FolderStatus>> {
        let r = self.with(principal, |p, _| {
            let f = p
                .mailbox
                .folders
                .iter()
                .find(|f| same_folder(&f.name, folder))
                .ok_or(StoreError::NoSuchFolder)?;
            if !selectable(f) {
                return Err(StoreError::NotSelectable);
            }
            Ok(status_of(f))
        });
        Box::pin(async move { r })
    }

    fn open<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        claim_recent: bool,
    ) -> BoxFuture<'a, StoreResult<FolderSnapshot>> {
        let r = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            if !selectable(f) {
                return Err(StoreError::NotSelectable);
            }
            let status = status_of(f);
            let messages = f.messages.iter().map(meta).collect();
            let recent = f
                .messages
                .iter()
                .filter(|m| m.recent)
                .map(|m| m.uid)
                .collect();
            if claim_recent {
                for m in &mut f.messages {
                    m.recent = false;
                }
            }
            Ok(FolderSnapshot {
                status,
                messages,
                recent,
            })
        });
        Box::pin(async move { r })
    }

    fn messages<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<Vec<MessageMeta>>> {
        let r = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            Ok(f.messages.iter().map(meta).collect())
        });
        Box::pin(async move { r })
    }

    fn read<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uid: u32,
        range: Range<u64>,
    ) -> BoxFuture<'a, StoreResult<Bytes>> {
        let r = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            // Messages are in the order of their UIDs.
            let m = f
                .messages
                .binary_search_by_key(&uid, |m| m.uid)
                .ok()
                .and_then(|i| f.messages.get(i))
                .ok_or(StoreError::NoSuchMessage)?;
            let len = m.raw.len();
            let start = usize::try_from(range.start).unwrap_or(usize::MAX).min(len);
            let end = usize::try_from(range.end)
                .unwrap_or(usize::MAX)
                .min(len)
                .max(start);
            Ok(m.raw.slice(start..end))
        });
        Box::pin(async move { r })
    }

    fn search<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        key: &'a SearchKey,
        limits: SearchLimits,
    ) -> BoxFuture<'a, StoreResult<SearchOutcome>> {
        // Copy the (cheap) message list out, then evaluate without holding the lock.
        let snapshot = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            Ok::<_, StoreError>(
                f.messages
                    .iter()
                    .map(|m| (meta(m), m.raw.clone()))
                    .collect::<Vec<_>>(),
            )
        });
        let key = key.clone().ordered();
        Box::pin(async move {
            let snapshot = snapshot?;
            // Set when nobody waits for the answer any more: the search then ends.
            let given_up = SetOnDrop(Arc::new(AtomicBool::new(false)));
            let gone = Arc::clone(&given_up.0);
            let evaluate_all = move || {
                let mut meter = Meter::new(&limits);
                let mut out = SearchOutcome::default();
                for (m, raw) in &snapshot {
                    if gone.load(Ordering::Relaxed) {
                        break;
                    }
                    if evaluate(&key, m, raw, &mut meter, &limits, true) {
                        out.uids.push(m.uid);
                    }
                    if meter.stopped {
                        break;
                    }
                }
                out.budget_exhausted = meter.stopped
                    || meter.scanned_out() && limits.scan_bytes > 0 && key.has_text_keys();
                out
            };
            // The evaluation may take as long as the budgets allow: it runs where it keeps
            // no other session waiting.
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => runtime
                    .spawn_blocking(evaluate_all)
                    .await
                    .map_err(|e| StoreError::Backend(e.to_string())),
                Err(_) => Ok(evaluate_all()),
            }
        })
    }

    fn set_flags<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uids: &'a [u32],
        op: FlagOp,
        flags: &'a [String],
        allow_new_keywords: bool,
    ) -> BoxFuture<'a, StoreResult<FlagUpdates>> {
        let (per_keyword, in_folder_order) =
            (self.modseq_per_keyword, self.keywords_in_folder_order);
        let r = self.with(principal, |p, limits| {
            let f = find_mut(&mut p.mailbox, folder)?;
            let (mut admitted, new) = admit_flags(&f.keywords, flags, allow_new_keywords, limits);
            admitted.truncate(limits.flags_per_message);
            let mut keywords = f.keywords.clone();
            keywords.extend(new.iter().cloned());
            let places = keyword_places(&keywords);
            let removed: HashSet<String> = flags
                .iter()
                .map(|x| canonical_flag(x).to_ascii_lowercase())
                .collect();
            let applied = |old: &[String]| -> Vec<String> {
                let mut next = match op {
                    FlagOp::Replace => admitted.clone(),
                    FlagOp::Add => {
                        let had: HashSet<&String> = old.iter().collect();
                        let room = limits.flags_per_message.saturating_sub(old.len());
                        let added = admitted.iter().filter(|a| !had.contains(a)).take(room);
                        old.iter().chain(added).cloned().collect()
                    }
                    FlagOp::Remove => old
                        .iter()
                        .filter(|x| !removed.contains(&x.to_ascii_lowercase()))
                        .cloned()
                        .collect(),
                };
                next.truncate(limits.flags_per_message);
                if in_folder_order {
                    order_keywords(&mut next, &places);
                }
                next
            };
            let mut targets = uids.to_vec();
            targets.sort_unstable();
            targets.dedup();
            // What the change does is worked out whole, and fits the budget, before
            // anything is changed.
            let mut plan: Vec<(usize, Flags, bool)> = Vec::new();
            let mut system_changed = false;
            // What a replacement takes away, for the count of changes.
            let mut dropped: BTreeSet<String> = Default::default();
            let (mut grows, mut freed) = (flags_cost(&new), 0u64);
            // Messages with one list of flags are worked out once, and stay with one.
            let mut last: Option<(Flags, Flags, bool)> = None;
            for uid in targets {
                let Ok(i) = f.messages.binary_search_by_key(&uid, |m| m.uid) else {
                    continue;
                };
                let Some(m) = f.messages.get(i) else {
                    continue;
                };
                let (next, changed) = match &last {
                    Some((from, to, changed)) if from.shares(&m.flags) => (to.clone(), *changed),
                    _ => {
                        let next = applied(&m.flags);
                        let before: HashSet<&String> = m.flags.iter().collect();
                        let after: HashSet<&String> = next.iter().collect();
                        // The same flags in another order are not a change
                        // (RFC 7162 §3.1.11).
                        let changed = m.flags.len() != next.len()
                            || !before.iter().all(|x| after.contains(x));
                        if changed {
                            system_changed |= system_flags(&m.flags) != system_flags(&next);
                            if op == FlagOp::Replace {
                                dropped.extend(
                                    keywords_of(&m.flags)
                                        .filter(|k| !after.contains(k))
                                        .cloned(),
                                );
                            }
                        }
                        let next = if *m.flags == *next {
                            m.flags.clone()
                        } else {
                            Flags::from(next)
                        };
                        last = Some((m.flags.clone(), next.clone(), changed));
                        (next, changed)
                    }
                };
                if !next.shares(&m.flags) {
                    grows += flags_cost(&next);
                    freed += flags_cost(&m.flags);
                    // Stop working out a change which cannot fit.
                    if p.held.saturating_add(grows).saturating_sub(freed)
                        > limits.overlay_bytes_per_principal
                        && grows > freed
                    {
                        return Err(StoreError::OverQuota);
                    }
                }
                plan.push((i, next, changed));
            }
            hold(&mut p.held, grows, freed, limits)?;
            f.keywords = keywords;
            let mut out = Vec::with_capacity(plan.len());
            let mut changed = Vec::new();
            for (i, next, moved) in plan {
                let Some(m) = f.messages.get_mut(i) else {
                    continue;
                };
                m.flags = next;
                if moved {
                    changed.push(i);
                }
                out.push((m.uid, m.flags.clone()));
            }
            if !changed.is_empty() {
                let steps = if per_keyword {
                    let named = match op {
                        FlagOp::Remove => flags.iter().filter(|f| !f.starts_with('\\')).count(),
                        FlagOp::Add | FlagOp::Replace => keywords_of(&admitted).count(),
                    };
                    usize::from(system_changed)
                        .saturating_add(named)
                        .saturating_add(dropped.len())
                        .max(1)
                } else {
                    1
                };
                let steps = u64::try_from(steps).unwrap_or(u64::MAX);
                let next = f.highest_modseq.saturating_add(steps);
                for i in changed {
                    if let Some(m) = f.messages.get_mut(i) {
                        m.modseq = next;
                    }
                }
                f.highest_modseq = next;
                p.changed();
            }
            Ok(out)
        });
        Box::pin(async move { r })
    }

    fn expunge<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        only: Option<&'a [u32]>,
    ) -> BoxFuture<'a, StoreResult<Vec<u32>>> {
        let only: Option<HashSet<u32>> = only.map(|o| o.iter().copied().collect());
        let r = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            let mut gone = Vec::new();
            let mut freed = 0;
            let doomed = |m: &Msg| {
                m.flags.iter().any(|x| x == "\\Deleted")
                    && only.as_ref().is_none_or(|o| o.contains(&m.uid))
            };
            log_flags(&mut f.gone_flags, f.messages.iter().filter(|m| doomed(m)));
            f.messages.retain(|m| {
                let del = doomed(m);
                if del {
                    gone.push(m.uid);
                    freed += message_cost(m);
                }
                !del
            });
            p.held = p.held.saturating_sub(freed);
            gone.sort_unstable();
            if !gone.is_empty() {
                let at = f.bump_modseq();
                log_vanished(f, &gone, at);
                p.changed();
            }
            Ok(gone)
        });
        Box::pin(async move { r })
    }

    fn copy<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        uids: &'a [u32],
        to: &'a str,
    ) -> BoxFuture<'a, StoreResult<CopyResult>> {
        let r = self.copy_impl(principal, from, uids, to, false);
        Box::pin(async move { r })
    }

    fn move_messages<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        uids: &'a [u32],
        to: &'a str,
    ) -> BoxFuture<'a, StoreResult<CopyResult>> {
        let r = self.copy_impl(principal, from, uids, to, true);
        Box::pin(async move { r })
    }

    fn append_budget<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, u64> {
        let r = self.with(principal, |p, limits| {
            limits.append_bytes_per_principal.saturating_sub(p.appended)
        });
        Box::pin(async move { r })
    }

    fn append_all<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        messages: Vec<AppendMessage>,
    ) -> BoxFuture<'a, StoreResult<Vec<AppendResult>>> {
        let ends = self.line_ends();
        let counting = (self.modseq_per_keyword, self.keywords_in_folder_order);
        let r = self.with(principal, |p, limits| {
            let total = messages
                .iter()
                .fold(0u64, |a, m| a.saturating_add(m.message.len() as u64));
            if p.appended.saturating_add(total) > limits.append_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            let f = find_mut(&mut p.mailbox, folder)?;
            if !selectable(f) {
                return Err(StoreError::NotSelectable);
            }
            // Everything that could refuse a later message is checked before the first.
            if f.messages.len().saturating_add(messages.len()) > limits.messages_per_folder {
                return Err(StoreError::LimitReached("messages per folder".into()));
            }
            let count = u32::try_from(messages.len()).unwrap_or(u32::MAX);
            if f.uid_next.checked_add(count).is_none() {
                return Err(StoreError::LimitReached("UID space exhausted".into()));
            }
            let most: u64 = messages.iter().map(|m| most_cost(&m.flags)).sum();
            if p.held.saturating_add(most) > limits.overlay_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            let mut done = Vec::with_capacity(messages.len());
            for m in messages {
                let (result, cost) = push_message(
                    f,
                    &m.flags,
                    m.internal_date,
                    kept_form(m.message, ends),
                    limits,
                    counting,
                )?;
                p.held = p.held.saturating_add(cost);
                done.push(result);
            }
            p.appended = p.appended.saturating_add(total);
            if !done.is_empty() {
                p.changed();
            }
            Ok(done)
        });
        Box::pin(async move { r })
    }

    fn append<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        flags: &'a [String],
        internal_date: MailDate,
        message: Bytes,
    ) -> BoxFuture<'a, StoreResult<AppendResult>> {
        let ends = self.line_ends();
        let counting = (self.modseq_per_keyword, self.keywords_in_folder_order);
        let r = self.with(principal, |p, limits| {
            let size = message.len() as u64;
            if p.appended.saturating_add(size) > limits.append_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            let f = find_mut(&mut p.mailbox, folder)?;
            if !selectable(f) {
                return Err(StoreError::NotSelectable);
            }
            if f.messages.len() >= limits.messages_per_folder {
                return Err(StoreError::LimitReached("messages per folder".into()));
            }
            if p.held.saturating_add(most_cost(flags)) > limits.overlay_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            let kept = kept_form(message, ends);
            let (done, cost) = push_message(f, flags, internal_date, kept, limits, counting)?;
            p.held = p.held.saturating_add(cost);
            p.appended = p.appended.saturating_add(size);
            p.changed();
            Ok(done)
        });
        Box::pin(async move { r })
    }

    fn create<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let d = self.delimiter;
        let subscribed = self.new_folders_subscribed;
        let implied = self.parents_implied;
        let by_special = self.special_use_by_name;
        let name = name.strip_suffix(d).unwrap_or(name);
        let valid = self.valid_name(name);
        let r = self.with(principal, |p, limits| {
            if !valid {
                return Err(StoreError::InvalidName);
            }
            if find(&p.mailbox, name).is_some() {
                return Err(StoreError::AlreadyExists);
            }
            // Missing parents are created too, unless the name only implies them.
            let mut to_create: Vec<String> = Vec::new();
            let mut prefix = String::new();
            for (i, level) in name.split(d).enumerate() {
                if i > 0 {
                    prefix.push(d);
                }
                prefix.push_str(level);
                if !implied && find(&p.mailbox, &prefix).is_none() {
                    to_create.push(prefix.clone());
                }
            }
            if implied {
                to_create.push(name.to_owned());
            }
            if p.mailbox.folders.len().saturating_add(to_create.len())
                > limits.folders_per_principal
            {
                return Err(StoreError::LimitReached("folders".into()));
            }
            for n in to_create {
                let uv = uid_validity_for_new(&p.mailbox, now);
                let mut folder = FolderState::empty(&n, uv);
                if by_special {
                    folder.special_use = special_of(&p.mailbox, &n);
                }
                let kept = p.names.absent.iter().position(|(a, _)| *a == n);
                folder.subscribed = subscribed || kept.is_some();
                if let Some(i) = kept {
                    p.names.absent.remove(i);
                }
                p.names.emptied.retain(|e| *e != n);
                // A new mailbox takes the list of its parent (RFC 4314 §4).
                folder.acl = n
                    .rsplit_once(d)
                    .and_then(|(parent, _)| find(&p.mailbox, parent))
                    .and_then(|i| p.mailbox.folders.get(i))
                    .and_then(|f| f.acl.clone());
                p.mailbox.folders.push(folder);
            }
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn delete<'a>(&'a self, principal: &'a str, name: &'a str) -> BoxFuture<'a, StoreResult<()>> {
        let d = self.delimiter;
        let by_name = self.subscriptions_by_name;
        let r = self.with(principal, |p, limits| {
            if name.eq_ignore_ascii_case("INBOX") {
                return Err(StoreError::InboxRefused);
            }
            let i = find(&p.mailbox, name).ok_or(StoreError::NoSuchFolder)?;
            let full = p
                .mailbox
                .folders
                .get(i)
                .map(|f| f.name.clone())
                .unwrap_or_default();
            let child_prefix = format!("{full}{d}");
            if p.mailbox
                .folders
                .iter()
                .any(|f| f.name.starts_with(&child_prefix))
            {
                return Err(StoreError::HasChildren);
            }
            let gone = p.mailbox.folders.remove(i);
            p.held = p.held.saturating_sub(folder_cost(&gone));
            forget(p, &gone, by_name, limits);
            prune_emptied(p, d);
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn delete_keeping_children<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let by_name = self.subscriptions_by_name;
        let d = self.delimiter;
        let r = self.with(principal, |p, limits| {
            if name.eq_ignore_ascii_case("INBOX") {
                return Err(StoreError::InboxRefused);
            }
            let i = find(&p.mailbox, name).ok_or(StoreError::NoSuchFolder)?;
            let gone = p.mailbox.folders.remove(i);
            p.held = p.held.saturating_sub(folder_cost(&gone));
            forget(p, &gone, by_name, limits);
            if !p.names.emptied.contains(&gone.name) {
                p.names.emptied.push(gone.name);
            }
            prune_emptied(p, d);
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn subscription_order<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Vec<String>> {
        let r = self.with(principal, |p, _| p.mailbox.subscription_order.clone());
        Box::pin(async move { r })
    }

    fn login_penalties(&self) -> Option<&LoginPenalties> {
        Some(&self.penalties)
    }

    fn rename<'a>(
        &'a self,
        principal: &'a str,
        from: &'a str,
        to: &'a str,
        _now: SystemTime,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let d = self.delimiter;
        let to = to.strip_suffix(d).unwrap_or(to);
        let valid = self.valid_name(to);
        let implied = self.parents_implied;
        let by_name = self.subscriptions_by_name;
        let by_special = self.special_use_by_name;
        let r = self.with(principal, |p, limits| {
            if from.eq_ignore_ascii_case("INBOX") || to.eq_ignore_ascii_case("INBOX") {
                return Err(StoreError::InboxRefused);
            }
            if !valid {
                return Err(StoreError::InvalidName);
            }
            // A parent which is only implied is renamed by renaming what implies it.
            let old = match find(&p.mailbox, from).and_then(|i| p.mailbox.folders.get(i)) {
                Some(f) => f.name.clone(),
                None => {
                    let prefix = format!("{from}{d}");
                    if !implied
                        || !p
                            .mailbox
                            .folders
                            .iter()
                            .any(|f| f.name.starts_with(&prefix))
                    {
                        return Err(StoreError::NoSuchFolder);
                    }
                    from.to_owned()
                }
            };
            if find(&p.mailbox, to).is_some() {
                return Err(StoreError::AlreadyExists);
            }
            if to.starts_with(&format!("{old}{d}")) {
                return Err(StoreError::InvalidName);
            }
            let child_prefix = format!("{old}{d}");
            let renamed = |n: &str| {
                if n == old {
                    Some(to.to_owned())
                } else {
                    n.strip_prefix(&child_prefix)
                        .map(|rest| format!("{to}{d}{rest}"))
                }
            };
            // No two mailboxes may end up with one name.
            let staying: std::collections::HashSet<&str> = p
                .mailbox
                .folders
                .iter()
                .filter(|f| renamed(&f.name).is_none())
                .map(|f| f.name.as_str())
                .collect();
            if p.mailbox
                .folders
                .iter()
                .filter_map(|f| renamed(&f.name))
                .any(|n| staying.contains(n.as_str()))
            {
                return Err(StoreError::AlreadyExists);
            }
            let mut left: Vec<(String, Option<String>)> = Vec::new();
            let special_names = p.mailbox.special_names.clone();
            for f in &mut p.mailbox.folders {
                let Some(n) = renamed(&f.name) else { continue };
                if by_name {
                    if f.subscribed {
                        left.push((f.name.clone(), f.special_use.clone()));
                    }
                    let kept = p.names.absent.iter().position(|(a, _)| *a == n);
                    f.subscribed = kept.is_some();
                    if let Some(i) = kept {
                        p.names.absent.remove(i);
                    }
                }
                if by_special {
                    f.special_use = special_names
                        .iter()
                        .find(|(name, _)| *name == n)
                        .map(|(_, s)| s.clone());
                }
                f.name = n;
            }
            if by_name {
                for (name, special) in left {
                    keep_name(p, name, special, limits);
                }
            } else {
                for n in &mut p.mailbox.subscription_order {
                    if let Some(new) = renamed(n) {
                        *n = new;
                    }
                }
            }
            for n in &mut p.names.emptied {
                if let Some(new) = renamed(n) {
                    *n = new;
                }
            }
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn subscribe<'a>(
        &'a self,
        principal: &'a str,
        name: &'a str,
        subscribed: bool,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let r = self.with(principal, |p, _| {
            let ordered = !p.mailbox.subscription_order.is_empty();
            // The subscription of a name without a mailbox can only be given up.
            if !subscribed && let Some(i) = p.names.absent.iter().position(|(a, _)| a == name) {
                let (gone, _) = p.names.absent.remove(i);
                p.mailbox.subscription_order.retain(|n| *n != gone);
                p.changed();
                return Ok(());
            }
            let f = find_mut(&mut p.mailbox, name)?;
            if f.subscribed != subscribed {
                f.subscribed = subscribed;
                let full = f.name.clone();
                if ordered {
                    p.mailbox.subscription_order.retain(|n| *n != full);
                    if subscribed {
                        p.mailbox.subscription_order.push(full);
                    }
                }
                p.changed();
            }
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn expunged_state<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        uid: u32,
    ) -> BoxFuture<'a, Option<(Flags, u64)>> {
        let r: StoreResult<_> = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            Ok(f.gone_flags
                .iter()
                .rev()
                .find(|(u, _, _)| *u == uid)
                .map(|(_, flags, modseq)| (flags.clone(), *modseq)))
        });
        Box::pin(async move { r.ok().flatten() })
    }

    fn expunged_since<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        since: u64,
    ) -> BoxFuture<'a, StoreResult<Option<Vec<u32>>>> {
        let r = self.with(principal, |p, _| {
            let f = find_mut(&mut p.mailbox, folder)?;
            if since < f.vanished_floor {
                return Ok(None);
            }
            let mut v: Vec<u32> = f
                .vanished
                .iter()
                .filter(|(_, m)| *m > since)
                .map(|(u, _)| *u)
                .collect();
            v.sort_unstable();
            v.dedup();
            Ok(Some(v))
        });
        Box::pin(async move { r })
    }

    fn acl<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<Acl>>> {
        let r = self.with(principal, |p, _| {
            let i = find(&p.mailbox, folder).ok_or(StoreError::NoSuchFolder)?;
            Ok(p.mailbox.folders.get(i).and_then(|f| f.acl.clone()))
        });
        Box::pin(async move { r })
    }

    fn set_acl<'a>(
        &'a self,
        principal: &'a str,
        folder: &'a str,
        acl: Acl,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let r = self.with(principal, |p, limits| {
            let size = |a: &Acl| -> u64 { a.iter().map(|(i, r)| (i.len() + r.len()) as u64).sum() };
            let f = find_mut(&mut p.mailbox, folder)?;
            // What the list grows by counts against the principal's append budget.
            let grows = size(&acl).saturating_sub(f.acl.as_ref().map_or(0, size));
            let spent = p.appended.saturating_add(grows);
            if spent > limits.append_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            p.appended = spent;
            f.acl = Some(acl);
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn metadata<'a>(
        &'a self,
        principal: &'a str,
        folder: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Annotations>> {
        let r = self.with(principal, |p, _| match folder {
            None => Ok(p.mailbox.metadata.clone()),
            Some(name) => {
                let i = find(&p.mailbox, name).ok_or(StoreError::NoSuchFolder)?;
                Ok(p.mailbox
                    .folders
                    .get(i)
                    .map(|f| f.metadata.clone())
                    .unwrap_or_default())
            }
        });
        Box::pin(async move { r })
    }

    fn set_metadata<'a>(
        &'a self,
        principal: &'a str,
        folder: Option<&'a str>,
        changes: Vec<(String, Option<Bytes>)>,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let r = self.with(principal, |p, limits| {
            let held = match folder {
                None => &mut p.mailbox.metadata,
                Some(name) => &mut find_mut(&mut p.mailbox, name)?.metadata,
            };
            let size = |a: &Annotations| -> u64 {
                a.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
            };
            let mut next = held.clone();
            for (name, value) in changes {
                match value {
                    Some(v) => {
                        next.insert(name, v);
                    }
                    None => {
                        next.remove(&name);
                    }
                }
            }
            // What the annotations grow by counts against the principal's append budget.
            let spent = p
                .appended
                .saturating_add(size(&next).saturating_sub(size(held)));
            if spent > limits.append_bytes_per_principal {
                return Err(StoreError::OverQuota);
            }
            *held = next;
            p.appended = spent;
            p.changed();
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn storage_quota<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Option<(u64, u64)>> {
        let r = self.with(principal, |p, _| {
            let limit = p.mailbox.quota_bytes?;
            let used = p
                .mailbox
                .folders
                .iter()
                .flat_map(|f| &f.messages)
                .fold(0u64, |a, m| a.saturating_add(m.raw.len() as u64));
            Some((used, limit))
        });
        Box::pin(async move { r })
    }

    fn changes(&self, principal: &str) -> Option<watch::Receiver<u64>> {
        let mut g = self.lock();
        g.watchers.retain(|_, w| w.receiver_count() > 0);
        Some(
            g.watchers
                .entry(principal.to_owned())
                .or_insert_with(|| watch::channel(0).0)
                .subscribe(),
        )
    }

    fn absent_subscriptions<'a>(
        &'a self,
        principal: &'a str,
    ) -> BoxFuture<'a, Vec<(String, Option<String>)>> {
        let r = self.with(principal, |p, _| p.names.absent.clone());
        Box::pin(async move { r })
    }

    fn emptied_parents<'a>(&'a self, principal: &'a str) -> BoxFuture<'a, Vec<String>> {
        let r = self.with(principal, |p, _| p.names.emptied.clone());
        Box::pin(async move { r })
    }

    fn lock_maildrop<'a>(&'a self, principal: &'a str, holder: u64) -> BoxFuture<'a, bool> {
        let r = {
            let mut g = self.lock();
            match g.locks.get(principal) {
                Some(h) if *h != holder => false,
                Some(_) => true,
                None => {
                    // Bounded like the views: a store never holds more locks than principals.
                    if g.locks.len() >= self.limits.max_principals.max(1) {
                        false
                    } else {
                        g.locks.insert(principal.to_owned(), holder);
                        true
                    }
                }
            }
        };
        Box::pin(async move { r })
    }

    fn unlock_maildrop<'a>(&'a self, principal: &'a str, holder: u64) -> BoxFuture<'a, ()> {
        {
            let mut g = self.lock();
            if g.locks.get(principal) == Some(&holder) {
                g.locks.remove(principal);
            }
        }
        Box::pin(async {})
    }
}
