//! The mailboxes of a world in a decoy's mail store (IMAP, POP3, SMTP local delivery).
//!
//! The accounts are the persona's: a mailbox is given to the account whose name is the
//! owner's (or administration) account, or whose address is the mailbox's. Folder names and
//! special uses are the product's, so the descriptor gives them ([`WorldMail`]). Messages are
//! rendered as RFC 5322 text from the world's message graph; an attachment that is a copy of
//! a file of a tree has the same bytes as that file.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_proto_mailbox::{FolderSeed, MailboxSeed, MessageSeed};
use rsh_world::model::{
    Attachment, FolderKind, MailMessage, MailParty, Mailbox, MailboxId, Person,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::content::{Filler, generate, kind_of_extension, seed_of};
use super::files::DEFAULT_MAX_FILE_BYTES;
use super::logs::format_time;
use super::{Collection, DecoyWorld};

/// Default most message bytes a decoy's mail store takes from the world (they are held in
/// memory).
pub const DEFAULT_MAX_MAIL_BYTES: u64 = 128 << 20;
/// Longest one header value is made.
const MAX_HEADER: usize = 2048;

/// What a mail store takes from the world.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldMail {
    /// Roots: `mailboxes`.
    pub roots: Vec<String>,
    /// Folder names.
    pub folders: MailFolders,
    /// SPECIAL-USE attribute by folder kind (`sent`, `drafts`, `deleted`, `archive`).
    #[serde(default)]
    pub special_use: BTreeMap<String, String>,
    /// UIDVALIDITY of the folders (each folder adds its position).
    pub uid_validity: u32,
    /// Storage limit reported by IMAP QUOTA.
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    /// Header lines prepended to every message (`{from_address}`, `{message_id}`,
    /// `{date}`).
    #[serde(default)]
    pub headers: Vec<String>,
    /// Seconds between a message's sending and its arrival (the internal date).
    #[serde(default)]
    pub delivery_delay_secs: i64,
    /// Most bytes of messages held.
    #[serde(default)]
    pub max_total_bytes: Option<u64>,
}

/// Names of the folders of each kind.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailFolders {
    /// The inbox.
    pub inbox: String,
    /// Sent mail.
    pub sent: String,
    /// Drafts.
    pub drafts: String,
    /// Deleted mail.
    pub deleted: String,
    /// Archive.
    pub archive: String,
}

/// What a world gives a mail store.
#[derive(Debug, Default)]
pub struct MailContent {
    /// Store principal → mailbox.
    pub accounts: BTreeMap<String, MailboxSeed>,
    /// Address → principal, of every mailbox a persona account reads.
    pub addresses: BTreeMap<String, String>,
    /// Local parts of every selected mailbox.
    pub local_parts: BTreeSet<String>,
    /// Domains of every selected mailbox.
    pub domains: BTreeSet<String>,
    /// Honeytokens the messages hold.
    pub tokens: MailTokens,
}

/// Honeytoken values in the world's messages: (principal, folder in lower case) → UID →
/// (token id, kind).
pub type MailTokens = BTreeMap<(String, String), BTreeMap<u32, Vec<(String, &'static str)>>>;

/// Whom the world's mailboxes make local.
#[derive(Debug, Default)]
pub struct Recipients {
    /// Address → principal, of every mailbox a persona account reads.
    pub addresses: BTreeMap<String, String>,
    /// Local parts of every selected mailbox.
    pub local_parts: BTreeSet<String>,
    /// Domains of every selected mailbox.
    pub domains: BTreeSet<String>,
}

/// The accounts of the persona that read mail, as the store names them.
fn principals(view: &DecoyWorld) -> Vec<(String, String, Option<String>)> {
    view.persona()
        .accounts
        .iter()
        .filter(|a| {
            !a.disabled
                && a.services
                    .iter()
                    .any(|s| s == "*" || ["imap", "pop3", "smtp"].contains(&s.as_str()))
        })
        .map(|a| {
            let principal = match &a.domain {
                Some(d) => format!("{d}\\{}", a.username),
                None => a.username.clone(),
            };
            (principal, a.username.clone(), a.email.clone())
        })
        .collect()
}

/// The mailboxes `spec` takes.
pub fn selected<'w>(view: &'w DecoyWorld, spec: &WorldMail) -> Result<Vec<&'w Mailbox>, String> {
    Ok(view
        .select(&spec.roots, &[Collection::Mailboxes])?
        .mailboxes)
}

fn address_of<'a>(view: &'a DecoyWorld, party: &'a MailParty) -> (Option<String>, String) {
    match party {
        MailParty::Person(id) => match view.world().people.iter().find(|p| &p.id == id) {
            Some(p) => (Some(p.display_name.clone()), p.email.clone()),
            None => (None, "unknown@invalid".into()),
        },
        MailParty::External { name, address } => (
            Some(name.clone()).filter(|n| !n.is_empty()),
            address.clone(),
        ),
    }
}

fn clean(text: &str) -> String {
    let mut s: String = text.chars().filter(|c| !c.is_control()).collect();
    if s.len() > MAX_HEADER {
        let mut end = MAX_HEADER;
        while !s.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        s.truncate(end);
    }
    s
}

/// A header value, RFC 2047 encoded when it is not ASCII.
fn encode_words(text: &str) -> String {
    let text = clean(text);
    if text.is_ascii() {
        return text;
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        if chunk.len().saturating_add(c.len_utf8()) > 42 && !chunk.is_empty() {
            words.push(format!("=?utf-8?B?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?utf-8?B?{}?=", STANDARD.encode(&chunk)));
    }
    words.join("\r\n ")
}

/// The headers of an attached file. A name that is not ASCII is written as mail programs
/// write it: an RFC 2047 encoded word in `name`, and RFC 2231 in `filename`.
fn attachment_headers(mime: &str, name: &str) -> String {
    let (named, filed) = if name.is_ascii() {
        (format!(" name=\"{name}\""), format!(" filename=\"{name}\""))
    } else {
        (
            // On a line of its own: an encoded name is long.
            format!("\r\n name=\"{}\"", encode_words(name)),
            extended_parameter("filename", name),
        )
    };
    format!(
        "Content-Type: {mime};{named}\r\nContent-Disposition: attachment;{filed}\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n"
    )
}

/// Most characters of one section of an RFC 2231 parameter value.
const PARAMETER_SECTION: usize = 60;

/// ` key*=utf-8''value` with its value percent-encoded, cut into numbered sections when it
/// is long (RFC 2231). Starts with the space or the fold that sets it off.
fn extended_parameter(key: &str, value: &str) -> String {
    let mut sections = vec![String::from("utf-8''")];
    for c in value.chars() {
        let mut bytes = [0u8; 4];
        let encoded: String = c
            .encode_utf8(&mut bytes)
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._!#$&+^`{|}~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        // A character is not cut in two.
        match sections.last_mut() {
            Some(last) if last.len().saturating_add(encoded.len()) <= PARAMETER_SECTION => {
                last.push_str(&encoded)
            }
            _ => sections.push(encoded),
        }
    }
    if let [whole] = sections.as_slice() {
        return format!(" {key}*={whole}");
    }
    sections
        .iter()
        .enumerate()
        .map(|(i, section)| format!("\r\n {key}*{i}*={section}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn mailbox_header(view: &DecoyWorld, party: &MailParty) -> String {
    let (name, address) = address_of(view, party);
    let address = clean(&address);
    match name {
        Some(n) if n.is_ascii() => {
            let n = clean(&n);
            if n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '\''))
            {
                format!("{n} <{address}>")
            } else {
                format!(
                    "\"{}\" <{address}>",
                    n.replace('\\', "\\\\").replace('"', "\\\"")
                )
            }
        }
        Some(n) => format!("{} <{address}>", encode_words(&n)),
        None => address,
    }
}

fn list_header(view: &DecoyWorld, parties: &[MailParty]) -> String {
    parties
        .iter()
        .map(|p| mailbox_header(view, p))
        .collect::<Vec<_>>()
        .join(",\r\n ")
}

/// The bytes of attachment `a`: the file it is a copy of, else filler.
fn attachment_bytes(
    view: &DecoyWorld,
    message: &MailMessage,
    a: &Attachment,
) -> Result<Vec<u8>, String> {
    let world = view.world();
    let seed = world.meta.seed.to_le_bytes();
    let ext = a
        .name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let (kind, magic) = kind_of_extension(&ext);
    if let Some(doc) = &a.document
        && let Some(tree) = world.content.file_trees.iter().find(|t| t.id == doc.tree)
        && let Some(file) = tree.entries.iter().find(|e| e.path == doc.path)
    {
        if let Some(text) = &file.text {
            view.check_filled(
                text,
                format_args!("attachment `{}` of message {}", a.name, message.id),
            )?;
            return Ok(text.clone().into_bytes());
        }
        let size = file.size.min(DEFAULT_MAX_FILE_BYTES);
        // As `files::add_trees` makes the file in a filesystem.
        return Ok(generate(&Filler {
            seed: seed_of(&[
                world.meta.id.as_bytes(),
                &seed,
                tree.id.as_str().as_bytes(),
                file.path.as_bytes(),
                &size.to_le_bytes(),
                magic,
            ]),
            size,
            kind,
            magic: std::sync::Arc::from(magic),
        }));
    }
    let size = a.size.min(DEFAULT_MAX_FILE_BYTES);
    Ok(generate(&Filler {
        seed: seed_of(&[
            world.meta.id.as_bytes(),
            &seed,
            b"attachment",
            message.id.as_str().as_bytes(),
            a.name.as_bytes(),
            &size.to_le_bytes(),
        ]),
        size,
        kind,
        magic: std::sync::Arc::from(magic),
    }))
}

fn base64_lines(data: &[u8], out: &mut String) {
    let encoded = STANDARD.encode(data);
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let at = rest.len().min(76);
        let (line, tail) = rest.split_at(at);
        out.push_str(line);
        out.push_str("\r\n");
        rest = tail;
    }
}

fn crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// A world's message identifier without its angle brackets: a world may write them, and a
/// header holds one pair.
fn message_id_of(m: &MailMessage) -> String {
    let id = clean(&m.message_id);
    let id = id.trim();
    let id = id.strip_prefix('<').unwrap_or(id);
    let id = id.strip_suffix('>').unwrap_or(id);
    format!("<{id}>")
}

/// The message as it is stored.
fn render(view: &DecoyWorld, spec: &WorldMail, m: &MailMessage) -> Result<String, String> {
    view.check_filled(&m.body, format_args!("message {}", m.id))?;
    view.check_filled(&m.subject, format_args!("subject of message {}", m.id))?;
    let zone = &view.world().organisation.calendar.zone;
    let sent = m.sent.unix_seconds();
    let date = format_time(
        "%a, %d %b %Y %H:%M:%S %z",
        sent,
        zone.offset_minutes_at(sent),
    );
    let message_id = message_id_of(m);
    let (_, from_address) = address_of(view, &m.from);
    let mut out = String::new();
    for template in &spec.headers {
        let line = template
            .replace("{from_address}", &clean(&from_address))
            .replace("{message_id}", &message_id)
            .replace("{date}", &date);
        out.push_str(&clean(&line));
        out.push_str("\r\n");
    }
    let mut header = |name: &str, value: &str| {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    };
    header("Date", &date);
    header("From", &mailbox_header(view, &m.from));
    if !m.to.is_empty() {
        header("To", &list_header(view, &m.to));
    }
    if !m.cc.is_empty() {
        header("Cc", &list_header(view, &m.cc));
    }
    header("Subject", &encode_words(&m.subject));
    header("Message-ID", &message_id);
    if let Some(parent) = m
        .in_reply_to
        .as_ref()
        .and_then(|id| view.world().content.messages.iter().find(|p| &p.id == id))
    {
        let parent_id = message_id_of(parent);
        header("In-Reply-To", &parent_id);
        header("References", &parent_id);
    }
    header("MIME-Version", "1.0");
    let body = crlf(&m.body);
    let encoding = if body.is_ascii() { "7bit" } else { "8bit" };
    if m.attachments.is_empty() {
        header("Content-Type", "text/plain; charset=utf-8");
        header("Content-Transfer-Encoding", encoding);
        out.push_str("\r\n");
        out.push_str(&body);
        if !body.ends_with("\r\n") {
            out.push_str("\r\n");
        }
        return Ok(out);
    }
    let boundary = {
        let d = Sha256::digest(m.message_id.as_bytes());
        format!("=_{}", hex::encode(d.get(..16).unwrap_or_default()))
    };
    header(
        "Content-Type",
        &format!("multipart/mixed;\r\n boundary=\"{boundary}\""),
    );
    out.push_str("\r\n");
    out.push_str(&format!(
        "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: \
         {encoding}\r\n\r\n{body}"
    ));
    if !body.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    for a in &m.attachments {
        let name: String = clean(&a.name)
            .chars()
            .filter(|c| !matches!(c, '"' | '\\'))
            .collect();
        let mime: String = clean(&a.mime)
            .chars()
            .filter(|c| c.is_ascii_graphic())
            .collect();
        out.push_str(&format!(
            "--{boundary}\r\n{}",
            attachment_headers(&mime, &name)
        ));
        base64_lines(&attachment_bytes(view, m, a)?, &mut out);
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out)
}

fn folder_kind_name<'a>(spec: &'a WorldMail, kind: &'a FolderKind) -> (&'a str, &'static str) {
    match kind {
        FolderKind::Inbox => (&spec.folders.inbox, "inbox"),
        FolderKind::Sent => (&spec.folders.sent, "sent"),
        FolderKind::Drafts => (&spec.folders.drafts, "drafts"),
        FolderKind::Deleted => (&spec.folders.deleted, "deleted"),
        FolderKind::Archive => (&spec.folders.archive, "archive"),
        FolderKind::Custom(name) => (name, "custom"),
    }
}

/// Honeytokens of one mailbox: folder (lower case) → UID → (token id, kind).
type FolderTokens = BTreeMap<String, BTreeMap<u32, Vec<(String, &'static str)>>>;

/// The planted values a message carries: in its subject, its body and its text attachments.
fn tokens_of(view: &DecoyWorld, m: &MailMessage) -> Vec<(String, &'static str)> {
    let mut found: Vec<(String, &'static str)> = Vec::new();
    let mut add = |text: &str| {
        for p in view.all_planted_in(text) {
            if !found.iter().any(|(id, _)| *id == p.id) {
                found.push((p.id.clone(), p.kind));
            }
        }
    };
    add(&m.subject);
    add(&m.body);
    for a in &m.attachments {
        if let Some(doc) = &a.document
            && let Some(text) = view
                .world()
                .content
                .file_trees
                .iter()
                .find(|t| t.id == doc.tree)
                .and_then(|t| t.entries.iter().find(|e| e.path == doc.path))
                .and_then(|e| e.text.as_deref())
        {
            add(text);
        }
    }
    found
}

/// The folders of one mailbox.
fn mailbox_seed(
    view: &DecoyWorld,
    spec: &WorldMail,
    mailbox: &Mailbox,
    total: &mut u64,
) -> Result<(MailboxSeed, FolderTokens), String> {
    let max = spec.max_total_bytes.unwrap_or(DEFAULT_MAX_MAIL_BYTES);
    let mut order: Vec<(String, &'static str)> = [
        FolderKind::Inbox,
        FolderKind::Drafts,
        FolderKind::Sent,
        FolderKind::Deleted,
        FolderKind::Archive,
    ]
    .iter()
    .map(|k| {
        let (name, kind) = folder_kind_name(spec, k);
        (name.to_owned(), kind)
    })
    .collect();
    for c in &mailbox.custom_folders {
        order.push((c.clone(), "custom"));
    }
    let mut messages: BTreeMap<String, Vec<(&MailMessage, bool, bool, bool)>> = BTreeMap::new();
    for m in &view.world().content.messages {
        for d in m.deliveries.iter().filter(|d| d.mailbox == mailbox.id) {
            let (name, kind) = folder_kind_name(spec, &d.folder);
            messages.entry(name.to_owned()).or_default().push((
                m,
                d.read,
                d.flagged,
                kind == "drafts",
            ));
            if !order.iter().any(|(n, _)| n == name) {
                order.push((name.to_owned(), kind));
            }
        }
    }
    let zone = &view.world().organisation.calendar.zone;
    let mut folders = Vec::with_capacity(order.len());
    let mut tokens = FolderTokens::new();
    for (i, (name, kind)) in order.into_iter().enumerate() {
        let mut list = messages.remove(&name).unwrap_or_default();
        list.sort_by(|a, b| (a.0.sent, &a.0.id).cmp(&(b.0.sent, &b.0.id)));
        let mut seeds = Vec::with_capacity(list.len());
        for (m, read, flagged, draft) in list {
            let raw = render(view, spec, m)?;
            *total = total.saturating_add(u64::try_from(raw.len()).unwrap_or(u64::MAX));
            if *total > max {
                return Err(format!(
                    "the world's mail holds more than {max} bytes: raise world.max_total_bytes \
                     (messages are held in memory)"
                ));
            }
            let mut flags = Vec::new();
            if read {
                flags.push("\\Seen".to_owned());
            }
            if flagged {
                flags.push("\\Flagged".to_owned());
            }
            if draft {
                flags.push("\\Draft".to_owned());
            }
            let at = m
                .sent
                .unix_seconds()
                .saturating_add(spec.delivery_delay_secs);
            let offset = zone.offset_minutes_at(at);
            let sign = if offset < 0 { '-' } else { '+' };
            let abs = offset.unsigned_abs();
            let uid = u32::try_from(seeds.len())
                .unwrap_or(u32::MAX)
                .saturating_add(1);
            let found = tokens_of(view, m);
            if !found.is_empty() {
                tokens
                    .entry(name.to_lowercase())
                    .or_default()
                    .insert(uid, found);
            }
            seeds.push(MessageSeed {
                uid: Some(uid),
                flags,
                internal_date: format!(
                    "{}{sign}{:02}:{:02}",
                    format_time("%Y-%m-%dT%H:%M:%S", at, offset),
                    abs / 60,
                    abs % 60
                ),
                recent: false,
                raw: Some(raw),
                raw_base64: None,
                guid: None,
            });
        }
        folders.push(FolderSeed {
            name,
            special_use: spec.special_use.get(kind).cloned(),
            attributes: Vec::new(),
            subscribed: true,
            uid_validity: spec
                .uid_validity
                .saturating_add(u32::try_from(i).unwrap_or(u32::MAX)),
            uid_next: None,
            messages: seeds,
        });
    }
    Ok((
        MailboxSeed {
            folders,
            quota_bytes: spec.quota_bytes,
        },
        tokens,
    ))
}

/// The persona accounts that read one of `mailboxes`: (principal, mailbox).
fn readers<'w>(view: &DecoyWorld, mailboxes: &[&'w Mailbox]) -> Vec<(String, &'w Mailbox)> {
    let mut out = Vec::new();
    for (principal, username, email) in principals(view) {
        let person: Option<&Person> = view.person_of(&username);
        if let Some(mailbox) = mailboxes.iter().find(|m| {
            person.is_some_and(|p| p.id == m.owner)
                || email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&m.address))
                || m.address
                    .split_once('@')
                    .is_some_and(|(l, _)| l.eq_ignore_ascii_case(&username))
        }) {
            out.push((principal, *mailbox));
        }
    }
    out
}

/// The local domains, local parts and addresses of the mailboxes `roots` select.
pub fn recipients(view: &DecoyWorld, roots: &[String]) -> Result<Recipients, String> {
    let mailboxes = view.select(roots, &[Collection::Mailboxes])?.mailboxes;
    let mut out = Recipients::default();
    for m in &mailboxes {
        if let Some((local, domain)) = m.address.rsplit_once('@') {
            out.local_parts.insert(local.to_lowercase());
            out.domains.insert(domain.to_lowercase());
        }
    }
    for (principal, mailbox) in readers(view, &mailboxes) {
        out.addresses
            .insert(mailbox.address.to_lowercase(), principal);
    }
    Ok(out)
}

/// What the world gives the mail store of this decoy.
pub fn content(view: &DecoyWorld, spec: &WorldMail) -> Result<MailContent, String> {
    let mailboxes = selected(view, spec)?;
    let mut out = MailContent::default();
    for m in &mailboxes {
        if let Some((local, domain)) = m.address.rsplit_once('@') {
            out.local_parts.insert(local.to_lowercase());
            out.domains.insert(domain.to_lowercase());
        }
    }
    let mut total = 0u64;
    let mut done: BTreeMap<MailboxId, (MailboxSeed, FolderTokens)> = BTreeMap::new();
    for (principal, mailbox) in readers(view, &mailboxes) {
        let (seed, tokens) = match done.get(&mailbox.id) {
            Some(s) => s.clone(),
            None => {
                let s = mailbox_seed(view, spec, mailbox, &mut total)?;
                done.insert(mailbox.id.clone(), s.clone());
                s
            }
        };
        for (folder, by_uid) in tokens {
            out.tokens.insert((principal.clone(), folder), by_uid);
        }
        out.addresses
            .insert(mailbox.address.to_lowercase(), principal.clone());
        out.accounts.insert(principal, seed);
    }
    Ok(out)
}

/// Adds the world's mailboxes to a descriptor's own seed, which wins: an account it lists
/// keeps its folders and gets only the world's folders it does not have.
pub fn merge_accounts(
    own: &mut BTreeMap<String, MailboxSeed>,
    world: BTreeMap<String, MailboxSeed>,
) {
    for (principal, seed) in world {
        match own.entry(principal) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(seed);
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                let mine = o.get_mut();
                for folder in seed.folders {
                    if !mine
                        .folders
                        .iter()
                        .any(|f| f.name.eq_ignore_ascii_case(&folder.name))
                    {
                        mine.folders.push(folder);
                    }
                }
                mine.quota_bytes = mine.quota_bytes.or(seed.quota_bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a descriptor writes itself wins over the world's mailbox of the same account.
    #[test]
    fn a_seeds_own_folders_are_not_replaced_by_the_worlds() {
        let seed = |yaml: &str| -> MailboxSeed { serde_yaml_ng::from_str(yaml).expect("seed") };
        let mut own = BTreeMap::from([(
            "alice".to_owned(),
            seed("{ folders: [{ name: inbox, uid_validity: 1 }], quota_bytes: 10 }"),
        )]);
        let world = BTreeMap::from([
            (
                "alice".to_owned(),
                seed(
                    "{ folders: [{ name: INBOX, uid_validity: 2 }, \
                     { name: Sent, uid_validity: 3 }], quota_bytes: 20 }",
                ),
            ),
            (
                "bob".to_owned(),
                seed("{ folders: [{ name: INBOX, uid_validity: 4 }] }"),
            ),
        ]);
        merge_accounts(&mut own, world);
        let folders = |name: &str| -> Vec<(&str, u32)> {
            own[name]
                .folders
                .iter()
                .map(|f| (f.name.as_str(), f.uid_validity))
                .collect()
        };
        assert_eq!(folders("alice"), [("inbox", 1), ("Sent", 3)]);
        assert_eq!(folders("bob"), [("INBOX", 4)]);
        assert_eq!(own["alice"].quota_bytes, Some(10));
    }

    /// The value of `filename`, its RFC 2231 sections joined and percent-decoded.
    fn filename_of(headers: &str) -> String {
        let encoded: String = headers
            .split("\r\n")
            .filter_map(|line| line.split_once("filename"))
            .filter_map(|(_, parameter)| parameter.split_once('='))
            .map(|(_, value)| value.trim_end_matches(';'))
            .collect();
        let encoded = encoded.strip_prefix("utf-8''").expect("a charset");
        let mut bytes = Vec::new();
        let mut rest = encoded.as_bytes();
        while let Some((&b, tail)) = rest.split_first() {
            if b == b'%' {
                let hex = std::str::from_utf8(&tail[..2]).expect("hex");
                bytes.push(u8::from_str_radix(hex, 16).expect("hex"));
                rest = &tail[2..];
            } else {
                bytes.push(b);
                rest = tail;
            }
        }
        String::from_utf8(bytes).expect("utf-8")
    }

    /// No header of an attached file holds a byte that is not ASCII, and the name is read
    /// back whole.
    #[test]
    fn attachment_names_that_are_not_ascii_are_encoded() {
        let plain = attachment_headers("application/pdf", "Short list.pdf");
        assert!(
            plain.contains("name=\"Short list.pdf\"\r\n")
                && plain.contains("attachment; filename=\"Short list.pdf\"\r\n"),
            "{plain}"
        );
        for name in [
            "Short-list août 2026.pdf",
            "Compte rendu de la réunion du comité de pilotage — décembre 2026 (version finale).docx",
        ] {
            let headers = attachment_headers("application/octet-stream", name);
            assert!(headers.is_ascii(), "{headers}");
            assert!(
                headers.lines().all(|l| l.len() <= 90),
                "lines are folded: {headers}"
            );
            assert_eq!(filename_of(&headers), name, "{headers}");
            let words: Vec<u8> = headers
                .split("=?utf-8?B?")
                .skip(1)
                .flat_map(|w| {
                    let word = w.split("?=").next().expect("an end");
                    STANDARD.decode(word).expect("base64")
                })
                .collect();
            assert_eq!(String::from_utf8_lossy(&words), name, "{headers}");
        }
    }
}
