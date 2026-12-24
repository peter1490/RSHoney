//! World content in a filesystem manifest: shares, home directories, web roots, shell
//! histories, files in home directories, log files and the account lines that go with them.
//!
//! [`merge`] adds to a descriptor's own manifest; an entry the manifest declares wins over
//! the world's at the same path. Files without text of their own are read from a
//! [`FillerStore`]. What an attacker could tell the product from (mount points, the history
//! file's name, log line formats, login shells) comes from the descriptor ([`WorldFiles`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rsh_vfs::{
    ContentSpec, EntrySpec, EntryType, Flavor, HoneytokenSpec, Manifest, Mode, Timestamp,
};
use serde::Deserialize;

use rsh_world::model::{EntryKind, LogStream, TreeId, TreeKind};

use super::content::{Filler, FillerStore, kind_of_extension, seed_of};
use super::logs::{LogLayout, render_line};
use super::{Collection, DecoyWorld, Selection, Uids};

/// Default largest size of one file; larger ones are reported (and served) at this size.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 << 20;
/// Default most content the world adds to one filesystem (bounds the build's work).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 1 << 30;
/// Default most entries the world adds to one filesystem.
pub const DEFAULT_MAX_ENTRIES: u64 = 50_000;
/// Longest account name written into the account files.
const MAX_ACCOUNT: usize = 64;
/// Longest shell history written.
const MAX_HISTORY: usize = 1 << 20;

/// What a filesystem takes from the world.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldFiles {
    /// Roots (see [`DecoyWorld::select`]).
    pub roots: Vec<String>,
    /// Where a home directory tree is mounted, and where accounts' homes are (`{account}`).
    #[serde(default)]
    pub home: Option<String>,
    /// Where a share tree is mounted (`{name}`).
    #[serde(default)]
    pub share: Option<String>,
    /// Where a web root tree is mounted (`{name}`).
    #[serde(default)]
    pub web: Option<String>,
    /// Name of the shell history file in a home directory. Required for histories.
    #[serde(default)]
    pub history: Option<String>,
    /// Mode of history files (default 0600).
    #[serde(default)]
    pub history_mode: Option<Mode>,
    /// Account lines added to `/etc/passwd` and `/etc/group` (Unix filesystems).
    #[serde(default)]
    pub accounts: Option<AccountLines>,
    /// Log line format. Required when the roots hold log streams.
    #[serde(default)]
    pub logs: Option<LogLayout>,
    /// Largest file.
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
    /// Most content added.
    #[serde(default)]
    pub max_total_bytes: Option<u64>,
    /// Most entries added.
    #[serde(default)]
    pub max_entries: Option<u64>,
    /// Leading bytes of files without text, by extension (hexadecimal), over the standard
    /// signatures.
    #[serde(default)]
    pub filler: BTreeMap<String, String>,
    /// Of the trees `roots` select, only this one: a share made for one tree of the world.
    /// Set by the service, not by a descriptor.
    #[serde(skip)]
    pub only_tree: Option<TreeId>,
}

/// The account lines of a Unix filesystem.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountLines {
    /// First numeric user id; accounts are numbered from it in a stable order.
    pub uid_base: u32,
    /// Primary group of every account. Absent: a group of its own, numbered like the user.
    #[serde(default)]
    pub gid: Option<u32>,
    /// Login shell.
    pub shell: String,
    /// GECOS field (`{display_name}`, `{account}`).
    #[serde(default)]
    pub gecos: Option<String>,
    /// Line of `/etc/shadow` (`{account}`, `{days}` since 1970 of the last change). Absent:
    /// no line.
    #[serde(default)]
    pub shadow: Option<String>,
    /// Mode of home directories.
    #[serde(default)]
    pub home_mode: Option<Mode>,
    /// Home of `root`.
    #[serde(default = "root_home")]
    pub root_home: String,
}

fn root_home() -> String {
    "/root".into()
}

/// What the world added to a manifest.
#[derive(Debug)]
pub struct Merged {
    /// Content of the files without text.
    pub blobs: Arc<FillerStore>,
    /// Bytes of file content added.
    pub bytes: u64,
    /// Entries added.
    pub entries: u64,
    /// Size of the largest file added.
    pub largest: u64,
    /// Notes about content that was left out.
    pub warnings: Vec<String>,
    /// Who the files of each account the world gives the filesystem belong to, by the
    /// account name in lower case.
    pub owners: BTreeMap<String, AccountOwner>,
}

/// The ids and names the files of one account carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountOwner {
    /// Name listings print for the owner.
    pub name: String,
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// Name listings print for the group, when it has one.
    pub group: Option<String>,
}

/// Components of `path` in the manifest's syntax.
fn split(path: &str, windows: bool) -> Vec<&str> {
    path.split(|c| c == '/' || (windows && c == '\\'))
        .filter(|p| !p.is_empty() && *p != ".")
        .collect()
}

/// The components of a world's path below where it is mounted: `None` when it names nothing,
/// steps out of that place, or holds what no name can.
fn inside(path: &str, windows: bool) -> Option<Vec<&str>> {
    let parts = split(path, windows);
    let refused = |c: &&str| *c == ".." || c.chars().any(char::is_control);
    (!parts.is_empty() && !parts.iter().any(refused)).then_some(parts)
}

/// A name that is one component of a path.
fn component(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    match clean.as_str() {
        "" | "." | ".." => "_".into(),
        _ => clean,
    }
}

fn account_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ACCOUNT
        && !name.chars().any(|c| c == ':' || c == '/' || c.is_control())
        && name != "."
        && name != ".."
}

fn entry(path: String, entry_type: EntryType) -> EntrySpec {
    EntrySpec {
        path,
        entry_type,
        content: None,
        target: None,
        mode: None,
        uid: None,
        gid: None,
        owner: None,
        group: None,
        attributes: None,
        mtime: None,
        atime: None,
        ctime: None,
        btime: None,
        inode: None,
        short_name: None,
        size: None,
        honeytoken: None,
        streams: Vec::new(),
        security: None,
    }
}

fn stamp(e: &mut EntrySpec, modified: i64, created: i64) {
    e.mtime = Some(Timestamp::from_unix(modified));
    e.atime = Some(Timestamp::from_unix(modified));
    e.ctime = Some(Timestamp::from_unix(modified));
    e.btime = Some(Timestamp::from_unix(created));
}

/// The manifest being added to.
struct Builder<'m> {
    manifest: &'m mut Manifest,
    windows: bool,
    case_sensitive: bool,
    /// Folded path → whether it is a directory.
    paths: HashMap<String, bool>,
    out: Merged,
    store: FillerStore,
    max_entries: u64,
    max_total: u64,
}

impl Builder<'_> {
    fn key(&self, parts: &[&str]) -> String {
        let joined = parts.join("/");
        if self.case_sensitive {
            joined
        } else {
            joined.to_lowercase()
        }
    }

    fn path(&self, parts: &[&str]) -> String {
        let sep = if self.windows { "\\" } else { "/" };
        format!("{sep}{}", parts.join(sep))
    }

    fn index(&mut self) {
        let entries: Vec<(Vec<String>, bool)> = self
            .manifest
            .entries
            .iter()
            .map(|e| {
                (
                    split(&e.path, self.windows)
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    matches!(e.entry_type, EntryType::Dir),
                )
            })
            .collect();
        for (parts, dir) in entries {
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            for n in 1..parts.len() {
                let key = self.key(parts.get(..n).unwrap_or_default());
                self.paths.entry(key).or_insert(true);
            }
            let key = self.key(&parts);
            self.paths.insert(key, dir);
        }
    }

    /// The kind of the entry at `parts`, if any.
    fn kind(&self, parts: &[&str]) -> Option<bool> {
        if parts.is_empty() {
            return Some(true);
        }
        self.paths.get(&self.key(parts)).copied()
    }

    /// Whether a file of the manifest stands where a directory of `parts` would.
    fn blocked(&self, parts: &[&str]) -> bool {
        (1..parts.len()).any(|n| self.kind(parts.get(..n).unwrap_or_default()) == Some(false))
    }

    /// Adds `e` at `parts` unless something is there already.
    fn add(&mut self, parts: &[&str], mut e: EntrySpec) -> Result<bool, String> {
        if parts.is_empty() || self.kind(parts).is_some() || self.blocked(parts) {
            return Ok(false);
        }
        self.out.entries = self.out.entries.saturating_add(1);
        if self.out.entries > self.max_entries {
            return Err(format!(
                "the world adds more than {} entries to the filesystem: select fewer roots or \
                 raise world.max_entries",
                self.max_entries
            ));
        }
        for n in 1..parts.len() {
            let key = self.key(parts.get(..n).unwrap_or_default());
            self.paths.entry(key).or_insert(true);
        }
        e.path = self.path(parts);
        let key = self.key(parts);
        self.paths
            .insert(key, matches!(e.entry_type, EntryType::Dir));
        self.manifest.entries.push(e);
        Ok(true)
    }

    fn count_bytes(&mut self, size: u64) -> Result<(), String> {
        self.out.bytes = self.out.bytes.saturating_add(size);
        self.out.largest = self.out.largest.max(size);
        if self.out.bytes > self.max_total {
            return Err(format!(
                "the world's files hold more than {} bytes: select fewer roots, or lower \
                 world.max_file_bytes",
                self.max_total
            ));
        }
        Ok(())
    }
}

/// One account's line in the account files.
#[derive(Clone, Debug)]
struct Login {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
}

/// `name:x:gid:members` lines: the name of each group.
fn parse_groups(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?;
            f.next()?;
            Some((f.next()?.parse().ok()?, name.to_owned()))
        })
        .collect()
}

/// `name:x:uid:gid:gecos:home:shell` lines.
fn parse_passwd(text: &str) -> HashMap<String, Login> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?;
            f.next()?;
            let uid = f.next()?.parse().ok()?;
            let gid = f.next()?.parse().ok()?;
            f.next()?;
            let home = f.next()?;
            Some((
                name.to_lowercase(),
                Login {
                    name: name.to_owned(),
                    uid,
                    gid,
                    home: home.to_owned(),
                },
            ))
        })
        .collect()
}

/// The text of the inline file at `path`, when the manifest declares one.
fn inline_text(manifest: &Manifest, path: &str) -> Result<Option<String>, String> {
    let want = split(path, false);
    let found = manifest
        .entries
        .iter()
        .find(|e| split(&e.path, false) == want);
    match found.map(|e| &e.content) {
        None => Ok(None),
        Some(None) => Ok(Some(String::new())),
        Some(Some(ContentSpec::Inline(t))) => Ok(Some(t.clone())),
        Some(Some(_)) => Err(format!(
            "world.accounts adds lines to {path}: it must be inline text in the manifest"
        )),
    }
}

/// Writes `text` back to the inline file at `path`, creating it when there is none.
fn set_inline(manifest: &mut Manifest, path: &str, text: String, mode: u32) {
    let want = split(path, false);
    if let Some(e) = manifest
        .entries
        .iter_mut()
        .find(|e| split(&e.path, false) == want)
    {
        e.content = Some(ContentSpec::Inline(text));
        return;
    }
    let mut e = entry(path.to_owned(), EntryType::File);
    e.content = Some(ContentSpec::Inline(text));
    e.mode = Some(Mode(mode));
    e.uid = Some(0);
    e.gid = Some(0);
    manifest.entries.push(e);
}

fn append_line(text: &mut String, line: &str) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
}

/// Octal mode as worlds write it (`0600`).
fn mode_of(text: &str) -> Option<Mode> {
    u32::from_str_radix(text.trim_start_matches("0o"), 8)
        .ok()
        .filter(|m| *m <= 0o7777)
        .map(Mode)
}

/// Accounts of the filesystem: the lines the manifest has and the ones added.
struct Accounts<'s> {
    lines: Option<&'s AccountLines>,
    home: Option<&'s str>,
    known: HashMap<String, Login>,
    groups: HashMap<u32, String>,
    uids: Uids,
    /// The accounts whose lines were added to the account files.
    added: Vec<String>,
}

impl Accounts<'_> {
    /// Where `account`'s home is, and its ids.
    fn login(&mut self, account: &str) -> Option<Login> {
        let key = account.to_lowercase();
        if let Some(l) = self.known.get(&key) {
            return Some(l.clone());
        }
        if !account_ok(account) {
            return None;
        }
        let root = key == "root";
        let home = match (root, self.lines, self.home) {
            (true, Some(l), _) => l.root_home.clone(),
            (true, None, _) => "/root".into(),
            (false, _, Some(t)) => t.replace("{account}", &component(account)),
            (false, _, None) => return None,
        };
        let (uid, gid) = if root {
            (0, 0)
        } else {
            let uid = self.uids.of(account);
            (uid, self.lines.and_then(|l| l.gid).unwrap_or(uid))
        };
        Some(Login {
            name: account.to_owned(),
            uid,
            gid,
            home,
        })
    }

    /// Makes `e` belong to `login`, by number and by the names listings print.
    fn own(&self, e: &mut EntrySpec, login: &Login) {
        e.uid = Some(login.uid);
        e.gid = Some(login.gid);
        e.owner = Some(login.name.clone());
        e.group = self.group_of(login);
    }

    /// The name of the login's group: a group of its own is numbered and named like the
    /// user.
    fn group_of(&self, login: &Login) -> Option<String> {
        self.groups
            .get(&login.gid)
            .cloned()
            .or_else(|| (login.gid == login.uid).then(|| login.name.clone()))
    }
}

/// The account names that the world's content and the persona give the filesystem.
fn needed_accounts(view: &DecoyWorld, selection: &Selection<'_>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for a in view.persona().accounts.iter().filter(|a| !a.disabled) {
        names.insert(a.username.clone());
    }
    for t in &selection.trees {
        if let Some(a) = view.home_owner(t) {
            names.insert(a);
        }
        for e in &t.entries {
            if let Some(a) = e.owner.as_ref().and_then(|p| view.account_of_person(p)) {
                names.insert(a.to_owned());
            }
        }
    }
    for s in &selection.shells {
        names.extend(s.histories.iter().map(|h| h.account.clone()));
        names.extend(s.files.iter().map(|f| f.account.clone()));
    }
    names
}

/// Adds the account lines and returns every account the filesystem knows.
fn add_accounts<'s>(
    view: &DecoyWorld,
    spec: &'s WorldFiles,
    selection: &Selection<'_>,
    b: &mut Builder<'_>,
) -> Result<Accounts<'s>, String> {
    let lines = spec.accounts.as_ref();
    let passwd = if b.windows {
        None
    } else {
        inline_text(b.manifest, "/etc/passwd")?
    };
    let group = if b.windows {
        None
    } else {
        inline_text(b.manifest, "/etc/group")?
    };
    let mut accounts = Accounts {
        lines,
        home: spec.home.as_deref(),
        known: passwd.as_deref().map(parse_passwd).unwrap_or_default(),
        groups: group.as_deref().map(parse_groups).unwrap_or_default(),
        uids: view.uids(lines.map_or(1000, |l| l.uid_base)),
        added: Vec::new(),
    };
    let Some(lines) = lines else {
        return Ok(accounts);
    };
    if b.windows {
        return Err("world.accounts is for Unix filesystems".into());
    }
    if spec.home.is_none() {
        return Err("world.home is needed: it says where the accounts' homes are".into());
    }
    if lines.shell.chars().any(|c| c == ':' || c.is_control()) {
        return Err("world.accounts.shell is not a path".into());
    }
    let mut passwd = passwd.unwrap_or_default();
    let mut group = group.unwrap_or_default();
    let mut shadow = inline_text(b.manifest, "/etc/shadow")?;
    let groups: BTreeSet<String> = group
        .lines()
        .filter_map(|l| l.split(':').next())
        .map(str::to_lowercase)
        .collect();
    // The numbers the manifest's own lines use: a world account of the same number would be
    // shown as their owner, and the other way round.
    let users: HashMap<u32, String> = accounts
        .known
        .values()
        .map(|l| (l.uid, l.name.clone()))
        .collect();
    let taken_groups = accounts.groups.clone();
    for name in needed_accounts(view, selection) {
        if !account_ok(&name) || accounts.known.contains_key(&name.to_lowercase()) {
            continue;
        }
        let Some(login) = accounts.login(&name) else {
            continue;
        };
        // A group of its own (`gid` absent) takes the account's number too.
        let clash = users
            .get(&login.uid)
            .map(|other| ("uid", other))
            .or_else(|| {
                taken_groups
                    .get(&login.gid)
                    .filter(|group| lines.gid.is_none() && !group.eq_ignore_ascii_case(&name))
                    .map(|group| ("gid", group))
            });
        if let Some((what, other)) = clash {
            return Err(format!(
                "world.accounts.uid_base gives {name} the {what} {}, which the manifest's own \
                 account files give {other}: choose a uid_base above the ids they use",
                login.uid
            ));
        }
        let display = view.display_name(&name).unwrap_or_default();
        let gecos: String = lines
            .gecos
            .as_deref()
            .unwrap_or("{display_name}")
            .replace("{display_name}", &display)
            .replace("{account}", &name)
            .chars()
            .filter(|c| *c != ':' && !c.is_control())
            .collect();
        append_line(
            &mut passwd,
            &format!(
                "{name}:x:{}:{}:{gecos}:{}:{}",
                login.uid, login.gid, login.home, lines.shell
            ),
        );
        if login.gid == login.uid && !groups.contains(&name.to_lowercase()) {
            append_line(&mut group, &format!("{name}:x:{}:", login.gid));
            accounts
                .groups
                .entry(login.gid)
                .or_insert_with(|| name.clone());
        }
        if let Some(template) = &lines.shadow {
            let changed = view
                .person_of(&name)
                .map_or(view.world().meta.reference_time, |p| p.password_last_set)
                .unix_seconds();
            let line: String = template
                .replace("{account}", &name)
                .replace("{days}", &changed.div_euclid(86_400).to_string())
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            append_line(shadow.get_or_insert_with(String::new), &line);
        }
        accounts.known.insert(name.to_lowercase(), login);
        accounts.added.push(name);
    }
    if !accounts.added.is_empty() {
        set_inline(b.manifest, "/etc/passwd", passwd, 0o644);
        set_inline(b.manifest, "/etc/group", group, 0o644);
        if let Some(s) = shadow {
            set_inline(b.manifest, "/etc/shadow", s, 0o640);
        }
    }
    Ok(accounts)
}

/// Directory entry for a home.
fn home_dir(
    b: &mut Builder<'_>,
    accounts: &Accounts<'_>,
    login: &Login,
    mode: Option<Mode>,
    at: i64,
) -> Result<(), String> {
    let parts = split(&login.home, b.windows);
    let mut e = entry(String::new(), EntryType::Dir);
    accounts.own(&mut e, login);
    e.mode = mode;
    stamp(&mut e, at, at);
    b.add(&parts, e).map(drop)
}

/// When the world's account `name` came to be: its person's first day, its service
/// account's creation, else the world's own time.
fn account_since(view: &DecoyWorld, name: &str) -> i64 {
    let world = view.world();
    view.person_of(name)
        .map(|p| p.hired)
        .or_else(|| {
            world
                .service_accounts
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name))
                .map(|s| s.created)
        })
        .unwrap_or(world.meta.reference_time)
        .unix_seconds()
}

/// A home directory for every account that has one and no tree, history or file in it: an
/// account that can log in has somewhere to land. With account lines, those of the lines
/// added; without, every account a home is mounted for.
fn add_homes(
    view: &DecoyWorld,
    spec: &WorldFiles,
    selection: &Selection<'_>,
    accounts: &mut Accounts<'_>,
    b: &mut Builder<'_>,
) -> Result<(), String> {
    if b.windows
        || !spec
            .home
            .as_deref()
            .is_some_and(|h| h.contains("{account}"))
    {
        return Ok(());
    }
    let names: Vec<String> = match accounts.lines {
        Some(_) => accounts.added.clone(),
        None => needed_accounts(view, selection)
            .into_iter()
            .filter(|n| !n.eq_ignore_ascii_case("root"))
            .collect(),
    };
    let mode = spec.accounts.as_ref().and_then(|a| a.home_mode);
    for name in names {
        if let Some(login) = accounts.login(&name) {
            home_dir(b, accounts, &login, mode, account_since(view, &name))?;
        }
    }
    Ok(())
}

/// Whether a tree goes into this filesystem, and where.
fn mount_of(
    view: &DecoyWorld,
    spec: &WorldFiles,
    tree: &rsh_world::model::FileTree,
    only_owner: Option<&str>,
) -> Result<Option<(String, Option<String>)>, String> {
    let owner = view.home_owner(tree);
    if let Some(only) = only_owner
        && !owner
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(only))
    {
        return Ok(None);
    }
    let (template, key) = match tree.kind {
        TreeKind::Home => (spec.home.as_ref(), "home"),
        TreeKind::Share => (spec.share.as_ref(), "share"),
        TreeKind::WebRoot => (spec.web.as_ref(), "web"),
    };
    let template = template.ok_or_else(|| {
        format!(
            "world.{key} is needed: it says where the tree `{}` is mounted",
            tree.name
        )
    })?;
    let account = owner.clone().unwrap_or_else(|| tree.name.clone());
    let path = template
        .replace("{name}", &component(&tree.name))
        .replace("{account}", &component(&account));
    Ok(Some((path, owner)))
}

fn hex_bytes(text: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|_| format!("{what}: not hexadecimal"))
}

/// Adds the trees of `selection` to the manifest.
fn add_trees(
    view: &DecoyWorld,
    spec: &WorldFiles,
    selection: &Selection<'_>,
    accounts: &mut Accounts<'_>,
    only_owner: Option<&str>,
    b: &mut Builder<'_>,
) -> Result<(), String> {
    let max_file = spec.max_file_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let mut magics: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for (ext, text) in &spec.filler {
        magics.insert(ext.as_str(), hex_bytes(text, "world.filler")?);
    }
    let world = view.world();
    let seed = world.meta.seed.to_le_bytes();
    let owned = spec.accounts.is_some();
    for tree in &selection.trees {
        if spec.only_tree.as_ref().is_some_and(|only| *only != tree.id) {
            continue;
        }
        let Some((mount, owner)) = mount_of(view, spec, tree, only_owner)? else {
            continue;
        };
        let home = owner.as_deref().and_then(|o| accounts.login(o));
        let mount_parts: Vec<String> = split(&mount, b.windows)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let newest = tree
            .entries
            .iter()
            .map(|e| e.modified.unix_seconds())
            .max()
            .unwrap_or_else(|| world.meta.reference_time.unix_seconds());
        let oldest = tree
            .entries
            .iter()
            .map(|e| e.created.unix_seconds())
            .min()
            .unwrap_or(newest);
        {
            let parts: Vec<&str> = mount_parts.iter().map(String::as_str).collect();
            let mut e = entry(String::new(), EntryType::Dir);
            if let Some(l) = &home {
                accounts.own(&mut e, l);
                e.mode = spec.accounts.as_ref().and_then(|a| a.home_mode);
            }
            stamp(&mut e, newest, oldest);
            b.add(&parts, e)?;
        }
        let mut ordered: Vec<&rsh_world::model::FileEntry> = tree.entries.iter().collect();
        ordered.sort_by(|a, c| a.path.cmp(&c.path));
        for file in ordered {
            let mut parts: Vec<&str> = mount_parts.iter().map(String::as_str).collect();
            let Some(inner) = inside(&file.path, b.windows) else {
                continue;
            };
            parts.extend(inner);
            if b.kind(&parts).is_some() || b.blocked(&parts) {
                continue;
            }
            // Listings name the owner over every protocol, with account lines or without.
            // A Windows filesystem only takes it where it has accounts.
            let person = file
                .owner
                .as_ref()
                .and_then(|p| view.account_of_person(p))
                .filter(|_| owned || !b.windows);
            let login = person
                .and_then(|a| accounts.login(a))
                .or_else(|| home.clone());
            let (modified, created) = (file.modified.unix_seconds(), file.created.unix_seconds());
            let dir = file.kind == EntryKind::Dir;
            let mut e = entry(
                String::new(),
                if dir { EntryType::Dir } else { EntryType::File },
            );
            if let Some(l) = &login {
                accounts.own(&mut e, l);
            }
            stamp(&mut e, modified, created);
            if !dir {
                let name = parts.last().copied().unwrap_or_default();
                if let Some(text) = &file.text {
                    view.check_filled(
                        text,
                        format_args!("file `{}` of tree `{}`", file.path, tree.name),
                    )?;
                    let mut text = text.clone();
                    if u64::try_from(text.len()).unwrap_or(u64::MAX) > max_file {
                        let mut end = usize::try_from(max_file).unwrap_or(usize::MAX);
                        while !text.is_char_boundary(end) {
                            end = end.saturating_sub(1);
                        }
                        text.truncate(end);
                    }
                    e.honeytoken = view.planted_in(&text).map(|p| HoneytokenSpec {
                        id: p.id.clone(),
                        kind: Some(p.kind.to_owned()),
                    });
                    b.count_bytes(u64::try_from(text.len()).unwrap_or(u64::MAX))?;
                    e.content = Some(ContentSpec::Inline(text));
                } else {
                    let size = file.size.min(max_file);
                    let ext = name
                        .rsplit_once('.')
                        .map(|(_, e)| e.to_ascii_lowercase())
                        .unwrap_or_default();
                    let (kind, standard) = kind_of_extension(&ext);
                    let magic: Vec<u8> = magics
                        .get(ext.as_str())
                        .cloned()
                        .unwrap_or_else(|| standard.to_vec());
                    let filler = Filler {
                        seed: seed_of(&[
                            world.meta.id.as_bytes(),
                            &seed,
                            tree.id.as_str().as_bytes(),
                            file.path.as_bytes(),
                            &size.to_le_bytes(),
                            &magic,
                        ]),
                        size,
                        kind,
                        magic: Arc::from(magic),
                    };
                    b.count_bytes(size)?;
                    let sha256 = b.store.add(filler);
                    e.content = Some(ContentSpec::Blob { sha256, size });
                }
            }
            b.add(&parts, e)?;
        }
    }
    Ok(())
}

/// Adds the histories and home directory files of the shell states.
fn add_shells(
    view: &DecoyWorld,
    spec: &WorldFiles,
    selection: &Selection<'_>,
    accounts: &mut Accounts<'_>,
    b: &mut Builder<'_>,
) -> Result<(), String> {
    if selection.shells.is_empty() {
        return Ok(());
    }
    if b.windows {
        return Err("world shell states hold Unix histories: they need a Unix filesystem".into());
    }
    let reference = view.world().meta.reference_time.unix_seconds();
    let home_mode = spec.accounts.as_ref().and_then(|a| a.home_mode);
    for shell in &selection.shells {
        for history in &shell.histories {
            if history.commands.is_empty() {
                continue;
            }
            let name = spec
                .history
                .as_deref()
                .ok_or("world.history is needed: it names the history file of the shell states")?;
            let Some(login) = accounts.login(&history.account) else {
                b.out.warnings.push(format!(
                    "no home for account {}: its history is not written (set world.home)",
                    history.account
                ));
                continue;
            };
            let mut text = String::new();
            for c in &history.commands {
                if text.len().saturating_add(c.len()) >= MAX_HISTORY {
                    break;
                }
                append_line(&mut text, c);
            }
            view.check_filled(&text, format_args!("history of `{}`", history.account))?;
            home_dir(b, accounts, &login, home_mode, reference)?;
            let mut parts = split(&login.home, false);
            parts.push(name);
            let mut e = entry(String::new(), EntryType::File);
            accounts.own(&mut e, &login);
            e.mode = Some(spec.history_mode.unwrap_or(Mode(0o600)));
            e.honeytoken = view.planted_in(&text).map(|p| HoneytokenSpec {
                id: p.id.clone(),
                kind: Some(p.kind.to_owned()),
            });
            stamp(&mut e, reference, reference);
            let size = u64::try_from(text.len()).unwrap_or(u64::MAX);
            e.content = Some(ContentSpec::Inline(text));
            if b.add(&parts, e)? {
                b.count_bytes(size)?;
            }
        }
        for file in &shell.files {
            let Some(inner) = inside(&file.path, b.windows) else {
                continue;
            };
            let Some(login) = accounts.login(&file.account) else {
                b.out.warnings.push(format!(
                    "no home for account {}: {} is not written (set world.home)",
                    file.account, file.path
                ));
                continue;
            };
            view.check_filled(&file.text, format_args!("file `{}`", file.path))?;
            let created = file.created.unix_seconds();
            home_dir(b, accounts, &login, home_mode, created)?;
            let mut parts = split(&login.home, false);
            parts.extend(inner);
            let mut e = entry(String::new(), EntryType::File);
            accounts.own(&mut e, &login);
            e.mode = mode_of(&file.mode);
            e.honeytoken = view.planted_in(&file.text).map(|p| HoneytokenSpec {
                id: p.id.clone(),
                kind: Some(p.kind.to_owned()),
            });
            stamp(&mut e, created, created);
            let size = u64::try_from(file.text.len()).unwrap_or(u64::MAX);
            e.content = Some(ContentSpec::Inline(file.text.clone()));
            if b.add(&parts, e)? {
                b.count_bytes(size)?;
            }
        }
    }
    Ok(())
}

/// Adds the files of the log streams.
fn add_logs(
    view: &DecoyWorld,
    spec: &WorldFiles,
    selection: &Selection<'_>,
    b: &mut Builder<'_>,
) -> Result<(), String> {
    if selection.logs.is_empty() {
        return Ok(());
    }
    let layout = spec
        .logs
        .as_ref()
        .ok_or("world.logs is needed: it gives the format of the log lines")?;
    let max_file = spec.max_file_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let world = view.world();
    let zone = &world.organisation.calendar.zone;
    let host = view.persona().host.hostname.clone();
    for stream in &selection.logs {
        let LogStream { path, id, .. } = *stream;
        if !b.windows && !path.starts_with('/') {
            b.out
                .warnings
                .push(format!("log stream {id}: `{path}` is not an absolute path"));
            continue;
        }
        let mut segments: Vec<&rsh_world::model::LogSegment> = world
            .content
            .log_segments
            .iter()
            .filter(|s| s.stream == *id)
            .collect();
        segments.sort_by_key(|s| s.start.unix_seconds());
        // Each file and its segments, the current file last.
        let mut files: Vec<(String, Vec<&rsh_world::model::LogSegment>)> = Vec::new();
        match &layout.rotated {
            Some(rotated) if !segments.is_empty() => {
                let count = segments.len();
                for (i, s) in segments.iter().enumerate() {
                    let n = count.saturating_sub(i).saturating_sub(1);
                    let name = if n == 0 {
                        path.clone()
                    } else {
                        rotated
                            .replace("{path}", path)
                            .replace("{n}", &n.to_string())
                    };
                    files.push((name, vec![*s]));
                }
            }
            _ => files.push((path.clone(), segments.clone())),
        }
        for (name, segments) in files {
            let mut entries: Vec<&rsh_world::model::LogEntry> =
                segments.iter().flat_map(|s| s.entries.iter()).collect();
            entries.sort_by_key(|e| e.at.unix_seconds());
            let last = entries
                .last()
                .map(|e| e.at.unix_seconds())
                .or_else(|| segments.last().map(|s| s.end.unix_seconds()))
                .unwrap_or_else(|| world.meta.reference_time.unix_seconds());
            let limit = usize::try_from(max_file).unwrap_or(usize::MAX);
            let mut lines = Vec::with_capacity(entries.len());
            let mut total = 0usize;
            // The newest lines are kept when the file would be too large.
            for e in entries.iter().rev() {
                let offset = zone.offset_minutes_at(e.at.unix_seconds());
                let line = render_line(layout, e, &host, offset);
                total = total.saturating_add(line.len()).saturating_add(1);
                if total > limit {
                    break;
                }
                lines.push(line);
            }
            lines.reverse();
            let mut text = lines.join("\n");
            if !text.is_empty() {
                text.push('\n');
            }
            view.check_filled(&text, format_args!("log `{name}`"))?;
            let Some(parts) = inside(&name, b.windows) else {
                b.out.warnings.push(format!(
                    "log stream {id}: its path is not one a file can have"
                ));
                continue;
            };
            let mut e = entry(String::new(), EntryType::File);
            stamp(&mut e, last, last);
            let size = u64::try_from(text.len()).unwrap_or(u64::MAX);
            e.honeytoken = view.planted_in(&text).map(|p| HoneytokenSpec {
                id: p.id.clone(),
                kind: Some(p.kind.to_owned()),
            });
            e.content = Some(ContentSpec::Inline(text));
            if b.add(&parts, e)? {
                b.count_bytes(size)?;
            }
        }
    }
    Ok(())
}

/// Adds what `spec` takes from the world to `manifest`. `only_owner`: only the home trees of
/// that account (per-user home shares). `allowed`: the collections the service serves.
pub fn merge(
    view: &DecoyWorld,
    spec: &WorldFiles,
    allowed: &[Collection],
    manifest: &mut Manifest,
    only_owner: Option<&str>,
) -> Result<Merged, String> {
    let selection = view.select(&spec.roots, allowed)?;
    let windows = manifest.rules.flavor == Flavor::Windows;
    let case_sensitive = manifest.rules.case_sensitive;
    let mut b = Builder {
        manifest,
        windows,
        case_sensitive,
        paths: HashMap::new(),
        out: Merged {
            blobs: Arc::default(),
            bytes: 0,
            entries: 0,
            largest: 0,
            warnings: Vec::new(),
            owners: BTreeMap::new(),
        },
        store: FillerStore::new(),
        max_entries: spec.max_entries.unwrap_or(DEFAULT_MAX_ENTRIES),
        max_total: spec.max_total_bytes.unwrap_or(DEFAULT_MAX_TOTAL_BYTES),
    };
    b.index();
    let mut accounts = if only_owner.is_some() {
        Accounts {
            lines: None,
            home: spec.home.as_deref(),
            known: HashMap::new(),
            groups: HashMap::new(),
            uids: view.uids(1000),
            added: Vec::new(),
        }
    } else {
        add_accounts(view, spec, &selection, &mut b)?
    };
    // The account files were added or changed by the lines above.
    b.index();
    add_trees(view, spec, &selection, &mut accounts, only_owner, &mut b)?;
    if only_owner.is_none() {
        add_shells(view, spec, &selection, &mut accounts, &mut b)?;
        add_logs(view, spec, &selection, &mut b)?;
        add_homes(view, spec, &selection, &mut accounts, &mut b)?;
        for name in needed_accounts(view, &selection) {
            if let Some(login) = accounts.login(&name) {
                let owner = AccountOwner {
                    group: accounts.group_of(&login),
                    name: login.name,
                    uid: login.uid,
                    gid: login.gid,
                };
                b.out.owners.insert(name.to_lowercase(), owner);
            }
        }
    }
    let mut out = b.out;
    out.blobs = Arc::new(b.store);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use rsh_world::model::FileEntry;

    use super::super::tests::{share_host, world};

    /// A world's paths cannot leave where their tree is mounted, whatever they hold.
    #[test]
    fn hostile_paths_stay_inside_their_tree() {
        let mut world = world();
        let host = share_host(&world);
        let tree = world
            .content
            .file_trees
            .iter_mut()
            .find(|t| t.kind == TreeKind::Share && t.host == host)
            .expect("a share");
        let template: FileEntry = tree
            .entries
            .iter()
            .find(|e| e.kind == EntryKind::File)
            .cloned()
            .expect("a file");
        let hostile = [
            "../escaped",
            "a/../../escaped",
            "..\\..\\escaped",
            "a\\..\\..\\escaped",
            "nul\u{0}escaped",
            "new\nline",
            "",
            "/",
            "./.",
        ];
        for path in hostile {
            let mut e = template.clone();
            e.path = path.to_owned();
            e.text = Some("escaped".into());
            tree.entries.push(e);
        }
        tree.name = "../up/and\\out".into();
        let tree_id = tree.id.clone();
        let persona = rsh_world::derive_persona(&world, &host).expect("persona");
        let name = persona
            .content_roots
            .iter()
            .find(|r| r.source.ends_with(tree_id.as_str()))
            .map(|r| r.name.clone())
            .expect("its root");
        let view = DecoyWorld::new(Arc::new(world), Arc::new(persona));
        let spec: WorldFiles = serde_yaml_ng::from_str(&format!(
            "{{ roots: [{name:?}], share: \"/srv/{{name}}\" }}"
        ))
        .expect("spec");
        for flavor in ["unix", "windows"] {
            let mut manifest = Manifest::from_yaml(&format!(
                "rules: {{ flavor: {flavor}, case_sensitive: false, dotdot: physical, \
                 max_component_len: 255, max_path_len: 4096, max_depth: 64, max_symlink_hops: 8, \
                 dir_link_count: subdirs_plus_two, block_size: 4096 }}\n\
                 defaults: {{ file_mode: \"0644\", dir_mode: \"0755\", symlink_mode: \"0777\", \
                 uid: 0, gid: 0, owner: root, group: root, mtime: \"2026-01-01T00:00:00Z\", \
                 dir_size: 4096, first_inode: 2 }}\nentries: []\n"
            ))
            .expect("manifest");
            merge(&view, &spec, &[Collection::FileTrees], &mut manifest, None).expect("merge");
            assert!(!manifest.entries.is_empty());
            for e in &manifest.entries {
                let parts: Vec<&str> = e
                    .path
                    .split(|c| c == '/' || (flavor == "windows" && c == '\\'))
                    .filter(|p| !p.is_empty())
                    .collect();
                assert_eq!(parts.first(), Some(&"srv"), "{flavor}: {:?}", e.path);
                assert!(
                    parts
                        .iter()
                        .all(|p| *p != ".." && !p.chars().any(char::is_control)),
                    "{flavor}: {:?}",
                    e.path
                );
            }
        }
    }
}
