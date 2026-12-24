//! The files of a lived-in host: the captured image of its operating system and
//! applications, and what the world puts on top of it (accounts, homes, mail, shares,
//! configuration, package database and logs).
//!
//! [`HostFs::of`] is a pure function of the world: the same world always gives the same
//! files. An integration (the farm) maps the entries to its own filesystem; this crate
//! never touches the disk.
//!
//! Entries without [`FsEntry::content`] are files whose bytes were not captured (binaries,
//! large data): they have their real size and no content.

mod render;

use std::collections::{BTreeMap, BTreeSet};

use rsh_core::Sha256Digest;
use rsh_core::Timestamp;

use crate::calendar::DAY;
use crate::error::WorldError;
use crate::image::{FileKind, Layer, parse_group, parse_passwd, valid_path};
use crate::model::{Host, HostId, TreeKind, World};
use crate::system::{HostSystem, RunKind, SystemImage};
use crate::text::slug;

/// Largest number of entries of one host.
pub const MAX_ENTRIES: usize = 100_000;

/// Kind of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Link,
}

/// One entry of a host's filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEntry {
    /// Absolute path.
    pub path: String,
    /// Kind.
    pub kind: FsKind,
    /// Permission bits.
    pub mode: u32,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time.
    pub mtime: Timestamp,
    /// Target of a symbolic link.
    pub target: Option<String>,
    /// Text of a file, when known.
    pub content: Option<String>,
}

/// The filesystem of one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFs {
    entries: BTreeMap<String, FsEntry>,
    users: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

impl HostFs {
    /// The files of host `host` of `world`, which must have a host system.
    pub fn of(world: &World, host: &HostId) -> Result<HostFs, WorldError> {
        let system = world
            .content
            .host_systems
            .iter()
            .find(|s| &s.host == host)
            .ok_or_else(|| WorldError::UnknownEntity {
                kind: "host system",
                id: host.to_string(),
            })?;
        let image = world
            .content
            .system_images
            .iter()
            .find(|i| i.id == system.image)
            .ok_or_else(|| WorldError::UnknownEntity {
                kind: "system image",
                id: system.image.to_string(),
            })?;
        let host = world.hosts.iter().find(|h| &h.id == host).ok_or_else(|| {
            WorldError::UnknownEntity {
                kind: "host",
                id: host.to_string(),
            }
        })?;
        Builder::new(world, host, system, image).build()
    }

    /// Every entry, ordered by path.
    pub fn entries(&self) -> impl Iterator<Item = &FsEntry> {
        self.entries.values()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there is no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry at `path`.
    pub fn get(&self, path: &str) -> Option<&FsEntry> {
        self.entries.get(path)
    }

    /// The text of the file at `path`, following symbolic links.
    pub fn read(&self, path: &str) -> Option<&str> {
        self.resolve(path)?.content.as_deref()
    }

    /// The entry `path` names once every symbolic link on the way has been followed, or
    /// `None` when it leaves the tree or loops.
    pub fn resolve(&self, path: &str) -> Option<&FsEntry> {
        let mut pending: Vec<String> = path
            .split('/')
            .filter(|c| !c.is_empty())
            .rev()
            .map(str::to_owned)
            .collect();
        let mut done: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(part) = pending.pop() {
            match part.as_str() {
                "." => continue,
                ".." => {
                    done.pop();
                    continue;
                }
                _ => {}
            }
            done.push(part);
            let here = format!("/{}", done.join("/"));
            let entry = self.entries.get(&here)?;
            if let Some(target) = &entry.target {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                done.pop();
                if target.starts_with('/') {
                    done.clear();
                }
                pending.extend(
                    target
                        .split('/')
                        .filter(|c| !c.is_empty())
                        .rev()
                        .map(str::to_owned),
                );
            }
        }
        let end = if done.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", done.join("/"))
        };
        self.entries.get(&end)
    }

    /// The user name of `uid` in the host's `/etc/passwd`.
    pub fn user_name(&self, uid: u32) -> Option<&str> {
        self.users.get(&uid).map(String::as_str)
    }

    /// The group name of `gid` in the host's `/etc/group`.
    pub fn group_name(&self, gid: u32) -> Option<&str> {
        self.groups.get(&gid).map(String::as_str)
    }
}

/// A number below `n` that depends on `parts` only.
pub(crate) fn stable(parts: &[&str], n: u64) -> u64 {
    let mut data = Vec::new();
    for p in parts {
        data.extend_from_slice(p.as_bytes());
        data.push(0);
    }
    let d = Sha256Digest::of(&data).0;
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_le_bytes(b) % n.max(1)
}

/// Everything needed to put a host's filesystem together.
pub(crate) struct Builder<'w> {
    pub(crate) world: &'w World,
    pub(crate) host: &'w Host,
    pub(crate) system: &'w HostSystem,
    pub(crate) image: &'w SystemImage,
    /// The layers of the host, in install order, with their install times.
    pub(crate) layers: Vec<(&'w str, &'w Layer, i64)>,
    /// Lines the mail transport logged, for the files of the `mail` stream.
    pub(crate) mail_log: Vec<(i64, String)>,
    entries: BTreeMap<String, FsEntry>,
}

impl<'w> Builder<'w> {
    fn new(
        world: &'w World,
        host: &'w Host,
        system: &'w HostSystem,
        image: &'w SystemImage,
    ) -> Self {
        let installed = host.installed.unix_seconds();
        let mut layers: Vec<(&str, &Layer, i64)> = Vec::new();
        for id in &system.layers {
            if let Some(layer) = image.layers.get(id) {
                let at = system
                    .runs
                    .iter()
                    .find(|r| matches!(&r.kind, RunKind::Add(a) if a == id))
                    .map_or(installed, |r| r.at.unix_seconds());
                layers.push((id.as_str(), layer, at));
            }
        }
        Self {
            world,
            host,
            system,
            image,
            layers,
            mail_log: Vec::new(),
            entries: BTreeMap::new(),
        }
    }

    pub(crate) fn now(&self) -> i64 {
        self.world.meta.reference_time.unix_seconds()
    }

    /// The instant of the newest package run.
    pub(crate) fn last_run(&self) -> i64 {
        self.system
            .runs
            .iter()
            .map(|r| r.at.unix_seconds())
            .max()
            .unwrap_or_else(|| self.host.installed.unix_seconds())
    }

    /// Adds or replaces an entry. A world read from a file may hold any text: a path that
    /// is not absolute and normalised is left out, and the checker reports what it lacks.
    pub(crate) fn put(&mut self, entry: FsEntry) {
        if valid_path(&entry.path) {
            self.entries.insert(entry.path.clone(), entry);
        }
    }

    /// Adds `path` and any missing parent directory owned by root.
    pub(crate) fn parents(&mut self, path: &str, mtime: i64) {
        if !valid_path(path) {
            return;
        }
        let mut at = String::new();
        let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            at.push('/');
            at.push_str(part);
            self.entries.entry(at.clone()).or_insert_with(|| FsEntry {
                path: at.clone(),
                kind: FsKind::Dir,
                mode: 0o755,
                uid: 0,
                gid: 0,
                size: 4096,
                mtime: ts(mtime),
                target: None,
                content: None,
            });
        }
    }

    /// A regular file with its text; missing parents are created.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn file(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
        content: String,
    ) {
        self.parents(path, mtime);
        let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        self.put(FsEntry {
            path: path.to_owned(),
            kind: FsKind::File,
            mode,
            uid,
            gid,
            size,
            mtime: ts(mtime.min(self.now())),
            target: None,
            content: Some(content),
        });
    }

    /// A directory; missing parents are created.
    pub(crate) fn dir(&mut self, path: &str, mode: u32, uid: u32, gid: u32, mtime: i64) {
        self.parents(path, mtime);
        self.put(FsEntry {
            path: path.to_owned(),
            kind: FsKind::Dir,
            mode,
            uid,
            gid,
            size: 4096,
            mtime: ts(mtime.min(self.now())),
            target: None,
            content: None,
        });
    }

    /// Replaces the text of an existing file, keeping its owner and mode.
    pub(crate) fn rewrite(&mut self, path: &str, mtime: i64, content: String) {
        let now = self.now();
        if let Some(e) = self.entries.get_mut(path) {
            e.size = u64::try_from(content.len()).unwrap_or(u64::MAX);
            e.content = Some(content);
            e.mtime = ts(mtime.min(now));
        }
    }

    pub(crate) fn remove(&mut self, path: &str) {
        self.entries.remove(path);
    }

    pub(crate) fn entry(&self, path: &str) -> Option<&FsEntry> {
        self.entries.get(path)
    }

    /// The entries directly inside directory `dir`.
    pub(crate) fn entries_under(&self, dir: &str) -> Vec<&FsEntry> {
        let prefix = format!("{dir}/");
        self.entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| !k[prefix.len()..].contains('/'))
            .map(|(_, v)| v)
            .collect()
    }

    /// The captured files of the base and then of each layer, with plausible times.
    fn image_files(&mut self) {
        let captured_day = self.image.image.captured.midnight_utc();
        let install = self.host.installed.unix_seconds();
        let mut stack: Vec<(&Layer, i64)> = vec![(&self.image.image.base, install)];
        stack.extend(self.layers.iter().map(|(_, l, at)| (*l, *at)));
        for (layer, at) in stack {
            for removed in &layer.removed {
                self.entries.remove(removed);
            }
            for f in &layer.files {
                let mtime = if f.mtime >= captured_day {
                    // Written while the system was installed or configured.
                    at.saturating_add(
                        i64::try_from(stable(&[&self.host.fqdn, &f.path], 240)).unwrap_or(0),
                    )
                } else if f.mtime > at {
                    // Built after the run that put it there: the host has an older build.
                    at.saturating_sub(
                        i64::try_from(stable(&[&f.path], 20))
                            .unwrap_or(0)
                            .saturating_add(1)
                            .saturating_mul(DAY),
                    )
                } else {
                    f.mtime
                };
                let kind = match f.kind {
                    FileKind::File => FsKind::File,
                    FileKind::Dir => FsKind::Dir,
                    FileKind::Link => FsKind::Link,
                };
                let content = if kind == FsKind::File {
                    layer.contents.get(&f.path).cloned()
                } else {
                    None
                };
                let size = content
                    .as_ref()
                    .map_or(f.size, |c| u64::try_from(c.len()).unwrap_or(u64::MAX));
                let mtime = if kind == FsKind::Dir {
                    mtime.max(at)
                } else {
                    mtime
                };
                self.put(FsEntry {
                    path: f.path.clone(),
                    kind,
                    mode: f.mode,
                    uid: f.uid,
                    gid: f.gid,
                    size,
                    mtime: ts(mtime.min(self.now())),
                    target: f.target.clone(),
                    content,
                });
            }
            // Text that a layer changes in a file it did not otherwise list.
            for (path, text) in &layer.contents {
                if !layer.files.iter().any(|f| &f.path == path) {
                    self.rewrite(path, at, text.clone());
                }
            }
        }
        self.substitute_host();
    }

    /// Replaces the capture's host name placeholders.
    fn substitute_host(&mut self) {
        let (short, fqdn) = (
            self.host.hostname.to_ascii_lowercase(),
            self.host.fqdn.clone(),
        );
        for e in self.entries.values_mut() {
            let Some(content) = &e.content else {
                continue;
            };
            if !content.contains("@HOST") && !content.contains("@FQDN@") {
                continue;
            }
            let new = content.replace("@FQDN@", &fqdn).replace("@HOST@", &short);
            e.size = u64::try_from(new.len()).unwrap_or(u64::MAX);
            e.content = Some(new);
        }
    }

    fn build(mut self) -> Result<HostFs, WorldError> {
        self.image_files();
        render::versioned_files(&mut self);
        let accounts = render::accounts(&mut self);
        render::identity(&mut self, &accounts);
        render::packages(&mut self);
        render::homes(&mut self, &accounts);
        render::trees(&mut self, &accounts);
        render::mail(&mut self, &accounts);
        render::logs(&mut self);
        if self.entries.len() > MAX_ENTRIES {
            return Err(WorldError::Limit(format!(
                "host {} has {} filesystem entries, over {MAX_ENTRIES}",
                self.host.id,
                self.entries.len()
            )));
        }
        let users = accounts
            .users
            .iter()
            .map(|(n, u)| (u.uid, n.clone()))
            .collect();
        let groups = accounts
            .groups
            .iter()
            .map(|(n, g)| (g.gid, n.clone()))
            .collect();
        Ok(HostFs {
            entries: self.entries,
            users,
            groups,
        })
    }
}

pub(crate) fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(secs.max(0)).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// An account as the host's `passwd` lists it.
pub(crate) struct User {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home: String,
}

/// A group as the host's `group` lists it.
pub(crate) struct Group {
    pub(crate) gid: u32,
    pub(crate) members: Vec<String>,
}

/// The accounts and groups of a host, in the order their files list them.
pub(crate) struct Accounts {
    pub(crate) users: Vec<(String, User)>,
    pub(crate) lines: Vec<String>,
    pub(crate) groups: Vec<(String, Group)>,
}

impl Accounts {
    pub(crate) fn uid(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|(n, _)| n == name).map(|(_, u)| u)
    }

    pub(crate) fn gid(&self, name: &str) -> Option<u32> {
        self.groups
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, g)| g.gid)
    }
}

/// The image's and layers' accounts with those of the host added.
pub(crate) fn accounts(
    system: &HostSystem,
    image: &SystemImage,
    layers: &[(&str, &Layer, i64)],
) -> Accounts {
    let mut lines: Vec<String> = Vec::new();
    let mut users: Vec<(String, User)> = Vec::new();
    let mut groups: Vec<(String, Group)> = Vec::new();
    let stack: Vec<&Layer> = std::iter::once(&image.image.base)
        .chain(layers.iter().map(|(_, l, _)| *l))
        .collect();
    for layer in &stack {
        for line in &layer.users {
            let Some(p) = parse_passwd(line) else {
                continue;
            };
            if users.iter().any(|(n, _)| n == p.name) {
                continue;
            }
            users.push((
                p.name.to_owned(),
                User {
                    uid: p.uid,
                    gid: p.gid,
                    home: p.home.to_owned(),
                },
            ));
            lines.push(line.clone());
        }
        for line in &layer.groups {
            let Some((name, gid, members)) = parse_group(line) else {
                continue;
            };
            let members: Vec<String> = members.into_iter().map(str::to_owned).collect();
            match groups.iter_mut().find(|(n, _)| n == name) {
                Some((_, g)) => {
                    for m in members {
                        if !g.members.contains(&m) {
                            g.members.push(m);
                        }
                    }
                }
                None => groups.push((name.to_owned(), Group { gid, members })),
            }
        }
    }
    for a in &system.accounts {
        if users.iter().any(|(n, _)| n == &a.name) {
            continue;
        }
        users.push((
            a.name.clone(),
            User {
                uid: a.uid,
                gid: a.gid,
                home: a.home.clone(),
            },
        ));
        lines.push(format!(
            "{}:x:{}:{}:{}:{}:{}",
            a.name, a.uid, a.gid, a.gecos, a.home, a.shell
        ));
        if !groups.iter().any(|(n, _)| n == &a.name) {
            groups.push((
                a.name.clone(),
                Group {
                    gid: a.gid,
                    members: Vec::new(),
                },
            ));
        }
    }
    let mut seen: BTreeSet<u32> = groups.iter().map(|(_, g)| g.gid).collect();
    for extra in &system.groups {
        match groups.iter_mut().find(|(n, _)| n == &extra.name) {
            Some((_, g)) => {
                for m in &extra.members {
                    if !g.members.contains(m) {
                        g.members.push(m.clone());
                    }
                }
            }
            None => {
                let gid = extra.gid.unwrap_or_else(|| {
                    seen.iter()
                        .copied()
                        .filter(|g| *g < 60_000)
                        .max()
                        .unwrap_or(999)
                        .saturating_add(1)
                });
                seen.insert(gid);
                groups.push((
                    extra.name.clone(),
                    Group {
                        gid,
                        members: extra.members.clone(),
                    },
                ));
            }
        }
    }
    Accounts {
        users,
        lines,
        groups,
    }
}

/// The name the organisation gives a share's directory.
pub(crate) fn share_dir(kind: TreeKind, name: &str) -> String {
    let s = slug(name);
    let s = if s.is_empty() { "share".to_owned() } else { s };
    match kind {
        TreeKind::WebRoot => format!("/var/www/{s}"),
        _ => format!("/srv/samba/{s}"),
    }
}
