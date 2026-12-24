//! The files of lived-in hosts agree with each other: accounts with groups, homes and mail,
//! owners with accounts, packages with the versions the host runs and with the applications
//! it lists, log lines with the installation and the last boot, and nothing is dated after
//! the reference time.
//!
//! The files are built by [`HostFs::of`], as an integration would read them.

use std::collections::{BTreeMap, BTreeSet};

use super::{Rule, Severity, Sink, path};
use crate::hostfs::{FsKind, HostFs};
use crate::image::{PackageManager, parse_group, parse_passwd, versioned_name};
use crate::model::{Host, World};
use crate::system::{HostSystem, SystemImage};

/// Hosts whose files are rebuilt; further hosts are reported as unchecked. Building the files
/// of one host costs a few milliseconds and several megabytes.
pub const MAX_CHECKED_HOSTS: usize = 256;

/// Most findings of one kind for one host.
const PER_HOST: usize = 4;

pub(super) fn check(w: &World, sink: &mut Sink) {
    let systems = &w.content.host_systems;
    if systems.is_empty() {
        return;
    }
    let hosts: BTreeMap<&str, &Host> = w.hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    let images: BTreeMap<&str, &SystemImage> = w
        .content
        .system_images
        .iter()
        .map(|i| (i.id.as_str(), i))
        .collect();
    let mut seen = BTreeSet::new();
    for (n, system) in systems.iter().enumerate() {
        let at = |f: &str| path("host_systems", &system.id, f);
        let host = hosts.get(system.host.as_str());
        let image = images.get(system.image.as_str());
        if host.is_none() {
            sink.error(Rule::HostFiles, at("host"), "no such host");
        }
        if image.is_none() {
            sink.error(Rule::HostFiles, at("image"), "no such system image");
        }
        if !seen.insert(system.host.as_str()) {
            sink.error(Rule::HostFiles, at("host"), "a host has two systems");
        }
        let (Some(host), Some(image)) = (host, image) else {
            continue;
        };
        for layer in &system.layers {
            if !image.layers.contains_key(layer) {
                sink.error(Rule::HostFiles, at("layers"), format!("no layer {layer}"));
            }
        }
        check_logs(w, host, system, sink);
        if n >= MAX_CHECKED_HOSTS {
            sink.push(
                Rule::HostFiles,
                Severity::Info,
                "host_systems",
                format!("files of hosts past the first {MAX_CHECKED_HOSTS} were not checked"),
            );
            continue;
        }
        match HostFs::of(w, &system.host) {
            Ok(fs) => Files {
                w,
                host,
                system,
                image,
                fs: &fs,
                sink,
                count: BTreeMap::new(),
            }
            .check(),
            Err(e) => sink.error(Rule::HostFiles, at("host"), e.to_string()),
        }
    }
}

/// Boot messages follow the start of the host by at most this long.
const BOOT_WINDOW: i64 = 15 * 60;

/// Log lines are dated within the life of the host, and boot messages agree with its uptime.
fn check_logs(w: &World, host: &Host, system: &HostSystem, sink: &mut Sink) {
    let installed = host.installed.unix_seconds();
    let last_boot = host.last_boot.unix_seconds();
    let reference = w.meta.reference_time.unix_seconds();
    for stream in w.content.log_streams.iter().filter(|s| s.host == host.id) {
        let (mut early, mut late, mut after_boot) = (0usize, 0usize, 0usize);
        let mut oldest = i64::MAX;
        let mut started = false;
        for e in w
            .content
            .log_segments
            .iter()
            .filter(|s| s.stream == stream.id)
            .flat_map(|s| &s.entries)
        {
            let at = e.at.unix_seconds();
            oldest = oldest.min(at);
            early += usize::from(at < installed);
            late += usize::from(at > reference);
            if stream.boot_events.contains(&e.event) {
                after_boot += usize::from(at > last_boot.saturating_add(BOOT_WINDOW));
                started |= (last_boot..=last_boot.saturating_add(BOOT_WINDOW)).contains(&at);
            }
        }
        let mut error = |what: &str, message: String| {
            let at = path(
                "host_systems",
                &system.id,
                &format!("{what}{}", stream.path),
            );
            sink.error(Rule::HostFiles, at, message);
        };
        if early > 0 {
            error(
                "installed",
                format!("{early} lines older than the installation"),
            );
        }
        if late > 0 {
            error("reference", format!("{late} lines newer than the world"));
        }
        if after_boot > 0 {
            error(
                "uptime",
                format!("{after_boot} boot messages after the last boot"),
            );
        }
        // A file that reaches back before the last boot shows that boot.
        let missing = !stream.boot_events.is_empty()
            && oldest < last_boot.saturating_sub(BOOT_WINDOW)
            && last_boot.saturating_add(BOOT_WINDOW) <= reference
            && !started;
        if missing {
            error("uptime", "no message of the last boot".to_owned());
        }
    }
}

/// The accounts of `/etc/passwd`: uid, gid and home by name.
type Users = BTreeMap<String, (u32, u32, String)>;

/// The non-empty lines of a file of the host.
fn lines<'a>(fs: &'a HostFs, file: &str) -> Vec<&'a str> {
    fs.read(file)
        .map(|t| t.lines().filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

struct Files<'a, 'w> {
    w: &'w World,
    host: &'w Host,
    system: &'w HostSystem,
    image: &'w SystemImage,
    fs: &'a HostFs,
    sink: &'a mut Sink,
    count: BTreeMap<&'static str, usize>,
}

impl Files<'_, '_> {
    fn error(&mut self, what: &'static str, file: &str, message: String) {
        let n = self.count.entry(what).or_insert(0);
        *n += 1;
        if *n <= PER_HOST {
            let at = path("host_systems", &self.system.id, &format!("{what}{file}"));
            self.sink.error(Rule::HostFiles, at, message);
        }
    }

    fn check(mut self) {
        let (users, gids) = self.accounts();
        self.tree(&users, &gids);
        self.homes_and_mail(&users);
        if self.image.image.package_manager == PackageManager::Dpkg {
            self.packages();
            self.release_dates();
        }
    }

    /// `passwd`, `group` and `shadow` agree.
    fn accounts(&mut self) -> (Users, BTreeSet<u32>) {
        let mut groups = BTreeMap::new();
        let mut gids = BTreeSet::new();
        let mut members = Vec::new();
        let fs = self.fs;
        for line in lines(fs, "/etc/group") {
            let Some((name, gid, m)) = parse_group(line) else {
                self.error("group", "", format!("unreadable line {line:?}"));
                continue;
            };
            if groups.insert(name.to_owned(), gid).is_some() || !gids.insert(gid) {
                self.error("group", "", format!("{name} or gid {gid} is there twice"));
            }
            members.extend(m.iter().map(|x| (*x).to_owned()));
        }
        let mut users = Users::new();
        let mut uids = BTreeSet::new();
        for line in lines(fs, "/etc/passwd") {
            let Some(p) = parse_passwd(line) else {
                self.error("passwd", "", format!("unreadable line {line:?}"));
                continue;
            };
            let entry = (p.uid, p.gid, p.home.to_owned());
            if users.insert(p.name.to_owned(), entry).is_some() || !uids.insert(p.uid) {
                self.error(
                    "passwd",
                    "",
                    format!("{} or uid {} is there twice", p.name, p.uid),
                );
            }
            if !gids.contains(&p.gid) {
                self.error("passwd", "", format!("{} has no group {}", p.name, p.gid));
            }
        }
        for m in members {
            if !users.contains_key(&m) {
                self.error("group", "", format!("member {m} has no account"));
            }
        }
        let shadow: BTreeSet<&str> = lines(fs, "/etc/shadow")
            .into_iter()
            .filter_map(|l| l.split(':').next())
            .collect();
        let named: BTreeSet<&str> = users.keys().map(String::as_str).collect();
        if shadow != named {
            let differ: Vec<&&str> = shadow.symmetric_difference(&named).take(3).collect();
            self.error(
                "shadow",
                "",
                format!("shadow and passwd list other accounts: {differ:?}"),
            );
        }
        (users, gids)
    }

    /// Every entry has a parent directory, a known owner and a past time.
    fn tree(&mut self, users: &Users, gids: &BTreeSet<u32>) {
        let uids: BTreeSet<u32> = users.values().map(|(u, _, _)| *u).collect();
        let now = self.w.meta.reference_time;
        let fs = self.fs;
        for e in fs.entries() {
            if e.path != "/" {
                let parent = match e.path.rsplit_once('/') {
                    Some(("", _)) => "/",
                    Some((p, _)) => p,
                    None => "/",
                };
                if fs.resolve(parent).is_none_or(|p| p.kind != FsKind::Dir) {
                    self.error("parent", &e.path, format!("{} has no directory", e.path));
                }
            }
            if !uids.contains(&e.uid) {
                self.error(
                    "owner",
                    &e.path,
                    format!("{}: no account {}", e.path, e.uid),
                );
            }
            if !gids.contains(&e.gid) {
                self.error("owner", &e.path, format!("{}: no group {}", e.path, e.gid));
            }
            if e.mtime > now {
                self.error("time", &e.path, format!("{} is dated {}", e.path, e.mtime));
            }
        }
    }

    /// The accounts of the host have their home directory and mailbox.
    fn homes_and_mail(&mut self, users: &Users) {
        let fs = self.fs;
        let installed = self.host.installed;
        for a in &self.system.accounts {
            let Some((uid, gid, home)) = users.get(&a.name) else {
                self.error("account", "", format!("{} is not in passwd", a.name));
                continue;
            };
            if (*uid, *gid) != (a.uid, a.gid) || home != &a.home {
                self.error("account", "", format!("passwd disagrees about {}", a.name));
            }
            if a.created < installed || a.created > self.w.meta.reference_time {
                self.error(
                    "account",
                    "",
                    format!("{} created {}, outside the host's life", a.name, a.created),
                );
            }
            if fs
                .get(&a.home)
                .is_none_or(|h| h.kind != FsKind::Dir || h.uid != a.uid || h.gid != a.gid)
            {
                self.error(
                    "home",
                    &a.home,
                    format!("{} has no home of its own", a.name),
                );
            }
            let mbox = format!("/var/mail/{}", a.name);
            if fs
                .get(&mbox)
                .is_none_or(|m| m.kind != FsKind::File || m.uid != a.uid || m.size == 0)
            {
                self.error("mail", &mbox, format!("{} has no mail", a.name));
            }
        }
        // Login accounts of the image: homes of ids from 1000 exist.
        for (name, (uid, _, home)) in users {
            if (1000..65_534).contains(uid) && fs.get(home).is_none_or(|h| h.kind != FsKind::Dir) {
                self.error("home", home, format!("{name} has no home"));
            }
        }
    }

    /// Nothing is installed before the date the history gives its version.
    fn release_dates(&mut self) {
        let history = &self.image.image.history;
        let mut released = BTreeMap::new();
        for (name, version, date) in history {
            released.insert((name.clone(), version.as_str()), date.to_string());
        }
        // The kernel's history is under its captured name.
        let named = self
            .image
            .image
            .base
            .packages
            .iter()
            .filter(|p| versioned_name(&p.name, &p.version, &p.version).is_some())
            .take(4);
        for p in named {
            for (name, version, date) in history.iter().filter(|h| h.0 == p.name) {
                if let Some(renamed) = versioned_name(name, &p.version, version) {
                    released.insert((renamed, version.as_str()), date.to_string());
                }
            }
        }
        let fs = self.fs;
        for line in lines(fs, "/var/log/dpkg.log") {
            let mut words = line.split(' ');
            let (Some(day), Some(_time), Some(verb), Some(id)) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                continue;
            };
            if !matches!(verb, "install" | "upgrade") {
                continue;
            }
            let name = id.split(':').next().unwrap_or(id);
            let Some(new) = words.nth(1) else {
                continue;
            };
            if let Some(date) = released.get(&(name.to_owned(), new))
                && day < date.as_str()
            {
                self.error(
                    "release",
                    "",
                    format!("{name} {new} of {date} installed on {day}"),
                );
            }
        }
    }

    /// The package database says what the host runs, and the host's applications agree.
    fn packages(&mut self) {
        let mut installed: BTreeMap<&str, &str> = BTreeMap::new();
        let (fs, image, host, system) = (self.fs, self.image, self.host, self.system);
        let status = fs.read("/var/lib/dpkg/status").unwrap_or_default();
        for block in status.split("\n\n") {
            let field = |key: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(key))
                    .and_then(|v| v.strip_prefix(": "))
            };
            if field("Status") == Some("install ok installed")
                && let (Some(name), Some(version)) = (field("Package"), field("Version"))
            {
                installed.insert(name, version);
            }
        }
        let now = self.w.meta.reference_time;
        let names = std::iter::once(&image.image.base)
            .chain(system.layers.iter().filter_map(|l| image.layers.get(l)))
            .flat_map(|l| &l.packages);
        for p in names {
            let want = system.version_of(image, &p.name, now);
            // A package named after its version is listed under the name it has now.
            let name = want
                .and_then(|v| versioned_name(&p.name, &p.version, v))
                .unwrap_or_else(|| p.name.clone());
            let have = installed.get(name.as_str()).copied();
            if want != have {
                self.error(
                    "package",
                    "",
                    format!("{}: dpkg has {have:?}, the system runs {want:?}", p.name),
                );
            }
        }
        for app in &host.applications {
            let Some(layer) = image.layers.get(&app.product) else {
                continue;
            };
            let Some(package) = layer.version_package.as_ref().or(layer.requested.first()) else {
                continue;
            };
            let have = installed.get(package.as_str()).copied();
            if have != app.build.as_deref() {
                self.error(
                    "application",
                    "",
                    format!(
                        "{} is listed as {:?}, {package} is {have:?}",
                        app.product, app.build
                    ),
                );
            }
        }
    }
}
