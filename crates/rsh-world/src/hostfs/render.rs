//! What the world puts on top of a captured image: accounts and identity files, the package
//! database and its logs, home directories, shares, mail and logs.

use std::collections::{BTreeMap, BTreeSet};

use crate::calendar::{DAY, civil_from_days};
use crate::image::{ImagePackage, Layer, versioned_name};
use crate::logfmt::{boot_before, daemon_pid, format_time, render_line, rfc3339_offset};
use crate::model::{FileEntry, HostRole, LogEntry, LogStream, MailParty, ShellFile, TreeKind};
use crate::system::{PackageRun, RunKind};

use super::{
    Accounts, Builder, FsEntry, FsKind, MAX_ENTRIES, accounts as merged, share_dir, stable, ts,
};

/// Largest number of lines of one rendered log file.
const MAX_LOG_LINES: usize = 50_000;
/// Most package runs written to the logs; a host has a handful.
const MAX_RUNS: usize = 256;
/// Largest number of addresses in one `To` or `Cc` header.
const MAX_HEADER_ADDRESSES: usize = 100;
/// Largest rendered mailbox, bytes.
const MAX_MBOX: usize = 1 << 20;

/// The accounts of the host: those of the image and its layers, then the added ones.
pub(super) fn accounts(b: &mut Builder<'_>) -> Accounts {
    merged(b.system, b.image, &b.layers)
}

fn local_days(at: i64, offset_minutes: i64) -> i64 {
    at.saturating_add(offset_minutes.saturating_mul(60))
        .div_euclid(DAY)
}

fn offset_at(b: &Builder<'_>, at: i64) -> i64 {
    b.world.organisation.calendar.zone.offset_minutes_at(at)
}

fn local_time(b: &Builder<'_>, fmt: &str, at: i64) -> String {
    format_time(fmt, at, offset_at(b, at))
}

/// The captured text of `path` as the layers leave it.
fn image_text(b: &Builder<'_>, path: &str) -> Option<String> {
    b.entry(path).and_then(|e| e.content.clone())
}

/// `passwd`, `group`, `shadow`, the host's own name and address files, and the configuration
/// of its services.
pub(super) fn identity(b: &mut Builder<'_>, accounts: &Accounts) {
    let installed = b.host.installed.unix_seconds();
    let changed = b
        .system
        .accounts
        .iter()
        .map(|a| a.created.unix_seconds())
        .max()
        .unwrap_or(installed);
    let shadow_gid = accounts.gid("shadow").unwrap_or(42);
    let passwd: String = accounts.lines.iter().map(|l| format!("{l}\n")).collect();
    let group: String = accounts
        .groups
        .iter()
        .map(|(n, g)| format!("{n}:x:{}:{}\n", g.gid, g.members.join(",")))
        .collect();
    let gshadow: String = accounts
        .groups
        .iter()
        .map(|(n, g)| {
            let lock = if g.gid >= 1000 { "!" } else { "*" };
            format!("{n}:{lock}::{}\n", g.members.join(","))
        })
        .collect();
    let shadow = shadow_file(b, accounts);
    b.file("/etc/passwd", 0o644, 0, 0, changed, passwd);
    b.file("/etc/group", 0o644, 0, 0, changed, group);
    b.file("/etc/shadow", 0o640, 0, shadow_gid, changed, shadow);
    b.file("/etc/gshadow", 0o640, 0, shadow_gid, changed, gshadow);

    let short = b.host.hostname.to_ascii_lowercase();
    let fqdn = b.host.fqdn.clone();
    b.file(
        "/etc/hostname",
        0o644,
        0,
        0,
        installed,
        format!("{short}\n"),
    );
    let ip6 = b.host.addresses.iter().any(|a| a.ip6.is_some());
    let mut hosts = format!("127.0.0.1\tlocalhost\n127.0.1.1\t{fqdn}\t{short}\n");
    if ip6 {
        hosts.push_str("::1\tlocalhost ip6-localhost ip6-loopback\n");
    }
    b.file("/etc/hosts", 0o644, 0, 0, installed, hosts);
    let resolv = resolv_conf(b);
    b.file("/etc/resolv.conf", 0o644, 0, 0, installed, resolv);
    let interfaces = interfaces_file(b);
    b.file(
        "/etc/network/interfaces",
        0o644,
        0,
        0,
        installed,
        interfaces,
    );
    b.file("/etc/machine-id", 0o444, 0, 0, installed, {
        let d =
            rsh_core::Sha256Digest::of(format!("{}\0{}", b.world.meta.id, b.host.fqdn).as_bytes());
        let mut s: String = d.0.iter().take(16).map(|x| format!("{x:02x}")).collect();
        s.push('\n');
        s
    });
    let zone = b.world.organisation.calendar.zone.iana.clone();
    let zonefile = format!("/usr/share/zoneinfo/{zone}");
    if b.entry(&zonefile).is_some() {
        b.put(FsEntry {
            path: "/etc/localtime".into(),
            kind: FsKind::Link,
            mode: 0o777,
            uid: 0,
            gid: 0,
            size: u64::try_from(zonefile.len()).unwrap_or(0),
            mtime: ts(installed),
            target: Some(zonefile),
            content: None,
        });
    }
    if b.entry("/etc/timezone").is_some() {
        b.rewrite("/etc/timezone", installed, format!("{zone}\n"));
    }
    if b.entry("/etc/mailname").is_some() {
        b.rewrite("/etc/mailname", installed, format!("{fqdn}\n"));
    }
    if b.entry("/etc/debian_version").is_some()
        && let Some(v) = package_version(b, "base-files")
    {
        let release = debian_release(&v);
        let at = b.last_run();
        b.rewrite("/etc/debian_version", at, format!("{release}\n"));
    }
    postfix(b, &fqdn, ip6);
    samba(b);
    aliases(b, accounts);
}

/// The content of `/etc/debian_version` that a `base-files` version ships: `13.8+deb13u1` is
/// Debian 13.1, and the first upload of a release (`13.8`) is 13.0. Read from the pinned
/// `debian:trixie` images of 2026-01-12, 2025-09-08 and 2025-08-11 and from the capture.
/// Other forms keep their upstream part.
fn debian_release(base_files: &str) -> String {
    let (upstream, suffix) = base_files
        .split_once('+')
        .map_or((base_files, ""), |(u, s)| (u, s));
    let major = upstream.split_once('.').map_or(upstream, |(m, _)| m);
    match suffix.strip_prefix(&format!("deb{major}u")) {
        Some(minor) if !minor.is_empty() && minor.bytes().all(|c| c.is_ascii_digit()) => {
            format!("{major}.{minor}")
        }
        _ if upstream == "13.8" => "13.0".to_owned(),
        _ => upstream.to_owned(),
    }
}

fn shadow_file(b: &Builder<'_>, accounts: &Accounts) -> String {
    let installed_day = local_days(b.host.installed.unix_seconds(), 0);
    let mut captured: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let stack = std::iter::once(&b.image.image.base).chain(b.layers.iter().map(|(_, l, _)| *l));
    for layer in stack {
        for line in &layer.shadow {
            let fields: Vec<&str> = line.split(':').collect();
            if let Some(name) = fields.first() {
                captured.insert(name, fields.clone());
            }
        }
    }
    let mut out = String::new();
    for (name, _) in &accounts.users {
        if let Some(account) = b.system.accounts.iter().find(|a| &a.name == name) {
            let day = local_days(account.created.unix_seconds(), 0);
            let secret = account.password_hash.clone().unwrap_or_else(|| "!".into());
            out.push_str(&format!("{name}:{secret}:{day}:0:99999:7:::\n"));
        } else if let Some(fields) = captured.get(name.as_str()) {
            // The captured line, dated at the host's installation.
            let mut fields: Vec<String> = fields.iter().map(|f| (*f).to_owned()).collect();
            if let Some(day) = fields.get_mut(2)
                && !day.is_empty()
            {
                *day = installed_day.to_string();
            }
            out.push_str(&fields.join(":"));
            out.push('\n');
        } else {
            out.push_str(&format!("{name}:!:{installed_day}::::::\n"));
        }
    }
    out
}

/// The name servers a host asks: the domain controllers of its site, else the gateway of its
/// subnet.
fn resolv_conf(b: &Builder<'_>) -> String {
    let mut servers: Vec<String> = b
        .world
        .hosts
        .iter()
        .filter(|h| {
            h.role == HostRole::DomainController && h.site == b.host.site && h.id != b.host.id
        })
        .filter_map(|h| h.addresses.first().map(|a| a.ip.to_string()))
        .collect();
    if servers.is_empty()
        && let Some(a) = b.host.addresses.first()
        && let Some(s) = b
            .world
            .address_plan
            .subnets
            .iter()
            .find(|s| s.id == a.subnet)
    {
        servers.push(s.gateway.to_string());
    }
    servers.truncate(3);
    // A host with IPv6 also names the first domain controller of its site by that address.
    if b.host.addresses.iter().any(|a| a.ip6.is_some())
        && let Some(ip6) = b
            .world
            .hosts
            .iter()
            .filter(|h| {
                h.role == HostRole::DomainController && h.site == b.host.site && h.id != b.host.id
            })
            .find_map(|h| h.addresses.first().and_then(|a| a.ip6))
    {
        // The resolver library reads three servers at most.
        servers.truncate(2);
        servers.push(ip6.to_string());
    }
    let mut out = format!("search {}\n", b.host.dns_domain);
    for s in servers {
        out.push_str(&format!("nameserver {s}\n"));
    }
    out
}

fn interfaces_file(b: &Builder<'_>) -> String {
    // The captured header, then the stanzas the installer writes (assumed).
    let mut out = image_text(b, "/etc/network/interfaces").unwrap_or_default();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\nauto lo\niface lo inet loopback\n");
    for a in &b.host.addresses {
        let Some(s) = b
            .world
            .address_plan
            .subnets
            .iter()
            .find(|s| s.id == a.subnet)
        else {
            continue;
        };
        out.push_str(&format!(
            "\nallow-hotplug {0}\niface {0} inet static\n\taddress {1}/{2}\n\tgateway {3}\n",
            a.interface,
            a.ip,
            s.network.prefix(),
            s.gateway
        ));
        if let (Some(ip6), Some(net6)) = (a.ip6, s.network6) {
            let gateway = std::net::Ipv6Addr::from(u128::from(net6.network()).saturating_add(1));
            out.push_str(&format!(
                "\niface {} inet6 static\n\taddress {ip6}/{}\n\tgateway {gateway}\n",
                a.interface,
                net6.prefix()
            ));
        }
    }
    out
}

fn postfix(b: &mut Builder<'_>, fqdn: &str, ip6: bool) {
    let path = "/etc/postfix/main.cf";
    let Some(text) = image_text(b, path) else {
        return;
    };
    let mail_server = b.host.role == HostRole::MailServer;
    let mail_domain = b.world.domains.mail.clone();
    let mut out = String::new();
    for line in text.lines() {
        let key = line.split('=').next().unwrap_or_default().trim();
        match key {
            "myhostname" => out.push_str(&format!("myhostname = {fqdn}\n")),
            "inet_protocols" if ip6 => out.push_str("inet_protocols = all\n"),
            "mydestination" if mail_server => {
                out.push_str(&format!("{}, {mail_domain}\n", line.trim_end()));
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    let at = b.last_run();
    b.rewrite(path, at, out);
}

/// The organisation's workgroup and the shares of the host's file trees.
fn samba(b: &mut Builder<'_>) {
    let path = "/etc/samba/smb.conf";
    let Some(text) = image_text(b, path) else {
        return;
    };
    let workgroup = b.world.domains.netbios.to_ascii_uppercase();
    let mut out = String::new();
    for line in text.lines() {
        let key = line.split('=').next().unwrap_or_default().trim();
        if key == "workgroup" {
            out.push_str(&format!("   workgroup = {workgroup}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    for t in b.world.content.file_trees.iter() {
        if t.host != b.host.id || t.kind != TreeKind::Share {
            continue;
        }
        out.push_str(&format!(
            "\n[{}]\n   path = {}\n   browseable = yes\n   read only = no\n",
            t.name,
            share_dir(t.kind, &t.name)
        ));
        if let Some(group) = t.department.as_ref().and_then(|d| {
            b.world
                .departments
                .iter()
                .find(|x| &x.id == d)
                .map(|x| crate::generate::system::group_name(&x.name))
        }) {
            out.push_str(&format!("   valid users = @{group}\n"));
        }
    }
    let at = b.last_run();
    b.rewrite(path, at, out);
}

/// `root`'s mail goes to the host's first administrator.
fn aliases(b: &mut Builder<'_>, accounts: &Accounts) {
    let path = "/etc/aliases";
    let Some(mut text) = image_text(b, path) else {
        return;
    };
    let admin = b
        .world
        .admin_relations
        .iter()
        .filter(|r| r.host == b.host.id)
        .filter_map(|r| b.world.people.iter().find(|p| p.id == r.person))
        .map(|p| p.admin_account.clone().unwrap_or_else(|| p.account.clone()))
        .find(|a| accounts.uid(a).is_some());
    let Some(admin) = admin else {
        return;
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("root: {admin}\n"));
    let at = b.last_run();
    b.rewrite(path, at, text);
}

/// Most packages named after their version that are followed, and most versions of one: a
/// world from a file cannot multiply one by the other and by the files without bound.
const MAX_RENAMED: usize = 4;
const MAX_VERSIONS: usize = 32;

/// One version that the host has had of a package named after its version.
struct Renamed {
    /// Name in the image, which its history and file list are under.
    source: String,
    name: String,
    version: String,
    /// What follows the kind of package in the captured and in this name
    /// (`6.12.118+deb13-amd64`), as its file paths hold it.
    release: Option<(String, String)>,
    /// The run that installed it.
    at: i64,
}

/// Every version of the packages of the base named after their version, oldest first: a
/// later one is installed beside the earlier ones.
fn renamed_packages(b: &Builder<'_>) -> Vec<Renamed> {
    let release = |name: &str| {
        name.find(|c: char| c.is_ascii_digit())
            .and_then(|at| name.get(at..))
            .map(str::to_owned)
    };
    let mut out: Vec<Renamed> = Vec::new();
    let named = b
        .image
        .image
        .base
        .packages
        .iter()
        .filter(|p| versioned_name(&p.name, &p.version, &p.version).is_some())
        .take(MAX_RENAMED);
    for p in named {
        let mut versions = 0;
        let mut last = None;
        for run in &b.system.runs {
            if !matches!(run.kind, RunKind::Install | RunKind::Upgrade) || versions >= MAX_VERSIONS
            {
                continue;
            }
            let Some(v) = b.image.image.version_at(&p.name, run.as_of) else {
                continue;
            };
            if last == Some(v) || out.iter().any(|r| r.source == p.name && r.version == v) {
                continue;
            }
            last = Some(v);
            versions += 1;
            let Some(name) = versioned_name(&p.name, &p.version, v) else {
                continue;
            };
            out.push(Renamed {
                source: p.name.clone(),
                release: release(&p.name).zip(release(&name)),
                name,
                version: v.to_owned(),
                at: run.at.unix_seconds(),
            });
        }
    }
    out
}

/// The files of the base that belong to a package named after its version, under the name
/// of each version the host has: `/boot/vmlinuz-...`, `/usr/lib/modules/...`.
pub(super) fn versioned_files(b: &mut Builder<'_>) {
    let renamed = renamed_packages(b);
    let mut originals: BTreeMap<&str, Vec<FsEntry>> = BTreeMap::new();
    for r in &renamed {
        let Some((from, _)) = &r.release else {
            continue;
        };
        originals.entry(r.source.as_str()).or_insert_with(|| {
            b.image
                .image
                .base
                .files
                .iter()
                .filter(|f| f.path.contains(from.as_str()))
                .filter_map(|f| b.entry(&f.path).cloned())
                .collect()
        });
    }
    let mut put = Vec::new();
    for r in &renamed {
        let Some((from, to)) = &r.release else {
            continue;
        };
        let released = b
            .image
            .image
            .history
            .iter()
            .find(|(n, v, _)| n == &r.source && v == &r.version)
            .map_or(i64::MAX, |(_, _, d)| d.midnight_utc() - DAY);
        for e in originals.get(r.source.as_str()).into_iter().flatten() {
            if put.len() >= MAX_ENTRIES {
                break;
            }
            let mut e = e.clone();
            e.path = e.path.replace(from.as_str(), to);
            e.mtime = ts(if e.kind == FsKind::Dir {
                r.at
            } else {
                released.min(r.at)
            });
            put.push(e);
        }
    }
    let gone: Vec<String> = originals
        .values()
        .flatten()
        .map(|e| e.path.clone())
        .collect();
    for path in gone {
        b.remove(&path);
    }
    for e in put {
        b.put(e);
    }
}

/// The packages present on the host, with their version and whether only their
/// configuration files remain.
fn installed_packages(b: &Builder<'_>) -> Vec<(ImagePackage, bool)> {
    let removed: BTreeSet<&str> = b
        .layers
        .iter()
        .flat_map(|(_, l, _)| l.removed_packages.iter().map(String::as_str))
        .collect();
    let mut out: Vec<(ImagePackage, bool)> = Vec::new();
    let renamed = renamed_packages(b);
    let stack: Vec<&Layer> = std::iter::once(&b.image.image.base)
        .chain(b.layers.iter().map(|(_, l, _)| *l))
        .collect();
    for (index, layer) in stack.iter().enumerate() {
        for p in &layer.packages {
            if out.iter().any(|(q, _)| q.name == p.name) {
                continue;
            }
            if index == 0 && renamed.iter().any(|r| r.source == p.name) {
                for r in renamed.iter().filter(|r| r.source == p.name) {
                    let mut p = p.clone();
                    p.name.clone_from(&r.name);
                    p.version.clone_from(&r.version);
                    out.push((p, false));
                }
                continue;
            }
            let mut p = p.clone();
            let layer_id = index
                .checked_sub(1)
                .and_then(|i| b.layers.get(i))
                .map(|(id, _, _)| *id);
            if let Some(v) = version_for(b, &p.name, layer_id) {
                p.version = v;
            }
            let gone = removed.contains(p.name.as_str());
            out.push((p, gone));
        }
    }
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    out
}

/// The newest run that installed or upgraded a package of the base (`None`) or of a layer.
fn run_of<'a>(b: &'a Builder<'_>, layer: Option<&str>) -> Option<&'a PackageRun> {
    b.system
        .runs
        .iter()
        .filter(|r| match (&r.kind, layer) {
            (RunKind::Upgrade, _) => true,
            (RunKind::Install, None) => true,
            (RunKind::Add(a), Some(l)) => a == l,
            _ => false,
        })
        .max_by_key(|r| r.at)
}

fn version_for(b: &Builder<'_>, name: &str, layer: Option<&str>) -> Option<String> {
    let run = run_of(b, layer)?;
    b.image.image.version_at(name, run.as_of).map(str::to_owned)
}

/// The version of an installed package.
pub(super) fn package_version(b: &Builder<'_>, name: &str) -> Option<String> {
    installed_packages(b)
        .into_iter()
        .find(|(p, gone)| p.name == name && !gone)
        .map(|(p, _)| p.version)
}

/// The package database and the logs of the runs that built it.
pub(super) fn packages(b: &mut Builder<'_>) {
    if b.image.image.package_manager != crate::image::PackageManager::Dpkg {
        return;
    }
    let installed = installed_packages(b);
    let mut status = String::new();
    for (p, gone) in &installed {
        let state = if *gone {
            "deinstall ok config-files"
        } else {
            "install ok installed"
        };
        status.push_str(&format!(
            "Package: {}\nStatus: {state}\nPriority: {}\n",
            p.name, p.priority
        ));
        if !p.section.is_empty() {
            status.push_str(&format!("Section: {}\n", p.section));
        }
        status.push_str(&format!(
            "Installed-Size: {}\nMaintainer: {}\nArchitecture: {}\n",
            p.installed_size, p.maintainer, p.architecture
        ));
        if !p.multi_arch.is_empty() {
            status.push_str(&format!("Multi-Arch: {}\n", p.multi_arch));
        }
        status.push_str(&format!("Version: {}\n", p.version));
        for (field, value) in [
            ("Provides", &p.provides),
            ("Depends", &p.depends),
            ("Pre-Depends", &p.pre_depends),
        ] {
            if !value.is_empty() {
                status.push_str(&format!("{field}: {value}\n"));
            }
        }
        status.push_str(&format!("Description: {}\n\n", p.summary));
    }
    let at = b.last_run();
    file_lists(b, &installed);
    b.file("/var/lib/dpkg/status", 0o644, 0, 0, at, status);
    let (dpkg, apt) = run_logs(b);
    b.file("/var/log/dpkg.log", 0o644, 0, 0, at, dpkg);
    b.file("/var/log/apt/history.log", 0o644, 0, 0, at, apt);
}

/// `/var/lib/dpkg/info/<package>.list`: the paths of each package that the host has.
fn file_lists(b: &mut Builder<'_>, installed: &[(ImagePackage, bool)]) {
    let stack: Vec<(Option<&str>, &Layer)> = std::iter::once((None, &b.image.image.base))
        .chain(b.layers.iter().map(|(id, l, _)| (Some(*id), *l)))
        .collect();
    let mut lists = Vec::new();
    let renamed_all = renamed_packages(b);
    for (p, _) in installed {
        let mut paths = BTreeSet::new();
        // The package is unpacked by the run of the layer that first has it.
        let mut owner = None;
        // A renamed package is in the image under the name it was captured with.
        let renamed = renamed_all.iter().find(|r| r.name == p.name);
        let source = renamed.map_or(p.name.as_str(), |r| r.source.as_str());
        let renaming = renamed.and_then(|r| r.release.as_ref());
        for (id, layer) in &stack {
            if owner.is_none() && layer.packages.iter().any(|x| x.name == source) {
                owner = Some(*id);
            }
            for path in layer.lists.get(source).into_iter().flatten() {
                let path = match &renaming {
                    Some((from, to)) => path.replace(from.as_str(), to),
                    None => path.clone(),
                };
                let path = &path;
                if b.entry(path).is_none() {
                    continue;
                }
                let mut at = path.as_str();
                while let Some(cut) = at.rfind('/') {
                    paths.insert(at.to_owned());
                    at = at.get(..cut).unwrap_or_default();
                }
            }
        }
        let text = std::iter::once("/.")
            .chain(paths.iter().map(String::as_str))
            .fold(String::new(), |mut out, path| {
                out.push_str(path);
                out.push('\n');
                out
            });
        let name = if p.multi_arch == "same" {
            format!("{}:{}", p.name, p.architecture)
        } else {
            p.name.clone()
        };
        let at = match renamed {
            Some(r) => r.at,
            None => run_of(b, owner.flatten()).map_or(0, |r| r.at.unix_seconds()),
        };
        lists.push((name, at, text));
    }
    for (name, at, text) in lists {
        b.file(
            &format!("/var/lib/dpkg/info/{name}.list"),
            0o644,
            0,
            0,
            at,
            text,
        );
    }
}

/// What one run installs or upgrades: `(package, architecture, old version, new version)`.
struct Change {
    name: String,
    arch: String,
    old: Option<String>,
    new: String,
    requested: bool,
}

fn changes(
    b: &Builder<'_>,
    run: &PackageRun,
    present: &mut BTreeMap<String, String>,
) -> Vec<Change> {
    let layer: Option<&Layer> = match &run.kind {
        RunKind::Install => Some(&b.image.image.base),
        RunKind::Add(a) => b.image.layers.get(a),
        RunKind::Upgrade => None,
    };
    let mut out = Vec::new();
    match layer {
        Some(layer) => {
            for p in &layer.packages {
                if present.contains_key(&p.name) {
                    continue;
                }
                let new = b
                    .image
                    .image
                    .version_at(&p.name, run.as_of)
                    .unwrap_or(&p.version)
                    .to_owned();
                present.insert(p.name.clone(), new.clone());
                out.push(Change {
                    name: versioned_name(&p.name, &p.version, &new).unwrap_or(p.name.clone()),
                    arch: p.architecture.clone(),
                    old: None,
                    new,
                    requested: layer.requested.contains(&p.name),
                });
            }
        }
        None => {
            let captured: BTreeMap<&str, &ImagePackage> = std::iter::once(&b.image.image.base)
                .chain(b.layers.iter().map(|(_, l, _)| *l))
                .flat_map(|l| &l.packages)
                .map(|p| (p.name.as_str(), p))
                .collect();
            for (name, old) in present.iter_mut() {
                let Some(new) = b.image.image.version_at(name, run.as_of) else {
                    continue;
                };
                if new == old {
                    continue;
                }
                let package = captured.get(name.as_str());
                let renamed = package.and_then(|p| versioned_name(&p.name, &p.version, new));
                // A package of a new name is installed beside the old one.
                let upgraded = renamed.is_none().then(|| old.clone());
                out.push(Change {
                    name: renamed.unwrap_or_else(|| name.clone()),
                    arch: package
                        .map_or("all", |p| p.architecture.as_str())
                        .to_owned(),
                    old: upgraded,
                    new: new.to_owned(),
                    requested: false,
                });
                *old = new.to_owned();
            }
        }
    }
    out
}

/// `dpkg.log` and apt's `history.log`.
fn run_logs(b: &Builder<'_>) -> (String, String) {
    let mut dpkg = String::new();
    let mut apt = String::new();
    let mut present: BTreeMap<String, String> = BTreeMap::new();
    let now = b.now();
    // Each run looks at every package: the runs of a world from a file are bounded here.
    for run in b.system.runs.iter().take(MAX_RUNS) {
        let changes = changes(b, run, &mut present);
        if changes.is_empty() {
            continue;
        }
        let start = run.at.unix_seconds();
        let seconds = |i: usize| {
            start
                .saturating_add(i64::try_from(i).unwrap_or(i64::MAX) / 4)
                .min(now)
        };
        let line = |dpkg: &mut String, i: usize, text: String| {
            let when = local_time(b, "%Y-%m-%d %H:%M:%S", seconds(i));
            dpkg.push_str(&format!("{when} {text}\n"));
        };
        let mut i = 0usize;
        line(&mut dpkg, i, "startup archives unpack".into());
        for c in &changes {
            let id = format!("{}:{}", c.name, c.arch);
            match &c.old {
                None => {
                    line(&mut dpkg, i, format!("install {id} <none> {}", c.new));
                    line(
                        &mut dpkg,
                        i,
                        format!("status half-installed {id} {}", c.new),
                    );
                    line(&mut dpkg, i, format!("status unpacked {id} {}", c.new));
                }
                Some(old) => {
                    line(&mut dpkg, i, format!("upgrade {id} {old} {}", c.new));
                    line(&mut dpkg, i, format!("status half-configured {id} {old}"));
                    line(&mut dpkg, i, format!("status unpacked {id} {old}"));
                    line(&mut dpkg, i, format!("status half-installed {id} {old}"));
                    line(&mut dpkg, i, format!("status unpacked {id} {}", c.new));
                }
            }
            i += 1;
        }
        line(&mut dpkg, i, "startup packages configure".into());
        for c in &changes {
            let id = format!("{}:{}", c.name, c.arch);
            let old = c.old.clone().unwrap_or_else(|| "<none>".into());
            line(&mut dpkg, i, format!("configure {id} {} {old}", c.new));
            line(&mut dpkg, i, format!("status unpacked {id} {}", c.new));
            line(
                &mut dpkg,
                i,
                format!("status half-configured {id} {}", c.new),
            );
            line(&mut dpkg, i, format!("status installed {id} {}", c.new));
            i += 1;
        }
        if run.kind == RunKind::Install {
            continue;
        }
        let began = local_time(b, "%Y-%m-%d  %H:%M:%S", start);
        let ended = local_time(b, "%Y-%m-%d  %H:%M:%S", seconds(i));
        let command = match &run.kind {
            RunKind::Upgrade => "apt upgrade -y".to_owned(),
            _ => {
                let asked: Vec<&str> = changes
                    .iter()
                    .filter(|c| c.requested)
                    .map(|c| c.name.as_str())
                    .collect();
                format!("apt install -y {}", asked.join(" "))
            }
        };
        let of = |upgrades: bool| -> Vec<String> {
            changes
                .iter()
                .filter(|c| c.old.is_some() == upgrades)
                .map(|c| match &c.old {
                    Some(old) => format!("{}:{} ({old}, {})", c.name, c.arch, c.new),
                    None if c.requested => format!("{}:{} ({})", c.name, c.arch, c.new),
                    None => format!("{}:{} ({}, automatic)", c.name, c.arch, c.new),
                })
                .collect()
        };
        apt.push_str(&format!("\nStart-Date: {began}\nCommandline: {command}\n"));
        for (verb, list) in [("Install", of(false)), ("Upgrade", of(true))] {
            if !list.is_empty() {
                apt.push_str(&format!("{verb}: {}\n", list.join(", ")));
            }
        }
        apt.push_str(&format!("End-Date: {ended}\n"));
    }
    (dpkg, apt)
}

/// Home directories: the skeleton's files, the history of the accounts that have one and the
/// other files the catalogue gives them (keys, client settings).
pub(super) fn homes(b: &mut Builder<'_>, accounts: &Accounts) {
    let skeleton: Vec<(String, String, u32)> = b
        .entries_under("/etc/skel")
        .into_iter()
        .filter_map(|e| {
            let name = e.path.strip_prefix("/etc/skel/")?.to_owned();
            Some((name, e.content.clone()?, e.mode))
        })
        .collect();
    let histories: BTreeMap<String, String> = b
        .world
        .content
        .shells
        .iter()
        .filter(|s| s.host == b.host.id)
        .flat_map(|s| &s.histories)
        .map(|h| {
            let mut text = h.commands.join("\n");
            text.push('\n');
            (h.account.clone(), text)
        })
        .collect();
    let installed = b.host.installed.unix_seconds();
    for a in &b.system.accounts {
        let created = a.created.unix_seconds();
        b.dir(&a.home, 0o700, a.uid, a.gid, created);
        for (name, text, mode) in &skeleton {
            let path = format!("{}/{name}", a.home);
            b.file(&path, *mode, a.uid, a.gid, created, text.clone());
        }
    }
    for (account, history) in histories {
        let Some(user) = accounts.uid(&account) else {
            continue;
        };
        let (uid, gid, home) = (user.uid, user.gid, user.home.clone());
        let last =
            b.now() - i64::try_from(stable(&[&b.host.fqdn, &account], 3 * 86_400)).unwrap_or(0);
        let last = last.max(installed);
        let path = format!("{home}/.bash_history");
        b.file(&path, 0o600, uid, gid, last, history);
    }
    let files: Vec<&ShellFile> = b
        .world
        .content
        .shells
        .iter()
        .filter(|s| s.host == b.host.id)
        .flat_map(|s| &s.files)
        .collect();
    for f in files {
        let Some(user) = accounts.uid(&f.account) else {
            continue;
        };
        let (uid, gid, home) = (user.uid, user.gid, user.home.clone());
        let relative = f.path.split('/').collect::<Vec<_>>();
        if relative
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == ".." || c.chars().any(char::is_control))
        {
            continue;
        }
        let Some(mode) = u32::from_str_radix(&f.mode, 8)
            .ok()
            .filter(|m| *m <= 0o7777)
        else {
            continue;
        };
        // Nothing in a home is older than its account.
        let opened = b
            .system
            .accounts
            .iter()
            .find(|a| a.name == f.account)
            .map_or(installed, |a| a.created.unix_seconds());
        let at = f.created.unix_seconds().max(opened).max(installed);
        // The directories on the way are the account's own, and private.
        let mut dir = home.clone();
        for part in relative.iter().take(relative.len().saturating_sub(1)) {
            dir.push('/');
            dir.push_str(part);
            if b.entry(&dir).is_none() {
                b.dir(&dir, 0o700, uid, gid, at);
            }
        }
        let path = format!("{home}/{}", f.path);
        b.file(&path, mode, uid, gid, at, f.text.clone());
    }
}

fn tree_entry(
    b: &mut Builder<'_>,
    root: &str,
    e: &FileEntry,
    owner: (u32, u32),
    modes: (u32, u32),
) {
    let rel = e.path.trim_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == ".." || c.chars().any(char::is_control))
    {
        return;
    }
    let path = format!("{root}/{rel}");
    let modified = e.modified.unix_seconds().min(b.now());
    b.parents(&path, modified);
    let (kind, mode, size, content) = match e.kind {
        crate::model::EntryKind::Dir => (FsKind::Dir, modes.0, 4096, None),
        crate::model::EntryKind::File => (FsKind::File, modes.1, e.size, e.text.clone()),
    };
    let size = content
        .as_ref()
        .map_or(size, |c| u64::try_from(c.len()).unwrap_or(u64::MAX));
    b.put(FsEntry {
        path,
        kind,
        mode,
        uid: owner.0,
        gid: owner.1,
        size,
        mtime: ts(modified),
        target: None,
        content,
    });
}

/// The shares, home trees and web roots the world keeps on the host.
pub(super) fn trees(b: &mut Builder<'_>, accounts: &Accounts) {
    let world = b.world;
    for t in world
        .content
        .file_trees
        .iter()
        .filter(|t| t.host == b.host.id)
    {
        let owner_of = |id: Option<&crate::model::PersonId>| -> Option<(u32, u32)> {
            let p = world.people.iter().find(|p| Some(&p.id) == id)?;
            let name = p
                .admin_account
                .clone()
                .filter(|a| accounts.uid(a).is_some());
            let user = accounts.uid(name.as_deref().unwrap_or(&p.account))?;
            Some((user.uid, user.gid))
        };
        match t.kind {
            TreeKind::Share => {
                let gid = t
                    .department
                    .as_ref()
                    .and_then(|d| world.departments.iter().find(|x| &x.id == d))
                    .and_then(|d| accounts.gid(&crate::generate::system::group_name(&d.name)))
                    .unwrap_or(0);
                let root = share_dir(t.kind, &t.name);
                let at = b.host.installed.unix_seconds();
                b.dir(&root, 0o2770, 0, gid, at);
                for e in &t.entries {
                    let uid = owner_of(e.owner.as_ref()).map_or(0, |o| o.0);
                    tree_entry(b, &root, e, (uid, gid), (0o2770, 0o660));
                }
            }
            TreeKind::Home => {
                let Some(person) = world
                    .people
                    .iter()
                    .find(|p| Some(&p.id) == t.owner.as_ref())
                else {
                    continue;
                };
                let account = accounts.uid(&person.account);
                let (root, owner) = match account {
                    Some(u) => (u.home.clone(), (u.uid, u.gid)),
                    None => (
                        format!("/srv/samba/homes/{}", crate::text::slug(&person.account)),
                        (0, 0),
                    ),
                };
                let at = person
                    .account_created
                    .unix_seconds()
                    .max(b.host.installed.unix_seconds());
                b.dir(&root, 0o700, owner.0, owner.1, at);
                for e in &t.entries {
                    tree_entry(b, &root, e, owner, (0o700, 0o600));
                }
            }
            TreeKind::WebRoot => {
                let user = accounts.uid("www-data").map_or((0, 0), |u| (u.uid, u.gid));
                let root = share_dir(t.kind, &t.name);
                let at = b.host.installed.unix_seconds();
                b.dir(&root, 0o755, user.0, user.1, at);
                for e in &t.entries {
                    tree_entry(b, &root, e, user, (0o755, 0o644));
                }
            }
        }
    }
}

/// `Thu Dec 24 04:02:06 2026`, as the `From ` line of an mbox has it.
fn asctime(b: &Builder<'_>, at: i64) -> String {
    let offset = offset_at(b, at);
    let local = at.saturating_add(offset.saturating_mul(60));
    let days = local.div_euclid(DAY);
    let (year, _, _) = civil_from_days(days);
    format!("{} {year}", format_time("%a %b %e %H:%M:%S", at, offset))
}

/// `Thu, 24 Dec 2026 04:02:06 +0000 (UTC)`.
fn rfc5322(b: &Builder<'_>, at: i64) -> String {
    let offset = offset_at(b, at);
    let mut s = format_time("%a, %e %b %Y %H:%M:%S %z", at, offset);
    // Days are not padded in message headers.
    s = s.replacen(",  ", ", ", 1);
    if offset == 0 {
        s.push_str(" (UTC)");
    }
    s
}

struct Message {
    at: i64,
    text: String,
    /// Identifier the delivery agent logs.
    queue: String,
    /// Envelope sender.
    from: String,
    /// The submitting user of a local message, `None` for one received over SMTP.
    uid: Option<u32>,
    /// `Message-Id` header, with its angle brackets.
    message_id: String,
}

/// The mail transport of the captured system, which decides the form of messages and logs.
enum Transport {
    Postfix,
    /// Exim and its version.
    Exim(String),
}

/// `width` base-62 digits of `value`, as Exim writes the parts of a message identifier.
fn base62(mut value: u64, width: usize) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = vec!['0'; width];
    for slot in out.iter_mut().rev() {
        let digit = usize::try_from(value % 62).unwrap_or(0);
        *slot = char::from(DIGITS.get(digit).copied().unwrap_or(b'0'));
        value /= 62;
    }
    out.into_iter().collect()
}

/// An Exim 4.97+ message identifier: time, process and part of a second.
fn exim_id(at: i64, seed: &str) -> String {
    format!(
        "{}-{}-{}",
        base62(u64::try_from(at).unwrap_or(0), 6),
        base62(300 + stable(&[seed, "pid"], 60_000), 11),
        base62(stable(&[seed, "fraction"], 500_000), 4),
    )
}

/// One local message, as the delivery agent of the captured system appends it.
#[allow(clippy::too_many_arguments)]
fn local_message(
    b: &Builder<'_>,
    transport: &Transport,
    at: i64,
    from: &str,
    to: &str,
    from_uid: u32,
    queue: &str,
    subject: &str,
    body: &str,
) -> Message {
    let short = b.host.hostname.to_ascii_lowercase();
    let fqdn = &b.host.fqdn;
    let date = rfc5322(b, at);
    let body = mbox_body(body);
    let (text, queue, message_id) = match transport {
        Transport::Exim(version) => {
            let id = exim_id(at, queue);
            let date = date.trim_end_matches(" (UTC)");
            let message_id = format!("<E{id}@{fqdn}>");
            let text = format!(
                "From {from}@{fqdn} {asctime}\nReturn-path: <{from}@{fqdn}>\nEnvelope-to: {to}@{fqdn}\n\
                 Delivery-date: {date}\nReceived: from {from} by {fqdn} with local (Exim {version})\n\
                 \t(envelope-from <{from}@{fqdn}>)\n\tid {id}\n\tfor {to}@{fqdn};\n\t{date}\n\
                 Subject: {subject}\nMessage-Id: {message_id}\nFrom: {from} <{from}@{fqdn}>\n\
                 Date: {date}\n\n{body}\n\n",
                asctime = asctime(b, at),
            );
            (text, id, message_id)
        }
        Transport::Postfix => {
            let id_date = local_time(b, "%Y%m%d%H%M%S", at);
            let message_id = format!("<{id_date}.{queue}@{fqdn}>");
            let text = format!(
                "From {from}@{short}  {asctime}\nReturn-Path: <{from}@{fqdn}>\nX-Original-To: {to}\n\
                 Delivered-To: {to}@{fqdn}\nReceived: by {fqdn} (Postfix, from userid {from_uid})\n\
                 \tid {queue}; {date}\nSubject: {subject}\n\
                 Message-Id: {message_id}\nDate: {date}\nFrom: {from} <{from}@{fqdn}>\n\n\
                 {body}\n\n",
                asctime = asctime(b, at),
            );
            (text, queue.to_owned(), message_id)
        }
    };
    Message {
        at,
        text,
        queue,
        from: from.to_owned(),
        uid: Some(from_uid),
        message_id,
    }
}

/// `From ` at the start of a line would begin another message.
fn mbox_body(body: &str) -> String {
    body.trim_end()
        .split('\n')
        .map(|l| {
            if l.starts_with("From ") {
                format!(">{l}")
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the delivery agent logged of the messages in the mailboxes: `(time, line)`.
fn delivery_log(
    b: &Builder<'_>,
    transport: &Transport,
    delivered: &[(String, Message)],
) -> Vec<(i64, String)> {
    let installed = b.host.installed.unix_seconds();
    let fqdn = &b.host.fqdn;
    let short = b.host.hostname.to_ascii_lowercase();
    // One message of several recipients has one identifier and one set of queue lines.
    let mut queued: BTreeMap<(i64, &str), Vec<(&str, &Message)>> = BTreeMap::new();
    for (account, m) in delivered {
        if m.at >= installed && m.at <= b.now() {
            queued
                .entry((m.at, m.queue.as_str()))
                .or_default()
                .push((account.as_str(), m));
        }
    }
    let mut out = Vec::new();
    for ((at, queue), recipients) in queued {
        let Some((_, m)) = recipients.first() else {
            continue;
        };
        let size = m.text.len();
        let from = &m.from;
        match transport {
            Transport::Exim(_) => {
                let time = local_time(b, "%Y-%m-%d %H:%M:%S", at);
                let mut line = |text: String| out.push((at, format!("{time} {queue} {text}")));
                line(format!("<= {from}@{fqdn} U={from} P=local S={size}"));
                for (account, _) in &recipients {
                    line(format!(
                        "=> {account} <{account}@{fqdn}> R=local_user T=mail_spool"
                    ));
                }
                line("Completed".to_owned());
            }
            Transport::Postfix => {
                // The daemons that stay: their process numbers last until the next boot.
                let master = daemon_pid(fqdn, "mail", boot_before(b.host, at));
                let (pickup, qmgr) = (master + 1, master + 2);
                // The others are started for the message.
                let other =
                    |what: &str| u64::from(master) + 3 + stable(&[fqdn, queue, what], 20_000);
                let time = local_time(b, "%Y-%m-%dT%H:%M:%S", at);
                let zone = rfc3339_offset(offset_at(b, at));
                let mut micros = stable(&[fqdn, queue], 900_000);
                let mut line = |daemon: &str, pid: u64, text: String| {
                    micros += 137;
                    out.push((
                        at,
                        format!("{time}.{micros:06}{zone} {short} postfix/{daemon}[{pid}]: {text}"),
                    ));
                };
                let message_id = &m.message_id;
                let smtpd = other("smtpd");
                match m.uid {
                    Some(uid) => line(
                        "pickup",
                        u64::from(pickup),
                        format!("{queue}: uid={uid} from=<{from}>"),
                    ),
                    None => {
                        line("smtpd", smtpd, "connect from localhost[127.0.0.1]".into());
                        line(
                            "smtpd",
                            smtpd,
                            format!("{queue}: client=localhost[127.0.0.1]"),
                        );
                    }
                }
                line(
                    "cleanup",
                    other("cleanup"),
                    format!("{queue}: message-id={message_id}"),
                );
                let sender = if m.uid.is_some() {
                    format!("{from}@{fqdn}")
                } else {
                    from.clone()
                };
                let n = recipients.len();
                line(
                    "qmgr",
                    u64::from(qmgr),
                    format!("{queue}: from=<{sender}>, size={size}, nrcpt={n} (queue active)"),
                );
                for (account, _) in &recipients {
                    let original = if m.uid.is_some() {
                        format!(", orig_to=<{account}>")
                    } else {
                        String::new()
                    };
                    line(
                        "local",
                        other("local"),
                        format!(
                            "{queue}: to=<{account}@{fqdn}>{original}, relay=local, delay=0.05, delays=0.03/0.01/0/0, dsn=2.0.0, status=sent (delivered to mailbox)"
                        ),
                    );
                }
                line("qmgr", u64::from(qmgr), format!("{queue}: removed"));
                if m.uid.is_none() {
                    line(
                        "smtpd",
                        smtpd,
                        format!(
                            "disconnect from localhost[127.0.0.1] ehlo=1 mail=1 rcpt={n} data=1 quit=1 commands={}",
                            n + 4
                        ),
                    );
                }
            }
        }
    }
    out
}

/// The mail spool of every account that has mail: the host's own messages and, on a mail
/// server, the organisation's mail delivered to the account's owner. The delivery agent's
/// log is written from the same messages.
pub(super) fn mail(b: &mut Builder<'_>, accounts: &Accounts) {
    let postfix = b.layers.iter().any(|(id, _, _)| {
        b.image
            .layers
            .get(*id)
            .is_some_and(|l| l.packages.iter().any(|p| p.name == "postfix"))
    });
    let exim = package_version(b, "exim4-daemon-light").map(|v| {
        let v = v.split_once(':').map_or(v.as_str(), |(_, rest)| rest);
        Transport::Exim(v.split('-').next().unwrap_or(v).to_owned())
    });
    let transport = match exim {
        Some(exim) if !postfix => exim,
        _ => Transport::Postfix,
    };
    let now = b.now();
    let mail_gid = accounts.gid("mail").unwrap_or(8);
    let mut boxes: BTreeMap<String, Vec<Message>> = BTreeMap::new();
    for m in &b.system.mail {
        let at = m.at.unix_seconds();
        let from_uid = accounts.uid(&m.from).map_or(0, |u| u.uid);
        let message = local_message(
            b,
            &transport,
            at,
            &m.from,
            &m.account,
            from_uid,
            &m.queue_id,
            &m.subject,
            &m.body,
        );
        boxes.entry(m.account.clone()).or_default().push(message);
    }
    if b.host.role == HostRole::MailServer && postfix {
        organisation_mail(b, &mut boxes);
    }
    b.dir(
        "/var/mail",
        0o2775,
        0,
        mail_gid,
        b.host.installed.unix_seconds(),
    );
    let mode = match transport {
        Transport::Exim(_) => 0o660,
        Transport::Postfix => 0o600,
    };
    let mut delivered: Vec<(String, Message)> = Vec::new();
    for (account, mut messages) in boxes {
        let Some(user) = accounts.uid(&account) else {
            continue;
        };
        let uid = user.uid;
        messages.sort_by_key(|m| m.at);
        let mut out = String::new();
        let mut last = b.host.installed.unix_seconds();
        // The newest messages win when the spool is over its bound.
        let mut size = 0usize;
        let mut first = messages.len();
        for (i, m) in messages.iter().enumerate().rev() {
            size = size.saturating_add(m.text.len());
            if size > MAX_MBOX {
                break;
            }
            first = i;
        }
        for m in messages.into_iter().skip(first) {
            out.push_str(&m.text);
            last = m.at;
            delivered.push((account.clone(), m));
        }
        let path = format!("/var/mail/{account}");
        b.file(&path, mode, uid, mail_gid, last.min(now), out);
    }
    let lines = delivery_log(b, &transport, &delivered);
    match transport {
        Transport::Postfix => b.mail_log = lines,
        Transport::Exim(_) => exim_log(b, accounts, lines),
    }
}

/// `/var/log/exim4/mainlog` and the day before it, rotated daily as the captured rule says.
fn exim_log(b: &mut Builder<'_>, accounts: &Accounts, mut lines: Vec<(i64, String)>) {
    let Some(uid) = accounts.uid("Debian-exim").map(|u| u.uid) else {
        return;
    };
    let gid = accounts.gid("adm").unwrap_or(4);
    bounded(&mut lines);
    let zone = &b.world.organisation.calendar.zone;
    let installed = b.host.installed.unix_seconds();
    let now = b.now();
    let mut files = rotate(lines, 1, now, |at| {
        local_days(at, zone.offset_minutes_at(at))
    });
    files.entry(0).or_insert((String::new(), installed));
    for (age, (text, last)) in files {
        let path = match age {
            0 => "/var/log/exim4/mainlog",
            1 => "/var/log/exim4/mainlog.1",
            _ => continue,
        };
        b.file(path, 0o640, uid, gid, last.min(now), text);
    }
}

/// Keeps the newest [`MAX_LOG_LINES`] of the lines, oldest first.
fn bounded(lines: &mut Vec<(i64, String)>) {
    lines.sort_by_key(|(at, _)| *at);
    if lines.len() > MAX_LOG_LINES {
        let cut = lines.len() - MAX_LOG_LINES;
        lines.drain(..cut);
    }
}

/// Messages of the organisation delivered to the accounts of this mail server.
fn organisation_mail(b: &Builder<'_>, boxes: &mut BTreeMap<String, Vec<Message>>) {
    let world = b.world;
    let owners: BTreeMap<&crate::model::PersonId, &str> = b
        .system
        .accounts
        .iter()
        .filter_map(|a| Some((a.person.as_ref()?, a.name.as_str())))
        .collect();
    let people: BTreeMap<&crate::model::PersonId, &crate::model::Person> =
        world.people.iter().map(|p| (&p.id, p)).collect();
    let address = |party: &MailParty| -> Option<(String, String)> {
        match party {
            MailParty::Person(id) => people
                .get(id)
                .map(|p| (p.display_name.clone(), p.email.clone())),
            MailParty::External { name, address } => Some((name.clone(), address.clone())),
        }
    };
    let header = |s: &str| s.replace(['\r', '\n'], " ");
    let mut deliveries = 0usize;
    for m in &world.content.messages {
        // The accounts of this host among the recipients, each once.
        let accounts: BTreeSet<&str> =
            m.to.iter()
                .chain(&m.cc)
                .filter_map(|party| match party {
                    MailParty::Person(id) => owners.get(id).copied(),
                    MailParty::External { .. } => None,
                })
                .collect();
        if accounts.is_empty() {
            continue;
        }
        let at = m.sent.unix_seconds();
        let Some((from_name, from_address)) = address(&m.from) else {
            continue;
        };
        let list = |parties: &[MailParty]| -> String {
            parties
                .iter()
                .take(MAX_HEADER_ADDRESSES)
                .filter_map(address)
                .map(|(n, a)| format!("{} <{a}>", header(&n)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let to = list(&m.to);
        let cc = list(&m.cc);
        let cc = if cc.is_empty() {
            String::new()
        } else {
            format!("Cc: {cc}\n")
        };
        for account in accounts {
            if deliveries >= MAX_LOG_LINES {
                return;
            }
            deliveries += 1;
            let date = rfc5322(b, at);
            // One message has one identifier, whoever gets it.
            let queue: String = (0..11)
                .map(|i| {
                    let n = stable(&[&m.message_id, &i.to_string()], 16);
                    char::from_digit(u32::try_from(n).unwrap_or(0), 16)
                        .unwrap_or('0')
                        .to_ascii_uppercase()
                })
                .collect();
            let text = format!(
                "From {from_address}  {asctime}\nReturn-Path: <{from_address}>\n\
                 X-Original-To: {account}\nDelivered-To: {account}@{fqdn}\n\
                 Received: from localhost (localhost [127.0.0.1])\n\
                 \tby {fqdn} (Postfix) with ESMTP id {queue}\n\
                 \tfor <{account}@{fqdn}>; {date}\n\
                 Subject: {subject}\nMessage-ID: {message_id}\nDate: {date}\n\
                 From: {from_name} <{from_address}>\nTo: {to}\n{cc}\n{body}\n\n",
                asctime = asctime(b, at),
                fqdn = b.host.fqdn,
                subject = header(&m.subject),
                message_id = header(&m.message_id),
                from_name = header(&from_name),
                to = to,
                body = mbox_body(&m.body),
            );
            boxes.entry(account.to_owned()).or_default().push(Message {
                at,
                text,
                queue,
                from: header(&from_address),
                uid: None,
                message_id: header(&m.message_id),
            });
        }
    }
}

/// The log files of the host's streams that have a line layout.
pub(super) fn logs(b: &mut Builder<'_>) {
    let world = b.world;
    let streams: Vec<&LogStream> = world
        .content
        .log_streams
        .iter()
        .filter(|s| s.host == b.host.id)
        .collect();
    let entries_of = |id: &crate::model::LogStreamId| -> Vec<&LogEntry> {
        world
            .content
            .log_segments
            .iter()
            .filter(|s| &s.stream == id)
            .flat_map(|s| &s.entries)
            .collect()
    };
    let short = b.host.hostname.to_ascii_lowercase();
    let zone = &world.organisation.calendar.zone;
    let now = b.now();
    for stream in &streams {
        // A stream without a path only fills the files that include it.
        let Some(layout) = stream.layout.as_ref().filter(|_| !stream.path.is_empty()) else {
            continue;
        };
        // Lines of this stream and of the streams its file also holds, each in its format.
        let mut lines: Vec<(i64, String)> = Vec::new();
        for source in std::iter::once(&stream.id).chain(&stream.includes) {
            if streams.iter().any(|s| &s.id == source && s.name == "mail") {
                lines.extend(b.mail_log.iter().cloned());
            }
            let Some(layout) = streams
                .iter()
                .find(|s| &s.id == source)
                .and_then(|s| s.layout.as_ref())
                .or(Some(layout))
            else {
                continue;
            };
            for e in entries_of(source) {
                let at = e.at.unix_seconds();
                lines.push((
                    at,
                    render_line(layout, e, &short, zone.offset_minutes_at(at)),
                ));
            }
        }
        bounded(&mut lines);
        let period = i64::from(stream.rotation_days.max(1));
        let mut files = rotate(lines, period, now, |at| {
            local_days(at, zone.offset_minutes_at(at))
        });
        let template = layout
            .rotated
            .clone()
            .unwrap_or_else(|| "{path}.{n}".into());
        let (mode, uid, gid) = log_owner(b, &stream.path);
        if let std::collections::btree_map::Entry::Vacant(current) = files.entry(0) {
            current.insert((String::new(), b.host.installed.unix_seconds()));
        }
        for (age, (text, last)) in files {
            // Older files are compressed on a real system; they are left out.
            if age > 1 || (age == 1 && u32::try_from(age).unwrap_or(0) > stream.retention) {
                continue;
            }
            let path = if age == 0 {
                stream.path.clone()
            } else {
                template
                    .replace("{path}", &stream.path)
                    .replace("{n}", &age.to_string())
            };
            b.file(&path, mode, uid, gid, last.min(now), text);
        }
    }
}

/// The lines (oldest first) by rotated file: 0 is the current one. Periods start on local
/// days that are multiples of the period. A period without a line is not rotated (logrotate's
/// `notifempty`, as the captured rules have it), so `.1` holds the newest older period that
/// has lines, however long ago it was.
fn rotate(
    lines: Vec<(i64, String)>,
    period: i64,
    now: i64,
    local_day: impl Fn(i64) -> i64,
) -> BTreeMap<i64, (String, i64)> {
    let current = local_day(now).div_euclid(period);
    let mut older: Vec<i64> = lines
        .iter()
        .map(|(at, _)| local_day(*at).div_euclid(period))
        .filter(|p| *p < current)
        .collect();
    older.sort_unstable_by(|a, b| b.cmp(a));
    older.dedup();
    let mut files: BTreeMap<i64, (String, i64)> = BTreeMap::new();
    for (at, line) in lines {
        let of_line = local_day(at).div_euclid(period);
        let age = older
            .iter()
            .position(|p| *p == of_line)
            .and_then(|i| i64::try_from(i + 1).ok())
            .unwrap_or(0);
        let entry = files.entry(age).or_default();
        entry.0.push_str(&line);
        entry.0.push('\n');
        entry.1 = at;
    }
    files
}

/// Mode, owner and group of a log file: those the image has for it, else those of its
/// directory's group, else `root:adm`.
fn log_owner(b: &Builder<'_>, path: &str) -> (u32, u32, u32) {
    if let Some(e) = b.entry(path) {
        return (e.mode, e.uid, e.gid);
    }
    (0o640, 0, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_period_without_lines_is_not_rotated() {
        let line = |day: i64, text: &str| (day * 86_400, text.to_owned());
        // Weekly, on day 60: the last lines were written on days 30, 31 and 45.
        let files = rotate(
            vec![line(30, "a"), line(31, "b"), line(45, "c")],
            7,
            60 * 86_400,
            |at| at.div_euclid(86_400),
        );
        let text: Vec<(i64, &str)> = files.iter().map(|(n, f)| (*n, f.0.as_str())).collect();
        assert_eq!(text, [(1, "c\n"), (2, "a\nb\n")]);
        // A line of the current week stays in the current file.
        let files = rotate(vec![line(45, "c"), line(59, "d")], 7, 60 * 86_400, |at| {
            at.div_euclid(86_400)
        });
        let text: Vec<(i64, &str)> = files.iter().map(|(n, f)| (*n, f.0.as_str())).collect();
        assert_eq!(text, [(0, "d\n"), (1, "c\n")]);
    }
}
