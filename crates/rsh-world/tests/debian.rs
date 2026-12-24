//! The captured Debian 13 catalogue (`catalogs/debian-13/`): a world built from it, the files
//! of its hosts, and how they agree with each other.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use proptest::prelude::*;
use rsh_core::Timestamp;
use rsh_world::calendar::{DAY, Date};
use rsh_world::catalog::Catalog;
use rsh_world::check::{CheckOptions, Finding, Rule, Severity, check};
use rsh_world::freeze::{DEFAULT_MAX_FROZEN_BYTES, FrozenWorld, canonical_bytes, freeze};
use rsh_world::hostfs::{FsKind, HostFs, MAX_ENTRIES};
use rsh_world::logfmt::render_line;
use rsh_world::model::{Host, HostRole, LogEntry, TokenKind, World};
use rsh_world::spec::{ProductSpec, WorldSpec};
use rsh_world::system::HostSystem;
use rsh_world::{DeterministicMinter, fill_tokens};

const CATALOGUE: &str = include_str!("../catalogs/debian-13/catalog.yaml");
const PROVENANCE: &str = include_str!("../catalogs/debian-13/PROVENANCE.md");
const NOTICE: &str = include_str!("../catalogs/debian-13/NOTICE.md");
const IMAGE_DIGEST: &str =
    "sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2";

fn debian() -> Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        Catalog::from_yaml_str(CATALOGUE).unwrap_or_else(|e| panic!("debian catalogue: {e}"))
    })
    .clone()
}

fn spec(people: u32) -> WorldSpec {
    let mut s = WorldSpec::new(
        "debian",
        "retail",
        "fr",
        people,
        common::reference_after_capture(),
    );
    s.public_ranges = vec![
        "198.51.100.0/24"
            .parse()
            .unwrap_or_else(|_| panic!("range")),
    ];
    let product = |product: &str, role, exposed| ProductSpec {
        product: product.into(),
        role,
        count: 1,
        exposed,
        site: None,
    };
    s.products = vec![
        product("postfix", HostRole::MailServer, false),
        product("samba", HostRole::FileServer, false),
        product("apache2", HostRole::WebServer, true),
        product("postgresql", HostRole::Database, false),
    ];
    s
}

fn generate(seed: u64, spec: &WorldSpec) -> World {
    rsh_world::generate(seed, spec, &common::packs(), &debian())
        .unwrap_or_else(|e| panic!("generate: {e}"))
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| generate(7, &spec(80)))
}

fn errors(w: &World) -> Vec<Finding> {
    check(w, &CheckOptions::from_packs(&common::packs()))
        .into_iter()
        .filter(|f| f.severity == Severity::Error)
        .collect()
}

fn hosts(w: &World) -> Vec<(&Host, &HostSystem, HostFs)> {
    w.content
        .host_systems
        .iter()
        .map(|s| {
            let h = w
                .hosts
                .iter()
                .find(|h| h.id == s.host)
                .unwrap_or_else(|| panic!("host of {}", s.id));
            let fs = HostFs::of(w, &h.id).unwrap_or_else(|e| panic!("{}: {e}", h.fqdn));
            (h, s, fs)
        })
        .collect()
}

/// The installed packages of a `dpkg` status file, with their versions.
fn dpkg(fs: &HostFs) -> BTreeMap<String, String> {
    let text = fs
        .read("/var/lib/dpkg/status")
        .unwrap_or_else(|| panic!("no package database"));
    text.split("\n\n")
        .filter_map(|block| {
            let field = |k: &str| block.lines().find_map(|l| l.strip_prefix(k));
            (field("Status: ") == Some("install ok installed"))
                .then(|| Some((field("Package: ")?, field("Version: ")?)))
                .flatten()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
        })
        .collect()
}

#[test]
fn the_catalogue_loads_and_carries_its_provenance() {
    let c = debian();
    let os = c.product("debian-13").unwrap_or_else(|| panic!("no os"));
    let image = os.image.as_ref().unwrap_or_else(|| panic!("no image"));
    assert!(
        image.reference.contains(IMAGE_DIGEST),
        "{}",
        image.reference
    );
    assert!(PROVENANCE.contains(IMAGE_DIGEST));
    assert!(!image.history.is_empty() && image.banners.len() == 3);
    assert!(NOTICE.contains("openssh-server"));
    // The capture's host name became a placeholder and nothing of the machine that made it
    // is in the file.
    for leak in ["debsrv", "Acquire::http", "BEGIN OPENSSH PRIVATE KEY"] {
        assert!(!CATALOGUE.contains(leak), "{leak} is in the catalogue");
    }
}

#[test]
fn a_world_built_from_it_passes_the_checker() {
    let w = world();
    let found = errors(w);
    assert!(found.is_empty(), "{found:#?}");
    let roles: BTreeSet<HostRole> = hosts(w).iter().map(|(h, _, _)| h.role).collect();
    for role in [
        HostRole::MailServer,
        HostRole::FileServer,
        HostRole::WebServer,
        HostRole::Database,
    ] {
        assert!(roles.contains(&role), "no captured {role}");
    }
    // Each decoy that runs the captured system has files.
    for h in w
        .hosts
        .iter()
        .filter(|h| h.decoy && h.os.product == "debian-13")
    {
        assert!(HostFs::of(w, &h.id).is_ok(), "{} has no files", h.fqdn);
    }
}

#[test]
fn generation_is_deterministic() {
    let a = world();
    let b = generate(7, &spec(80));
    assert_eq!(
        canonical_bytes(a).unwrap_or_else(|e| panic!("{e}")),
        canonical_bytes(&b).unwrap_or_else(|e| panic!("{e}"))
    );
    for (h, _, fs) in hosts(a) {
        let again = HostFs::of(&b, &h.id).unwrap_or_else(|e| panic!("{e}"));
        assert!(fs == again, "{} differs", h.fqdn);
    }
}

#[test]
fn it_freezes_and_stays_within_its_bounds() {
    let w = world();
    let bytes = freeze(w).unwrap_or_else(|e| panic!("{e}")).to_file_bytes();
    // rsh-farm refuses a world over 64 MiB.
    assert!(bytes.len() < 16 << 20, "{} bytes", bytes.len());
    let back =
        FrozenWorld::load(&bytes, DEFAULT_MAX_FROZEN_BYTES).unwrap_or_else(|e| panic!("load: {e}"));
    assert!(&back == w);
    for (h, _, fs) in hosts(w) {
        assert!(fs.len() < MAX_ENTRIES / 4, "{}: {}", h.fqdn, fs.len());
        let held: usize = fs
            .entries()
            .filter_map(|e| e.content.as_ref())
            .map(String::len)
            .sum();
        assert!(held < 16 << 20, "{}: {held} bytes of contents", h.fqdn);
    }
}

#[test]
fn versions_in_the_package_database_match_banners_and_applications() {
    let w = world();
    let c = debian();
    let image = c
        .product("debian-13")
        .and_then(|p| p.image.as_ref())
        .unwrap_or_else(|| panic!("no image"));
    let mut seen = BTreeSet::new();
    for (h, _, fs) in hosts(w) {
        let packages = dpkg(&fs);
        let persona = rsh_world::derive_persona(w, &h.id).unwrap_or_else(|e| panic!("{e}"));
        let banners = persona.facts.get("banners").and_then(|v| v.as_object());
        for banner in &image.banners {
            let said = banners.and_then(|b| b.get(&banner.service));
            let has = packages.get(&banner.package) == Some(&banner.version);
            assert_eq!(said.is_some(), has, "{} {}", h.fqdn, banner.service);
            let Some(said) = said.and_then(|v| v.as_str()) else {
                continue;
            };
            seen.insert(banner.service.clone());
            assert_eq!(said, banner.text.replace("@HOST@", &h.fqdn));
            if banner.service == "ssh" {
                // The banner names the Debian revision of the package the host has.
                let revision = banner.version.rsplit('-').next().unwrap_or_default();
                assert!(said.ends_with(&format!("Debian-{revision}")), "{said}");
            }
        }
        for app in &h.applications {
            let Some(overlay) = c.product(&app.product).and_then(|p| p.overlay.as_ref()) else {
                continue;
            };
            let package = overlay
                .version_package
                .as_ref()
                .or(overlay.requested.first())
                .unwrap_or_else(|| panic!("{}", app.product));
            assert_eq!(
                packages.get(package),
                app.build.as_ref(),
                "{} {package}",
                h.fqdn
            );
            let build = app.build.as_deref().unwrap_or_default();
            assert!(build.contains(&app.version), "{build} / {}", app.version);
        }
        // What the upgrade installed is what the system says it is.
        if let Some(patch) = &h.patch {
            assert_eq!(
                fs.read("/etc/debian_version").map(str::trim),
                Some(patch.level.as_str()),
                "{}",
                h.fqdn
            );
        }
    }
    assert!(seen.contains("ssh") && seen.contains("smtp"), "{seen:?}");
}

/// Event names that the catalogue writes at a boot.
fn boot_events(c: &Catalog) -> BTreeSet<String> {
    c.products
        .iter()
        .flat_map(|p| &p.logs)
        .flat_map(|l| &l.boot)
        .map(|e| e.event.clone())
        .collect()
}

#[test]
fn logs_agree_with_the_installation_and_the_last_boot() {
    // A long tail, so that the boot after the last upgrade is inside it.
    let mut s = spec(30);
    s.content.log_tail_days = 90;
    let w = generate(11, &s);
    let found = errors(&w);
    assert!(found.is_empty(), "{found:#?}");
    let boots = boot_events(&debian());
    assert!(boots.contains("sshd_listening"));
    let now = w.meta.reference_time.unix_seconds();
    let mut checked = 0;
    for (h, _, fs) in hosts(&w) {
        let installed = h.installed.unix_seconds();
        let started: Vec<i64> = [
            Some(installed),
            h.patch.as_ref().map(|p| p.installed.unix_seconds()),
            Some(h.last_boot.unix_seconds()),
        ]
        .into_iter()
        .flatten()
        .collect();
        let streams: BTreeSet<_> = w
            .content
            .log_streams
            .iter()
            .filter(|l| l.host == h.id)
            .map(|l| &l.id)
            .collect();
        let mut at_last_boot = false;
        for entry in w
            .content
            .log_segments
            .iter()
            .filter(|g| streams.contains(&g.stream))
            .flat_map(|g| &g.entries)
        {
            let at = entry.at.unix_seconds();
            assert!(at >= installed && at <= now, "{} {}", h.fqdn, entry.at);
            if boots.contains(&entry.event) {
                assert!(
                    started.iter().any(|t| at >= *t && at <= *t + 15 * 60),
                    "{}: {} at {} while the host was not starting",
                    h.fqdn,
                    entry.event,
                    entry.at
                );
                let boot = h.last_boot.unix_seconds();
                at_last_boot |= at >= boot && at <= boot + 15 * 60;
            }
        }
        if h.last_boot.unix_seconds() > now - 90 * DAY {
            assert!(
                at_last_boot,
                "{}: nothing from the boot of {}",
                h.fqdn, h.last_boot
            );
            checked += 1;
        }
        // The package manager's own log starts no earlier than the installation.
        let dpkg_log = fs.read("/var/log/dpkg.log").unwrap_or_default();
        let zone = &w.organisation.calendar.zone;
        let (first, last) = (zone.local_date(installed), zone.local_date(now));
        for line in dpkg_log.lines() {
            let day = line
                .split(' ')
                .next()
                .and_then(Date::parse)
                .unwrap_or_else(|| panic!("{line}"));
            assert!(day >= first && day <= last, "{}: {line}", h.fqdn);
        }
    }
    assert!(checked > 0, "no host booted inside the tail");
}

#[test]
fn accounts_homes_and_mail_follow_the_people() {
    let w = world();
    for (h, system, fs) in hosts(w) {
        for a in &system.accounts {
            let home = fs
                .get(&a.home)
                .unwrap_or_else(|| panic!("{}: {}", h.fqdn, a.home));
            assert_eq!((home.kind, home.uid), (FsKind::Dir, a.uid));
            assert!(
                fs.get(&format!("/var/mail/{}", a.name)).is_some(),
                "{}",
                a.name
            );
            assert_eq!(fs.user_name(a.uid), Some(a.name.as_str()));
            if let Some(id) = &a.person {
                let p = w
                    .people
                    .iter()
                    .find(|p| &p.id == id)
                    .unwrap_or_else(|| panic!("{id}"));
                assert_eq!(a.gecos, p.display_name);
            }
        }
    }
    // A mail server holds the organisation's mail of the people with a mailbox there.
    let (_, system, fs) = hosts(w)
        .into_iter()
        .filter(|(h, _, _)| h.role == HostRole::MailServer)
        .find(|(h, _, _)| w.content.mailboxes.iter().any(|m| m.host == h.id))
        .unwrap_or_else(|| panic!("no mail server with mailboxes"));
    let with_mail = system
        .accounts
        .iter()
        .filter(|a| {
            fs.read(&format!("/var/mail/{}", a.name))
                .is_some_and(|t| t.contains(&format!("@{}>", w.domains.mail)))
        })
        .count();
    assert!(
        with_mail >= 5,
        "{with_mail} mailboxes with the organisation's mail"
    );
}

/// Commands the shell has itself.
const BUILTINS: [&str; 12] = [
    "cd", "exit", "history", "clear", "export", "source", "echo", "alias", "pwd", "set", "umask",
    "logout",
];

#[test]
fn shell_histories_name_commands_and_files_the_host_has() {
    let w = world();
    let mut missing = BTreeSet::new();
    let mut commands = 0;
    for (h, _, fs) in hosts(w) {
        for shell in w.content.shells.iter().filter(|s| s.host == h.id) {
            for line in shell.histories.iter().flat_map(|h| &h.commands) {
                for part in line.split(['|', ';', '&']) {
                    let mut words = part
                        .split_whitespace()
                        .skip_while(|w| *w == "sudo" || w.starts_with('-') || w.contains('='));
                    let Some(first) = words.next() else {
                        continue;
                    };
                    commands += 1;
                    let found = BUILTINS.contains(&first)
                        || if first.starts_with('/') {
                            fs.resolve(first).is_some()
                        } else {
                            ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"]
                                .iter()
                                .any(|d| fs.resolve(&format!("{d}/{first}")).is_some())
                        };
                    if !found {
                        missing.insert(format!("{}: {line}", h.role));
                    }
                    for arg in words {
                        if (arg.starts_with("/etc/") || arg.starts_with("/var/log/"))
                            && !arg.contains(['*', '$'])
                            && fs.resolve(arg.trim_end_matches('/')).is_none()
                        {
                            missing.insert(format!("{}: {line} ({arg})", h.role));
                        }
                    }
                }
            }
        }
    }
    assert!(commands > 50, "{commands} commands");
    assert!(missing.is_empty(), "{missing:#?}");
}

#[test]
fn every_application_of_the_catalogue_builds_a_consistent_host() {
    let applications = [
        ("postfix", HostRole::MailServer, "/etc/postfix/main.cf"),
        ("samba", HostRole::FileServer, "/etc/samba/smb.conf"),
        ("apache2", HostRole::WebServer, "/etc/apache2/apache2.conf"),
        ("nginx", HostRole::Monitoring, "/etc/nginx/nginx.conf"),
        (
            "postgresql",
            HostRole::Database,
            "/etc/postgresql/17/main/postgresql.conf",
        ),
        ("mariadb", HostRole::Database, "/etc/mysql/mariadb.cnf"),
        ("redis", HostRole::AppServer, "/etc/redis/redis.conf"),
        (
            "slapd",
            HostRole::AppServer,
            "/etc/ldap/slapd.d/cn=config.ldif",
        ),
        ("vsftpd", HostRole::Backup, "/etc/vsftpd.conf"),
    ];
    let mut s = spec(60);
    // Long enough for the start lines of every host to be in its logs.
    s.content.log_tail_days = 60;
    s.products = applications
        .iter()
        .map(|(product, role, _)| ProductSpec {
            product: (*product).into(),
            role: *role,
            count: 1,
            exposed: false,
            site: None,
        })
        .collect();
    let w = generate(11, &s);
    let found = errors(&w);
    assert!(found.is_empty(), "{found:#?}");
    let built = hosts(&w);
    for (application, _, config) in applications {
        let (h, _, fs) = built
            .iter()
            .find(|(_, system, _)| system.layers.iter().any(|l| l == application))
            .unwrap_or_else(|| panic!("no host runs {application}"));
        assert!(fs.get(config).is_some(), "{}: no {config}", h.fqdn);
        let app = h
            .applications
            .iter()
            .find(|a| a.product == application)
            .unwrap_or_else(|| panic!("{}: {application} not listed", h.fqdn));
        assert!(app.build.is_some(), "{}: {application}", h.fqdn);
    }
    // Daemons that have run made their own directories, under their own accounts.
    for (application, directory, mode, owner, group) in [
        (
            "postfix",
            "/var/spool/postfix/deferred",
            0o700,
            "postfix",
            "root",
        ),
        (
            "postfix",
            "/var/spool/postfix/maildrop",
            0o730,
            "postfix",
            "postdrop",
        ),
        ("nginx", "/var/lib/nginx/body", 0o700, "www-data", "root"),
        ("samba", "/var/log/samba/cores/smbd", 0o700, "root", "root"),
    ] {
        let (h, _, fs) = built
            .iter()
            .find(|(_, system, _)| system.layers.iter().any(|l| l == application))
            .unwrap_or_else(|| panic!("no host runs {application}"));
        let id = |file: &str, name: &str| {
            fs.read(file)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| {
                    let mut f = l.split(':');
                    (f.next() == Some(name)).then(|| f.nth(1)?.parse::<u32>().ok())?
                })
                .next()
                .unwrap_or_else(|| panic!("{}: no {name} in {file}", h.fqdn))
        };
        let e = fs
            .get(directory)
            .unwrap_or_else(|| panic!("{}: no {directory}", h.fqdn));
        assert_eq!(
            (e.kind, e.mode, e.uid, e.gid),
            (
                FsKind::Dir,
                mode,
                id("/etc/passwd", owner),
                id("/etc/group", group)
            ),
            "{directory}"
        );
        assert!(e.mtime >= h.installed, "{directory}");
    }
    // Daemons that have started said so, naming the version that the host has.
    let host_of = |application: &str| {
        built
            .iter()
            .find(|(_, system, _)| system.layers.iter().any(|l| l == application))
            .unwrap_or_else(|| panic!("no host runs {application}"))
    };
    let all_of = |fs: &HostFs, path: &str| {
        let older = format!("{path}.1");
        [older.as_str(), path]
            .iter()
            .filter_map(|p| fs.read(p))
            .collect::<String>()
    };
    let (h, _, fs) = host_of("samba");
    let version = dpkg(fs)["samba"].clone();
    let (_, noepoch) = version.split_once(':').unwrap_or_default();
    let upstream = noepoch.split(['+', '-']).next().unwrap_or_default();
    for daemon in ["smbd", "nmbd"] {
        let log = all_of(fs, &format!("/var/log/samba/log.{daemon}"));
        let line = format!("  {daemon} version {upstream}-Debian-{noepoch} started.");
        let lines: Vec<&str> = log.lines().collect();
        let at = lines
            .iter()
            .position(|l| *l == line)
            .unwrap_or_else(|| panic!("{}: no `{line}` in {log}", h.fqdn));
        // The record's own header comes before it, the notice after it.
        assert!(lines[at - 1].starts_with('[') && lines[at - 1].ends_with("(main)"));
        assert!(
            lines[at + 1].starts_with("  Copyright "),
            "{}",
            lines[at + 1]
        );
    }
    // The daemons that log to the system log have no file of their own: the `syslog` stream
    // includes theirs, and a busy system log rotates old starts away.
    let sent_to_syslog = |h: &Host, name: &str| {
        let streams = w.content.log_streams.iter().filter(|x| x.host == h.id);
        let stream = streams
            .clone()
            .find(|x| x.name == name && x.path.is_empty())
            .unwrap_or_else(|| panic!("{}: no {name} stream", h.fqdn));
        assert!(
            streams
                .clone()
                .any(|x| x.path == "/var/log/syslog" && x.includes.contains(&stream.id)),
            "{}: {name} is not in the system log",
            h.fqdn
        );
        let layout = stream.layout.as_ref().unwrap_or_else(|| panic!("layout"));
        let zone = &w.organisation.calendar.zone;
        w.content
            .log_segments
            .iter()
            .filter(|g| g.stream == stream.id)
            .flat_map(|g| &g.entries)
            .map(|e| {
                let offset = zone.offset_minutes_at(e.at.unix_seconds());
                render_line(layout, e, &h.hostname, offset)
            })
            .collect::<Vec<_>>()
    };
    let (h, _, fs) = host_of("mariadb");
    let version = dpkg(fs)["mariadb-server"].clone();
    let (_, noepoch) = version.split_once(':').unwrap_or_default();
    let (upstream, revision) = noepoch.rsplit_once('-').unwrap_or_default();
    let lines = sent_to_syslog(h, "mariadb");
    let ready = format!("]: Version: '{upstream}-MariaDB-{revision} from Debian'");
    let line = lines
        .iter()
        .find(|l| l.contains(&ready))
        .unwrap_or_else(|| panic!("{}: no `{ready}` in {lines:?}", h.fqdn));
    // One process writes all the lines of a start.
    let process = line
        .split_once("mariadbd[")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(pid, _)| format!("mariadbd[{pid}]: "))
        .unwrap_or_default();
    let of_one: Vec<&String> = lines.iter().filter(|l| l.contains(&process)).collect();
    assert!(of_one.len() >= 17, "{}: {}", h.fqdn, of_one.len());
    // The daemon's own time inside its message agrees with the logger's.
    let notes: Vec<&String> = lines.iter().filter(|l| l.contains(" 0 [Note] ")).collect();
    assert!(!notes.is_empty());
    for l in notes {
        let (date, clock) = l.split_once('T').unwrap_or_default();
        let hour: u32 = clock.get(..2).and_then(|h| h.parse().ok()).unwrap_or(99);
        let minutes = clock.get(2..8).unwrap_or_default();
        assert!(
            l.contains(&format!("]: {date} {hour:>2}{minutes} 0 [Note] ")),
            "{l}"
        );
    }
    let (h, _, _) = host_of("slapd");
    let lines = sent_to_syslog(h, "slapd");
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" slapd[") && l.ends_with("]: slapd starting")),
        "{}: {lines:?}",
        h.fqdn
    );
    // `slapd` checks the CRC-32 in the second line of its configuration files.
    let (h, _, fs) = built
        .iter()
        .find(|(_, system, _)| system.layers.iter().any(|l| l == "slapd"))
        .unwrap_or_else(|| panic!("no directory server"));
    let mut checked = 0;
    for e in fs.entries() {
        if !(e.path.starts_with("/etc/ldap/slapd.d/") && e.path.ends_with(".ldif")) {
            continue;
        }
        let text = e.content.as_deref().unwrap_or_default();
        let mut lines = text.splitn(3, '\n');
        let (_, stated, body) = (lines.next(), lines.next(), lines.next());
        assert_eq!(
            stated,
            Some(format!("# CRC32 {:08x}", crc32(body.unwrap_or_default())).as_str()),
            "{}: {}",
            h.fqdn,
            e.path
        );
        assert!(!text.contains("olcRootPW"), "{}", e.path);
        checked += 1;
    }
    assert!(checked >= 10, "{checked}");
}

/// The CRC-32 of zlib.
fn crc32(text: &str) -> u32 {
    !text.bytes().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(byte), |c, _| {
            (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
        })
    })
}

#[test]
fn keys_and_settings_in_home_directories_are_the_accounts_own() {
    let w = world();
    let mut found = 0;
    for (h, system, fs) in hosts(w) {
        for state in w.content.shells.iter().filter(|s| s.host == h.id) {
            for f in &state.files {
                let Some(a) = system.accounts.iter().find(|a| a.name == f.account) else {
                    continue;
                };
                let path = format!("{}/{}", a.home, f.path);
                let entry = fs
                    .get(&path)
                    .unwrap_or_else(|| panic!("{}: no {path}", h.fqdn));
                assert_eq!((entry.uid, entry.gid), (a.uid, a.gid), "{path}");
                assert_eq!(format!("{:04o}", entry.mode), f.mode, "{path}");
                assert_eq!(entry.content.as_deref(), Some(f.text.as_str()), "{path}");
                assert!(entry.mtime >= a.created, "{path} is older than its account");
                if f.path.starts_with(".ssh/") {
                    let dir = fs
                        .get(&format!("{}/.ssh", a.home))
                        .unwrap_or_else(|| panic!("{path}: no directory"));
                    assert_eq!((dir.mode, dir.uid), (0o700, a.uid), "{path}");
                    found += 1;
                }
            }
        }
    }
    assert!(found > 0, "no administrator has a key");
    // The keys are honeytoken slots like any other.
    assert!(
        w.tokens
            .slots
            .iter()
            .any(|s| s.kind == TokenKind::SshPrivateKey)
    );
}

#[test]
fn a_refresh_keeps_hosts_consistent() {
    let old = world();
    let later =
        rsh_core::Timestamp::from_unix_seconds(old.meta.reference_time.unix_seconds() + 45 * DAY)
            .unwrap_or_else(|| panic!("time"));
    let (new, _) = rsh_world::refresh(old, later, &common::packs(), &debian())
        .unwrap_or_else(|e| panic!("refresh: {e}"));
    rsh_world::verify_refresh(old, &new).unwrap_or_else(|e| panic!("verify: {e}"));
    let found = errors(&new);
    assert!(found.is_empty(), "{found:#?}");
    for (h, system, fs) in hosts(&new) {
        let before = old
            .content
            .host_systems
            .iter()
            .find(|s| s.id == system.id)
            .unwrap_or_else(|| panic!("{}", system.id));
        assert!(system.runs.starts_with(&before.runs), "{}", h.fqdn);
        assert!(system.accounts.starts_with(&before.accounts), "{}", h.fqdn);
        assert!(!dpkg(&fs).is_empty());
    }
}

#[test]
fn a_dual_stack_world_is_dual_stack_from_the_zones_to_the_hosts_files() {
    let mut s = spec(60);
    s.ipv6 = Some(rsh_world::spec::Ipv6Spec::default());
    s.content.dns_zones = true;
    let w = generate(5, &s);
    let found = errors(&w);
    assert!(found.is_empty(), "{found:#?}");
    let mut checked = 0;
    for (h, _, fs) in hosts(&w) {
        let persona = rsh_world::derive_persona(&w, &h.id).unwrap_or_else(|e| panic!("{e}"));
        let interfaces = fs.read("/etc/network/interfaces").unwrap_or_default();
        for a in &h.addresses {
            let ip6 = a
                .ip6
                .unwrap_or_else(|| panic!("{}: no IPv6 address", h.fqdn));
            assert!(
                interfaces.contains(&format!("iface {} inet6 static", a.interface))
                    && interfaces.contains(&format!("address {ip6}/64")),
                "{}: {interfaces}",
                h.fqdn
            );
            assert!(
                persona
                    .addresses
                    .iter()
                    .any(|p| p.ip == std::net::IpAddr::V6(ip6)),
                "{}: {ip6} is not in the persona",
                h.fqdn
            );
            assert!(
                w.content.dns_zones.iter().any(|z| {
                    z.records
                        .iter()
                        .any(|r| r.data == rsh_world::model::DnsData::Aaaa(ip6))
                }),
                "{}: no AAAA record",
                h.fqdn
            );
            checked += 1;
        }
        if let Some(main) = fs.read("/etc/postfix/main.cf") {
            assert!(main.contains("inet_protocols = all"), "{main}");
        }
    }
    assert!(checked > 4);
}

#[test]
fn the_checker_finds_broken_hosts() {
    let broken = |what: &str, change: &dyn Fn(&mut World)| {
        let mut w = world().clone();
        change(&mut w);
        let found = errors(&w);
        assert!(
            found.iter().any(|f| f.rule == Rule::HostFiles),
            "{what} went unnoticed: {found:#?}"
        );
    };
    // Not a mail server: there the organisation's mail fills the mailboxes too.
    let system = world()
        .content
        .host_systems
        .iter()
        .position(|s| {
            s.accounts.len() > 1
                && world()
                    .hosts
                    .iter()
                    .any(|h| h.id == s.host && h.role != HostRole::MailServer)
        })
        .unwrap_or_else(|| panic!("no system with two accounts"));
    broken("two accounts with one uid", &|w| {
        let uid = w.content.host_systems[system].accounts[0].uid;
        w.content.host_systems[system].accounts[1].uid = uid;
    });
    broken("an account without mail", &|w| {
        w.content.host_systems[system].mail.clear();
    });
    broken("a home elsewhere than passwd says", &|w| {
        w.content.host_systems[system].accounts[0].home = "relative".into();
    });
    broken("an application the packages do not have", &|w| {
        let id = w.content.host_systems[system].host.clone();
        let h = w
            .hosts
            .iter_mut()
            .find(|h| h.id == id && !h.applications.is_empty());
        match h {
            Some(h) => h.applications[0].build = Some("0.0-0".into()),
            None => w.content.host_systems[system].layers.push("nowhere".into()),
        }
    });
    broken("a system without its image", &|w| {
        w.content.system_images.clear();
    });
    // Log dates against the installation and the uptime, in the host's own streams.
    let host = world().content.host_systems[system].host.clone();
    let of_host = |w: &World, boot: bool| {
        w.content
            .log_streams
            .iter()
            .filter(|s| s.host == host && (!boot || !s.boot_events.is_empty()))
            .map(|s| s.id.clone())
            .find(|id| {
                w.content
                    .log_segments
                    .iter()
                    .any(|g| &g.stream == id && !g.entries.is_empty())
            })
            .unwrap_or_else(|| panic!("no stream with lines"))
    };
    let installed = world()
        .hosts
        .iter()
        .find(|h| h.id == host)
        .map(|h| h.installed.unix_seconds())
        .unwrap_or_else(|| panic!("no host"));
    broken("a line older than the installation", &|w| {
        let stream = of_host(w, false);
        for g in w
            .content
            .log_segments
            .iter_mut()
            .filter(|g| g.stream == stream)
        {
            if let Some(e) = g.entries.first_mut() {
                e.at = Timestamp::from_unix_seconds(installed - 3600)
                    .unwrap_or_else(|| panic!("time"));
                return;
            }
        }
    });
    broken("a boot after the last boot", &|w| {
        let stream = of_host(w, true);
        let event = w
            .content
            .log_streams
            .iter()
            .find(|s| s.id == stream)
            .and_then(|s| s.boot_events.first().cloned())
            .unwrap_or_else(|| panic!("no boot event"));
        let late = w.meta.reference_time;
        if let Some(g) = w
            .content
            .log_segments
            .iter_mut()
            .find(|g| g.stream == stream)
        {
            g.entries.push(LogEntry {
                at: late,
                event,
                fields: BTreeMap::new(),
            });
        }
    });
}

#[test]
fn every_package_lists_its_files_as_the_database_of_a_real_system_does() {
    let w = world();
    for (_, system, fs) in hosts(w) {
        let status = fs.read("/var/lib/dpkg/status").unwrap_or_default();
        let mut packages = 0;
        for block in status.split("\n\n").filter(|b| !b.is_empty()) {
            let field = |key: &str| block.lines().find_map(|l| l.strip_prefix(key));
            let name = field("Package: ").unwrap_or_else(|| panic!("{block}"));
            let file = match field("Multi-Arch: ") {
                Some("same") => format!("/var/lib/dpkg/info/{name}:amd64.list"),
                _ => format!("/var/lib/dpkg/info/{name}.list"),
            };
            let list = fs
                .read(&file)
                .unwrap_or_else(|| panic!("{}: no {file}", system.id));
            assert!(list.starts_with("/.\n"), "{file}");
            for path in list.lines().skip(1) {
                assert!(fs.get(path).is_some(), "{file}: {path} is not there");
            }
            packages += 1;
        }
        assert!(packages > 200, "{packages}");
        // The package of the SSH server lists its daemon and the directory above it.
        let ssh = fs
            .read("/var/lib/dpkg/info/openssh-server.list")
            .unwrap_or_default();
        for path in ["/usr/sbin", "/usr/sbin/sshd"] {
            assert!(ssh.lines().any(|l| l == path), "{path} in:\n{ssh}");
        }
        // A password hash is one field of its shadow line.
        let mut filled = world().clone();
        fill_tokens(&mut filled, &mut DeterministicMinter::new(b"lists"))
            .unwrap_or_else(|e| panic!("{e}"));
        let shadow = HostFs::of(&filled, &system.host).unwrap_or_else(|e| panic!("{e}"));
        for line in shadow.read("/etc/shadow").unwrap_or_default().lines() {
            assert_eq!(line.split(':').count(), 9, "{line}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// A world from an untrusted file may hold anything: building and checking the files of
    /// its hosts must not panic.
    #[test]
    fn hostile_host_systems_do_not_panic(
        which in any::<proptest::sample::Index>(),
        name in ".{0,40}",
        home in ".{0,60}",
        text in ".{0,200}",
        uid in any::<u32>(),
        at in any::<i64>(),
    ) {
        let mut w = world().clone();
        let n = which.index(w.content.host_systems.len());
        let system = &mut w.content.host_systems[n];
        if let Some(a) = system.accounts.first_mut() {
            a.name = name.clone();
            a.home = home.clone();
            a.gecos = text.clone();
            a.shell = home.clone();
            a.uid = uid;
            a.gid = uid;
        }
        if let Some(m) = system.mail.first_mut() {
            m.account = name.clone();
            m.from = text.clone();
            m.body = text.clone();
            m.subject = name.clone();
            m.queue_id = text.clone();
        }
        if let Some(r) = system.runs.first_mut()
            && let Some(t) = rsh_core::Timestamp::from_unix_seconds(at.rem_euclid(1 << 40))
        {
            r.at = t;
        }
        let host = system.host.clone();
        let _ = HostFs::of(&w, &host);
        let _ = check(&w, &CheckOptions::from_packs(&common::packs()));
    }

    /// Nor must loading a damaged catalogue.
    #[test]
    fn damaged_catalogues_do_not_panic(
        cut in any::<proptest::sample::Index>(),
        noise in proptest::collection::vec(any::<char>(), 0..40),
    ) {
        let mut at = cut.index(CATALOGUE.len());
        while !CATALOGUE.is_char_boundary(at) {
            at -= 1;
        }
        let noise: String = noise.into_iter().collect();
        let damaged = format!("{}{noise}{}", &CATALOGUE[..at], &CATALOGUE[at..]);
        let _ = Catalog::from_yaml_str(&damaged);
        let _ = Catalog::from_yaml_str(&CATALOGUE[..at]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    /// The checker passes whatever the seed, the organisation, its size and its age, at
    /// generation and after a refresh.
    #[test]
    fn any_world_built_from_the_catalogue_is_consistent(
        seed in any::<u64>(),
        sector in prop::sample::select(vec!["retail", "manufacturing", "finance", "logistics"]),
        country in prop::sample::select(vec!["fr", "gb", "us"]),
        people in 8u32..140,
        dual_stack in any::<bool>(),
        days in 1i64..400,
    ) {
        let mut s = spec(people);
        s.sector = sector.to_owned();
        s.country = country.to_owned();
        s.ipv6 = dual_stack.then(rsh_world::spec::Ipv6Spec::default);
        s.content.dns_zones = true;
        let old = generate(seed, &s);
        let found = errors(&old);
        prop_assert!(found.is_empty(), "{found:#?}");
        let later = Timestamp::from_unix_seconds(
            old.meta.reference_time.unix_seconds() + days * DAY,
        )
        .ok_or_else(|| TestCaseError::fail("time"))?;
        let (new, _) = rsh_world::refresh(&old, later, &common::packs(), &debian())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        rsh_world::verify_refresh(&old, &new).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let found = errors(&new);
        prop_assert!(found.is_empty(), "{found:#?}");
    }
}

/// One host per application, with logs long enough to hold several days of each.
fn every_application() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let mut s = spec(60);
        s.content.log_tail_days = 30;
        s.products = [
            ("postfix", HostRole::MailServer),
            ("samba", HostRole::FileServer),
            ("apache2", HostRole::WebServer),
            ("nginx", HostRole::Monitoring),
            ("redis", HostRole::AppServer),
        ]
        .into_iter()
        .map(|(product, role)| ProductSpec {
            product: product.into(),
            role,
            count: 1,
            exposed: false,
            site: None,
        })
        .collect();
        generate(21, &s)
    })
}

fn host_running(application: &str) -> (&'static Host, &'static HostSystem, HostFs) {
    hosts(every_application())
        .into_iter()
        .find(|(_, s, _)| s.layers.iter().any(|l| l == application))
        .unwrap_or_else(|| panic!("no host runs {application}"))
}

/// The lines of a log and of the file rotated before it.
fn log_lines(fs: &HostFs, path: &str) -> Vec<String> {
    [format!("{path}.1"), path.to_owned()]
        .iter()
        .flat_map(|p| fs.read(p).unwrap_or_default().lines().map(str::to_owned))
        .collect()
}

/// The text between `start` and `end` in `line`.
fn between<'a>(line: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = line.split_once(start)?.1;
    Some(rest.split_once(end)?.0)
}

#[test]
fn mail_logs_are_those_of_the_messages_in_the_mailboxes() {
    let w = every_application();
    let (mut postfix_hosts, mut exim_hosts) = (0, 0);
    for (h, system, fs) in hosts(w) {
        let mut headers = BTreeSet::new();
        let mut modes = BTreeSet::new();
        for e in fs.entries().filter(|e| e.path.starts_with("/var/mail/")) {
            modes.insert(e.mode);
            let text = e.content.as_deref().unwrap_or_default();
            for line in text.lines() {
                let Some(id) = line
                    .strip_prefix("Message-ID: ")
                    .or_else(|| line.strip_prefix("Message-Id: "))
                else {
                    continue;
                };
                assert!(
                    id.starts_with('<') && id.ends_with('>') && id.matches('<').count() == 1,
                    "{}: {line}",
                    h.fqdn
                );
                headers.insert(id.to_owned());
            }
        }
        let postfix = system.layers.iter().any(|l| l == "postfix");
        let processes: Vec<&str> = w
            .content
            .shells
            .iter()
            .filter(|s| s.host == h.id)
            .flat_map(|s| &s.processes)
            .map(|p| p.command.as_str())
            .collect();
        assert_eq!(
            processes.iter().any(|c| c.starts_with("/usr/sbin/exim4")),
            !postfix && !processes.is_empty(),
            "{}: {processes:?}",
            h.fqdn
        );
        if postfix {
            postfix_hosts += 1;
            assert_eq!(modes, BTreeSet::from([0o600]), "{}", h.fqdn);
            let lines = log_lines(&fs, "/var/log/mail.log");
            let mut logged = 0;
            let mut staying = BTreeSet::new();
            let mut pickup = BTreeSet::new();
            let mut local = BTreeSet::new();
            for line in &lines {
                if let Some(id) = line.split_once("message-id=").map(|x| x.1) {
                    assert!(headers.contains(id), "no mailbox has {id}: {line}");
                    logged += 1;
                }
                assert!(!line.contains("to=<root@"), "{line}");
                if let Some(pid) = between(line, "postfix/qmgr[", "]") {
                    staying.insert(pid.to_owned());
                }
                pickup.extend(between(line, "postfix/pickup[", "]").map(str::to_owned));
                local.extend(between(line, "postfix/local[", "]").map(str::to_owned));
            }
            assert!(logged > 0, "{}: {lines:#?}", h.fqdn);
            // One queue manager per start of the host.
            assert!(staying.len() <= 3, "{staying:?}");
            assert!(pickup.is_disjoint(&local), "{pickup:?} {local:?}");
        } else {
            exim_hosts += 1;
            assert_eq!(modes, BTreeSet::from([0o660]), "{}", h.fqdn);
            let lines = log_lines(&fs, "/var/log/exim4/mainlog");
            let mut ids = BTreeSet::new();
            for line in lines.iter().filter(|l| l.contains(" <= ")) {
                let id = line.split(' ').nth(2).unwrap_or_default();
                let parts: Vec<usize> = id.split('-').map(str::len).collect();
                assert_eq!(parts, [6, 11, 4], "{line}");
                assert!(
                    headers.contains(&format!("<E{id}@{}>", h.fqdn)),
                    "no mailbox has {line}"
                );
                ids.insert(id.to_owned());
            }
            assert!(!ids.is_empty(), "{}: nothing logged", h.fqdn);
            for id in ids {
                assert!(
                    lines
                        .iter()
                        .any(|l| l.ends_with(&format!("{id} Completed")))
                );
            }
        }
    }
    assert!(postfix_hosts > 0 && exim_hosts > 0);
}

#[test]
fn no_version_is_installed_before_it_was_released() {
    let image = debian()
        .product("debian-13")
        .and_then(|p| p.image.clone())
        .unwrap_or_else(|| panic!("no image"));
    let kernels: Vec<(String, String)> = image
        .history
        .iter()
        .filter(|(n, _, _)| n.starts_with("linux-image-"))
        .map(|(_, v, d)| (v.clone(), d.to_string()))
        .collect();
    assert!(kernels.len() > 1, "{kernels:?}");
    let mut older = 0;
    for seed in [7, 21] {
        let w = generate(seed, &spec(40));
        let found = errors(&w);
        assert!(found.is_empty(), "{found:#?}");
        for (h, _, fs) in hosts(&w) {
            let dpkg_log = fs.read("/var/log/dpkg.log").unwrap_or_default();
            let mut names = Vec::new();
            for line in dpkg_log.lines().filter(|l| l.contains(" linux-image-")) {
                let words: Vec<&str> = line.split(' ').collect();
                if words.get(2) != Some(&"install") {
                    continue;
                }
                let (day, version) = (words[0], words[5]);
                let released = kernels
                    .iter()
                    .find(|(v, _)| v == version)
                    .unwrap_or_else(|| panic!("{line}"));
                assert!(day >= released.1.as_str(), "{}: {line}", h.fqdn);
                names.push(words[3].trim_end_matches(":amd64").to_owned());
                older += usize::from(version != "6.12.118-1");
            }
            assert!(!names.is_empty(), "{}: no kernel", h.fqdn);
            let installed = dpkg(&fs);
            for name in names {
                let version = installed
                    .get(&name)
                    .unwrap_or_else(|| panic!("{}: {name} not in status", h.fqdn));
                let release = name.trim_start_matches("linux-image-");
                assert!(version.starts_with(release.split('+').next().unwrap_or_default()));
                for file in [
                    format!("/boot/vmlinuz-{release}"),
                    format!("/usr/lib/modules/{release}"),
                    format!("/var/lib/dpkg/info/{name}.list"),
                ] {
                    assert!(fs.get(&file).is_some(), "{}: no {file}", h.fqdn);
                }
            }
        }
    }
    assert!(older > 0, "every host has the newest kernel");
}

#[test]
fn the_redis_log_is_that_of_one_server_whose_file_it_can_open() {
    let (h, _, fs) = host_running("redis");
    let path = "/var/log/redis/redis-server.log";
    let file = fs.get(path).unwrap_or_else(|| panic!("no {path}"));
    let redis = fs
        .read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("redis:x:")?.split(':').next())
        .and_then(|u| u.parse::<u32>().ok());
    assert_eq!((Some(file.uid), file.mode), (redis, 0o660), "{}", h.fqdn);
    let lines = log_lines(&fs, path);
    let server: BTreeSet<&str> = lines
        .iter()
        .filter_map(|l| l.split_once(":M ").map(|x| x.0))
        .collect();
    assert!((1..=3).contains(&server.len()), "{server:?}");
    let mut saves = 0;
    for (i, line) in lines.iter().enumerate() {
        let Some(child) = line.split_once("Background saving started by pid ") else {
            continue;
        };
        let saved = format!("{}:C ", child.1);
        let at = lines
            .iter()
            .position(|l| l.starts_with(&saved) && l.ends_with("DB saved on disk"));
        // The last save of the file may be cut off by the end of the logs.
        if let Some(at) = at {
            assert!(at > i, "{line}");
            saves += 1;
        }
    }
    assert!(saves > 5, "{saves}");
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with("Background saving terminated with success"))
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains(":M ") && l.ends_with("Configuration loaded"))
    );
}

#[test]
fn sudo_lines_are_those_of_a_terminal_session() {
    let mut commands = 0;
    for (h, _, fs) in hosts(every_application()) {
        for line in log_lines(&fs, "/var/log/auth.log") {
            if let Some(rest) = line.split_once(" sudo: ").map(|x| x.1) {
                if let Some((name, tail)) = rest.split_once(" : ") {
                    assert_eq!(name, format!("{:>8}", name.trim_start()), "{line}");
                    assert!(tail.starts_with("TTY=pts/"), "{}: {line}", h.fqdn);
                    commands += 1;
                } else if rest.contains("session opened") {
                    assert!(!rest.contains("by (uid="), "{line}");
                }
            }
        }
    }
    assert!(commands > 0);
}

#[test]
fn access_logs_agree_with_the_web_root_of_the_host() {
    for (application, path, root_size, missing_size) in [
        ("apache2", "/var/log/apache2/access.log", "10958", "472"),
        ("nginx", "/var/log/nginx/access.log", "615", "146"),
    ] {
        let (h, _, fs) = host_running(application);
        if application == "nginx" {
            let page = fs.get("/var/www/html/index.nginx-debian.html");
            assert_eq!(page.map(|e| e.size), Some(615), "{}", h.fqdn);
        }
        let lines = log_lines(&fs, path);
        assert!(!lines.is_empty(), "{application}: no requests");
        for line in lines {
            let url = between(&line, "\"GET ", " HTTP").unwrap_or_else(|| panic!("{line}"));
            let answer = between(&line, "HTTP/1.1\" ", " \"").unwrap_or_default();
            let served = url == "/" || (url == "/index.html" && application == "apache2");
            let expected = if served {
                format!("200 {root_size}")
            } else {
                format!("404 {missing_size}")
            };
            assert_eq!(answer, expected, "{line}");
        }
    }
}

#[test]
fn no_file_of_a_host_names_the_snapshot_the_image_was_built_from() {
    for (h, _, fs) in hosts(every_application()) {
        for e in fs.entries() {
            let text = e.content.as_deref().unwrap_or_default();
            assert!(
                !text.contains("snapshot.debian.org"),
                "{}: {}",
                h.fqdn,
                e.path
            );
        }
    }
}

#[test]
fn a_world_from_a_file_cannot_multiply_the_work_of_a_host() {
    use rsh_world::model::MailParty;
    use rsh_world::system::{PackageRun, RunKind};
    let mut w = world().clone();
    let system = w
        .content
        .host_systems
        .iter_mut()
        .find(|s| s.layers.iter().any(|l| l == "postfix"))
        .unwrap_or_else(|| panic!("no mail server"));
    let host = system.host.clone();
    let (owner, account) = system
        .accounts
        .iter()
        .find_map(|a| Some((a.person.clone()?, a.name.clone())))
        .unwrap_or_else(|| panic!("no person"));
    // Upgrades that swing between two dates would install a kernel each time.
    let at = system.runs.last().map_or(w.meta.reference_time, |r| r.at);
    for i in 0..5_000 {
        system.runs.push(PackageRun {
            at,
            as_of: Date::new(2026, if i % 2 == 0 { 1 } else { 10 }, 1)
                .unwrap_or_else(|| panic!("date")),
            kind: RunKind::Upgrade,
        });
    }
    // One message that names one mailbox many times.
    let message = w
        .content
        .messages
        .first_mut()
        .unwrap_or_else(|| panic!("no mail"));
    message.to = vec![MailParty::Person(owner); 20_000];
    let id = message.message_id.clone();
    let started = std::time::Instant::now();
    let fs = HostFs::of(&w, &host).unwrap_or_else(|e| panic!("{e}"));
    // Without the bounds this is 20 000 copies of a header of 20 000 addresses.
    assert!(started.elapsed().as_secs() < 120, "{:?}", started.elapsed());
    let mbox = fs.read(&format!("/var/mail/{account}")).unwrap_or_default();
    assert!(mbox.matches(&format!("Message-ID: {id}\n")).count() <= 1);
    let kernels = dpkg(&fs)
        .keys()
        .filter(|n| n.starts_with("linux-image-"))
        .count();
    assert!(kernels <= 32, "{kernels}");
}
