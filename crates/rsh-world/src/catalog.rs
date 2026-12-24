//! The software catalogue: product facts the world needs (versions and their release dates,
//! patch levels, interface names, MAC prefixes, certificate practices, log streams, shell
//! material, CMS plugins).
//!
//! These are facts an attacker can fingerprint, so under rule R1 the crate ships none of them:
//! the catalogue is supplied by the caller (built from lab captures and vendor release notes).
//! The test suite uses `tests/fixtures/illustrative-catalog.yaml`, which is marked UNVERIFIED.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::calendar::Date;
use crate::error::WorldError;
use crate::image::{FileKind, ImageDescriptor, Layer, check_layer};
use crate::logfmt::LineLayout;
use crate::model::HostRole;

/// Largest catalogue document accepted, in bytes.
pub const MAX_CATALOG_BYTES: usize = 4 << 20;

/// Kind of product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductKind {
    /// General-purpose operating system.
    Os,
    /// Appliance firmware (the product is the whole host).
    Appliance,
    /// Application installed on an operating system.
    Application,
}

/// A patch level of a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRelease {
    /// Level as the product names it.
    pub level: String,
    /// Build after the patch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Release date.
    pub released: Date,
}

/// A release (version line) of a product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// Version.
    pub version: String,
    /// Build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Release date.
    pub released: Date,
    /// Patches, oldest first.
    #[serde(default)]
    pub patches: Vec<PatchRelease>,
}

/// Who issues a certificate under a practice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PracticeIssuer {
    /// Generated on the host.
    SelfSigned,
    /// The organisation's certificate authority.
    InternalCa,
    /// A public authority (operator-supplied practice).
    Public,
}

/// How a certificate is issued and renewed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertPractice {
    /// Practice identifier; also the certificate-factory template exported in personas.
    pub id: String,
    /// Issuer.
    pub issuer: PracticeIssuer,
    /// Validity, days.
    pub validity_days: u32,
    /// Renewal this many days before expiry (0: never renewed, the host keeps it).
    pub renew_before_days: u32,
    /// Key algorithm.
    pub key_algorithm: String,
    /// Key size.
    pub key_bits: u32,
    /// Usage (`https`, `rdp`, `ldaps`, `https-admin`…).
    pub usage: Vec<String>,
    /// Subject includes the organisation name.
    #[serde(default)]
    pub subject_org: bool,
    /// Common name: `fqdn` or `hostname`.
    #[serde(default = "fqdn")]
    pub common_name: String,
}

fn fqdn() -> String {
    "fqdn".into()
}

/// A process to show in process lists. Fields are templates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTemplate {
    /// Account.
    pub user: String,
    /// Command line.
    pub command: String,
    /// Started at boot (true) or later.
    #[serde(default = "yes")]
    pub at_boot: bool,
}

fn yes() -> bool {
    true
}

/// Shell material of an operating system or appliance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellMaterial {
    /// History command templates. Slots: `host.*`, `peer.*`, `dc.*`, `fs.*`, `db.*`,
    /// `svc.name`, `user.account`, `domain.*`, `subnet.servers`, `token.password`,
    /// `token.api_key`.
    pub history: Vec<String>,
    /// Commands per history: minimum and maximum.
    pub history_length: [u32; 2],
    /// Processes.
    pub processes: Vec<ProcessTemplate>,
    /// Files in the accounts' home directories (SSH client keys and configuration).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ShellFileTemplate>,
}

/// A small file the product's users keep in their home directory. Fields are templates with
/// the history slots plus `account`; `{token.ssh_key}` in `text` plants an SSH private key
/// honeytoken that opens `target` (the host the history's commands talk to).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellFileTemplate {
    /// Path relative to the home directory, `/`-separated (`.ssh/id_ed25519`).
    pub path: String,
    /// Permission bits as the product writes them.
    pub mode: String,
    /// Content.
    pub text: String,
    /// Share of accounts that have the file, per mille.
    #[serde(default = "always")]
    pub permille: u32,
    /// Only accounts of people (administrators), not the product's local administrator.
    #[serde(default)]
    pub people_only: bool,
    /// Path of an earlier file of this list: this one is written only when that one was (an
    /// SSH client configuration naming the key it uses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires: Option<String>,
}

fn always() -> u32 {
    1000
}

/// A structured log event kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEventDescriptor {
    /// Event kind.
    pub event: String,
    /// Relative weight.
    pub weight: u32,
    /// Field templates. Slots: `user.account`, `src.ip`, `host.hostname`, `svc.name`,
    /// `peer.hostname`.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Only during working hours (user activity) rather than around the clock.
    #[serde(default)]
    pub working_hours: bool,
    /// Which accounts `{user}` names.
    #[serde(default, skip_serializing_if = "AccountClass::is_person")]
    pub account: AccountClass,
    /// Lines of the same session that follow this one, sharing its values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub follow: Vec<FollowUp>,
}

/// Which accounts the `{user}` slot of an event names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountClass {
    /// A person employed at the time of the event.
    #[default]
    Person,
    /// An account that can log in to the host the log is on (`{uid}` is set too); the event
    /// is left out on hosts without one.
    Login,
}

impl AccountClass {
    fn is_person(&self) -> bool {
        matches!(self, AccountClass::Person)
    }
}

/// A line that follows an event of a log stream (a session opened, then closed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowUp {
    /// Event kind.
    pub event: String,
    /// Delay after the line before, seconds: minimum and maximum.
    pub after_seconds: [u32; 2],
    /// Share of the events it follows, per mille.
    #[serde(default = "always")]
    pub permille: u32,
    /// Field templates, with the slots of the event.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// An event written at fixed times of the day (a cron job).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledEvent {
    /// Minutes of the hour.
    pub minutes: Vec<u32>,
    /// Hours of the day in local time; empty means every hour.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hours: Vec<u32>,
    /// Event kind.
    pub event: String,
    /// Field templates.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Lines of the same job that follow it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub follow: Vec<FollowUp>,
}

/// A log stream of a product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogDescriptor {
    /// Name.
    pub name: String,
    /// Path.
    pub path: String,
    /// Rotation period, days.
    pub rotation_days: u32,
    /// Rotated files kept.
    pub retention: u32,
    /// Typical entries per hour.
    pub rate_per_hour: u32,
    /// Event kinds.
    pub events: Vec<LogEventDescriptor>,
    /// Line format; a consumer that has its own for the product may ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<LineLayout>,
    /// Lines written, in order, each time the host boots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot: Vec<LogEventDescriptor>,
    /// Lines written at fixed times of the day.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schedule: Vec<ScheduledEvent>,
    /// Names of other streams of the product whose lines this file holds too, as a syslog
    /// daemon writes one line to several files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub includes: Vec<String>,
    /// Format of the `{clock}` slot of this stream's fields, for a daemon that writes its own
    /// time inside the message (`LineLayout::time` directives, in the host's local time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<String>,
}

/// A CMS plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDescriptor {
    /// Slug.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Versions with release dates, oldest first.
    pub releases: Vec<PluginRelease>,
}

/// A plugin version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRelease {
    /// Version.
    pub version: String,
    /// Release date.
    pub released: Date,
}

/// CMS material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsMaterial {
    /// User roles, most privileged first.
    pub roles: Vec<String>,
    /// Plugins that may be installed.
    pub plugins: Vec<PluginDescriptor>,
    /// URL path of the site under the host name (`/`, `/blog/`).
    #[serde(default = "slash")]
    pub base_path: String,
}

fn slash() -> String {
    "/".into()
}

/// A listening service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDescriptor {
    /// Name.
    pub name: String,
    /// Transport.
    pub transport: String,
    /// Port.
    pub port: u16,
}

/// Serial number format: a prefix followed by characters from an alphabet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialFormat {
    /// Prefix.
    pub prefix: String,
    /// Characters after the prefix.
    pub length: u8,
    /// Alphabet.
    pub alphabet: String,
}

/// One product.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductDescriptor {
    /// Identifier.
    pub id: String,
    /// Kind.
    pub kind: ProductKind,
    /// Family slug exported as `os.family`.
    pub family: String,
    /// Product name.
    pub name: String,
    /// Edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// For applications: operating systems it runs on.
    #[serde(default)]
    pub runs_on: Vec<String>,
    /// Releases, oldest first.
    pub releases: Vec<Release>,
    /// Hosts running it can join the directory domain.
    #[serde(default)]
    pub domain_joinable: bool,
    /// Hosts running it have a NetBIOS name.
    #[serde(default)]
    pub netbios: bool,
    /// Built-in administrator account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_admin: Option<String>,
    /// Interface names, in order.
    #[serde(default)]
    pub interface_names: Vec<String>,
    /// MAC prefixes (OUI) used by this product's hosts.
    #[serde(default)]
    pub mac_ouis: Vec<String>,
    /// Certificate practice that overrides the role's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertPractice>,
    /// Serial number format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialFormat>,
    /// Listening services.
    #[serde(default)]
    pub services: Vec<ServiceDescriptor>,
    /// Shell material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<ShellMaterial>,
    /// Log streams.
    #[serde(default)]
    pub logs: Vec<LogDescriptor>,
    /// The captured filesystem, packages and accounts of an operating system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageDescriptor>,
    /// What installing an application adds to its operating system's image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<Layer>,
    /// CMS material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cms: Option<CmsMaterial>,
    /// Product facts copied to personas under `facts.product`.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub facts: Map<String, Value>,
}

/// The catalogue.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    /// Products.
    pub products: Vec<ProductDescriptor>,
    /// Operating systems or appliances for infrastructure hosts, per role. A role without an
    /// entry is not generated.
    #[serde(default)]
    pub role_defaults: BTreeMap<HostRole, Vec<String>>,
    /// Applications installed on the hosts of a role: each host without a product of its own
    /// gets one of those that run on its operating system.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_applications: BTreeMap<HostRole, Vec<String>>,
    /// MAC prefixes for hosts whose product lists none (the virtualisation platform's).
    #[serde(default)]
    pub default_mac_ouis: Vec<String>,
}

impl Catalog {
    /// Loads and validates a catalogue from YAML.
    pub fn from_yaml_str(text: &str) -> Result<Self, WorldError> {
        if text.len() > MAX_CATALOG_BYTES {
            return Err(WorldError::TooLarge {
                what: "catalogue",
                size: text.len(),
                limit: MAX_CATALOG_BYTES,
            });
        }
        let c: Catalog = serde_yaml_ng::from_str(text).map_err(|e| WorldError::Parse {
            what: "catalogue",
            message: e.to_string(),
        })?;
        c.validate()?;
        Ok(c)
    }

    /// Checks identifiers, orderings and references.
    pub fn validate(&self) -> Result<(), WorldError> {
        let mut seen = std::collections::BTreeSet::new();
        for p in &self.products {
            if !seen.insert(p.id.as_str()) {
                return Err(WorldError::Catalog(format!("duplicate product `{}`", p.id)));
            }
            if p.releases.is_empty() {
                return Err(WorldError::Catalog(format!("`{}` has no release", p.id)));
            }
            if p.releases
                .windows(2)
                .any(|w| matches!(w, [a, b] if a.released > b.released))
            {
                return Err(WorldError::Catalog(format!(
                    "`{}` releases are not in date order",
                    p.id
                )));
            }
            for r in &p.releases {
                if r.patches
                    .windows(2)
                    .any(|w| matches!(w, [a, b] if a.released > b.released))
                    || r.patches.iter().any(|x| x.released < r.released)
                {
                    return Err(WorldError::Catalog(format!(
                        "`{}` {} patches are not in date order after the release",
                        p.id, r.version
                    )));
                }
            }
            for oui in &p.mac_ouis {
                if crate::net::Mac::parse_oui(oui).is_none() {
                    return Err(WorldError::Catalog(format!(
                        "bad OUI `{oui}` in `{}`",
                        p.id
                    )));
                }
            }
            if let Some(cert) = &p.certificate
                && (cert.validity_days == 0 || cert.renew_before_days >= cert.validity_days)
            {
                return Err(WorldError::Catalog(format!(
                    "`{}` certificate practice needs validity > renew_before > = 0",
                    p.id
                )));
            }
            if let Some(s) = &p.shell
                && (s.history_length[0] > s.history_length[1] || s.history_length[1] > 10_000)
            {
                return Err(WorldError::Catalog(format!("`{}` history_length", p.id)));
            }
            if let Some(s) = &p.shell {
                if s.files.len() > 64 {
                    return Err(WorldError::Catalog(format!(
                        "`{}` has over 64 shell files",
                        p.id
                    )));
                }
                for f in &s.files {
                    let bad_path = f.path.is_empty()
                        || f.path.len() > 255
                        || f.path.starts_with('/')
                        || f.path.split('/').any(|c| c.is_empty() || c == "..");
                    if bad_path
                        || f.permille > 1000
                        || f.text.len() > 65_536
                        || f.mode.len() > 8
                        || !f.mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
                    {
                        return Err(WorldError::Catalog(format!(
                            "`{}` shell file `{}`: relative path without `..`, octal mode, \
                             permille ≤ 1000 and text ≤ 64 KiB",
                            p.id,
                            f.path.chars().take(64).collect::<String>()
                        )));
                    }
                }
            }
            if let Some(s) = &p.serial
                && (s.alphabet.is_empty() || s.length > 64)
            {
                return Err(WorldError::Catalog(format!("`{}` serial format", p.id)));
            }
        }
        for p in &self.products {
            for os in &p.runs_on {
                if !seen.contains(os.as_str()) {
                    return Err(WorldError::Catalog(format!(
                        "`{}` runs on unknown `{os}`",
                        p.id
                    )));
                }
            }
        }
        for (role, ids) in &self.role_applications {
            for id in ids {
                match self.product(id) {
                    Some(p) if p.kind == ProductKind::Application && !p.runs_on.is_empty() => {}
                    _ => {
                        return Err(WorldError::Catalog(format!(
                            "role `{role}` application `{id}` is not an application with \
                             `runs_on`"
                        )));
                    }
                }
            }
        }
        self.validate_images()?;
        self.validate_logs()?;
        for (role, ids) in &self.role_defaults {
            for id in ids {
                match self.product(id) {
                    Some(p) if p.kind != ProductKind::Application => {}
                    _ => {
                        return Err(WorldError::Catalog(format!(
                            "role `{role}` default `{id}` is not an operating system or appliance"
                        )));
                    }
                }
            }
        }
        for oui in &self.default_mac_ouis {
            if crate::net::Mac::parse_oui(oui).is_none() {
                return Err(WorldError::Catalog(format!("bad OUI `{oui}`")));
            }
        }
        Ok(())
    }

    /// Images and overlays: bounded, well-formed, on the right kind of product.
    fn validate_images(&self) -> Result<(), WorldError> {
        let mut problems = Vec::new();
        for p in &self.products {
            if let Some(image) = &p.image {
                if p.kind == ProductKind::Application {
                    problems.push(format!("`{}`: only an operating system has an image", p.id));
                }
                check_layer(&format!("`{}` image", p.id), &image.base, &mut problems);
                // A version is looked up as the last row of its package published by a
                // date, so the rows of one package are in date order.
                let mut latest = std::collections::BTreeMap::new();
                for (name, _, released) in &image.history {
                    if latest
                        .insert(name.as_str(), *released)
                        .is_some_and(|before| before > *released)
                    {
                        problems.push(format!(
                            "`{}`: the history of `{name}` is not in date order",
                            p.id
                        ));
                    }
                }
                if image.base.files.is_empty() {
                    problems.push(format!("`{}`: an image with no file", p.id));
                }
                if !image
                    .base
                    .files
                    .iter()
                    .any(|f| f.path == "/" && f.kind == FileKind::Dir)
                {
                    problems.push(format!("`{}`: the image has no root directory", p.id));
                }
            }
            if let Some(overlay) = &p.overlay {
                if p.kind != ProductKind::Application {
                    problems.push(format!("`{}`: only an application has an overlay", p.id));
                }
                check_layer(&format!("`{}` overlay", p.id), overlay, &mut problems);
                if let Some(v) = &overlay.version_package
                    && !overlay.packages.iter().any(|x| &x.name == v)
                {
                    problems.push(format!(
                        "`{}`: the overlay does not install its version package `{v}`",
                        p.id
                    ));
                }
                if !p
                    .runs_on
                    .iter()
                    .any(|os| self.product(os).is_some_and(|o| o.image.is_some()))
                {
                    problems.push(format!(
                        "`{}`: an overlay needs an operating system with an image in `runs_on`",
                        p.id
                    ));
                }
            }
        }
        match problems.first() {
            None => Ok(()),
            Some(first) => Err(WorldError::Catalog(format!(
                "{first} ({} problem(s))",
                problems.len()
            ))),
        }
    }

    /// Log descriptors: bounded delays and times, one-line templates, known includes.
    fn validate_logs(&self) -> Result<(), WorldError> {
        let control = |s: &str| s.chars().any(char::is_control);
        // A stream that a log includes may belong to another product: the host's system log
        // carries the mail lines of the mail server installed on it.
        let names: std::collections::BTreeSet<&str> = self
            .products
            .iter()
            .flat_map(|p| p.logs.iter().map(|l| l.name.as_str()))
            .collect();
        for p in &self.products {
            for log in &p.logs {
                let bad = |why: &str| {
                    Err(WorldError::Catalog(format!(
                        "`{}` log `{}`: {why}",
                        p.id, log.name
                    )))
                };
                if let Some(layout) = &log.layout
                    && std::iter::once(layout.line.as_str())
                        .chain(layout.events.values().map(String::as_str))
                        .chain([layout.time.as_str(), layout.field.as_str()])
                        .any(control)
                {
                    return bad("a line template holds a control character");
                }
                let follow_ups = log
                    .events
                    .iter()
                    .chain(&log.boot)
                    .flat_map(|e| &e.follow)
                    .chain(log.schedule.iter().flat_map(|s| &s.follow));
                for f in follow_ups {
                    if f.after_seconds[0] > f.after_seconds[1]
                        || f.after_seconds[1] > 86_400
                        || f.permille > 1000
                    {
                        return bad("follow-ups need min <= max <= 86400 s and permille <= 1000");
                    }
                }
                for s in &log.schedule {
                    if s.minutes.is_empty()
                        || s.minutes.iter().any(|m| *m > 59)
                        || s.hours.iter().any(|h| *h > 23)
                    {
                        return bad("a schedule needs minutes 0-59 and hours 0-23");
                    }
                }
                if log
                    .clock
                    .as_deref()
                    .is_some_and(|c| c.len() > 64 || control(c))
                {
                    return bad("the clock needs at most 64 characters on one line");
                }
                if log.boot.len() > 256 || log.schedule.len() > 64 {
                    return bad("over 256 boot lines or 64 schedules");
                }
                if log.includes.iter().any(|i| !names.contains(i.as_str())) {
                    return bad("includes an unknown stream");
                }
            }
        }
        Ok(())
    }

    /// Product by identifier.
    pub fn product(&self, id: &str) -> Option<&ProductDescriptor> {
        self.products.iter().find(|p| p.id == id)
    }
}

impl ProductDescriptor {
    /// The latest release published on or before `date`.
    pub fn release_at(&self, date: Date) -> Option<&Release> {
        self.releases.iter().rev().find(|r| r.released <= date)
    }

    /// The latest patch of `release` published on or before `date`.
    pub fn patch_at(release: &Release, date: Date) -> Option<&PatchRelease> {
        release.patches.iter().rev().find(|p| p.released <= date)
    }
}
