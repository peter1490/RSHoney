//! What to generate: the world specification.

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::model::HostRole;
use crate::naming::NamingConvention;
use crate::net::{Ipv4Net, Ipv6Net};

/// Largest specification document accepted, in bytes.
pub const MAX_SPEC_BYTES: usize = 1 << 20;

/// Ceiling for every configurable per-collection limit.
pub const HARD_MAX: u32 = 1_000_000;

/// A product to host on decoy hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductSpec {
    /// Catalogue product identifier.
    pub product: String,
    /// Role of the hosts.
    pub role: HostRole,
    /// Number of hosts.
    #[serde(default = "one")]
    pub count: u16,
    /// Reachable from the internet (public address, public name).
    #[serde(default)]
    pub exposed: bool,
    /// Site code or index (`0` = headquarters); headquarters when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<u16>,
}

fn one() -> u16 {
    1
}

/// A public certificate authority's issuing practice, supplied by the operator (the issuer's
/// name and validity are facts about a real authority, so they are never invented here).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCaSpec {
    /// Issuer common name.
    pub issuer_cn: String,
    /// Validity, days.
    pub validity_days: u32,
    /// Renewal this many days before expiry.
    pub renew_before_days: u32,
    /// Key algorithm.
    pub key_algorithm: String,
    /// Key size.
    pub key_bits: u32,
}

/// How interface identifiers (the low 64 bits) of IPv6 addresses are chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceIdScheme {
    /// The IPv4 address's last octet written as hexadecimal digits that read as the decimal
    /// value (`10.1.10.25` gives `::25`), the usual habit for statically numbered servers.
    V4Suffix,
    /// Modified EUI-64 from the interface's MAC address (SLAAC without privacy extensions).
    Eui64,
    /// Random 64-bit identifiers (SLAAC with stable-privacy or temporary addresses).
    Random,
}

/// Dual-stack addressing. Absent: the world is IPv4 only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Spec {
    /// Private prefix the subnets' /64s are carved from: a unique-local (`fc00::/7`) prefix of
    /// length 48 or shorter. A random unique-local /48 (RFC 4193) when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Ipv6Net>,
    /// Public prefix the organisation pretends to own, supplied by the operator; a /48 of the
    /// documentation prefix `2001:db8::/32` (RFC 3849) when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_prefix: Option<Ipv6Net>,
    /// Interface identifiers of servers and network devices.
    #[serde(default = "v4_suffix")]
    pub servers: InterfaceIdScheme,
    /// Interface identifiers of workstations.
    #[serde(default = "random_ids")]
    pub workstations: InterfaceIdScheme,
    /// Give firewall and VPN gateway configurations IPv6 address objects and policies, derived
    /// from their IPv4 ones. Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub device_policies: bool,
}

fn v4_suffix() -> InterfaceIdScheme {
    InterfaceIdScheme::V4Suffix
}

fn random_ids() -> InterfaceIdScheme {
    InterfaceIdScheme::Random
}

impl Default for Ipv6Spec {
    fn default() -> Self {
        Self {
            prefix: None,
            public_prefix: None,
            servers: InterfaceIdScheme::V4Suffix,
            workstations: InterfaceIdScheme::Random,
            device_policies: false,
        }
    }
}

/// How much content to generate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ContentSpec {
    /// Mailboxes with history (administrators of decoys first, then a sample).
    pub mailboxes: u32,
    /// Threads started per mailbox owner, on average.
    pub threads_per_mailbox: u32,
    /// Files per department share, on average.
    pub files_per_share: u32,
    /// Home directories with content.
    pub home_directories: u32,
    /// Posts per content-management site.
    pub cms_posts: u32,
    /// Days of log history kept in the world (older history is rotated away).
    pub log_tail_days: u32,
    /// Generate one workstation per active person.
    pub workstations: bool,
    /// Generate directory entries.
    pub directory: bool,
    /// Non-decoy servers that also get shell histories, process lists, home-directory files
    /// and logs (jump hosts first), so that lateral movement from a decoy finds lived-in hosts.
    pub background_hosts: u32,
    /// Staff turnover per year, per mille of the active headcount: a refresh removes and hires
    /// about this many people over its window.
    pub turnover_permille_per_year: u32,
    /// Generate the DNS zones of the organisation: internal (split-horizon included), reverse
    /// and public. Off by default.
    #[serde(skip_serializing_if = "is_false")]
    pub dns_zones: bool,
    /// Generate configurations for routers and switches too (firewalls and VPN gateways
    /// always get one). Off by default.
    #[serde(skip_serializing_if = "is_false")]
    pub network_devices: bool,
}

/// Keeps switches that are off out of the serialised specification, so that a world which
/// does not use them is byte for byte what it was.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(v: &bool) -> bool {
    !*v
}

impl Default for ContentSpec {
    fn default() -> Self {
        Self {
            mailboxes: 24,
            threads_per_mailbox: 6,
            files_per_share: 60,
            home_directories: 12,
            cms_posts: 18,
            log_tail_days: 3,
            workstations: true,
            directory: true,
            background_hosts: 6,
            turnover_permille_per_year: 120,
            dns_zones: false,
            network_devices: false,
        }
    }
}

/// Explicit bounds on generation, so that no specification can exhaust time or memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// People.
    pub max_people: u32,
    /// Hosts.
    pub max_hosts: u32,
    /// Sites.
    pub max_sites: u32,
    /// Messages in total.
    pub max_messages: u32,
    /// File entries in total.
    pub max_files: u32,
    /// Log entries in total.
    pub max_log_entries: u32,
    /// Certificates in total.
    pub max_certificates: u32,
    /// Firewall policies per device.
    pub max_policies: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_people: 20_000,
            max_hosts: 40_000,
            max_sites: 32,
            max_messages: 50_000,
            max_files: 100_000,
            max_log_entries: 200_000,
            max_certificates: 20_000,
            max_policies: 2_000,
        }
    }
}

/// The world specification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldSpec {
    /// World identifier (slug).
    pub id: String,
    /// Sector key (sector pack).
    pub sector: String,
    /// Country code (country pack).
    pub country: String,
    /// Working language; the country's first language when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Number of people.
    pub people: u32,
    /// Number of sites; derived from the size when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sites: Option<u32>,
    /// "Now" of the generated world.
    pub reference_time: Timestamp,
    /// Organisation name chosen by the operator; generated when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation_name: Option<String>,
    /// Public domains supplied by the operator, primary first. When empty, the world uses a
    /// name under the reserved `.example` top-level domain (RFC 2606): this crate never
    /// invents a name under a real public suffix.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Public ranges the organisation pretends to own, supplied by the operator.
    #[serde(default)]
    pub public_ranges: Vec<Ipv4Net>,
    /// Private supernet; one of 10/8, 172.16/12, 192.168/16 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_supernet: Option<Ipv4Net>,
    /// External mail domains for outside correspondents and commenters, supplied by the
    /// operator; reserved example names when empty.
    #[serde(default)]
    pub external_domains: Vec<String>,
    /// Products to host.
    #[serde(default)]
    pub products: Vec<ProductSpec>,
    /// Public certificate authority practice for exposed hosts; when absent they use the
    /// role's default practice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ca: Option<PublicCaSpec>,
    /// Naming convention to use instead of one from the naming pack (to mirror an internal
    /// convention).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub naming: Option<NamingConvention>,
    /// Content volumes.
    #[serde(default)]
    pub content: ContentSpec,
    /// Bounds.
    #[serde(default)]
    pub limits: Limits,
    /// Dual-stack addressing; IPv4 only when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Spec>,
}

impl WorldSpec {
    /// A minimal specification (no products, default content).
    pub fn new(
        id: &str,
        sector: &str,
        country: &str,
        people: u32,
        reference_time: Timestamp,
    ) -> Self {
        Self {
            id: id.to_owned(),
            sector: sector.to_owned(),
            country: country.to_owned(),
            language: None,
            people,
            sites: None,
            reference_time,
            organisation_name: None,
            domains: Vec::new(),
            public_ranges: Vec::new(),
            private_supernet: None,
            external_domains: Vec::new(),
            products: Vec::new(),
            public_ca: None,
            naming: None,
            content: ContentSpec::default(),
            limits: Limits::default(),
            ipv6: None,
        }
    }

    /// Loads a specification from YAML.
    pub fn from_yaml_str(text: &str) -> Result<Self, WorldError> {
        if text.len() > MAX_SPEC_BYTES {
            return Err(WorldError::TooLarge {
                what: "specification",
                size: text.len(),
                limit: MAX_SPEC_BYTES,
            });
        }
        serde_yaml_ng::from_str(text).map_err(|e| WorldError::Parse {
            what: "specification",
            message: e.to_string(),
        })
    }

    /// Checks the specification against its limits and basic rules.
    pub fn validate(&self) -> Result<(), WorldError> {
        let invalid = |m: String| Err(WorldError::InvalidSpec(m));
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return invalid("id must be 1-64 characters of a-z, 0-9 and `-`".into());
        }
        let l = &self.limits;
        if l.max_people > HARD_MAX
            || l.max_hosts > HARD_MAX
            || l.max_messages > HARD_MAX
            || l.max_files > HARD_MAX * 5
            || l.max_log_entries > HARD_MAX * 10
            || l.max_certificates > HARD_MAX
            || l.max_policies > HARD_MAX
            || l.max_sites > 1024
        {
            return invalid(format!(
                "limits are capped at {HARD_MAX} entities per collection"
            ));
        }
        let c = &self.content;
        if c.mailboxes > l.max_people
            || c.threads_per_mailbox > 1000
            || c.files_per_share > 100_000
            || c.home_directories > l.max_people
            || c.cms_posts > 10_000
            || c.log_tail_days > 366
            || c.background_hosts > l.max_hosts
            || c.turnover_permille_per_year > 1000
        {
            return invalid("content volumes are out of range".into());
        }
        let year = self.reference_time.unix_seconds().div_euclid(31_556_952) + 1970;
        if !(2000..=2200).contains(&year) {
            return invalid("reference_time must be between 2000 and 2200".into());
        }
        if self.people < 5 {
            return invalid("at least 5 people are needed for an organisation".into());
        }
        if self.people > self.limits.max_people {
            return invalid(format!(
                "{} people exceed the limit of {}",
                self.people, self.limits.max_people
            ));
        }
        if let Some(s) = self.sites
            && (s == 0 || s > self.limits.max_sites)
        {
            return invalid(format!("sites must be 1-{}", self.limits.max_sites));
        }
        let decoys: u32 = self.products.iter().map(|p| u32::from(p.count)).sum();
        if decoys > self.limits.max_hosts {
            return invalid("too many product hosts".into());
        }
        if self.products.iter().any(|p| p.exposed) && self.public_ranges.is_empty() {
            return invalid("exposed products need operator-supplied public_ranges".into());
        }
        for d in self.domains.iter().chain(&self.external_domains) {
            if !crate::check::is_dns_name(d) {
                return invalid(format!("`{d}` is not a DNS name"));
            }
        }
        if let Some(v6) = &self.ipv6 {
            if let Some(p) = v6.prefix
                && (p.prefix() > 48 || !p.is_unique_local())
            {
                return invalid(
                    "ipv6.prefix must be a unique-local (fc00::/7) /48 or larger".into(),
                );
            }
            if let Some(p) = v6.public_prefix
                && (p.prefix() > 56 || p.is_unique_local())
            {
                return invalid("ipv6.public_prefix must be a global /56 or larger".into());
            }
        }
        if let Some(n) = self.private_supernet {
            if n.prefix() > 16 {
                return invalid("private_supernet must be a /16 or larger".into());
            }
            let rfc1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
                .iter()
                .filter_map(|r| r.parse::<Ipv4Net>().ok())
                .any(|r| r.contains_net(&n));
            if !rfc1918 {
                return invalid("private_supernet must be inside RFC 1918 space".into());
            }
        }
        Ok(())
    }
}
