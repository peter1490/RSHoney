//! The world model: a fictional organisation, its network, hosts, people and content.
//!
//! Every collection is a `Vec` in identifier order and every map is a `BTreeMap`, so the
//! serialised form is canonical. Entities refer to each other by typed identifiers
//! (`per-00012`, `hst-00003`); the checker reports any reference that does not resolve.
//!
//! Time-dependent content is append-only by construction: a renewed certificate is a new
//! certificate pointing at its predecessor, a message records its own deliveries into
//! mailboxes, a log grows by new segments. A refresh therefore only adds entities, and
//! [`crate::freeze::verify_refresh`] can prove that nothing already visible changed.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::calendar::{Date, WorkCalendar};
use crate::logfmt::LineLayout;
use crate::naming::NamingConvention;
use crate::net::{Ipv4Net, Ipv6Net, Mac};
use crate::spec::WorldSpec;
use crate::system::{HostSystem, SystemImage};

/// Version of the serialised world format.
pub const FORMAT_VERSION: u32 = 1;

macro_rules! entity_id {
    ($(#[doc = $doc:literal])* $name:ident, $prefix:literal) => {
        $(#[doc = $doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// Identifier prefix.
            pub const PREFIX: &'static str = $prefix;

            /// The `n`-th identifier of this kind (`prefix-0000n`).
            pub fn new(n: u32) -> Self {
                Self(format!("{}-{:05}", $prefix, n))
            }

            /// The identifier text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The sequence number, when the identifier is well formed.
            pub fn number(&self) -> Option<u32> {
                self.0
                    .strip_prefix($prefix)
                    .and_then(|r| r.strip_prefix('-'))
                    .and_then(|n| n.parse().ok())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

entity_id!(
    /// A site.
    SiteId, "site");
entity_id!(
    /// A captured operating-system image.
    ImageId, "img");
entity_id!(
    /// The operating system of a host.
    SystemId, "sys");
entity_id!(
    /// A subnet of the address plan.
    SubnetId, "net");
entity_id!(
    /// A department.
    DeptId, "dept");
entity_id!(
    /// A person.
    PersonId, "per");
entity_id!(
    /// A group.
    GroupId, "grp");
entity_id!(
    /// A service account.
    ServiceAccountId, "svc");
entity_id!(
    /// A host.
    HostId, "hst");
entity_id!(
    /// A certificate.
    CertId, "crt");
entity_id!(
    /// An administration relation.
    AdminId, "adm");
entity_id!(
    /// A network flow.
    FlowId, "flow");
entity_id!(
    /// A mailbox.
    MailboxId, "mbx");
entity_id!(
    /// A mail thread.
    ThreadId, "thr");
entity_id!(
    /// A mail message.
    MessageId, "msg");
entity_id!(
    /// A file tree (share, home directory, web root).
    TreeId, "tree");
entity_id!(
    /// A content-management site.
    CmsId, "cms");
entity_id!(
    /// A network-device configuration.
    ConfigId, "cfg");
entity_id!(
    /// A host's shell state.
    ShellId, "sh");
entity_id!(
    /// A log stream.
    LogStreamId, "log");
entity_id!(
    /// A log segment.
    SegmentId, "seg");
entity_id!(
    /// A honeytoken slot.
    SlotId, "slot");
entity_id!(
    /// Imported content.
    ImportedId, "imp");
entity_id!(
    /// External organisation (supplier, customer, partner).
    PartnerId, "ptn");
entity_id!(
    /// A DNS zone.
    DnsZoneId, "zone");

/// Role of a host in the organisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRole {
    /// Directory server / domain controller.
    DomainController,
    /// File server.
    FileServer,
    /// Mail server.
    MailServer,
    /// Web server.
    WebServer,
    /// Content-management site.
    Cms,
    /// Database server.
    Database,
    /// Application server.
    AppServer,
    /// Print server.
    PrintServer,
    /// Backup server.
    Backup,
    /// Monitoring server.
    Monitoring,
    /// Administration jump host.
    JumpHost,
    /// Virtualisation host.
    Hypervisor,
    /// Certificate authority.
    Pki,
    /// Firewall.
    Firewall,
    /// VPN gateway.
    VpnGateway,
    /// Router.
    Router,
    /// Switch.
    Switch,
    /// Workstation or laptop.
    Workstation,
    /// Wireless LAN controller.
    WirelessController,
    /// Wireless access point.
    AccessPoint,
    /// Network printer or multifunction device.
    Printer,
}

impl HostRole {
    /// Every role.
    pub const ALL: [HostRole; 21] = [
        HostRole::DomainController,
        HostRole::FileServer,
        HostRole::MailServer,
        HostRole::WebServer,
        HostRole::Cms,
        HostRole::Database,
        HostRole::AppServer,
        HostRole::PrintServer,
        HostRole::Backup,
        HostRole::Monitoring,
        HostRole::JumpHost,
        HostRole::Hypervisor,
        HostRole::Pki,
        HostRole::Firewall,
        HostRole::VpnGateway,
        HostRole::Router,
        HostRole::Switch,
        HostRole::Workstation,
        HostRole::WirelessController,
        HostRole::AccessPoint,
        HostRole::Printer,
    ];

    /// Snake-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            HostRole::DomainController => "domain_controller",
            HostRole::FileServer => "file_server",
            HostRole::MailServer => "mail_server",
            HostRole::WebServer => "web_server",
            HostRole::Cms => "cms",
            HostRole::Database => "database",
            HostRole::AppServer => "app_server",
            HostRole::PrintServer => "print_server",
            HostRole::Backup => "backup",
            HostRole::Monitoring => "monitoring",
            HostRole::JumpHost => "jump_host",
            HostRole::Hypervisor => "hypervisor",
            HostRole::Pki => "pki",
            HostRole::Firewall => "firewall",
            HostRole::VpnGateway => "vpn_gateway",
            HostRole::Router => "router",
            HostRole::Switch => "switch",
            HostRole::Workstation => "workstation",
            HostRole::WirelessController => "wireless_controller",
            HostRole::AccessPoint => "access_point",
            HostRole::Printer => "printer",
        }
    }

    /// Network devices get a device configuration instead of a shell.
    pub fn is_network_device(self) -> bool {
        matches!(
            self,
            HostRole::Firewall
                | HostRole::VpnGateway
                | HostRole::Router
                | HostRole::Switch
                | HostRole::WirelessController
                | HostRole::AccessPoint
        )
    }

    /// Embedded devices without an interactive shell or device configuration (printers).
    pub fn is_embedded(self) -> bool {
        matches!(self, HostRole::Printer)
    }
}

impl fmt::Display for HostRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The whole world. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct World {
    /// Format, identity, seed, specification and reference time.
    pub meta: WorldMeta,
    /// The organisation.
    pub organisation: Organisation,
    /// Its domains.
    pub domains: Domains,
    /// Its address plan.
    pub address_plan: AddressPlan,
    /// Its naming convention.
    pub naming: NamingConvention,
    /// Sites.
    pub sites: Vec<Site>,
    /// External organisations the world deals with (fictional, like everything else).
    pub partners: Vec<Partner>,
    /// Departments.
    pub departments: Vec<Department>,
    /// People.
    pub people: Vec<Person>,
    /// Groups.
    pub groups: Vec<Group>,
    /// Service accounts.
    pub service_accounts: Vec<ServiceAccount>,
    /// Hosts.
    pub hosts: Vec<Host>,
    /// Certificates, renewals included (each renewal points at its predecessor).
    pub certificates: Vec<Certificate>,
    /// Who administers which host.
    pub admin_relations: Vec<AdminRelation>,
    /// Which host talks to which.
    pub flows: Vec<Flow>,
    /// Generated content.
    pub content: Content,
    /// Honeytoken slots and what was planted in them.
    pub tokens: TokenLedger,
    /// Reviewed content produced elsewhere and attached to this world.
    pub imported: Vec<ImportedContent>,
}

/// World metadata.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldMeta {
    /// [`FORMAT_VERSION`].
    pub format: u32,
    /// World identifier (slug).
    pub id: String,
    /// Generation seed.
    pub seed: u64,
    /// The specification it was generated from.
    pub spec: WorldSpec,
    /// Reference time of the first generation.
    pub created: Timestamp,
    /// "Now" for this snapshot: nothing in the world is later.
    pub reference_time: Timestamp,
    /// Refreshes applied since generation.
    #[serde(default)]
    pub refreshes: Vec<RefreshRecord>,
}

/// One refresh, recorded in the world.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshRecord {
    /// Reference time before.
    pub from: Timestamp,
    /// Reference time after.
    pub to: Timestamp,
    /// Content hash of the world before the refresh.
    pub hash_before: String,
    /// Entities added, per collection.
    pub added: BTreeMap<String, u32>,
}

/// The organisation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Organisation {
    /// Name.
    pub name: String,
    /// Short name (used in host and domain names).
    pub short_name: String,
    /// Legal form, if part of the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_form: Option<String>,
    /// Sector key.
    pub sector: String,
    /// Country code (ISO 3166-1 alpha-2, lower case).
    pub country: String,
    /// Languages, first is the working language.
    pub languages: Vec<String>,
    /// Number of people.
    pub headcount: u32,
    /// Founding year.
    pub founded: i64,
    /// Time zone, working days and hours, holidays, maintenance window.
    pub calendar: WorkCalendar,
    /// Maximum password age enforced on user accounts, days.
    pub password_max_age_days: u32,
}

/// Domains of the organisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domains {
    /// Public domain (web, mail). Operator-supplied or a reserved example name.
    pub public: String,
    /// Mail domain.
    pub mail: String,
    /// Internal directory DNS domain (a sub-domain of the public domain).
    pub internal: String,
    /// NetBIOS domain name.
    pub netbios: String,
    /// Directory forest root.
    pub forest: String,
    /// Published sub-domains and the hosts behind them.
    pub subdomains: Vec<SubDomain>,
    /// True when the public domain was supplied by the operator.
    pub operator_supplied: bool,
}

/// A published name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubDomain {
    /// Fully qualified name.
    pub name: String,
    /// Purpose (`www`, `mail`, `vpn`…).
    pub purpose: String,
    /// Host answering for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
}

/// Network zone of a subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Zone {
    /// User workstations.
    Users,
    /// Internal servers.
    Servers,
    /// Management interfaces.
    Management,
    /// Demilitarised zone (private side).
    Dmz,
    /// Guest wireless.
    Guest,
    /// Public addresses supplied by the operator.
    Public,
}

impl Zone {
    /// Snake-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Zone::Users => "users",
            Zone::Servers => "servers",
            Zone::Management => "management",
            Zone::Dmz => "dmz",
            Zone::Guest => "guest",
            Zone::Public => "public",
        }
    }
}

/// The address plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressPlan {
    /// Public ranges the organisation pretends to own (operator-supplied).
    pub public_ranges: Vec<Ipv4Net>,
    /// Private supernet the sites are carved from.
    pub private_supernet: Ipv4Net,
    /// Subnets.
    pub subnets: Vec<Subnet>,
    /// IPv6 prefix the subnets' /64s are carved from (a /48), when the world is dual-stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix6: Option<Ipv6Net>,
    /// Public IPv6 prefix (documentation range or operator-supplied), when dual-stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_prefix6: Option<Ipv6Net>,
}

/// A subnet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subnet {
    /// Identifier.
    pub id: SubnetId,
    /// Site.
    pub site: SiteId,
    /// Zone.
    pub zone: Zone,
    /// VLAN number (0 for public ranges).
    pub vlan: u16,
    /// Network.
    pub network: Ipv4Net,
    /// Default gateway.
    pub gateway: Ipv4Addr,
    /// Description as a network team would write it.
    pub description: String,
    /// IPv6 prefix (a /64), when the world is dual-stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network6: Option<Ipv6Net>,
}

/// Kind of site.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    /// Headquarters and main data room.
    Headquarters,
    /// Branch office.
    Branch,
}

/// A site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Identifier.
    pub id: SiteId,
    /// Site code used in names (upper case).
    pub code: String,
    /// City.
    pub city: String,
    /// Kind.
    pub kind: SiteKind,
    /// When the site opened.
    pub opened: Timestamp,
    /// Leading digit(s) of phone extensions at this site.
    pub phone_prefix: String,
}

/// An external organisation: supplier, customer or partner. Its domain is operator-supplied
/// (`external_domains` in the specification) or under a reserved example suffix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partner {
    /// Identifier.
    pub id: PartnerId,
    /// Full name, with legal form.
    pub name: String,
    /// Short name.
    pub short_name: String,
    /// Relationship (`supplier`, `customer`, `partner`).
    pub relation: String,
    /// Mail domain.
    pub domain: String,
    /// Contacts.
    pub contacts: Vec<ExternalContact>,
}

/// A person at an external organisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalContact {
    /// Display name.
    pub name: String,
    /// Mail address.
    pub address: String,
}

/// A department.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Department {
    /// Identifier.
    pub id: DeptId,
    /// Key in the sector pack.
    pub key: String,
    /// Name in the working language.
    pub name: String,
    /// Code used in names.
    pub code: String,
    /// Head of department.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<PersonId>,
    /// Content topics (mail threads, documents).
    pub topics: Vec<String>,
    /// True for the IT department.
    pub it: bool,
}

/// Privilege flags of a person.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Privileges {
    /// Member of the IT department.
    pub it_staff: bool,
    /// Directory administrator.
    pub domain_admin: bool,
    /// Administers servers.
    pub server_admin: bool,
    /// Administers network devices.
    pub network_admin: bool,
    /// Helpdesk.
    pub helpdesk: bool,
    /// Remote access.
    pub vpn: bool,
    /// Executive.
    pub executive: bool,
}

/// A person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    /// Identifier.
    pub id: PersonId,
    /// Given name.
    pub given_name: String,
    /// Surname.
    pub surname: String,
    /// Display name.
    pub display_name: String,
    /// Job title.
    pub title: String,
    /// Department.
    pub department: DeptId,
    /// Site.
    pub site: SiteId,
    /// Manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<PersonId>,
    /// Logon name.
    pub account: String,
    /// Separate administrative account, for privileged staff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_account: Option<String>,
    /// User principal name.
    pub upn: String,
    /// Mail address.
    pub email: String,
    /// Phone extension.
    pub phone_ext: String,
    /// Hire date.
    pub hired: Timestamp,
    /// Departure, for people who left (their account is disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<Timestamp>,
    /// Account creation.
    pub account_created: Timestamp,
    /// Last password change.
    pub password_last_set: Timestamp,
    /// Last logon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_logon: Option<Timestamp>,
    /// Account disabled.
    pub disabled: bool,
    /// Privileges.
    pub privileges: Privileges,
    /// Preferred language.
    pub language: String,
}

/// Something that can be a member of a group.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    /// A person.
    Person(PersonId),
    /// A service account.
    Service(ServiceAccountId),
    /// A group.
    Group(GroupId),
    /// A computer account.
    Host(HostId),
}

/// Kind of group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Security group.
    Security,
    /// Distribution list.
    Distribution,
}

/// A group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// Identifier.
    pub id: GroupId,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: GroupKind,
    /// Purpose (`department`, `site`, `vpn`, `server_admins`…).
    pub purpose: String,
    /// Description.
    pub description: String,
    /// Department, for department groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<DeptId>,
    /// Members.
    pub members: Vec<Principal>,
    /// Creation.
    pub created: Timestamp,
    /// Mail address, for distribution lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// A service account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccount {
    /// Identifier.
    pub id: ServiceAccountId,
    /// Logon name.
    pub name: String,
    /// Purpose word.
    pub purpose: String,
    /// Description.
    pub description: String,
    /// Host it runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
    /// Person responsible.
    pub owner: PersonId,
    /// Creation.
    pub created: Timestamp,
    /// Last password change.
    pub password_last_set: Timestamp,
    /// Privileged (administrative rights somewhere).
    pub privileged: bool,
    /// User principal name.
    pub upn: String,
}

/// Software installed on a host, as the catalogue describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledSoftware {
    /// Catalogue product identifier.
    pub product: String,
    /// Family slug (`windows`, `linux`, `fortios`…).
    pub family: String,
    /// Product name.
    pub name: String,
    /// Edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// Version.
    pub version: String,
    /// Build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Release date of this version.
    pub released: Date,
    /// When it was installed on this host.
    pub installed: Timestamp,
    /// When the application was first installed, when `installed` is a later upgrade of it
    /// (hosts built from a captured image).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_installed: Option<Timestamp>,
}

/// Patch level of a host's operating system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchState {
    /// Level as the product names it.
    pub level: String,
    /// Build after patching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Release date of the patch.
    pub released: Date,
    /// When it was installed.
    pub installed: Timestamp,
}

/// One address of a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAddress {
    /// Subnet.
    pub subnet: SubnetId,
    /// Address.
    pub ip: Ipv4Addr,
    /// Interface name.
    pub interface: String,
    /// MAC address.
    pub mac: Mac,
    /// IPv6 address in the subnet's prefix, when the world is dual-stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6: Option<Ipv6Addr>,
}

/// A host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Identifier.
    pub id: HostId,
    /// Host name.
    pub hostname: String,
    /// Fully qualified name.
    pub fqdn: String,
    /// DNS domain of the host.
    pub dns_domain: String,
    /// NetBIOS name, for hosts that have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios_name: Option<String>,
    /// Member of the directory domain.
    pub domain_joined: bool,
    /// Site.
    pub site: SiteId,
    /// Role.
    pub role: HostRole,
    /// Sequence number used in the name.
    pub seq: u32,
    /// Operating system or firmware.
    pub os: InstalledSoftware,
    /// Patch level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<PatchState>,
    /// Applications on top of the operating system.
    #[serde(default)]
    pub applications: Vec<InstalledSoftware>,
    /// Addresses.
    pub addresses: Vec<HostAddress>,
    /// Public address translated to this host, for exposed hosts behind a firewall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<Ipv4Addr>,
    /// Public IPv6 address, when the world is dual-stack and the host is exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip6: Option<Ipv6Addr>,
    /// Published names (fully qualified) answering for this host.
    #[serde(default)]
    pub public_names: Vec<String>,
    /// Installation.
    pub installed: Timestamp,
    /// Last boot.
    pub last_boot: Timestamp,
    /// Hosted for a decoy (from the specification's products).
    pub decoy: bool,
    /// Reachable from the internet.
    pub exposed: bool,
    /// Main user, for workstations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PersonId>,
    /// Description.
    pub description: String,
    /// Serial number, for appliances.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Built-in local administrator name (from the catalogue).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_admin: Option<String>,
}

/// Who issued a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum Issuer {
    /// The host itself.
    SelfSigned,
    /// The organisation's certificate authority.
    InternalCa {
        /// The CA certificate.
        ca: CertId,
    },
    /// A public authority (name supplied by the operator).
    Public,
}

/// A certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    /// Identifier.
    pub id: CertId,
    /// Host presenting it.
    pub host: HostId,
    /// Where it is used.
    pub usage: Vec<String>,
    /// Issuing practice (from the role pack or catalogue).
    pub practice: String,
    /// Subject common name.
    pub subject_cn: String,
    /// Subject alternative names.
    pub subject_alt_names: Vec<String>,
    /// Subject organisation, when the practice includes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_org: Option<String>,
    /// Issuer.
    pub issuer: Issuer,
    /// Issuer common name.
    pub issuer_cn: String,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
    /// Key algorithm.
    pub key_algorithm: String,
    /// Key size in bits.
    pub key_bits: u32,
    /// Serial number, hexadecimal.
    pub serial: String,
    /// The certificate this one renewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<CertId>,
    /// Certificate authority certificate.
    pub is_ca: bool,
    /// Days before expiry the practice renews.
    pub renew_before_days: u32,
}

/// Administration level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminLevel {
    /// Full administrator.
    Full,
    /// Operator.
    Operator,
    /// Read-only.
    ReadOnly,
}

/// A person administers a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRelation {
    /// Identifier.
    pub id: AdminId,
    /// Person.
    pub person: PersonId,
    /// Host.
    pub host: HostId,
    /// Level.
    pub level: AdminLevel,
    /// Since when.
    pub since: Timestamp,
}

/// Source of a flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowSource {
    /// A host.
    Host(HostId),
    /// Every host of a subnet.
    Subnet(SubnetId),
    /// The internet.
    Internet,
}

/// A host or subnet talks to a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    /// Identifier.
    pub id: FlowId,
    /// Source.
    pub from: FlowSource,
    /// Destination host.
    pub to: HostId,
    /// Service name.
    pub service: String,
    /// Transport.
    pub transport: String,
    /// Port.
    pub port: u16,
}

/// Where a text came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum TextOrigin {
    /// Rendered from a template of a language pack.
    Template {
        /// Language pack.
        pack: String,
        /// Template identifier.
        id: String,
    },
    /// Reviewed imported content.
    Imported {
        /// Imported content identifier.
        id: ImportedId,
    },
}

/// Generated content.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    /// Mailboxes.
    pub mailboxes: Vec<Mailbox>,
    /// Mail threads.
    pub threads: Vec<MailThread>,
    /// Messages, with their deliveries.
    pub messages: Vec<MailMessage>,
    /// File shares, home directories and web roots.
    pub file_trees: Vec<FileTree>,
    /// Content-management sites.
    pub cms_sites: Vec<CmsSite>,
    /// Network-device configurations.
    pub device_configs: Vec<DeviceConfig>,
    /// Directory entries.
    pub directory: Vec<DirectoryEntry>,
    /// Shell histories and process lists.
    pub shells: Vec<ShellState>,
    /// Log streams.
    pub log_streams: Vec<LogStream>,
    /// Log segments (append-only).
    pub log_segments: Vec<LogSegment>,
    /// DNS zones (`content.dns_zones` in the specification).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_zones: Vec<DnsZone>,
    /// Captured operating-system images the hosts of [`Self::host_systems`] use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_images: Vec<SystemImage>,
    /// Operating systems of the lived-in hosts whose catalogue product has an image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_systems: Vec<HostSystem>,
}

/// Which side of the organisation's perimeter is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsView {
    /// What clients inside the organisation see.
    Internal,
    /// What the Internet sees.
    Public,
}

/// A DNS zone. It holds the records only: serial, refresh and expiry timers and record
/// lifetimes belong to the persona of the server that answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsZone {
    /// Identifier.
    pub id: DnsZoneId,
    /// Zone name, without a trailing dot.
    pub name: String,
    /// Side of the perimeter.
    pub view: DnsView,
    /// Server of the organisation answering for it; absent for the public zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
    /// Records, in the order they were created.
    pub records: Vec<DnsRecord>,
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    /// Name relative to the zone; `@` for the zone itself.
    pub name: String,
    /// Type and value.
    pub data: DnsData,
}

/// Type and value of a record. Names are fully qualified, without a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Name an address points back to.
    Ptr(String),
    /// Mail exchanger.
    Mx {
        /// Preference, lowest first.
        preference: u16,
        /// Host receiving the mail.
        exchange: String,
    },
    /// Alias.
    Cname(String),
    /// Name server of the zone.
    Ns(String),
    /// Text.
    Txt(String),
    /// Where a service of the domain is found.
    Srv {
        /// Lowest first.
        priority: u16,
        /// Share of the load among equal priorities.
        weight: u16,
        /// Port of the service.
        port: u16,
        /// Host that offers it.
        target: String,
    },
}

/// Mail folder kinds; engines map them to each product's folder names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderKind {
    /// Inbox.
    Inbox,
    /// Sent items.
    Sent,
    /// Drafts.
    Drafts,
    /// Deleted items.
    Deleted,
    /// Archive.
    Archive,
    /// A folder the owner created.
    Custom(String),
}

/// A mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    /// Identifier.
    pub id: MailboxId,
    /// Owner.
    pub owner: PersonId,
    /// Address.
    pub address: String,
    /// Folders the owner created.
    pub custom_folders: Vec<String>,
    /// Creation (with the account).
    pub created: Timestamp,
    /// Host holding it.
    pub host: HostId,
}

/// A mail thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailThread {
    /// Identifier.
    pub id: ThreadId,
    /// Subject of the first message.
    pub subject: String,
    /// Topic key.
    pub topic: String,
    /// Participants.
    pub participants: Vec<PersonId>,
    /// First message.
    pub started: Timestamp,
}

/// A party of a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailParty {
    /// A person of the world.
    Person(PersonId),
    /// Someone outside the organisation.
    External {
        /// Display name.
        name: String,
        /// Address.
        address: String,
    },
}

/// An attachment descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// File name.
    pub name: String,
    /// Media type.
    pub mime: String,
    /// Size in bytes.
    pub size: u64,
    /// The document in a file tree it is a copy of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<DocumentRef>,
}

/// A file in a file tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentRef {
    /// Tree.
    pub tree: TreeId,
    /// Path inside the tree.
    pub path: String,
}

/// Where a copy of a message sits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    /// Mailbox.
    pub mailbox: MailboxId,
    /// Folder.
    pub folder: FolderKind,
    /// Read.
    pub read: bool,
    /// Flagged.
    pub flagged: bool,
}

/// A message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailMessage {
    /// Identifier.
    pub id: MessageId,
    /// Thread.
    pub thread: ThreadId,
    /// Message-ID header value (without angle brackets).
    pub message_id: String,
    /// The message this one answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<MessageId>,
    /// Author.
    pub from: MailParty,
    /// Recipients.
    pub to: Vec<MailParty>,
    /// Copies.
    #[serde(default)]
    pub cc: Vec<MailParty>,
    /// Subject.
    pub subject: String,
    /// Plain-text body.
    pub body: String,
    /// Sent.
    pub sent: Timestamp,
    /// Attachments.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Copies in mailboxes.
    pub deliveries: Vec<Delivery>,
    /// Where the body came from.
    pub origin: TextOrigin,
}

/// Kind of file tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeKind {
    /// Department or common share.
    Share,
    /// A person's home directory.
    Home,
    /// A web server's document root.
    WebRoot,
}

/// Kind of entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Directory.
    Dir,
    /// File.
    File,
}

/// A file or directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Path relative to the tree root, `/`-separated.
    pub path: String,
    /// Kind.
    pub kind: EntryKind,
    /// Size in bytes (0 for directories).
    pub size: u64,
    /// Media type, for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Creation.
    pub created: Timestamp,
    /// Last modification.
    pub modified: Timestamp,
    /// Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PersonId>,
    /// Small text content the engines serve as is (configuration files, notes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Origin of the text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<TextOrigin>,
}

/// A file tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTree {
    /// Identifier.
    pub id: TreeId,
    /// Kind.
    pub kind: TreeKind,
    /// Share name or directory name.
    pub name: String,
    /// Host serving it.
    pub host: HostId,
    /// Owner, for home directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PersonId>,
    /// Department, for department shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<DeptId>,
    /// Entries, parents before children.
    pub entries: Vec<FileEntry>,
}

/// A user of a content-management site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsUser {
    /// Login.
    pub login: String,
    /// Person behind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Display name.
    pub display_name: String,
    /// Mail address.
    pub email: String,
    /// Role (from the catalogue's CMS roles).
    pub role: String,
    /// Registration.
    pub registered: Timestamp,
}

/// A comment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsComment {
    /// Author name.
    pub author_name: String,
    /// Author address.
    pub author_email: String,
    /// Person, when the author belongs to the organisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Body.
    pub body: String,
    /// Date.
    pub date: Timestamp,
    /// Approved.
    pub approved: bool,
}

/// A post or page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsPost {
    /// Numeric identifier inside the site.
    pub number: u32,
    /// Page (true) or post (false).
    pub page: bool,
    /// URL slug.
    pub slug: String,
    /// Title.
    pub title: String,
    /// Body.
    pub body: String,
    /// Author login.
    pub author: String,
    /// Publication.
    pub published: Timestamp,
    /// Last modification.
    pub modified: Timestamp,
    /// Published (false: draft).
    pub public: bool,
    /// Categories.
    pub categories: Vec<String>,
    /// Comments.
    pub comments: Vec<CmsComment>,
    /// Origin of the text.
    pub origin: TextOrigin,
}

/// An installed plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsPlugin {
    /// Slug.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Active.
    pub active: bool,
    /// Last update.
    pub updated: Timestamp,
}

/// A content-management site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsSite {
    /// Identifier.
    pub id: CmsId,
    /// Host.
    pub host: HostId,
    /// Catalogue product.
    pub product: String,
    /// Base URL.
    pub base_url: String,
    /// Title.
    pub title: String,
    /// Tagline.
    pub tagline: String,
    /// Language.
    pub language: String,
    /// Users.
    pub users: Vec<CmsUser>,
    /// Posts and pages.
    pub posts: Vec<CmsPost>,
    /// Categories.
    pub categories: Vec<String>,
    /// Plugins.
    pub plugins: Vec<CmsPlugin>,
}

/// An interface of a network device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInterface {
    /// Name.
    pub name: String,
    /// Zone.
    pub zone: String,
    /// Address.
    pub ip: Ipv4Addr,
    /// Prefix length.
    pub prefix_len: u8,
    /// IPv6 address (always a /64), when the world is dual-stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6: Option<Ipv6Addr>,
    /// VLAN.
    pub vlan: u16,
    /// Subnet.
    pub subnet: SubnetId,
    /// Administrative access allowed on it (`https`, `ssh`, `ping`…).
    pub allow_access: Vec<String>,
    /// Description.
    pub description: String,
}

/// A named address object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressObject {
    /// Name.
    pub name: String,
    /// Network (a /32 for a host).
    pub network: Ipv4Net,
    /// Host it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
    /// Subnet it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<SubnetId>,
    /// Comment.
    pub comment: String,
}

/// A named IPv6 address object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressObject6 {
    /// Name.
    pub name: String,
    /// Network (a /128 for a host).
    pub network: Ipv6Net,
    /// Host it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
    /// Subnet it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<SubnetId>,
    /// Comment.
    pub comment: String,
}

/// A group of address objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressGroup {
    /// Name.
    pub name: String,
    /// Member object names.
    pub members: Vec<String>,
}

/// Policy action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Allow.
    Accept,
    /// Drop.
    Deny,
}

/// A firewall policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Numeric identifier.
    pub number: u32,
    /// Name.
    pub name: String,
    /// Source zone.
    pub src_zone: String,
    /// Destination zone.
    pub dst_zone: String,
    /// Source objects (`all` for any).
    pub src: Vec<String>,
    /// Destination objects.
    pub dst: Vec<String>,
    /// Services (`HTTPS`, `tcp/1433`…).
    pub services: Vec<String>,
    /// Action.
    pub action: PolicyAction,
    /// Logging.
    pub log: bool,
    /// Enabled.
    pub enabled: bool,
    /// Comment.
    pub comment: String,
    /// Creation.
    pub created: Timestamp,
    /// Administrator who created it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<PersonId>,
}

/// A VPN user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnUser {
    /// Name.
    pub name: String,
    /// Person, for directory users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Group.
    pub group: String,
    /// Local user with a password on the device (honeytoken slot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_slot: Option<SlotId>,
    /// Creation.
    pub created: Timestamp,
}

/// A VPN group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnGroup {
    /// Name.
    pub name: String,
    /// Directory group it maps to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_group: Option<GroupId>,
    /// Destinations allowed.
    pub destinations: Vec<String>,
}

/// A site-to-site tunnel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecTunnel {
    /// Name.
    pub name: String,
    /// Remote device.
    pub peer: HostId,
    /// Remote gateway address.
    pub remote_gateway: Ipv4Addr,
    /// Local networks.
    pub local_networks: Vec<Ipv4Net>,
    /// Remote networks.
    pub remote_networks: Vec<Ipv4Net>,
    /// Pre-shared key (honeytoken slot).
    pub psk_slot: SlotId,
}

/// A directory server the device authenticates against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryServer {
    /// Name.
    pub name: String,
    /// Host.
    pub host: HostId,
    /// Address.
    pub server: Ipv4Addr,
    /// Port.
    pub port: u16,
    /// Base distinguished name.
    pub base_dn: String,
    /// Bind account.
    pub bind_account: ServiceAccountId,
    /// Bind distinguished name.
    pub bind_dn: String,
    /// Bind password (honeytoken slot).
    pub password_slot: SlotId,
}

/// A device administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAdmin {
    /// Login.
    pub name: String,
    /// Person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Level.
    pub level: AdminLevel,
    /// Networks allowed to log in.
    pub trusted_hosts: Vec<Ipv4Net>,
    /// Password or hash (honeytoken slot).
    pub password_slot: SlotId,
    /// Creation.
    pub created: Timestamp,
}

/// A static route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Destination.
    pub destination: Ipv4Net,
    /// Gateway.
    pub gateway: Ipv4Addr,
    /// Interface.
    pub interface: String,
    /// Administrative distance.
    pub distance: u8,
    /// Comment.
    pub comment: String,
}

/// A network-device configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// Identifier.
    pub id: ConfigId,
    /// Device.
    pub host: HostId,
    /// Host name configured on the device.
    pub hostname: String,
    /// Interfaces.
    pub interfaces: Vec<DeviceInterface>,
    /// Zones and their interfaces.
    pub zones: BTreeMap<String, Vec<String>>,
    /// Address objects.
    pub addresses: Vec<AddressObject>,
    /// Address groups.
    pub address_groups: Vec<AddressGroup>,
    /// Policies, in evaluation order.
    pub policies: Vec<Policy>,
    /// VPN users.
    pub vpn_users: Vec<VpnUser>,
    /// VPN groups.
    pub vpn_groups: Vec<VpnGroup>,
    /// Site-to-site tunnels.
    pub tunnels: Vec<IpsecTunnel>,
    /// Directory servers.
    pub directory_servers: Vec<DirectoryServer>,
    /// Administrators.
    pub admins: Vec<DeviceAdmin>,
    /// Static routes.
    pub routes: Vec<Route>,
    /// DNS servers.
    pub dns_servers: Vec<Ipv4Addr>,
    /// NTP servers (internal).
    pub ntp_servers: Vec<Ipv4Addr>,
    /// Syslog collectors.
    pub syslog_servers: Vec<Ipv4Addr>,
    /// SNMP community (honeytoken slot), location and contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp: Option<SnmpConfig>,
    /// VLANs (routers and switches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vlans: Vec<DeviceVlan>,
    /// IPv6 address objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses6: Vec<AddressObject6>,
    /// Groups of IPv6 address objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_groups6: Vec<AddressGroup>,
    /// IPv6 policies, in evaluation order; numbered after the IPv4 ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies6: Vec<Policy>,
    /// Static IPv6 routes, mirroring the IPv4 ones that have an IPv6 form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes6: Vec<Route6>,
}

/// A static IPv6 route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route6 {
    /// Destination.
    pub destination: Ipv6Net,
    /// Gateway.
    pub gateway: Ipv6Addr,
    /// Interface.
    pub interface: String,
    /// Administrative distance.
    pub distance: u8,
    /// Comment.
    pub comment: String,
}

/// A VLAN configured on a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceVlan {
    /// VLAN number.
    pub id: u16,
    /// Name.
    pub name: String,
    /// Subnet carried.
    pub subnet: SubnetId,
}

/// SNMP settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpConfig {
    /// Community (honeytoken slot).
    pub community_slot: SlotId,
    /// Location string.
    pub location: String,
    /// Contact.
    pub contact: String,
    /// Managers allowed.
    pub managers: Vec<Ipv4Addr>,
}

/// Kind of directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryKind {
    /// The domain root.
    Domain,
    /// Organisational unit.
    OrganizationalUnit,
    /// User.
    User,
    /// Group.
    Group,
    /// Computer.
    Computer,
    /// Service account.
    ServiceAccount,
}

/// A typed attribute value; the directory engine renders it in its product's syntax.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrValue {
    /// Text.
    Text(String),
    /// Instant.
    Time(Timestamp),
    /// Integer.
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Distinguished name of another entry.
    Dn(String),
}

/// A directory entry. Attribute keys are neutral (`display_name`, `member_of`); engines map
/// them to their product's schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryEntry {
    /// Distinguished name.
    pub dn: String,
    /// Kind.
    pub kind: DirectoryKind,
    /// The world entity it describes (`per-00012`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Attributes.
    pub attributes: BTreeMap<String, Vec<AttrValue>>,
}

/// A shell history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellHistory {
    /// Account.
    pub account: String,
    /// Person behind the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Commands, oldest first.
    pub commands: Vec<String>,
}

/// A running process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessEntry {
    /// Process identifier.
    pub pid: u32,
    /// Parent.
    pub ppid: u32,
    /// Account.
    pub user: String,
    /// Command line.
    pub command: String,
    /// Start.
    pub started: Timestamp,
}

/// Shell histories and processes of a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellState {
    /// Identifier.
    pub id: ShellId,
    /// Host.
    pub host: HostId,
    /// Histories.
    pub histories: Vec<ShellHistory>,
    /// Processes.
    pub processes: Vec<ProcessEntry>,
    /// Small files in the accounts' home directories (SSH keys and client configuration).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ShellFile>,
}

/// A small file in an account's home directory on a shell host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellFile {
    /// Account owning the file.
    pub account: String,
    /// Path relative to the account's home directory, `/`-separated (`.ssh/id_ed25519`).
    pub path: String,
    /// Permission bits as the product writes them (`0600`).
    pub mode: String,
    /// Content (may carry honeytoken markers until filled).
    pub text: String,
    /// Creation.
    pub created: Timestamp,
}

/// A log stream of a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStream {
    /// Identifier.
    pub id: LogStreamId,
    /// Host.
    pub host: HostId,
    /// Name.
    pub name: String,
    /// Path on the host.
    pub path: String,
    /// Rotation period, days.
    pub rotation_days: u32,
    /// Rotated files kept.
    pub retention: u32,
    /// Typical entries per hour.
    pub rate_per_hour: u32,
    /// Line format from the catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<LineLayout>,
    /// Streams of the same host whose lines this file holds too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub includes: Vec<LogStreamId>,
    /// Events that this stream writes only while the host starts, so none is newer than
    /// its last boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_events: Vec<String>,
}

/// One structured log entry; engines render it in the product's line format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    /// Instant.
    pub at: Timestamp,
    /// Event kind (from the catalogue).
    pub event: String,
    /// Fields.
    pub fields: BTreeMap<String, String>,
}

/// A contiguous piece of a log stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSegment {
    /// Identifier.
    pub id: SegmentId,
    /// Stream.
    pub stream: LogStreamId,
    /// Start of the covered period.
    pub start: Timestamp,
    /// End of the covered period.
    pub end: Timestamp,
    /// Entries, in time order.
    pub entries: Vec<LogEntry>,
}

/// Kind of honeytoken a slot expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// A password for an account.
    Password,
    /// A password hash as a configuration dump shows it.
    PasswordHash,
    /// A pre-shared key.
    PreSharedKey,
    /// An SNMP community.
    SnmpCommunity,
    /// An SSH private key.
    SshPrivateKey,
    /// An API key or access token.
    ApiKey,
    /// A URL that reports when opened.
    Url,
    /// A canary mail address.
    CanaryEmail,
}

/// Where a slot is, in the world.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotLocation {
    /// Collection (`messages`, `file_trees`, `device_configs`, `shells`).
    pub collection: String,
    /// Entity identifier.
    pub entity: String,
    /// Field inside the entity (`body`, `entries/docs/notes.txt`, `directory_servers/0`).
    pub field: String,
}

/// Context of a slot: what the token stands for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotContext {
    /// Host where the token is planted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planted_on: Option<HostId>,
    /// Host the token gives access to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<HostId>,
    /// Service the token is for (`ssh`, `ldap`, `sslvpn`, `https-admin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Account the token belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Person associated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<PersonId>,
    /// Purpose, in words.
    pub purpose: String,
}

/// A place where a honeytoken belongs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSlot {
    /// Identifier.
    pub id: SlotId,
    /// Kind expected.
    pub kind: TokenKind,
    /// Where it is.
    pub location: SlotLocation,
    /// What it stands for.
    pub context: SlotContext,
    /// When the slot's content appeared in the world.
    pub created: Timestamp,
}

/// A token planted in a slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPlacement {
    /// Slot.
    pub slot: SlotId,
    /// Minter's reference for the token (honeytoken identifier).
    pub token_ref: String,
    /// Kind.
    pub kind: TokenKind,
    /// The planted value. Kept so the world is self-contained; treat the frozen world as
    /// sensitive.
    pub value: String,
    /// Minter name.
    pub minter: String,
}

/// Honeytoken slots and placements.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenLedger {
    /// Slots.
    pub slots: Vec<TokenSlot>,
    /// Placements (one per filled slot).
    pub placements: Vec<TokenPlacement>,
}

/// Kind of imported content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportedKind {
    /// Mail body.
    MailBody,
    /// Document text.
    Document,
    /// CMS post or page body.
    CmsBody,
    /// Comment.
    Comment,
}

/// Who or what produced imported content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentOrigin {
    /// Producer (`language-model`, `human`, a tool name).
    pub producer: String,
    /// Model or tool version, when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Reference to the prompt or brief, when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_ref: Option<String>,
    /// When it was produced.
    pub produced_at: Timestamp,
}

/// Review state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    /// Not reviewed.
    Pending,
    /// Approved for use.
    Approved,
    /// Rejected.
    Rejected,
}

/// Review record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// State.
    pub state: ReviewState,
    /// Reviewer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<Timestamp>,
    /// Note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Reviewed text produced outside this crate (for example by a language model at build time),
/// attached to the world with its origin and review status, and frozen with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedContent {
    /// Identifier.
    pub id: ImportedId,
    /// Kind.
    pub kind: ImportedKind,
    /// Language.
    pub language: String,
    /// Title, for documents and posts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Text.
    pub text: String,
    /// SHA-256 of `text` at review time, hexadecimal.
    pub sha256: String,
    /// Origin.
    pub origin: ContentOrigin,
    /// Review.
    pub review: Review,
    /// Where it was applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_to: Option<SlotLocation>,
}

/// Lookup tables over a world, built on demand.
pub struct WorldIndex<'w> {
    /// People by identifier.
    pub people: BTreeMap<&'w str, &'w Person>,
    /// Hosts by identifier.
    pub hosts: BTreeMap<&'w str, &'w Host>,
    /// Sites by identifier.
    pub sites: BTreeMap<&'w str, &'w Site>,
    /// Subnets by identifier.
    pub subnets: BTreeMap<&'w str, &'w Subnet>,
    /// Departments by identifier.
    pub departments: BTreeMap<&'w str, &'w Department>,
    /// Groups by identifier.
    pub groups: BTreeMap<&'w str, &'w Group>,
    /// Service accounts by identifier.
    pub service_accounts: BTreeMap<&'w str, &'w ServiceAccount>,
    /// Certificates by identifier.
    pub certificates: BTreeMap<&'w str, &'w Certificate>,
    /// Mailboxes by identifier.
    pub mailboxes: BTreeMap<&'w str, &'w Mailbox>,
    /// Threads by identifier.
    pub threads: BTreeMap<&'w str, &'w MailThread>,
    /// Messages by identifier.
    pub messages: BTreeMap<&'w str, &'w MailMessage>,
    /// File trees by identifier.
    pub trees: BTreeMap<&'w str, &'w FileTree>,
    /// Slots by identifier.
    pub slots: BTreeMap<&'w str, &'w TokenSlot>,
    /// Imported content by identifier.
    pub imported: BTreeMap<&'w str, &'w ImportedContent>,
    /// Log streams by identifier.
    pub log_streams: BTreeMap<&'w str, &'w LogStream>,
}

impl<'w> WorldIndex<'w> {
    /// Builds the index. Duplicate identifiers keep the first entity.
    pub fn new(w: &'w World) -> Self {
        fn map<'a, T>(items: &'a [T], id: impl Fn(&'a T) -> &'a str) -> BTreeMap<&'a str, &'a T> {
            let mut m = BTreeMap::new();
            for item in items {
                m.entry(id(item)).or_insert(item);
            }
            m
        }
        Self {
            people: map(&w.people, |p| p.id.as_str()),
            hosts: map(&w.hosts, |h| h.id.as_str()),
            sites: map(&w.sites, |s| s.id.as_str()),
            subnets: map(&w.address_plan.subnets, |s| s.id.as_str()),
            departments: map(&w.departments, |d| d.id.as_str()),
            groups: map(&w.groups, |g| g.id.as_str()),
            service_accounts: map(&w.service_accounts, |s| s.id.as_str()),
            certificates: map(&w.certificates, |c| c.id.as_str()),
            mailboxes: map(&w.content.mailboxes, |m| m.id.as_str()),
            threads: map(&w.content.threads, |t| t.id.as_str()),
            messages: map(&w.content.messages, |m| m.id.as_str()),
            trees: map(&w.content.file_trees, |t| t.id.as_str()),
            slots: map(&w.tokens.slots, |s| s.id.as_str()),
            imported: map(&w.imported, |i| i.id.as_str()),
            log_streams: map(&w.content.log_streams, |l| l.id.as_str()),
        }
    }

    /// Person by identifier.
    pub fn person(&self, id: &PersonId) -> Option<&'w Person> {
        self.people.get(id.as_str()).copied()
    }

    /// Host by identifier.
    pub fn host(&self, id: &HostId) -> Option<&'w Host> {
        self.hosts.get(id.as_str()).copied()
    }

    /// Site by identifier.
    pub fn site(&self, id: &SiteId) -> Option<&'w Site> {
        self.sites.get(id.as_str()).copied()
    }

    /// Subnet by identifier.
    pub fn subnet(&self, id: &SubnetId) -> Option<&'w Subnet> {
        self.subnets.get(id.as_str()).copied()
    }

    /// Department by identifier.
    pub fn department(&self, id: &DeptId) -> Option<&'w Department> {
        self.departments.get(id.as_str()).copied()
    }
}

/// The next free sequence number for identifiers with the given numbers.
pub(crate) fn next_number<'a>(numbers: impl Iterator<Item = Option<u32>> + 'a) -> u32 {
    numbers.flatten().max().unwrap_or(0).saturating_add(1)
}

/// Calls `f(collection, entity, field, text)` for every free-text field of the world.
///
/// The free-text fields are: message subjects, bodies, external party names and addresses and
/// attachment names; thread subjects; file paths and texts; CMS titles, taglines, posts and
/// comments; policy comments and SNMP contacts; shell commands; log entry fields; group,
/// service-account and host descriptions; imported texts.
pub fn for_each_text(w: &World, mut f: impl FnMut(&'static str, &str, &'static str, &str)) {
    for m in w.content.messages.iter() {
        let id = m.id.0.clone();
        f("messages", &id, "subject", &m.subject);
        f("messages", &id, "body", &m.body);
        for p in std::iter::once(&m.from)
            .chain(m.to.iter())
            .chain(m.cc.iter())
        {
            if let MailParty::External { name, address } = p {
                f("messages", &id, "party.name", name);
                f("messages", &id, "party.address", address);
            }
        }
        for a in m.attachments.iter() {
            f("messages", &id, "attachments.name", &a.name);
        }
    }
    for t in w.content.threads.iter() {
        let id = t.id.0.clone();
        f("threads", &id, "subject", &t.subject);
    }
    for s in w.content.host_systems.iter() {
        let id = s.id.0.clone();
        for a in s.accounts.iter() {
            f("host_systems", &id, "accounts.name", &a.name);
            f("host_systems", &id, "accounts.gecos", &a.gecos);
            f("host_systems", &id, "accounts.home", &a.home);
            if let Some(h) = a.password_hash.as_ref() {
                f("host_systems", &id, "accounts.password_hash", h);
            }
        }
        for m in s.mail.iter() {
            f("host_systems", &id, "mail.subject", &m.subject);
            f("host_systems", &id, "mail.body", &m.body);
        }
    }
    for t in w.content.file_trees.iter() {
        let id = t.id.0.clone();
        for e in t.entries.iter() {
            f("file_trees", &id, "entries.path", &e.path);
            if let Some(text) = e.text.as_ref() {
                f("file_trees", &id, "entries.text", text);
            }
        }
    }
    for c in w.content.cms_sites.iter() {
        let id = c.id.0.clone();
        f("cms_sites", &id, "title", &c.title);
        f("cms_sites", &id, "tagline", &c.tagline);
        for p in c.posts.iter() {
            f("cms_sites", &id, "posts.title", &p.title);
            f("cms_sites", &id, "posts.body", &p.body);
            for k in p.comments.iter() {
                f("cms_sites", &id, "posts.comments.author", &k.author_name);
                f("cms_sites", &id, "posts.comments.email", &k.author_email);
                f("cms_sites", &id, "posts.comments.body", &k.body);
            }
        }
    }
    for d in w.content.device_configs.iter() {
        let id = d.id.0.clone();
        for p in d.policies.iter().chain(d.policies6.iter()) {
            f("device_configs", &id, "policies.comment", &p.comment);
        }
        if let Some(s) = d.snmp.as_ref() {
            f("device_configs", &id, "snmp.contact", &s.contact);
        }
    }
    for s in w.content.shells.iter() {
        let id = s.id.0.clone();
        for h in s.histories.iter() {
            for c in h.commands.iter() {
                f("shells", &id, "histories.commands", c);
            }
        }
        for p in s.processes.iter() {
            f("shells", &id, "processes.command", &p.command);
        }
        for file in s.files.iter() {
            f("shells", &id, "files.path", &file.path);
            f("shells", &id, "files.text", &file.text);
        }
    }
    for seg in w.content.log_segments.iter() {
        let id = seg.id.0.clone();
        for e in seg.entries.iter() {
            for v in e.fields.values() {
                f("log_segments", &id, "entries.fields", v);
            }
        }
    }
    for g in w.groups.iter() {
        let id = g.id.0.clone();
        f("groups", &id, "description", &g.description);
    }
    for s in w.service_accounts.iter() {
        let id = s.id.0.clone();
        f("service_accounts", &id, "description", &s.description);
    }
    for h in w.hosts.iter() {
        let id = h.id.0.clone();
        f("hosts", &id, "description", &h.description);
    }
    for i in w.imported.iter() {
        let id = i.id.0.clone();
        f("imported", &id, "text", &i.text);
    }
}

/// Like [`for_each_text`], with mutable access to each text.
///
/// The free-text fields are: message subjects, bodies, external party names and addresses and
/// attachment names; thread subjects; file paths and texts; CMS titles, taglines, posts and
/// comments; policy comments and SNMP contacts; shell commands; log entry fields; group,
/// service-account and host descriptions; imported texts.
pub fn for_each_text_mut(
    w: &mut World,
    mut f: impl FnMut(&'static str, &str, &'static str, &mut String),
) {
    for m in w.content.messages.iter_mut() {
        let id = m.id.0.clone();
        f("messages", &id, "subject", &mut m.subject);
        f("messages", &id, "body", &mut m.body);
        for p in std::iter::once(&mut m.from)
            .chain(m.to.iter_mut())
            .chain(m.cc.iter_mut())
        {
            if let MailParty::External { name, address } = p {
                f("messages", &id, "party.name", name);
                f("messages", &id, "party.address", address);
            }
        }
        for a in m.attachments.iter_mut() {
            f("messages", &id, "attachments.name", &mut a.name);
        }
    }
    for t in w.content.threads.iter_mut() {
        let id = t.id.0.clone();
        f("threads", &id, "subject", &mut t.subject);
    }
    for s in w.content.host_systems.iter_mut() {
        let id = s.id.0.clone();
        for a in s.accounts.iter_mut() {
            f("host_systems", &id, "accounts.name", &mut a.name);
            f("host_systems", &id, "accounts.gecos", &mut a.gecos);
            f("host_systems", &id, "accounts.home", &mut a.home);
            if let Some(h) = a.password_hash.as_mut() {
                f("host_systems", &id, "accounts.password_hash", h);
            }
        }
        for m in s.mail.iter_mut() {
            f("host_systems", &id, "mail.subject", &mut m.subject);
            f("host_systems", &id, "mail.body", &mut m.body);
        }
    }
    for t in w.content.file_trees.iter_mut() {
        let id = t.id.0.clone();
        for e in t.entries.iter_mut() {
            f("file_trees", &id, "entries.path", &mut e.path);
            if let Some(text) = e.text.as_mut() {
                f("file_trees", &id, "entries.text", text);
            }
        }
    }
    for c in w.content.cms_sites.iter_mut() {
        let id = c.id.0.clone();
        f("cms_sites", &id, "title", &mut c.title);
        f("cms_sites", &id, "tagline", &mut c.tagline);
        for p in c.posts.iter_mut() {
            f("cms_sites", &id, "posts.title", &mut p.title);
            f("cms_sites", &id, "posts.body", &mut p.body);
            for k in p.comments.iter_mut() {
                f(
                    "cms_sites",
                    &id,
                    "posts.comments.author",
                    &mut k.author_name,
                );
                f(
                    "cms_sites",
                    &id,
                    "posts.comments.email",
                    &mut k.author_email,
                );
                f("cms_sites", &id, "posts.comments.body", &mut k.body);
            }
        }
    }
    for d in w.content.device_configs.iter_mut() {
        let id = d.id.0.clone();
        for p in d.policies.iter_mut().chain(d.policies6.iter_mut()) {
            f("device_configs", &id, "policies.comment", &mut p.comment);
        }
        if let Some(s) = d.snmp.as_mut() {
            f("device_configs", &id, "snmp.contact", &mut s.contact);
        }
    }
    for s in w.content.shells.iter_mut() {
        let id = s.id.0.clone();
        for h in s.histories.iter_mut() {
            for c in h.commands.iter_mut() {
                f("shells", &id, "histories.commands", c);
            }
        }
        for p in s.processes.iter_mut() {
            f("shells", &id, "processes.command", &mut p.command);
        }
        for file in s.files.iter_mut() {
            f("shells", &id, "files.path", &mut file.path);
            f("shells", &id, "files.text", &mut file.text);
        }
    }
    for seg in w.content.log_segments.iter_mut() {
        let id = seg.id.0.clone();
        for e in seg.entries.iter_mut() {
            for v in e.fields.values_mut() {
                f("log_segments", &id, "entries.fields", v);
            }
        }
    }
    for g in w.groups.iter_mut() {
        let id = g.id.0.clone();
        f("groups", &id, "description", &mut g.description);
    }
    for s in w.service_accounts.iter_mut() {
        let id = s.id.0.clone();
        f("service_accounts", &id, "description", &mut s.description);
    }
    for h in w.hosts.iter_mut() {
        let id = h.id.0.clone();
        f("hosts", &id, "description", &mut h.description);
    }
    for i in w.imported.iter_mut() {
        let id = i.id.0.clone();
        f("imported", &id, "text", &mut i.text);
    }
}
