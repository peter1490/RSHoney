//! Data packs: the name, word and text material worlds are made of.
//!
//! Packs are YAML documents (format below, examples in `data/`). The crate embeds a small
//! default set ([`Packs::builtin`]); an operator replaces any of them with
//! [`Packs::replace`]. Nothing in a pack describes a product: product facts live in the
//! [`crate::catalog::Catalog`].
//!
//! | Pack | File | Holds |
//! |---|---|---|
//! | country | `data/countries/<cc>.yaml` | zone rule, working days and hours, holidays, cities, legal forms, given names, surnames |
//! | sectors | `data/sectors.yaml` | organisation-name material, departments, job titles, project code names |
//! | language | `data/lang/<ll>.yaml` | mail, document, CMS and description templates |
//! | roles | `data/roles.yaml` | host roles: name code, zone, counts, services, certificate practice, ages |
//! | naming | `data/naming.yaml` | naming conventions, address layouts, password policies |
//! | file types | `data/filetypes.yaml` | extension, media type, size distribution |
//! | placeholders | `data/placeholders.yaml` | words that betray unfinished or fake content |
//! | reserved | `data/reserved.yaml` | reserved and internal-only domain suffixes |

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::calendar::{HolidayRule, Weekday, ZoneRule};
use crate::catalog::{CertPractice, ServiceDescriptor};
use crate::error::WorldError;
use crate::model::{HostRole, Zone};
use crate::naming::NamingConvention;
use crate::text::Template;

/// Largest pack document accepted, in bytes.
pub const MAX_PACK_BYTES: usize = 2 << 20;

/// Country material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountryPack {
    /// ISO 3166-1 alpha-2 code, lower case.
    pub code: String,
    /// Country name.
    pub name: String,
    /// Languages, most common first.
    pub languages: Vec<String>,
    /// Time zone of the capital.
    pub zone: ZoneRule,
    /// Working days.
    pub working_days: Vec<Weekday>,
    /// Range for the start of the working day, local minutes.
    pub day_start_minutes: [i64; 2],
    /// Range for the end of the working day, local minutes.
    pub day_end_minutes: [i64; 2],
    /// Maintenance window, local minutes.
    pub maintenance_minutes: [i64; 2],
    /// Public holidays.
    pub holidays: Vec<HolidayRule>,
    /// Digits of internal phone extensions.
    pub phone_extension_digits: u8,
    /// Cities for sites, largest first.
    pub cities: Vec<String>,
    /// Legal forms.
    pub legal_forms: Vec<String>,
    /// Given names.
    pub given_names: Vec<String>,
    /// Surnames.
    pub surnames: Vec<String>,
}

/// A department template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepartmentTemplate {
    /// Key.
    pub key: String,
    /// Code used in names.
    pub code: String,
    /// Relative headcount weight.
    pub weight: u32,
    /// Name per language.
    pub names: BTreeMap<String, String>,
    /// Job titles per language.
    pub titles: BTreeMap<String, Vec<String>>,
    /// Head's title per language.
    pub head_title: BTreeMap<String, String>,
    /// Content topics.
    pub topics: Vec<String>,
    /// The IT department.
    #[serde(default)]
    pub it: bool,
    /// The executive office.
    #[serde(default)]
    pub executive: bool,
}

/// A sector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectorTemplate {
    /// Key.
    pub key: String,
    /// Invented roots for organisation names.
    pub name_roots: Vec<String>,
    /// Sector words per language (`Distribution`, `Logistique`).
    pub name_words: BTreeMap<String, Vec<String>>,
    /// Sector-specific departments.
    pub departments: Vec<DepartmentTemplate>,
    /// Project code names.
    pub projects: Vec<String>,
}

/// Sector material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectorsPack {
    /// Departments every organisation has.
    pub common_departments: Vec<DepartmentTemplate>,
    /// Sectors.
    pub sectors: Vec<SectorTemplate>,
    /// Words for names of outside organisations (suppliers, partners).
    pub partner_words: BTreeMap<String, Vec<String>>,
}

/// A file name template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTemplate {
    /// Name without extension (template).
    pub name: String,
    /// Extension.
    pub ext: String,
}

/// A mail thread template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadTemplate {
    /// Identifier.
    pub id: String,
    /// Department topics it fits (empty: any).
    #[serde(default)]
    pub topics: Vec<String>,
    /// Subject.
    pub subject: String,
    /// First message body.
    pub body: String,
    /// Reply bodies, in order.
    #[serde(default)]
    pub replies: Vec<String>,
    /// Attachment of the first message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<FileTemplate>,
    /// Sent to an outside correspondent.
    #[serde(default)]
    pub external: bool,
    /// The outside correspondent is a canary address (honeytoken slot).
    #[serde(default)]
    pub canary: bool,
    /// IT thread mentioning a server (`{host.name}`).
    #[serde(default)]
    pub about_host: bool,
}

/// Mail material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailPack {
    /// Greetings.
    pub greetings: Vec<String>,
    /// Closings.
    pub closings: Vec<String>,
    /// Signature.
    pub signature: String,
    /// Reply subject prefix.
    pub reply_prefix: String,
    /// Folders people create.
    pub custom_folders: Vec<String>,
    /// Threads.
    pub threads: Vec<ThreadTemplate>,
}

/// Documents for a topic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopicDocuments {
    /// Folder path templates.
    pub folders: Vec<String>,
    /// File templates.
    pub files: Vec<FileTemplate>,
}

/// A small text file with content (notes, configuration) that may hold a honeytoken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteTemplate {
    /// Identifier.
    pub id: String,
    /// File name (template).
    pub name: String,
    /// Text (template). Slots `token.password`, `token.api_key`, `token.url` create
    /// honeytoken slots.
    pub text: String,
    /// Where it goes: `it_share`, `home_admin`, `home`.
    pub place: String,
    /// Role of the host the note is about (`target.*` slots); the note is skipped when the
    /// world has no such host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_role: Option<HostRole>,
}

/// Document material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentPack {
    /// Folders in every department share.
    pub common_folders: Vec<String>,
    /// Per topic.
    pub topics: BTreeMap<String, TopicDocuments>,
    /// Folders of home directories.
    pub home_folders: Vec<String>,
    /// Files of home directories.
    pub home_files: Vec<FileTemplate>,
    /// Text notes.
    pub notes: Vec<NoteTemplate>,
}

/// A post or page template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostTemplate {
    /// Identifier.
    pub id: String,
    /// Slug (pages only; posts derive it from the title).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Title.
    pub title: String,
    /// Body.
    pub body: String,
}

/// CMS material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsPack {
    /// Taglines.
    pub taglines: Vec<String>,
    /// Categories.
    pub categories: Vec<String>,
    /// Posts.
    pub posts: Vec<PostTemplate>,
    /// Pages.
    pub pages: Vec<PostTemplate>,
    /// Comments.
    pub comments: Vec<String>,
}

/// Language material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguagePack {
    /// Language code.
    pub language: String,
    /// Month names.
    pub months: Vec<String>,
    /// Weekday names, Monday first.
    pub weekdays: Vec<String>,
    /// Mail.
    pub mail: MailPack,
    /// Documents.
    pub documents: DocumentPack,
    /// CMS.
    pub cms: CmsPack,
    /// Host descriptions per role.
    pub host_descriptions: BTreeMap<HostRole, String>,
    /// Subnet descriptions per zone.
    pub subnet_descriptions: BTreeMap<Zone, String>,
    /// Group descriptions per purpose.
    pub group_descriptions: BTreeMap<String, String>,
    /// Service-account descriptions per purpose.
    pub service_descriptions: BTreeMap<String, String>,
    /// Firewall policy comments.
    pub policy_comments: Vec<String>,
    /// Texts of the local mail a server delivers.
    #[serde(default)]
    pub system_mail: SystemMailPack,
}

/// Local mail on a host. Templates with `{account}`, `{host.fqdn}` and `{person.name}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemMailPack {
    /// Subject of the message an account gets when it is created.
    #[serde(default)]
    pub welcome_subject: String,
    /// Its body.
    #[serde(default)]
    pub welcome_body: String,
}

/// Who administers hosts of a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminTeam {
    /// Server administrators.
    Server,
    /// Network administrators.
    Network,
    /// Nobody in particular (workstations).
    None,
}

/// A host role's organisational practice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleProfile {
    /// Role.
    pub role: HostRole,
    /// Code used in host names.
    pub code: String,
    /// Zone.
    pub zone: Zone,
    /// Headquarters count by headcount: `[min_people, count]`, last match wins.
    #[serde(default)]
    pub hq: Vec<[u32; 2]>,
    /// Branch count by site headcount.
    #[serde(default)]
    pub branch: Vec<[u32; 2]>,
    /// Services clients use.
    #[serde(default)]
    pub services: Vec<ServiceDescriptor>,
    /// Zones whose hosts use them.
    #[serde(default)]
    pub clients: Vec<Zone>,
    /// Default certificate practice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertPractice>,
    /// Service account purpose word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    /// Administering team.
    pub admins: AdminTeam,
    /// Age at the reference time, days: `[min, max]`.
    pub install_age_days: [u32; 2],
    /// Patch lag after release, days: `[min, max]`.
    pub patch_lag_days: [u32; 2],
}

/// Placement of a subnet in a site block, in /24 units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetSlot {
    /// Index of the first /24 inside the site block.
    pub index: u32,
    /// Prefix length (`None` for users: sized from the headcount).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<u8>,
    /// VLAN.
    pub vlan: u16,
}

/// How a site block is divided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressLayout {
    /// Identifier.
    pub id: String,
    /// Prefix of one site's block.
    pub site_prefix: u8,
    /// Server subnet.
    pub servers: SubnetSlot,
    /// Management subnet.
    pub management: SubnetSlot,
    /// DMZ (headquarters only).
    pub dmz: SubnetSlot,
    /// User subnet (sized from the headcount; `index` must be aligned for the largest size).
    pub users: SubnetSlot,
    /// Guest subnet.
    pub guest: SubnetSlot,
    /// Largest user subnet prefix the layout allows (smallest prefix length).
    pub users_min_prefix: u8,
}

/// Naming material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamingPack {
    /// Conventions.
    pub conventions: Vec<NamingConvention>,
    /// Labels for the internal directory domain (`{short}` is the organisation short name).
    pub internal_domain_labels: Vec<String>,
    /// Password maximum ages, days.
    pub password_max_age_days: Vec<u32>,
    /// Address layouts.
    pub address_layouts: Vec<AddressLayout>,
    /// Purpose words of local VPN accounts and other technical accounts.
    pub technical_words: Vec<String>,
    /// DNS conventions, used when a world has zones.
    #[serde(default)]
    pub dns: DnsNaming,
    /// Names of the address objects in firewall configurations.
    pub firewall_objects: ObjectNaming,
}

/// How the address objects of a firewall are named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectNaming {
    /// Before a server's name.
    pub host_prefix: String,
    /// Before a subnet's site and zone.
    pub network_prefix: String,
    /// Takes the place of `host_prefix` in the IPv6 object of a server.
    pub host6_prefix: String,
    /// Takes the place of `network_prefix` in the IPv6 object of a subnet.
    pub network6_prefix: String,
    /// After the IPv6 object of a published server's public address.
    pub published6_suffix: String,
}

/// DNS conventions of an organisation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsNaming {
    /// Preference of the mail exchanger records.
    pub mx_preference: u16,
    /// Internal aliases by role: each points at the first server of the role.
    pub aliases: BTreeMap<HostRole, Vec<String>>,
    /// Roles whose servers answer for the internal domain name itself.
    pub apex_roles: Vec<HostRole>,
    /// Purposes of published names, in order of preference, whose address the public domain
    /// name itself gets.
    pub public_apex: Vec<String>,
    /// Whether each inside zone names its server.
    #[serde(default)]
    pub name_servers: bool,
    /// Service records of the directory and mail domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<DnsService>,
    /// Text records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<DnsText>,
}

/// Which domain of the organisation a record belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsDomain {
    /// The directory domain.
    #[default]
    Internal,
    /// The domain of the mail addresses.
    Mail,
}

/// A service record, present when a server of `role` exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsService {
    /// Name below the domain, such as `_ldap._tcp`.
    pub name: String,
    /// Domain it belongs to.
    #[serde(default)]
    pub domain: DnsDomain,
    /// Role whose first server offers it.
    pub role: HostRole,
    /// Port.
    pub port: u16,
}

/// A text record of the mail domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsText {
    /// Name below the mail domain; `@` for the domain itself.
    pub name: String,
    /// Value; `{domain}` is the mail domain.
    pub value: String,
}

/// A file type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileType {
    /// Extension.
    pub ext: String,
    /// Media type.
    pub mime: String,
    /// Median size, bytes.
    pub median: u64,
    /// Multiplicative spread, per mille (2000 = sizes mostly within ×/÷ 2).
    pub spread_permille: u32,
}

/// Reserved names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservedNames {
    /// Suffixes reserved for examples and tests (RFC 2606, RFC 6761).
    pub example_suffixes: Vec<String>,
    /// Suffixes for private use that never resolve publicly (RFC 6762, RFC 8375, ICANN).
    pub internal_suffixes: Vec<String>,
}

/// Placeholder vocabulary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderPack {
    /// Words and phrases (matched as whole words, case- and accent-insensitive).
    pub phrases: Vec<String>,
    /// Character sequences matched anywhere (`{{`, `${`, `%s`).
    pub sequences: Vec<String>,
}

/// All packs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packs {
    /// Countries.
    pub countries: Vec<CountryPack>,
    /// Sectors.
    pub sectors: SectorsPack,
    /// Languages.
    pub languages: Vec<LanguagePack>,
    /// Host roles.
    pub roles: Vec<RoleProfile>,
    /// Naming.
    pub naming: NamingPack,
    /// File types.
    pub file_types: Vec<FileType>,
    /// Placeholders.
    pub placeholders: PlaceholderPack,
    /// Reserved names.
    pub reserved: ReservedNames,
}

/// Which pack [`Packs::replace`] replaces or adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackKind {
    /// A country (added or replaced by code).
    Country,
    /// The sectors pack.
    Sectors,
    /// A language (added or replaced by code).
    Language,
    /// The roles pack.
    Roles,
    /// The naming pack.
    Naming,
    /// The file-type pack.
    FileTypes,
    /// The placeholder pack.
    Placeholders,
    /// The reserved-name pack.
    Reserved,
}

fn parse<T: DeserializeOwned>(what: &'static str, text: &str) -> Result<T, WorldError> {
    if text.len() > MAX_PACK_BYTES {
        return Err(WorldError::TooLarge {
            what,
            size: text.len(),
            limit: MAX_PACK_BYTES,
        });
    }
    serde_yaml_ng::from_str(text).map_err(|e| WorldError::Parse {
        what,
        message: e.to_string(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolesDoc {
    roles: Vec<RoleProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTypesDoc {
    file_types: Vec<FileType>,
}

impl Packs {
    /// The packs embedded in the crate.
    pub fn builtin() -> Result<Self, WorldError> {
        let packs = Self {
            countries: vec![
                parse("country pack", include_str!("../data/countries/fr.yaml"))?,
                parse("country pack", include_str!("../data/countries/gb.yaml"))?,
                parse("country pack", include_str!("../data/countries/us.yaml"))?,
            ],
            sectors: parse("sectors pack", include_str!("../data/sectors.yaml"))?,
            languages: vec![
                parse("language pack", include_str!("../data/lang/en.yaml"))?,
                parse("language pack", include_str!("../data/lang/fr.yaml"))?,
            ],
            roles: parse::<RolesDoc>("roles pack", include_str!("../data/roles.yaml"))?.roles,
            naming: parse("naming pack", include_str!("../data/naming.yaml"))?,
            file_types: parse::<FileTypesDoc>(
                "file-type pack",
                include_str!("../data/filetypes.yaml"),
            )?
            .file_types,
            placeholders: parse(
                "placeholder pack",
                include_str!("../data/placeholders.yaml"),
            )?,
            reserved: parse("reserved-name pack", include_str!("../data/reserved.yaml"))?,
        };
        packs.validate()?;
        Ok(packs)
    }

    /// Replaces (or, for countries and languages, adds) one pack from YAML, then validates.
    pub fn replace(&mut self, kind: PackKind, yaml: &str) -> Result<(), WorldError> {
        let mut next = self.clone();
        next.replace_unchecked(kind, yaml)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    fn replace_unchecked(&mut self, kind: PackKind, yaml: &str) -> Result<(), WorldError> {
        match kind {
            PackKind::Country => {
                let c: CountryPack = parse("country pack", yaml)?;
                self.countries.retain(|x| x.code != c.code);
                self.countries.push(c);
            }
            PackKind::Sectors => self.sectors = parse("sectors pack", yaml)?,
            PackKind::Language => {
                let l: LanguagePack = parse("language pack", yaml)?;
                self.languages.retain(|x| x.language != l.language);
                self.languages.push(l);
            }
            PackKind::Roles => self.roles = parse::<RolesDoc>("roles pack", yaml)?.roles,
            PackKind::Naming => self.naming = parse("naming pack", yaml)?,
            PackKind::FileTypes => {
                self.file_types = parse::<FileTypesDoc>("file-type pack", yaml)?.file_types;
            }
            PackKind::Placeholders => self.placeholders = parse("placeholder pack", yaml)?,
            PackKind::Reserved => self.reserved = parse("reserved-name pack", yaml)?,
        }
        Ok(())
    }

    /// Country pack by code.
    pub fn country(&self, code: &str) -> Option<&CountryPack> {
        self.countries.iter().find(|c| c.code == code)
    }

    /// Language pack by code.
    pub fn language(&self, code: &str) -> Option<&LanguagePack> {
        self.languages.iter().find(|l| l.language == code)
    }

    /// Sector by key.
    pub fn sector(&self, key: &str) -> Option<&SectorTemplate> {
        self.sectors.sectors.iter().find(|s| s.key == key)
    }

    /// Role profile.
    pub fn role(&self, role: HostRole) -> Option<&RoleProfile> {
        self.roles.iter().find(|r| r.role == role)
    }

    /// File type by extension.
    pub fn file_type(&self, ext: &str) -> Option<&FileType> {
        self.file_types.iter().find(|f| f.ext == ext)
    }

    /// Checks that every pack is usable: non-empty lists, parsable templates, consistent
    /// layouts and codes.
    pub fn validate(&self) -> Result<(), WorldError> {
        let bad = |m: String| Err(WorldError::Pack(m));
        for c in &self.countries {
            if c.given_names.len() < 10 || c.surnames.len() < 10 {
                return bad(format!(
                    "country `{}` needs at least 10 given names and surnames",
                    c.code
                ));
            }
            if c.cities.is_empty() || c.languages.is_empty() || c.working_days.is_empty() {
                return bad(format!(
                    "country `{}` needs cities, languages and working days",
                    c.code
                ));
            }
            let ranges = [
                c.day_start_minutes,
                c.day_end_minutes,
                c.maintenance_minutes,
            ];
            if ranges
                .iter()
                .any(|[lo, hi]| lo > hi || *lo < 0 || *hi > 24 * 60)
                || c.day_start_minutes[1] + 60 > c.day_end_minutes[0]
            {
                return bad(format!("country `{}` has inverted hour ranges", c.code));
            }
            if !(2..=6).contains(&c.phone_extension_digits) {
                return bad(format!("country `{}` extension digits must be 2-6", c.code));
            }
        }
        if self
            .sectors
            .common_departments
            .iter()
            .filter(|d| d.it)
            .count()
            != 1
            || self
                .sectors
                .common_departments
                .iter()
                .filter(|d| d.executive)
                .count()
                != 1
        {
            return bad(
                "common departments need exactly one IT and one executive department".into(),
            );
        }
        for s in &self.sectors.sectors {
            if s.name_roots.is_empty() || s.projects.is_empty() {
                return bad(format!("sector `{}` needs name roots and projects", s.key));
            }
        }
        for l in &self.languages {
            if l.months.len() != 12 {
                return bad(format!("language `{}` needs 12 months", l.language));
            }
            if l.weekdays.len() != 7 {
                return bad(format!("language `{}` needs 7 weekdays", l.language));
            }
            let mut sources: Vec<(&str, &str)> = Vec::new();
            sources.push(("mail.signature", &l.mail.signature));
            for g in l.mail.greetings.iter().chain(&l.mail.closings) {
                sources.push(("mail.greeting", g));
            }
            for t in &l.mail.threads {
                sources.push((&t.id, &t.subject));
                sources.push((&t.id, &t.body));
                for r in &t.replies {
                    sources.push((&t.id, r));
                }
                if let Some(a) = &t.attachment {
                    sources.push((&t.id, &a.name));
                }
            }
            for docs in l.documents.topics.values() {
                for f in &docs.folders {
                    sources.push(("documents.folder", f));
                }
                for f in &docs.files {
                    sources.push(("documents.file", &f.name));
                }
            }
            for n in &l.documents.notes {
                sources.push((&n.id, &n.name));
                sources.push((&n.id, &n.text));
            }
            for p in l.cms.posts.iter().chain(&l.cms.pages) {
                sources.push((&p.id, &p.title));
                sources.push((&p.id, &p.body));
            }
            for c in l.cms.comments.iter().chain(&l.cms.taglines) {
                sources.push(("cms", c));
            }
            for d in l
                .host_descriptions
                .values()
                .chain(l.subnet_descriptions.values())
                .chain(l.group_descriptions.values())
                .chain(l.service_descriptions.values())
                .chain(&l.policy_comments)
            {
                sources.push(("description", d));
            }
            for (id, src) in sources {
                Template::parse(src).map_err(|e| WorldError::template(id, e))?;
            }
            if l.mail.threads.is_empty()
                || l.mail.greetings.is_empty()
                || l.mail.closings.is_empty()
            {
                return bad(format!(
                    "language `{}` needs mail threads, greetings and closings",
                    l.language
                ));
            }
        }
        let mut codes = std::collections::BTreeSet::new();
        for r in &self.roles {
            if r.code.is_empty()
                || !r
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return bad(format!(
                    "role `{}` code must be lower-case letters and digits",
                    r.role
                ));
            }
            if !codes.insert(r.code.as_str()) {
                return bad(format!("duplicate role code `{}`", r.code));
            }
            if r.install_age_days[0] > r.install_age_days[1]
                || r.patch_lag_days[0] > r.patch_lag_days[1]
            {
                return bad(format!("role `{}` has inverted ranges", r.role));
            }
            if let Some(c) = &r.certificate
                && (c.validity_days == 0 || c.renew_before_days >= c.validity_days)
            {
                return bad(format!("role `{}` certificate practice", r.role));
            }
        }
        if self.naming.conventions.is_empty()
            || self.naming.address_layouts.is_empty()
            || self.naming.password_max_age_days.is_empty()
            || self.naming.internal_domain_labels.is_empty()
            || self.naming.technical_words.is_empty()
        {
            return bad("naming pack has an empty list".into());
        }
        let o = &self.naming.firewall_objects;
        let parts = [
            &o.host_prefix,
            &o.network_prefix,
            &o.host6_prefix,
            &o.network6_prefix,
            &o.published6_suffix,
        ];
        if parts.iter().any(|p| p.is_empty() || p.len() > 16) || o.host_prefix == o.network_prefix {
            return bad("naming pack has an invalid firewall object name".into());
        }
        let dns = &self.naming.dns;
        if dns.aliases.values().map(Vec::len).sum::<usize>() > 256
            || !dns.aliases.values().flatten().all(|a| is_dns_label(a))
        {
            return bad("naming pack has an invalid DNS alias".into());
        }
        for layout in &self.naming.address_layouts {
            layout_fits(layout).map_err(WorldError::Pack)?;
        }
        if self.reserved.example_suffixes.is_empty() {
            return bad("reserved names need at least one example suffix".into());
        }
        for f in &self.file_types {
            if f.median == 0 {
                return bad(format!("file type `{}` has a zero median", f.ext));
            }
        }
        Ok(())
    }
}

fn layout_fits(l: &AddressLayout) -> Result<(), String> {
    if !(8..=22).contains(&l.site_prefix) {
        return Err(format!("layout `{}`: site prefix must be /8-/22", l.id));
    }
    let blocks = 1u64 << (24 - u32::from(l.site_prefix));
    if l.users_min_prefix < l.site_prefix || l.users_min_prefix > 24 {
        return Err(format!("layout `{}`: users_min_prefix", l.id));
    }
    let users_blocks = 1u64 << (24 - u32::from(l.users_min_prefix));
    let mut used: Vec<(u64, u64, &str)> = Vec::new();
    for (name, slot, size) in [
        ("servers", &l.servers, slot_blocks(&l.servers)),
        ("management", &l.management, slot_blocks(&l.management)),
        ("dmz", &l.dmz, slot_blocks(&l.dmz)),
        ("guest", &l.guest, slot_blocks(&l.guest)),
        ("users", &l.users, Some(users_blocks)),
    ] {
        let size =
            size.ok_or_else(|| format!("layout `{}`: {name} prefix must be /16-/24", l.id))?;
        let start = u64::from(slot.index);
        if start % size != 0 || start + size > blocks {
            return Err(format!(
                "layout `{}`: {name} is misaligned or outside the site block",
                l.id
            ));
        }
        if used.iter().any(|(s, e, _)| start < *e && *s < start + size) {
            return Err(format!("layout `{}`: {name} overlaps another subnet", l.id));
        }
        used.push((start, start + size, name));
    }
    Ok(())
}

fn slot_blocks(s: &SubnetSlot) -> Option<u64> {
    let p = s.prefix?;
    if (16..=24).contains(&p) {
        Some(1u64 << (24 - u32::from(p)))
    } else {
        None
    }
}

/// A host label: letters, digits and inner hyphens, at most 63 of them.
pub(crate) fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_load() {
        let p = Packs::builtin().unwrap();
        assert!(p.country("fr").is_some());
        assert!(p.language("en").is_some());
        assert!(p.sector("retail").is_some());
        assert!(p.role(HostRole::DomainController).is_some());
    }

    #[test]
    fn replace_rejects_garbage() {
        let mut p = Packs::builtin().unwrap();
        assert!(p.replace(PackKind::Naming, "conventions: 3").is_err());
        assert!(
            p.replace(PackKind::Country, &"x".repeat(MAX_PACK_BYTES + 1))
                .is_err()
        );
    }
}
