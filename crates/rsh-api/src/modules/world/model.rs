//! World definitions (a mirror of `rsh_world::WorldSpec` plus the API's own fields), findings,
//! checks, content jobs and persona fact sheets.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use rsh_core::fleet::LifecycleState;
use rsh_core::persona::AccountRole;
use rsh_core::vocab::ExposureClass;
use rsh_core::{DecoyId, PersonaId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::app::Ctx;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::ids::{ContentJobId, WorldId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::{Resource, View};

/// A product the world runs (`rsh_world` `WorldSpec.products[]`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldProduct {
    /// Catalogue product key (the builder's catalogue supplies every product fact).
    pub product: String,
    /// Host role (`edge`, `file-server`, `workstation`…).
    pub role: String,
    /// How many hosts run it (1–100 000).
    pub count: u32,
    /// Whether these hosts face the internet (decoy candidates).
    #[serde(default)]
    pub exposed: bool,
    /// Site index, when pinned to one site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<u32>,
}

/// Content volumes (`rsh_world` `WorldSpec.content`); absent values take the builder's defaults.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentVolumes {
    /// Mailboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailboxes: Option<u32>,
    /// Threads per mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads_per_mailbox: Option<u32>,
    /// Files per share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_per_share: Option<u32>,
    /// Home directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_directories: Option<u32>,
    /// CMS posts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cms_posts: Option<u32>,
    /// Days of log tail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_tail_days: Option<u32>,
}

/// A fictional organisation: the inputs of the world builder.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldDefinition {
    /// Identifier (`wrl_…`); assigned on creation when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<WorldId>,
    /// Builder identifier (`WorldSpec.id`), also the `world.id` personas carry: 1–64 of
    /// `[a-z0-9-]`, starting with a letter or digit. Cannot change.
    pub slug: String,
    /// Organisation name (fictional).
    pub organisation_name: String,
    /// Sector pack key.
    pub sector: String,
    /// Country pack code (two lower-case letters).
    pub country: String,
    /// Language (two lower-case letters; the country's first language when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Generation seed.
    pub seed: u64,
    /// Number of people (1–1 000 000; the builder applies its own limits).
    pub people: u32,
    /// Number of sites (1–10 000).
    pub sites: u32,
    /// The world's "now" (years 2000–2200).
    pub reference_time: Timestamp,
    /// Public domains. Each must be under a reserved name (RFC 2606, RFC 6761) or a domain the
    /// organisation registered for deception.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Domains of partners and suppliers (same rule).
    #[serde(default)]
    pub external_domains: Vec<String>,
    /// Public IPv4 networks (`a.b.c.d/n`).
    #[serde(default)]
    pub public_ranges: Vec<String>,
    /// Private supernet of the address plan (inside 10/8, 172.16/12 or 192.168/16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_supernet: Option<String>,
    /// Products run by the organisation.
    #[serde(default)]
    pub products: Vec<WorldProduct>,
    /// Public certificate authority name used for public certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ca: Option<String>,
    /// Content volumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentVolumes>,
    /// Notes for the deception team (checked like every other text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

fn slug_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}

fn code_ok(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_lowercase())
}

fn key_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

/// 2000-01-01T00:00:00Z.
const YEAR_2000: i64 = 946_684_800;
/// 2201-01-01T00:00:00Z.
const YEAR_2201: i64 = 7_289_654_400;

impl WorldDefinition {
    /// Structural problems (sizes, syntax): `validation_failed`.
    pub fn problems(&self) -> Vec<FieldProblem> {
        let mut p = Vec::new();
        let mut bad = |f: String, m: &str| p.push(FieldProblem::new(Location::Body, f, m));
        if !slug_ok(&self.slug) {
            bad(
                "slug".into(),
                "1–64 of `a-z`, `0-9`, `-`, not starting with `-`",
            );
        }
        let n = self.organisation_name.trim().chars().count();
        if n == 0 || n > 200 {
            bad("organisation_name".into(), "1–200 characters");
        }
        if !key_ok(&self.sector) {
            bad(
                "sector".into(),
                "a sector pack key: 1–64 of `a-z`, `0-9`, `-`, `_`, `.`",
            );
        }
        if !code_ok(&self.country) {
            bad("country".into(), "two lower-case letters");
        }
        if self.language.as_deref().is_some_and(|l| !code_ok(l)) {
            bad("language".into(), "two lower-case letters");
        }
        if !(1..=1_000_000).contains(&self.people) {
            bad("people".into(), "1 to 1 000 000");
        }
        if !(1..=10_000).contains(&self.sites) {
            bad("sites".into(), "1 to 10 000");
        }
        let t = self.reference_time.unix_seconds();
        if !(YEAR_2000..YEAR_2201).contains(&t) {
            bad("reference_time".into(), "between the years 2000 and 2200");
        }
        for (list, items, max) in [
            ("domains", &self.domains, 64usize),
            ("external_domains", &self.external_domains, 256),
            ("public_ranges", &self.public_ranges, 64),
        ] {
            if items.len() > max {
                bad(list.into(), "too many entries");
            }
            for (i, d) in items.iter().enumerate().take(max) {
                if d.is_empty() || d.len() > 253 {
                    bad(format!("{list}.{i}"), "1–253 characters");
                }
            }
        }
        if self
            .private_supernet
            .as_deref()
            .is_some_and(|s| s.len() > 32)
        {
            bad("private_supernet".into(), "an IPv4 network `a.b.c.d/n`");
        }
        if self.products.len() > 256 {
            bad("products".into(), "at most 256 products");
        }
        for (i, pr) in self.products.iter().enumerate().take(256) {
            if pr.product.is_empty() || pr.product.len() > 128 {
                bad(format!("products.{i}.product"), "1–128 characters");
            }
            if pr.role.is_empty() || pr.role.len() > 64 {
                bad(format!("products.{i}.role"), "1–64 characters");
            }
            if !(1..=100_000).contains(&pr.count) {
                bad(format!("products.{i}.count"), "1 to 100 000");
            }
            if pr.site.is_some_and(|s| s >= self.sites) {
                bad(format!("products.{i}.site"), "a site index below `sites`");
            }
        }
        if self
            .public_ca
            .as_deref()
            .is_some_and(|c| c.is_empty() || c.chars().count() > 200)
        {
            bad("public_ca".into(), "1–200 characters");
        }
        if self
            .notes
            .as_deref()
            .is_some_and(|c| c.chars().count() > 4000)
        {
            bad("notes".into(), "at most 4000 characters");
        }
        if let Some(c) = &self.content {
            for (name, v) in [
                ("mailboxes", c.mailboxes),
                ("threads_per_mailbox", c.threads_per_mailbox),
                ("files_per_share", c.files_per_share),
                ("home_directories", c.home_directories),
                ("cms_posts", c.cms_posts),
                ("log_tail_days", c.log_tail_days),
            ] {
                if v.is_some_and(|v| v > 1_000_000) {
                    bad(format!("content.{name}"), "at most 1 000 000");
                }
            }
        }
        p
    }

    /// The `world.id` values a persona of this world may carry.
    pub fn matches_ref(&self, key: &str, reference: &str) -> bool {
        reference == key || reference == self.slug
    }
}

fn meta_fields(b: crate::list::fields::FieldSetBuilder) -> crate::list::fields::FieldSetBuilder {
    b.date("created_at", "/meta/created_at", "Creation time.")
        .sortable()
        .keyword("created_by", "/meta/created_by", "Creator.")
        .date("updated_at", "/meta/updated_at", "Last change.")
        .sortable()
        .time()
        .keyword("updated_by", "/meta/updated_by", "Last changer.")
}

impl Resource for WorldDefinition {
    const KIND: &'static str = "world";
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/id")
                    .keyword("id", "/id", "World identifier.")
                    .sortable()
                    .keyword("slug", "/spec/slug", "Builder identifier.")
                    .sortable()
                    .text(
                        "organisation",
                        "/spec/organisation_name",
                        "Organisation name.",
                    )
                    .sortable()
                    .keyword("sector", "/spec/sector", "Sector pack.")
                    .sortable()
                    .keyword("country", "/spec/country", "Country pack.")
                    .sortable()
                    .keyword("language", "/spec/language", "Language.")
                    .number("people", "/spec/people", "People.")
                    .sortable()
                    .number("sites", "/spec/sites", "Sites.")
                    .sortable()
                    .date("reference_time", "/spec/reference_time", "The world's now.")
                    .sortable()
                    .keyword("domain", "/spec/domains/*", "Public domain.")
                    .keyword("product", "/spec/products/*/product", "Product."),
            )
            .free_text("/spec/organisation_name")
            .free_text("/spec/slug")
            .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(WorldId::generate(ctx.env()));
        }
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.id.is_none() {
            return Err(ApiError::invalid_field("id", "required"));
        }
        let p = self.problems();
        if p.is_empty() {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::ValidationFailed).fields(p.into_iter().take(100)))
        }
    }
    fn check_change(&self, old: &Self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.slug != old.slug {
            return Err(ApiError::invalid_field(
                "slug",
                "the builder identifier cannot change (personas refer to it)",
            ));
        }
        Ok(())
    }
}

api_enum! {
    /// Severity of a world finding.
    pub enum WorldSeverity {
        /// Blocks saving the definition, generating content and deploying the world.
        Error => "error",
        /// Worth fixing; does not block.
        Warning => "warning",
        /// For information.
        Info => "info",
    }
}

/// One finding of a world check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldFinding {
    /// Rule (`non_fictional_domain`, `deny_listed`, `private_supernet`…, or a builder rule).
    pub rule: String,
    /// Severity.
    pub severity: WorldSeverity,
    /// Exact path (`domains.0`, `personas[prs_…].accounts.2.email`, builder paths).
    pub path: String,
    /// Explanation.
    pub message: String,
}

/// The outcome of a world check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldCheck {
    /// World.
    pub world: WorldId,
    /// Revision of the definition checked.
    pub revision: u64,
    /// When.
    pub checked_at: Timestamp,
    /// Who asked.
    pub checked_by: String,
    /// Checker adapter that contributed builder findings.
    pub checker: String,
    /// Frozen world (generated content) included in the check, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_sha256: Option<Sha256Digest>,
    /// Personas claiming this world that were checked.
    pub personas_checked: u64,
    /// Error-level findings.
    pub errors: u64,
    /// Warnings.
    pub warnings: u64,
    /// True when an error-level finding blocks saving, generating and deploying.
    pub blocking: bool,
    /// Findings, errors first (at most 500).
    pub findings: Vec<WorldFinding>,
    /// More findings existed than are listed.
    pub truncated: bool,
}

api_enum! {
    /// Content the builder can (re)generate.
    pub enum ContentKind {
        /// Mailboxes, threads and messages.
        Mailboxes => "mailboxes",
        /// File shares and documents.
        FileShares => "file_shares",
        /// CMS sites and posts.
        Cms => "cms",
        /// Network-device configuration.
        DeviceConfigs => "device_configs",
        /// Directory (users, groups, service accounts).
        Directory => "directory",
        /// Shell histories.
        ShellHistories => "shell_histories",
        /// Process lists.
        ProcessLists => "process_lists",
        /// Logs.
        Logs => "logs",
        /// Certificates and chains.
        Certificates => "certificates",
    }
}

api_enum! {
    /// State of a content job.
    pub enum ContentJobState {
        /// Waiting for a builder.
        Queued => "queued",
        /// Being generated.
        Running => "running",
        /// Generated, frozen and checked.
        Succeeded => "succeeded",
        /// Failed (see `error`).
        Failed => "failed",
    }
}

/// A content-generation request.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateContent {
    /// What to generate (every kind when empty).
    #[serde(default)]
    pub kinds: Vec<ContentKind>,
    /// Refresh: advance the world's now to this time, appending only (at most 400 days after
    /// `reference_time`).
    #[serde(default)]
    pub refresh_to: Option<Timestamp>,
    /// Why (at most 500 characters).
    #[serde(default)]
    pub reason: Option<String>,
}

/// A queued content-generation job (generation, freeze, builder check).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentJob {
    /// Job identifier.
    pub id: ContentJobId,
    /// World.
    pub world: WorldId,
    /// Revision of the definition the job generates from.
    pub world_revision: u64,
    /// Builder identifier of the world.
    pub slug: String,
    /// Seed.
    pub seed: u64,
    /// Kinds requested (every kind when empty).
    pub kinds: Vec<ContentKind>,
    /// Refresh target, when this is a refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_to: Option<Timestamp>,
    /// State.
    pub state: ContentJobState,
    /// Queue time.
    pub queued_at: Timestamp,
    /// Requester.
    pub queued_by: String,
    /// Reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// End time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Digest of the frozen world produced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_sha256: Option<Sha256Digest>,
    /// Failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What the builder produced for a world (the frozen artefact and its own check).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratedWorld {
    /// World.
    pub world: WorldId,
    /// Revision of the definition it was generated from.
    pub world_revision: u64,
    /// Job.
    pub job: ContentJobId,
    /// SHA-256 of the frozen world (`FrozenWorld`).
    pub frozen_sha256: Sha256Digest,
    /// Size of the frozen world as kept for farm nodes; absent when it was not kept, being
    /// over their limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_bytes: Option<u64>,
    /// When.
    pub generated_at: Timestamp,
    /// Entity counts (`people`, `hosts`, `messages`…).
    #[serde(default)]
    pub counts: BTreeMap<String, u64>,
    /// The builder checker's findings on the generated content.
    #[serde(default)]
    pub findings: Vec<WorldFinding>,
}

/// A persona claiming a world.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PersonaLink {
    /// Persona.
    pub id: String,
    /// Persona name.
    pub persona: String,
    /// Host name.
    pub hostname: String,
}

/// State of a world beside its definition.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WorldStatus {
    /// Latest check, if any (it may concern an older revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check: Option<WorldCheck>,
    /// Latest generated content, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated: Option<GeneratedWorld>,
    /// Recent content jobs, newest first (at most 10).
    pub jobs: Vec<ContentJob>,
    /// Personas claiming this world (at most 1000).
    pub personas: Vec<PersonaLink>,
}

/// A world as served by `getWorld`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WorldDetail {
    /// Identifier, definition and metadata.
    #[serde(flatten)]
    pub world: View<WorldDefinition>,
    /// Checks, content and personas.
    pub status: WorldStatus,
}

/// Identity part of a fact sheet.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactIdentity {
    /// Host name.
    pub hostname: String,
    /// Fully qualified name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// NetBIOS name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netbios_name: Option<String>,
    /// DNS domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_domain: Option<String>,
    /// NetBIOS domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netbios_domain: Option<String>,
    /// Forest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forest: Option<String>,
}

/// Operating system part of a fact sheet.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactOs {
    /// Family.
    pub family: String,
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Edition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// Release date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<Timestamp>,
}

/// An address.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactAddress {
    /// Address.
    pub ip: IpAddr,
    /// Interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Prefix length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    /// MAC address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// Patch level.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactPatch {
    /// Level.
    pub level: String,
    /// Installed.
    pub installed: Timestamp,
    /// Vendor release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released: Option<Timestamp>,
}

/// A certificate.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactCertificate {
    /// Identifier in the persona.
    pub id: String,
    /// Uses.
    pub usage: Vec<String>,
    /// Subject common name.
    pub subject_cn: String,
    /// Subject alternative names.
    pub subject_alt_names: Vec<String>,
    /// Issuer common name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    /// Self-signed.
    pub self_signed: bool,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
    /// Whole days left at `generated_at` (negative once expired).
    pub days_left: i64,
    /// Key algorithm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
    /// Key size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
}

/// An account.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactAccount {
    /// User name.
    pub username: String,
    /// Domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Role.
    pub role: AccountRole,
    /// Honey account (logins are expected to be attacks).
    pub honey: bool,
    /// Services it opens.
    pub services: Vec<String>,
    /// Display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// E-mail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    /// Disabled.
    pub disabled: bool,
    /// Honey password: shown to holders of `deception.manage`, `[redacted]` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// A content root.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactContentRoot {
    /// Name.
    pub name: String,
    /// Source (`world:<id>/<collection>/<id>`).
    pub source: String,
    /// Mount point.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
}

/// A decoy using the persona.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactDecoy {
    /// Decoy.
    pub id: DecoyId,
    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lifecycle.
    pub lifecycle: LifecycleState,
    /// Exposure.
    pub exposure: ExposureClass,
    /// Addresses.
    pub addresses: Vec<IpAddr>,
}

/// The world a persona claims.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactWorld {
    /// `world.id` as the persona states it.
    pub reference: String,
    /// Organisation as the persona states it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    /// The registered world, when one matches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub world: Option<WorldId>,
    /// True when error-level findings forbid deploying this persona.
    pub blocking: bool,
}

/// A finding on the persona (persona checker or world rules).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FactFinding {
    /// Code or rule.
    pub code: String,
    /// `error`, `warning` or `info`.
    pub severity: String,
    /// Path.
    pub path: String,
    /// Message.
    pub message: String,
}

/// Everything an attacker can learn about a persona, on one sheet.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PersonaFactSheet {
    /// Persona.
    pub id: PersonaId,
    /// Persona name.
    pub persona: String,
    /// Revision of the persona described.
    pub revision: u64,
    /// When the sheet was produced.
    pub generated_at: Timestamp,
    /// World claimed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub world: Option<FactWorld>,
    /// Identity.
    pub identity: FactIdentity,
    /// Operating system.
    pub os: FactOs,
    /// Time zone.
    pub timezone: String,
    /// Installation.
    pub install_date: Timestamp,
    /// Last boot.
    pub last_boot: Timestamp,
    /// Whole days of uptime at `generated_at`.
    pub uptime_days: i64,
    /// Patch level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<FactPatch>,
    /// Addresses.
    pub addresses: Vec<FactAddress>,
    /// Certificates.
    pub certificates: Vec<FactCertificate>,
    /// Accounts.
    pub accounts: Vec<FactAccount>,
    /// Content mounted.
    pub content_roots: Vec<FactContentRoot>,
    /// Product-specific facts.
    #[schemars(with = "serde_json::Map<String, Value>")]
    pub facts: serde_json::Map<String, Value>,
    /// Decoys using the persona.
    pub decoys: Vec<FactDecoy>,
    /// Findings (persona checker, world rules), errors first.
    pub findings: Vec<FactFinding>,
}
