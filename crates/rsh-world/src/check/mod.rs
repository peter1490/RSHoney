//! The consistency checker: rules with a severity and an exact path.
//!
//! [`check`] runs every rule over a world and returns its findings. Errors mean the world
//! contradicts itself or points at something real (a deny-listed name or range, a domain
//! under a real public suffix); warnings mean it is implausible or incomplete. The generator's
//! own output must pass at error level, which the crate's property tests assert.

mod content;
mod dns;
mod host;
mod names;
mod network;
mod refs;
mod timeline;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::model::World;
use crate::net::Ipv4Net;
use crate::packs::Packs;

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Implausible or incomplete.
    Warning,
    /// A contradiction or a real-world leak.
    Error,
}

/// The rule that produced a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    /// The world's format version is not the crate's.
    FormatVersion,
    /// Two entities of a collection share an identifier.
    DuplicateId,
    /// A reference points at no entity.
    DanglingReference,
    /// Two dates are in the wrong order.
    DateOrder,
    /// A date is after the reference time.
    FutureDate,
    /// A date is before the organisation was founded.
    BeforeFounding,
    /// A name does not follow the naming convention.
    NamingConvention,
    /// Two entities share a name that must be unique.
    DuplicateName,
    /// A host's FQDN, DNS domain or NetBIOS name contradicts its host name or domain.
    FqdnMismatch,
    /// A mail address or UPN is outside the organisation's domains.
    MailDomain,
    /// An address is outside its subnet or the address plan.
    AddressOutsidePlan,
    /// Two subnets overlap.
    AddressOverlap,
    /// Two interfaces share an address.
    DuplicateAddress,
    /// A host other than a router or firewall uses a subnet's gateway address.
    GatewayAssigned,
    /// A public range is private, shared or special-purpose.
    ReservedRange,
    /// A public range is a documentation range (the operator supplied none).
    DocumentationRange,
    /// The private supernet is not inside the RFC 1918 ranges.
    PrivateSupernet,
    /// A certificate chain has a gap, an expired head that should have been renewed, or an
    /// issuer that is not a CA.
    CertificateChain,
    /// A certificate names neither its host nor its published names.
    CertificateName,
    /// A distribution is implausible (identical timestamps, uniform sizes, night-time mail).
    ImplausibleDistribution,
    /// Text contains a placeholder word or template residue.
    Placeholder,
    /// A name, text, domain or range is on an operator deny list.
    DenyListed,
    /// A domain is neither operator-supplied nor reserved for examples.
    NonFictionalDomain,
    /// A honeytoken slot has no placement.
    TokenUnfilled,
    /// A token marker in text points at no slot.
    TokenMarkerDangling,
    /// A placement points at no slot, or two placements fill one slot.
    TokenPlacementOrphan,
    /// Imported content is applied without approval.
    ImportedUnreviewed,
    /// Imported content does not match its recorded hash.
    ImportedHashMismatch,
    /// The management chain loops.
    ManagerCycle,
    /// A disabled or departed account shows activity after it ended.
    DisabledActivity,
    /// A collection exceeds the specification's limits.
    LimitExceeded,
    /// A DNS zone contradicts itself or the hosts.
    Dns,
    /// The files of a lived-in host contradict each other, its accounts or its packages.
    HostFiles,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule.
    pub rule: Rule,
    /// Severity.
    pub severity: Severity,
    /// Exact path: `collection[id].field`.
    pub path: String,
    /// Explanation.
    pub message: String,
}

/// Names, domains and ranges the world must never contain: real organisations, real people,
/// real domains, the operator's own address space. Supplied by the operator.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyLists {
    /// Organisation names (matched as whole words, ignoring case and accents).
    #[serde(default)]
    pub organisations: Vec<String>,
    /// Names of real people (public figures, staff).
    #[serde(default)]
    pub people: Vec<String>,
    /// Domains (a domain and all its sub-domains).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Address ranges.
    #[serde(default)]
    pub address_ranges: Vec<Ipv4Net>,
    /// Other words.
    #[serde(default)]
    pub words: Vec<String>,
}

/// Largest deny-list document accepted.
pub const MAX_DENY_BYTES: usize = 8 << 20;

impl DenyLists {
    /// Parses deny lists from YAML.
    pub fn from_yaml_str(text: &str) -> Result<Self, WorldError> {
        if text.len() > MAX_DENY_BYTES {
            return Err(WorldError::TooLarge {
                what: "deny lists",
                size: text.len(),
                limit: MAX_DENY_BYTES,
            });
        }
        serde_yaml_ng::from_str(text).map_err(|e| WorldError::Parse {
            what: "deny lists",
            message: e.to_string(),
        })
    }
}

/// Checker options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckOptions {
    /// Operator deny lists.
    pub deny: DenyLists,
    /// Suffixes reserved for examples (`example`, `example.com`, ...).
    pub example_suffixes: Vec<String>,
    /// Suffixes for internal-only names (`internal`, `local`, `home.arpa`).
    pub internal_suffixes: Vec<String>,
    /// Placeholder phrases (whole words).
    pub placeholder_phrases: Vec<String>,
    /// Placeholder sequences (substrings).
    pub placeholder_sequences: Vec<String>,
    /// Role codes the naming convention may use.
    pub role_codes: Vec<String>,
    /// Treat unfilled token slots as errors (for worlds about to be deployed).
    pub require_tokens_filled: bool,
    /// Stop after this many findings.
    pub max_findings: usize,
}

impl CheckOptions {
    /// Options from data packs, with empty deny lists.
    pub fn from_packs(packs: &Packs) -> Self {
        Self {
            deny: DenyLists::default(),
            example_suffixes: packs.reserved.example_suffixes.clone(),
            internal_suffixes: packs.reserved.internal_suffixes.clone(),
            placeholder_phrases: packs.placeholders.phrases.clone(),
            placeholder_sequences: packs.placeholders.sequences.clone(),
            role_codes: packs.roles.iter().map(|r| r.code.clone()).collect(),
            require_tokens_filled: false,
            max_findings: 10_000,
        }
    }

    /// Options from the built-in packs.
    pub fn builtin() -> Result<Self, WorldError> {
        Ok(Self::from_packs(&Packs::builtin()?))
    }
}

/// Collects findings, bounded.
pub(crate) struct Sink {
    pub findings: Vec<Finding>,
    max: usize,
    seen: BTreeMap<(Rule, String), usize>,
}

impl Sink {
    fn new(max: usize) -> Self {
        Self {
            findings: Vec::new(),
            max,
            seen: BTreeMap::new(),
        }
    }

    /// Records a finding, once per rule and path; a more severe finding for the same
    /// rule and path replaces a milder one.
    pub fn push(
        &mut self,
        rule: Rule,
        severity: Severity,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        let path = path.into();
        if let Some(&i) = self.seen.get(&(rule, path.clone())) {
            if let Some(f) = self.findings.get_mut(i)
                && severity > f.severity
            {
                f.severity = severity;
                f.message = message.into();
            }
            return;
        }
        if self.findings.len() >= self.max {
            return;
        }
        self.seen.insert((rule, path.clone()), self.findings.len());
        self.findings.push(Finding {
            rule,
            severity,
            path,
            message: message.into(),
        });
    }

    pub fn error(&mut self, rule: Rule, path: impl Into<String>, message: impl Into<String>) {
        self.push(rule, Severity::Error, path, message);
    }

    pub fn warn(&mut self, rule: Rule, path: impl Into<String>, message: impl Into<String>) {
        self.push(rule, Severity::Warning, path, message);
    }
}

/// Path of a field of an entity.
pub(crate) fn path(collection: &str, id: impl std::fmt::Display, field: &str) -> String {
    if field.is_empty() {
        format!("{collection}[{id}]")
    } else {
        format!("{collection}[{id}].{field}")
    }
}

/// Checks a world.
pub fn check(world: &World, options: &CheckOptions) -> Vec<Finding> {
    let mut sink = Sink::new(options.max_findings.max(1));
    if world.meta.format != crate::model::FORMAT_VERSION {
        sink.error(
            Rule::FormatVersion,
            "meta.format",
            format!(
                "format {} is not {}",
                world.meta.format,
                crate::model::FORMAT_VERSION
            ),
        );
    }
    refs::check(world, &mut sink);
    timeline::check(world, &mut sink);
    names::check(world, options, &mut sink);
    network::check(world, options, &mut sink);
    dns::check(world, &mut sink);
    content::check(world, options, &mut sink);
    host::check(world, &mut sink);
    let mut findings = sink.findings;
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.rule.cmp(&b.rule))
            .then(a.path.cmp(&b.path))
    });
    findings
}

/// Whether any finding is an error.
pub fn has_errors(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}

/// Whether `s` is a syntactically valid DNS name (letters, digits, hyphens; labels of 1–63
/// characters not starting or ending with a hyphen; at most 253 characters; at least two
/// labels).
pub fn is_dns_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    s.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Whether `name` is `suffix` or a sub-domain of it (case-insensitive).
pub(crate) fn within(name: &str, suffix: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    !suffix.is_empty() && (name == suffix || name.ends_with(&format!(".{suffix}")))
}

/// Whether `name` is under one of the reserved example `suffixes`.
pub fn within_reserved(name: &str, suffixes: &[String]) -> bool {
    suffixes.iter().any(|s| within(name, s))
}
