//! Matching attempted user names against the organisation's directory.
//!
//! The caller supplies a [`DirectorySnapshot`]: account **names only** (never passwords or
//! password hashes), flags, aliases, and the organisation's domains and naming patterns.
//! [`DirectoryMatcher`] compiles it into indexes and classifies attempted names. Snapshots
//! are versioned and swapped atomically: a classification uses exactly one snapshot and
//! reports its version.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::RwLock;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::names::{self, NameForm, NormalizedName};
use crate::timestamp::Timestamp;

/// Flags of a directory account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountFlags {
    /// Member of a privileged group (domain admins, tier-0 operators…).
    pub privileged: bool,
    /// Executive or otherwise high-exposure person.
    pub executive: bool,
    /// Service or application account.
    pub service: bool,
    /// Disabled account.
    pub disabled: bool,
    /// Former employee or deleted account kept for matching.
    pub former: bool,
}

impl AccountFlags {
    fn union(self, o: Self) -> Self {
        Self {
            privileged: self.privileged || o.privileged,
            executive: self.executive || o.executive,
            service: self.service || o.service,
            disabled: self.disabled || o.disabled,
            former: self.former || o.former,
        }
    }
}

/// One directory account (names only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAccount {
    /// Stable account identifier from the directory (object GUID, employee number hash…).
    pub id: String,
    /// Down-level logon name (`jdoe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sam_account_name: Option<String>,
    /// User principal name (`jdoe@corp.example`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_principal_name: Option<String>,
    /// Primary e-mail address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Other known names: proxy addresses, previous names, nicknames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Flags.
    #[serde(default)]
    pub flags: AccountFlags,
}

/// Organisation naming facts used for domain checks and plausible-name detection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrgNaming {
    /// Down-level (NetBIOS) domain names: `CORP`.
    pub netbios_domains: Vec<String>,
    /// UPN suffixes: `corp.example`.
    pub upn_suffixes: Vec<String>,
    /// E-mail domains: `example.com`.
    pub email_domains: Vec<String>,
    /// Regular expressions over the normalised (lower-case) local part describing the
    /// naming convention, e.g. `^[a-z]+\.[a-z]+$` for `first.last`. An attempted name with
    /// no account that matches one is classed as plausible.
    pub naming_patterns: Vec<String>,
    /// Rules deriving the other spellings of a person's account name ("real person, wrong
    /// format"). Empty by default: no variant matching.
    pub name_variants: NameVariantRules,
}

/// Rules deriving the other spellings of a person's account name, so that an attempt on
/// `jsmith` or `smith.john` is recognised as aimed at the person behind `john.smith` (match
/// strength [`MatchStrength::FormatVariant`]). These are organisation facts supplied with
/// the snapshot; nothing is derived unless `parse` and `formats` are both set.
///
/// ```json
/// { "parse": ["^(?P<given>[a-z]+)\\.(?P<surname>[a-z]+)$"],
///   "formats": ["{g}{surname}", "{surname}{g}", "{given}{surname}", "{given}_{surname}",
///               "{surname}.{given}", "{g}.{surname}"] }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NameVariantRules {
    /// Regular expressions over the normalised (lower-case) local part of each name of an
    /// account (down-level name, principal name, e-mail address, aliases), with the named
    /// groups `given` and `surname`, and optionally `middle`. The first expression that
    /// matches a name gives the person's name parts; names that match none give no variant.
    pub parse: Vec<String>,
    /// Templates of the spellings derived from the parts: `{given}`, `{surname}`,
    /// `{middle}`, and their first letters `{g}`, `{s}`, `{m}`; other text is literal. A
    /// template naming `middle` is skipped for names without one.
    pub formats: Vec<String>,
    /// Shortest variant indexed, in characters (short variants collide across people).
    pub min_len: usize,
    /// Most variants indexed per account.
    pub max_per_account: usize,
    /// Most variants indexed per snapshot; further ones are not indexed.
    pub max_total: usize,
}

impl Default for NameVariantRules {
    fn default() -> Self {
        Self {
            parse: Vec::new(),
            formats: Vec::new(),
            min_len: 4,
            max_per_account: 32,
            max_total: 1_000_000,
        }
    }
}

/// One piece of a compiled variant template.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Lit(String),
    Given,
    Surname,
    Middle,
    GivenInitial,
    SurnameInitial,
    MiddleInitial,
}

/// Most bytes of one variant template.
const MAX_FORMAT_BYTES: usize = 256;

fn compile_format(t: &str) -> Result<Vec<Piece>, String> {
    if t.len() > MAX_FORMAT_BYTES {
        return Err(format!("longer than {MAX_FORMAT_BYTES} bytes"));
    }
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut rest = t;
    while let Some(open) = rest.find('{') {
        lit.push_str(rest.get(..open).unwrap_or_default());
        let after = rest.get(open.saturating_add(1)..).unwrap_or_default();
        let Some(close) = after.find('}') else {
            return Err("unclosed `{`".into());
        };
        let name = after.get(..close).unwrap_or_default();
        let piece = match name {
            "given" => Piece::Given,
            "surname" => Piece::Surname,
            "middle" => Piece::Middle,
            "g" => Piece::GivenInitial,
            "s" => Piece::SurnameInitial,
            "m" => Piece::MiddleInitial,
            other => return Err(format!("unknown placeholder `{{{other}}}`")),
        };
        if !lit.is_empty() {
            out.push(Piece::Lit(std::mem::take(&mut lit)));
        }
        out.push(piece);
        rest = after.get(close.saturating_add(1)..).unwrap_or_default();
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        out.push(Piece::Lit(lit));
    }
    if !out.iter().any(|p| !matches!(p, Piece::Lit(_))) {
        return Err("names no part of the name".into());
    }
    Ok(out)
}

/// Name parts read out of one account name.
struct Parts<'a> {
    given: &'a str,
    surname: &'a str,
    middle: Option<&'a str>,
}

fn first_char(s: &str) -> Option<char> {
    s.chars().next()
}

fn render(pieces: &[Piece], p: &Parts<'_>) -> Option<String> {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Lit(l) => out.push_str(l),
            Piece::Given => out.push_str(p.given),
            Piece::Surname => out.push_str(p.surname),
            Piece::Middle => out.push_str(p.middle?),
            Piece::GivenInitial => out.push(first_char(p.given)?),
            Piece::SurnameInitial => out.push(first_char(p.surname)?),
            Piece::MiddleInitial => out.push(first_char(p.middle?)?),
        }
    }
    Some(out)
}

/// Compiled [`NameVariantRules`].
struct VariantRules {
    parse: Vec<Regex>,
    formats: Vec<Vec<Piece>>,
    min_len: usize,
    max_per_account: usize,
    max_total: usize,
}

impl VariantRules {
    fn build(r: &NameVariantRules, limits: &DirectoryLimits) -> Result<Self, DirectoryError> {
        if r.parse.len() > limits.max_patterns {
            return Err(DirectoryError::TooLarge("name_variants.parse"));
        }
        if r.formats.len() > limits.max_patterns {
            return Err(DirectoryError::TooLarge("name_variants.formats"));
        }
        let mut parse = Vec::new();
        for (index, p) in r.parse.iter().enumerate() {
            let re = RegexBuilder::new(p)
                .size_limit(limits.pattern_size_limit)
                .build()
                .map_err(|e| DirectoryError::BadVariantRule {
                    index,
                    message: e.to_string(),
                })?;
            let names: Vec<&str> = re.capture_names().flatten().collect();
            if !names.contains(&"given") || !names.contains(&"surname") {
                return Err(DirectoryError::BadVariantRule {
                    index,
                    message: "needs the named groups `given` and `surname`".into(),
                });
            }
            parse.push(re);
        }
        let mut formats = Vec::new();
        for (i, f) in r.formats.iter().enumerate() {
            let pieces = compile_format(f).map_err(|message| DirectoryError::BadVariantRule {
                index: r.parse.len().saturating_add(i),
                message: format!("format {f:?}: {message}"),
            })?;
            formats.push(pieces);
        }
        Ok(Self {
            parse,
            formats,
            min_len: r.min_len,
            max_per_account: r.max_per_account,
            max_total: r.max_total,
        })
    }

    fn enabled(&self) -> bool {
        !self.parse.is_empty() && !self.formats.is_empty()
    }

    /// Variants of one normalised local part, appended to `out` (deduplicated), at most
    /// `room` of them.
    fn variants_of(&self, local: &str, out: &mut Vec<String>, room: usize) {
        let Some(caps) = self.parse.iter().find_map(|re| re.captures(local)) else {
            return;
        };
        let part = |n: &str| caps.name(n).map(|m| m.as_str()).filter(|s| !s.is_empty());
        let (Some(given), Some(surname)) = (part("given"), part("surname")) else {
            return;
        };
        let parts = Parts {
            given,
            surname,
            middle: part("middle"),
        };
        for f in &self.formats {
            if out.len() >= room {
                return;
            }
            let Some(v) = render(f, &parts) else {
                continue;
            };
            let v = names::normalize(v.as_bytes(), None).local;
            if v.chars().count() < self.min_len.max(1) || v == local || out.contains(&v) {
                continue;
            }
            out.push(v);
        }
    }
}

/// A directory snapshot supplied by the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    /// Monotonic version; a matcher accepts only increasing versions.
    pub version: u64,
    /// When the snapshot was taken.
    pub taken_at: Timestamp,
    /// Where it came from (for the analyst).
    #[serde(default)]
    pub source: String,
    /// Organisation naming facts.
    #[serde(default)]
    pub organisation: OrgNaming,
    /// Accounts.
    pub accounts: Vec<DirectoryAccount>,
}

/// Class of an attempted name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchClass {
    /// No account and no naming-pattern match.
    NoMatch,
    /// No account, but built like the organisation's names.
    Plausible,
    /// Disabled or former account.
    DisabledOrFormer,
    /// An active account.
    RealAccount,
    /// An active executive account.
    RealExecutive,
    /// An active privileged account.
    RealPrivileged,
}

impl MatchClass {
    /// Whether the class names a real (current or former) account.
    pub fn is_real(self) -> bool {
        matches!(
            self,
            Self::DisabledOrFormer | Self::RealAccount | Self::RealExecutive | Self::RealPrivileged
        )
    }
}

/// How strongly the name matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStrength {
    /// Same account after normalisation (case, whitespace, form).
    Exact,
    /// Same local part, but the attempt named a domain that is not the organisation's.
    LocalPartOnly,
    /// Only the confusable skeletons match (look-alike characters). Weaker.
    Confusable,
    /// Matches a naming pattern only.
    Pattern,
    /// The same person under another spelling of the account name (`jsmith` for
    /// `john.smith`), derived by the organisation's [`NameVariantRules`].
    FormatVariant,
}

/// Result of classifying one attempted name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryMatch {
    /// Class.
    pub class: MatchClass,
    /// Strength, absent for `no_match`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength: Option<MatchStrength>,
    /// Matched account identifiers (at most [`MAX_MATCHED_ACCOUNTS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_ids: Vec<String>,
    /// Union of the matched accounts' flags.
    pub flags: AccountFlags,
    /// Snapshot version used (0 when no snapshot is installed).
    pub snapshot_version: u64,
    /// Form of the attempted name.
    pub form: NameForm,
}

impl DirectoryMatch {
    fn none(version: u64, form: NameForm) -> Self {
        Self {
            class: MatchClass::NoMatch,
            strength: None,
            account_ids: Vec::new(),
            flags: AccountFlags::default(),
            snapshot_version: version,
            form,
        }
    }
}

/// Most account identifiers reported in one match.
pub const MAX_MATCHED_ACCOUNTS: usize = 8;

/// Limits on snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectoryLimits {
    /// Most accounts in one snapshot.
    pub max_accounts: usize,
    /// Most naming patterns.
    pub max_patterns: usize,
    /// Compiled size limit of one pattern, in bytes.
    pub pattern_size_limit: usize,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_accounts: 2_000_000,
            max_patterns: 32,
            pattern_size_limit: 1 << 16,
        }
    }
}

/// Snapshot rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryError {
    /// Version not greater than the installed one.
    #[error("snapshot version {offered} is not newer than installed version {installed}")]
    StaleVersion {
        /// Offered version.
        offered: u64,
        /// Installed version.
        installed: u64,
    },
    /// Too many accounts or patterns.
    #[error("snapshot exceeds limit: {0}")]
    TooLarge(&'static str),
    /// A naming pattern does not compile.
    #[error("invalid naming pattern #{index}: {message}")]
    BadPattern {
        /// Index in `naming_patterns`.
        index: usize,
        /// Compiler message.
        message: String,
    },
    /// A name-variant rule is invalid.
    #[error("invalid name-variant rule #{index}: {message}")]
    BadVariantRule {
        /// Index in `name_variants.parse`, then in `name_variants.formats` (counted after
        /// the parse rules).
        index: usize,
        /// What is wrong.
        message: String,
    },
}

struct AccountMeta {
    id: String,
    flags: AccountFlags,
}

/// A compiled snapshot.
struct Compiled {
    version: u64,
    accounts: Vec<AccountMeta>,
    by_local: HashMap<String, Vec<u32>>,
    by_full: HashMap<String, Vec<u32>>,
    by_skeleton: HashMap<String, Vec<u32>>,
    by_variant: HashMap<String, Vec<u32>>,
    variants_indexed: usize,
    org_domains: HashSet<String>,
    patterns: Vec<Regex>,
}

fn push_idx(map: &mut HashMap<String, Vec<u32>>, key: String, idx: u32) {
    if key.is_empty() {
        return;
    }
    let v = map.entry(key).or_default();
    if !v.contains(&idx) {
        v.push(idx);
    }
}

impl Compiled {
    fn build(s: &DirectorySnapshot, limits: &DirectoryLimits) -> Result<Self, DirectoryError> {
        if s.accounts.len() > limits.max_accounts {
            return Err(DirectoryError::TooLarge("accounts"));
        }
        if s.organisation.naming_patterns.len() > limits.max_patterns {
            return Err(DirectoryError::TooLarge("naming_patterns"));
        }
        let mut patterns = Vec::new();
        for (index, p) in s.organisation.naming_patterns.iter().enumerate() {
            let re = RegexBuilder::new(p)
                .size_limit(limits.pattern_size_limit)
                .build()
                .map_err(|e| DirectoryError::BadPattern {
                    index,
                    message: e.to_string(),
                })?;
            patterns.push(re);
        }
        let rules = VariantRules::build(&s.organisation.name_variants, limits)?;
        let canon = |d: &str| names::normalize(d.as_bytes(), None).local;
        let mut org_domains: HashSet<String> = HashSet::new();
        for d in s
            .organisation
            .netbios_domains
            .iter()
            .chain(&s.organisation.upn_suffixes)
            .chain(&s.organisation.email_domains)
        {
            let d = canon(d);
            if !d.is_empty() {
                org_domains.insert(d);
            }
        }
        let mut c = Self {
            version: s.version,
            accounts: Vec::with_capacity(s.accounts.len()),
            by_local: HashMap::new(),
            by_full: HashMap::new(),
            by_skeleton: HashMap::new(),
            by_variant: HashMap::new(),
            variants_indexed: 0,
            org_domains,
            patterns,
        };
        let mut variants: Vec<String> = Vec::new();
        for a in &s.accounts {
            let Ok(idx) = u32::try_from(c.accounts.len()) else {
                return Err(DirectoryError::TooLarge("accounts"));
            };
            c.accounts.push(AccountMeta {
                id: a.id.clone(),
                flags: a.flags,
            });
            let names = a
                .sam_account_name
                .iter()
                .chain(&a.user_principal_name)
                .chain(&a.email)
                .chain(&a.aliases);
            for name in names {
                let n = names::normalize(name.as_bytes(), None);
                if !n.is_matchable() {
                    continue;
                }
                if let Some(d) = &n.domain {
                    // Domains named by accounts are organisation domains.
                    if n.form == NameForm::PrincipalName || n.form == NameForm::DownLevel {
                        c.org_domains.insert(d.clone());
                    }
                    push_idx(&mut c.by_full, n.full(), idx);
                }
                push_idx(&mut c.by_skeleton, n.skeleton.clone(), idx);
                if rules.enabled() {
                    // `variants` holds this account's variants so far; the global room
                    // excludes them until they are indexed below.
                    let room = rules
                        .max_per_account
                        .min(rules.max_total.saturating_sub(c.variants_indexed));
                    rules.variants_of(&n.local, &mut variants, room);
                }
                push_idx(&mut c.by_local, n.local, idx);
            }
            for v in variants.drain(..) {
                c.variants_indexed = c.variants_indexed.saturating_add(1);
                push_idx(&mut c.by_variant, v, idx);
            }
        }
        if c.variants_indexed >= rules.max_total && rules.enabled() {
            tracing::warn!(
                indexed = c.variants_indexed,
                "name-variant index full; further variants are not indexed"
            );
        }
        Ok(c)
    }

    fn is_org_domain(&self, d: &str) -> bool {
        if self.org_domains.contains(d) {
            return true;
        }
        // `corp` for `corp.example` and the reverse.
        let first = |s: &str| s.split('.').next().unwrap_or_default().to_owned();
        self.org_domains
            .iter()
            .any(|o| first(o) == d || first(d) == *o)
    }

    fn classify(&self, n: &NormalizedName) -> DirectoryMatch {
        if !n.is_matchable() {
            return DirectoryMatch::none(self.version, n.form);
        }
        let mut strength = None;
        let mut hits: Vec<u32> = Vec::new();
        if let Some(d) = &n.domain {
            if let Some(v) = self.by_full.get(&n.full()) {
                hits.extend_from_slice(v);
                strength = Some(MatchStrength::Exact);
            } else if let Some(v) = self.by_local.get(&n.local) {
                hits.extend_from_slice(v);
                strength = Some(if self.is_org_domain(d) {
                    MatchStrength::Exact
                } else {
                    MatchStrength::LocalPartOnly
                });
            }
        } else if let Some(v) = self.by_local.get(&n.local) {
            hits.extend_from_slice(v);
            strength = Some(MatchStrength::Exact);
        }
        if hits.is_empty()
            && !n.skeleton.is_empty()
            && let Some(v) = self.by_skeleton.get(&n.skeleton)
        {
            hits.extend_from_slice(v);
            strength = Some(MatchStrength::Confusable);
        }
        let domain_ok = n.domain.as_deref().is_none_or(|d| self.is_org_domain(d));
        if hits.is_empty()
            && domain_ok
            && let Some(v) = self.by_variant.get(&n.local)
        {
            hits.extend_from_slice(v);
            strength = Some(MatchStrength::FormatVariant);
        }
        if hits.is_empty() {
            if domain_ok && self.patterns.iter().any(|p| p.is_match(&n.local)) {
                return DirectoryMatch {
                    class: MatchClass::Plausible,
                    strength: Some(MatchStrength::Pattern),
                    account_ids: Vec::new(),
                    flags: AccountFlags::default(),
                    snapshot_version: self.version,
                    form: n.form,
                };
            }
            return DirectoryMatch::none(self.version, n.form);
        }
        hits.sort_unstable();
        hits.dedup();
        let mut flags = AccountFlags::default();
        let mut class = MatchClass::NoMatch;
        let mut ids = Vec::new();
        for i in hits {
            let Some(a) = usize::try_from(i).ok().and_then(|i| self.accounts.get(i)) else {
                continue;
            };
            flags = flags.union(a.flags);
            let c = if a.flags.disabled || a.flags.former {
                MatchClass::DisabledOrFormer
            } else if a.flags.privileged {
                MatchClass::RealPrivileged
            } else if a.flags.executive {
                MatchClass::RealExecutive
            } else {
                MatchClass::RealAccount
            };
            class = class.max(c);
            if ids.len() < MAX_MATCHED_ACCOUNTS {
                ids.push(a.id.clone());
            }
        }
        DirectoryMatch {
            class,
            strength,
            account_ids: ids,
            flags,
            snapshot_version: self.version,
            form: n.form,
        }
    }
}

/// Classifies attempted names against the installed snapshot. Cheap to share (`Arc`).
#[derive(Default)]
pub struct DirectoryMatcher {
    current: RwLock<Option<Arc<Compiled>>>,
    limits: DirectoryLimits,
}

impl std::fmt::Debug for DirectoryMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryMatcher")
            .field("version", &self.version())
            .finish()
    }
}

impl DirectoryMatcher {
    /// A matcher with no snapshot (every name classifies as `no_match`).
    pub fn new(limits: DirectoryLimits) -> Self {
        Self {
            current: RwLock::new(None),
            limits,
        }
    }

    /// Compiles and installs `snapshot`, replacing the current one atomically. Returns the
    /// previous version. Compilation happens before the swap, outside the lock.
    pub fn install(&self, snapshot: &DirectorySnapshot) -> Result<Option<u64>, DirectoryError> {
        let compiled = Arc::new(Compiled::build(snapshot, &self.limits)?);
        let mut cur = self.current.write();
        let previous = cur.as_ref().map(|c| c.version);
        if let Some(installed) = previous
            && snapshot.version <= installed
        {
            return Err(DirectoryError::StaleVersion {
                offered: snapshot.version,
                installed,
            });
        }
        *cur = Some(compiled);
        Ok(previous)
    }

    /// Removes the snapshot.
    pub fn clear(&self) {
        *self.current.write() = None;
    }

    /// Installed version, if any.
    pub fn version(&self) -> Option<u64> {
        self.current.read().as_ref().map(|c| c.version)
    }

    /// Name variants indexed from the installed snapshot's [`NameVariantRules`] (0 when no
    /// snapshot is installed or no rule is set).
    pub fn variants_indexed(&self) -> usize {
        self.current
            .read()
            .as_ref()
            .map_or(0, |c| c.variants_indexed)
    }

    /// Classifies a normalised name.
    pub fn classify(&self, name: &NormalizedName) -> DirectoryMatch {
        let snap = self.current.read().clone();
        match snap {
            Some(c) => c.classify(name),
            None => DirectoryMatch::none(0, name.form),
        }
    }

    /// Normalises and classifies a raw attempted name.
    pub fn classify_raw(&self, username: &[u8], domain: Option<&[u8]>) -> DirectoryMatch {
        self.classify(&names::normalize(username, domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn snapshot(version: u64) -> DirectorySnapshot {
        let acct = |id: &str, sam: &str, flags: AccountFlags| DirectoryAccount {
            id: id.into(),
            sam_account_name: Some(sam.into()),
            user_principal_name: Some(format!("{sam}@corp.example")),
            email: Some(format!("{sam}@example.com")),
            aliases: Vec::new(),
            flags,
        };
        DirectorySnapshot {
            version,
            taken_at: Timestamp::from_unix_secs(1_797_000_000),
            source: "test".into(),
            organisation: OrgNaming {
                netbios_domains: vec!["CORP".into()],
                upn_suffixes: vec!["corp.example".into()],
                email_domains: vec!["example.com".into()],
                naming_patterns: vec![r"^[a-z]+\.[a-z]+$".into()],
                ..OrgNaming::default()
            },
            accounts: vec![
                acct("u1", "jdoe", AccountFlags::default()),
                acct(
                    "u2",
                    "adm.root",
                    AccountFlags {
                        privileged: true,
                        ..Default::default()
                    },
                ),
                acct(
                    "u3",
                    "ceo",
                    AccountFlags {
                        executive: true,
                        ..Default::default()
                    },
                ),
                acct(
                    "u4",
                    "old.user",
                    AccountFlags {
                        former: true,
                        ..Default::default()
                    },
                ),
                DirectoryAccount {
                    id: "u5".into(),
                    sam_account_name: Some("svc_backup".into()),
                    user_principal_name: None,
                    email: None,
                    aliases: vec!["backup@corp.example".into()],
                    flags: AccountFlags {
                        service: true,
                        disabled: true,
                        ..Default::default()
                    },
                },
            ],
        }
    }

    #[test]
    fn match_classes() {
        let m = DirectoryMatcher::new(DirectoryLimits::default());
        assert_eq!(m.install(&snapshot(1)), Ok(None));
        let c = |u: &str, d: Option<&str>| m.classify_raw(u.as_bytes(), d.map(str::as_bytes));
        let cases: &[(&str, Option<&str>, MatchClass, Option<MatchStrength>)] = &[
            (
                "jdoe",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::Exact),
            ),
            (
                "CORP\\JDoe",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::Exact),
            ),
            (
                "jdoe",
                Some("CORP"),
                MatchClass::RealAccount,
                Some(MatchStrength::Exact),
            ),
            (
                "jdoe@corp.example",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::Exact),
            ),
            (
                "JDOE@EXAMPLE.COM ",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::Exact),
            ),
            (
                "jdoe@gmail.example",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::LocalPartOnly),
            ),
            (
                "adm.root",
                None,
                MatchClass::RealPrivileged,
                Some(MatchStrength::Exact),
            ),
            (
                "ceo@example.com",
                None,
                MatchClass::RealExecutive,
                Some(MatchStrength::Exact),
            ),
            (
                "old.user",
                None,
                MatchClass::DisabledOrFormer,
                Some(MatchStrength::Exact),
            ),
            (
                "backup@corp.example",
                None,
                MatchClass::DisabledOrFormer,
                Some(MatchStrength::Exact),
            ),
            (
                "\u{0458}d\u{043E}\u{0435}",
                None,
                MatchClass::RealAccount,
                Some(MatchStrength::Confusable),
            ),
            (
                "jane.smith",
                None,
                MatchClass::Plausible,
                Some(MatchStrength::Pattern),
            ),
            (
                "jane.smith@example.com",
                None,
                MatchClass::Plausible,
                Some(MatchStrength::Pattern),
            ),
            ("jane.smith@other.example", None, MatchClass::NoMatch, None),
            ("administrator", None, MatchClass::NoMatch, None),
            ("", None, MatchClass::NoMatch, None),
        ];
        for (u, d, class, strength) in cases {
            let got = c(u, *d);
            assert_eq!(got.class, *class, "class of {u:?}");
            assert_eq!(got.strength, *strength, "strength of {u:?}");
            assert_eq!(got.snapshot_version, 1);
        }
        let disabled = c("svc_backup", None);
        assert!(disabled.flags.service && disabled.flags.disabled);
        assert_eq!(disabled.account_ids, vec!["u5".to_owned()]);
    }

    #[test]
    fn snapshots_swap_and_are_versioned() {
        let m = DirectoryMatcher::new(DirectoryLimits::default());
        assert_eq!(m.classify_raw(b"jdoe", None).class, MatchClass::NoMatch);
        assert_eq!(m.install(&snapshot(3)), Ok(None));
        assert_eq!(
            m.install(&snapshot(3)),
            Err(DirectoryError::StaleVersion {
                offered: 3,
                installed: 3
            })
        );
        let mut next = snapshot(4);
        next.accounts.retain(|a| a.id != "u1");
        assert_eq!(m.install(&next), Ok(Some(3)));
        let got = m.classify_raw(b"jdoe", None);
        assert_eq!(got.class, MatchClass::NoMatch);
        assert_eq!(got.snapshot_version, 4);
    }

    #[test]
    fn bad_pattern_is_rejected() {
        let m = DirectoryMatcher::new(DirectoryLimits::default());
        let mut s = snapshot(1);
        s.organisation.naming_patterns = vec!["(".into()];
        assert!(matches!(
            m.install(&s),
            Err(DirectoryError::BadPattern { index: 0, .. })
        ));
        assert_eq!(m.version(), None);
    }
}
