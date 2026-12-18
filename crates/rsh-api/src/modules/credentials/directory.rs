//! Directory matches: attempted user names compared with the organisation's directory, names
//! only (docs/05 §2.6). Hits on real, privileged or executive accounts are flagged.
//!
//! Two guarantees:
//! * **No secret is involved.** The list is built from credential attempts as the
//!   [`super::CredentialStore`] serves them (user names and keyed hashes; the sealed secret is
//!   never requested, so no clear-text password leaves the store).
//! * **Hashed comparisons.** [`MemoryDirectoryIndex`] keeps only keyed hashes (HMAC-SHA-256
//!   under a key of its own) of the directory's normalised names and compares the keyed hash
//!   of each attempted name with them. It holds no clear directory name.
//!
//! The production [`DirectoryIndex`] is `rsh_credintel::DirectoryMatcher` over the directory
//! snapshot (which adds confusable skeletons and naming patterns).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::LazyLock;

use hmac::{Hmac, KeyInit, Mac};
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::store::StoreError;

api_enum! {
    /// Class of a match (`rsh_credintel::MatchClass`).
    pub enum MatchClass {
        /// No account.
        NoMatch => "no_match",
        /// No account, but built like the organisation's names.
        Plausible => "plausible",
        /// Disabled or former account.
        DisabledOrFormer => "disabled_or_former",
        /// An active account.
        RealAccount => "real_account",
        /// An active executive account.
        RealExecutive => "real_executive",
        /// An active privileged account.
        RealPrivileged => "real_privileged",
    }
}

api_enum! {
    /// Strength of a match (`rsh_credintel::MatchStrength`).
    pub enum MatchStrength {
        /// Same account after normalisation (case, whitespace, form).
        Exact => "exact",
        /// Same local part, but under a domain that is not the organisation's.
        LocalPartOnly => "local_part_only",
        /// Only the confusable skeletons match.
        Confusable => "confusable",
        /// Matches a naming pattern only.
        Pattern => "pattern",
        /// The same person under another spelling of the account name (`jsmith` for
        /// `john.smith`), by the organisation's name-variant rules.
        FormatVariant => "format_variant",
    }
}

/// Flags of the matched accounts (`rsh_credintel::AccountFlags`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AccountFlags {
    /// Member of a privileged group.
    pub privileged: bool,
    /// Executive or otherwise high-exposure person.
    pub executive: bool,
    /// Service or application account.
    pub service: bool,
    /// Disabled account.
    pub disabled: bool,
    /// Former employee.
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

/// An attempted name (never a secret).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttemptedName {
    /// User name as attempted.
    pub username: String,
    /// Domain as attempted.
    pub domain: Option<String>,
}

/// Result of classifying one attempted name (`rsh_credintel::DirectoryMatch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryMatch {
    /// Class.
    pub class: MatchClass,
    /// Strength (absent for `no_match`).
    pub strength: Option<MatchStrength>,
    /// Matched account identifiers.
    pub account_ids: Vec<String>,
    /// Union of the matched accounts' flags.
    pub flags: AccountFlags,
    /// Directory snapshot version used.
    pub snapshot_version: u64,
}

/// Compares attempted names with the directory.
pub trait DirectoryIndex: Send + Sync + 'static {
    /// Classifies each name, in order.
    fn classify<'a>(
        &'a self,
        names: &'a [AttemptedName],
    ) -> BoxFuture<'a, Result<Vec<DirectoryMatch>, StoreError>>;
}

/// One directory account, as loaded (names only; no password, no hash of one).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct DirectoryAccount {
    /// Stable account identifier.
    pub id: String,
    /// `sAMAccountName`.
    #[serde(default)]
    pub sam_account_name: Option<String>,
    /// User principal name.
    #[serde(default)]
    pub user_principal_name: Option<String>,
    /// E-mail address.
    #[serde(default)]
    pub email: Option<String>,
    /// Other names.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Flags.
    #[serde(default)]
    pub flags: AccountFlags,
}

/// Splits and normalises a name: `DOMAIN\user`, `user@domain` or `user`, trimmed, lower case.
pub fn normalise(username: &str, domain: Option<&str>) -> (String, Option<String>) {
    let u = username.trim().to_lowercase();
    let d = domain
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty());
    if let Some((dom, local)) = u.split_once('\\') {
        let dom = if dom.is_empty() {
            d
        } else {
            Some(dom.to_owned())
        };
        return (local.to_owned(), dom);
    }
    if let Some((local, dom)) = u.rsplit_once('@') {
        let dom = if dom.is_empty() {
            d
        } else {
            Some(dom.to_owned())
        };
        return (local.to_owned(), dom);
    }
    (u, d)
}

/// In-memory [`DirectoryIndex`] holding keyed hashes of names only.
pub struct MemoryDirectoryIndex {
    key: [u8; 32],
    org_domains: BTreeSet<String>,
    full: HashMap<[u8; 32], Vec<(String, AccountFlags)>>,
    local: HashMap<[u8; 32], Vec<(String, AccountFlags)>>,
    version: u64,
}

impl MemoryDirectoryIndex {
    /// An empty index (no directory configured: nothing matches).
    pub fn empty(env: &dyn Env) -> Self {
        Self::new(env, &[], &[], 0)
    }

    /// An index of `accounts`. `org_domains` lists the organisation's NetBIOS domains, user
    /// principal name suffixes and e-mail domains. The clear names are hashed and dropped.
    pub fn new(
        env: &dyn Env,
        accounts: &[DirectoryAccount],
        org_domains: &[&str],
        version: u64,
    ) -> Self {
        let mut idx = Self {
            key: rsh_base::random_array(env),
            org_domains: org_domains
                .iter()
                .map(|d| d.trim().to_lowercase())
                .collect(),
            full: HashMap::new(),
            local: HashMap::new(),
            version,
        };
        for a in accounts {
            let names = a
                .sam_account_name
                .iter()
                .chain(a.user_principal_name.iter())
                .chain(a.email.iter())
                .chain(a.aliases.iter());
            let mut fulls = BTreeSet::new();
            let mut locals = BTreeSet::new();
            for n in names {
                let (local, dom) = normalise(n, None);
                if local.is_empty() {
                    continue;
                }
                if let Some(d) = dom {
                    fulls.insert(idx.hash("full", &format!("{local}@{d}")));
                }
                locals.insert(idx.hash("local", &local));
            }
            for h in fulls {
                idx.full.entry(h).or_default().push((a.id.clone(), a.flags));
            }
            for h in locals {
                idx.local
                    .entry(h)
                    .or_default()
                    .push((a.id.clone(), a.flags));
            }
        }
        idx
    }

    fn hash(&self, domain: &str, name: &str) -> [u8; 32] {
        let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key) else {
            return [0; 32];
        };
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(name.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// Number of hashed name forms held.
    pub fn len(&self) -> usize {
        self.full.len().saturating_add(self.local.len())
    }

    /// True when no name is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn classify_one(&self, n: &AttemptedName) -> DirectoryMatch {
        let (local, dom) = normalise(&n.username, n.domain.as_deref());
        let none = DirectoryMatch {
            class: MatchClass::NoMatch,
            strength: None,
            account_ids: Vec::new(),
            flags: AccountFlags::default(),
            snapshot_version: self.version,
        };
        if local.is_empty() {
            return none;
        }
        let hit = dom
            .as_ref()
            .and_then(|d| self.full.get(&self.hash("full", &format!("{local}@{d}"))))
            .map(|h| (h, MatchStrength::Exact))
            .or_else(|| {
                self.local.get(&self.hash("local", &local)).map(|h| {
                    let own = dom.as_ref().is_none_or(|d| self.org_domains.contains(d));
                    let s = if own {
                        MatchStrength::Exact
                    } else {
                        MatchStrength::LocalPartOnly
                    };
                    (h, s)
                })
            });
        let Some((accounts, strength)) = hit else {
            return none;
        };
        let flags = accounts
            .iter()
            .fold(AccountFlags::default(), |f, a| f.union(a.1));
        let mut ids: Vec<String> = accounts.iter().map(|a| a.0.clone()).collect();
        ids.sort();
        ids.dedup();
        ids.truncate(16);
        let class = if flags.disabled || flags.former {
            MatchClass::DisabledOrFormer
        } else if flags.privileged {
            MatchClass::RealPrivileged
        } else if flags.executive {
            MatchClass::RealExecutive
        } else {
            MatchClass::RealAccount
        };
        DirectoryMatch {
            class,
            strength: Some(strength),
            account_ids: ids,
            flags,
            snapshot_version: self.version,
        }
    }
}

impl DirectoryIndex for MemoryDirectoryIndex {
    fn classify<'a>(
        &'a self,
        names: &'a [AttemptedName],
    ) -> BoxFuture<'a, Result<Vec<DirectoryMatch>, StoreError>> {
        Box::pin(async move { Ok(names.iter().map(|n| self.classify_one(n)).collect()) })
    }
}

/// An attempted name that matched the directory, with the attempts behind it.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct DirectoryMatchRow {
    /// Row identifier (SHA-256 prefix of the normalised name).
    pub id: String,
    /// User name (normalised local part).
    pub username: String,
    /// Domain attempted, normalised.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Class.
    pub class: MatchClass,
    /// Strength.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strength: Option<MatchStrength>,
    /// Matched directory account identifiers.
    pub account_ids: Vec<String>,
    /// Flags of the matched accounts.
    pub flags: AccountFlags,
    /// Attempts with this name.
    pub attempts: u64,
    /// Attempts the decoy accepted.
    pub accepted: u64,
    /// First attempt.
    pub first_seen: Timestamp,
    /// Last attempt.
    pub last_seen: Timestamp,
    /// Sources (at most 16).
    pub source_ips: Vec<IpAddr>,
    /// Decoys (at most 16).
    pub decoys: Vec<String>,
    /// Engine protocols (at most 16).
    pub services: Vec<String>,
    /// Directory snapshot version.
    pub snapshot_version: u64,
}

/// Filterable fields of directory matches.
pub fn directory_match_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Row identifier.")
            .keyword("username", "/username", "User name.")
            .sortable()
            .keyword("domain", "/domain", "Domain attempted.")
            .enumeration("class", "/class", "Class.", crate::enum_values!(MatchClass))
            .sortable()
            .enumeration(
                "strength",
                "/strength",
                "Strength.",
                crate::enum_values!(MatchStrength),
            )
            .keyword("account", "/account_ids", "Matched account.")
            .boolean("privileged", "/flags/privileged", "Privileged account.")
            .boolean("executive", "/flags/executive", "Executive account.")
            .boolean("service_account", "/flags/service", "Service account.")
            .boolean("disabled", "/flags/disabled", "Disabled account.")
            .boolean("former", "/flags/former", "Former employee.")
            .number("attempts", "/attempts", "Attempts.")
            .sortable()
            .number("accepted", "/accepted", "Attempts accepted by the decoy.")
            .sortable()
            .date("first_seen", "/first_seen", "First attempt.")
            .sortable()
            .date("last_seen", "/last_seen", "Last attempt.")
            .sortable()
            .time()
            .ip("source.ip", "/source_ips", "Source.")
            .keyword("decoy", "/decoys", "Decoy.")
            .keyword("service", "/services", "Engine protocol.")
            .free_text("/username")
            .build()
    });
    &SET
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(u: &str, d: Option<&str>) -> AttemptedName {
        AttemptedName {
            username: u.into(),
            domain: d.map(str::to_owned),
        }
    }

    #[test]
    fn normalise_splits_the_usual_forms() {
        assert_eq!(
            normalise(" CORP\\Alice ", None),
            ("alice".into(), Some("corp".into()))
        );
        assert_eq!(
            normalise("Bob@Example.TEST", None),
            ("bob".into(), Some("example.test".into()))
        );
        assert_eq!(
            normalise("carol", Some("CORP")),
            ("carol".into(), Some("corp".into()))
        );
        assert_eq!(
            normalise("\\dave", Some("corp")),
            ("dave".into(), Some("corp".into()))
        );
        assert_eq!(normalise("erin", Some("  ")), ("erin".into(), None));
    }

    #[tokio::test]
    async fn index_holds_hashes_only_and_classifies() {
        let env = rsh_base::TestEnv::default();
        let accounts = vec![
            DirectoryAccount {
                id: "acc-1".into(),
                sam_account_name: Some("CORP\\alice".into()),
                user_principal_name: Some("alice@corp.example.test".into()),
                ..DirectoryAccount::default()
            },
            DirectoryAccount {
                id: "acc-2".into(),
                sam_account_name: Some("adm-bob".into()),
                flags: AccountFlags {
                    privileged: true,
                    ..AccountFlags::default()
                },
                ..DirectoryAccount::default()
            },
            DirectoryAccount {
                id: "acc-3".into(),
                email: Some("carol@corp.example.test".into()),
                flags: AccountFlags {
                    former: true,
                    executive: true,
                    ..AccountFlags::default()
                },
                ..DirectoryAccount::default()
            },
        ];
        let idx = MemoryDirectoryIndex::new(&env, &accounts, &["corp", "corp.example.test"], 7);
        // Only keyed hashes and account identifiers are kept.
        let held: Vec<&String> = idx
            .full
            .values()
            .chain(idx.local.values())
            .flatten()
            .map(|(id, _)| id)
            .collect();
        assert!(held.iter().all(|id| id.starts_with("acc-")));
        assert!(!idx.is_empty());

        let got = idx
            .classify(&[
                name("ALICE", Some("corp")),
                name("alice@elsewhere.test", None),
                name("corp\\adm-bob", None),
                name("carol", None),
                name("mallory", Some("corp")),
                name("", None),
            ])
            .await
            .unwrap();
        assert_eq!(
            (got[0].class, got[0].strength),
            (MatchClass::RealAccount, Some(MatchStrength::Exact))
        );
        assert_eq!(got[0].account_ids, vec!["acc-1".to_owned()]);
        assert_eq!(got[1].strength, Some(MatchStrength::LocalPartOnly));
        assert_eq!(got[2].class, MatchClass::RealPrivileged);
        assert_eq!(got[3].class, MatchClass::DisabledOrFormer);
        assert_eq!(got[4].class, MatchClass::NoMatch);
        assert_eq!(got[5].class, MatchClass::NoMatch);
        assert!(got.iter().all(|m| m.snapshot_version == 7));
    }
}
