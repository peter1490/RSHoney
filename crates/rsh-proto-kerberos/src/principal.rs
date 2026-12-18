//! The principal directory behind the façade.
//!
//! The façade can say that a principal exists and can refuse it, but it can encrypt
//! something for a principal only when the operator planted key material for it: a
//! [`PlantedKeys`] value, which can only be derived from a planted password with the
//! standard string-to-key functions. There is no way to load raw key bytes (for example a
//! hash taken from a real domain) into the directory.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, Etype, Key};

/// What a principal is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A user account.
    User,
    /// A service account (with service principal names).
    Service,
    /// A computer account.
    Machine,
    /// The ticket-granting service of the realm. Its keys are generated per decoy and are
    /// never taken from the directory.
    TicketGranting,
}

/// Account state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalState {
    /// Usable.
    Active,
    /// Disabled.
    Disabled,
    /// Locked out.
    Locked,
    /// Account expired.
    Expired,
    /// Password expired.
    PasswordExpired,
}

/// Why key material was planted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaitRole {
    /// A honey account: its planted password lets an attacker authenticate (and every use is
    /// a honeytoken trip).
    HoneyAccount,
    /// Roastable bait: an account without pre-authentication or a service account whose
    /// replies are meant to be attacked offline; the recoverable password is a honeytoken.
    Roastable,
}

/// A planted password. Wiped on drop, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct PlantedPassword(Zeroizing<String>);

impl std::fmt::Debug for PlantedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlantedPassword(<redacted>)")
    }
}

impl PlantedPassword {
    /// Wraps a password the operator planted.
    pub fn new(p: impl Into<String>) -> Self {
        Self(Zeroizing::new(p.into()))
    }

    fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// SHA-256 of the password, used to notice a changed password in caches.
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(self.bytes()).into()
    }
}

/// Keys derived from a planted password, one per encryption type.
#[derive(Clone)]
pub struct PlantedKeys {
    keys: BTreeMap<Etype, Key>,
}

impl std::fmt::Debug for PlantedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PlantedKeys({:?})", self.keys.keys().collect::<Vec<_>>())
    }
}

impl PlantedKeys {
    /// Derives keys for `etypes` from a planted password and the principal's salt. This is
    /// the only constructor.
    pub fn derive(
        password: &PlantedPassword,
        salt: &[u8],
        etypes: &[Etype],
        iterations: Option<u32>,
    ) -> Result<Self, CryptoError> {
        let mut keys = BTreeMap::new();
        for e in etypes {
            let params = match (e.default_iterations(), iterations) {
                (Some(_), Some(n)) => Some(n.to_be_bytes()),
                _ => None,
            };
            let k = crypto::string_to_key(
                *e,
                password.bytes(),
                salt,
                params.as_ref().map(|p| p.as_slice()),
            )?;
            keys.insert(*e, k);
        }
        Ok(Self { keys })
    }

    /// The key of type `e`.
    pub fn get(&self, e: Etype) -> Option<&Key> {
        self.keys.get(&e)
    }

    /// The types keys exist for.
    pub fn etypes(&self) -> Vec<Etype> {
        self.keys.keys().copied().collect()
    }
}

/// Where a bait principal's keys come from.
#[derive(Clone, Debug)]
pub enum KeySource {
    /// Derived from a password in the descriptor, at load time.
    Planted(Arc<PlantedKeys>),
    /// Derived on first use from the password `AuthPolicy::known_password` returns for this
    /// principal (the farm's honey-credential registry).
    AuthPolicy,
}

/// Bait material of a principal.
#[derive(Clone, Debug)]
pub struct Bait {
    /// Why it was planted.
    pub role: BaitRole,
    /// Identity of the honeytoken the planted password is.
    pub honeytoken_id: String,
    /// The keys.
    pub keys: KeySource,
}

/// One principal of the directory.
#[derive(Clone, Debug)]
pub struct Principal {
    /// Name components as stored (canonical).
    pub name: Vec<String>,
    /// name-type written when the canonical name is returned.
    pub name_type: i32,
    /// Kind.
    pub kind: PrincipalKind,
    /// State.
    pub state: PrincipalState,
    /// Whether an AS-REQ must carry pre-authentication.
    pub preauth_required: bool,
    /// Service principal names.
    pub spns: Vec<String>,
    /// Salt used for its keys and advertised in hints.
    pub salt: Vec<u8>,
    /// Whether `salt` is the realm-and-name default.
    pub default_salt: bool,
    /// Types the principal claims to have keys for.
    pub etypes: Vec<Etype>,
    /// String-to-key iterations for AES types (`None`: each type's default).
    pub iterations: Option<u32>,
    /// Key version number.
    pub kvno: u32,
    /// Planted key material, if any.
    pub bait: Option<Bait>,
    /// What its PAC says (RIDs, groups, names). Absent: tickets for it carry no PAC.
    pub pac: Option<crate::pac::PacIdentity>,
}

impl Principal {
    /// Components joined with `/`.
    pub fn display(&self) -> String {
        self.name.join("/")
    }
}

/// What a lookup is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// A client name (AS-REQ cname): names only.
    Client,
    /// A service name: SPNs, and the account name when `by_account_name`.
    Service {
        /// Also match the account name.
        by_account_name: bool,
    },
}

/// The directory the façade consults.
pub trait PrincipalStore: Send + Sync + 'static {
    /// The principal named `components` in the KDC's realm.
    fn find(
        &self,
        components: &[&[u8]],
        lookup: Lookup,
        case_insensitive: bool,
    ) -> Option<Arc<Principal>>;
    /// The ticket-granting service principal.
    fn ticket_granting(&self) -> Option<Arc<Principal>>;
}

/// Error in a directory descriptor.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid principal descriptor at `{path}`: {reason}")]
pub struct DirectoryError {
    /// Where.
    pub path: String,
    /// What.
    pub reason: String,
}

fn derr(path: impl Into<String>, reason: impl Into<String>) -> DirectoryError {
    DirectoryError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Directory descriptor (serde).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryDescriptor {
    /// The realm (used for default salts and the ticket-granting name).
    pub realm: String,
    /// The principals.
    pub principals: Vec<PrincipalDescriptor>,
}

/// One principal in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalDescriptor {
    /// Name components.
    pub name: Vec<String>,
    /// name-type.
    pub name_type: i32,
    /// Kind.
    pub kind: PrincipalKind,
    /// State.
    pub state: PrincipalState,
    /// Pre-authentication required.
    pub preauth_required: bool,
    /// Service principal names (`service/host[:port]`).
    #[serde(default)]
    pub spns: Vec<String>,
    /// Explicit salt. Absent: realm followed by the name components (RFC 4120 §4).
    #[serde(default)]
    pub salt: Option<String>,
    /// Types it has keys for.
    pub etypes: Vec<Etype>,
    /// AES string-to-key iterations. Absent: each type's default.
    #[serde(default)]
    pub iterations: Option<u32>,
    /// Key version number.
    pub kvno: u32,
    /// Planted bait. Absent: the principal has no key at all.
    #[serde(default)]
    pub bait: Option<BaitDescriptor>,
    /// PAC identity (RIDs, groups, names), used when the persona builds PACs.
    #[serde(default)]
    pub pac: Option<crate::pac::PacIdentity>,
}

/// Planted bait in a descriptor.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaitDescriptor {
    /// Why.
    pub role: BaitRole,
    /// Honeytoken identity.
    pub honeytoken_id: String,
    /// The planted password.
    #[serde(default)]
    pub password: Option<String>,
    /// Take the password from `AuthPolicy::known_password` instead.
    #[serde(default)]
    pub password_from_auth_policy: bool,
}

impl std::fmt::Debug for BaitDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaitDescriptor")
            .field("role", &self.role)
            .field("honeytoken_id", &self.honeytoken_id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_from_auth_policy", &self.password_from_auth_policy)
            .finish()
    }
}

/// The RFC 4120 default salt: realm followed by the name components.
pub fn default_salt(realm: &[u8], components: &[&[u8]]) -> Vec<u8> {
    let mut s = realm.to_vec();
    for c in components {
        s.extend_from_slice(c);
    }
    s
}

fn fold(components: &[&[u8]], ci: bool) -> Vec<u8> {
    let mut k = Vec::new();
    for (i, c) in components.iter().enumerate() {
        if i > 0 {
            k.push(0);
        }
        if ci {
            k.extend(c.iter().map(u8::to_ascii_lowercase));
        } else {
            k.extend_from_slice(c);
        }
    }
    k
}

/// An in-memory directory loaded from a [`DirectoryDescriptor`].
#[derive(Debug)]
pub struct MemoryPrincipalStore {
    by_name: HashMap<Vec<u8>, Arc<Principal>>,
    by_name_ci: HashMap<Vec<u8>, Arc<Principal>>,
    by_spn: HashMap<Vec<u8>, Arc<Principal>>,
    by_spn_ci: HashMap<Vec<u8>, Arc<Principal>>,
    tgs: Option<Arc<Principal>>,
}

impl MemoryPrincipalStore {
    /// Parses YAML and loads.
    pub fn from_yaml(text: &str) -> Result<Self, DirectoryError> {
        let d: DirectoryDescriptor =
            serde_yaml_ng::from_str(text).map_err(|e| derr("", e.to_string()))?;
        Self::from_descriptor(&d)
    }

    /// Validates the descriptor and derives every planted key (once).
    pub fn from_descriptor(d: &DirectoryDescriptor) -> Result<Self, DirectoryError> {
        if d.realm.is_empty() {
            return Err(derr("realm", "required"));
        }
        let mut s = Self {
            by_name: HashMap::new(),
            by_name_ci: HashMap::new(),
            by_spn: HashMap::new(),
            by_spn_ci: HashMap::new(),
            tgs: None,
        };
        for (i, p) in d.principals.iter().enumerate() {
            let path = format!("principals[{i}]");
            if p.name.is_empty() || p.name.iter().any(|c| c.is_empty() || c.len() > 255) {
                return Err(derr(format!("{path}.name"), "1..n non-empty components"));
            }
            if p.etypes.is_empty() {
                return Err(derr(format!("{path}.etypes"), "at least one type"));
            }
            if let Some(n) = p.iterations
                && (n == 0 || n > crypto::MAX_ITERATIONS)
            {
                return Err(derr(format!("{path}.iterations"), "1..=10000000"));
            }
            let comps: Vec<&[u8]> = p.name.iter().map(|c| c.as_bytes()).collect();
            let (salt, default) = match &p.salt {
                Some(s) => (s.as_bytes().to_vec(), false),
                None => (default_salt(d.realm.as_bytes(), &comps), true),
            };
            let bait = match (&p.bait, p.kind) {
                (Some(_), PrincipalKind::TicketGranting) => {
                    return Err(derr(
                        format!("{path}.bait"),
                        "the ticket-granting service never takes planted keys: its keys are generated per decoy",
                    ));
                }
                (None, _) => None,
                (Some(b), _) => {
                    if b.honeytoken_id.is_empty() {
                        return Err(derr(format!("{path}.bait.honeytoken_id"), "required"));
                    }
                    let keys = match (&b.password, b.password_from_auth_policy) {
                        (Some(pw), false) => {
                            let pw = PlantedPassword::new(pw.clone());
                            let keys = PlantedKeys::derive(&pw, &salt, &p.etypes, p.iterations)
                                .map_err(|e| derr(format!("{path}.bait"), e.to_string()))?;
                            KeySource::Planted(Arc::new(keys))
                        }
                        (None, true) => KeySource::AuthPolicy,
                        _ => {
                            return Err(derr(
                                format!("{path}.bait"),
                                "exactly one of `password` and `password_from_auth_policy`",
                            ));
                        }
                    };
                    Some(Bait {
                        role: b.role,
                        honeytoken_id: b.honeytoken_id.clone(),
                        keys,
                    })
                }
            };
            let principal = Arc::new(Principal {
                name: p.name.clone(),
                name_type: p.name_type,
                kind: p.kind,
                state: p.state,
                preauth_required: p.preauth_required,
                spns: p.spns.clone(),
                salt,
                default_salt: default,
                etypes: p.etypes.clone(),
                iterations: p.iterations,
                kvno: p.kvno,
                bait,
                pac: p.pac.clone(),
            });
            if p.kind == PrincipalKind::TicketGranting {
                if s.tgs.is_some() {
                    return Err(derr(path, "more than one ticket-granting principal"));
                }
                s.tgs = Some(principal.clone());
            }
            let exact = fold(&comps, false);
            if s.by_name.insert(exact, principal.clone()).is_some() {
                return Err(derr(format!("{path}.name"), "duplicate name"));
            }
            s.by_name_ci
                .entry(fold(&comps, true))
                .or_insert_with(|| principal.clone());
            for (j, spn) in p.spns.iter().enumerate() {
                let parts: Vec<&[u8]> = spn.split('/').map(str::as_bytes).collect();
                if parts.iter().any(|c| c.is_empty()) {
                    return Err(derr(format!("{path}.spns[{j}]"), "empty component"));
                }
                if s.by_spn
                    .insert(fold(&parts, false), principal.clone())
                    .is_some()
                {
                    return Err(derr(format!("{path}.spns[{j}]"), "duplicate SPN"));
                }
                s.by_spn_ci
                    .entry(fold(&parts, true))
                    .or_insert_with(|| principal.clone());
            }
        }
        if s.tgs.is_none() {
            return Err(derr(
                "principals",
                "a ticket-granting principal is required",
            ));
        }
        Ok(s)
    }
}

impl PrincipalStore for MemoryPrincipalStore {
    fn find(&self, components: &[&[u8]], lookup: Lookup, ci: bool) -> Option<Arc<Principal>> {
        if components.is_empty() || components.len() > 16 {
            return None;
        }
        let key = fold(components, ci);
        let (names, spns) = if ci {
            (&self.by_name_ci, &self.by_spn_ci)
        } else {
            (&self.by_name, &self.by_spn)
        };
        match lookup {
            Lookup::Client => names.get(&key).cloned(),
            Lookup::Service { by_account_name } => {
                if let Some(p) = spns.get(&key) {
                    return Some(p.clone());
                }
                let p = names.get(&key)?;
                // Service names resolve to principals of service kinds by their own name, and
                // to any account by its account name when the persona says so.
                if by_account_name || !matches!(p.kind, PrincipalKind::User) {
                    Some(p.clone())
                } else {
                    None
                }
            }
        }
    }

    fn ticket_granting(&self) -> Option<Arc<Principal>> {
        self.tgs.clone()
    }
}
