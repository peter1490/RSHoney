//! Honeytoken values for the profile runtime and their `rshoney.honeytoken` events.
//!
//! A value is, in order:
//!
//! 1. configured (`honeytokens.values`);
//! 2. minted by rsh-honeytoken ([`NodeHoneytokens::with_platform_minter`]), when the node
//!    has the platform keyring and kind descriptors and the token's kind maps to a
//!    descriptor: self-describing (placement, issue week and MAC hidden in a value of the
//!    product's format), so the pipeline's scanner recognises it anywhere with the keyring
//!    alone. One placement per (decoy, profile, pack, token, descriptor), numbered from a
//!    SHA-256 of those fields reduced to what the descriptor's tier encodes (0 stays free),
//!    pinned to the key and week it was created under and kept in `node.state_dir` as the
//!    minted token's rsh-honeytoken registry record ([`REGISTRY_FILE`], a `FileRegistry`
//!    journal this node is the only writer of; the placement is read back from the latest
//!    record of its descriptor and number), so the value never changes unless its key can no
//!    longer mint (then a new placement replaces it, and its record joins the old one). A
//!    placements file of an earlier version ([`PLACEMENTS_FILE`]) is imported once and
//!    renamed `….imported`. No discriminator: every session sees the same value, as on a
//!    real system. The registry holds the planted values: protect `state_dir` like a secret;
//! 3. derived locally:
//!    `hex(SHA-256(key ‖ "rsh-farm/honeytoken/v1" ‖ decoy ‖ profile ‖ pack ‖ token ‖ kind))`,
//!    each field length-prefixed, truncated to the configured number of digits.
//!
//! Events carry a keyed hash of the value, never the value; minted values also carry their
//! descriptor, placement number and key id (`extra`), what the pipeline's placement
//! directory needs to attribute a trip.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::Env;
use rsh_core::event::{HoneytokenAction, HoneytokenDetail, HoneytokenKind};
use rsh_honeytoken::{
    Discriminator, FileRegistry, KeyEntry, Keyring, KindSpec, MemoryRegistry, Minter, MinterConfig,
    Placement, PlacementId, RegistryRecord, RegistryStore, Token,
};
use rsh_profile::{HoneytokenRequest, HoneytokenSource};
use sha2::{Digest, Sha256};

use crate::config::HoneytokensSection;
use crate::error::FarmError;

/// File name of the generated key inside `node.state_dir`.
pub const KEY_FILE: &str = "honeytoken.key";
/// File name of the minted tokens' placements inside `node.state_dir`, as earlier versions
/// kept them (imported once into [`REGISTRY_FILE`]).
pub const PLACEMENTS_FILE: &str = "honeytoken-placements.json";
/// File name of the minted tokens' registry (rsh-honeytoken `FileRegistry` journal) inside
/// `node.state_dir`.
pub const REGISTRY_FILE: &str = "honeytoken-registry.jsonl";
/// Largest keyring, kinds or placements file read, bytes.
pub const MAX_FILE_BYTES: u64 = 8 << 20;

/// How a minted value was made (for events).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintInfo {
    /// Kind descriptor id.
    pub descriptor: String,
    /// Placement number.
    pub placement: u32,
    /// Key id the placement is pinned to.
    pub key_id: u16,
}

/// The rsh-honeytoken minter and the placements this node planted.
struct Minting {
    minter: Minter,
    tokens: BTreeMap<String, String>,
    kinds: BTreeMap<String, String>,
    /// Placement of every token key seen (read back from the registry or created).
    placements: Mutex<BTreeMap<String, Placement>>,
    /// The (descriptor, number) pairs the registry holds a record of: the budget.
    known: Mutex<BTreeSet<(String, u32)>>,
    registry: Arc<dyn RegistryStore>,
    max_placements: usize,
    env: Arc<dyn Env>,
}

fn read_bounded(path: &Path, what: &str) -> Result<String, FarmError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| FarmError::io(path, e))?;
    let mut text = String::new();
    f.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| FarmError::io(path, e))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(FarmError::Config(format!(
            "{what} {}: larger than {MAX_FILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(text)
}

impl Minting {
    /// The descriptor id for a token: `tokens`, then `kinds`, then the declared kind when
    /// the minter knows it.
    fn descriptor(&self, t: &TokenRef<'_>) -> Option<String> {
        if let Some(p) = t.pack
            && let Some(d) = self.tokens.get(&format!("{p}/{}", t.token))
        {
            return Some(d.clone());
        }
        if let Some(d) = self.tokens.get(t.token) {
            return Some(d.clone());
        }
        if let Some(d) = self.kinds.get(t.kind) {
            return Some(d.clone());
        }
        self.minter.kind(t.kind).map(|_| t.kind.to_owned())
    }

    fn key(t: &TokenRef<'_>, descriptor: &str) -> String {
        let mut h = Sha256::new();
        for f in [
            t.decoy,
            t.profile,
            t.pack.unwrap_or(""),
            t.token,
            descriptor,
        ] {
            put(&mut h, f.as_bytes());
        }
        hex::encode(h.finalize())
    }

    fn number(key: &str, max: u32) -> u32 {
        let n = key
            .get(..8)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        n % max + 1
    }

    /// The placement a registry record was minted under.
    fn placement_of(r: &RegistryRecord) -> Placement {
        Placement {
            id: r.placement,
            key_id: r.key_id,
            issued_week: r.issued_week,
            expires_at: r.expires_at,
            label: Some(r.kind.clone()),
        }
    }

    /// The placement already kept for `key`: remembered, or the latest registry record of
    /// its descriptor and number.
    fn kept(&self, key: &str, descriptor: &str) -> Option<Placement> {
        if let Some(p) = self.placements.lock().get(key) {
            return Some(p.clone());
        }
        let max = self.minter.max_placement(descriptor).filter(|m| *m > 0)?;
        let id = PlacementId(Self::number(key, max));
        if !self.known.lock().contains(&(descriptor.to_owned(), id.0)) {
            return None;
        }
        let records = match self.registry.by_placement(descriptor, id) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "honeytoken registry not read");
                return None;
            }
        };
        let latest = records
            .iter()
            .max_by(|a, b| (a.minted_at, &a.token_id).cmp(&(b.minted_at, &b.token_id)))?;
        let p = Self::placement_of(latest);
        self.placements.lock().insert(key.to_owned(), p.clone());
        Some(p)
    }

    /// Records a minted token in the registry and remembers its placement for `key`.
    fn keep(&self, key: &str, descriptor: &str, placement: &Placement, token: &Token) {
        if let Err(e) = self.registry.put(token.record()) {
            tracing::warn!(error = %e, %descriptor, "honeytoken placement not kept in the registry; the value may change after a restart");
        }
        self.known
            .lock()
            .insert((descriptor.to_owned(), placement.id.0));
        self.placements
            .lock()
            .insert(key.to_owned(), placement.clone());
    }

    /// A new placement for `key`, minted and kept; `None` when the descriptor encodes none
    /// or the placement budget is spent.
    fn place(&self, key: &str, descriptor: &str) -> Option<Token> {
        let max = self.minter.max_placement(descriptor).filter(|m| *m > 0)?;
        let id = PlacementId(Self::number(key, max));
        {
            let known = self.known.lock();
            if !known.contains(&(descriptor.to_owned(), id.0)) && known.len() >= self.max_placements
            {
                tracing::warn!(
                    max = self.max_placements,
                    "honeytoken placement budget spent; the value is derived locally"
                );
                return None;
            }
        }
        let mut p = self
            .minter
            .new_placement(id, self.env.as_ref())
            .map_err(|e| tracing::warn!(error = %e, "no honeytoken placement"))
            .ok()?;
        p.label = Some(descriptor.to_owned());
        let token = self
            .minter
            .mint(descriptor, &p, &Discriminator::None, self.env.as_ref())
            .map_err(|e| tracing::warn!(error = %e, %descriptor, "honeytoken not minted"))
            .ok()?;
        self.keep(key, descriptor, &p, &token);
        Some(token)
    }

    /// The minted value of a token, if its kind maps to a descriptor.
    fn value(&self, t: &TokenRef<'_>) -> Option<(String, MintInfo)> {
        let descriptor = self.descriptor(t)?;
        let key = Self::key(t, &descriptor);
        let token = match self.kept(&key, &descriptor) {
            Some(placement) => match self.minter.mint(
                &descriptor,
                &placement,
                &Discriminator::None,
                self.env.as_ref(),
            ) {
                Ok(t) => t,
                Err(e) => {
                    // The placement's key can no longer mint (rotation): a new placement.
                    tracing::info!(error = %e, %descriptor, "honeytoken placement replaced");
                    self.place(&key, &descriptor)?
                }
            },
            None => self.place(&key, &descriptor)?,
        };
        let info = MintInfo {
            descriptor,
            placement: token.placement.0,
            key_id: token.key_id.0,
        };
        Some((token.value, info))
    }
}

/// Which token: where it is planted and what it is.
#[derive(Clone, Copy, Debug)]
pub struct TokenRef<'a> {
    /// Decoy id.
    pub decoy: &'a str,
    /// Profile bundle id.
    pub profile: &'a str,
    /// Declaring pack (`None` for profile-level tokens).
    pub pack: Option<&'a str>,
    /// Token id within the pack or profile.
    pub token: &'a str,
    /// Declared kind.
    pub kind: &'a str,
}

/// Resolves the tokens vuln packs and profiles plant.
#[derive(Clone)]
pub struct NodeHoneytokens {
    key: Option<[u8; 32]>,
    fixed: Arc<BTreeMap<String, String>>,
    digits: usize,
    minting: Option<Arc<Minting>>,
}

impl std::fmt::Debug for NodeHoneytokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHoneytokens")
            .field("derived", &self.key.is_some())
            .field("fixed", &self.fixed.len())
            .field("minted", &self.minting.is_some())
            .finish()
    }
}

/// Writes a new file readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), FarmError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| FarmError::io(path, e))?;
    f.write_all(bytes).map_err(|e| FarmError::io(path, e))
}

fn put(h: &mut Sha256, field: &[u8]) {
    h.update((field.len() as u64).to_be_bytes());
    h.update(field);
}

impl NodeHoneytokens {
    /// A source with an explicit key (`None`: fixed values only).
    pub fn new(section: &HoneytokensSection, key: Option<[u8; 32]>) -> Self {
        Self {
            key,
            fixed: Arc::new(section.values.clone()),
            digits: section.derived_hex_digits.clamp(8, 64),
            minting: None,
        }
    }

    /// Mints through rsh-honeytoken when `section` names the platform keyring and kind
    /// descriptors (both, or neither); placements are kept in `state_dir` when there is one
    /// (else in memory, for the life of the process). Errors name the file, never key
    /// material.
    pub fn with_platform_minter(
        mut self,
        section: &HoneytokensSection,
        state_dir: Option<&Path>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FarmError> {
        let (keyring, kinds) = match (&section.keyring_file, &section.kinds_file) {
            (None, None) => return Ok(self),
            (Some(k), Some(d)) => (k, d),
            _ => {
                return Err(FarmError::Config(
                    "honeytokens: keyring_file and kinds_file go together".into(),
                ));
            }
        };
        let entries: Vec<KeyEntry> =
            serde_yaml_ng::from_str(&read_bounded(keyring, "honeytoken keyring")?).map_err(
                |_| {
                    FarmError::Config(format!(
                        "honeytoken keyring {}: not a list of key entries",
                        keyring.display()
                    ))
                },
            )?;
        let specs: Vec<KindSpec> =
            serde_yaml_ng::from_str(&read_bounded(kinds, "honeytoken kinds")?).map_err(|e| {
                FarmError::Config(format!("honeytoken kinds {}: {e}", kinds.display()))
            })?;
        let ring = Keyring::new(entries).map_err(|e| {
            FarmError::Config(format!("honeytoken keyring {}: {e}", keyring.display()))
        })?;
        let minter = Minter::from_specs(
            ring,
            &specs,
            MinterConfig {
                min_tag_bits: section.min_tag_bits,
            },
        )
        .map_err(|e| FarmError::Config(format!("honeytoken kinds {}: {e}", kinds.display())))?;
        for (what, d) in section
            .kinds
            .values()
            .chain(section.tokens.values())
            .map(|d| ("descriptor", d))
        {
            if minter.kind(d).is_none() {
                return Err(FarmError::Config(format!(
                    "honeytokens: {what} {d} is not in {}",
                    kinds.display()
                )));
            }
        }
        let registry: Arc<dyn RegistryStore> = match state_dir {
            Some(d) => {
                std::fs::create_dir_all(d).map_err(|e| FarmError::io(d, e))?;
                let path = d.join(REGISTRY_FILE);
                Arc::new(FileRegistry::open(&path).map_err(|e| {
                    FarmError::Config(format!("honeytoken registry {}: {e}", path.display()))
                })?)
            }
            None => Arc::new(MemoryRegistry::new()),
        };
        let mut known = BTreeSet::new();
        for r in registry
            .records()
            .map_err(|e| FarmError::Config(format!("honeytoken registry: {e}")))?
        {
            known.insert((r.kind, r.placement.0));
        }
        let minting = Minting {
            minter,
            tokens: section.tokens.clone(),
            kinds: section.kinds.clone(),
            placements: Mutex::new(BTreeMap::new()),
            known: Mutex::new(known),
            registry,
            max_placements: section.max_placements.max(1),
            env,
        };
        if let Some(d) = state_dir {
            import_placements(&minting, &d.join(PLACEMENTS_FILE))?;
        }
        self.minting = Some(Arc::new(minting));
        Ok(self)
    }

    /// The rsh-honeytoken minter, when values are minted (a scanner over it recognises
    /// them).
    pub fn minter(&self) -> Option<&Minter> {
        self.minting.as_deref().map(|m| &m.minter)
    }

    /// How the value of `t` was minted, when it was (fixed values are not).
    pub fn mint_info(&self, t: &TokenRef<'_>) -> Option<MintInfo> {
        if self.fixed_value(t).is_some() {
            return None;
        }
        self.minting.as_ref()?.value(t).map(|(_, i)| i)
    }

    fn fixed_value(&self, t: &TokenRef<'_>) -> Option<String> {
        if let Some(p) = t.pack
            && let Some(v) = self.fixed.get(&format!("{p}/{}", t.token))
        {
            return Some(v.clone());
        }
        self.fixed.get(t.token).cloned()
    }

    /// Loads or creates the key as `section` and `state_dir` direct.
    pub fn load(
        section: &HoneytokensSection,
        state_dir: Option<&Path>,
        env: &dyn Env,
    ) -> Result<Self, FarmError> {
        let key = match (&section.key_file, state_dir) {
            (Some(path), _) => Some(crate::node::read_key(path, "honeytoken key")?),
            (None, Some(dir)) => {
                let path = dir.join(KEY_FILE);
                if path.exists() {
                    Some(crate::node::read_key(&path, "honeytoken key")?)
                } else {
                    let mut key = [0u8; 32];
                    env.fill_random(&mut key);
                    std::fs::create_dir_all(dir).map_err(|e| FarmError::io(dir, e))?;
                    write_private(&path, hex::encode(key).as_bytes())?;
                    Some(key)
                }
            }
            (None, None) => None,
        };
        Ok(Self::new(section, key))
    }

    /// The value planted for a token, if any.
    pub fn value(&self, t: &TokenRef<'_>) -> Option<String> {
        if let Some(v) = self.fixed_value(t) {
            return Some(v);
        }
        if let Some((v, _)) = self.minting.as_ref().and_then(|m| m.value(t)) {
            return Some(v);
        }
        let key = self.key.as_ref()?;
        let mut h = Sha256::new();
        h.update(key);
        put(&mut h, b"rsh-farm/honeytoken/v1");
        for f in [t.decoy, t.profile, t.pack.unwrap_or(""), t.token, t.kind] {
            put(&mut h, f.as_bytes());
        }
        let mut out = hex::encode(h.finalize());
        out.truncate(self.digits);
        Some(out)
    }

    /// Keyed hash of a value, for events.
    pub fn value_hash(&self, value: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.key.unwrap_or_default());
        put(&mut h, b"rsh-farm/honeytoken-hash/v1");
        put(&mut h, value.as_bytes());
        hex::encode(h.finalize())
    }

    /// The `rshoney.honeytoken` detail for a token emitted to a session.
    pub fn emitted(&self, t: &TokenRef<'_>, session: &str, planted_in: &str) -> HoneytokenDetail {
        let (value, minted) = match self.fixed_value(t) {
            Some(v) => (Some(v), None),
            None => match self.minting.as_ref().and_then(|m| m.value(t)) {
                Some((v, i)) => (Some(v), Some(i)),
                None => (self.value(t), None),
            },
        };
        let mut d = HoneytokenDetail {
            action: Some(HoneytokenAction::Emitted),
            kind: event_kind(t.kind),
            value_hash: value.map(|v| self.value_hash(&v)),
            planted_decoy: Some(t.decoy.to_owned()),
            planted_session: Some(session.to_owned()),
            planted_in: Some(planted_in.to_owned()),
            ..HoneytokenDetail::default()
        };
        d.extra
            .insert("token".into(), serde_json::Value::from(t.token));
        d.extra
            .insert("declared_kind".into(), serde_json::Value::from(t.kind));
        if let Some(p) = t.pack {
            d.extra.insert("pack".into(), serde_json::Value::from(p));
        }
        if let Some(m) = minted {
            d.extra.insert(
                "minted_by".into(),
                serde_json::Value::from("rsh-honeytoken"),
            );
            d.extra
                .insert("descriptor".into(), serde_json::Value::from(m.descriptor));
            d.extra
                .insert("placement".into(), serde_json::Value::from(m.placement));
            d.extra
                .insert("key_id".into(), serde_json::Value::from(m.key_id));
        }
        d
    }
}

/// Imports a placements file of an earlier version once: each placement's token is minted
/// and recorded in the registry, then the file is renamed `….imported`. A placement whose
/// key can no longer mint is dropped (a new one replaces it on first use, as before). A
/// registry that cannot be written stops the node, and the file stays for the next start.
fn import_placements(m: &Minting, path: &Path) -> Result<(), FarmError> {
    if !path.exists() {
        return Ok(());
    }
    let old: BTreeMap<String, Placement> =
        serde_json::from_str(&read_bounded(path, "honeytoken placements")?)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
    let mut imported = 0usize;
    for (key, p) in old {
        let Some(descriptor) = p.label.clone() else {
            continue;
        };
        if m.minter.kind(&descriptor).is_none() {
            tracing::warn!(%descriptor, "honeytoken placement of an unknown descriptor not imported");
            continue;
        }
        let token = match m
            .minter
            .mint(&descriptor, &p, &Discriminator::None, m.env.as_ref())
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, %descriptor, "honeytoken placement not imported (its key can no longer mint)");
                continue;
            }
        };
        m.registry.put(token.record()).map_err(|e| {
            FarmError::Config(format!(
                "honeytoken registry: importing {}: {e}",
                path.display()
            ))
        })?;
        m.known.lock().insert((descriptor, p.id.0));
        m.placements.lock().insert(key, p);
        imported = imported.saturating_add(1);
    }
    let done = path.with_extension("json.imported");
    if let Err(e) = std::fs::rename(path, &done) {
        tracing::warn!(error = %e, path = %path.display(), "imported honeytoken placements file not renamed; it is imported again at the next start");
    }
    tracing::info!(imported, from = %path.display(), "honeytoken placements imported into the registry");
    Ok(())
}

/// The event kind for a profile's declared kind, when it names one of rsh-core's.
fn event_kind(kind: &str) -> Option<HoneytokenKind> {
    serde_json::from_value(serde_json::Value::from(kind)).ok()
}

impl HoneytokenSource for NodeHoneytokens {
    fn resolve(&self, r: &HoneytokenRequest<'_>) -> Option<String> {
        self.value(&TokenRef {
            decoy: r.decoy,
            profile: r.profile,
            pack: r.pack,
            token: r.token,
            kind: r.kind,
        })
    }
}

/// Where a honeytoken handed out by a service lives (a directory account, a key-value entry), for `rshoney.honeytoken` events.
#[derive(Clone, Debug)]
pub struct TokenPlace {
    /// Decoy id.
    pub decoy: String,
    /// Profile bundle id (`name@version`).
    pub profile: String,
}

impl TokenPlace {
    /// The `emitted` (handed to a source) or `tripped` (used) event detail of `token`, with
    /// the platform's keyed hash of the token identity (never a secret value): the same token
    /// always gives the same hash, so the pipeline ties an emission to a later trip.
    pub fn detail(
        &self,
        ctx: &NodeHoneytokens,
        token: &str,
        session: &str,
        planted_in: &str,
        tripped: bool,
    ) -> HoneytokenDetail {
        let r = TokenRef {
            decoy: &self.decoy,
            profile: &self.profile,
            pack: None,
            token,
            kind: "credential",
        };
        let mut d = ctx.emitted(&r, session, &crate::shared::text::capped(planted_in));
        if tripped {
            d.action = Some(HoneytokenAction::Tripped);
            d.observed_on = Some("decoy".into());
            d.observed_system = Some(self.decoy.clone());
            d.trip_source = Some("decoy".into());
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section() -> HoneytokensSection {
        let mut s = HoneytokensSection::default();
        s.values.insert("pk/fixed".into(), "F1".into());
        s.values.insert("bare".into(), "B1".into());
        s
    }

    fn r<'a>(decoy: &'a str, pack: Option<&'a str>, token: &'a str, kind: &'a str) -> TokenRef<'a> {
        TokenRef {
            decoy,
            profile: "p",
            pack,
            token,
            kind,
        }
    }

    #[test]
    fn fixed_values_win_and_derived_values_are_stable_per_decoy() {
        let t = NodeHoneytokens::new(&section(), Some([7; 32]));
        assert_eq!(
            t.value(&r("d", Some("pk"), "fixed", "k")).as_deref(),
            Some("F1")
        );
        assert_eq!(
            t.value(&r("d", Some("other"), "bare", "k")).as_deref(),
            Some("B1")
        );
        let a = t.value(&r("d1", Some("pk"), "tok", "api_key"));
        assert_eq!(a, t.value(&r("d1", Some("pk"), "tok", "api_key")));
        assert_ne!(a, t.value(&r("d2", Some("pk"), "tok", "api_key")));
        assert_eq!(a.map(|v| v.len()), Some(32));
        let no_key = NodeHoneytokens::new(&section(), None);
        assert_eq!(no_key.value(&r("d", None, "tok", "k")), None);
    }

    #[test]
    fn events_hash_the_value() {
        let t = NodeHoneytokens::new(&section(), Some([1; 32]));
        let d = t.emitted(&r("dcy", Some("pk"), "fixed", "api_key"), "ses", "route");
        assert_eq!(d.kind, Some(HoneytokenKind::ApiKey));
        let h = d.value_hash.unwrap_or_default();
        assert_eq!(h.len(), 64);
        assert!(!h.contains("F1"));
        assert_eq!(
            t.emitted(&r("dcy", Some("pk"), "fixed", "hash"), "s", "r")
                .kind,
            None
        );
    }
}
