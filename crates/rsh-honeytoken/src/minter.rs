//! Minting: placements, discriminators, deterministic tokens.

use std::sync::Arc;

use num_bigint::BigUint;
use rsh_base::{Env, unix_seconds};

use crate::envelope::{Layout, Payload, Tier, open, seal, week_of};
use crate::error::{HoneytokenError, Result};
use crate::keys::{DerivedKeys, KeyId, KeyState, Keyring, expand};
use crate::kind::{
    AssembleContext, CarrierDomain, DecoyKeyPair, SealedPart, TokenKind, kind_secret,
};
use crate::scanner::Scanner;
use crate::spec::KindSpec;
use crate::types::{
    Discriminator, DiscriminatorCode, ExactValue, KeyStanding, Placement, PlacementId, Token,
    TokenPart, TokenTrip,
};

/// Minter configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinterConfig {
    /// Floor on authentication bits for every carrier (default 20, the [`Tier::Micro`]
    /// minimum). Raise it to forbid weak carriers; it must be identical wherever tokens are
    /// minted and verified, since it selects layouts.
    pub min_tag_bits: u32,
}

impl Default for MinterConfig {
    fn default() -> Self {
        Self { min_tag_bits: 20 }
    }
}

/// One carrier of one registered kind, with its layout.
#[derive(Debug)]
pub(crate) struct CarrierEntry {
    pub(crate) kind: usize,
    pub(crate) carrier: usize,
    pub(crate) domain: Vec<u8>,
    pub(crate) layout: Layout,
}

/// A successfully opened envelope.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Opened {
    pub(crate) key_id: KeyId,
    pub(crate) standing: KeyStanding,
    pub(crate) payload: Payload,
}

/// Shared state of a minter and its scanners.
pub(crate) struct Engine {
    pub(crate) keyring: Keyring,
    pub(crate) kinds: Vec<Arc<dyn TokenKind>>,
    pub(crate) carriers: Vec<CarrierEntry>,
    pub(crate) by_kind: Vec<Vec<usize>>,
    pub(crate) config: MinterConfig,
}

impl Engine {
    fn build(
        keyring: Keyring,
        kinds: Vec<Arc<dyn TokenKind>>,
        config: MinterConfig,
    ) -> Result<Self> {
        let mut carriers = Vec::new();
        let mut by_kind = Vec::with_capacity(kinds.len());
        for (ki, kind) in kinds.iter().enumerate() {
            if kinds.iter().skip(ki + 1).any(|k| k.id() == kind.id()) {
                return Err(HoneytokenError::Descriptor(format!(
                    "kind `{}` registered twice",
                    kind.id()
                )));
            }
            let mut mine = Vec::new();
            for (ci, carrier) in kind.carriers().iter().enumerate() {
                let name = format!("{}/{}", kind.id(), carrier.role);
                let bits = carrier.domain.capacity_bits();
                let layout =
                    Layout::select(bits, carrier.tier, config.min_tag_bits).ok_or_else(|| {
                        HoneytokenError::InsufficientCapacity {
                            carrier: name.clone(),
                            bits,
                            min: match carrier.tier {
                                Some(t) => {
                                    t.payload_bits() + t.min_tag_bits().max(config.min_tag_bits)
                                }
                                None => Layout::min_capacity(config.min_tag_bits),
                            },
                        }
                    })?;
                let mut domain = kind.id().as_bytes().to_vec();
                domain.push(0);
                domain.extend_from_slice(carrier.role.as_bytes());
                mine.push(carriers.len());
                carriers.push(CarrierEntry {
                    kind: ki,
                    carrier: ci,
                    domain,
                    layout,
                });
            }
            by_kind.push(mine);
        }
        Ok(Self {
            keyring,
            kinds,
            carriers,
            by_kind,
            config,
        })
    }

    pub(crate) fn domain_of(&self, entry: &CarrierEntry) -> Option<&CarrierDomain> {
        self.kinds
            .get(entry.kind)
            .and_then(|k| k.carriers().get(entry.carrier))
            .map(|c| &c.domain)
    }

    /// Tries every key on a candidate value of carrier entry `ci`.
    pub(crate) fn open(&self, ci: usize, value: &BigUint, now: u64) -> Option<Opened> {
        let entry = self.carriers.get(ci)?;
        let size = self.domain_of(entry)?.size();
        if value >= size {
            return None;
        }
        self.keyring.derived().iter().find_map(|keys| {
            open(keys, &entry.domain, size, entry.layout, value).map(|payload| Opened {
                key_id: keys.id,
                standing: standing(keys, now),
                payload,
            })
        })
    }

    pub(crate) fn kind_index(&self, id: &str) -> Option<usize> {
        self.kinds.iter().position(|k| k.id() == id)
    }

    /// The other text carriers of the token a MAC `trip` came from, re-sealed with the same
    /// placement, discriminator code and issue week: `(role, rendering)`. Carriers whose
    /// payload cannot be reconstructed (discriminator field of another width, unknown issue
    /// week) are skipped.
    pub(crate) fn reseal_siblings(&self, trip: &TokenTrip) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let Some(kid) = trip.key_id else {
            return out;
        };
        let Some(keys) = self.keyring.derived_by_id(kid) else {
            return out;
        };
        let Some(ki) = self.kind_index(&trip.kind) else {
            return out;
        };
        let Some(kind) = self.kinds.get(ki) else {
            return out;
        };
        for &ci in self.by_kind.get(ki).map(Vec::as_slice).unwrap_or_default() {
            let Some(entry) = self.carriers.get(ci) else {
                continue;
            };
            let Some(carrier) = kind.carriers().get(entry.carrier) else {
                continue;
            };
            if carrier.role == trip.role {
                continue;
            }
            let CarrierDomain::Text(format) = &carrier.domain else {
                continue;
            };
            let tier = entry.layout.tier;
            if trip.placement.0 > tier.max_placement() {
                continue;
            }
            let disc = match trip.discriminator {
                None => 0,
                Some(code) if u32::from(code.bits) == tier.disc_bits() => code.value,
                Some(_) => continue,
            };
            let week = match (tier.week_bits(), trip.issued_week) {
                (0, _) => 0,
                (bits, Some(w)) => week_bucket(w, bits),
                (_, None) => continue,
            };
            let payload = Payload {
                placement: trip.placement.0,
                disc,
                week,
            };
            let Some(value) = seal(keys, &entry.domain, format.size(), entry.layout, payload)
            else {
                continue;
            };
            if let Some(text) = format.render(&value) {
                out.push((carrier.role.clone(), text));
            }
        }
        out
    }
}

fn standing(keys: &DerivedKeys, now: u64) -> KeyStanding {
    if keys.state == KeyState::Revoked {
        KeyStanding::Revoked
    } else if keys.mint_until.is_some_and(|u| now >= u) {
        KeyStanding::Expired
    } else {
        KeyStanding::Current
    }
}

pub(crate) fn disc_hash(keys: &DerivedKeys, label: &str) -> u64 {
    let b = expand(&keys.disc, &[b"disc", label.as_bytes()], 8);
    let mut arr = [0u8; 8];
    arr.copy_from_slice(b.get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(arr)
}

/// Field value for a discriminator hash on `bits` bits: 0 when absent, else `1..2^bits`.
pub(crate) fn disc_code(hash: Option<u64>, bits: u32) -> u32 {
    match hash {
        Some(h) if bits > 0 => {
            let modulus = (1u64 << bits.min(32)) - 1;
            u32::try_from(1 + h % modulus).unwrap_or(0)
        }
        _ => 0,
    }
}

fn week_bucket(week: u32, bits: u32) -> u32 {
    match bits {
        0 => 0,
        b if b >= 32 => week,
        b => week & ((1u32 << b) - 1),
    }
}

/// Mints and (through [`Scanner`]) recognises honeytokens. Cheap to clone; immutable —
/// rotate keys by building a new minter with [`Minter::with_keyring`].
#[derive(Clone)]
pub struct Minter {
    pub(crate) engine: Arc<Engine>,
}

impl std::fmt::Debug for Minter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minter")
            .field("keys", &self.engine.keyring)
            .field(
                "kinds",
                &self.engine.kinds.iter().map(|k| k.id()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Minter {
    /// Builds a minter. Fails if a kind id repeats or a carrier is too small for any tier.
    pub fn new(
        keyring: Keyring,
        kinds: Vec<Arc<dyn TokenKind>>,
        config: MinterConfig,
    ) -> Result<Self> {
        Ok(Self {
            engine: Arc::new(Engine::build(keyring, kinds, config)?),
        })
    }

    /// Builds a minter from descriptors.
    pub fn from_specs(keyring: Keyring, specs: &[KindSpec], config: MinterConfig) -> Result<Self> {
        let kinds = specs
            .iter()
            .map(KindSpec::build)
            .collect::<Result<Vec<_>>>()?;
        Self::new(keyring, kinds, config)
    }

    /// Same kinds and configuration, different keys (rotation).
    pub fn with_keyring(&self, keyring: Keyring) -> Result<Self> {
        Self::new(keyring, self.engine.kinds.clone(), self.engine.config)
    }

    /// The keyring.
    pub fn keyring(&self) -> &Keyring {
        &self.engine.keyring
    }

    /// A registered kind.
    pub fn kind(&self, id: &str) -> Option<&Arc<dyn TokenKind>> {
        self.engine.kinds.iter().find(|k| k.id() == id)
    }

    /// Ids of the registered kinds.
    pub fn kind_ids(&self) -> Vec<&str> {
        self.engine.kinds.iter().map(|k| k.id()).collect()
    }

    /// Envelope layout of carrier `role` of kind `kind`.
    pub fn layout(&self, kind: &str, role: &str) -> Option<Layout> {
        let ki = self.engine.kind_index(kind)?;
        let k = self.engine.kinds.get(ki)?;
        self.engine.by_kind.get(ki)?.iter().find_map(|&ci| {
            let e = self.engine.carriers.get(ci)?;
            (k.carriers().get(e.carrier)?.role == role).then_some(e.layout)
        })
    }

    /// Largest placement id every carrier of `kind` can encode.
    pub fn max_placement(&self, kind: &str) -> Option<u32> {
        let ki = self.engine.kind_index(kind)?;
        self.engine
            .by_kind
            .get(ki)?
            .iter()
            .filter_map(|&ci| self.engine.carriers.get(ci))
            .map(|e| e.layout.tier.max_placement())
            .min()
    }

    /// Creates a placement pinned to the current active key and issue week.
    pub fn new_placement(&self, id: PlacementId, env: &dyn Env) -> Result<Placement> {
        let now = unix_seconds(env);
        let key_id = self
            .engine
            .keyring
            .active_for_new(now)
            .ok_or(HoneytokenError::NoActiveKey)?;
        Ok(Placement {
            id,
            key_id,
            issued_week: week_of(now),
            expires_at: None,
            label: None,
        })
    }

    /// Mints the token of `kind` for `placement`. Deterministic: the same placement and
    /// discriminator always yield the same token (given the same key and kind definition);
    /// a different discriminator label yields a different token wherever a carrier has a
    /// discriminator field. `env` supplies `minted_at` and the key-window check only.
    pub fn mint(
        &self,
        kind: &str,
        placement: &Placement,
        discriminator: &Discriminator,
        env: &dyn Env,
    ) -> Result<Token> {
        let e = &self.engine;
        let ki = e
            .kind_index(kind)
            .ok_or_else(|| HoneytokenError::UnknownKind(kind.to_owned()))?;
        let k = e
            .kinds
            .get(ki)
            .ok_or_else(|| HoneytokenError::UnknownKind(kind.to_owned()))?;
        let now = unix_seconds(env);
        let keys = e
            .keyring
            .for_minting(placement.key_id, now)
            .ok_or(HoneytokenError::KeyUnavailable(placement.key_id))?;
        let hash = match discriminator {
            Discriminator::None => None,
            Discriminator::Label(l) => Some(disc_hash(keys, l)),
        };
        let mut sealed = Vec::new();
        let mut parts = Vec::new();
        let mut any_disc = false;
        for &ci in e.by_kind.get(ki).map(Vec::as_slice).unwrap_or_default() {
            let entry = e
                .carriers
                .get(ci)
                .ok_or_else(|| HoneytokenError::Internal("carrier index".into()))?;
            let carrier = k
                .carriers()
                .get(entry.carrier)
                .ok_or_else(|| HoneytokenError::Internal("carrier index".into()))?;
            let tier = entry.layout.tier;
            if placement.id.0 > tier.max_placement() {
                return Err(HoneytokenError::PlacementOutOfRange {
                    carrier: format!("{}/{}", k.id(), carrier.role),
                    id: placement.id.0,
                    bits: tier.placement_bits(),
                    tier,
                });
            }
            let disc = disc_code(hash, tier.disc_bits());
            any_disc |= disc != 0;
            let payload = Payload {
                placement: placement.id.0,
                disc,
                week: week_bucket(placement.issued_week, tier.week_bits()),
            };
            let value = seal(
                keys,
                &entry.domain,
                carrier.domain.size(),
                entry.layout,
                payload,
            )
            .ok_or_else(|| {
                HoneytokenError::Internal(format!("sealing {}/{} failed", k.id(), carrier.role))
            })?;
            let text = match &carrier.domain {
                CarrierDomain::Text(f) => Some(
                    f.render(&value)
                        .ok_or_else(|| HoneytokenError::Internal("render failed".into()))?,
                ),
                CarrierDomain::Integer(_) => None,
            };
            parts.push(TokenPart {
                role: carrier.role.clone(),
                text: text.clone(),
                tier,
                tag_bits: entry.layout.tag_bits,
                discriminator: (disc != 0).then(|| DiscriminatorCode {
                    value: disc,
                    bits: u8::try_from(tier.disc_bits()).unwrap_or(u8::MAX),
                }),
            });
            sealed.push(SealedPart {
                role: carrier.role.clone(),
                value,
                text,
            });
        }
        if hash.is_some() && !any_disc {
            return Err(HoneytokenError::DiscriminatorNotEncodable(
                k.id().to_owned(),
            ));
        }
        let ctx = AssembleContext {
            kind_id: k.id(),
            parts: &sealed,
            keys,
            placement,
            disc_hash: hash.unwrap_or(0),
        };
        let assembled = k.assemble(&ctx)?;
        let mut exact = vec![ExactValue {
            role: None,
            value: assembled.value.clone(),
            case_insensitive: k.value_case_insensitive(),
        }];
        for (part, carrier) in parts.iter().zip(k.carriers()) {
            if let (Some(t), Some(f)) = (&part.text, carrier.domain.format()) {
                exact.push(ExactValue {
                    role: Some(part.role.clone()),
                    value: t.clone(),
                    case_insensitive: f.case().is_insensitive(),
                });
            }
        }
        exact.extend(assembled.extra_exact);
        let mut deduped: Vec<ExactValue> = Vec::with_capacity(exact.len());
        for v in exact {
            if !deduped.iter().any(|d| d.value == v.value) {
                deduped.push(v);
            }
        }
        Ok(Token {
            kind: k.id().to_owned(),
            class: k.class(),
            value: assembled.value,
            parts,
            placement: placement.id,
            key_id: placement.key_id,
            issued_week: placement.issued_week,
            minted_at: now,
            expires_at: placement.expires_at,
            exact_values: deduped,
        })
    }

    /// The discriminator code `label` would have on a `bits`-bit field under key `key_id`.
    pub fn discriminator_code(
        &self,
        key_id: KeyId,
        label: &str,
        bits: u8,
    ) -> Option<DiscriminatorCode> {
        let keys = self.engine.keyring.derived_by_id(key_id)?;
        let value = disc_code(Some(disc_hash(keys, label)), u32::from(bits));
        (value != 0).then_some(DiscriminatorCode { value, bits })
    }

    /// A deterministic per-kind secret under key `key_id` — e.g. the signing key a decoy
    /// application needs to accept its JWTs: `kind_secret(kind, key, "jwt-signing", 32)`.
    pub fn kind_secret(
        &self,
        kind: &str,
        key_id: KeyId,
        label: &str,
        len: usize,
    ) -> Result<Vec<u8>> {
        let keys = self
            .engine
            .keyring
            .derived_by_id(key_id)
            .ok_or(HoneytokenError::KeyUnavailable(key_id))?;
        if self.engine.kind_index(kind).is_none() {
            return Err(HoneytokenError::UnknownKind(kind.to_owned()));
        }
        Ok(kind_secret(keys, kind, label, len.min(4096)))
    }

    /// The asymmetric key pair the decoy application needs to accept tokens of `kind` minted
    /// under `key_id` (RS*/ES* JWTs): private key (PKCS#8 PEM), public key (SPKI PEM) and JWK.
    /// Deterministic in (platform key, kind).
    pub fn decoy_key_pair(&self, kind: &str, key_id: KeyId) -> Result<DecoyKeyPair> {
        let keys = self
            .engine
            .keyring
            .derived_by_id(key_id)
            .ok_or(HoneytokenError::KeyUnavailable(key_id))?;
        let k = self
            .engine
            .kind_index(kind)
            .and_then(|i| self.engine.kinds.get(i))
            .ok_or_else(|| HoneytokenError::UnknownKind(kind.to_owned()))?;
        let secret = |label: &str, len: usize| kind_secret(keys, kind, label, len.min(4096));
        k.decoy_key_pair(&secret).unwrap_or_else(|| {
            Err(HoneytokenError::Descriptor(format!(
                "kind `{kind}` has no asymmetric decoy key"
            )))
        })
    }

    /// A scanner sharing this minter's keys and kinds. `env` supplies scan time (issue-week
    /// reconstruction, key standing).
    pub fn scanner(&self, env: Arc<dyn Env>) -> Scanner {
        Scanner::new(Some(self.engine.clone()), None, env)
    }
}

/// Reference tier selection for a format of `capacity_bits` (re-exported for callers sizing
/// formats).
pub fn tier_for(capacity_bits: u32, config: &MinterConfig) -> Option<Tier> {
    Layout::select(capacity_bits, None, config.min_tag_bits).map(|l| l.tier)
}
