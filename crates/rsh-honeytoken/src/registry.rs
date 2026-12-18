//! Registry records and the exact-match active set.
//!
//! Tokens are verifiable offline, so the platform does not need to remember them. A record is
//! for the cases where a lookup is still wanted: unsalted hashes (no room for an envelope),
//! detection without the key (sensors, SIEM side), audit of what was planted where.

use aho_corasick::{AhoCorasick, MatchKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::envelope::Tier;
use crate::error::{HoneytokenError, Result};
use crate::keys::KeyId;
use crate::types::{DiscriminatorCode, ExactValue, KindClass, PlacementId, Token};

/// Shortest value the active set accepts (shorter strings match too much by accident).
pub const MIN_ACTIVE_VALUE_LEN: usize = 6;

/// Per-carrier attribution in a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPart {
    /// Role.
    pub role: String,
    /// Tier.
    pub tier: Tier,
    /// Discriminator code, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<DiscriminatorCode>,
}

/// What the control plane may keep about a minted token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRecord {
    /// Stable id: first 16 bytes of SHA-256(kind ‖ 0 ‖ value), hex.
    pub token_id: String,
    /// Kind id.
    pub kind: String,
    /// Family.
    pub class: KindClass,
    /// Placement.
    pub placement: PlacementId,
    /// Key.
    pub key_id: KeyId,
    /// Issue week.
    pub issued_week: u32,
    /// Mint time.
    pub minted_at: u64,
    /// Expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Carriers.
    pub parts: Vec<RecordPart>,
    /// Strings to match exactly; empty when withheld ([`RegistryRecord::without_values`]).
    #[serde(default)]
    pub exact_values: Vec<ExactValue>,
}

/// Stable token id of a value.
pub fn token_id(kind: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update([0u8]);
    h.update(value.as_bytes());
    hex::encode(h.finalize().get(..16).unwrap_or_default())
}

impl Token {
    /// The registry record of this token (including exact values).
    pub fn record(&self) -> RegistryRecord {
        RegistryRecord {
            token_id: token_id(&self.kind, &self.value),
            kind: self.kind.clone(),
            class: self.class,
            placement: self.placement,
            key_id: self.key_id,
            issued_week: self.issued_week,
            minted_at: self.minted_at,
            expires_at: self.expires_at,
            parts: self
                .parts
                .iter()
                .map(|p| RecordPart {
                    role: p.role.clone(),
                    tier: p.tier,
                    discriminator: p.discriminator,
                })
                .collect(),
            exact_values: self.exact_values.clone(),
        }
    }
}

impl RegistryRecord {
    /// The record without secret values (attribution metadata only).
    pub fn without_values(mut self) -> Self {
        self.exact_values.clear();
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveEntry {
    pub(crate) record: usize,
    pub(crate) role: Option<String>,
    pub(crate) len: usize,
    first_alnum: bool,
    last_alnum: bool,
}

/// An exact match of the active set in a byte layer.
#[derive(Clone, Debug)]
pub(crate) struct ActiveMatch {
    pub(crate) entry: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// Aho-Corasick automata over the exact values of a set of records: the fast path for a
/// known active set, and the only path for values without an envelope.
#[derive(Clone, Debug)]
pub struct ActiveSet {
    records: Vec<RegistryRecord>,
    sensitive: Option<(AhoCorasick, Vec<ActiveEntry>)>,
    insensitive: Option<(AhoCorasick, Vec<ActiveEntry>)>,
}

impl ActiveSet {
    /// Builds the automata. Values shorter than [`MIN_ACTIVE_VALUE_LEN`] are skipped.
    pub fn new(records: Vec<RegistryRecord>) -> Result<Self> {
        let mut cs = (Vec::new(), Vec::new());
        let mut ci = (Vec::new(), Vec::new());
        for (ri, r) in records.iter().enumerate() {
            for v in &r.exact_values {
                let b = v.value.as_bytes();
                if b.len() < MIN_ACTIVE_VALUE_LEN {
                    continue;
                }
                let entry = ActiveEntry {
                    record: ri,
                    role: v.role.clone(),
                    len: b.len(),
                    first_alnum: b.first().is_some_and(u8::is_ascii_alphanumeric),
                    last_alnum: b.last().is_some_and(u8::is_ascii_alphanumeric),
                };
                let target = if v.case_insensitive { &mut ci } else { &mut cs };
                target.0.push(b.to_vec());
                target.1.push(entry);
            }
        }
        let build = |(pats, entries): (Vec<Vec<u8>>, Vec<ActiveEntry>),
                     insensitive: bool|
         -> Result<Option<(AhoCorasick, Vec<ActiveEntry>)>> {
            if pats.is_empty() {
                return Ok(None);
            }
            let ac = AhoCorasick::builder()
                .ascii_case_insensitive(insensitive)
                .match_kind(MatchKind::Standard)
                .build(&pats)
                .map_err(|e| HoneytokenError::Internal(format!("aho-corasick: {e}")))?;
            Ok(Some((ac, entries)))
        };
        Ok(Self {
            sensitive: build(cs, false)?,
            insensitive: build(ci, true)?,
            records,
        })
    }

    /// The records.
    pub fn records(&self) -> &[RegistryRecord] {
        &self.records
    }

    /// Number of exact patterns.
    pub fn pattern_count(&self) -> usize {
        self.sensitive.as_ref().map_or(0, |s| s.1.len())
            + self.insensitive.as_ref().map_or(0, |s| s.1.len())
    }

    pub(crate) fn entry(&self, insensitive: bool, i: usize) -> Option<&ActiveEntry> {
        let set = if insensitive {
            &self.insensitive
        } else {
            &self.sensitive
        };
        set.as_ref()?.1.get(i)
    }

    pub(crate) fn record(&self, i: usize) -> Option<&RegistryRecord> {
        self.records.get(i)
    }

    /// Matches in `bytes` with alphanumeric word boundaries; `(insensitive, match)` pairs.
    pub(crate) fn find(&self, bytes: &[u8], limit: usize) -> Vec<(bool, ActiveMatch)> {
        let mut out = Vec::new();
        for (insensitive, set) in [(false, &self.sensitive), (true, &self.insensitive)] {
            let Some((ac, entries)) = set else { continue };
            for m in ac.find_overlapping_iter(bytes) {
                if out.len() >= limit {
                    return out;
                }
                let idx = m.pattern().as_usize();
                let Some(e) = entries.get(idx) else { continue };
                let (s, end) = (m.start(), m.end());
                if end.saturating_sub(s) != e.len {
                    continue;
                }
                let before = s.checked_sub(1).and_then(|i| bytes.get(i)).copied();
                let after = bytes.get(end).copied();
                if e.first_alnum && before.is_some_and(|b| b.is_ascii_alphanumeric()) {
                    continue;
                }
                if e.last_alnum && after.is_some_and(|b| b.is_ascii_alphanumeric()) {
                    continue;
                }
                out.push((
                    insensitive,
                    ActiveMatch {
                        entry: idx,
                        start: s,
                        end,
                    },
                ));
            }
        }
        out
    }
}
