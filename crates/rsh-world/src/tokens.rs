//! Honeytokens: minting values for the slots that generation planted, and tracing a value
//! back to where it was planted.
//!
//! Generation writes a marker ([`crate::generate::token_marker`], `{{token:slot-00001}}`) in
//! free text, or a slot identifier in structured fields (device passwords, pre-shared keys,
//! SNMP communities). [`fill_tokens`] asks a [`TokenMinter`] for a value per unfilled slot,
//! records the placement in the world's ledger and replaces the markers. The crate defines
//! the trait and a deterministic test minter; the platform's honeytoken service implements
//! the trait for real.

use std::collections::BTreeMap;

use rsh_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::generate::token_marker;
use crate::model::{
    EntryKind, SlotContext, SlotId, SlotLocation, TokenKind, TokenPlacement, TokenSlot, World,
    for_each_text_mut,
};

/// Longest token value accepted from a minter.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// A value minted for a slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedToken {
    /// The minter's reference for the token (what its alerting knows it by).
    pub token_ref: String,
    /// The value written into the world.
    pub value: String,
}

/// Mints honeytoken values. Implementations must be deterministic for a given slot if the
/// world is to stay reproducible.
pub trait TokenMinter {
    /// Name recorded in each placement.
    fn name(&self) -> &str;
    /// Mints a value for `slot` (its kind and context say what is needed).
    fn mint(&mut self, slot: &TokenSlot) -> Result<MintedToken, WorldError>;
}

/// A deterministic minter for tests and offline builds: values derive from a key and the slot
/// identifier with SHA-256. Values are recognisably synthetic and use reserved example
/// domains; production uses the honeytoken service's minter.
#[derive(Clone, Debug)]
pub struct DeterministicMinter {
    key: Vec<u8>,
}

impl DeterministicMinter {
    /// A minter keyed by `key`.
    pub fn new(key: &[u8]) -> Self {
        Self { key: key.to_vec() }
    }

    fn digest(&self, slot: &SlotId, label: &str) -> [u8; 32] {
        let mut data = Vec::with_capacity(self.key.len() + 64);
        data.extend_from_slice(b"rsh-world/token/v1\0");
        data.extend_from_slice(&self.key);
        data.push(0);
        data.extend_from_slice(slot.as_str().as_bytes());
        data.push(0);
        data.extend_from_slice(label.as_bytes());
        Sha256Digest::of(&data).0
    }

    fn chars(&self, slot: &SlotId, alphabet: &[u8], n: usize) -> String {
        let mut out = String::with_capacity(n);
        let mut round = 0u32;
        while out.len() < n {
            let d = self.digest(slot, &format!("chars{round}"));
            for b in d {
                if out.len() >= n {
                    break;
                }
                // 256 is not a multiple of every alphabet size: reject the biased tail.
                let len = alphabet.len().max(1);
                let limit = 256 - 256 % len;
                if usize::from(b) < limit
                    && let Some(&c) = alphabet.get(usize::from(b) % len)
                {
                    out.push(char::from(c));
                }
            }
            round = round.saturating_add(1);
        }
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl TokenMinter for DeterministicMinter {
    fn name(&self) -> &str {
        "deterministic-test"
    }

    fn mint(&mut self, slot: &TokenSlot) -> Result<MintedToken, WorldError> {
        const PASSWORD: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=";
        const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz23456789";
        let id = &slot.id;
        let token_ref = format!("tok-{}", &hex(&self.digest(id, "ref"))[..16]);
        let value = match slot.kind {
            TokenKind::Password => self.chars(id, PASSWORD, 14),
            // The value is one field of a shadow line, so it has no colon.
            TokenKind::PasswordHash => format!("$synthetic-hash${}", hex(&self.digest(id, "hash"))),
            TokenKind::PreSharedKey => self.chars(id, PASSWORD, 24),
            TokenKind::SnmpCommunity => self.chars(id, LOWER, 12),
            TokenKind::SshPrivateKey => {
                format!("synthetic-ssh-key:{}", hex(&self.digest(id, "ssh")))
            }
            TokenKind::ApiKey => format!("tk_{}", &hex(&self.digest(id, "api"))[..32]),
            TokenKind::Url => format!("https://t.example/{}", &hex(&self.digest(id, "url"))[..20]),
            TokenKind::CanaryEmail => {
                format!("{}@canary.example", self.chars(id, LOWER, 10))
            }
        };
        Ok(MintedToken { token_ref, value })
    }
}

/// Fills every slot that has no placement yet: mints a value, records the placement and
/// replaces the slot's markers in free text. Returns the number of slots filled. File sizes
/// follow the new texts.
pub fn fill_tokens(world: &mut World, minter: &mut dyn TokenMinter) -> Result<usize, WorldError> {
    let filled: std::collections::BTreeSet<&SlotId> =
        world.tokens.placements.iter().map(|p| &p.slot).collect();
    let pending: Vec<TokenSlot> = world
        .tokens
        .slots
        .iter()
        .filter(|s| !filled.contains(&s.id))
        .cloned()
        .collect();
    let mut markers: BTreeMap<String, String> = BTreeMap::new();
    let mut placements = Vec::new();
    for slot in &pending {
        let minted = minter.mint(slot)?;
        if minted.value.is_empty()
            || minted.value.len() > MAX_TOKEN_BYTES
            || minted.value.contains("{{token:")
        {
            return Err(WorldError::Mint(format!("unusable value for {}", slot.id)));
        }
        if minted.token_ref.is_empty() || minted.token_ref.len() > 256 {
            return Err(WorldError::Mint(format!(
                "unusable reference for {}",
                slot.id
            )));
        }
        markers.insert(token_marker(&slot.id), minted.value.clone());
        placements.push(TokenPlacement {
            slot: slot.id.clone(),
            token_ref: minted.token_ref,
            kind: slot.kind,
            value: minted.value,
            minter: minter.name().to_owned(),
        });
    }
    let count = placements.len();
    world.tokens.placements.extend(placements);
    if !markers.is_empty() {
        replace_markers(world, &markers);
    }
    Ok(count)
}

/// Replaces markers in every free-text field.
fn replace_markers(world: &mut World, markers: &BTreeMap<String, String>) {
    for_each_text_mut(world, |_, _, _, text| {
        if !text.contains("{{token:") {
            return;
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        while let Some(start) = rest.find("{{token:") {
            out.push_str(&rest[..start]);
            let tail = &rest[start..];
            match tail.find("}}") {
                Some(end) => {
                    let marker = &tail[..end + 2];
                    match markers.get(marker) {
                        Some(v) => out.push_str(v),
                        None => out.push_str(marker),
                    }
                    rest = &tail[end + 2..];
                }
                None => {
                    out.push_str(tail);
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        *text = out;
    });
    for t in &mut world.content.file_trees {
        for e in t.entries.iter_mut().filter(|e| e.kind == EntryKind::File) {
            if let Some(text) = &e.text {
                e.size = u64::try_from(text.len()).unwrap_or(u64::MAX);
            }
        }
    }
}

/// Where a token was planted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenTrace {
    /// Slot.
    pub slot: SlotId,
    /// Kind.
    pub kind: TokenKind,
    /// Minter reference.
    pub token_ref: String,
    /// Where the slot was planted.
    pub location: SlotLocation,
    /// What the slot stands for.
    pub context: SlotContext,
}

/// Finds the placements whose value or minter reference equals `needle` (a credential seen on
/// a decoy, or an alert's token reference) and says where each was planted.
pub fn trace_token(world: &World, needle: &str) -> Vec<TokenTrace> {
    world
        .tokens
        .placements
        .iter()
        .filter(|p| p.value == needle || p.token_ref == needle)
        .filter_map(|p| {
            world
                .tokens
                .slots
                .iter()
                .find(|s| s.id == p.slot)
                .map(|s| TokenTrace {
                    slot: s.id.clone(),
                    kind: s.kind,
                    token_ref: p.token_ref.clone(),
                    location: s.location.clone(),
                    context: s.context.clone(),
                })
        })
        .collect()
}

/// The value placed in a slot, if filled.
pub fn slot_value<'w>(world: &'w World, slot: &SlotId) -> Option<&'w str> {
    world
        .tokens
        .placements
        .iter()
        .find(|p| &p.slot == slot)
        .map(|p| p.value.as_str())
}
