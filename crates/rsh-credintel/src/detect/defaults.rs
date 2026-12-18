//! Default-credential matching against a descriptor list supplied as data.
//!
//! The crate ships no list of real product defaults (rule R1). Deployments load a list
//! curated from vendor documentation; tests use the `illustrative-*` fixture.

use std::collections::HashMap;

use parking_lot::Mutex;
use serde::{Deserialize, Deserializer};

use crate::keys::{KeyId, KeyProvider, secret_hash_with};
use crate::names;
use crate::observation::{CredentialRecord, SecretKind};
use crate::secret::SecretBytes;

/// One default credential: a user name and password a product ships with.
#[derive(Debug, Deserialize)]
pub struct DefaultCredentialDescriptor {
    /// Identifier, cited in findings.
    pub id: String,
    /// Product identifier prefix (`vendor-product`), matched against the decoy's product.
    #[serde(default)]
    pub product: Option<String>,
    /// User name (compared after normalisation).
    pub username: String,
    /// Password. Held as a [`SecretBytes`]: redacted in `Debug`, zeroised on drop.
    #[serde(deserialize_with = "de_secret")]
    pub password: SecretBytes,
    /// Where the descriptor comes from (documentation reference).
    #[serde(default)]
    pub source: Option<String>,
}

fn de_secret<'de, D: Deserializer<'de>>(d: D) -> Result<SecretBytes, D::Error> {
    String::deserialize(d).map(SecretBytes::from_string)
}

/// A descriptor list.
#[derive(Debug, Default, Deserialize)]
pub struct DefaultCredentialList {
    /// Descriptors.
    #[serde(default)]
    pub descriptors: Vec<DefaultCredentialDescriptor>,
}

/// A descriptor that matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DefaultHit {
    pub descriptor_id: String,
    pub descriptor_product: Option<String>,
    pub product_matched: bool,
}

/// Index of hashes per pepper: (secret hash, normalised user) → descriptor indexes.
type Index = HashMap<([u8; 32], String), Vec<usize>>;

/// Matches records against the descriptor list. Hashes are computed lazily per pepper.
pub(crate) struct DefaultMatcher {
    list: DefaultCredentialList,
    users: Vec<String>,
    by_pepper: Mutex<HashMap<KeyId, Index>>,
}

impl DefaultMatcher {
    pub fn new(list: DefaultCredentialList) -> Self {
        let users = list
            .descriptors
            .iter()
            .map(|d| names::normalize(d.username.as_bytes(), None).local)
            .collect();
        Self {
            list,
            users,
            by_pepper: Mutex::new(HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.list.descriptors.len()
    }

    pub fn check(&self, record: &CredentialRecord, keys: &dyn KeyProvider) -> Vec<DefaultHit> {
        if record.secret.kind != SecretKind::Plaintext || self.list.descriptors.is_empty() {
            return Vec::new();
        }
        let Some(h) = &record.secret.secret_hash else {
            return Vec::new();
        };
        let Some(user) = &record.username else {
            return Vec::new();
        };
        let local = names::normalize(
            user.as_bytes(),
            record.domain.as_ref().map(|d| d.as_bytes()),
        )
        .local;
        let mut cache = self.by_pepper.lock();
        if !cache.contains_key(&h.key_id) {
            let mut idx: Index = HashMap::new();
            for (i, d) in self.list.descriptors.iter().enumerate() {
                let Ok(dh) = secret_hash_with(keys, &h.key_id, d.password.expose()) else {
                    return Vec::new();
                };
                let u = self.users.get(i).cloned().unwrap_or_default();
                idx.entry((dh.value, u)).or_default().push(i);
            }
            // Peppers are few; the cache holds one index per pepper ever seen.
            cache.insert(h.key_id.clone(), idx);
        }
        let Some(idx) = cache.get(&h.key_id) else {
            return Vec::new();
        };
        let product = record.context.product.as_deref();
        idx.get(&(h.value, local))
            .map(|v| {
                v.iter()
                    .filter_map(|&i| self.list.descriptors.get(i))
                    .map(|d| DefaultHit {
                        descriptor_id: d.id.clone(),
                        descriptor_product: d.product.clone(),
                        product_matched: match (&d.product, product) {
                            (Some(p), Some(rp)) => rp.starts_with(p.as_str()),
                            _ => false,
                        },
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}
