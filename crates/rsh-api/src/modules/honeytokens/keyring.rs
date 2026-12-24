//! [`TokenMinter`] over `rsh-honeytoken`: values that carry their own MAC, so the pipeline's
//! scanner, given the same keyring and kind descriptors (rsh-workers `stages.enrich.honeytokens`),
//! recognises them wherever they turn up and reports the placement they were minted for.
//!
//! The development minter ([`super::model::DevMinter`]) mints synthetic values no scanner can
//! verify: a token created through the API with it never trips. A deployment whose pipeline
//! scans for honeytokens configures `[honeytokens] keyring_file` and `kinds_file` (the same
//! files the workers read), and the binary installs this minter instead.
//!
//! Placement numbers are derived from the token identifier (SHA-256, reduced to what the
//! kind's tier can encode), so the minter keeps no state and a restart never reuses a number
//! for another token; two tokens can share a number only by a hash collision within the tier.

use std::path::Path;
use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use rsh_core::Sha256Digest;
use rsh_core::event::HoneytokenKind;
use rsh_honeytoken::{
    Discriminator, KeyEntry, Keyring, KindClass, KindSpec, Minter, MinterConfig, PlacementId,
};

use super::model::{
    KeyStanding, MintError, MintRequest, Minted, Recognised, TokenClass, TokenDescriptor,
    TokenMinter,
};

/// Largest keyring or kinds file read, bytes.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// The API's minter port over an `rsh-honeytoken` [`Minter`].
pub struct KeyringMinter {
    minter: Arc<Minter>,
    descriptors: Vec<TokenDescriptor>,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for KeyringMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringMinter")
            .field("descriptors", &self.descriptors)
            .finish_non_exhaustive()
    }
}

/// The API kind and class of an `rsh-honeytoken` class, `None` for classes the API cannot
/// create on their own (a user name or e-mail address is part of a credential).
fn api_kind(class: KindClass) -> Option<(HoneytokenKind, TokenClass)> {
    Some(match class {
        KindClass::Password => (HoneytokenKind::Credential, TokenClass::Password),
        KindClass::ApiKey => (HoneytokenKind::ApiKey, TokenClass::ApiKey),
        KindClass::CloudAccessKey => (HoneytokenKind::ApiKey, TokenClass::CloudAccessKey),
        KindClass::Jwt => (HoneytokenKind::ApiKey, TokenClass::Jwt),
        KindClass::SessionId => (HoneytokenKind::SessionCookie, TokenClass::SessionId),
        KindClass::CanaryUrl => (HoneytokenKind::Url, TokenClass::CanaryUrl),
        KindClass::CanaryDns => (HoneytokenKind::DnsName, TokenClass::CanaryDns),
        KindClass::ConnectionString => (HoneytokenKind::ConfigSecret, TokenClass::ConnectionString),
        KindClass::PrivateKey => (HoneytokenKind::ConfigSecret, TokenClass::PrivateKey),
        KindClass::PreSharedKey => (HoneytokenKind::ConfigSecret, TokenClass::PreSharedKey),
        KindClass::CommunityString => (HoneytokenKind::ConfigSecret, TokenClass::CommunityString),
        KindClass::PasswordHash => (HoneytokenKind::ConfigSecret, TokenClass::PasswordHash),
        KindClass::Custom => (HoneytokenKind::Document, TokenClass::Custom),
        KindClass::Username | KindClass::Email => return None,
    })
}

fn standing(s: rsh_honeytoken::KeyStanding) -> KeyStanding {
    match s {
        rsh_honeytoken::KeyStanding::Current => KeyStanding::Current,
        rsh_honeytoken::KeyStanding::Expired => KeyStanding::Expired,
        rsh_honeytoken::KeyStanding::Revoked => KeyStanding::Revoked,
    }
}

fn read(path: &Path, what: &str) -> Result<String, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let mut text = String::new();
    f.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| format!("{what} {}: {e}", path.display()))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(format!(
            "{what} {}: larger than {MAX_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(text)
}

impl KeyringMinter {
    /// A minter over `minter`, offering the kinds of `specs` (the first spec of each API kind
    /// is that kind's default descriptor).
    pub fn new(minter: Arc<Minter>, specs: &[KindSpec], env: Arc<dyn Env>) -> Result<Self, String> {
        let mut descriptors: Vec<TokenDescriptor> = Vec::new();
        for spec in specs {
            let kind = spec
                .build()
                .map_err(|e| format!("kind {}: {e}", spec.id()))?;
            let Some((api, class)) = api_kind(kind.class()) else {
                continue;
            };
            let default = !descriptors.iter().any(|d| d.kind == api);
            descriptors.push(TokenDescriptor {
                id: spec.id().to_owned(),
                kind: api,
                class,
                default,
            });
        }
        if descriptors.is_empty() {
            return Err("no kind the API can mint (user names and e-mail addresses only)".into());
        }
        Ok(Self {
            minter,
            descriptors,
            env,
        })
    }

    /// Reads the keyring (YAML list of `rsh-honeytoken` key entries, secrets in hex) and the
    /// kind descriptors (YAML list), as rsh-workers' enrich stage does. Errors name the file,
    /// never key material.
    pub fn from_files(keyring: &Path, kinds: &Path, env: Arc<dyn Env>) -> Result<Self, String> {
        let entries: Vec<KeyEntry> = serde_yaml_ng::from_str(&read(keyring, "keyring")?)
            .map_err(|_| format!("keyring {}: not a list of key entries", keyring.display()))?;
        let specs: Vec<KindSpec> = serde_yaml_ng::from_str(&read(kinds, "kinds")?)
            .map_err(|e| format!("kinds {}: {e}", kinds.display()))?;
        let ring =
            Keyring::new(entries).map_err(|e| format!("keyring {}: {e}", keyring.display()))?;
        let minter = Minter::from_specs(ring, &specs, MinterConfig::default())
            .map_err(|e| format!("kinds {}: {e}", kinds.display()))?;
        Self::new(Arc::new(minter), &specs, env)
    }

    /// The `rsh-honeytoken` minter (a scanner over it recognises what this mints).
    pub fn minter(&self) -> &Arc<Minter> {
        &self.minter
    }

    fn placement_for(&self, descriptor: &str, request: &MintRequest) -> Result<u32, MintError> {
        let max = self
            .minter
            .max_placement(descriptor)
            .ok_or(MintError::UnknownDescriptor)?;
        if max == 0 {
            return Err(MintError::Exhausted);
        }
        let hex = Sha256Digest::of(request.token_id.to_string().as_bytes()).to_hex();
        let n = hex
            .get(..8)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        // 1..=max: placement 0 stays free for "unknown".
        Ok(n % max + 1)
    }
}

impl TokenMinter for KeyringMinter {
    fn descriptors(&self) -> Vec<TokenDescriptor> {
        self.descriptors.clone()
    }

    fn recognise(&self, text: &[u8]) -> Option<Vec<Recognised>> {
        let report = self.minter.scanner(self.env.clone()).scan(text);
        Some(
            report
                .trips
                .into_iter()
                .map(|t| Recognised {
                    descriptor: t.kind,
                    minter_placement: t.placement.0,
                    key_standing: t.key_standing.map(standing),
                    transformations: t
                        .transformations
                        .iter()
                        .filter_map(|x| serde_json::to_value(x).ok())
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect(),
                    context: Some(t.context).filter(|c| !c.is_empty()),
                })
                .collect(),
        )
    }

    fn mint<'a>(&'a self, request: &'a MintRequest) -> BoxFuture<'a, Result<Minted, MintError>> {
        Box::pin(async move {
            let d = match &request.descriptor {
                Some(id) => self
                    .descriptors
                    .iter()
                    .find(|d| d.id == *id)
                    .ok_or(MintError::UnknownDescriptor)?,
                None => self
                    .descriptors
                    .iter()
                    .find(|d| d.kind == request.kind && d.default)
                    .ok_or(MintError::UnknownDescriptor)?,
            };
            if d.kind != request.kind {
                return Err(MintError::WrongKind);
            }
            let n = self.placement_for(&d.id, request)?;
            let placement = self
                .minter
                .new_placement(PlacementId(n), self.env.as_ref())
                .map_err(|e| MintError::Unavailable(e.to_string()))?;
            let token = self
                .minter
                .mint(&d.id, &placement, &Discriminator::None, self.env.as_ref())
                .map_err(|e| MintError::Unavailable(e.to_string()))?;
            let (value, username) = match request.kind {
                HoneytokenKind::Credential => (
                    token
                        .part("password")
                        .or_else(|| token.part("secret"))
                        .unwrap_or(&token.value)
                        .to_owned(),
                    token.part("username").map(str::to_owned),
                ),
                _ => (token.value.clone(), None),
            };
            Ok(Minted {
                descriptor: d.id.clone(),
                class: d.class,
                value,
                username,
                registry_id: format!("{}/{}", d.id, token.placement.0),
                minter_placement: token.placement.0,
                key_id: token.key_id.0,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::SystemEnv;
    use rsh_core::HoneytokenId;

    const KINDS: &str = "\
- type: template
  id: illustrative-test-api-key
  class: api_key
  carriers:
    - role: secret
      format:
        templates:
          - - literal: \"tkn_\"
            - { chars: base62, len: 30 }
";

    fn files() -> (std::path::PathBuf, std::path::PathBuf) {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // A counter as well: tests run in parallel and the clock may not tell them apart.
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rsh-api-keyring-{}-{n}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keyring = dir.join("keyring.yaml");
        let kinds = dir.join("kinds.yaml");
        std::fs::write(
            &keyring,
            format!(
                "- {{ id: 1, secret: \"{}\", state: active }}\n",
                "5a".repeat(32)
            ),
        )
        .unwrap();
        std::fs::write(&kinds, KINDS).unwrap();
        (keyring, kinds)
    }

    fn request(env: &dyn Env) -> MintRequest {
        MintRequest {
            kind: HoneytokenKind::ApiKey,
            descriptor: None,
            token_id: HoneytokenId::generate(env),
        }
    }

    /// The seam the dev demo hit: what the API mints must be what the workers' scanner,
    /// built from the same two files, recognises, with the placement the API recorded.
    #[test]
    fn what_the_api_mints_the_pipeline_recognises() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let (keyring, kinds) = files();
        let api = KeyringMinter::from_files(&keyring, &kinds, env.clone()).unwrap();
        let d = api.descriptors();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, HoneytokenKind::ApiKey);
        assert!(d[0].default);
        let req = request(env.as_ref());
        let minted = futures::executor::block_on(api.mint(&req)).unwrap();
        assert!(minted.value.starts_with("tkn_"), "{}", minted.value);
        // Same token id, same value: re-minting after a restart is deterministic.
        let again = futures::executor::block_on(api.mint(&req)).unwrap();
        assert_eq!(again.value, minted.value);

        // The workers build their scanner from the same files (rsh-workers enrich stage).
        let workers = KeyringMinter::from_files(&keyring, &kinds, env.clone()).unwrap();
        let scanner = workers.minter().scanner(env.clone());
        let line = format!("GET /export?api_key={} HTTP/1.1", minted.value);
        let report = scanner.scan(line.as_bytes());
        assert_eq!(report.trips.len(), 1, "{:?}", report.trips);
        assert_eq!(report.trips[0].placement.0, minted.minter_placement);

        // The intake finds it in a log line the same way, and says nothing of its value.
        let found = api.recognise(line.as_bytes()).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].descriptor, minted.descriptor);
        assert_eq!(found[0].minter_placement, minted.minter_placement);
        assert_eq!(found[0].key_standing, Some(KeyStanding::Current));
        assert!(
            !found[0]
                .context
                .as_deref()
                .unwrap_or("")
                .contains(&minted.value)
        );
        assert_eq!(api.recognise(b"nothing here"), Some(Vec::new()));

        // A value from the development minter is not recognised: no trip ever.
        let dev = super::super::model::DevMinter::new(env.clone());
        let synthetic = futures::executor::block_on(dev.mint(&req)).unwrap();
        assert!(scanner.scan(synthetic.value.as_bytes()).trips.is_empty());
        std::fs::remove_dir_all(keyring.parent().unwrap()).ok();
    }

    #[test]
    fn wrong_kind_unknown_descriptor_and_bad_files_are_refused() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let (keyring, kinds) = files();
        let api = KeyringMinter::from_files(&keyring, &kinds, env.clone()).unwrap();
        let mut req = request(env.as_ref());
        req.kind = HoneytokenKind::Url;
        assert!(futures::executor::block_on(api.mint(&req)).is_err());
        let mut req = request(env.as_ref());
        req.descriptor = Some("no-such-kind".into());
        assert_eq!(
            futures::executor::block_on(api.mint(&req)).unwrap_err(),
            MintError::UnknownDescriptor
        );
        std::fs::write(&keyring, format!("secret: {}\n", "5a".repeat(32))).unwrap();
        let err = KeyringMinter::from_files(&keyring, &kinds, env).unwrap_err();
        assert!(err.contains("keyring"), "{err}");
        assert!(!err.contains(&"5a".repeat(32)), "{err}");
        std::fs::remove_dir_all(keyring.parent().unwrap()).ok();
    }
}
