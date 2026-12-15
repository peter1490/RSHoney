//! The node's local catalogue: documents the desired state refers to by name.
//!
//! * personas (`prs_…` → persona YAML), whose fact tree feeds the profile runtime;
//! * profile bundles (`name@version` → directory), verified by manifest hash, optional digest
//!   pin, and signature against pinned keys;
//! * TLS personas, certificate templates or PEM chains, HTTP/2 personas and NTLM personas.
//!
//! Nothing here is fetched from a location the attacker can influence: every path comes from
//! the node configuration, every name from the signed desired state.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::Env;
use rsh_core::ProfileRef;
use rsh_core::ids::{DecoyId, PersonaId};
use rsh_core::persona::{CertificateSpec, Persona};
use rsh_http2::H2Persona;
use rsh_profile::{Bundle, GateStatus, LoadOptions, SignatureStatus, SignatureVerifier};
use rsh_proto_ntlm::NtlmPersona;
use rsh_tls::cert::{
    CertExtension, ChainTemplate, GeneralName, NameAttr, RdnSpec, TimeSpec, generate,
};
use rsh_tls::{CertifiedKey, IdentityEntry, PrivateKey, ServerIdentity, TlsPersona};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::CatalogConfig;
use crate::error::FarmError;

/// Largest descriptor (persona, TLS persona, template…) read.
pub const MAX_DESCRIPTOR_BYTES: u64 = 4 * 1024 * 1024;

/// Ed25519 verification of bundle signatures against pinned keys.
#[derive(Debug, Default)]
pub struct BundleVerifier {
    keys: BTreeMap<String, ed25519_dalek::VerifyingKey>,
}

impl BundleVerifier {
    /// Builds the verifier from `key id → hex public key`.
    pub fn from_hex(keys: &BTreeMap<String, String>) -> Result<Self, FarmError> {
        let mut out = BTreeMap::new();
        for (id, h) in keys {
            let mut b = [0u8; 32];
            hex::decode_to_slice(h.trim(), &mut b).map_err(|_| {
                FarmError::Config(format!("catalog.bundle_keys.{id}: not 32 hex bytes"))
            })?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&b)
                .map_err(|e| FarmError::Config(format!("catalog.bundle_keys.{id}: {e}")))?;
            out.insert(id.clone(), vk);
        }
        Ok(Self { keys: out })
    }

    /// Whether any key is configured.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl SignatureVerifier for BundleVerifier {
    fn verify(
        &self,
        algorithm: &str,
        key_id: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        if !algorithm.eq_ignore_ascii_case("ed25519") {
            return Err(format!("unsupported algorithm {}", truncate(algorithm, 32)));
        }
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| format!("key {} is not trusted", truncate(key_id, 64)))?;
        let sig: [u8; 64] = signature
            .try_into()
            .map_err(|_| "signature is not 64 bytes".to_owned())?;
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| "signature does not verify".to_owned())
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// A loaded persona and the digest of its document.
#[derive(Debug, Clone)]
pub struct LoadedPersona {
    /// The persona.
    pub persona: Arc<Persona>,
    /// SHA-256 of the document (changes trigger a decoy reload).
    pub digest: String,
}

/// The catalogue.
pub struct Catalog {
    cfg: CatalogConfig,
    state_dir: Option<PathBuf>,
    env: Arc<dyn Env>,
    verifier: Arc<BundleVerifier>,
    bundles: Mutex<BTreeMap<(PathBuf, String), Arc<Bundle>>>,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalog")
            .field("bundles_cached", &self.bundles.lock().len())
            .finish_non_exhaustive()
    }
}

fn read_limited(path: &Path) -> Result<Vec<u8>, FarmError> {
    let meta = std::fs::metadata(path).map_err(|e| FarmError::io(path, e))?;
    if meta.len() > MAX_DESCRIPTOR_BYTES {
        return Err(FarmError::Config(format!(
            "{} is larger than {MAX_DESCRIPTOR_BYTES} bytes",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| FarmError::io(path, e))
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Names from the desired state become file names: only `[A-Za-z0-9._@-]`, no `..`.
fn safe_name(name: &str) -> Option<&str> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'));
    ok.then_some(name)
}

fn locate(
    map: &BTreeMap<String, PathBuf>,
    dir: Option<&PathBuf>,
    name: &str,
    exts: &[&str],
) -> Option<PathBuf> {
    if let Some(p) = map.get(name) {
        return Some(p.clone());
    }
    let dir = dir?;
    let name = safe_name(name)?;
    exts.iter()
        .map(|e| dir.join(format!("{name}.{e}")))
        .find(|p| p.is_file())
}

impl Catalog {
    /// A catalogue over `cfg`. Generated certificates are kept under `state_dir/certs`.
    pub fn new(
        cfg: CatalogConfig,
        state_dir: Option<PathBuf>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FarmError> {
        let verifier = Arc::new(BundleVerifier::from_hex(&cfg.bundle_keys)?);
        Ok(Self {
            cfg,
            state_dir,
            env,
            verifier,
            bundles: Mutex::new(BTreeMap::new()),
        })
    }

    /// The configuration.
    pub fn config(&self) -> &CatalogConfig {
        &self.cfg
    }

    /// Loads persona `id`.
    pub fn persona(&self, id: &PersonaId) -> Result<LoadedPersona, FarmError> {
        let key = id.to_string();
        let path = locate(
            &self.cfg.personas,
            self.cfg.personas_dir.as_ref(),
            &key,
            &["yaml", "yml"],
        )
        .ok_or_else(|| FarmError::Config(format!("persona {key} is not in the catalogue")))?;
        let bytes = read_limited(&path)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| FarmError::Config(format!("{}: not UTF-8", path.display())))?;
        let persona = Persona::from_yaml_str(&text)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
        if let Some(pid) = &persona.id
            && pid != id
        {
            return Err(FarmError::Config(format!(
                "{} declares persona id {pid}, the desired state asks for {id}",
                path.display()
            )));
        }
        Ok(LoadedPersona {
            persona: Arc::new(persona),
            digest: sha256_hex(text.as_bytes()),
        })
    }

    fn bundle_path(&self, r: &ProfileRef) -> Option<(PathBuf, Option<String>)> {
        let key = r.to_string();
        if let Some(loc) = self.cfg.bundles.get(&key) {
            return Some((loc.path().to_path_buf(), loc.pin().map(str::to_owned)));
        }
        let dir = self.cfg.bundles_dir.as_ref()?;
        let name = safe_name(&key)?;
        let p = dir.join(name);
        p.is_dir().then_some((p, None))
    }

    /// Loads (or returns the cached) bundle for `r`, verified per the catalogue policy.
    pub fn bundle(&self, r: &ProfileRef) -> Result<Arc<Bundle>, FarmError> {
        let (path, pin) = self
            .bundle_path(r)
            .ok_or_else(|| FarmError::Config(format!("bundle {r} is not in the catalogue")))?;
        let manifest = path.join("manifest.yaml");
        let manifest_bytes = read_limited(&manifest)?;
        let digest = sha256_hex(&manifest_bytes);
        if let Some(pin) = &pin
            && !pin.eq_ignore_ascii_case(&digest)
        {
            return Err(FarmError::Config(format!(
                "bundle {r}: manifest digest {digest} does not match the pinned {pin}"
            )));
        }
        if let Some(b) = self.bundles.lock().get(&(path.clone(), digest.clone())) {
            return Ok(b.clone());
        }
        let opts = LoadOptions {
            require_manifest: true,
            require_signature: self.cfg.require_bundle_signature,
            verifier: if self.verifier.is_empty() {
                None
            } else {
                Some(self.verifier.clone() as Arc<dyn SignatureVerifier>)
            },
            require_gate_pass: self.cfg.require_gate_pass,
            ..LoadOptions::default()
        };
        let bundle = Bundle::load_dir(&path, &opts)
            .map_err(|e| FarmError::Config(format!("bundle {r}: {e}")))?;
        if bundle.digest() != digest {
            return Err(FarmError::Config(format!(
                "bundle {r}: manifest changed while loading"
            )));
        }
        if bundle.id() != r.name() {
            return Err(FarmError::Config(format!(
                "bundle at {} is `{}`, the desired state asks for `{}`",
                path.display(),
                bundle.id(),
                r.name()
            )));
        }
        let product = &bundle.spec().product;
        if product.version != r.version() && product.build != r.version() {
            return Err(FarmError::Config(format!(
                "bundle {r}: product version {} (build {}) does not match",
                product.version, product.build
            )));
        }
        if self.cfg.require_bundle_signature
            && !matches!(bundle.signature(), SignatureStatus::Verified { .. })
        {
            return Err(FarmError::Config(format!(
                "bundle {r}: signature not verified"
            )));
        }
        if self.cfg.require_gate_pass && bundle.gate_status() != GateStatus::Passed {
            return Err(FarmError::Config(format!(
                "bundle {r}: fidelity gate not passed"
            )));
        }
        let bundle = Arc::new(bundle);
        let mut cache = self.bundles.lock();
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert((path, digest), bundle.clone());
        Ok(bundle)
    }

    fn yaml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, FarmError> {
        let bytes = read_limited(path)?;
        serde_yaml_ng::from_slice(&bytes)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))
    }

    /// Loads TLS persona `name` and validates it.
    pub fn tls_persona(&self, name: &str) -> Result<Arc<TlsPersona>, FarmError> {
        let path = locate(
            &self.cfg.tls_personas,
            self.cfg.tls_personas_dir.as_ref(),
            name,
            &["yaml", "yml"],
        )
        .ok_or_else(|| FarmError::Config(format!("TLS persona {name} is not in the catalogue")))?;
        let p: TlsPersona = Self::yaml(&path)?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("TLS persona {name}: {:?}", e.problems)))?;
        Ok(Arc::new(p))
    }

    /// Loads HTTP/2 persona `name` and validates it.
    pub fn h2_persona(&self, name: &str) -> Result<Arc<H2Persona>, FarmError> {
        let path = locate(
            &self.cfg.h2_personas,
            self.cfg.h2_personas_dir.as_ref(),
            name,
            &["yaml", "yml"],
        )
        .ok_or_else(|| {
            FarmError::Config(format!("HTTP/2 persona {name} is not in the catalogue"))
        })?;
        let p: H2Persona = Self::yaml(&path)?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("HTTP/2 persona {name}: {e}")))?;
        Ok(Arc::new(p))
    }

    /// Loads NTLM persona `name` and validates it.
    pub fn ntlm_persona(&self, name: &str) -> Result<Arc<NtlmPersona>, FarmError> {
        let path = self.cfg.ntlm_personas.get(name).cloned().ok_or_else(|| {
            FarmError::Config(format!("NTLM persona {name} is not in the catalogue"))
        })?;
        let p: NtlmPersona = Self::yaml(&path)?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("NTLM persona {name}: {e}")))?;
        Ok(Arc::new(p))
    }

    /// The server identity for surface certificate `name` of `decoy`.
    ///
    /// `name` is first looked up among the persona's certificates (by id); the entry's
    /// `template` (or `reference`) then names the catalogue certificate, and its subject,
    /// names and validity override the template's leaf. A PEM file (chain plus PKCS#8 key)
    /// is used as is. A generated identity is stored under `state_dir/certs` so that it stays
    /// the same across restarts.
    pub fn identity(
        &self,
        decoy: &DecoyId,
        persona: &Persona,
        name: &str,
    ) -> Result<Arc<ServerIdentity>, FarmError> {
        let spec = persona.certificates.iter().find(|c| c.id == name);
        let catalogue_name = spec
            .and_then(|c| c.template.clone().or_else(|| c.reference.clone()))
            .unwrap_or_else(|| name.to_owned());
        let path = locate(
            &self.cfg.certificates,
            self.cfg.certificates_dir.as_ref(),
            &catalogue_name,
            &["pem", "yaml", "yml"],
        )
        .ok_or_else(|| {
            FarmError::Config(format!(
                "certificate {catalogue_name} is not in the catalogue"
            ))
        })?;
        let bytes = read_limited(&path)?;
        if path.extension().and_then(|e| e.to_str()) == Some("pem") {
            let (chain, key) = parse_pem_identity(&bytes)
                .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
            return Ok(Arc::new(identity_for(chain, key, spec)));
        }
        let mut template: ChainTemplate = serde_yaml_ng::from_slice(&bytes)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
        if let Some(spec) = spec {
            apply_overrides(&mut template, spec);
        }
        let input = serde_json::to_vec(&template).unwrap_or_default();
        let input_digest = sha256_hex(&input);
        let cache = self.state_dir.as_ref().and_then(|d| {
            let file = safe_name(&format!("{decoy}.{name}"))?.to_owned();
            let dir = d.join("certs");
            Some((
                dir.join(format!("{file}.pem")),
                dir.join(format!("{file}.input")),
            ))
        });
        if let Some((pem_path, input_path)) = &cache
            && let Ok(stored) = std::fs::read(pem_path)
            && std::fs::read_to_string(input_path).ok().as_deref() == Some(input_digest.as_str())
            && let Ok((chain, key)) = parse_pem_identity(&stored)
        {
            return Ok(Arc::new(identity_for(chain, key, spec)));
        }
        let generated = generate(&template, self.env.as_ref())
            .map_err(|e| FarmError::Config(format!("certificate {catalogue_name}: {e}")))?;
        let ck = generated.certified_key().ok_or_else(|| {
            FarmError::Config(format!("certificate {catalogue_name}: empty chain"))
        })?;
        if let Some((pem_path, input_path)) = &cache {
            let mut pem = String::new();
            for der in &ck.chain {
                pem.push_str(&rsh_tls::cert::to_pem("CERTIFICATE", der));
            }
            if let Ok(k) = ck.key.to_pkcs8_der() {
                pem.push_str(&rsh_tls::cert::to_pem("PRIVATE KEY", &k));
            }
            let res = std::fs::create_dir_all(pem_path.parent().unwrap_or(Path::new(".")))
                .and_then(|()| std::fs::write(pem_path, pem))
                .and_then(|()| std::fs::write(input_path, &input_digest));
            if let Err(e) = res {
                tracing::warn!(error = %e, "could not store the generated certificate");
            }
        }
        Ok(Arc::new(identity_for(ck.chain, ck.key, spec)))
    }
}

fn identity_for(
    chain: Vec<Vec<u8>>,
    key: PrivateKey,
    spec: Option<&CertificateSpec>,
) -> ServerIdentity {
    let mut names = Vec::new();
    if let Some(s) = spec {
        names.push(s.subject_cn.clone());
        names.extend(s.subject_alt_names.iter().cloned());
    }
    ServerIdentity {
        entries: vec![IdentityEntry {
            names,
            keys: vec![CertifiedKey::new(chain, key)],
        }],
        default_entry: 0,
    }
}

fn apply_overrides(t: &mut ChainTemplate, spec: &CertificateSpec) {
    let leaf = &mut t.leaf;
    let mut cn_set = false;
    for rdn in &mut leaf.subject {
        let attrs: Vec<&mut NameAttr> = match rdn {
            RdnSpec::Single(a) => vec![a],
            RdnSpec::Multi(v) => v.iter_mut().collect(),
        };
        for a in attrs {
            if a.attr.eq_ignore_ascii_case("CN") {
                a.value = spec.subject_cn.clone();
                cn_set = true;
            }
        }
    }
    if !cn_set {
        leaf.subject.push(RdnSpec::Single(NameAttr {
            attr: "CN".into(),
            value: spec.subject_cn.clone(),
            encoding: Default::default(),
        }));
    }
    if !spec.subject_alt_names.is_empty() {
        let names: Vec<GeneralName> = spec
            .subject_alt_names
            .iter()
            .map(|n| {
                if n.parse::<std::net::IpAddr>().is_ok() {
                    GeneralName::Ip(n.clone())
                } else {
                    GeneralName::Dns(n.clone())
                }
            })
            .collect();
        let mut replaced = false;
        for ext in &mut leaf.extensions {
            if let CertExtension::SubjectAltName { names: n, .. } = ext {
                *n = names.clone();
                replaced = true;
            }
        }
        if !replaced {
            leaf.extensions.push(CertExtension::SubjectAltName {
                critical: false,
                names,
            });
        }
    }
    leaf.validity.not_before = TimeSpec::Absolute {
        time: spec.not_before.to_string(),
    };
    leaf.validity.not_after = TimeSpec::Absolute {
        time: spec.not_after.to_string(),
    };
}

/// Parses a PEM file holding a certificate chain (leaf first) and a PKCS#8 private key.
pub fn parse_pem_identity(pem: &[u8]) -> Result<(Vec<Vec<u8>>, PrivateKey), String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(pem)
        .map(|c| c.map(|c| c.as_ref().to_vec()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    if chain.is_empty() {
        return Err("no certificate".into());
    }
    let key = PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|e| format!("private key: {e}"))?;
    let key = PrivateKey::from_pkcs8_der(key.secret_pkcs8_der()).map_err(|e| e.to_string())?;
    Ok((chain, key))
}

/// The runtime fact tree of a persona: its typed facts, with the free `facts` map merged at
/// the root (typed values win), so profile references like `host.name` resolve.
pub fn runtime_facts(persona: &Persona) -> Value {
    let mut tree = persona.facts();
    let free = persona.facts.clone();
    if let Value::Object(root) = &mut tree {
        for (k, v) in free {
            match root.get_mut(&k) {
                Some(existing) => merge_missing(existing, v),
                None => {
                    root.insert(k, v);
                }
            }
        }
    }
    tree
}

fn merge_missing(dst: &mut Value, src: Value) {
    if let (Value::Object(d), Value::Object(s)) = (dst, src) {
        for (k, v) in s {
            match d.get_mut(&k) {
                Some(existing) => merge_missing(existing, v),
                None => {
                    d.insert(k, v);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn safe_names_refuse_traversal() {
        assert!(safe_name("../etc/passwd").is_none());
        assert!(safe_name(".hidden").is_none());
        assert!(safe_name("a/b").is_none());
        assert!(safe_name("illustrative-gateway@4.2.1").is_some());
    }

    #[test]
    fn bundle_verifier_checks_ed25519() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), hex::encode(key.verifying_key().to_bytes()));
        let v = BundleVerifier::from_hex(&keys).expect("keys");
        let sig = key.sign(b"manifest").to_bytes();
        assert!(v.verify("ed25519", "k1", b"manifest", &sig).is_ok());
        assert!(v.verify("ed25519", "k1", b"tampered", &sig).is_err());
        assert!(v.verify("ed25519", "k2", b"manifest", &sig).is_err());
        assert!(v.verify("rsa", "k1", b"manifest", &sig).is_err());
        assert!(v.verify("ed25519", "k1", b"manifest", &sig[..10]).is_err());
    }

    #[test]
    fn free_facts_merge_under_typed_ones() {
        let y = r#"
persona: gw-edge-01
host: { hostname: gw-edge-01, dns_domain: example.test }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-02-27T08:00:00Z
facts:
  host: { name: gw-edge-01, hostname: ignored }
  product: { version_label: "4.2.1 (build 1187)" }
"#;
        let p = Persona::from_yaml_str(y).expect("persona");
        let t = runtime_facts(&p);
        assert_eq!(t["host"]["name"], "gw-edge-01");
        assert_eq!(t["host"]["hostname"], "gw-edge-01");
        assert_eq!(t["product"]["version_label"], "4.2.1 (build 1187)");
    }
}
