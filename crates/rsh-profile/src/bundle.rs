//! Loading a profile bundle: layout, integrity, signature, parsing and compilation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use serde::de::DeserializeOwned;

use crate::compile::{CompileInput, PackInput, compile, valid_id};
use crate::error::{BundleError, Diagnostic, Location, Severity};
use crate::gate::{GatePolicy, GateReport};
use crate::generators::{GeneratorRegistry, sha256_hex};
use crate::hooks::SignatureVerifier;
use crate::model::CompiledProfile;
use crate::spec::{
    FlowSpec, InterimFileSpec, MANIFEST_FORMAT, ManifestEntry, ManifestSpec, PackSpec, ProfileSpec,
    RouteFileSpec, SignatureSpec, SurfaceSpec,
};

/// Options of [`Bundle::load_dir`] and [`Bundle::from_files`].
#[derive(Clone)]
pub struct LoadOptions {
    /// Refuse a bundle without `manifest.yaml` (default true).
    pub require_manifest: bool,
    /// Refuse a bundle without a verified signature (default false).
    pub require_signature: bool,
    /// Verifies `signature.yaml`.
    pub verifier: Option<Arc<dyn SignatureVerifier>>,
    /// Refuse a bundle whose measured fidelity does not meet its gate (default false).
    pub require_gate_pass: bool,
    /// Extension generators.
    pub registry: GeneratorRegistry,
    /// Maximum size of one YAML file.
    pub max_yaml_bytes: usize,
    /// Maximum size of one blob or handler module.
    pub max_blob_bytes: usize,
    /// Maximum size of the whole bundle.
    pub max_total_bytes: u64,
    /// Maximum number of files.
    pub max_files: usize,
    /// Compiled-size limit of each regular expression.
    pub max_regex_bytes: usize,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            require_manifest: true,
            require_signature: false,
            verifier: None,
            require_gate_pass: false,
            registry: GeneratorRegistry::new(),
            max_yaml_bytes: 4 * 1024 * 1024,
            max_blob_bytes: 64 * 1024 * 1024,
            max_total_bytes: 1024 * 1024 * 1024,
            max_files: 100_000,
            max_regex_bytes: 1024 * 1024,
        }
    }
}

impl fmt::Debug for LoadOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadOptions")
            .field("require_manifest", &self.require_manifest)
            .field("require_signature", &self.require_signature)
            .field("verifier", &self.verifier.is_some())
            .field("require_gate_pass", &self.require_gate_pass)
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

/// Signature state of a loaded bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureStatus {
    /// No `signature.yaml`.
    Absent,
    /// Present, but no verifier was configured.
    Unverified { key_id: String, algorithm: String },
    /// Verified.
    Verified { key_id: String, algorithm: String },
}

/// Fidelity gate state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateStatus {
    /// The bundle carries no measurement.
    NotMeasured,
    /// A required check ran over only part of its probes.
    Incomplete,
    Passed,
    /// The measurement misses these thresholds.
    Failed(Vec<String>),
}

/// A handler module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlerModule {
    pub name: String,
    pub sha256: String,
    pub bytes: Bytes,
}

/// A loaded, verified and compiled profile bundle.
#[derive(Debug)]
pub struct Bundle {
    spec: ProfileSpec,
    digest: String,
    content_sha256: String,
    signature: SignatureStatus,
    blobs: BTreeMap<String, Bytes>,
    handlers: BTreeMap<String, HandlerModule>,
    coverage: Option<serde_json::Value>,
    warnings: Vec<Diagnostic>,
    pub(crate) compiled: CompiledProfile,
}

/// What a bundle path is.
enum FileKind {
    Profile,
    Manifest,
    Signature,
    Coverage,
    Route,
    Interim,
    Flow,
    Blob(String),
    Handler(String),
    Pack(String),
    PackRoute(String),
    PackFlow(String),
}

fn yaml_stem(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".yaml")?;
    valid_id(stem).then_some(stem)
}

/// Route and flow documents of one pack, with their paths.
type PackFiles = (Vec<(String, RouteFileSpec)>, Vec<(String, FlowSpec)>);

fn classify(path: &str) -> Option<FileKind> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["profile.yaml"] => Some(FileKind::Profile),
        ["manifest.yaml"] => Some(FileKind::Manifest),
        ["signature.yaml"] => Some(FileKind::Signature),
        ["coverage.yaml"] => Some(FileKind::Coverage),
        ["routes", f] => yaml_stem(f).map(|_| FileKind::Route),
        ["interim", f] => yaml_stem(f).map(|_| FileKind::Interim),
        ["flows", f] => yaml_stem(f).map(|_| FileKind::Flow),
        ["blobs", sha] => (sha.len() == 64
            && sha.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| FileKind::Blob((*sha).to_owned())),
        ["handlers", f] => f
            .strip_suffix(".wasm")
            .filter(|s| valid_id(s))
            .map(|s| FileKind::Handler(s.to_owned())),
        ["vuln-packs", id, "pack.yaml"] if valid_id(id) => Some(FileKind::Pack((*id).to_owned())),
        ["vuln-packs", id, "routes", f] if valid_id(id) => {
            yaml_stem(f).map(|_| FileKind::PackRoute((*id).to_owned()))
        }
        ["vuln-packs", id, "flows", f] if valid_id(id) => {
            yaml_stem(f).map(|_| FileKind::PackFlow((*id).to_owned()))
        }
        _ => None,
    }
}

struct Yaml<T>(T);

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Yaml<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde_yaml_ng::with::singleton_map_recursive::deserialize(d).map(Yaml)
    }
}

fn clean_message(msg: &str, line: Option<usize>, col: Option<usize>) -> String {
    let mut m = msg.to_owned();
    if let (Some(l), Some(c)) = (line, col) {
        let suffix = format!(" at line {l} column {c}");
        if let Some(stripped) = m.strip_suffix(&suffix) {
            m = stripped.to_owned();
        }
    }
    if m.starts_with('.')
        && let Some((head, tail)) = m.split_once(": ")
        && !head.contains(' ')
    {
        m = tail.to_owned();
    }
    m
}

/// Parses YAML into `T`, reporting the YAML path and line of the first error.
pub(crate) fn parse_yaml<T: DeserializeOwned>(file: &str, bytes: &[u8]) -> Result<T, Diagnostic> {
    let text = std::str::from_utf8(bytes).map_err(|e| Diagnostic {
        severity: Severity::Error,
        location: Location::new(file, ""),
        message: format!("not UTF-8: {e}"),
    })?;
    let de = serde_yaml_ng::Deserializer::from_str(text);
    match serde_path_to_error::deserialize::<_, Yaml<T>>(de) {
        Ok(Yaml(v)) => Ok(v),
        Err(e) => {
            let path = e.path().to_string();
            let loc = e.inner().location();
            let line = loc.as_ref().map(|l| l.line());
            let column = loc.as_ref().map(|l| l.column());
            let message = clean_message(&e.inner().to_string(), line, column);
            Err(Diagnostic {
                severity: Severity::Error,
                location: Location {
                    file: file.to_owned(),
                    path: if path == "." { String::new() } else { path },
                    line,
                    column,
                },
                message,
            })
        }
    }
}

/// Builds the manifest of a set of bundle files (every file except `manifest.yaml` and
/// `signature.yaml`), sorted by path.
pub fn build_manifest(files: &BTreeMap<String, Bytes>) -> ManifestSpec {
    ManifestSpec {
        format: MANIFEST_FORMAT.to_owned(),
        files: files
            .iter()
            .filter(|(p, _)| p.as_str() != "manifest.yaml" && p.as_str() != "signature.yaml")
            .map(|(p, b)| ManifestEntry {
                path: p.clone(),
                sha256: sha256_hex(b),
                size: u64::try_from(b.len()).unwrap_or(u64::MAX),
            })
            .collect(),
    }
}

/// Serialises a manifest as YAML (the exact bytes the digest and signature cover).
pub fn manifest_yaml(manifest: &ManifestSpec) -> String {
    let mut s = String::new();
    s.push_str(&format!("format: {}\nfiles:\n", manifest.format));
    for f in &manifest.files {
        let path = serde_json::to_string(&f.path).unwrap_or_else(|_| "\"\"".to_owned());
        s.push_str(&format!(
            "  - {{ path: {path}, sha256: {}, size: {} }}\n",
            f.sha256, f.size
        ));
    }
    s
}

/// Reads a bundle directory into memory (no symbolic links, regular files only). Hidden
/// files (names starting with `.`) are skipped.
pub fn read_dir_files(
    root: &Path,
    opts: &LoadOptions,
) -> Result<BTreeMap<String, Bytes>, BundleError> {
    let mut out = BTreeMap::new();
    let mut total: u64 = 0;
    let mut stack: Vec<(std::path::PathBuf, String, usize)> =
        vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            BundleError::single(
                Location::new(prefix.clone(), ""),
                format!("cannot read directory: {e}"),
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                BundleError::single(
                    Location::new(prefix.clone(), ""),
                    format!("cannot read directory: {e}"),
                )
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(BundleError::single(
                    Location::new(prefix.clone(), ""),
                    "file name is not UTF-8",
                ));
            };
            if name.starts_with('.') {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| {
                BundleError::single(Location::new(rel.clone(), ""), format!("cannot stat: {e}"))
            })?;
            if meta.file_type().is_symlink() {
                return Err(BundleError::single(
                    Location::new(rel, ""),
                    "symbolic links are not allowed in a bundle",
                ));
            }
            if meta.is_dir() {
                if depth >= 3 {
                    return Err(BundleError::single(
                        Location::new(rel, ""),
                        "directory nesting too deep",
                    ));
                }
                stack.push((entry.path(), rel, depth + 1));
                continue;
            }
            if !meta.is_file() {
                return Err(BundleError::single(
                    Location::new(rel, ""),
                    "not a regular file",
                ));
            }
            let limit = if rel.ends_with(".yaml") {
                opts.max_yaml_bytes
            } else {
                opts.max_blob_bytes
            };
            if meta.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
                return Err(BundleError::single(
                    Location::new(rel, ""),
                    format!("file larger than {limit} bytes"),
                ));
            }
            total = total.saturating_add(meta.len());
            if total > opts.max_total_bytes || out.len() >= opts.max_files {
                return Err(BundleError::single(
                    Location::new(rel, ""),
                    "bundle exceeds its size or file-count limit",
                ));
            }
            let bytes = std::fs::read(entry.path()).map_err(|e| {
                BundleError::single(Location::new(rel.clone(), ""), format!("cannot read: {e}"))
            })?;
            out.insert(rel, Bytes::from(bytes));
        }
    }
    Ok(out)
}

/// Writes `manifest.yaml` into a bundle directory (for compilers and tests).
pub fn write_manifest(root: &Path) -> Result<ManifestSpec, BundleError> {
    let files = read_dir_files(root, &LoadOptions::default())?;
    let manifest = build_manifest(&files);
    std::fs::write(root.join("manifest.yaml"), manifest_yaml(&manifest)).map_err(|e| {
        BundleError::single(
            Location::new("manifest.yaml", ""),
            format!("cannot write: {e}"),
        )
    })?;
    Ok(manifest)
}

impl Bundle {
    /// Loads, verifies and compiles a bundle directory.
    pub fn load_dir(root: &Path, opts: &LoadOptions) -> Result<Bundle, BundleError> {
        let files = read_dir_files(root, opts)?;
        Self::from_files(files, opts)
    }

    /// Loads, verifies and compiles a bundle from its files (`/`-separated relative paths).
    pub fn from_files(
        files: BTreeMap<String, Bytes>,
        opts: &LoadOptions,
    ) -> Result<Bundle, BundleError> {
        let mut errors: Vec<Diagnostic> = Vec::new();
        let err = |errors: &mut Vec<Diagnostic>, loc: Location, msg: String| {
            errors.push(Diagnostic {
                severity: Severity::Error,
                location: loc,
                message: msg,
            });
        };
        if files.len() > opts.max_files {
            return Err(BundleError::single(Location::default(), "too many files"));
        }
        let total: u64 = files
            .values()
            .map(|b| u64::try_from(b.len()).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        if total > opts.max_total_bytes {
            return Err(BundleError::single(Location::default(), "bundle too large"));
        }

        // Integrity: manifest.
        let digest;
        match files.get("manifest.yaml") {
            Some(mbytes) => {
                digest = sha256_hex(mbytes);
                match parse_yaml::<ManifestSpec>("manifest.yaml", mbytes) {
                    Ok(m) => {
                        if m.format != MANIFEST_FORMAT {
                            err(
                                &mut errors,
                                Location::new("manifest.yaml", "format"),
                                format!("unsupported manifest format `{}`", m.format),
                            );
                        }
                        let mut listed = BTreeSet::new();
                        let mut prev: Option<&str> = None;
                        for (i, e) in m.files.iter().enumerate() {
                            let l = Location::new("manifest.yaml", "files").index(i);
                            if prev.is_some_and(|p| p >= e.path.as_str()) {
                                err(
                                    &mut errors,
                                    l.clone(),
                                    "entries are sorted by path and unique".into(),
                                );
                            }
                            prev = Some(&e.path);
                            listed.insert(e.path.clone());
                            match files.get(&e.path) {
                                None => err(
                                    &mut errors,
                                    l,
                                    format!("listed file `{}` is missing", e.path),
                                ),
                                Some(b) => {
                                    if u64::try_from(b.len()).ok() != Some(e.size)
                                        || sha256_hex(b) != e.sha256
                                    {
                                        err(
                                            &mut errors,
                                            l,
                                            format!(
                                                "`{}` does not match its manifest digest",
                                                e.path
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        for p in files.keys() {
                            if p != "manifest.yaml" && p != "signature.yaml" && !listed.contains(p)
                            {
                                err(
                                    &mut errors,
                                    Location::new(p.as_str(), ""),
                                    "file is not listed in manifest.yaml".into(),
                                );
                            }
                        }
                    }
                    Err(d) => errors.push(d),
                }
            }
            None => {
                if opts.require_manifest {
                    err(
                        &mut errors,
                        Location::new("manifest.yaml", ""),
                        "manifest.yaml is required".into(),
                    );
                }
                digest = sha256_hex(manifest_yaml(&build_manifest(&files)).as_bytes());
            }
        }

        // Signature slot.
        let signature = match files.get("signature.yaml") {
            None => {
                if opts.require_signature {
                    err(
                        &mut errors,
                        Location::new("signature.yaml", ""),
                        "a signature is required".into(),
                    );
                }
                SignatureStatus::Absent
            }
            Some(sbytes) => match parse_yaml::<SignatureSpec>("signature.yaml", sbytes) {
                Err(d) => {
                    errors.push(d);
                    SignatureStatus::Absent
                }
                Ok(s) => match (&opts.verifier, files.get("manifest.yaml")) {
                    (_, None) => {
                        err(
                            &mut errors,
                            Location::new("signature.yaml", ""),
                            "a signature needs manifest.yaml".into(),
                        );
                        SignatureStatus::Absent
                    }
                    (None, Some(_)) => {
                        if opts.require_signature {
                            err(
                                &mut errors,
                                Location::new("signature.yaml", ""),
                                "no verifier configured for a required signature".into(),
                            );
                        }
                        SignatureStatus::Unverified {
                            key_id: s.key_id,
                            algorithm: s.algorithm,
                        }
                    }
                    (Some(v), Some(m)) => {
                        match base64::engine::general_purpose::STANDARD.decode(s.signature.trim()) {
                            Err(e) => {
                                err(
                                    &mut errors,
                                    Location::new("signature.yaml", "signature"),
                                    format!("invalid base64: {e}"),
                                );
                                SignatureStatus::Absent
                            }
                            Ok(sig) => match v.verify(&s.algorithm, &s.key_id, m, &sig) {
                                Ok(()) => SignatureStatus::Verified {
                                    key_id: s.key_id,
                                    algorithm: s.algorithm,
                                },
                                Err(e) => {
                                    err(
                                        &mut errors,
                                        Location::new("signature.yaml", ""),
                                        format!("signature rejected: {e}"),
                                    );
                                    SignatureStatus::Absent
                                }
                            },
                        }
                    }
                },
            },
        };

        // Layout and parsing.
        let mut profile: Option<ProfileSpec> = None;
        let mut coverage = None;
        let mut routes: Vec<(String, RouteFileSpec)> = Vec::new();
        let mut interims: Vec<(String, InterimFileSpec)> = Vec::new();
        let mut flows: Vec<(String, FlowSpec)> = Vec::new();
        let mut blobs: BTreeMap<String, Bytes> = BTreeMap::new();
        let mut handlers: BTreeMap<String, HandlerModule> = BTreeMap::new();
        let mut packs: BTreeMap<String, PackInput> = BTreeMap::new();
        let mut pack_files: BTreeMap<String, PackFiles> = BTreeMap::new();
        for (path, bytes) in &files {
            let Some(kind) = classify(path) else {
                err(
                    &mut errors,
                    Location::new(path.as_str(), ""),
                    "unexpected file in bundle layout".into(),
                );
                continue;
            };
            let is_yaml = path.ends_with(".yaml");
            if is_yaml && bytes.len() > opts.max_yaml_bytes {
                err(
                    &mut errors,
                    Location::new(path.as_str(), ""),
                    format!("YAML file larger than {} bytes", opts.max_yaml_bytes),
                );
                continue;
            }
            if !is_yaml && bytes.len() > opts.max_blob_bytes {
                err(
                    &mut errors,
                    Location::new(path.as_str(), ""),
                    format!("file larger than {} bytes", opts.max_blob_bytes),
                );
                continue;
            }
            match kind {
                FileKind::Manifest | FileKind::Signature => {}
                FileKind::Profile => match parse_yaml::<ProfileSpec>(path, bytes) {
                    Ok(p) => profile = Some(p),
                    Err(d) => errors.push(d),
                },
                FileKind::Coverage => match parse_yaml::<serde_json::Value>(path, bytes) {
                    Ok(v) => coverage = Some(v),
                    Err(d) => errors.push(d),
                },
                FileKind::Route => match parse_yaml::<RouteFileSpec>(path, bytes) {
                    Ok(r) => routes.push((path.clone(), r)),
                    Err(d) => errors.push(d),
                },
                FileKind::Interim => match parse_yaml::<InterimFileSpec>(path, bytes) {
                    Ok(f) => interims.push((path.clone(), f)),
                    Err(d) => errors.push(d),
                },
                FileKind::Flow => match parse_yaml::<FlowSpec>(path, bytes) {
                    Ok(f) => flows.push((path.clone(), f)),
                    Err(d) => errors.push(d),
                },
                FileKind::Blob(sha) => {
                    if sha256_hex(bytes) != sha {
                        err(
                            &mut errors,
                            Location::new(path.as_str(), ""),
                            "blob content does not match its name".into(),
                        );
                    } else {
                        blobs.insert(sha, bytes.clone());
                    }
                }
                FileKind::Handler(name) => {
                    handlers.insert(
                        name.clone(),
                        HandlerModule {
                            name,
                            sha256: sha256_hex(bytes),
                            bytes: bytes.clone(),
                        },
                    );
                }
                FileKind::Pack(id) => match parse_yaml::<PackSpec>(path, bytes) {
                    Ok(spec) => {
                        packs.insert(
                            id.clone(),
                            PackInput {
                                dir: format!("vuln-packs/{id}"),
                                spec,
                                routes: Vec::new(),
                                flows: Vec::new(),
                            },
                        );
                    }
                    Err(d) => errors.push(d),
                },
                FileKind::PackRoute(id) => match parse_yaml::<RouteFileSpec>(path, bytes) {
                    Ok(r) => pack_files.entry(id).or_default().0.push((path.clone(), r)),
                    Err(d) => errors.push(d),
                },
                FileKind::PackFlow(id) => match parse_yaml::<FlowSpec>(path, bytes) {
                    Ok(f) => pack_files.entry(id).or_default().1.push((path.clone(), f)),
                    Err(d) => errors.push(d),
                },
            }
        }
        for (id, (r, f)) in pack_files {
            match packs.get_mut(&id) {
                Some(p) => {
                    p.routes = r;
                    p.flows = f;
                }
                None => err(
                    &mut errors,
                    Location::new(format!("vuln-packs/{id}"), ""),
                    "pack directory has no pack.yaml".into(),
                ),
            }
        }
        let Some(profile) = profile else {
            if !files.contains_key("profile.yaml") {
                err(
                    &mut errors,
                    Location::new("profile.yaml", ""),
                    "profile.yaml is required".into(),
                );
            }
            return Err(BundleError {
                diagnostics: errors,
            });
        };
        if !errors.is_empty() {
            return Err(BundleError {
                diagnostics: errors,
            });
        }

        let content_sha256 = crate::gate::content_digest_of(&files, &profile)
            .map_err(|e| BundleError::single(Location::new("profile.yaml", ""), e))?;
        let gate = crate::gate::evaluate(
            &profile.fidelity_gate,
            &content_sha256,
            &GatePolicy::of_profile(&profile.fidelity_gate),
        );
        if opts.require_gate_pass && !gate.passed() {
            return Err(BundleError::single(
                Location::new("profile.yaml", "fidelity_gate"),
                format!(
                    "fidelity gate not passed: {:?}: {}",
                    gate.status,
                    gate.reasons().join("; ")
                ),
            ));
        }

        let packs: Vec<PackInput> = packs.into_values().collect();
        let handler_names: BTreeSet<String> = handlers.keys().cloned().collect();
        let input = CompileInput {
            profile: &profile,
            profile_file: "profile.yaml",
            routes: &routes,
            interims: &interims,
            flows: &flows,
            packs: &packs,
            blobs: &blobs,
            handlers: &handler_names,
            registry: &opts.registry,
            regex_limit: opts.max_regex_bytes,
        };
        let (compiled, warnings) =
            compile(&input).map_err(|diagnostics| BundleError { diagnostics })?;
        Ok(Bundle {
            spec: profile,
            digest,
            content_sha256,
            signature,
            blobs,
            handlers,
            coverage,
            warnings,
            compiled,
        })
    }

    /// Profile identifier.
    pub fn id(&self) -> &str {
        &self.spec.id
    }

    /// The parsed `profile.yaml`.
    pub fn spec(&self) -> &ProfileSpec {
        &self.spec
    }

    /// SHA-256 of `manifest.yaml` (lower-case hex): the bundle's identity.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Signature state.
    pub fn signature(&self) -> &SignatureStatus {
        &self.signature
    }

    /// The digest of the content a gate measurement applies to (see
    /// [`crate::content_digest`]).
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    /// Fidelity gate state under the bundle's own thresholds.
    pub fn gate_status(&self) -> GateStatus {
        self.gate_verdict(&GatePolicy::of_profile(&self.spec.fidelity_gate))
            .status
    }

    /// The verdict of the bundle for a caller that names the checks it requires (and their
    /// thresholds): a check that did not run, or ran over other content, is not passed.
    pub fn gate_verdict(&self, policy: &GatePolicy) -> GateReport {
        crate::gate::evaluate(&self.spec.fidelity_gate, &self.content_sha256, policy)
    }

    /// Surfaces.
    pub fn surfaces(&self) -> &[SurfaceSpec] {
        &self.spec.surfaces
    }

    /// Opaque connection policy for the engines.
    pub fn connection_policy(&self) -> &serde_json::Value {
        &self.spec.connection_policy
    }

    /// A blob by SHA-256.
    pub fn blob(&self, sha256: &str) -> Option<&Bytes> {
        self.blobs.get(sha256)
    }

    /// A handler module by name.
    pub fn handler_module(&self, name: &str) -> Option<&HandlerModule> {
        self.handlers.get(name)
    }

    /// Vuln packs in the bundle.
    pub fn packs(&self) -> impl Iterator<Item = &PackSpec> {
        self.compiled.packs.iter().map(|p| &p.spec)
    }

    /// Route identifiers in declaration order.
    pub fn route_ids(&self) -> impl Iterator<Item = &str> {
        self.compiled.routes.iter().map(|r| r.id.as_str())
    }

    /// Names of the profile's texts.
    pub fn text_names(&self) -> impl Iterator<Item = &str> {
        self.compiled.texts.keys().map(String::as_str)
    }

    /// `coverage.yaml`, if present.
    pub fn coverage(&self) -> Option<&serde_json::Value> {
        self.coverage.as_ref()
    }

    /// Validation warnings.
    pub fn warnings(&self) -> &[Diagnostic] {
        &self.warnings
    }
}
