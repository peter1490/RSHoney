//! Module sources, sets and load-time validation.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wasmtime::{ExternType, FuncType, Module, ValType};

use crate::config::HostConfig;
use crate::error::LoadError;
use rsh_handler_sdk::abi;

/// One module to load: an identifier chosen by the profile, the module bytes, and an optional
/// detached ed25519 signature (64 bytes) over [`signing_message`](crate::signing_message).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSource {
    /// Identifier the profile uses in [`HandlerRef::module`](crate::HandlerRef::module).
    pub id: String,
    pub wasm: Vec<u8>,
    pub signature: Option<Vec<u8>>,
}

impl ModuleSource {
    /// An unsigned module.
    pub fn new(id: impl Into<String>, wasm: Vec<u8>) -> Self {
        Self {
            id: id.into(),
            wasm,
            signature: None,
        }
    }

    /// Attaches a signature.
    pub fn with_signature(mut self, signature: Vec<u8>) -> Self {
        self.signature = Some(signature);
        self
    }
}

/// The set of modules a host serves. Installing a set replaces the previous one atomically.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSet {
    pub modules: Vec<ModuleSource>,
}

impl ModuleSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a module.
    pub fn with(mut self, source: ModuleSource) -> Self {
        self.modules.push(source);
        self
    }

    /// Reads every `*.wasm` file of a directory (not recursive). The module id is the file
    /// stem; a sibling `<file>.wasm.sig` holds the signature, as 64 raw bytes or 128
    /// hexadecimal digits. Files larger than `max_module_bytes` are refused. The directory is
    /// operator configuration, never derived from attacker input.
    pub fn from_dir(dir: &Path, max_module_bytes: u32) -> Result<Self, LoadError> {
        let io = |path: &Path, e: std::io::Error| LoadError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        };
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| io(dir, e))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "wasm") && p.is_file())
            .collect();
        paths.sort();
        let limit = u64::from(max_module_bytes);
        let mut set = Self::new();
        for path in paths {
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| LoadError::Io {
                    path: path.display().to_string(),
                    message: "file name is not UTF-8".into(),
                })?
                .to_owned();
            let len = std::fs::metadata(&path).map_err(|e| io(&path, e))?.len();
            if len > limit {
                return Err(LoadError::TooLarge {
                    module: id,
                    len: usize::try_from(len).unwrap_or(usize::MAX),
                    max: usize::try_from(limit).unwrap_or(usize::MAX),
                });
            }
            let wasm = std::fs::read(&path).map_err(|e| io(&path, e))?;
            let mut sig_path = path.clone().into_os_string();
            sig_path.push(".sig");
            let sig_path = std::path::PathBuf::from(sig_path);
            let signature = if sig_path.is_file() {
                let raw = std::fs::read(&sig_path).map_err(|e| io(&sig_path, e))?;
                Some(parse_signature_file(&raw))
            } else {
                None
            };
            set.modules.push(ModuleSource {
                id,
                wasm,
                signature,
            });
        }
        Ok(set)
    }
}

/// A signature file holds 64 raw bytes or 128 hex digits (surrounding whitespace ignored).
/// Anything else is passed through and fails verification.
fn parse_signature_file(raw: &[u8]) -> Vec<u8> {
    let trimmed = raw.trim_ascii();
    if trimmed.len() == 128
        && let Ok(bytes) = hex::decode(trimmed)
    {
        return bytes;
    }
    raw.to_vec()
}

/// Description of a loaded module, as returned by
/// [`ScriptHost::modules`](crate::ScriptHost::modules).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub id: String,
    /// SHA-256 of the module bytes, hexadecimal.
    pub sha256: String,
    pub size: usize,
    /// Handler names from the manifest.
    pub handlers: Vec<String>,
    /// SDK or toolchain the module reports.
    pub sdk_version: String,
    /// Hex of the trusted key that verified the signature, if signed.
    pub signed_by: Option<String>,
}

fn func_type_matches(ty: &FuncType, params: &[ValType], results: &[ValType]) -> bool {
    let p: Vec<ValType> = ty.params().collect();
    let r: Vec<ValType> = ty.results().collect();
    p.len() == params.len()
        && r.len() == results.len()
        && p.iter().zip(params).all(|(a, b)| ValType::eq(a, b))
        && r.iter().zip(results).all(|(a, b)| ValType::eq(a, b))
}

/// Checks a compiled module against the ABI: no import at all, the four exports with their
/// exact types, a non-shared 32-bit memory whose initial size fits `max_memory` bytes (the
/// limit the module is described under). Returns that initial size.
pub(crate) fn validate_shape(
    id: &str,
    module: &Module,
    max_memory: usize,
) -> Result<u64, LoadError> {
    if let Some(import) = module.imports().next() {
        return Err(LoadError::ForbiddenImport {
            module: id.to_owned(),
            import: format!("{}::{}", import.module(), import.name()),
        });
    }
    let missing = |export: &str, expected: &str| LoadError::MissingExport {
        module: id.to_owned(),
        export: export.to_owned(),
        expected: expected.to_owned(),
    };

    let initial_memory = match module.get_export(abi::EXPORT_MEMORY) {
        Some(ExternType::Memory(mem)) if !mem.is_shared() && !mem.is_64() => {
            let declared = mem.minimum().saturating_mul(mem.page_size());
            let max = u64::try_from(max_memory).unwrap_or(u64::MAX);
            if declared > max {
                return Err(LoadError::MemoryTooLarge {
                    module: id.to_owned(),
                    declared,
                    max,
                });
            }
            declared
        }
        _ => return Err(missing(abi::EXPORT_MEMORY, "unshared 32-bit memory")),
    };

    let funcs: [(&str, &[ValType], &[ValType], &str); 3] = [
        (
            abi::EXPORT_ALLOC,
            &[ValType::I32],
            &[ValType::I32],
            "func(i32) -> i32",
        ),
        (abi::EXPORT_DESCRIBE, &[], &[ValType::I64], "func() -> i64"),
        (
            abi::EXPORT_INVOKE,
            &[ValType::I32, ValType::I32],
            &[ValType::I64],
            "func(i32, i32) -> i64",
        ),
    ];
    for (name, params, results, expected) in funcs {
        match module.get_export(name) {
            Some(ExternType::Func(ty)) if func_type_matches(&ty, params, results) => {}
            _ => return Err(missing(name, expected)),
        }
    }
    Ok(initial_memory)
}

/// Validates a decoded manifest against host limits.
pub(crate) fn validate_manifest(
    id: &str,
    manifest: &abi::Manifest,
    cfg: &HostConfig,
) -> Result<(), LoadError> {
    let bad = |message: String| LoadError::BadManifest {
        module: id.to_owned(),
        message,
    };
    if manifest.handlers.is_empty() {
        return Err(bad("declares no handler".into()));
    }
    let max = usize::try_from(cfg.max_handlers_per_module).unwrap_or(usize::MAX);
    if manifest.handlers.len() > max {
        return Err(bad(format!(
            "declares {} handlers, limit {max}",
            manifest.handlers.len()
        )));
    }
    let max_len = usize::try_from(cfg.max_handler_name_len).unwrap_or(usize::MAX);
    let mut seen = std::collections::BTreeSet::new();
    for name in &manifest.handlers {
        if name.is_empty() || name.len() > max_len {
            return Err(bad(format!("handler name {name:?} is empty or too long")));
        }
        if !seen.insert(name.as_str()) {
            return Err(bad(format!("handler {name:?} declared twice")));
        }
    }
    Ok(())
}
