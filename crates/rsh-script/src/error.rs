//! Typed errors. Every trap and limit violation ends up here; nothing panics.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Why a call failed. Plain data, serialisable, so the profile runtime can record it.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScriptError {
    #[error("no module {module:?} is loaded")]
    UnknownModule { module: String },
    #[error("module {module:?} has no handler {handler:?}")]
    UnknownHandler { module: String, handler: String },
    #[error("encoded call is {len} bytes, limit {max}")]
    InputTooLarge { len: usize, max: usize },
    #[error("could not encode the call: {message}")]
    Encode { message: String },
    #[error("CPU bound exceeded (fuel exhausted)")]
    CpuLimit,
    #[error("wall-clock bound exceeded")]
    Timeout,
    #[error("memory bound exceeded")]
    MemoryLimit,
    #[error("handler trapped: {message}")]
    Trap { message: String },
    #[error("instantiation failed: {message}")]
    Instantiation { message: String },
    #[error("module broke the ABI: {message}")]
    AbiViolation { message: String },
    #[error("handler output is {len} bytes, limit {max}")]
    OutputTooLarge { len: usize, max: usize },
    #[error("malformed handler output: {message}")]
    MalformedOutput { message: String },
    #[error("handler output rejected by host policy: {message}")]
    InvalidOutput { message: String },
    #[error("handler reported failure: {reason}")]
    HandlerFailed { reason: String },
    #[error("host failure: {message}")]
    Internal { message: String },
}

impl ScriptError {
    /// Short stable label, used as a metrics key.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::UnknownModule { .. } => "unknown_module",
            Self::UnknownHandler { .. } => "unknown_handler",
            Self::InputTooLarge { .. } => "input_too_large",
            Self::Encode { .. } => "encode",
            Self::CpuLimit => "cpu_limit",
            Self::Timeout => "timeout",
            Self::MemoryLimit => "memory_limit",
            Self::Trap { .. } => "trap",
            Self::Instantiation { .. } => "instantiation",
            Self::AbiViolation { .. } => "abi_violation",
            Self::OutputTooLarge { .. } => "output_too_large",
            Self::MalformedOutput { .. } => "malformed_output",
            Self::InvalidOutput { .. } => "invalid_output",
            Self::HandlerFailed { .. } => "handler_failed",
            Self::Internal { .. } => "internal",
        }
    }
}

/// Why a module or module set could not be loaded. Loading is all-or-nothing: on error the
/// previously active set stays in place.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LoadError {
    #[error("invalid host configuration: {message}")]
    Config { message: String },
    #[error("module {module:?} is {len} bytes, limit {max}")]
    TooLarge {
        module: String,
        len: usize,
        max: usize,
    },
    #[error("module {module:?} is not signed and signatures are required")]
    SignatureMissing { module: String },
    #[error("module {module:?} signature does not verify against any trusted key")]
    SignatureInvalid { module: String },
    #[error("module {module:?} does not compile: {message}")]
    Compile { module: String, message: String },
    #[error("module {module:?} imports {import:?}; handler modules may import nothing")]
    ForbiddenImport { module: String, import: String },
    #[error("module {module:?} lacks export {export:?} of type {expected}")]
    MissingExport {
        module: String,
        export: String,
        expected: String,
    },
    #[error("module {module:?} declares {declared} bytes of initial memory, limit {max}")]
    MemoryTooLarge {
        module: String,
        declared: u64,
        max: u64,
    },
    #[error("module {module:?} failed to describe itself: {error}")]
    Describe { module: String, error: ScriptError },
    #[error("module {module:?} has an invalid manifest: {message}")]
    BadManifest { module: String, message: String },
    #[error("module id {module:?} appears twice in the set")]
    DuplicateModule { module: String },
    #[error("cannot read {path}: {message}")]
    Io { path: String, message: String },
}
