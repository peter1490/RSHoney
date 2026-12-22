//! Unix-like shell emulator over a virtual filesystem.
//!
//! [`ShellDialect`] (YAML) holds everything an attacker sees; [`ShellEngine`] implements
//! the mechanisms: [`syntax`] parses command lines, the engine expands words (variables,
//! `~`, `$(…)`, globs), wires pipelines and redirections between built-ins, and answers each
//! command from a built-in, a captured template, or the miss hook. Files live in a
//! [`ShellFs`]; nothing typed is ever run on the host.

pub mod arith;
pub mod awk;
pub mod brace;
pub mod builtins;
pub mod dialect;
pub mod engine;
mod expand;
mod fds;
pub mod fs;
mod input;
mod interp;
pub mod ls;
pub mod net;
mod octets;
pub mod printf;
mod scope;
mod stack;
pub mod syntax;
pub mod text;
mod tools;
mod unrun;
pub mod vars;

pub use dialect::{
    BUILTINS, CommandSpec, CompiledShell, EchoSpec, ExecSpec, LsSort, LsSpec, ScriptMode,
    ShellDialect, Variant,
};
pub use engine::{GrEntry, PwEntry, ShellEngine, ShellPersona, fnmatch};
pub use fs::{
    Appended, Creator, DirEntry, FileKind, FileMeta, FsEntrySpec, FsError, FsSpec, MemFs,
    PathError, ShellFs, VPath, attribute,
};
pub use input::StdinKind;
