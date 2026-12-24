//! Unix-like shell emulator over a virtual filesystem.
//!
//! [`ShellDialect`] (YAML) holds everything an attacker sees; [`ShellEngine`] implements
//! the mechanisms: [`syntax`] parses command lines, the engine expands words (variables,
//! `~`, `$(…)`, globs), wires pipelines and redirections between built-ins, and answers each
//! command from a built-in, a captured template, or the miss hook. Files live in a
//! [`ShellFs`]; nothing typed is ever run on the host.

mod accounts;
pub mod arith;
pub mod awk;
pub mod brace;
pub mod builtins;
mod datearg;
pub mod dialect;
mod dumps;
pub mod engine;
mod expand;
mod fds;
mod find;
pub mod fs;
mod input;
mod interp;
mod introspect;
pub mod ls;
mod more;
pub mod net;
mod octets;
mod openssl;
pub mod printf;
mod procfs;
mod programs;
mod scope;
mod sed;
mod stack;
pub mod syntax;
mod sys;
pub mod text;
mod textutil;
mod tools;
mod unrun;
pub mod vars;

pub use dialect::{
    BUILTINS, CommandSpec, CompiledShell, ComputedVars, EchoSpec, ExecSpec, Interpreter, LsSort,
    LsSpec, ScriptMode, ShellDialect, Variant,
};
pub use engine::{GrEntry, PwEntry, ShellEngine, ShellPersona, fnmatch};
pub use fs::{
    Appended, Creator, DirEntry, FileKind, FileMeta, FsEntrySpec, FsError, FsSpec, MemFs,
    PathError, ShellFs, VPath, attribute,
};
pub use input::StdinKind;
