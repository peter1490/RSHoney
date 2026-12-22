//! A Windows `cmd.exe` emulator for webshell and remote-shell sessions, over the same
//! [`ShellFs`](crate::shell::ShellFs) virtual filesystem as the Unix shell.
//!
//! Mechanisms: `%VAR%` expansion (with `:~start,len` and `:old=new`) before parsing,
//! delayed `!VAR!` expansion at execution (`cmd /v:on` or the dialect's default), quoting
//! and `^` escapes, `&` `&&` `||`, pipes, `<` `>` `>>` `2>` `2>&1` and `nul`, `( … )`
//! groups, `if` (`exist`, `defined`, `errorlevel`, `==`, `EQU`…, `/i`, `not`, `else`) and
//! `for` (plain, `/d`, `/r`, `/l`, `/f` over files, strings and command output), `cmd /c`
//! child shells, batch files (labels, `goto`, `call`, `shift`, `setlocal`, `%1` and `%~dp0`),
//! `pushd`/`popd`, hidden, system and read-only attributes, Tab completion, and drive
//! letters mapped by the dialect onto virtual directories with case-insensitive lookup.
//!
//! Nothing runs: a file that is executed raises an `ExecutionAttempt` and asks the exec hook,
//! and `certutil`, `bitsadmin` and `powershell` only report URLs to the fetch hook.
//!
//! Every text the attacker sees — prompt, banner, errors, `dir` layout, identity and
//! inventory output — comes from a [`CmdDialect`] and the [`CmdPersona`] facts. The only
//! dialect shipped is the illustrative fixture `tests/fixtures/illustrative-cmd.yaml`,
//! marked UNVERIFIED.

mod batch;
mod builtins;
pub mod dialect;
pub mod engine;
mod fetch;
mod files;
pub mod parse;
mod tools;

pub use dialect::{CMD_BUILTINS, CmdDialect, CmdPersona, CompiledCmd};
pub use engine::CmdEngine;
