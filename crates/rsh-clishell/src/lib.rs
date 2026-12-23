//! `rsh-clishell` — what answers when an attacker reaches a command line on a decoy.
//!
//! Two engines share one terminal front end:
//!
//! * [`cli`] — a **network-OS CLI emulator** driven entirely by a YAML dialect: modes with
//!   templated prompts, a keyword/argument command tree with unique-prefix abbreviation,
//!   ambiguity and incomplete-command errors, `?` help, tab completion, and per-command
//!   actions that render templates over a JSON configuration model, change mode, mutate the
//!   per-actor configuration, ask for a secret, or declare a miss.
//! * [`shell`] — a **Unix-like shell emulator** over a [`shell::ShellFs`] virtual filesystem:
//!   quoting, variables, `;` `&&` `||`, pipes and redirections between built-ins, file and
//!   text utilities, persona-driven identity/process/network commands, download commands
//!   routed through a [`hooks::FetchHook`], and "execution" reported through an
//!   [`hooks::ExecHook`]. Nothing an attacker types is ever executed on the host.
//!
//! * [`cmd`] — a **Windows `cmd.exe` emulator** for webshell sessions over the same
//!   virtual filesystem: `%VAR%` and delayed expansion, `&` `&&` `||`, pipes and
//!   redirections, one-line `if` and `for`, drive letters, and dialect-driven built-ins.
//!
//! [`term`] holds the line discipline (echo, editing keys, history, completion, inline help,
//! paging), and [`session::ShellSession`] glues a terminal to an engine over generic async
//! byte streams so an SSH or telnet engine can attach it.
//!
//! **Evidence, not memory.** Every text an attacker can see — prompts, errors, help layout,
//! pager prompt, echo sequences, command output — comes from dialect data or persona facts.
//! The engines are mechanisms. The only dialects shipped with this crate are small
//! illustrative fixtures under `tests/fixtures/`, marked UNVERIFIED.
//!
//! Anything without a captured or implemented answer goes to a [`hooks::MissHook`]; the
//! default answers with the dialect's own unknown-command text and marks the session
//! `degraded`.
#![forbid(unsafe_code)]

pub mod cli;
pub mod cmd;
pub mod engine;
pub mod error;
pub mod event;
pub mod hooks;
pub mod limits;
pub mod meter;
pub mod raw;
pub mod session;
pub mod shell;
pub mod template;
pub mod term;
pub mod timefmt;

pub use error::{ClishellError, DialectError};
pub use event::{EngineKind, EventRecord, ResponseSource, ShellEvent, ShellObserver};
pub use hooks::Hooks;
pub use limits::Limits;
pub use raw::RawText;
pub use session::{
    Engine, ExecResult, SessionOptions, SessionParams, SessionSummary, ShellSession,
};
