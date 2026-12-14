//! Network-OS CLI emulator, data-driven by a YAML [`CliDialect`].
//!
//! A dialect declares modes (each with a prompt template and a command tree), error texts,
//! help and completion layouts, and the terminal line discipline. The engine resolves each
//! line against the tree of the current mode with unique-prefix abbreviation and typed
//! arguments, then runs the matched node's actions: render a template over the configuration
//! model and persona facts, change mode, mutate the per-actor configuration, prompt for and
//! check a secret, or declare a miss.

mod dialect;
mod engine;

pub use dialect::{
    Action, AmbiguousCompletion, ArgSpec, ArgType, AskSpec, AuthSpec, CaretRule, CliDialect,
    CliErrors, CommandNode, CompiledCli, CompletionSpec, EnterSpec, ExitAtRoot, FilterCommand,
    FilterOp, FilterSpec, HelpSpec, IfSpec, KeyRef, KeySource, MatchingSpec, ModeSpec, MutateSpec,
    PathElem, TerminalAction, ValueKind, VarSpec, VarValue,
};
pub use engine::{CliEngine, CliPersona, json_append, json_get, json_set, json_unset};
