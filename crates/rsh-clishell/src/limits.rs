//! Resource limits. Every byte from the network is hostile: memory and time are bounded.
//!
//! These are **engine safety limits**, not product behaviour. Limits a real product exposes
//! to the attacker (maximum line length, idle timeout…) belong in the dialect; when both
//! exist the smaller one applies.

use serde::{Deserialize, Serialize};

/// Bounds applied to one session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Longest command line accepted by the line editor, in bytes.
    pub max_line_bytes: usize,
    /// Longest line read without a terminal, in bytes: a script piped into a shell has no
    /// line discipline to cut it. The rest of a longer line is dropped, with an anomaly.
    pub max_plain_line_bytes: usize,
    /// Type-ahead buffered while a command runs, in bytes. Excess input is dropped.
    pub max_pending_input: usize,
    /// History entries kept per session.
    pub max_history: usize,
    /// Output of one command line, in bytes, after which output is truncated.
    pub max_output_bytes: usize,
    /// Words in one command line.
    pub max_tokens: usize,
    /// Words in one script file, here-document given to a shell or `sh -c` string.
    pub max_script_tokens: usize,
    /// Simple commands in one command line (including pipeline stages).
    pub max_commands_per_line: usize,
    /// Nesting depth of `sh -c`, `$(…)`, scripts and `source`.
    pub max_nesting: usize,
    /// Simple commands one input line executes in all, scripts and loops included. A line
    /// that reaches it ends like one that used up its work. The default lets a mebibyte
    /// written by `echo`, 32 bytes a command, arrive as one command.
    pub max_script_commands: usize,
    /// Downloads one input line may ask the fetch hook for, background jobs included. A
    /// line that wants more ends like one that used up its work.
    pub max_fetches_per_line: usize,
    /// Work one input line may do, in units of about one byte examined or one small
    /// operation (see [`crate::meter`]). An execution gives the scheduler a turn between
    /// commands and loop rounds, every [`crate::meter::TURN_WORK`] units; one command (an `awk` program, a
    /// pattern over a large file) holds its thread until it ends, so this bound is also the
    /// bound on how long a worker is held.
    pub max_line_work: u64,
    /// Bytes one input line may build (expansions, joins, output, files read).
    pub max_line_memory: u64,
    /// Work a session may do in all; after that it ends.
    pub max_session_work: u64,
    /// Bytes a session may build in all; after that it ends.
    pub max_session_memory: u64,
    /// Template fuel per render (bounds render time and memory, see `minijinja`).
    pub template_fuel: u64,
    /// Largest file the shell reads into memory or writes.
    pub max_file_bytes: usize,
    /// Bytes of a batch file the `cmd` flavour interprets.
    pub max_batch_bytes: usize,
    /// Largest body accepted from a fetch hook.
    pub max_fetch_bytes: usize,
    /// Paths produced by one glob expansion.
    pub max_glob_matches: usize,
    /// Serialized size of the per-actor configuration model; mutations beyond it are refused.
    pub max_config_bytes: usize,
    /// Command lines per session, after which the session ends.
    pub max_commands_per_session: u64,
    /// Upper bound of one artificial delay, in milliseconds.
    pub max_delay_ms: u64,
    /// Components in a virtual path.
    pub max_path_depth: usize,
    /// Bytes in one path component.
    pub max_name_bytes: usize,
    /// Session ends after this many seconds without input (`None`: never).
    pub idle_timeout_secs: Option<u64>,
    /// Shell variables per session; assignments to new names beyond this are dropped.
    pub max_variables: usize,
    /// Bytes of one shell variable value (longer values are cut).
    pub max_variable_bytes: usize,
    /// Bytes all variables and arrays of a shell may hold together; assignments that would
    /// grow past it are dropped.
    pub max_variable_memory: usize,
    /// Elements of one shell array.
    pub max_array_elements: usize,
    /// Nesting of compound commands and of `${…}` words at parse time, and of arithmetic
    /// expressions.
    pub max_syntax_depth: usize,
    /// Run-time nesting of compound commands and function calls together.
    pub max_call_depth: usize,
    /// Stack one execution may use before nesting is refused as at `max_call_depth`
    /// (`awk`, which may run at the bottom of that, gets an eighth more). The threads that
    /// run sessions need this and a quarter again; tokio's default of 2 MiB is enough.
    pub max_stack_bytes: usize,
    /// Shell functions defined per session.
    pub max_functions: usize,
    /// Background jobs remembered per session.
    pub max_jobs: usize,
    /// Words one brace expansion may produce.
    pub max_brace_expansion: usize,
    /// Total artificial delay of one command line; later delays are dropped.
    pub max_line_delay_ms: u64,
    /// Entries one recursive command (`cp -r`, `chmod -R`, `ls -R`, `grep -r`) visits.
    pub max_tree_entries: usize,
    /// Statements, expressions and records one `awk` run evaluates.
    pub max_awk_steps: u64,
    /// Elements of one `awk` array (and fields of one record, and variables).
    pub max_awk_entries: usize,
    /// Bytes one `awk` run holds in variables, arrays and the current record.
    pub max_awk_memory: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_line_bytes: 4096,
            max_plain_line_bytes: 1024 * 1024,
            max_pending_input: 64 * 1024,
            max_history: 500,
            max_output_bytes: 1024 * 1024,
            max_tokens: 8192,
            max_script_tokens: 256 * 1024,
            max_commands_per_line: 2048,
            max_nesting: 8,
            max_script_commands: 65_536,
            max_fetches_per_line: 128,
            max_line_work: 32_000_000,
            max_line_memory: 64 * 1024 * 1024,
            max_session_work: 1_000_000_000,
            max_session_memory: 4 * 1024 * 1024 * 1024,
            template_fuel: 2_000_000,
            max_file_bytes: 16 * 1024 * 1024,
            max_batch_bytes: 64 * 1024,
            max_fetch_bytes: 16 * 1024 * 1024,
            max_glob_matches: 1024,
            max_config_bytes: 4 * 1024 * 1024,
            max_commands_per_session: 50_000,
            max_delay_ms: 30_000,
            max_path_depth: 64,
            max_name_bytes: 255,
            idle_timeout_secs: Some(1800),
            max_variables: 1024,
            max_variable_bytes: 256 * 1024,
            max_variable_memory: 4 * 1024 * 1024,
            max_array_elements: 4096,
            max_syntax_depth: 32,
            max_call_depth: 32,
            max_stack_bytes: 1536 * 1024,
            max_functions: 256,
            max_jobs: 64,
            max_brace_expansion: 4096,
            max_line_delay_ms: 600_000,
            max_tree_entries: 10_000,
            max_awk_steps: 1_000_000,
            max_awk_entries: 100_000,
            max_awk_memory: 32 * 1024 * 1024,
        }
    }
}
