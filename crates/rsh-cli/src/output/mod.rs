//! Output: `--output table|json|jsonl` on stdout, messages on stderr.
//!
//! JSON output is the API's JSON, exact ([`json::reencode`]). Table output and every message
//! are escaped for the terminal ([`sanitize`]).

pub mod json;
pub mod sanitize;
pub mod table;

use std::io::Write;

use serde::Serialize;
use serde_json::Value;

use crate::exit::CliError;
use table::Table;

/// Output format of stdout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Aligned columns for people (strings escaped, long cells clipped unless `--wide`).
    #[default]
    Table,
    /// The API's JSON, indented.
    Json,
    /// One JSON document per line (one per row for lists).
    Jsonl,
}

/// The two output streams and the chosen format.
pub struct Out<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    /// Format of stdout.
    pub format: OutputFormat,
    /// Do not clip table cells.
    pub wide: bool,
}

fn io_err(e: std::io::Error) -> CliError {
    CliError::local(format!("cannot write the output: {}", e.kind()))
}

impl<'a> Out<'a> {
    /// Wraps the streams.
    pub fn new(
        out: &'a mut dyn Write,
        err: &'a mut dyn Write,
        format: OutputFormat,
        wide: bool,
    ) -> Self {
        Self {
            out,
            err,
            format,
            wide,
        }
    }

    /// Writes text that is already safe to stdout.
    pub fn raw(&mut self, s: &str) -> Result<(), CliError> {
        self.out.write_all(s.as_bytes()).map_err(io_err)
    }

    /// Writes a line that is already safe to stdout.
    pub fn line(&mut self, s: &str) -> Result<(), CliError> {
        self.raw(s)?;
        self.raw("\n")
    }

    /// Prints a JSON body as JSON (indented for `json`, one line otherwise).
    pub fn json_body(&mut self, body: &[u8]) -> Result<(), CliError> {
        let pretty = self.format != OutputFormat::Jsonl;
        let s = json::reencode(body, pretty).map_err(|e| CliError::Network(e.to_string()))?;
        self.line(&s)
    }

    /// Prints a value as JSON in the chosen JSON layout.
    pub fn json_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), CliError> {
        let pretty = self.format != OutputFormat::Jsonl;
        let s = json::to_safe_json(v, pretty);
        self.line(&s)
    }

    /// Prints a table.
    pub fn table(&mut self, t: &Table) -> Result<(), CliError> {
        let max = if self.wide {
            None
        } else {
            Some(table::DEFAULT_CELL_WIDTH)
        };
        let s = t.render(max);
        self.raw(&s)
    }

    /// Prints a value as a table (key/value for an object, generic columns for an array).
    pub fn value_table(&mut self, v: &Value) -> Result<(), CliError> {
        let t = match v {
            Value::Array(items) => table::generic(items),
            other => table::key_values(other),
        };
        self.table(&t)
    }

    /// Writes a message to stderr, escaped. Write failures on stderr are ignored.
    pub fn note(&mut self, msg: &str) {
        let _ = writeln!(self.err, "{}", sanitize::sanitize(msg));
    }

    /// Writes text that is already safe to stderr.
    pub fn note_raw(&mut self, msg: &str) {
        let _ = writeln!(self.err, "{msg}");
    }

    /// Writes a JSON value on one line to stderr.
    pub fn note_json<T: Serialize + ?Sized>(&mut self, v: &T) {
        let s = json::to_safe_json(v, false);
        let _ = writeln!(self.err, "{s}");
    }

    /// Whether stdout gets JSON.
    pub fn is_json(&self) -> bool {
        self.format != OutputFormat::Table
    }

    /// Flushes both streams.
    pub fn flush(&mut self) {
        let _ = self.out.flush();
        let _ = self.err.flush();
    }
}
