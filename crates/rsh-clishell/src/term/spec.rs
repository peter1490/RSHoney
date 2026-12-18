//! Serde description of a terminal line discipline.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::DialectError;
use crate::event::TermSize;

/// What a key sequence does in the line editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditAction {
    /// Submit the line.
    Submit,
    /// Delete the character before the cursor.
    Erase,
    /// Delete the character under the cursor.
    DeleteForward,
    /// Delete the whole line.
    KillLine,
    /// Delete from the cursor to the end of the line.
    KillToEnd,
    /// Delete the word before the cursor.
    KillWord,
    Left,
    Right,
    Home,
    End,
    HistoryPrev,
    HistoryNext,
    /// Ask the engine to complete the word before the cursor.
    Complete,
    /// Ask the engine for inline help (`?` on network CLIs).
    Help,
    /// Redraw the prompt and line (after printing [`EditorTexts::redraw`]).
    Redraw,
    Interrupt,
    Eof,
    Suspend,
    /// Swallow the key silently.
    Ignore,
    /// Ring the bell.
    Bell,
    /// Insert the key literally.
    Insert,
}

/// What to do with a key sequence that is not in the keymap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownKey {
    #[default]
    Drop,
    Bell,
    Insert,
}

/// `^D` on an empty line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EofOnEmpty {
    /// End the session after printing [`EditorTexts::eof`].
    #[default]
    Logout,
    Ignore,
    Bell,
}

/// `^D` on a non-empty line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EofOnNonEmpty {
    #[default]
    DeleteForward,
    Ignore,
    Bell,
}

/// Byte strings the editor prints. All are dialect data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EditorTexts {
    /// Echoed to erase the character before the cursor at the end of the line.
    pub erase: String,
    /// Moves the cursor one column left.
    pub left: String,
    /// The bell.
    pub bell: String,
    /// Printed on interrupt, before the next prompt.
    pub interrupt: String,
    /// Printed on end-of-file at an empty line, before the session ends.
    pub eof: String,
    /// Printed on suspend.
    pub suspend: String,
    /// Echoed when help is requested, before the help text.
    pub help: String,
    /// Printed before a redraw (for example a clear-screen sequence).
    pub redraw: String,
}

/// History behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistorySpec {
    pub enabled: bool,
    /// Do not store a line equal to the previous one.
    pub skip_duplicates: bool,
    /// Do not store lines starting with a space.
    pub skip_space_prefixed: bool,
    /// One history per CLI mode (each configuration mode recalls only its own lines).
    pub per_mode: bool,
}

impl Default for HistorySpec {
    fn default() -> Self {
        Self {
            enabled: true,
            skip_duplicates: true,
            skip_space_prefixed: false,
            per_mode: false,
        }
    }
}

/// A key the pager does not know.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PagerOther {
    #[default]
    Quit,
    NextPage,
    NextLine,
    Ignore,
}

/// `--More--` style pager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagerSpec {
    /// Prompt shown when a page is full.
    pub prompt: String,
    /// Written after a key is pressed, to remove the prompt.
    pub erase: String,
    /// Keys that show the next page.
    pub next_page: Vec<u8>,
    /// Keys that show one more line.
    pub next_line: Vec<u8>,
    /// Keys that stop the output.
    pub quit: Vec<u8>,
    /// Any other key.
    #[serde(default)]
    pub other: PagerOther,
    /// Printed after `erase` when the output is stopped.
    #[serde(default)]
    pub quit_text: String,
    /// Rows kept free for the prompt (page length = terminal rows − this).
    #[serde(default = "one")]
    pub reserve_rows: u16,
}

fn one() -> u16 {
    1
}

fn yes() -> bool {
    true
}

/// A terminal line discipline, as observed on the reference system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSpec {
    /// Echo typed characters (with a PTY).
    #[serde(default = "yes")]
    pub echo: bool,
    /// Written for each `\n` of output when a PTY is present.
    pub newline: String,
    /// Echoed when a line is submitted.
    pub submit_echo: String,
    /// Bytes swallowed when they directly follow a CR that submitted a line (CR LF, CR NUL).
    #[serde(default)]
    pub swallow_after_cr: Vec<u8>,
    /// Key sequence → action. Printable keys not listed are inserted.
    pub keymap: IndexMap<String, EditAction>,
    #[serde(default)]
    pub texts: EditorTexts,
    #[serde(default)]
    pub history: HistorySpec,
    #[serde(default)]
    pub eof_on_empty: EofOnEmpty,
    #[serde(default)]
    pub eof_on_non_empty: EofOnNonEmpty,
    /// Ring the bell when erasing at column 0 or moving past either end.
    #[serde(default)]
    pub bell_at_edges: bool,
    /// Unknown control characters and escape sequences.
    #[serde(default)]
    pub unknown_key: UnknownKey,
    /// The product's own line-length limit, if it has one.
    #[serde(default)]
    pub max_line: Option<usize>,
    /// Pager, if the product has one.
    #[serde(default)]
    pub pager: Option<PagerSpec>,
    /// Size assumed when the client sent none.
    pub default_size: TermSize,
    /// Print the prompt even without a PTY.
    #[serde(default)]
    pub prompt_without_pty: bool,
}

impl TerminalSpec {
    /// Keymap as byte sequences.
    pub fn compiled_keymap(&self) -> Vec<(Vec<u8>, EditAction)> {
        self.keymap
            .iter()
            .map(|(k, a)| (k.as_bytes().to_vec(), *a))
            .collect()
    }

    /// Checks internal consistency.
    pub fn validate(&self, location: &str) -> Result<(), DialectError> {
        for k in self.keymap.keys() {
            if k.is_empty() || k.len() > 16 {
                return Err(DialectError::new(
                    format!("{location}.keymap"),
                    format!("key sequence {k:?} must be 1 to 16 bytes"),
                ));
            }
        }
        if !self
            .keymap
            .values()
            .any(|a| matches!(a, EditAction::Submit))
        {
            return Err(DialectError::new(
                format!("{location}.keymap"),
                "no key submits a line",
            ));
        }
        if self.default_size.rows == 0 || self.default_size.cols == 0 {
            return Err(DialectError::new(
                format!("{location}.default_size"),
                "must be non-zero",
            ));
        }
        Ok(())
    }
}
