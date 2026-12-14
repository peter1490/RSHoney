//! `--More--` pager.

use super::spec::{PagerOther, PagerSpec};
use super::translate_newlines;

/// What a key did to the pager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagerStep {
    /// More output was written; the pager may be waiting again.
    Continued,
    /// Output stopped by the user.
    Quit,
    /// Key ignored; still waiting.
    Ignored,
}

/// Pages one block of output.
#[derive(Debug)]
pub struct Pager<'a> {
    spec: &'a PagerSpec,
    newline: Vec<u8>,
    lines: Vec<&'a [u8]>,
    pos: usize,
    cols: usize,
    page_rows: usize,
    waiting: bool,
}

impl<'a> Pager<'a> {
    /// A pager over `text` (with `\n` line ends), for a terminal of `rows` × `cols`.
    pub fn new(spec: &'a PagerSpec, newline: &[u8], text: &'a [u8], rows: u16, cols: u16) -> Self {
        let mut lines: Vec<&[u8]> = text.split_inclusive(|b| *b == b'\n').collect();
        if lines.is_empty() {
            lines.push(b"");
        }
        let page_rows = usize::from(rows.saturating_sub(spec.reserve_rows)).max(1);
        Self {
            spec,
            newline: newline.to_vec(),
            lines,
            pos: 0,
            cols: usize::from(cols).max(1),
            page_rows,
            waiting: false,
        }
    }

    /// Whether the pager waits for a key.
    pub fn waiting(&self) -> bool {
        self.waiting
    }

    fn rows_of(&self, line: &[u8]) -> usize {
        let visible = line.iter().filter(|b| **b != b'\n' && **b != b'\r').count();
        visible.div_ceil(self.cols).max(1)
    }

    /// Writes up to `rows` screen rows of output; if output remains, writes the prompt and
    /// starts waiting.
    pub fn emit(&mut self, rows: usize, out: &mut Vec<u8>) {
        let mut used = 0usize;
        while let Some(line) = self.lines.get(self.pos) {
            let r = self.rows_of(line);
            if used > 0 && used + r > rows {
                break;
            }
            out.extend_from_slice(&translate_newlines(line, &self.newline));
            used += r;
            self.pos += 1;
        }
        self.waiting = self.pos < self.lines.len();
        if self.waiting {
            out.extend_from_slice(self.spec.prompt.as_bytes());
        }
    }

    /// Writes the first page.
    pub fn start(&mut self, out: &mut Vec<u8>) {
        self.emit(self.page_rows, out);
    }

    /// Handles a key while waiting.
    pub fn key(&mut self, b: u8, out: &mut Vec<u8>) -> PagerStep {
        if !self.waiting {
            return PagerStep::Ignored;
        }
        let action = if self.spec.next_page.contains(&b) {
            PagerOther::NextPage
        } else if self.spec.next_line.contains(&b) {
            PagerOther::NextLine
        } else if self.spec.quit.contains(&b) {
            PagerOther::Quit
        } else {
            self.spec.other
        };
        match action {
            PagerOther::Ignore => PagerStep::Ignored,
            PagerOther::Quit => {
                out.extend_from_slice(self.spec.erase.as_bytes());
                out.extend_from_slice(self.spec.quit_text.as_bytes());
                self.waiting = false;
                PagerStep::Quit
            }
            PagerOther::NextPage => {
                out.extend_from_slice(self.spec.erase.as_bytes());
                self.emit(self.page_rows, out);
                PagerStep::Continued
            }
            PagerOther::NextLine => {
                out.extend_from_slice(self.spec.erase.as_bytes());
                self.emit(1, out);
                PagerStep::Continued
            }
        }
    }
}
