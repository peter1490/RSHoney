//! A small model of the terminal a twin's shell draws on: where the cursor is and what each
//! line holds. Only what a line editor uses is followed (cursor movement, erasing, inserting,
//! scrolling, wrapping, the alternate screen); colours, titles and the rest are ignored.
//!
//! The bytes come from the twin, which the intruder controls: the size is clamped, there is
//! no scrollback, and every count taken from a sequence is bounded by the screen. A few bytes
//! can still make the screen do much (erase it, insert lines): what each operation touched is
//! counted, so that the reader can stop when the bytes do not account for it.

use std::collections::VecDeque;

use unicode_width::UnicodeWidthChar;

/// Largest screen modelled. A larger terminal is followed as if it were this size.
pub(super) const MAX_COLS: u16 = 500;
/// Most rows modelled.
pub(super) const MAX_ROWS: u16 = 200;

/// The cell to the right of a wide character.
const SPACER: char = '\0';

#[derive(Clone, Debug)]
struct Row {
    /// Which line of text this is, kept while the screen scrolls.
    id: u64,
    cells: Vec<char>,
    /// The text goes on in the row below.
    wrapped: bool,
}

/// A logical line: the rows one line of text takes on the screen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LogicalLine {
    /// The identifiers of its rows, top first.
    pub rows: Vec<u64>,
    /// Its text, trailing blanks removed.
    pub text: String,
    /// The text of its rows, one string each, as wide as the screen.
    parts: Vec<String>,
}

impl LogicalLine {
    /// The text before column `col` of row `id`, trailing blanks kept: the prompt, when the
    /// cursor stands there.
    pub fn text_to(&self, id: u64, col: usize) -> Option<String> {
        let at = self.rows.iter().position(|r| *r == id)?;
        let mut out: String = self.parts.iter().take(at).map(String::as_str).collect();
        out.extend(self.parts.get(at)?.chars().take(col));
        out.retain(|c| c != SPACER);
        Some(out)
    }

    /// The text from column `col` of the row `id` to the end, or `None` when the row is not
    /// part of this line.
    pub fn text_from(&self, id: u64, col: usize) -> Option<String> {
        let at = self.rows.iter().position(|r| *r == id)?;
        let mut out: String = self.parts.get(at)?.chars().skip(col).collect();
        for part in self.parts.iter().skip(at.saturating_add(1)) {
            out.push_str(part);
        }
        out.retain(|c| c != SPACER);
        out.truncate(out.trim_end().len());
        Some(out)
    }
}

/// Where the cursor is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Position {
    /// The row's identifier.
    pub row: u64,
    /// The column.
    pub col: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct Saved {
    row: usize,
    col: usize,
}

/// The screen.
#[derive(Debug)]
pub(super) struct Screen {
    cols: usize,
    rows: VecDeque<Row>,
    row: usize,
    col: usize,
    /// The last column was written: the next character wraps first.
    pending_wrap: bool,
    saved: Saved,
    /// Scroll region, rows `top..=bottom`.
    top: usize,
    bottom: usize,
    next_id: u64,
    /// The main screen while the alternate one is shown.
    main: Option<(VecDeque<Row>, usize, usize)>,
    last: char,
    /// Lines that have scrolled off the top since the start.
    scrolled: u64,
    /// Cells and rows touched since it was last asked.
    work: u64,
}

fn count(n: u16, most: usize) -> usize {
    usize::from(n.max(1)).min(most)
}

impl Screen {
    pub fn new(cols: u16, rows: u16) -> Self {
        let cols = usize::from(cols.clamp(2, MAX_COLS));
        let height = usize::from(rows.clamp(1, MAX_ROWS));
        let mut screen = Self {
            cols,
            rows: VecDeque::with_capacity(height),
            row: 0,
            col: 0,
            pending_wrap: false,
            saved: Saved::default(),
            top: 0,
            bottom: height.saturating_sub(1),
            next_id: 0,
            main: None,
            last: ' ',
            scrolled: 0,
            work: 0,
        };
        for _ in 0..height {
            let row = screen.blank();
            screen.rows.push_back(row);
        }
        screen
    }

    fn touch(&mut self, cells: usize) {
        self.work = self
            .work
            .saturating_add(u64::try_from(cells).unwrap_or(u64::MAX));
    }

    /// What was touched since the last call, in cells and rows.
    pub fn take_work(&mut self) -> u64 {
        std::mem::take(&mut self.work)
    }

    fn blank(&mut self) -> Row {
        self.touch(self.cols);
        self.next_id = self.next_id.saturating_add(1);
        Row {
            id: self.next_id,
            cells: vec![' '; self.cols],
            wrapped: false,
        }
    }

    /// The rows of the screen.
    pub fn height(&self) -> usize {
        self.rows.len()
    }

    pub fn cursor(&self) -> Position {
        Position {
            row: self.rows.get(self.row).map_or(0, |r| r.id),
            col: if self.pending_wrap {
                self.col.saturating_add(1)
            } else {
                self.col
            },
        }
    }

    /// The row the cursor is on, counted from the top of the screen.
    pub fn cursor_row(&self) -> usize {
        self.row
    }

    pub fn scrolled(&self) -> u64 {
        self.scrolled
    }

    pub fn alternate(&self) -> bool {
        self.main.is_some()
    }

    fn row_text(row: &Row) -> String {
        row.cells.iter().collect()
    }

    /// The logical line the cursor is on.
    pub fn logical_line(&mut self) -> LogicalLine {
        let mut first = self.row;
        while first > 0
            && self
                .rows
                .get(first.saturating_sub(1))
                .is_some_and(|r| r.wrapped)
        {
            first -= 1;
        }
        let mut line = LogicalLine::default();
        for row in self.rows.iter().skip(first) {
            line.rows.push(row.id);
            line.parts.push(Self::row_text(row));
            if !row.wrapped {
                break;
            }
        }
        self.touch(line.rows.len().saturating_mul(self.cols));
        line.text = line.parts.concat();
        line.text.retain(|c| c != SPACER);
        line.text.truncate(line.text.trim_end().len());
        line
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let cols = usize::from(cols.clamp(2, MAX_COLS));
        let height = usize::from(rows.clamp(1, MAX_ROWS));
        if cols == self.cols && height == self.height() {
            return;
        }
        self.touch(
            height
                .max(self.height())
                .saturating_mul(cols.max(self.cols)),
        );
        let narrower_or_wider = cols != self.cols;
        self.cols = cols;
        let mut shown = std::mem::take(&mut self.rows);
        let mut at = self.row;
        let gone = self.fit(&mut shown, &mut at, height, narrower_or_wider);
        self.rows = shown;
        self.row = at;
        self.scrolled = self.scrolled.saturating_add(gone);
        // The screen behind the alternate one changes size with it.
        if let Some((mut main, mut row, col)) = self.main.take() {
            self.fit(&mut main, &mut row, height, narrower_or_wider);
            self.main = Some((main, row, col.min(cols.saturating_sub(1))));
        }
        self.top = 0;
        self.bottom = height.saturating_sub(1);
        self.col = self.col.min(cols.saturating_sub(1));
        self.pending_wrap = false;
    }

    /// Gives `rows`, whose cursor is on row `at`, the screen's width and `height` rows; how
    /// many rows left at the top.
    fn fit(
        &mut self,
        rows: &mut VecDeque<Row>,
        at: &mut usize,
        height: usize,
        rewidth: bool,
    ) -> u64 {
        let mut gone = 0;
        if rewidth {
            for row in rows.iter_mut() {
                row.cells.resize(self.cols, ' ');
                row.wrapped = false;
            }
        }
        while rows.len() > height {
            // Rows above the cursor go first, as a terminal scrolls them away.
            if *at > 0 {
                rows.pop_front();
                *at -= 1;
                gone += 1;
            } else {
                rows.pop_back();
            }
        }
        while rows.len() < height {
            let row = self.blank();
            rows.push_back(row);
        }
        *at = (*at).min(height.saturating_sub(1));
        gone
    }

    fn scroll_up(&mut self, n: usize) {
        for _ in 0..n {
            let row = self.blank();
            self.touch(1);
            if self.top == 0 && self.bottom.saturating_add(1) >= self.height() {
                self.rows.pop_front();
                self.rows.push_back(row);
                self.scrolled = self.scrolled.saturating_add(1);
            } else if self.rows.remove(self.top).is_some() {
                // The rows between are moved.
                self.touch(self.height());
                self.rows.insert(self.bottom.min(self.rows.len()), row);
            }
        }
    }

    fn scroll_down(&mut self, n: usize) {
        for _ in 0..n {
            let row = self.blank();
            self.touch(self.height());
            if self.rows.remove(self.bottom).is_some() {
                self.rows.insert(self.top.min(self.rows.len()), row);
            }
        }
    }

    pub fn line_feed(&mut self) {
        self.pending_wrap = false;
        if self.row == self.bottom {
            self.scroll_up(1);
        } else if self.row.saturating_add(1) < self.height() {
            self.row += 1;
        }
    }

    pub fn reverse_line_feed(&mut self) {
        self.pending_wrap = false;
        if self.row == self.top {
            self.scroll_down(1);
        } else {
            self.row = self.row.saturating_sub(1);
        }
    }

    pub fn print(&mut self, c: char) {
        let width = match c.width() {
            Some(0) | None => return,
            Some(w) => w.min(2),
        };
        if self.pending_wrap || self.col.saturating_add(width) > self.cols {
            if let Some(row) = self.rows.get_mut(self.row) {
                row.wrapped = true;
            }
            self.col = 0;
            self.line_feed();
        }
        let col = self.col;
        self.touch(width);
        if let Some(row) = self.rows.get_mut(self.row) {
            if let Some(cell) = row.cells.get_mut(col) {
                *cell = c;
            }
            if width == 2
                && let Some(cell) = row.cells.get_mut(col.saturating_add(1))
            {
                *cell = SPACER;
            }
        }
        self.last = c;
        let next = col.saturating_add(width);
        if next >= self.cols {
            self.col = self.cols.saturating_sub(1);
            self.pending_wrap = true;
        } else {
            self.col = next;
        }
    }

    /// `CSI n b`: the last character again, a row of it at most.
    pub fn repeat(&mut self, n: u16) {
        let c = self.last;
        for _ in 0..count(n, self.cols) {
            self.print(c);
        }
    }

    pub fn carriage_return(&mut self) {
        self.col = 0;
        self.pending_wrap = false;
    }

    pub fn backspace(&mut self) {
        self.col = self.col.saturating_sub(1);
        self.pending_wrap = false;
    }

    pub fn tab(&mut self) {
        let next = (self.col / 8).saturating_add(1).saturating_mul(8);
        self.col = next.min(self.cols.saturating_sub(1));
    }

    pub fn up(&mut self, n: u16) {
        self.row = self.row.saturating_sub(count(n, self.height()));
        self.pending_wrap = false;
    }

    pub fn down(&mut self, n: u16) {
        self.row = self
            .row
            .saturating_add(count(n, self.height()))
            .min(self.height().saturating_sub(1));
        self.pending_wrap = false;
    }

    pub fn right(&mut self, n: u16) {
        self.col = self
            .col
            .saturating_add(count(n, self.cols))
            .min(self.cols.saturating_sub(1));
        self.pending_wrap = false;
    }

    pub fn left(&mut self, n: u16) {
        self.col = self.col.saturating_sub(count(n, self.cols));
        self.pending_wrap = false;
    }

    /// Column `n`, counted from 1.
    pub fn column(&mut self, n: u16) {
        self.col = count(n, self.cols).saturating_sub(1);
        self.pending_wrap = false;
    }

    /// Row `n`, counted from 1.
    pub fn line(&mut self, n: u16) {
        self.row = count(n, self.height()).saturating_sub(1);
        self.pending_wrap = false;
    }

    fn erase(&mut self, row: usize, from: usize, to: usize) {
        self.touch(to.saturating_sub(from));
        if let Some(r) = self.rows.get_mut(row) {
            let to = to.min(r.cells.len());
            if let Some(cells) = r.cells.get_mut(from.min(to)..to) {
                cells.fill(' ');
            }
            // A line erased to its end goes on no further.
            if to >= r.cells.len() {
                r.wrapped = false;
            }
        }
    }

    /// `CSI n K`.
    pub fn erase_line(&mut self, mode: u16) {
        self.pending_wrap = false;
        let (row, col, cols) = (self.row, self.col, self.cols);
        match mode {
            0 => self.erase(row, col, cols),
            1 => self.erase(row, 0, col.saturating_add(1)),
            2 => self.erase(row, 0, cols),
            _ => {}
        }
    }

    /// `CSI n J`; whether everything was erased.
    pub fn erase_display(&mut self, mode: u16) -> bool {
        let (row, cols) = (self.row, self.cols);
        match mode {
            0 => {
                self.erase_line(0);
                for r in row.saturating_add(1)..self.height() {
                    self.erase(r, 0, cols);
                }
                false
            }
            1 => {
                self.erase_line(1);
                for r in 0..row {
                    self.erase(r, 0, cols);
                }
                false
            }
            2 | 3 => {
                for r in 0..self.height() {
                    self.erase(r, 0, cols);
                }
                true
            }
            _ => false,
        }
    }

    /// `CSI n @`.
    pub fn insert_chars(&mut self, n: u16) {
        let n = count(n, self.cols);
        let (col, cols) = (self.col, self.cols);
        self.touch(cols);
        if let Some(r) = self.rows.get_mut(self.row) {
            let at = col.min(r.cells.len());
            r.cells.splice(at..at, std::iter::repeat_n(' ', n));
            r.cells.truncate(cols);
        }
    }

    /// `CSI n P`.
    pub fn delete_chars(&mut self, n: u16) {
        let n = count(n, self.cols);
        let (col, cols) = (self.col, self.cols);
        self.touch(cols);
        if let Some(r) = self.rows.get_mut(self.row) {
            let from = col.min(r.cells.len());
            let to = col.saturating_add(n).min(r.cells.len());
            r.cells.drain(from..to);
            r.cells.resize(cols, ' ');
        }
    }

    /// `CSI n X`.
    pub fn erase_chars(&mut self, n: u16) {
        let (row, col) = (self.row, self.col);
        let to = col.saturating_add(count(n, self.cols));
        self.erase(row, col, to);
    }

    /// `CSI n L`.
    pub fn insert_lines(&mut self, n: u16) {
        if self.row < self.top || self.row > self.bottom {
            return;
        }
        for _ in 0..count(n, self.height()) {
            let row = self.blank();
            self.touch(self.height());
            if self.rows.remove(self.bottom).is_some() {
                self.rows.insert(self.row.min(self.rows.len()), row);
            }
        }
    }

    /// `CSI n M`.
    pub fn delete_lines(&mut self, n: u16) {
        if self.row < self.top || self.row > self.bottom {
            return;
        }
        for _ in 0..count(n, self.height()) {
            let row = self.blank();
            self.touch(self.height());
            if self.rows.remove(self.row).is_some() {
                self.rows.insert(self.bottom.min(self.rows.len()), row);
            }
        }
    }

    /// `CSI n S`.
    pub fn pan_up(&mut self, n: u16) {
        self.scroll_up(count(n, self.height()));
    }

    /// `CSI n T`.
    pub fn pan_down(&mut self, n: u16) {
        self.scroll_down(count(n, self.height()));
    }

    /// `CSI t ; b r`.
    pub fn region(&mut self, top: u16, bottom: u16) {
        let height = self.height();
        let top = count(top, height).saturating_sub(1);
        let bottom = if bottom == 0 {
            height.saturating_sub(1)
        } else {
            count(bottom, height).saturating_sub(1)
        };
        if top < bottom {
            self.top = top;
            self.bottom = bottom;
            self.row = 0;
            self.col = 0;
            self.pending_wrap = false;
        }
    }

    pub fn save(&mut self) {
        self.saved = Saved {
            row: self.row,
            col: self.col,
        };
    }

    pub fn restore(&mut self) {
        self.row = self.saved.row.min(self.height().saturating_sub(1));
        self.col = self.saved.col.min(self.cols.saturating_sub(1));
        self.pending_wrap = false;
    }

    /// Shows or leaves the alternate screen.
    pub fn show_alternate(&mut self, on: bool) {
        match (on, self.main.take()) {
            (true, None) => {
                let mut blank = VecDeque::with_capacity(self.height());
                for _ in 0..self.height() {
                    let row = self.blank();
                    blank.push_back(row);
                }
                let main = std::mem::replace(&mut self.rows, blank);
                self.main = Some((main, self.row, self.col));
            }
            (true, main) => self.main = main,
            (false, Some((rows, row, col))) => {
                self.rows = rows;
                self.row = row;
                self.col = col;
                self.pending_wrap = false;
                self.top = 0;
                self.bottom = self.height().saturating_sub(1);
            }
            (false, None) => {}
        }
    }

    /// `ESC c`.
    pub fn reset(&mut self) {
        self.show_alternate(false);
        self.top = 0;
        self.bottom = self.height().saturating_sub(1);
        self.erase_display(2);
        self.row = 0;
        self.col = 0;
        self.pending_wrap = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(s: &mut Screen, text: &str) {
        for c in text.chars() {
            match c {
                '\r' => s.carriage_return(),
                '\n' => s.line_feed(),
                c => s.print(c),
            }
        }
    }

    #[test]
    fn a_long_line_wraps_and_is_read_whole() {
        let mut s = Screen::new(10, 3);
        write(&mut s, "$ abcdefghijklmnop");
        let line = s.logical_line();
        assert_eq!(line.rows.len(), 2);
        assert_eq!(line.text, "$ abcdefghijklmnop");
        assert_eq!(line.text_from(line.rows[0], 2).unwrap(), "abcdefghijklmnop");
    }

    #[test]
    fn a_line_keeps_its_identifier_while_the_screen_scrolls() {
        let mut s = Screen::new(10, 2);
        write(&mut s, "a\r\nb");
        let row = s.cursor().row;
        write(&mut s, "\r\nc");
        assert_eq!(s.scrolled(), 1);
        s.up(1);
        assert_eq!(s.cursor().row, row);
        assert_eq!(s.logical_line().text, "b");
    }

    #[test]
    fn a_wide_character_takes_two_cells_and_reads_as_one() {
        let mut s = Screen::new(6, 2);
        write(&mut s, "ab\u{4e16}\u{754c}x");
        assert_eq!(s.logical_line().text, "ab\u{4e16}\u{754c}x");
    }

    #[test]
    fn a_character_is_repeated_over_a_row_at_most() {
        let mut s = Screen::new(10, 5);
        write(&mut s, "x");
        s.repeat(u16::MAX);
        assert_eq!(s.logical_line().text, "x".repeat(11));
    }

    #[test]
    fn a_new_size_keeps_the_alternate_screen_and_the_one_behind_it() {
        let mut s = Screen::new(20, 4);
        write(&mut s, "one\r\ntwo\r\n$ vi");
        s.show_alternate(true);
        write(&mut s, "junk");
        s.resize(30, 2);
        assert!(s.alternate());
        s.resize(10, 6);
        assert!(s.alternate());
        s.show_alternate(false);
        assert_eq!(s.logical_line().text, "$ vi");
        assert_eq!(
            s.cursor_row(),
            0,
            "scrolled with the screen it was resized behind"
        );
        write(&mut s, "\r\n\r\n\r\n\r\n\r\nend");
        assert_eq!((s.cursor_row(), s.logical_line().text.as_str()), (5, "end"));
    }

    #[test]
    fn the_alternate_screen_leaves_the_main_one_as_it_was() {
        let mut s = Screen::new(10, 2);
        write(&mut s, "$ vi");
        s.show_alternate(true);
        write(&mut s, "junk");
        assert!(s.alternate());
        s.show_alternate(false);
        assert_eq!(s.logical_line().text, "$ vi");
    }
}
