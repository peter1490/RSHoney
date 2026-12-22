//! PDF layout of a report with `pdf-writer`: A4 pages, the standard Helvetica fonts in
//! WinAnsi encoding (nothing embedded), text and rules only. The file holds no script, no
//! action, no link, no form and no attachment; every text is a string operand, so whatever an
//! attacker's value contains is shown, never interpreted. Characters outside WinAnsi are
//! shown as `?`.
//!
//! Text that does not fit its column is cut with an ellipsis; paragraphs wrap. A report longer
//! than [`MAX_PAGES`] pages stops there with a line saying so (the other formats carry it
//! whole).

use pdf_writer::{Content, Date, Finish, Name, Pdf, Rect, Ref, Str, TextStr};

use rsh_core::Timestamp;

use super::content::{ReportContent, Table};
use super::render::civil_from_days;

/// Most pages of a PDF report.
pub const MAX_PAGES: usize = 500;

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const LEFT: f32 = 50.0;
const RIGHT: f32 = PAGE_W - 50.0;
const TOP: f32 = PAGE_H - 50.0;
const BOTTOM: f32 = 62.0;
const WIDTH: f32 = RIGHT - LEFT;
const FACT_LABEL_W: f32 = 170.0;
const CELL_PAD: f32 = 6.0;
/// Most lines of one wrapped paragraph.
const MAX_WRAP_LINES: usize = 60;

/// Helvetica advance widths (1/1000 em) of ASCII 32..=126, from the standard font metrics.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // ' '../
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // 0..9
    278, 278, 584, 584, 584, 556, 1015, // :..@
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, // A..M
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, // N..Z
    278, 278, 278, 469, 556, 333, // [..`
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, // a..m
    556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, // n..z
    334, 260, 334, 584, // {..~
];

/// Width of one WinAnsi byte at 1 pt, regular or bold (bold measured generously).
fn glyph_w(b: u8, bold: bool) -> f32 {
    let w = match b {
        32..=126 => HELVETICA.get(usize::from(b - 32)).copied().unwrap_or(556),
        0x85 | 0x97 => 1000,
        0x95 => 350,
        0x91 | 0x92 => 222,
        0x93 | 0x94 => 333,
        _ => 667,
    };
    let w = f32::from(w) / 1000.0;
    if bold { w * 1.1 } else { w }
}

fn text_w(s: &[u8], size: f32, bold: bool) -> f32 {
    s.iter().map(|b| glyph_w(*b, bold)).sum::<f32>() * size
}

/// WinAnsi bytes of `s` (Latin-1 range kept, common punctuation mapped, the rest `?`).
fn encode(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| match c {
            ' '..='~' => c as u8,
            '\u{a0}'..='\u{ff}' => u8::try_from(u32::from(c)).unwrap_or(b'?'),
            '\u{2013}' => 0x96,
            '\u{2014}' => 0x97,
            '\u{2018}' => 0x91,
            '\u{2019}' => 0x92,
            '\u{201c}' => 0x93,
            '\u{201d}' => 0x94,
            '\u{2022}' => 0x95,
            '\u{2026}' => 0x85,
            '\u{20ac}' => 0x80,
            c if c.is_whitespace() => b' ',
            _ => b'?',
        })
        .collect()
}

/// `s` cut to `max` points, with an ellipsis when cut.
fn fit(s: &[u8], max: f32, size: f32, bold: bool) -> Vec<u8> {
    if text_w(s, size, bold) <= max {
        return s.to_vec();
    }
    let room = max - glyph_w(0x85, bold) * size;
    let mut out = Vec::new();
    let mut w = 0.0;
    for b in s {
        let g = glyph_w(*b, bold) * size;
        if w + g > room {
            break;
        }
        w += g;
        out.push(*b);
    }
    out.push(0x85);
    out
}

/// `s` broken into lines of at most `max` points (long words broken anywhere).
fn wrap(s: &str, max: f32, size: f32, bold: bool) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    for word in encode(s).split(|b| *b == b' ').filter(|w| !w.is_empty()) {
        let mut word = word.to_vec();
        loop {
            let sep = if line.is_empty() {
                0.0
            } else {
                glyph_w(b' ', bold) * size
            };
            if text_w(&line, size, bold) + sep + text_w(&word, size, bold) <= max {
                if !line.is_empty() {
                    line.push(b' ');
                }
                line.extend_from_slice(&word);
                break;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                if lines.len() >= MAX_WRAP_LINES {
                    return lines;
                }
                continue;
            }
            // A word wider than the line: as much as fits, the rest on the next line.
            let mut w = 0.0;
            let mut cut = 0;
            for b in &word {
                let g = glyph_w(*b, bold) * size;
                if w + g > max && cut > 0 {
                    break;
                }
                w += g;
                cut += 1;
            }
            let rest = word.split_off(cut.min(word.len()));
            lines.push(word);
            if lines.len() >= MAX_WRAP_LINES || rest.is_empty() {
                return lines;
            }
            word = rest;
        }
    }
    if !line.is_empty() && lines.len() < MAX_WRAP_LINES {
        lines.push(line);
    }
    if lines.is_empty() {
        lines.push(Vec::new());
    }
    lines
}

struct Run {
    x: f32,
    y: f32,
    size: f32,
    bold: bool,
    gray: f32,
    text: Vec<u8>,
}

#[derive(Default)]
struct Page {
    runs: Vec<Run>,
    rules: Vec<(f32, f32, f32)>,
}

struct Layout {
    done: Vec<Page>,
    cur: Page,
    y: f32,
    full: bool,
}

impl Layout {
    fn new() -> Self {
        Self {
            done: Vec::new(),
            cur: Page::default(),
            y: TOP,
            full: false,
        }
    }

    fn page_count(&self) -> usize {
        self.done.len().saturating_add(1)
    }

    /// Room for `h` points on this page, or a new page; false once [`MAX_PAGES`] is reached.
    fn ensure(&mut self, h: f32) -> bool {
        if self.full {
            return false;
        }
        if self.y - h >= BOTTOM {
            return true;
        }
        if self.page_count() >= MAX_PAGES {
            self.full = true;
            return false;
        }
        self.done.push(std::mem::take(&mut self.cur));
        self.y = TOP;
        true
    }

    fn pages(mut self) -> Vec<Page> {
        self.done.push(self.cur);
        self.done
    }

    fn run(&mut self, x: f32, size: f32, bold: bool, gray: f32, text: Vec<u8>) {
        let y = self.y;
        self.cur.runs.push(Run {
            x,
            y,
            size,
            bold,
            gray,
            text,
        });
    }

    fn rule(&mut self, x1: f32, x2: f32, y: f32) {
        self.cur.rules.push((x1, x2, y));
    }

    /// A wrapped paragraph at `x`, `max` points wide.
    fn paragraph(&mut self, text: &str, x: f32, max: f32, size: f32, bold: bool, gray: f32) {
        let lead = size * 1.35;
        for line in wrap(text, max, size, bold) {
            if !self.ensure(lead) {
                return;
            }
            self.y -= lead;
            self.run(x, size, bold, gray, line);
        }
    }

    fn gap(&mut self, h: f32) {
        if self.y - h >= BOTTOM {
            self.y -= h;
        }
    }
}

/// Column widths of `t` within the text width.
fn columns(t: &Table, size: f32) -> Vec<f32> {
    let n = t.columns.len().max(1);
    let mut natural: Vec<f32> = t
        .columns
        .iter()
        .map(|c| text_w(&encode(c), size, true) + CELL_PAD)
        .collect();
    for row in &t.rows {
        for (i, c) in row.iter().enumerate() {
            if let Some(w) = natural.get_mut(i) {
                *w = w.max(text_w(&encode(c), size, false) + CELL_PAD);
            }
        }
    }
    for w in &mut natural {
        *w = w.min(WIDTH * 0.45);
    }
    let total: f32 = natural.iter().sum();
    if total <= WIDTH || total <= 0.0 {
        return natural;
    }
    let scale = WIDTH / total;
    let floor = (WIDTH / n as f32).min(36.0);
    let mut w: Vec<f32> = natural
        .iter()
        .map(|x| (x * scale).max(floor.min(*x)))
        .collect();
    let sum: f32 = w.iter().sum();
    if sum > WIDTH {
        let k = WIDTH / sum;
        for x in &mut w {
            *x *= k;
        }
    }
    w
}

fn table(l: &mut Layout, t: &Table) {
    const SIZE: f32 = 8.0;
    const ROW: f32 = 11.0;
    if !l.ensure(14.0 + 2.0 * ROW) {
        return;
    }
    l.y -= 14.0;
    l.run(
        LEFT,
        9.5,
        true,
        0.0,
        fit(&encode(&t.caption), WIDTH, 9.5, true),
    );
    let widths = columns(t, SIZE);
    let header = |l: &mut Layout| {
        l.y -= ROW;
        let mut x = LEFT;
        for (c, w) in t.columns.iter().zip(&widths) {
            l.run(
                x,
                SIZE,
                true,
                0.25,
                fit(&encode(c), w - CELL_PAD, SIZE, true),
            );
            x += w;
        }
        let y = l.y - 3.0;
        l.rule(LEFT, RIGHT.min(x), y);
    };
    header(l);
    for row in &t.rows {
        let page = l.page_count();
        if !l.ensure(ROW) {
            return;
        }
        if l.page_count() != page {
            header(l);
        }
        l.y -= ROW;
        let mut x = LEFT;
        for (c, w) in row.iter().zip(&widths) {
            l.run(
                x,
                SIZE,
                false,
                0.0,
                fit(&encode(c), w - CELL_PAD, SIZE, false),
            );
            x += w;
        }
    }
    if t.omitted > 0 {
        l.paragraph(
            &format!("{} more rows not shown.", t.omitted),
            LEFT,
            WIDTH,
            SIZE,
            false,
            0.35,
        );
    }
    l.gap(4.0);
}

/// The PDF of a report: `title`, header lines (`Kind: …`), and `content`.
pub fn render(
    title: &str,
    header: &[(String, String)],
    content: &ReportContent,
    created: Option<Timestamp>,
) -> Vec<u8> {
    let mut l = Layout::new();
    l.paragraph(title, LEFT, WIDTH, 18.0, true, 0.0);
    l.gap(6.0);
    for (k, v) in header {
        if !l.ensure(12.0) {
            break;
        }
        l.y -= 12.0;
        l.run(LEFT, 9.0, true, 0.3, fit(&encode(k), 110.0, 9.0, true));
        l.run(
            LEFT + 115.0,
            9.0,
            false,
            0.0,
            fit(&encode(v), WIDTH - 115.0, 9.0, false),
        );
    }
    if !content.unavailable.is_empty() {
        l.gap(4.0);
        l.paragraph(
            &format!(
                "Sources that did not answer: {}. The sections that depend on them say so.",
                content.unavailable.join(", ")
            ),
            LEFT,
            WIDTH,
            9.0,
            false,
            0.35,
        );
    }
    if content.truncated {
        l.paragraph(
            "Some counts are lower bounds: a scan stopped at its cap.",
            LEFT,
            WIDTH,
            9.0,
            false,
            0.35,
        );
    }
    for s in &content.sections {
        if !l.ensure(48.0) {
            break;
        }
        l.y -= 26.0;
        l.run(
            LEFT,
            13.0,
            true,
            0.0,
            fit(&encode(&s.title), WIDTH, 13.0, true),
        );
        let y = l.y - 4.0;
        l.rule(LEFT, RIGHT, y);
        l.y -= 6.0;
        for f in &s.facts {
            let lines = wrap(&f.value, WIDTH - FACT_LABEL_W, 9.0, false);
            let mut first = true;
            for line in lines {
                if !l.ensure(12.0) {
                    break;
                }
                l.y -= 12.0;
                if first {
                    l.run(
                        LEFT,
                        9.0,
                        true,
                        0.3,
                        fit(&encode(&f.label), FACT_LABEL_W - 8.0, 9.0, true),
                    );
                    first = false;
                }
                l.run(LEFT + FACT_LABEL_W, 9.0, false, 0.0, line);
            }
        }
        for n in &s.notes {
            l.gap(2.0);
            l.paragraph(n, LEFT, WIDTH, 9.0, false, 0.35);
        }
        for t in &s.tables {
            table(&mut l, t);
        }
    }
    if l.full {
        let msg = format!(
            "The report continues beyond {MAX_PAGES} pages: the HTML, Markdown and JSON formats carry all of it."
        );
        l.y = BOTTOM - 12.0;
        l.run(LEFT, 8.0, true, 0.0, fit(&encode(&msg), WIDTH, 8.0, true));
    }
    write(title, created, l.pages())
}

fn write(title: &str, created: Option<Timestamp>, pages: Vec<Page>) -> Vec<u8> {
    let catalog = Ref::new(1);
    let tree = Ref::new(2);
    let regular = Ref::new(3);
    let bold = Ref::new(4);
    let info = Ref::new(5);
    let count = pages.len().min(MAX_PAGES);
    let page_ref = |i: usize| Ref::new(i32::try_from(6 + 2 * i).unwrap_or(i32::MAX - 1));
    let content_ref = |i: usize| Ref::new(i32::try_from(7 + 2 * i).unwrap_or(i32::MAX));
    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree)
        .kids((0..count).map(page_ref))
        .count(i32::try_from(count).unwrap_or(i32::MAX));
    pdf.type1_font(regular)
        .base_font(Name(b"Helvetica"))
        .encoding_predefined(Name(b"WinAnsiEncoding"));
    pdf.type1_font(bold)
        .base_font(Name(b"Helvetica-Bold"))
        .encoding_predefined(Name(b"WinAnsiEncoding"));
    let footer_title = fit(&encode(title), WIDTH - 90.0, 7.5, false);
    for (i, p) in pages.into_iter().take(count).enumerate() {
        let mut page = pdf.page(page_ref(i));
        page.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H));
        page.parent(tree);
        page.contents(content_ref(i));
        page.resources()
            .fonts()
            .pair(Name(b"F1"), regular)
            .pair(Name(b"F2"), bold);
        page.finish();
        let mut c = Content::new();
        c.set_line_width(0.5).set_stroke_gray(0.6);
        for (x1, x2, y) in &p.rules {
            c.move_to(*x1, *y).line_to(*x2, *y).stroke();
        }
        c.move_to(LEFT, 44.0).line_to(RIGHT, 44.0).stroke();
        c.begin_text();
        for r in &p.runs {
            c.set_fill_gray(r.gray)
                .set_font(Name(if r.bold { b"F2" } else { b"F1" }), r.size)
                .set_text_matrix([1.0, 0.0, 0.0, 1.0, r.x, r.y])
                .show(Str(&r.text));
        }
        let num = encode(&format!("Page {} of {count}", i + 1));
        c.set_fill_gray(0.35)
            .set_font(Name(b"F1"), 7.5)
            .set_text_matrix([1.0, 0.0, 0.0, 1.0, LEFT, 32.0])
            .show(Str(&footer_title))
            .set_text_matrix([1.0, 0.0, 0.0, 1.0, RIGHT - text_w(&num, 7.5, false), 32.0])
            .show(Str(&num));
        c.end_text();
        let bytes = c.finish();
        pdf.stream(content_ref(i), &bytes);
    }
    let mut doc = pdf.document_info(info);
    doc.title(TextStr(title)).producer(TextStr("RSHoney"));
    if let Some(at) = created {
        let secs = at.unix_seconds();
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let secs = secs.rem_euclid(86_400);
        let (Ok(y), Ok(m), Ok(d)) = (u16::try_from(y), u8::try_from(m), u8::try_from(d)) else {
            doc.finish();
            return pdf.finish();
        };
        let h = u8::try_from(secs / 3600).unwrap_or(0);
        let min = u8::try_from((secs % 3600) / 60).unwrap_or(0);
        doc.creation_date(Date::new(y).month(m).day(d).hour(h).minute(min));
    }
    doc.finish();
    pdf.finish()
}
