//! PDF layout of a report with `pdf-writer`: A4 pages, the standard Helvetica fonts in
//! WinAnsi encoding, text and rules only. The file holds no script, no action, no link, no
//! form and no attachment; every text is a string operand, so whatever an attacker's value
//! contains is shown, never interpreted. Characters outside WinAnsi are set in an embedded
//! subset of DejaVu Sans ([`super::wide`]); what that font lacks (CJK, emoji) and what would
//! be invisible (controls, direction overrides, joiners) is spelled as its code point,
//! `<U+4E2D>`.
//!
//! Text that does not fit its column is cut with an ellipsis; paragraphs wrap. A report longer
//! than [`MAX_PAGES`] pages stops there with a line saying so (the other formats carry it
//! whole).

use pdf_writer::{Content, Date, Finish, Name, Pdf, Rect, Ref, Str, TextStr};

use rsh_core::Timestamp;

use super::content::{ReportContent, Table};
use super::render::civil_from_days;
use super::wide::{self, FontRefs, Subset, WideGlyph};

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

/// One character as it is set: a WinAnsi byte in Helvetica, or a glyph of the embedded font.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Glyph {
    Latin(u8),
    Wide(WideGlyph),
}

const SPACE: Glyph = Glyph::Latin(b' ');
const ELLIPSIS: Glyph = Glyph::Latin(0x85);

/// Width at 1 pt, regular or bold (bold measured generously). The embedded font has one
/// weight.
fn glyph_w(g: Glyph, bold: bool) -> f32 {
    let b = match g {
        Glyph::Wide(w) => return w.advance / 1000.0,
        Glyph::Latin(b) => b,
    };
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

fn text_w(s: &[Glyph], size: f32, bold: bool) -> f32 {
    s.iter().map(|g| glyph_w(*g, bold)).sum::<f32>() * size
}

/// The WinAnsi byte of `c`, for what Helvetica shows (Latin-1 and common punctuation).
fn win_ansi(c: char) -> Option<u8> {
    Some(match c {
        ' '..='~' | '\u{a0}'..='\u{ff}' => u8::try_from(u32::from(c)).ok()?,
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        '\u{2018}' => 0x91,
        '\u{2019}' => 0x92,
        '\u{201c}' => 0x93,
        '\u{201d}' => 0x94,
        '\u{2022}' => 0x95,
        '\u{2026}' => 0x85,
        '\u{20ac}' => 0x80,
        _ => return None,
    })
}

/// Characters that show nothing or move what follows: a reader must see that they are there.
fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// The glyphs of `s`: nothing is replaced by a placeholder.
fn encode(s: &str) -> Vec<Glyph> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if let Some(b) = win_ansi(c) {
            out.push(Glyph::Latin(b));
        } else if c.is_whitespace() {
            out.push(SPACE);
        } else if let Some(g) = wide::glyph(c).filter(|_| !invisible(c)) {
            out.push(Glyph::Wide(g));
        } else {
            out.extend(
                format!("<U+{:04X}>", u32::from(c))
                    .bytes()
                    .map(Glyph::Latin),
            );
        }
    }
    out
}

/// `s` cut to `max` points, with an ellipsis when cut.
fn fit(s: &[Glyph], max: f32, size: f32, bold: bool) -> Vec<Glyph> {
    if text_w(s, size, bold) <= max {
        return s.to_vec();
    }
    let room = max - glyph_w(ELLIPSIS, bold) * size;
    let mut out = Vec::new();
    let mut w = 0.0;
    for g in s {
        let step = glyph_w(*g, bold) * size;
        if w + step > room {
            break;
        }
        w += step;
        out.push(*g);
    }
    out.push(ELLIPSIS);
    out
}

/// `s` broken into lines of at most `max` points (long words broken anywhere).
fn wrap(s: &str, max: f32, size: f32, bold: bool) -> Vec<Vec<Glyph>> {
    let mut lines: Vec<Vec<Glyph>> = Vec::new();
    let mut line: Vec<Glyph> = Vec::new();
    for word in encode(s).split(|g| *g == SPACE).filter(|w| !w.is_empty()) {
        let mut word = word.to_vec();
        loop {
            let sep = if line.is_empty() {
                0.0
            } else {
                glyph_w(SPACE, bold) * size
            };
            if text_w(&line, size, bold) + sep + text_w(&word, size, bold) <= max {
                if !line.is_empty() {
                    line.push(SPACE);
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
    text: Vec<Glyph>,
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

    fn run(&mut self, x: f32, size: f32, bold: bool, gray: f32, text: Vec<Glyph>) {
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

/// Shows `text` from the current text position: each stretch in its font.
fn show(c: &mut Content, text: &[Glyph], bold: bool, size: f32, subset: &Subset) {
    let latin = Name(if bold { b"F2" } else { b"F1" });
    for stretch in text.chunk_by(|a, b| matches!(a, Glyph::Wide(_)) == matches!(b, Glyph::Wide(_)))
    {
        let mut bytes = Vec::with_capacity(stretch.len());
        let mut font = latin;
        for g in stretch {
            match g {
                Glyph::Latin(b) => bytes.push(*b),
                Glyph::Wide(w) => {
                    font = Name(b"F3");
                    bytes.extend(subset.code(*w));
                }
            }
        }
        c.set_font(font, size).show(Str(&bytes));
    }
}

fn write(title: &str, created: Option<Timestamp>, pages: Vec<Page>) -> Vec<u8> {
    let catalog = Ref::new(1);
    let tree = Ref::new(2);
    let regular = Ref::new(3);
    let bold = Ref::new(4);
    let info = Ref::new(5);
    let count = pages.len().min(MAX_PAGES);
    let page_ref = |i: usize| Ref::new(i32::try_from(11 + 2 * i).unwrap_or(i32::MAX - 1));
    let content_ref = |i: usize| Ref::new(i32::try_from(12 + 2 * i).unwrap_or(i32::MAX));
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
    // The embedded font, with the glyphs the pages show.
    let mut subset = Subset::new();
    for g in pages
        .iter()
        .take(count)
        .flat_map(|p| p.runs.iter().flat_map(|r| r.text.iter()))
        .chain(&footer_title)
    {
        if let Glyph::Wide(w) = g {
            subset.add(*w);
        }
    }
    let fallback = FontRefs {
        font: Ref::new(6),
        descendant: Ref::new(7),
        descriptor: Ref::new(8),
        to_unicode: Ref::new(9),
        file: Ref::new(10),
    };
    let embedded = !subset.is_empty()
        && match subset.write(&mut pdf, &fallback) {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(error = %e, "report font not embedded");
                false
            }
        };
    for (i, p) in pages.into_iter().take(count).enumerate() {
        let mut page = pdf.page(page_ref(i));
        page.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H));
        page.parent(tree);
        page.contents(content_ref(i));
        {
            let mut resources = page.resources();
            let mut fonts = resources.fonts();
            fonts.pair(Name(b"F1"), regular).pair(Name(b"F2"), bold);
            if embedded {
                fonts.pair(Name(b"F3"), fallback.font);
            }
        }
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
                .set_text_matrix([1.0, 0.0, 0.0, 1.0, r.x, r.y]);
            show(&mut c, &r.text, r.bold, r.size, &subset);
        }
        let num = encode(&format!("Page {} of {count}", i + 1));
        c.set_fill_gray(0.35)
            .set_text_matrix([1.0, 0.0, 0.0, 1.0, LEFT, 32.0]);
        show(&mut c, &footer_title, false, 7.5, &subset);
        c.set_text_matrix([1.0, 0.0, 0.0, 1.0, RIGHT - text_w(&num, 7.5, false), 32.0]);
        show(&mut c, &num, false, 7.5, &subset);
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::modules::reports::content::{Fact, ReportSection};

    /// What the glyphs spell: the WinAnsi byte's character, or the embedded glyph's.
    fn spelled(glyphs: &[Glyph]) -> String {
        glyphs
            .iter()
            .map(|g| match g {
                Glyph::Wide(w) => w.c,
                Glyph::Latin(b) => match b {
                    0x80 => '\u{20ac}',
                    0x85 => '\u{2026}',
                    0x91 => '\u{2018}',
                    0x92 => '\u{2019}',
                    0x93 => '\u{201c}',
                    0x94 => '\u{201d}',
                    0x95 => '\u{2022}',
                    0x96 => '\u{2013}',
                    0x97 => '\u{2014}',
                    b => char::from(*b),
                },
            })
            .collect()
    }

    fn report(value: &str) -> Vec<u8> {
        let content = ReportContent {
            generated_at: None,
            sections: vec![ReportSection {
                title: value.to_owned(),
                facts: vec![Fact {
                    label: "Value".into(),
                    value: value.to_owned(),
                }],
                notes: vec![value.to_owned()],
                tables: vec![Table {
                    caption: value.to_owned(),
                    columns: vec![value.to_owned()],
                    rows: vec![vec![value.to_owned()]],
                    omitted: 0,
                }],
            }],
            unavailable: vec![],
            truncated: false,
        };
        render(
            value,
            &[("Subject".into(), value.to_owned())],
            &content,
            None,
        )
    }

    fn holds(pdf: &[u8], part: &[u8]) -> bool {
        pdf.windows(part.len()).any(|w| w == part)
    }

    #[test]
    fn characters_beyond_win_ansi_are_set_in_the_embedded_font() {
        // The last one lies beyond the Basic Multilingual Plane.
        let text = "Łódź Привет Ωμέγα ← \u{1f600}";
        assert_eq!(spelled(&encode(text)), text);
        assert!(encode(text).iter().any(|g| matches!(g, Glyph::Wide(_))));
        let pdf = report(text);
        for part in [&b"/RSHAAA+DejaVuSans"[..], b"/FontFile2", b"/Identity-H"] {
            assert!(holds(&pdf, part), "{}", String::from_utf8_lossy(part));
        }
        // The ToUnicode map names the characters, so the text copies and searches.
        for c in ['Ł', 'П', 'Ω', '←'] {
            let entry = format!("> <{:04X}>", u32::from(c));
            assert!(holds(&pdf, entry.as_bytes()), "{c}");
        }
        assert!(
            pdf.len() < 200_000,
            "only a subset is embedded: {}",
            pdf.len()
        );
        // A Latin report embeds nothing.
        let plain = report("Café “quoted” – 5 € … ?");
        assert!(!holds(&plain, b"DejaVu") && !holds(&plain, b"/FontFile2"));
    }

    #[test]
    fn what_the_font_cannot_show_is_spelled_by_code_point() {
        assert_eq!(
            spelled(&encode("中\u{202e}txt.exe\u{200b}\u{7}")),
            "<U+4E2D><U+202E>txt.exe<U+200B><U+0007>"
        );
        assert_eq!(spelled(&encode("a\tb\r\nc\u{3000}d")), "a b  c d");
        assert_eq!(spelled(&encode("why?")), "why?");
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        #[test]
        fn no_character_becomes_a_question_mark_or_a_missing_glyph(s in "\\PC{0,200}|.{0,200}") {
            let glyphs = encode(&s);
            let out = spelled(&glyphs);
            prop_assert_eq!(out.matches('?').count(), s.matches('?').count());
            for g in &glyphs {
                if let Glyph::Wide(w) = g {
                    prop_assert!(w.id != 0 && w.advance >= 0.0);
                }
            }
            let pdf = report(&s);
            prop_assert!(pdf.starts_with(b"%PDF-"));
        }
    }
}
