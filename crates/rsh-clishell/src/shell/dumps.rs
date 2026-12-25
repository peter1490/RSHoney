//! `hexdump`, `xxd` and `strings`: what a script reads a binary with, or writes one with
//! (`xxd -r -p`). Which of them a system has is the dialect's choice; the formats are the
//! ones BSD `hexdump`, `xxd` and BusyBox document and were compared with BusyBox's.

use std::collections::BTreeMap;

use super::builtins::x1;
use super::engine::{Outcome, ShellEngine};
use super::octets;
use super::tools::dd_number;

/// The most bytes of `-e` formats one command takes.
const MAX_FORMAT: usize = 4096;
/// The largest block one format may describe.
const MAX_BLOCK: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Int {
        base: u8,
        upper: bool,
        signed: bool,
    },
    Char,
    EscapedChar,
    Printable,
    /// The offset in the file (`_a`), or the final one (`_A`).
    Offset {
        base: u8,
        last: bool,
    },
}

#[derive(Debug, Clone, Default)]
struct Spec {
    left: bool,
    zero: bool,
    width: usize,
    precision: Option<usize>,
}

#[derive(Debug, Clone)]
enum Piece {
    Text(Vec<u8>),
    Value(Spec, Kind),
}

#[derive(Debug, Clone)]
struct Unit {
    iterations: usize,
    /// Bytes each conversion reads.
    size: usize,
    pieces: Vec<Piece>,
}

impl Unit {
    fn length(&self) -> usize {
        let data = self.pieces.iter().filter(|p| consumes(p)).count();
        self.iterations
            .saturating_mul(self.size)
            .saturating_mul(data)
    }
}

fn consumes(p: &Piece) -> bool {
    matches!(p, Piece::Value(_, k) if !matches!(k, Kind::Offset { .. }))
}

/// One `-e` argument: `[count][/size] "text %conv" …`.
fn parse_format(format: &str) -> Option<Vec<Unit>> {
    let bytes = octets::encode(format);
    let mut at = 0usize;
    let mut units = Vec::new();
    let number = |at: &mut usize| {
        let start = *at;
        while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
            *at += 1;
        }
        bytes
            .get(start..*at)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| d.parse::<usize>().ok())
    };
    let spaces = |at: &mut usize| {
        while bytes.get(*at).is_some_and(u8::is_ascii_whitespace) {
            *at += 1;
        }
    };
    loop {
        spaces(&mut at);
        if at >= bytes.len() {
            break;
        }
        let iterations = number(&mut at);
        spaces(&mut at);
        let mut size = None;
        if bytes.get(at) == Some(&b'/') {
            at += 1;
            spaces(&mut at);
            size = Some(number(&mut at)?);
            spaces(&mut at);
        }
        if bytes.get(at) != Some(&b'"') {
            return None;
        }
        at += 1;
        let mut pieces = Vec::new();
        let mut text = Vec::new();
        loop {
            match *bytes.get(at)? {
                b'"' => break,
                b'\\' => {
                    at += 1;
                    let c = *bytes.get(at)?;
                    match c {
                        b'a' => text.push(7),
                        b'b' => text.push(8),
                        b'f' => text.push(12),
                        b'n' => text.push(b'\n'),
                        b'r' => text.push(b'\r'),
                        b't' => text.push(b'\t'),
                        b'v' => text.push(11),
                        b'\\' | b'"' => text.push(c),
                        _ => text.extend_from_slice(&[b'\\', c]),
                    }
                    at += 1;
                }
                b'%' if bytes.get(at + 1) == Some(&b'%') => {
                    text.push(b'%');
                    at += 2;
                }
                b'%' => {
                    at += 1;
                    let mut spec = Spec::default();
                    while let Some(f) = bytes.get(at).filter(|f| b"-+ #0".contains(f)) {
                        spec.left |= *f == b'-';
                        spec.zero |= *f == b'0';
                        at += 1;
                    }
                    spec.width = number(&mut at).unwrap_or(0).min(MAX_BLOCK);
                    if bytes.get(at) == Some(&b'.') {
                        at += 1;
                        spec.precision = Some(number(&mut at).unwrap_or(0).min(MAX_BLOCK));
                    }
                    let base_of = |c: Option<&u8>| match c {
                        Some(b'd') => Some(10),
                        Some(b'o') => Some(8),
                        Some(b'x') => Some(16),
                        _ => None,
                    };
                    let int = |base, upper, signed| Kind::Int {
                        base,
                        upper,
                        signed,
                    };
                    let kind = match *bytes.get(at)? {
                        b'd' | b'i' => int(10, false, true),
                        b'u' => int(10, false, false),
                        b'o' => int(8, false, false),
                        b'x' => int(16, false, false),
                        b'X' => int(16, true, false),
                        b'c' => Kind::Char,
                        b'_' => {
                            at += 1;
                            match *bytes.get(at)? {
                                b'c' => Kind::EscapedChar,
                                b'p' => Kind::Printable,
                                a @ (b'a' | b'A') => {
                                    at += 1;
                                    Kind::Offset {
                                        base: base_of(bytes.get(at))?,
                                        last: a == b'A',
                                    }
                                }
                                _ => return None,
                            }
                        }
                        _ => return None,
                    };
                    at += 1;
                    if !text.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut text)));
                    }
                    pieces.push(Piece::Value(spec, kind));
                }
                c => {
                    text.push(c);
                    at += 1;
                }
            }
        }
        at += 1;
        if !text.is_empty() {
            pieces.push(Piece::Text(text));
        }
        let data: Vec<Kind> = pieces
            .iter()
            .filter(|p| consumes(p))
            .filter_map(|p| match p {
                Piece::Value(_, k) => Some(*k),
                Piece::Text(_) => None,
            })
            .collect();
        let size = match (size, data.first()) {
            (_, None) => 0,
            (Some(n), _) if data.len() == 1 && matches!(n, 1 | 2 | 4 | 8) => n,
            (Some(_), _) => return None,
            (None, Some(Kind::Int { .. })) => 4,
            (None, Some(_)) => 1,
        };
        units.push(Unit {
            iterations: iterations.unwrap_or(1).min(MAX_BLOCK),
            size,
            pieces,
        });
        if units.len() > 64 {
            return None;
        }
    }
    (!units.is_empty()).then_some(units)
}

fn pad(out: &mut Vec<u8>, value: &[u8], spec: &Spec) {
    let fill = spec.width.saturating_sub(value.len());
    if spec.left {
        out.extend_from_slice(value);
        out.resize(out.len().saturating_add(fill), b' ');
    } else {
        let with = if spec.zero { b'0' } else { b' ' };
        out.resize(out.len().saturating_add(fill), with);
        out.extend_from_slice(value);
    }
}

fn number_text(value: u64, base: u8, upper: bool, precision: Option<usize>) -> String {
    let digits = match base {
        8 => format!("{value:o}"),
        16 if upper => format!("{value:X}"),
        16 => format!("{value:x}"),
        _ => value.to_string(),
    };
    let zeros = precision.unwrap_or(0).saturating_sub(digits.len());
    format!("{}{digits}", "0".repeat(zeros))
}

fn escaped(b: u8) -> String {
    match b {
        0 => "\\0".to_owned(),
        7 => "\\a".to_owned(),
        8 => "\\b".to_owned(),
        9 => "\\t".to_owned(),
        10 => "\\n".to_owned(),
        11 => "\\v".to_owned(),
        12 => "\\f".to_owned(),
        13 => "\\r".to_owned(),
        0x20..=0x7e => char::from(b).to_string(),
        _ => format!("{b:03o}"),
    }
}

/// What one unit prints for `block`, of which `have` bytes are data; `at` is the block's
/// offset.
fn render(
    unit: &Unit,
    block: &[u8],
    cursor: &mut usize,
    have: usize,
    at: usize,
    out: &mut Vec<u8>,
) {
    for turn in 0..unit.iterations {
        let last = turn + 1 == unit.iterations && unit.iterations > 1;
        for (index, piece) in unit.pieces.iter().enumerate() {
            match piece {
                // The last of several turns drops the blanks its format ends with.
                Piece::Text(t) if last && index + 1 == unit.pieces.len() => {
                    out.extend_from_slice(t.trim_ascii_end());
                }
                Piece::Text(t) => out.extend_from_slice(t),
                Piece::Value(spec, Kind::Offset { base, last }) => {
                    if !*last {
                        let here = at.saturating_add(*cursor) as u64;
                        let text = number_text(here, *base, false, spec.precision);
                        pad(out, text.as_bytes(), spec);
                    }
                }
                Piece::Value(spec, kind) => {
                    let from = *cursor;
                    *cursor = cursor.saturating_add(unit.size);
                    if from >= have {
                        // No data left for this column: it is blank, as wide as it was.
                        out.resize(out.len().saturating_add(spec.width), b' ');
                        continue;
                    }
                    let mut value = 0u64;
                    for i in (0..unit.size).rev() {
                        let b = block.get(from.saturating_add(i)).copied().unwrap_or(0);
                        value = (value << 8) | u64::from(b);
                    }
                    let byte = block.get(from).copied().unwrap_or(0);
                    match kind {
                        Kind::Int {
                            base,
                            upper,
                            signed,
                        } => {
                            let bits = unit.size.saturating_mul(8);
                            let negative = *signed && bits > 0 && (value >> (bits - 1)) & 1 == 1;
                            let text = if negative {
                                let mask = if bits >= 64 {
                                    u64::MAX
                                } else {
                                    (1u64 << bits) - 1
                                };
                                let magnitude = (!value & mask).saturating_add(1);
                                format!("-{}", number_text(magnitude, *base, *upper, None))
                            } else {
                                number_text(value, *base, *upper, spec.precision)
                            };
                            pad(out, text.as_bytes(), spec);
                        }
                        Kind::Char => pad(out, &[byte], spec),
                        Kind::EscapedChar => pad(out, escaped(byte).as_bytes(), spec),
                        Kind::Printable => {
                            let shown = if (0x20..=0x7e).contains(&byte) {
                                byte
                            } else {
                                b'.'
                            };
                            pad(out, &[shown], spec);
                        }
                        Kind::Offset { .. } => {}
                    }
                }
            }
        }
    }
}

/// The built-in formats, as `-e` arguments.
fn builtin_format(flag: char) -> &'static [&'static str] {
    match flag {
        'b' => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 16/1 \"%03o \" \"\\n\""],
        'c' => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 16/1 \"%3_c \" \"\\n\""],
        'd' => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 8/2 \"  %05u \" \"\\n\""],
        'o' => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 8/2 \" %06o \" \"\\n\""],
        'x' => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 8/2 \"   %04x \" \"\\n\""],
        'C' => &[
            "\"%08.8_Ax\n\"",
            "\"%08.8_ax  \" 8/1 \"%02x \" \"  \" 8/1 \"%02x \" ",
            "\"  |\" 16/1 \"%_p\" \"|\\n\"",
        ],
        _ => &["\"%07.7_Ax\n\"", "\"%07.7_ax \" 8/2 \"%04x \" \"\\n\""],
    }
}

/// The offset line the `_A` conversion of a format asks for.
fn closing(formats: &[Vec<Unit>], end: usize, out: &mut Vec<u8>) {
    for unit in formats.iter().flatten() {
        let has_last = unit
            .pieces
            .iter()
            .any(|p| matches!(p, Piece::Value(_, Kind::Offset { last: true, .. })));
        if !has_last {
            continue;
        }
        for piece in &unit.pieces {
            match piece {
                Piece::Text(t) => out.extend_from_slice(t),
                Piece::Value(spec, Kind::Offset { base, .. }) => {
                    let text = number_text(end as u64, *base, false, spec.precision);
                    pad(out, text.as_bytes(), spec);
                }
                Piece::Value(..) => {}
            }
        }
    }
}

/// The name of the C array `xxd -i` writes for a file.
fn c_name(path: &str) -> String {
    let mut name: String = path
        .chars()
        .take(256)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert_str(0, "__");
    }
    name
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// `xxd -r -p`: pairs of digits, blanks between them skipped; anything else ends its line.
fn revert_plain(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in input.split(|b| *b == b'\n') {
        let mut high = None;
        for b in line {
            if b.is_ascii_whitespace() {
                continue;
            }
            let Some(d) = hex_digit(*b) else {
                break;
            };
            match high.take() {
                None => high = Some(d),
                Some(h) => out.push((h << 4) | d),
            }
        }
    }
    out
}

/// `xxd -r`: each line `offset: bytes`, up to the two blanks before the text column.
fn revert(input: &[u8], max: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for line in input.split(|b| *b == b'\n') {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let offset = line
            .get(..colon)
            .unwrap_or_default()
            .iter()
            .filter(|b| !b.is_ascii_whitespace())
            .try_fold(0usize, |v, b| {
                hex_digit(*b).map(|d| v.saturating_mul(16).saturating_add(usize::from(d)))
            });
        let Some(mut offset) = offset else {
            continue;
        };
        let mut rest = line.get(colon + 1..).unwrap_or_default();
        rest = rest.strip_prefix(b" ").unwrap_or(rest);
        let (mut high, mut blanks) = (None, 0);
        for b in rest {
            if *b == b' ' {
                blanks += 1;
                if blanks > 1 {
                    break;
                }
                continue;
            }
            blanks = 0;
            let Some(d) = hex_digit(*b) else {
                break;
            };
            match high.take() {
                None => high = Some(d),
                Some(h) => {
                    if offset >= max {
                        return out;
                    }
                    if offset >= out.len() {
                        out.resize(offset + 1, 0);
                    }
                    if let Some(slot) = out.get_mut(offset) {
                        *slot = (h << 4) | d;
                    }
                    offset += 1;
                }
            }
        }
    }
    out
}

impl ShellEngine {
    /// `hexdump`.
    pub(super) fn b_hexdump(
        &mut self,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut all, mut skip, mut count) = (false, 0u64, None);
        let mut texts: Vec<String> = Vec::new();
        let mut format_bytes = 0usize;
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                files.push(a.clone());
                continue;
            };
            for (i, letter) in flags.char_indices() {
                let rest = flags.get(i + letter.len_utf8()..).unwrap_or_default();
                let mut value = || {
                    if rest.is_empty() {
                        it.next().cloned()
                    } else {
                        Some(rest.to_owned())
                    }
                };
                match letter {
                    'v' => all = true,
                    'b' | 'c' | 'd' | 'o' | 'x' | 'C' => {
                        texts.extend(builtin_format(letter).iter().map(|s| (*s).to_owned()));
                    }
                    'e' | 'n' | 's' => {
                        let Some(v) = value() else {
                            return self.bad_option(name, a);
                        };
                        match letter {
                            'e' => {
                                format_bytes = format_bytes.saturating_add(v.len());
                                texts.push(v);
                            }
                            'n' => count = dd_number(&v),
                            _ => skip = dd_number(&v).unwrap_or(0),
                        }
                        break;
                    }
                    _ => return self.bad_option(name, &format!("-{letter}")),
                }
            }
            if texts.len() > 64 || format_bytes > MAX_FORMAT {
                return self.bad_option(name, "-e");
            }
        }
        if texts.is_empty() {
            texts.extend(builtin_format(' ').iter().map(|s| (*s).to_owned()));
        }
        let mut formats = Vec::new();
        for t in &texts {
            let Some(units) = parse_format(t) else {
                self.fail(&mut o, name, "bad_format", x1("format", t.clone()), 1);
                return o;
            };
            formats.push(units);
        }
        let size = |f: &Vec<Unit>| f.iter().fold(0usize, |n, u| n.saturating_add(u.length()));
        let block = formats.iter().map(size).max().unwrap_or(0);
        if block == 0 || block > MAX_BLOCK {
            return o;
        }
        if files.is_empty() {
            files.push("-".to_owned());
        }
        let mut data = Vec::new();
        let max = self.ctx.limits.max_file_bytes;
        for f in files.iter().take(64) {
            if let Some(d) = self.operand(name, f, &mut stdin, &mut o) {
                data.extend(d);
                data.truncate(max);
            }
        }
        let start = usize::try_from(skip).unwrap_or(usize::MAX).min(data.len());
        let mut end = data.len();
        if let Some(c) = count {
            end = end.min(start.saturating_add(usize::try_from(c).unwrap_or(usize::MAX)));
        }
        let data = data.get(start..end).unwrap_or_default();
        let (mut previous, mut starred): (Option<&[u8]>, bool) = (None, false);
        let mut padded = vec![0u8; block];
        for (i, chunk) in data.chunks(block).enumerate() {
            if !all && chunk.len() == block && previous == Some(chunk) {
                if !starred {
                    o.stdout.extend_from_slice(b"*\n");
                    starred = true;
                }
                continue;
            }
            previous = Some(chunk);
            starred = false;
            padded.fill(0);
            if let Some(head) = padded.get_mut(..chunk.len()) {
                head.copy_from_slice(chunk);
            }
            let at = start.saturating_add(i.saturating_mul(block));
            let before = o.stdout.len();
            for format in &formats {
                let mut cursor = 0;
                for unit in format {
                    let last_only = unit
                        .pieces
                        .iter()
                        .any(|p| matches!(p, Piece::Value(_, Kind::Offset { last: true, .. })));
                    if !last_only {
                        render(unit, &padded, &mut cursor, chunk.len(), at, &mut o.stdout);
                    }
                }
            }
            let printed = o.stdout.len() - before;
            if !self.ctx.meter.work(64 + printed as u64 / 8) || !self.ctx.meter.build(printed) {
                return o;
            }
        }
        if !data.is_empty() {
            closing(&formats, start.saturating_add(data.len()), &mut o.stdout);
        }
        o
    }

    /// `xxd`.
    pub(super) fn b_xxd(
        &mut self,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut plain, mut reverse, mut include) = (false, false, false);
        let (mut group, mut columns, mut length, mut skip, mut shift) =
            (2usize, None, None, None, 0u64);
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                files.push(a.clone());
                continue;
            };
            for (i, letter) in flags.char_indices() {
                let rest = flags.get(i + letter.len_utf8()..).unwrap_or_default();
                match letter {
                    'p' => plain = true,
                    'r' => reverse = true,
                    'i' => include = true,
                    'g' | 'c' | 'l' | 's' | 'o' => {
                        let value = if rest.is_empty() {
                            it.next().cloned()
                        } else {
                            Some(rest.to_owned())
                        };
                        let Some(value) = value else {
                            let x = x1("option", letter.to_string());
                            self.fail(&mut o, name, "needs_argument", x, 1);
                            return o;
                        };
                        let Some(n) = dd_number(&value) else {
                            self.fail(&mut o, name, "invalid_number", x1("value", value), 1);
                            return o;
                        };
                        let small = usize::try_from(n).unwrap_or(usize::MAX);
                        match letter {
                            'g' => group = small.min(256),
                            'c' => columns = Some(small.min(256)).filter(|c| *c > 0),
                            'l' => length = Some(small),
                            's' => skip = Some(small),
                            _ => shift = n,
                        }
                        break;
                    }
                    _ => return self.bad_option(name, &format!("-{letter}")),
                }
            }
        }
        let path = files.first().cloned().unwrap_or_else(|| "-".to_owned());
        let from_stdin = matches!(path.as_str(), "-" | "/dev/stdin");
        if from_stdin && skip.is_some() {
            self.fail(&mut o, name, "stdin_seek", BTreeMap::new(), 1);
            return o;
        }
        let data = if from_stdin {
            stdin.take().unwrap_or_default()
        } else {
            match self.read_file(&path) {
                Ok(d) => d,
                Err(e) => {
                    let key = if reverse { "cannot_open" } else { e.key() };
                    self.fail_path(&mut o, name, key, &path, 1);
                    return o;
                }
            }
        };
        if !self.ctx.meter.work(64 + data.len() as u64)
            || !self.ctx.meter.build(data.len().saturating_mul(6))
        {
            return o;
        }
        if reverse {
            o.stdout = if plain {
                revert_plain(&data)
            } else {
                revert(&data, self.ctx.limits.max_file_bytes)
            };
            return o;
        }
        let start = skip.unwrap_or(0).min(data.len());
        let end = length.map_or(data.len(), |l| data.len().min(start.saturating_add(l)));
        let data = data.get(start..end).unwrap_or_default();
        let out = &mut o.stdout;
        if include {
            if !from_stdin {
                let head = format!("unsigned char {}[] = {{\n", c_name(&path));
                out.extend_from_slice(&octets::encode(&head));
            }
            let per = columns.unwrap_or(12);
            let total = data.len();
            for chunk in data.chunks(per) {
                out.extend_from_slice(b"  ");
                for (i, b) in chunk.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(format!("0x{b:02x},").as_bytes());
                }
                out.push(b'\n');
            }
            if !from_stdin {
                let tail = format!("}};\nunsigned int {}_len = {total};\n", c_name(&path));
                out.extend_from_slice(&octets::encode(&tail));
            }
            return o;
        }
        if plain {
            for chunk in data.chunks(columns.unwrap_or(30)) {
                for b in chunk {
                    out.extend_from_slice(format!("{b:02x}").as_bytes());
                }
                out.push(b'\n');
            }
            return o;
        }
        let columns = columns.unwrap_or(16);
        for (row, chunk) in data.chunks(columns).enumerate() {
            let at =
                (start.saturating_add(row.saturating_mul(columns)) as u64).saturating_add(shift);
            out.extend_from_slice(format!("{at:08x}: ").as_bytes());
            for i in 0..columns {
                match chunk.get(i) {
                    Some(b) => out.extend_from_slice(format!("{b:02x}").as_bytes()),
                    None => out.extend_from_slice(b"  "),
                }
                if (group > 0 && (i + 1) % group == 0) || i + 1 == columns {
                    out.push(b' ');
                }
            }
            out.push(b' ');
            out.extend(chunk.iter().map(|b| match b {
                0x20..=0x7e => *b,
                _ => b'.',
            }));
            out.push(b'\n');
        }
        o
    }

    /// `strings`.
    pub(super) fn b_strings(
        &mut self,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut least, mut offset, mut named) = (4usize, None, false);
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                files.push(a.clone());
                continue;
            };
            for (i, letter) in flags.char_indices() {
                let rest = flags.get(i + letter.len_utf8()..).unwrap_or_default();
                let mut value = || {
                    if rest.is_empty() {
                        it.next().cloned()
                    } else {
                        Some(rest.to_owned())
                    }
                };
                match letter {
                    'a' => {}
                    'f' => named = true,
                    'o' => offset = Some('o'),
                    'n' => {
                        let Some(v) = value() else {
                            return self.bad_option(name, a);
                        };
                        match v.parse::<usize>() {
                            Ok(n) if n > 0 => least = n,
                            _ => {
                                self.fail(&mut o, name, "invalid_number", x1("value", v), 1);
                                return o;
                            }
                        }
                        break;
                    }
                    't' => {
                        match value().as_deref() {
                            Some(t @ ("o" | "d" | "x")) => offset = t.chars().next(),
                            _ => return self.bad_option(name, a),
                        }
                        break;
                    }
                    _ => return self.bad_option(name, &format!("-{letter}")),
                }
            }
        }
        if files.is_empty() {
            files.push("-".to_owned());
        }
        for f in files.iter().take(64) {
            let Some(data) = self.operand(name, f, &mut stdin, &mut o) else {
                continue;
            };
            if !self.ctx.meter.work(64 + data.len() as u64)
                || !self.ctx.meter.build(data.len().saturating_mul(2))
            {
                break;
            }
            let mut at = 0usize;
            for run in data.split(|b| !(*b == b'\t' || (0x20..=0x7e).contains(b))) {
                if run.len() >= least {
                    let mut head = String::new();
                    if named {
                        head.push_str(f);
                        head.push_str(": ");
                    }
                    match offset {
                        Some('o') => head.push_str(&format!("{at:7o} ")),
                        Some('d') => head.push_str(&format!("{at:7} ")),
                        Some('x') => head.push_str(&format!("{at:7x} ")),
                        _ => {}
                    }
                    let head = octets::encode(&head);
                    if !self.ctx.meter.build(head.len()) {
                        return o;
                    }
                    o.stdout.extend_from_slice(&head);
                    o.stdout.extend_from_slice(run);
                    o.stdout.push(b'\n');
                }
                at = at.saturating_add(run.len()).saturating_add(1);
            }
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn run(formats: &[&str], data: &[u8]) -> String {
        let formats: Vec<Vec<Unit>> = formats.iter().filter_map(|f| parse_format(f)).collect();
        let block = formats
            .iter()
            .map(|f| f.iter().map(Unit::length).sum::<usize>())
            .max()
            .unwrap_or(1);
        let mut out = Vec::new();
        for (i, chunk) in data.chunks(block.max(1)).enumerate() {
            let mut padded = vec![0; block];
            padded[..chunk.len()].copy_from_slice(chunk);
            for format in &formats {
                let mut cursor = 0;
                for unit in format {
                    if !unit
                        .pieces
                        .iter()
                        .any(|p| matches!(p, Piece::Value(_, Kind::Offset { last: true, .. })))
                    {
                        render(unit, &padded, &mut cursor, chunk.len(), i * block, &mut out);
                    }
                }
            }
        }
        closing(&formats, data.len(), &mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// What BusyBox 1.37.0 printed for `web01\n`.
    #[test]
    fn the_built_in_formats_match_busybox() {
        let pad = |n: usize| " ".repeat(n);
        assert_eq!(
            run(builtin_format(' '), b"web01\n"),
            format!("0000000 6577 3062 0a31{}\n0000006\n", pad(25))
        );
        assert_eq!(
            run(builtin_format('x'), b"web01\n"),
            format!("0000000    6577    3062    0a31{}\n0000006\n", pad(40))
        );
        assert_eq!(
            run(builtin_format('C'), b"web01\n"),
            format!("00000000  77 65 62 30 31 0a{}|web01.|\n00000006\n", pad(33))
        );
        assert_eq!(run(&["/1 \"%02x\""], b"web"), "776562");
        assert_eq!(run(&["1/1 \"%02x\" \" \""], b"we"), "77 65 ");
        assert_eq!(
            run(&["\"%07.7_ax \" 2/1 \"%02x\" \"\\n\""], b"abc"),
            "0000000 6162\n0000002 63  \n"
        );
    }

    #[test]
    fn xxd_reverses_what_it_prints() {
        assert_eq!(revert_plain(b"4142 4344\n4\n"), b"ABCD");
        assert_eq!(revert_plain(b"zz41\n"), b"");
        assert_eq!(revert(b"00000004: 4142\n", 1024), b"\0\0\0\0AB");
        assert_eq!(revert(b"ffffffffffffffffffff: 41\n", 1024), b"");
    }

    proptest! {
        #[test]
        fn formats_and_input_never_panic(
            format in "[0-9/ \"%_a-zA-Z.\\\\-]{0,40}",
            data in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            if let Some(units) = parse_format(&format) {
                let block: usize = units.iter().map(Unit::length).fold(0, usize::saturating_add);
                if block > 0 && block <= MAX_BLOCK {
                    let mut out = Vec::new();
                    let mut cursor = 0;
                    let padded = vec![0; block];
                    for unit in &units {
                        render(unit, &padded, &mut cursor, data.len().min(block), 0, &mut out);
                    }
                }
            }
            let _ = revert(&data, 4096);
            let _ = revert_plain(&data);
        }
    }
}
