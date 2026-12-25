//! `echo` escapes and `printf` formatting over bytes (loaders write binaries this way).

/// Interprets backslash escapes as `echo -e` does. Returns the bytes and whether `\c` asked
/// to stop all output.
pub fn echo_escapes(s: &[u8], hex: bool) -> (Vec<u8>, bool) {
    escapes(s, hex, false)
}

/// [`echo_escapes`], also taking `\NNN` without a leading `0` as octal when `bare_octal`
/// (`printf %b`, and the `echo` of some shells).
pub fn escapes(s: &[u8], hex: bool, bare_octal: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let Some(&n) = s.get(i + 1) else {
            out.push(b'\\');
            break;
        };
        i += 2;
        match n {
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'c' => return (out, true),
            b'e' => out.push(0x1b),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'\\' => out.push(b'\\'),
            b'0' => {
                let (v, used) = octal(s.get(i..).unwrap_or_default(), 3);
                out.push(v);
                i += used;
            }
            b'1'..=b'7' if bare_octal => {
                let (v, used) = octal(s.get(i - 1..).unwrap_or_default(), 3);
                out.push(v);
                i = i - 1 + used;
            }
            b'x' if hex => {
                let (v, used) = hexval(s.get(i..).unwrap_or_default());
                if used == 0 {
                    out.extend_from_slice(b"\\x");
                } else {
                    out.push(v);
                    i += used;
                }
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
    }
    (out, false)
}

fn octal(s: &[u8], max: usize) -> (u8, usize) {
    let mut v: u32 = 0;
    let mut n = 0;
    while n < max {
        match s.get(n) {
            Some(d @ b'0'..=b'7') => {
                v = v * 8 + u32::from(d - b'0');
                n += 1;
            }
            _ => break,
        }
    }
    (u8::try_from(v & 0xff).unwrap_or(0), n)
}

fn hexval(s: &[u8]) -> (u8, usize) {
    let mut v: u32 = 0;
    let mut n = 0;
    while n < 2 {
        match s.get(n).and_then(|c| (*c as char).to_digit(16)) {
            Some(d) => {
                v = v * 16 + d;
                n += 1;
            }
            None => break,
        }
    }
    (u8::try_from(v & 0xff).unwrap_or(0), n)
}

/// Escapes of a `printf` format string.
fn format_escape(s: &[u8], i: &mut usize, out: &mut Vec<u8>, hex: bool) {
    let Some(&n) = s.get(*i + 1) else {
        out.push(b'\\');
        *i += 1;
        return;
    };
    *i += 2;
    match n {
        b'0'..=b'7' => {
            let (v, used) = octal(s.get(*i - 1..).unwrap_or_default(), 3);
            out.push(v);
            *i += used.saturating_sub(1);
        }
        b'x' if hex => {
            let (v, used) = hexval(s.get(*i..).unwrap_or_default());
            if used == 0 {
                out.extend_from_slice(b"\\x");
            } else {
                out.push(v);
                *i += used;
            }
        }
        b'"' => out.push(b'"'),
        b'\'' => out.push(b'\''),
        other => {
            let (v, _) = echo_escapes(&[b'\\', other], hex);
            out.extend(v);
        }
    }
}

fn to_i64(a: &[u8]) -> i64 {
    let s = String::from_utf8_lossy(a);
    let t = s.trim();
    if let Some(c) = t.strip_prefix('\'').or_else(|| t.strip_prefix('"')) {
        return c.chars().next().map_or(0, |c| i64::from(u32::from(c)));
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(h, 16).unwrap_or(0);
    }
    if t.len() > 1 && t.starts_with('0') && t.chars().all(|c| c.is_ascii_digit()) {
        return i64::from_str_radix(t, 8).unwrap_or(0);
    }
    t.parse().unwrap_or(0)
}

/// Whether a numeric conversion reads the whole of `a` (nothing counts as zero).
fn is_integer(a: &[u8]) -> bool {
    let t = a.trim_ascii_start();
    if a.is_empty() || t.starts_with(b"'") || t.starts_with(b"\"") {
        return true;
    }
    let t = t
        .strip_prefix(b"-")
        .or_else(|| t.strip_prefix(b"+"))
        .unwrap_or(t);
    let (digits, hex) = match t.strip_prefix(b"0x").or_else(|| t.strip_prefix(b"0X")) {
        Some(h) => (h, true),
        None => (t, false),
    };
    !digits.is_empty()
        && digits.iter().all(|c| {
            if hex {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            }
        })
}

const MAX_WIDTH: usize = 4096;

fn pad(body: Vec<u8>, width: usize, left: bool, zero: bool) -> Vec<u8> {
    let width = width.min(MAX_WIDTH);
    if body.len() >= width {
        return body;
    }
    let fill = width - body.len();
    if left {
        let mut b = body;
        b.extend(std::iter::repeat_n(b' ', fill));
        b
    } else if zero {
        // Zeros go after a sign or a base.
        let lead = match body.as_slice() {
            [b'0', b'x' | b'X', ..] => 2,
            [b'-' | b'+', ..] => 1,
            _ => 0,
        };
        let (sign, digits) = body.split_at(lead);
        let mut b = sign.to_vec();
        b.extend(std::iter::repeat_n(b'0', fill));
        b.extend_from_slice(digits);
        b
    } else {
        let mut b: Vec<u8> = std::iter::repeat_n(b' ', fill).collect();
        b.extend(body);
        b
    }
}

/// `printf FORMAT ARGS…`. The format is reused while arguments remain (bounded).
pub fn printf(format: &[u8], args: &[Vec<u8>], max_out: usize) -> Vec<u8> {
    printf_with(format, args, max_out, true)
}

/// [`printf`] for shells whose format strings lack `\xHH` when `hex` is false.
pub fn printf_with(format: &[u8], args: &[Vec<u8>], max_out: usize, hex: bool) -> Vec<u8> {
    printf_checked(format, args, max_out, hex).0
}

/// How a shell's `printf` differs from the next one.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Forms {
    pub hex: bool,
    /// `%q`, and whether text outside ASCII is printable (a UTF-8 locale).
    pub quote: Option<bool>,
    /// A conversion there is none of stops the output instead of being shown.
    pub strict: bool,
}

/// What a `printf` could not do: the first argument a numeric conversion could not read, and
/// the conversion it does not know with the format it came from.
#[derive(Debug, Default)]
pub(super) struct Failures {
    pub number: Option<Vec<u8>>,
    pub directive: Option<u8>,
}

/// `text` as bash's `%q` writes it: reusable as one word.
pub(super) fn quoted(text: &[u8], utf8: bool) -> Vec<u8> {
    if text.is_empty() {
        return b"''".to_vec();
    }
    let printable = |t: &str| t.chars().all(|c| !c.is_control());
    let plain = if utf8 {
        std::str::from_utf8(text).is_ok_and(printable)
    } else {
        text.iter().all(|c| (32..127).contains(c))
    };
    if !plain {
        let mut out = b"$'".to_vec();
        let mut rest = text;
        while let Some((&c, after)) = rest.split_first() {
            rest = after;
            match c {
                7 => out.extend_from_slice(b"\\a"),
                8 => out.extend_from_slice(b"\\b"),
                9 => out.extend_from_slice(b"\\t"),
                10 => out.extend_from_slice(b"\\n"),
                11 => out.extend_from_slice(b"\\v"),
                12 => out.extend_from_slice(b"\\f"),
                13 => out.extend_from_slice(b"\\r"),
                27 => out.extend_from_slice(b"\\E"),
                b'\'' => out.extend_from_slice(b"\\'"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                32..=126 => out.push(c),
                _ => out.extend(format!("\\{c:03o}").into_bytes()),
            }
        }
        out.push(b'\'');
        return out;
    }
    let mut out = Vec::with_capacity(text.len() * 2);
    for (i, &c) in text.iter().enumerate() {
        let escape = match c {
            b' ' | b'!' | b'"' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b',' | b';' | b'<'
            | b'>' | b'?' | b'[' | b'\\' | b']' | b'^' | b'`' | b'{' | b'|' | b'}' => true,
            b'#' => i == 0,
            b'~' => i == 0 || matches!(text.get(i - 1), Some(b'=' | b':')),
            _ => false,
        };
        if escape {
            out.push(b'\\');
        }
        out.push(c);
    }
    out
}

/// [`printf_with`], with the first argument a numeric conversion could not read.
pub(super) fn printf_checked(
    format: &[u8],
    args: &[Vec<u8>],
    max_out: usize,
    hex: bool,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let forms = Forms {
        hex,
        ..Forms::default()
    };
    let (out, failures) = printf_forms(format, args, max_out, forms);
    (out, failures.number)
}

/// `printf` as one shell or another does it.
pub(super) fn printf_forms(
    format: &[u8],
    args: &[Vec<u8>],
    max_out: usize,
    forms: Forms,
) -> (Vec<u8>, Failures) {
    let hex = forms.hex;
    let mut failures = Failures::default();
    let mut out = Vec::new();
    let mut ai = 0usize;
    let mut rounds = 0;
    loop {
        let mut consumed_any = false;
        let mut i = 0;
        while let Some(&c) = format.get(i) {
            if out.len() > max_out {
                out.truncate(max_out);
                return (out, failures);
            }
            match c {
                b'\\' => format_escape(format, &mut i, &mut out, hex),
                b'%' => {
                    i += 1;
                    if format.get(i) == Some(&b'%') {
                        out.push(b'%');
                        i += 1;
                        continue;
                    }
                    let (mut left, mut zero, mut plus, mut space) = (false, false, false, false);
                    let mut alternate = false;
                    while let Some(f) = format.get(i) {
                        match f {
                            b'-' => left = true,
                            b'0' => zero = true,
                            b'+' => plus = true,
                            b' ' => space = true,
                            b'#' => alternate = true,
                            _ => break,
                        }
                        i += 1;
                    }
                    let mut width = 0usize;
                    if format.get(i) == Some(&b'*') {
                        i += 1;
                        let w = to_i64(args.get(ai).map(Vec::as_slice).unwrap_or_default());
                        ai += 1;
                        consumed_any = true;
                        if w < 0 {
                            left = true;
                        }
                        width = usize::try_from(w.unsigned_abs())
                            .unwrap_or(0)
                            .min(MAX_WIDTH);
                    }
                    while let Some(d @ b'0'..=b'9') = format.get(i) {
                        width = (width * 10 + usize::from(d - b'0')).min(MAX_WIDTH);
                        i += 1;
                    }
                    let mut prec: Option<usize> = None;
                    if format.get(i) == Some(&b'.') {
                        i += 1;
                        let mut p = 0usize;
                        while let Some(d @ b'0'..=b'9') = format.get(i) {
                            p = (p * 10 + usize::from(d - b'0')).min(MAX_WIDTH);
                            i += 1;
                        }
                        prec = Some(p);
                    }
                    while matches!(format.get(i), Some(b'l' | b'h' | b'j' | b'z' | b't')) {
                        i += 1;
                    }
                    let Some(&conv) = format.get(i) else {
                        out.push(b'%');
                        break;
                    };
                    i += 1;
                    let arg = args.get(ai).map(Vec::as_slice);
                    let before = consumed_any;
                    consumed_any |= arg.is_some();
                    ai += 1;
                    let a = arg.unwrap_or_default();
                    let numeric = match conv {
                        b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => is_integer(a),
                        b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                            a.is_empty()
                                || std::str::from_utf8(a.trim_ascii_start())
                                    .is_ok_and(|t| t.parse::<f64>().is_ok())
                        }
                        _ => true,
                    };
                    if !numeric && failures.number.is_none() {
                        failures.number = Some(a.to_vec());
                    }
                    let body: Vec<u8> = match conv {
                        b's' => {
                            let mut v = a.to_vec();
                            if let Some(p) = prec {
                                v.truncate(p);
                            }
                            v
                        }
                        b'b' => escapes(a, hex, true).0,
                        b'q' if forms.quote.is_some() => quoted(a, forms.quote == Some(true)),
                        b'c' => a.first().map(|c| vec![*c]).unwrap_or_default(),
                        b'd' | b'i' => {
                            let n = to_i64(a);
                            let s = if plus && n >= 0 {
                                format!("+{n}")
                            } else if space && n >= 0 {
                                format!(" {n}")
                            } else {
                                n.to_string()
                            };
                            s.into_bytes()
                        }
                        b'u' => (to_i64(a) as u64).to_string().into_bytes(),
                        // `#`: the base is shown, which zero has none of.
                        b'x' if alternate && to_i64(a) != 0 => {
                            format!("{:#x}", to_i64(a)).into_bytes()
                        }
                        b'X' if alternate && to_i64(a) != 0 => {
                            format!("0X{:X}", to_i64(a)).into_bytes()
                        }
                        b'o' if alternate && to_i64(a) != 0 => {
                            format!("0{:o}", to_i64(a)).into_bytes()
                        }
                        b'x' => format!("{:x}", to_i64(a)).into_bytes(),
                        b'X' => format!("{:X}", to_i64(a)).into_bytes(),
                        b'o' => format!("{:o}", to_i64(a)).into_bytes(),
                        b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                            let v: f64 = String::from_utf8_lossy(a).trim().parse().unwrap_or(0.0);
                            let p = prec.unwrap_or(6).min(64);
                            let upper = conv.is_ascii_uppercase();
                            match conv {
                                _ if !v.is_finite() => format!("{v}").to_ascii_lowercase(),
                                b'e' | b'E' => super::awk::fmt_exp(v, p, upper),
                                b'g' | b'G' => super::awk::fmt_general(v, p, false, upper),
                                _ => format!("{v:.p$}"),
                            }
                            .into_bytes()
                        }
                        other if forms.strict => {
                            failures.directive = Some(other);
                            out.truncate(max_out);
                            return (out, failures);
                        }
                        other => {
                            // Shown as it is. It reads no argument: alone it does not make
                            // the format start again.
                            ai -= 1;
                            consumed_any = before;
                            vec![b'%', other]
                        }
                    };
                    let zero_ok = zero
                        && !left
                        && matches!(
                            conv,
                            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'f' | b'e' | b'g'
                        );
                    out.extend(pad(body, width, left, zero_ok));
                }
                other => {
                    out.push(other);
                    i += 1;
                }
            }
        }
        rounds += 1;
        if ai >= args.len() || !consumed_any || rounds > 10_000 {
            break;
        }
    }
    out.truncate(max_out);
    (out, failures)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_escape_forms() {
        assert_eq!(echo_escapes(br"\x7fELF\0101\n", true).0, b"\x7fELFA\n");
        assert_eq!(echo_escapes(br"\101", true).0, br"\101");
        assert_eq!(escapes(br"\177\105\1\18", true, true).0, b"\x7fE\x01\x018");
        assert_eq!(echo_escapes(br"a\cb", true), (b"a".to_vec(), true));
        assert_eq!(echo_escapes(br"\x41", false).0, br"\x41");
        assert_eq!(echo_escapes(br"\q\", true).0, br"\q\");
    }

    #[test]
    fn printf_forms() {
        let a = |v: &[&str]| v.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        assert_eq!(
            printf(br"%s-%5d|%-3s|\n", &a(&["x", "42", "y"]), 1000),
            b"x-   42|y  |\n"
        );
        assert_eq!(printf(br"\x7f\105LF", &[], 100), b"\x7fELF");
        assert_eq!(printf(b"%s\n", &a(&["a", "b"]), 100), b"a\nb\n");
        assert_eq!(
            printf(b"%05.1f %x %%", &a(&["3.14159", "255"]), 100),
            b"003.1 ff %"
        );
        assert_eq!(printf(b"%b", &a(&[r"\x41\n"]), 100), b"A\n");
        assert_eq!(printf(b"%999999999d", &a(&["1"]), 100).len(), 100);
        // A conversion that is none reads nothing: the format is not used again for it.
        assert_eq!(printf(b"%y\n", &a(&["1", "2"]), 100), b"%y\n");
        assert_eq!(printf(b"%y%s\n", &a(&["1", "2"]), 100), b"%y1\n%y2\n");
    }
}
