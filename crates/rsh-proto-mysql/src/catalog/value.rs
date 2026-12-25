//! Literals a statement writes, their conversion to a column's type, and the column
//! definition a declared type travels with.

use std::time::UNIX_EPOCH;

use super::dml::flags_of;
use super::state::SessionColumn;
use super::{CatalogSpec, Cursor, Cx};
use crate::codec::column_flags;
use crate::responder::{ColumnSpec, QueryRequest, UserValueKind, literal_value};
use crate::sqltok::{TokenKind, decode_hex};
use crate::template::{Template, render_time};

/// A literal value of a statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Literal {
    Null,
    Default,
    Text(String),
    /// Bytes of a hexadecimal or bit literal, or of a binary value.
    Binary(Vec<u8>),
    Number(String),
    /// `NOW()` / `CURRENT_TIMESTAMP`.
    Now,
}

impl Literal {
    /// `- literal`.
    pub(crate) fn negated(&self) -> Option<Literal> {
        match self {
            Literal::Number(n) => Some(Literal::Number(match n.strip_prefix('-') {
                Some(rest) => rest.to_owned(),
                None => format!("-{n}"),
            })),
            _ => None,
        }
    }
}

/// Takes one literal.
pub(crate) fn literal(cur: &mut Cursor<'_>) -> Option<Literal> {
    let t = cur.peek()?;
    match t.kind {
        TokenKind::Number => {
            cur.advance();
            Some(Literal::Number(t.value.clone()))
        }
        TokenKind::Operator if t.value == "-" || t.value == "+" => {
            cur.advance();
            let v = literal(cur)?;
            if t.value == "-" {
                v.negated()
            } else {
                matches!(v, Literal::Number(_)).then_some(v)
            }
        }
        TokenKind::String => {
            let mut s = String::new();
            // Adjacent strings are one literal.
            while let Some(t) = cur.peek().filter(|t| t.kind == TokenKind::String) {
                s.push_str(&t.value);
                cur.advance();
                if s.len() > super::state::MAX_VALUE {
                    return None;
                }
            }
            Some(Literal::Text(s))
        }
        TokenKind::Hex => {
            cur.advance();
            let bytes = decode_hex(&t.value)?;
            (bytes.len() <= super::state::MAX_VALUE).then_some(Literal::Binary(bytes))
        }
        TokenKind::Variable => {
            let name = t.value.strip_prefix('@').filter(|n| !n.starts_with('@'))?;
            cur.advance();
            Some(user_variable(cur.req, name))
        }
        TokenKind::Word => match t.value.as_str() {
            "null" => cur.word("null").then_some(Literal::Null),
            "true" => cur.word("true").then(|| Literal::Number("1".into())),
            "false" => cur.word("false").then(|| Literal::Number("0".into())),
            "default" => {
                cur.advance();
                (!cur.peek().is_some_and(|t| t.is_punct("("))).then_some(Literal::Default)
            }
            "now" | "current_timestamp" | "localtime" | "localtimestamp" => {
                let now = t.value == "now";
                cur.advance();
                match cur.group() {
                    Some([]) => Some(Literal::Now),
                    Some(_) => None,
                    None => (!now).then_some(Literal::Now),
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// What a user variable holds: `NULL` for one that was never set.
pub(crate) fn user_variable(req: &QueryRequest<'_>, name: &str) -> Literal {
    let key = name.to_ascii_lowercase();
    let Some(written) = req.session.user_variables.get(&key) else {
        return Literal::Null;
    };
    let kind = req
        .session
        .user_variable_kinds
        .get(&key)
        .copied()
        .unwrap_or_default();
    match kind {
        UserValueKind::Null => Literal::Null,
        UserValueKind::Integer | UserValueKind::Decimal | UserValueKind::Real => {
            Literal::Number(String::from_utf8_lossy(&literal_value(kind, written)).into_owned())
        }
        UserValueKind::Binary => Literal::Binary(literal_value(kind, written)),
        UserValueKind::String => Literal::Text(written.clone()),
    }
}

/// The wall clock of the session.
pub(crate) fn now(cx: &Cx<'_>) -> String {
    now_at(cx.req)
}

/// The wall clock of a request.
pub(crate) fn now_at(req: &QueryRequest<'_>) -> String {
    let nanos = req
        .now
        .duration_since(UNIX_EPOCH)
        .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
        .unwrap_or(0);
    render_time(
        nanos,
        "[year]-[month]-[day] [hour]:[minute]:[second]",
        req.utc_offset_minutes,
    )
    .unwrap_or_default()
}

/// What a column's `DEFAULT` gives a new row.
pub(crate) fn default_value(_cx: &Cx<'_>, default: &str) -> Option<Literal> {
    Some(if default.eq_ignore_ascii_case("current_timestamp") {
        Literal::Now
    } else {
        Literal::Text(default.to_owned())
    })
}

/// A declared type taken apart: base name, arguments, unsigned.
pub(crate) fn parse_type(ty: &str) -> (&str, Vec<u32>, bool) {
    let unsigned = ty.ends_with(" unsigned");
    let ty = ty.strip_suffix(" unsigned").unwrap_or(ty);
    match ty.split_once('(') {
        Some((base, rest)) => {
            let args = rest
                .trim_end_matches(')')
                .split(',')
                .filter_map(|a| a.trim().parse().ok())
                .collect();
            (base, args, unsigned)
        }
        None => (ty, Vec::new(), unsigned),
    }
}

/// The outcome of storing a value in a column.
pub(crate) enum Conversion {
    Value(Vec<u8>),
    /// Stored rounded or cut, with a note.
    Truncated(Vec<u8>),
    /// Stored, with a note of its own: error key, type word and the value as written.
    Noted(Vec<u8>, &'static str, &'static str, String),
    /// Error key, type word and the value as written.
    Refused(&'static str, &'static str, String),
    /// Not something this module can tell.
    Unknown,
}

/// A number literal as a string column stores it.
fn number_text(n: &str) -> Option<String> {
    if n.contains(['e', 'E']) {
        let v: f64 = n.parse().ok()?;
        return v.is_finite().then(|| v.to_string());
    }
    let (sign, digits) = n.strip_prefix('-').map_or(("", n), |d| ("-", d));
    let (int, frac) = digits
        .split_once('.')
        .map_or((digits, None), |(i, f)| (i, Some(f)));
    let int = int.trim_start_matches('0');
    let int = if int.is_empty() { "0" } else { int };
    let zero = int == "0" && frac.is_none_or(|f| f.bytes().all(|b| b == b'0'));
    let sign = if zero { "" } else { sign };
    Some(match frac.filter(|f| !f.is_empty()) {
        Some(f) => format!("{sign}{int}.{f}"),
        None => format!("{sign}{int}"),
    })
}

fn integer(text: &str, base: &str, unsigned: bool, written_number: bool) -> Conversion {
    let trimmed = text.trim();
    let value: i128 = if let Ok(v) = trimmed.parse::<i128>() {
        v
    } else if written_number && let Ok(f) = trimmed.parse::<f64>() {
        if !f.is_finite() || f.abs() > 1e19 {
            return Conversion::Refused("out_of_range", "integer", text.to_owned());
        }
        // `as` saturates; the magnitude was bounded above.
        f.round() as i128
    } else if trimmed.parse::<f64>().is_ok()
        || trimmed.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+')
    {
        return Conversion::Unknown;
    } else {
        return Conversion::Refused("incorrect_value", "integer", text.to_owned());
    };
    let bits: u32 = match base {
        "tinyint" => 8,
        "smallint" => 16,
        "mediumint" => 24,
        "int" => 32,
        _ => 64,
    };
    let span = 1i128 << bits;
    let (low, high) = if unsigned {
        (0, span.saturating_sub(1))
    } else {
        (-(span / 2), (span / 2).saturating_sub(1))
    };
    if value < low || value > high {
        return Conversion::Refused("out_of_range", "integer", text.to_owned());
    }
    Conversion::Value(value.to_string().into_bytes())
}

fn decimal(text: &str, precision: u32, scale: u32, unsigned: bool) -> Conversion {
    let refused = |k| Conversion::Refused(k, "decimal", text.to_owned());
    let trimmed = text.trim();
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    let all_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if (int.is_empty() && frac.is_empty()) || !all_digits(int) || !all_digits(frac) {
        return if digits.starts_with(|c: char| c.is_ascii_digit()) {
            Conversion::Unknown
        } else {
            refused("incorrect_value")
        };
    }
    if precision > 65 || scale > precision || int.len() > 80 {
        return Conversion::Unknown;
    }
    let scale = scale as usize;
    let mut kept: Vec<u8> = int.bytes().chain(frac.bytes().take(scale)).collect();
    kept.resize(int.len().saturating_add(scale), b'0');
    let rest = frac.get(scale.min(frac.len())..).unwrap_or_default();
    let truncated = rest.bytes().any(|b| b != b'0');
    if rest.bytes().next().is_some_and(|b| b >= b'5') {
        let mut carry = true;
        for d in kept.iter_mut().rev() {
            if *d == b'9' {
                *d = b'0';
            } else {
                *d = d.saturating_add(1);
                carry = false;
                break;
            }
        }
        if carry {
            kept.insert(0, b'1');
        }
    }
    let split = kept.len().saturating_sub(scale);
    let text_of = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (int, frac) = kept.split_at(split.min(kept.len()));
    let int = text_of(int);
    let int = int.trim_start_matches('0');
    if int.len() > (precision as usize).saturating_sub(scale) {
        return refused("out_of_range");
    }
    let int = if int.is_empty() { "0" } else { int };
    let zero = int == "0" && frac.iter().all(|&b| b == b'0');
    if negative && !zero && unsigned {
        return refused("out_of_range");
    }
    let sign = if negative && !zero { "-" } else { "" };
    let out = if scale == 0 {
        format!("{sign}{int}")
    } else {
        format!("{sign}{int}.{}", text_of(frac))
    };
    if truncated {
        Conversion::Truncated(out.into_bytes())
    } else {
        Conversion::Value(out.into_bytes())
    }
}

/// Days of a month.
pub(crate) fn days_in(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

/// `YYYY-M-D[ H:M[:S]]` as year, month, day, hour, minute, second.
pub(crate) fn parse_datetime(s: &str) -> Option<[u32; 6]> {
    let s = s.trim();
    let (date, time) = match s.split_once([' ', 'T']) {
        Some((d, t)) => (d, Some(t.trim_start())),
        None => (s, None),
    };
    let number = |p: &str, max: usize| {
        (!p.is_empty() && p.len() <= max && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u32>().ok())
            .flatten()
    };
    let mut parts = date.split('-');
    let year = parts.next().filter(|p| p.len() == 4)?;
    let out_year = number(year, 4)?;
    let month = number(parts.next()?, 2)?;
    let day = number(parts.next()?, 2)?;
    if parts.next().is_some() || month == 0 || month > 12 || day == 0 {
        return None;
    }
    if day > days_in(out_year, month) {
        return None;
    }
    let mut out = [out_year, month, day, 0, 0, 0];
    if let Some(time) = time {
        let mut parts = time.split(':');
        let hour = number(parts.next()?, 2)?;
        let minute = number(parts.next()?, 2)?;
        let second = match parts.next() {
            Some(sec) => number(sec, 2)?,
            None => 0,
        };
        if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        out = [out_year, month, day, hour, minute, second];
    }
    Some(out)
}

/// A number as a column shows it: a `FLOAT` keeps six significant digits.
pub(crate) fn float_text(base: &str, f: f64) -> String {
    let kept = if base == "float" {
        format!("{:.5e}", f as f32).parse().unwrap_or(f)
    } else {
        f
    };
    kept.to_string()
}

/// Whether a `TIMESTAMP` holds this time of the session's clock.
pub(crate) fn timestamp_holds(cx: &Cx<'_>, time: [u32; 6]) -> bool {
    let limits = &cx.spec.limits;
    let (Some(first), Some(last)) = (
        parse_datetime(&limits.timestamp_first),
        parse_datetime(&limits.timestamp_last),
    ) else {
        return false;
    };
    let offset = i64::from(cx.req.utc_offset_minutes).saturating_mul(60);
    let utc = seconds_of(time).saturating_sub(offset);
    (seconds_of(first)..=seconds_of(last)).contains(&utc)
}

/// Seconds from 1970-01-01 00:00:00 of a proleptic Gregorian time.
fn seconds_of([year, month, day, hour, minute, second]: [u32; 6]) -> i64 {
    let year = i64::from(year).saturating_sub(i64::from(month <= 2));
    let (era, of_era) = (year.div_euclid(400), year.rem_euclid(400));
    // Months counted from March.
    let from_march = (i64::from(month).saturating_add(9)) % 12;
    let of_year = (from_march.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(i64::from(day).saturating_sub(1));
    let day_of_era = (of_era.saturating_mul(365))
        .saturating_add(of_era / 4 - of_era / 100)
        .saturating_add(of_year);
    era.saturating_mul(146_097)
        .saturating_add(day_of_era)
        .saturating_sub(719_468)
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn text_of_literal(cx: &Cx<'_>, v: &Literal) -> Option<String> {
    match v {
        Literal::Text(t) => Some(t.clone()),
        Literal::Number(n) => number_text(n),
        Literal::Now => Some(now(cx)),
        Literal::Binary(b) => std::str::from_utf8(b).ok().map(str::to_owned),
        Literal::Null | Literal::Default => None,
    }
}

/// Bytes stored in a `binary`, `varbinary` or blob column.
fn binary_value(base: &str, args: &[u32], bytes: Vec<u8>) -> Conversion {
    let max = match base {
        "binary" | "varbinary" => args.first().copied().unwrap_or(1) as usize,
        "tinyblob" => 255,
        "blob" => 65_535,
        _ => usize::MAX,
    };
    if bytes.len() > max {
        return Conversion::Refused(
            "data_too_long",
            "string",
            String::from_utf8_lossy(&bytes).into_owned(),
        );
    }
    let mut out = bytes;
    if base == "binary" {
        out.resize(max, 0);
    }
    Conversion::Value(out)
}

/// What storing `v` in `column` gives, in strict mode.
pub(crate) fn convert(cx: &Cx<'_>, column: &SessionColumn, v: &Literal) -> Conversion {
    let (base, args, unsigned) = parse_type(&column.ty);
    let binary = matches!(
        base,
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob"
    );
    if binary {
        let bytes = match v {
            Literal::Binary(b) => b.clone(),
            v => match text_of_literal(cx, v) {
                Some(t) => t.into_bytes(),
                None => return Conversion::Unknown,
            },
        };
        return binary_value(base, &args, bytes);
    }
    // A hexadecimal value is a number where a number is wanted; not worked out here.
    if matches!(v, Literal::Binary(_))
        && !matches!(
            base,
            "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext"
        )
    {
        return Conversion::Unknown;
    }
    let Some(text) = text_of_literal(cx, v) else {
        return Conversion::Unknown;
    };
    let number = matches!(v, Literal::Number(_));
    match base {
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint" => {
            integer(&text, base, unsigned, number)
        }
        "decimal" => {
            let precision = args.first().copied().unwrap_or(10);
            let scale = args.get(1).copied().unwrap_or(0);
            decimal(&text, precision, scale, unsigned)
        }
        "float" | "double" => match text.trim().parse::<f64>() {
            Ok(f) if f.is_finite() && f.abs() < 1e14 && (f == 0.0 || f.abs() > 1e-4) => {
                Conversion::Value(float_text(base, f).into_bytes())
            }
            Ok(_) => Conversion::Unknown,
            Err(_) => Conversion::Refused("data_truncated", "double", text),
        },
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" => {
            let max = match base {
                "char" | "varchar" => args.first().copied().unwrap_or(1) as usize,
                "tinytext" => 255,
                "text" => 65_535,
                _ => usize::MAX,
            };
            let mut out = text.clone();
            if base == "char" {
                out.truncate(out.trim_end_matches(' ').len());
            }
            if out.chars().count() <= max {
                return Conversion::Value(out.into_bytes());
            }
            let cut: String = out.chars().take(max).collect();
            if out.chars().skip(max).all(|c| c == ' ') {
                Conversion::Truncated(cut.into_bytes())
            } else {
                Conversion::Refused("data_too_long", "string", text)
            }
        }
        "datetime" | "timestamp" | "date" => {
            let word = if base == "date" { "date" } else { "datetime" };
            if number {
                return Conversion::Unknown;
            }
            match parse_datetime(&text) {
                Some(t) if base == "timestamp" && !timestamp_holds(cx, t) => {
                    Conversion::Refused("incorrect_datetime", word, text)
                }
                Some([y, mo, d, h, mi, s]) if base == "date" => {
                    let kept = format!("{y:04}-{mo:02}-{d:02}").into_bytes();
                    if [h, mi, s] == [0; 3] {
                        Conversion::Value(kept)
                    } else {
                        // The time of day is dropped, and said to be.
                        Conversion::Noted(kept, "incorrect_datetime", word, text)
                    }
                }
                Some([y, mo, d, h, mi, s]) => Conversion::Value(
                    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}").into_bytes(),
                ),
                None if text.contains('.') => Conversion::Unknown,
                None => Conversion::Refused("incorrect_datetime", word, text),
            }
        }
        _ => Conversion::Unknown,
    }
}

/// Braces of a name are not substitutions.
pub(crate) fn literal_template(s: &str) -> Template {
    Template::new(s.replace('{', "{{").replace('}', "}}"))
}

/// The column definition of a declared column; `None` for a type the descriptor has no
/// layout for.
pub(crate) fn column_spec(
    spec: &CatalogSpec,
    database: &str,
    table: &str,
    column: &SessionColumn,
) -> Option<ColumnSpec> {
    let (base, args, unsigned) = parse_type(&column.ty);
    let with_unsigned;
    let base_key = if unsigned {
        with_unsigned = format!("{base} unsigned");
        &with_unsigned
    } else {
        base
    };
    let ct = spec
        .column_types
        .get(&column.ty)
        .or_else(|| spec.column_types.get(base_key))
        .or_else(|| spec.column_types.get(base))?;
    let first = args.first().copied().unwrap_or(1);
    let scale = args.get(1).copied().unwrap_or(0);
    let length = match base {
        "char" | "varchar" | "binary" | "varbinary" => first.saturating_mul(ct.length),
        "decimal" => args
            .first()
            .copied()
            .unwrap_or(10)
            .saturating_add(u32::from(scale > 0))
            .saturating_add(if unsigned { 0 } else { ct.length }),
        "bit" => first,
        _ => ct.length,
    };
    let mut flags = ct.flags | flags_of(column);
    if unsigned {
        flags |= column_flags::UNSIGNED;
    }
    let decimals = if base == "decimal" {
        u8::try_from(scale).unwrap_or(0)
    } else {
        ct.decimals
    };
    Some(ColumnSpec {
        catalog: "def".into(),
        schema: literal_template(database),
        table: table.to_owned(),
        org_table: table.to_owned(),
        name: literal_template(&column.name),
        org_name: column.name.clone(),
        charset: ct.charset,
        length,
        type_name: ct.type_name.clone(),
        flags,
        decimals,
        extended_type: None,
        extended_format: None,
    })
}
