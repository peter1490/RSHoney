//! Text-to-binary conversion of recorded values for clients that ask for binary results.
//!
//! Recorded result rows are kept in text format (what the simple query path carries). On the
//! extended path a client may ask for binary columns; for the built-in types below the binary
//! form is a pure function of the text form, defined by the protocol, not by a product. Values
//! of other types need an explicit `binary_hex` in the descriptor.

/// Converts the text form of a value of type `oid` to its binary send format. `None` when the
/// type is not supported or the text does not parse.
pub fn text_to_binary(oid: u32, text: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(text).ok()?;
    match oid {
        // bool
        16 => match s {
            "t" | "true" | "on" | "1" | "yes" => Some(vec![1]),
            "f" | "false" | "off" | "0" | "no" => Some(vec![0]),
            _ => None,
        },
        // bytea (hex output format)
        17 => {
            let h = s.strip_prefix("\\x")?;
            hex::decode(h).ok()
        }
        // "char"
        18 => Some(text.get(..1).unwrap_or_default().to_vec()),
        // name, text, unknown, bpchar, varchar, json, cstring, xml
        19 | 25 | 705 | 1042 | 1043 | 114 | 2275 | 142 => Some(text.to_vec()),
        // int8
        20 => s.parse::<i64>().ok().map(|v| v.to_be_bytes().to_vec()),
        // int2
        21 => s.parse::<i16>().ok().map(|v| v.to_be_bytes().to_vec()),
        // int4
        23 => s.parse::<i32>().ok().map(|v| v.to_be_bytes().to_vec()),
        // oid, xid, cid, regproc-like OIDs are sent as unsigned 32-bit
        26 | 28 | 29 => s.parse::<u32>().ok().map(|v| v.to_be_bytes().to_vec()),
        // float4
        700 => parse_float(s).map(|v| (v as f32).to_be_bytes().to_vec()),
        // float8
        701 => parse_float(s).map(|v| v.to_be_bytes().to_vec()),
        // jsonb: version byte then text
        3802 => {
            let mut v = vec![1u8];
            v.extend_from_slice(text);
            Some(v)
        }
        // uuid
        2950 => {
            let h: String = s.chars().filter(|c| *c != '-').collect();
            let b = hex::decode(h).ok()?;
            (b.len() == 16).then_some(b)
        }
        // date: days since 2000-01-01
        1082 => days_since_2000(s).map(|d| d.to_be_bytes().to_vec()),
        // timestamp / timestamptz: microseconds since 2000-01-01 00:00:00 UTC
        1114 | 1184 => timestamp_micros(s).map(|v| v.to_be_bytes().to_vec()),
        _ => None,
    }
}

fn parse_float(s: &str) -> Option<f64> {
    match s {
        "NaN" => Some(f64::NAN),
        "Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        _ => s.parse::<f64>().ok(),
    }
}

/// Days from 2000-01-01 to `YYYY-MM-DD`.
fn days_since_2000(s: &str) -> Option<i32> {
    let mut it = s.get(..10)?.split('-');
    let y: i32 = it.next()?.parse().ok()?;
    let m: u8 = it.next()?.parse().ok()?;
    let d: u8 = it.next()?.parse().ok()?;
    let month = time::Month::try_from(m).ok()?;
    let date = time::Date::from_calendar_date(y, month, d).ok()?;
    let epoch = time::Date::from_calendar_date(2000, time::Month::January, 1).ok()?;
    i32::try_from((date - epoch).whole_days()).ok()
}

/// `YYYY-MM-DD HH:MM:SS[.ffffff][±HH[:MM]]` to microseconds since 2000-01-01 UTC.
fn timestamp_micros(s: &str) -> Option<i64> {
    let days = i64::from(days_since_2000(s)?);
    let rest = s.get(11..)?;
    let (clock, offset_secs) = match rest.find(['+', '-']) {
        Some(i) => {
            let (c, o) = rest.split_at(i);
            let sign: i64 = if o.starts_with('-') { -1 } else { 1 };
            let o = o.get(1..)?;
            let mut parts = o.split(':');
            let h: i64 = parts.next()?.parse().ok()?;
            let m: i64 = parts.next().map(str::parse).transpose().ok()?.unwrap_or(0);
            (c, sign * (h * 3600 + m * 60))
        }
        None => (rest, 0),
    };
    let (hms, frac) = match clock.split_once('.') {
        Some((a, b)) => (a, b),
        None => (clock, ""),
    };
    let mut p = hms.split(':');
    let h: i64 = p.next()?.parse().ok()?;
    let mi: i64 = p.next()?.parse().ok()?;
    let se: i64 = p.next()?.parse().ok()?;
    let mut micros: i64 = 0;
    if !frac.is_empty() {
        let digits: String = frac.chars().take(6).collect();
        let n: i64 = digits.parse().ok()?;
        micros = n * 10i64.pow(6u32.saturating_sub(u32::try_from(digits.len()).ok()?));
    }
    let secs = days
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + se)?
        .checked_sub(offset_secs)?;
    secs.checked_mul(1_000_000)?.checked_add(micros)
}

/// Best-effort text of a bound parameter for telemetry: text format as is, binary format for
/// a few integer types; otherwise hex.
pub fn param_display(value: &[u8], binary: bool, oid: u32) -> String {
    if !binary {
        return String::from_utf8_lossy(value).into_owned();
    }
    match (oid, value.len()) {
        (21, 2) => i16::from_be_bytes([value[0], value[1]]).to_string(),
        (23, 4) | (26, 4) => {
            let mut a = [0u8; 4];
            a.copy_from_slice(value);
            if oid == 23 {
                i32::from_be_bytes(a).to_string()
            } else {
                u32::from_be_bytes(a).to_string()
            }
        }
        (20, 8) => {
            let mut a = [0u8; 8];
            a.copy_from_slice(value);
            i64::from_be_bytes(a).to_string()
        }
        (25 | 1043 | 19 | 1042 | 705, _) => String::from_utf8_lossy(value).into_owned(),
        _ => format!("\\x{}", hex::encode(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(text_to_binary(23, b"42"), Some(vec![0, 0, 0, 42]));
        assert_eq!(text_to_binary(20, b"-1"), Some(vec![0xff; 8]));
        assert_eq!(text_to_binary(16, b"t"), Some(vec![1]));
        assert_eq!(text_to_binary(25, b"abc"), Some(b"abc".to_vec()));
        assert_eq!(text_to_binary(17, b"\\x0102"), Some(vec![1, 2]));
        assert_eq!(
            text_to_binary(701, b"1.5"),
            Some(1.5f64.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1082, b"2000-01-02"),
            Some(1i32.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1184, b"2000-01-01 00:00:01.5+00"),
            Some(1_500_000i64.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1114, b"2000-01-01 01:00:00"),
            Some(3_600_000_000i64.to_be_bytes().to_vec())
        );
        assert_eq!(text_to_binary(23, b"x"), None);
        assert_eq!(text_to_binary(1700, b"1"), None);
        assert_eq!(param_display(&[0, 0, 0, 7], true, 23), "7");
        assert_eq!(param_display(&[1, 2], true, 17), "\\x0102");
    }
}
