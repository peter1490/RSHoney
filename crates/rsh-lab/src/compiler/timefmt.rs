//! Time formats: candidate runtime formats for a recognised date style, each verified by
//! rendering the captured instants through the real `rsh-profile` text engine.

use std::sync::Arc;

use indexmap::IndexMap;
use rsh_base::{Env, SystemEnv};
use rsh_profile::spec::{
    FileTimeSpec, PatternSpec, TextTemplatesSpec, TimeFormatSpec, TimeSourceSpec, VariableSpec,
};
use rsh_profile::{GeneratorRegistry, TemplateSource, TextInput, TextTemplates};

use crate::recognise::{DateFormat, DateStyle, find_dates};

/// Year assumed for formats that print none (a leap year, so 29 February exists).
const YEARLESS: i32 = 2024;

fn zone_pattern(zone: &str) -> Option<(String, i32)> {
    match zone {
        "GMT" | "UTC" | "UT" | "Z" => Some((zone.to_owned(), 0)),
        _ => {
            let b = zone.as_bytes();
            let sign = match b.first()? {
                b'+' => 1i32,
                b'-' => -1i32,
                _ => return None,
            };
            let digits: String = zone.chars().filter(char::is_ascii_digit).collect();
            let h: i32 = digits.get(..2)?.parse().ok()?;
            let m: i32 = digits.get(2..4).map_or(Some(0), |s| s.parse().ok())?;
            let secs = sign * (h * 3600 + m * 60);
            let pat = if zone.contains(':') {
                "[offset_hour sign:mandatory]:[offset_minute]"
            } else if digits.len() == 2 {
                "[offset_hour sign:mandatory]"
            } else {
                "[offset_hour sign:mandatory][offset_minute]"
            };
            Some((pat.to_owned(), secs))
        }
    }
}

fn pattern(format: String, utc_offset_secs: i32) -> TimeFormatSpec {
    TimeFormatSpec::Pattern(PatternSpec {
        format,
        utc_offset_secs,
    })
}

/// Runtime formats that may write dates in `style`, most specific first.
pub fn candidates(style: &DateStyle) -> Vec<TimeFormatSpec> {
    let mut out = Vec::new();
    let sec = if style.seconds { ":[second]" } else { "" };
    match style.format {
        DateFormat::Imf => {
            let zone = style.zone.clone().unwrap_or_default();
            if style.weekday && style.seconds && zone == "GMT" {
                out.push(TimeFormatSpec::HttpDate);
            }
            if let Some((z, off)) = zone_pattern(&zone) {
                let wd = if style.weekday {
                    "[weekday repr:short], "
                } else {
                    ""
                };
                for day in ["[day]", "[day padding:none]"] {
                    out.push(pattern(
                        format!("{wd}{day} [month repr:short] [year] [hour]:[minute]{sec} {z}"),
                        off,
                    ));
                }
            }
        }
        DateFormat::Rfc850 => {
            out.push(TimeFormatSpec::Rfc850);
            let zone = style.zone.clone().unwrap_or_else(|| "GMT".into());
            let year = if style.sep.as_deref() == Some("y4") {
                "[year]"
            } else {
                "[year repr:last_two]"
            };
            for wd in ["[weekday]", "[weekday repr:short]"] {
                out.push(pattern(
                    format!(
                        "{wd}, [day]-[month repr:short]-{year} [hour]:[minute]:[second] {zone}"
                    ),
                    0,
                ));
            }
        }
        DateFormat::Asctime => {
            out.push(TimeFormatSpec::Asctime);
            out.push(pattern(
                "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]".into(),
                0,
            ));
        }
        DateFormat::Iso8601 => {
            let sep = style.sep.clone().unwrap_or_else(|| "T".into());
            let frac = if style.frac_digits > 0 {
                format!(".[subsecond digits:{}]", style.frac_digits.min(9))
            } else {
                String::new()
            };
            let (zone, off) = match style.zone.as_deref() {
                None => (String::new(), 0),
                Some(z) => match zone_pattern(z) {
                    Some(p) => p,
                    None => return out,
                },
            };
            if sep == "T" && style.seconds && style.frac_digits == 0 && zone == "Z" {
                out.push(TimeFormatSpec::Rfc3339);
            }
            out.push(pattern(
                format!("[year]-[month]-[day]{sep}[hour]:[minute]{sec}{frac}{zone}"),
                off,
            ));
        }
        DateFormat::Syslog => out.push(pattern(
            "[month repr:short] [day padding:space] [hour]:[minute]:[second]".into(),
            0,
        )),
        DateFormat::TimeOfDay => out.push(pattern("[hour]:[minute]:[second]".into(), 0)),
    }
    out
}

/// The instant an example shows (whole seconds), and the example with fraction digits zeroed
/// (the verification renders whole seconds).
fn instant(style: &DateStyle, example: &[u8]) -> Option<(i64, Vec<u8>)> {
    let d = find_dates(example)
        .into_iter()
        .find(|d| d.range == (0..example.len()) && d.style == *style)?;
    let unix = if style.format == DateFormat::TimeOfDay {
        d.seconds_of_day() as f64
    } else {
        d.unix(YEARLESS)?
    };
    let mut masked = example.to_vec();
    if style.frac_digits > 0 {
        let n = style.frac_digits;
        let mut i = masked.len();
        while i > 0 {
            i -= 1;
            let is_sep = matches!(masked.get(i), Some(b'.' | b','));
            let digits_follow = (1..=n).all(|k| masked.get(i + k).is_some_and(u8::is_ascii_digit));
            if is_sep && digits_follow {
                for k in 1..=n {
                    if let Some(b) = masked.get_mut(i + k) {
                        *b = b'0';
                    }
                }
                break;
            }
        }
    }
    Some((unix.floor() as i64, masked))
}

/// Renders `format` at `unix` through the runtime's text engine.
pub async fn render_at(format: &TimeFormatSpec, unix: i64) -> Result<Vec<u8>, String> {
    let mut variables = IndexMap::new();
    variables.insert(
        "t".to_owned(),
        VariableSpec {
            file_time: Some(FileTimeSpec {
                from: TimeSourceSpec::Unix(unix),
                format: format.clone(),
            }),
            ..VariableSpec::default()
        },
    );
    let mut templates = IndexMap::new();
    templates.insert("x".to_owned(), TemplateSource::text("${t}"));
    let spec = TextTemplatesSpec {
        variables,
        templates,
        ..TextTemplatesSpec::default()
    };
    let tt = TextTemplates::from_spec("time-format-check", &spec, &GeneratorRegistry::new())
        .map_err(|e| e.to_string())?;
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let facts = serde_json::Value::Object(Default::default());
    tt.render("x", &TextInput::new(env.as_ref(), &facts))
        .await
        .map(|b| b.to_vec())
        .map_err(|e| e.to_string())
}

/// The first candidate format that reproduces every example, or why none does.
pub async fn verified_format(
    style: &DateStyle,
    examples: &[&[u8]],
) -> Result<TimeFormatSpec, String> {
    let mut points = Vec::new();
    for ex in examples {
        match instant(style, ex) {
            Some(p) => points.push(p),
            None => {
                return Err(format!(
                    "example {:?} is not a date in the recognised style",
                    String::from_utf8_lossy(ex)
                ));
            }
        }
    }
    if points.is_empty() {
        return Err("no example to verify a time format against".into());
    }
    let mut tried = Vec::new();
    'cand: for c in candidates(style) {
        for (unix, want) in &points {
            match render_at(&c, *unix).await {
                Ok(got) if got == *want => {}
                Ok(got) => {
                    tried.push(format!(
                        "{c:?} gives {:?} for {:?}",
                        String::from_utf8_lossy(&got),
                        String::from_utf8_lossy(want)
                    ));
                    continue 'cand;
                }
                Err(e) => {
                    tried.push(format!("{c:?}: {e}"));
                    continue 'cand;
                }
            }
        }
        return Ok(c);
    }
    Err(format!(
        "no runtime time format reproduces the captured dates ({})",
        if tried.is_empty() {
            "no candidate for this style".to_owned()
        } else {
            tried.join("; ")
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn style_of(s: &str) -> DateStyle {
        find_dates(s.as_bytes()).remove(0).style
    }

    #[tokio::test]
    async fn imf_gmt_is_http_date() {
        let ex = "Mon, 14 Dec 2026 18:39:00 GMT";
        let f = verified_format(&style_of(ex), &[ex.as_bytes()])
            .await
            .unwrap();
        assert_eq!(f, TimeFormatSpec::HttpDate);
    }

    #[tokio::test]
    async fn imf_numeric_zone_is_a_pattern() {
        let ex = "Mon, 14 Dec 2026 19:39:00 +0100";
        let f = verified_format(&style_of(ex), &[ex.as_bytes()])
            .await
            .unwrap();
        match f {
            TimeFormatSpec::Pattern(p) => assert_eq!(p.utc_offset_secs, 3600),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn asctime_rfc850_iso_syslog_tod() {
        for ex in [
            "Mon Dec  7 18:39:00 2026",
            "Monday, 14-Dec-26 18:39:00 GMT",
            "2026-12-14T18:39:00Z",
            "2026-12-14 18:39:00.250",
            "Dec  4 18:39:00",
            "18:39:00",
        ] {
            let st = style_of(ex);
            let f = verified_format(&st, &[ex.as_bytes()]).await;
            assert!(f.is_ok(), "{ex}: {f:?}");
        }
    }

    #[tokio::test]
    async fn wrong_examples_are_rejected() {
        let st = style_of("Mon, 14 Dec 2026 18:39:00 GMT");
        // Weekday inconsistent with the date: no format reproduces it.
        let r = verified_format(&st, &[b"Tue, 14 Dec 2026 18:39:00 GMT"]).await;
        assert!(r.is_err());
    }
}
