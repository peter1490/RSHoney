//! Evaluation state of declared dynamic values: clocks, counter series, fact templates.
//!
//! Clocks are anchored once, when the agent is built, from the wall clock of
//! [`rsh_base::Env`]; afterwards they advance with the monotonic time the caller passes to
//! the state machine, so uptimes never jump backwards when the wall clock is adjusted.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::persona::{ClockDesc, PersonaError, SeriesDesc};
use crate::stats::StatCounter;
use crate::store::DynamicRule;
use crate::value::ValueType;

/// A dynamic rule with names resolved to indices.
#[derive(Clone, Debug)]
pub(crate) enum CompiledRule {
    Uptime(usize),
    Series {
        series: usize,
        divisor: u64,
    },
    Template(Vec<Piece>),
    DateAndTime {
        offset_minutes: i16,
        with_zone: bool,
    },
    Ctime {
        offset_minutes: i16,
    },
    Jitter {
        base: i64,
        spread: u32,
    },
    EngineId,
    EngineBoots,
    EngineTime,
    Stat(StatCounter),
}

#[derive(Clone, Debug)]
pub(crate) enum Piece {
    Lit(String),
    Fact(String),
}

#[derive(Clone, Debug)]
struct SeriesState {
    value: u64,
    frac: f64,
    last: Duration,
    rate: f64,
    jitter: f64,
}

/// Clocks and series.
#[derive(Clone, Debug)]
pub(crate) struct DynState {
    clock_names: BTreeMap<String, usize>,
    /// Centiseconds elapsed since each clock's origin at `mono0`.
    clock_base_centis: Vec<u64>,
    series_names: BTreeMap<String, usize>,
    series: Vec<SeriesState>,
    mono0: Duration,
    wall0_ms: u64,
}

fn parse_template(t: &str, facts: &BTreeMap<String, String>) -> Result<Vec<Piece>, PersonaError> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut rest = t;
    while let Some(pos) = rest.find('$') {
        lit.push_str(rest.get(..pos).unwrap_or(""));
        let after = rest.get(pos + 1..).unwrap_or("");
        if let Some(r) = after.strip_prefix('$') {
            lit.push('$');
            rest = r;
        } else if let Some(r) = after.strip_prefix('{') {
            let end = r.find('}').ok_or_else(|| {
                PersonaError::Invalid(format!("unterminated placeholder in {t:?}"))
            })?;
            let name = r.get(..end).unwrap_or("");
            if !facts.contains_key(name) {
                return Err(PersonaError::Invalid(format!(
                    "template fact {name:?} undefined"
                )));
            }
            if !lit.is_empty() {
                out.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            out.push(Piece::Fact(name.to_owned()));
            rest = r.get(end + 1..).unwrap_or("");
        } else {
            lit.push('$');
            rest = after;
        }
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        out.push(Piece::Lit(lit));
    }
    Ok(out)
}

impl DynState {
    /// Anchors clocks and series at `wall0_ms` (Unix milliseconds) / `mono0`.
    pub(crate) fn new(
        clocks: &BTreeMap<String, ClockDesc>,
        series: &BTreeMap<String, SeriesDesc>,
        wall0_ms: u64,
        mono0: Duration,
    ) -> Self {
        let mut clock_names = BTreeMap::new();
        let mut clock_base_centis = Vec::new();
        for (i, (name, c)) in clocks.iter().enumerate() {
            let elapsed_ms = match c {
                ClockDesc::BootedAtUnix(t) => wall0_ms.saturating_sub(t.saturating_mul(1000)),
                ClockDesc::UpForSecs(s) => s.saturating_mul(1000),
            };
            clock_names.insert(name.clone(), i);
            clock_base_centis.push(elapsed_ms / 10);
        }
        let mut series_names = BTreeMap::new();
        let mut states = Vec::new();
        for (i, (name, s)) in series.iter().enumerate() {
            let mut value = s.initial;
            if let Some(c) = &s.clock
                && let Some(ci) = clock_names.get(c)
            {
                let secs = clock_base_centis.get(*ci).copied().unwrap_or(0) as f64 / 100.0;
                // f64 → u64 casts saturate; the wrapping add keeps 64-bit counter semantics.
                value = value.wrapping_add((s.rate_per_sec * secs) as u64);
            }
            series_names.insert(name.clone(), i);
            states.push(SeriesState {
                value,
                frac: 0.0,
                last: mono0,
                rate: s.rate_per_sec,
                jitter: s.jitter,
            });
        }
        DynState {
            clock_names,
            clock_base_centis,
            series_names,
            series: states,
            mono0,
            wall0_ms,
        }
    }

    /// Resolves a rule against the persona, checking it suits the instance type.
    pub(crate) fn compile(
        &self,
        rule: &DynamicRule,
        ty: ValueType,
        facts: &BTreeMap<String, String>,
    ) -> Result<CompiledRule, PersonaError> {
        use ValueType as T;
        let type_err = |r: &str| {
            Err(PersonaError::Invalid(format!(
                "dynamic rule {r} does not suit type {ty:?}"
            )))
        };
        Ok(match rule {
            DynamicRule::Uptime { clock } => {
                if !matches!(ty, T::Timeticks | T::Integer | T::Gauge32 | T::Counter32) {
                    return type_err("uptime");
                }
                CompiledRule::Uptime(
                    *self.clock_names.get(clock).ok_or_else(|| {
                        PersonaError::Invalid(format!("clock {clock:?} undefined"))
                    })?,
                )
            }
            DynamicRule::Series { series, divisor } => {
                if !matches!(
                    ty,
                    T::Counter32 | T::Counter64 | T::Gauge32 | T::Integer | T::Timeticks
                ) {
                    return type_err("series");
                }
                CompiledRule::Series {
                    series: *self.series_names.get(series).ok_or_else(|| {
                        PersonaError::Invalid(format!("series {series:?} undefined"))
                    })?,
                    divisor: divisor.unwrap_or(1).max(1),
                }
            }
            DynamicRule::Template { template } => {
                if !matches!(ty, T::OctetString | T::IpAddress | T::Oid) {
                    return type_err("template");
                }
                CompiledRule::Template(parse_template(template, facts)?)
            }
            DynamicRule::DateAndTime {
                utc_offset_minutes,
                with_zone,
            } => {
                if ty != T::OctetString {
                    return type_err("date_and_time");
                }
                CompiledRule::DateAndTime {
                    offset_minutes: *utc_offset_minutes,
                    with_zone: *with_zone,
                }
            }
            DynamicRule::Ctime { utc_offset_minutes } => {
                if ty != T::OctetString {
                    return type_err("ctime");
                }
                CompiledRule::Ctime {
                    offset_minutes: *utc_offset_minutes,
                }
            }
            DynamicRule::Jitter { base, spread } => {
                if !matches!(ty, T::Integer | T::Gauge32 | T::Counter32 | T::Timeticks) {
                    return type_err("jitter");
                }
                CompiledRule::Jitter {
                    base: *base,
                    spread: *spread,
                }
            }
            DynamicRule::EngineId => {
                if ty != T::OctetString {
                    return type_err("engine_id");
                }
                CompiledRule::EngineId
            }
            DynamicRule::EngineBoots => CompiledRule::EngineBoots,
            DynamicRule::EngineTime => CompiledRule::EngineTime,
            DynamicRule::Stat { counter } => CompiledRule::Stat(*counter),
        })
    }

    /// Centiseconds since a clock's origin at monotonic time `now`.
    pub(crate) fn clock_centis(&self, clock: usize, now: Duration) -> u64 {
        let base = self.clock_base_centis.get(clock).copied().unwrap_or(0);
        let delta = now.saturating_sub(self.mono0).as_millis() / 10;
        base.saturating_add(u64::try_from(delta).unwrap_or(u64::MAX))
    }

    /// Clock index by name.
    pub(crate) fn clock_index(&self, name: &str) -> Option<usize> {
        self.clock_names.get(name).copied()
    }

    /// Wall-clock Unix milliseconds at monotonic time `now`.
    pub(crate) fn wall_ms(&self, now: Duration) -> u64 {
        let delta = u64::try_from(now.saturating_sub(self.mono0).as_millis()).unwrap_or(u64::MAX);
        self.wall0_ms.saturating_add(delta)
    }

    /// Advances a series to `now` and returns its value. `unit` is a uniform draw in
    /// `[0, 1)` used for the jitter of this increment.
    pub(crate) fn series_value(&mut self, idx: usize, now: Duration, unit: f64) -> u64 {
        let Some(s) = self.series.get_mut(idx) else {
            return 0;
        };
        if now > s.last {
            let dt = (now - s.last).as_secs_f64();
            let factor = 1.0 + s.jitter * (2.0 * unit - 1.0);
            let inc = (s.rate * dt * factor).max(0.0) + s.frac;
            let whole = inc.floor();
            s.frac = inc - whole;
            s.value = s.value.wrapping_add(whole as u64);
            s.last = now;
        }
        s.value
    }
}

/// Renders a template.
pub(crate) fn render(pieces: &[Piece], facts: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for p in pieces {
        match p {
            Piece::Lit(s) => out.push_str(s),
            Piece::Fact(f) => out.push_str(facts.get(f).map(String::as_str).unwrap_or("")),
        }
    }
    out
}

/// Days since 1970-01-01 to a civil date (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 2579 DateAndTime octets for Unix milliseconds shifted by `offset_minutes`.
pub(crate) fn date_and_time(unix_ms: u64, offset_minutes: i16, with_zone: bool) -> Vec<u8> {
    let local_ms = i128::from(unix_ms) + i128::from(offset_minutes) * 60_000;
    let local_ms = i64::try_from(local_ms.max(0)).unwrap_or(i64::MAX);
    let secs = local_ms.div_euclid(1000);
    let deci = (local_ms.rem_euclid(1000) / 100) as u8;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let year = u16::try_from(y.clamp(0, 65_535)).unwrap_or(0);
    let mut out = Vec::with_capacity(11);
    out.extend_from_slice(&year.to_be_bytes());
    out.push(m as u8);
    out.push(d as u8);
    out.push((sod / 3600) as u8);
    out.push(((sod % 3600) / 60) as u8);
    out.push((sod % 60) as u8);
    out.push(deci);
    if with_zone {
        out.push(if offset_minutes < 0 { b'-' } else { b'+' });
        let abs = offset_minutes.unsigned_abs();
        out.push((abs / 60) as u8);
        out.push((abs % 60) as u8);
    }
    out
}

/// C `ctime` text (without the newline) for Unix milliseconds shifted by `offset_minutes`.
pub(crate) fn ctime(unix_ms: u64, offset_minutes: i16) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let local_ms = i128::from(unix_ms) + i128::from(offset_minutes) * 60_000;
    let secs = i64::try_from(local_ms.max(0) / 1000).unwrap_or(i64::MAX);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    // 1970-01-01 was a Thursday.
    let weekday = DAYS
        .get(usize::try_from(days.saturating_add(4).rem_euclid(7)).unwrap_or(0))
        .copied()
        .unwrap_or("");
    let month = MONTHS
        .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("");
    format!(
        "{weekday} {month}{d:>3} {:02}:{:02}:{:02} {y}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_and_time_known_answer() {
        // 2026-01-01T00:00:00.500Z → 2026-01-01 01:00:00.5 at +01:00.
        let v = date_and_time(1_767_225_600_500, 60, true);
        assert_eq!(v, vec![0x07, 0xEA, 1, 1, 1, 0, 0, 5, b'+', 1, 0]);
        let v = date_and_time(951_782_400_000, 0, false); // 2000-02-29
        assert_eq!(&v[..4], &[0x07, 0xD0, 2, 29]);
    }

    #[test]
    fn ctime_known_answers() {
        assert_eq!(ctime(0, 0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(ctime(1_767_225_600_500, 60), "Thu Jan  1 01:00:00 2026");
        assert_eq!(ctime(951_782_400_000, 0), "Tue Feb 29 00:00:00 2000");
    }

    #[test]
    fn templates() {
        let mut facts = BTreeMap::new();
        facts.insert("host".to_string(), "fw01".to_string());
        let p = parse_template("${host}.example $$5", &facts).unwrap();
        assert_eq!(render(&p, &facts), "fw01.example $5");
        assert!(parse_template("${nope}", &facts).is_err());
        assert!(parse_template("${host", &facts).is_err());
    }

    #[test]
    fn series_monotonic_and_wraps() {
        let mut series = BTreeMap::new();
        series.insert(
            "s".to_string(),
            SeriesDesc {
                initial: u64::MAX - 10,
                clock: None,
                rate_per_sec: 100.0,
                jitter: 0.5,
            },
        );
        let mut st = DynState::new(&BTreeMap::new(), &series, 0, Duration::ZERO);
        let a = st.series_value(0, Duration::from_secs(0), 0.3);
        let b = st.series_value(0, Duration::from_secs(1), 0.9);
        assert_eq!(a, u64::MAX - 10);
        // Wrapped past 2^64: 100 ± 50 increments from MAX-10.
        assert!(b < 200, "{b}");
        let c = st.series_value(0, Duration::from_secs(1), 0.0);
        assert_eq!(b, c);
    }
}
