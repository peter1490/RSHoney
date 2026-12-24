//! Compiled value generators and the extension registry.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use md5::Md5;
use rsh_base::{ConnInfo, Env};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use time::format_description::OwnedFormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

use crate::error::RenderError;
use crate::request::HttpRequestView;
use crate::spec::{
    AlphabetSpec, BytesEncodingSpec, DigestAlgorithmSpec, DigestEncodingSpec, NumberBaseSpec,
    NumberFormatSpec, TimeUnitSpec,
};
use crate::template::{Expr, FactPath, Template};

/// Upper bound on generated random lengths.
pub(crate) const MAX_RANDOM_LEN: usize = 4096;

/// Integer formatting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NumberFormat {
    pub hex: bool,
    pub upper: bool,
    pub width: usize,
}

impl From<&NumberFormatSpec> for NumberFormat {
    fn from(s: &NumberFormatSpec) -> Self {
        Self {
            hex: s.base == NumberBaseSpec::Hex,
            upper: s.upper,
            width: usize::from(s.width),
        }
    }
}

impl NumberFormat {
    pub(crate) fn format(&self, v: i128) -> Vec<u8> {
        let neg = v < 0;
        let mag = v.unsigned_abs();
        let digits = match (self.hex, self.upper) {
            (false, _) => mag.to_string(),
            (true, false) => format!("{mag:x}"),
            (true, true) => format!("{mag:X}"),
        };
        let mut out = String::new();
        if neg {
            out.push('-');
        }
        for _ in digits.len()..self.width {
            out.push('0');
        }
        out.push_str(&digits);
        out.into_bytes()
    }
}

/// Unit of a time count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimeUnit(pub TimeUnitSpec);

impl TimeUnit {
    fn nanos_per_unit(self) -> i128 {
        match self.0 {
            TimeUnitSpec::Seconds => 1_000_000_000,
            TimeUnitSpec::Centiseconds => 10_000_000,
            TimeUnitSpec::Milliseconds => 1_000_000,
            TimeUnitSpec::Microseconds => 1_000,
            TimeUnitSpec::Nanoseconds => 1,
        }
    }

    pub(crate) fn count(self, nanos: i128) -> i128 {
        nanos / self.nanos_per_unit()
    }
}

/// How a time is written.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TimeFormat {
    HttpDate,
    Rfc850,
    Asctime,
    Rfc3339,
    Unix(TimeUnit, NumberFormat),
    Filetime(NumberFormat),
    Pattern(OwnedFormatItem, UtcOffset),
}

/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_EPOCH_OFFSET_SECS: i128 = 11_644_473_600;

fn odt(nanos: i128) -> Result<OffsetDateTime, RenderError> {
    OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|e| RenderError::Time(e.to_string()))
}

impl TimeFormat {
    /// Formats a point in time given in nanoseconds since the Unix epoch.
    pub(crate) fn format(&self, nanos: i128) -> Result<Vec<u8>, RenderError> {
        let terr = |e: time::error::Format| RenderError::Time(e.to_string());
        Ok(match self {
            TimeFormat::HttpDate => odt(nanos)?
                .format(format_description!(
                    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
                ))
                .map_err(terr)?
                .into_bytes(),
            TimeFormat::Rfc850 => odt(nanos)?
                .format(format_description!(
                    "[weekday], [day]-[month repr:short]-[year repr:last_two] [hour]:[minute]:[second] GMT"
                ))
                .map_err(terr)?
                .into_bytes(),
            TimeFormat::Asctime => odt(nanos)?
                .format(format_description!(
                    "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
                ))
                .map_err(terr)?
                .into_bytes(),
            TimeFormat::Rfc3339 => odt(nanos.saturating_sub(nanos.rem_euclid(1_000_000_000)))?
                .format(format_description!(
                    "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
                ))
                .map_err(terr)?
                .into_bytes(),
            TimeFormat::Unix(unit, nf) => nf.format(unit.count(nanos)),
            TimeFormat::Filetime(nf) => {
                let ticks = (nanos / 100).saturating_add(FILETIME_EPOCH_OFFSET_SECS * 10_000_000);
                if ticks < 0 {
                    return Err(RenderError::Time("time before 1601".into()));
                }
                nf.format(ticks)
            }
            TimeFormat::Pattern(item, offset) => odt(nanos)?
                .checked_to_offset(*offset)
                .ok_or_else(|| RenderError::Time("offset out of range".into()))?
                .format(item)
                .map_err(terr)?
                .into_bytes(),
        })
    }
}

/// Current time in nanoseconds since the Unix epoch, according to `env`.
pub(crate) fn now_nanos(env: &dyn Env) -> i128 {
    match env.now().duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// A point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TimeSource {
    Fact(FactPath),
    UnixNanos(i128),
}

/// Parses a fact value into nanoseconds since the Unix epoch.
pub(crate) fn fact_time_nanos(v: &serde_json::Value) -> Option<i128> {
    match v {
        serde_json::Value::Number(n) => n.as_i64().map(|s| i128::from(s) * 1_000_000_000),
        serde_json::Value::String(s) => parse_rfc3339_nanos(s),
        _ => None,
    }
}

/// Parses an RFC 3339 timestamp.
pub(crate) fn parse_rfc3339_nanos(s: &str) -> Option<i128> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(OffsetDateTime::unix_timestamp_nanos)
}

impl TimeSource {
    pub(crate) fn nanos(&self, facts: &serde_json::Value) -> Result<i128, RenderError> {
        match self {
            TimeSource::UnixNanos(n) => Ok(*n),
            TimeSource::Fact(p) => p
                .lookup(facts)
                .and_then(fact_time_nanos)
                .ok_or_else(|| RenderError::Fact(p.dotted.clone())),
        }
    }
}

/// Characters of a preset alphabet.
pub(crate) fn alphabet_chars(a: &AlphabetSpec) -> Result<Vec<u8>, String> {
    const DIGITS: &[u8] = b"0123456789";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let cat = |parts: &[&[u8]]| parts.concat();
    let chars = match a {
        AlphabetSpec::Digits => DIGITS.to_vec(),
        AlphabetSpec::HexLower => b"0123456789abcdef".to_vec(),
        AlphabetSpec::HexUpper => b"0123456789ABCDEF".to_vec(),
        AlphabetSpec::Lower => LOWER.to_vec(),
        AlphabetSpec::Upper => UPPER.to_vec(),
        AlphabetSpec::LowerAlnum => cat(&[LOWER, DIGITS]),
        AlphabetSpec::UpperAlnum => cat(&[UPPER, DIGITS]),
        AlphabetSpec::Alnum => cat(&[UPPER, LOWER, DIGITS]),
        AlphabetSpec::Base64 => cat(&[UPPER, LOWER, DIGITS, b"+/"]),
        AlphabetSpec::Base64Url => cat(&[UPPER, LOWER, DIGITS, b"-_"]),
        AlphabetSpec::Custom(s) => {
            if !s.is_ascii() {
                return Err("custom alphabet must be ASCII".into());
            }
            let b = s.as_bytes().to_vec();
            let mut seen = [false; 128];
            for &c in &b {
                if seen[usize::from(c & 0x7f)] {
                    return Err(format!("custom alphabet repeats `{}`", char::from(c)));
                }
                seen[usize::from(c & 0x7f)] = true;
            }
            b
        }
    };
    if chars.is_empty() {
        return Err("alphabet is empty".into());
    }
    Ok(chars)
}

/// Random value generator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RandomGen {
    Chars {
        length: usize,
        alphabet: Vec<u8>,
    },
    Guid {
        upper: bool,
        braces: bool,
        compact: bool,
        version4: bool,
    },
    Hex {
        bytes: usize,
        upper: bool,
    },
    Base64 {
        bytes: usize,
        url_safe: bool,
        pad: bool,
    },
    Integer {
        min: i64,
        max: i64,
        number: NumberFormat,
    },
    /// One of `values`; `cumulative[i]` is the sum of the weights up to value `i` included
    /// (strictly positive total).
    OneOf {
        values: Vec<Vec<u8>>,
        cumulative: Vec<u64>,
    },
    CharsRange {
        min: usize,
        max: usize,
        alphabet: Vec<u8>,
    },
    Bytes {
        min: usize,
        max: usize,
        encoding: BytesEncodingSpec,
    },
}

fn random_u64(env: &dyn Env) -> u64 {
    u64::from_le_bytes(rsh_base::random_array::<8>(env))
}

/// A length drawn uniformly in `[min, max]` (`min` when the range is empty).
fn random_len(env: &dyn Env, min: usize, max: usize) -> usize {
    if max <= min {
        return min;
    }
    let span = u64::try_from(max - min)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    min.saturating_add(usize::try_from(random_u64(env) % span).unwrap_or(0))
}

fn random_chars(env: &dyn Env, length: usize, alphabet: &[u8]) -> Vec<u8> {
    let n = u64::try_from(alphabet.len()).unwrap_or(1).max(1);
    (0..length)
        .map(|_| {
            let idx = usize::try_from(random_u64(env) % n).unwrap_or(0);
            alphabet.get(idx).copied().unwrap_or(b'0')
        })
        .collect()
}

/// Writes bytes in a [`BytesEncodingSpec`].
pub(crate) fn encode_bytes(enc: BytesEncodingSpec, raw: Vec<u8>) -> Vec<u8> {
    use base64::engine::general_purpose as gp;
    match enc {
        BytesEncodingSpec::Raw => raw,
        BytesEncodingSpec::Hex => hex::encode(raw).into_bytes(),
        BytesEncodingSpec::HexUpper => hex::encode_upper(raw).into_bytes(),
        BytesEncodingSpec::Base64 => gp::STANDARD.encode(raw).into_bytes(),
        BytesEncodingSpec::Base64NoPad => gp::STANDARD_NO_PAD.encode(raw).into_bytes(),
        BytesEncodingSpec::Base64Url => gp::URL_SAFE.encode(raw).into_bytes(),
        BytesEncodingSpec::Base64UrlNoPad => gp::URL_SAFE_NO_PAD.encode(raw).into_bytes(),
    }
}

impl RandomGen {
    pub(crate) fn generate(&self, env: &dyn Env) -> Vec<u8> {
        match self {
            RandomGen::Chars { length, alphabet } => random_chars(env, *length, alphabet),
            RandomGen::CharsRange { min, max, alphabet } => {
                random_chars(env, random_len(env, *min, *max), alphabet)
            }
            RandomGen::Bytes { min, max, encoding } => {
                let mut buf = vec![0u8; random_len(env, *min, *max)];
                if !buf.is_empty() {
                    env.fill_random(&mut buf);
                }
                encode_bytes(*encoding, buf)
            }
            RandomGen::OneOf { values, cumulative } => {
                let total = cumulative.last().copied().unwrap_or(0).max(1);
                let r = random_u64(env) % total;
                let idx = cumulative.partition_point(|&c| c <= r);
                values
                    .get(idx)
                    .or_else(|| values.last())
                    .cloned()
                    .unwrap_or_default()
            }
            RandomGen::Guid {
                upper,
                braces,
                compact,
                version4,
            } => {
                let mut b = rsh_base::random_array::<16>(env);
                if *version4 {
                    b[6] = (b[6] & 0x0f) | 0x40;
                    b[8] = (b[8] & 0x3f) | 0x80;
                }
                let h = hex::encode(b);
                let mut s = if *compact {
                    h
                } else {
                    format!(
                        "{}-{}-{}-{}-{}",
                        &h[0..8],
                        &h[8..12],
                        &h[12..16],
                        &h[16..20],
                        &h[20..32]
                    )
                };
                if *upper {
                    s = s.to_ascii_uppercase();
                }
                if *braces {
                    s = format!("{{{s}}}");
                }
                s.into_bytes()
            }
            RandomGen::Hex { bytes, upper } => {
                let mut buf = vec![0u8; *bytes];
                env.fill_random(&mut buf);
                let h = hex::encode(buf);
                if *upper {
                    h.to_ascii_uppercase().into_bytes()
                } else {
                    h.into_bytes()
                }
            }
            RandomGen::Base64 {
                bytes,
                url_safe,
                pad,
            } => {
                let mut buf = vec![0u8; *bytes];
                env.fill_random(&mut buf);
                use base64::engine::general_purpose as gp;
                let s = match (url_safe, pad) {
                    (false, true) => gp::STANDARD.encode(buf),
                    (false, false) => gp::STANDARD_NO_PAD.encode(buf),
                    (true, true) => gp::URL_SAFE.encode(buf),
                    (true, false) => gp::URL_SAFE_NO_PAD.encode(buf),
                };
                s.into_bytes()
            }
            RandomGen::Integer { min, max, number } => {
                let span = (i128::from(*max) - i128::from(*min) + 1).max(1);
                let r = i128::from(random_u64(env)) % span;
                number.format(i128::from(*min) + r)
            }
        }
    }
}

/// Encodes a digest.
pub(crate) fn digest(alg: DigestAlgorithmSpec, enc: DigestEncodingSpec, data: &[u8]) -> Vec<u8> {
    let raw: Vec<u8> = match alg {
        DigestAlgorithmSpec::Md5 => Md5::digest(data).to_vec(),
        DigestAlgorithmSpec::Sha1 => Sha1::digest(data).to_vec(),
        DigestAlgorithmSpec::Sha256 => Sha256::digest(data).to_vec(),
    };
    use base64::engine::general_purpose as gp;
    match enc {
        DigestEncodingSpec::Hex => hex::encode(raw).into_bytes(),
        DigestEncodingSpec::HexUpper => hex::encode_upper(raw).into_bytes(),
        DigestEncodingSpec::Base64 => gp::STANDARD.encode(raw).into_bytes(),
        DigestEncodingSpec::Base64Url => gp::URL_SAFE_NO_PAD.encode(raw).into_bytes(),
    }
}

/// SHA-256 of `data` in lower-case hexadecimal.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// A compiled generator.
#[derive(Clone, Debug)]
pub(crate) enum Gen {
    Literal(Vec<u8>),
    Fact(FactPath),
    Template(Template),
    Clock {
        format: TimeFormat,
        offset_secs: i64,
    },
    FileTime {
        from: TimeSource,
        format: TimeFormat,
    },
    Uptime {
        boot: TimeSource,
        unit: TimeUnit,
        number: NumberFormat,
    },
    Random(RandomGen),
    Counter {
        start: i64,
        step: i64,
        number: NumberFormat,
    },
    Reflect {
        expr: Expr,
        max_len: Option<usize>,
        default: Vec<u8>,
        only: Option<regex::bytes::Regex>,
        otherwise: Option<Template>,
    },
    Digest {
        algorithm: DigestAlgorithmSpec,
        of: Template,
        encoding: DigestEncodingSpec,
        truncate: Option<usize>,
    },
    Ext {
        kind: String,
        generator: Arc<dyn Generator>,
    },
}

impl Gen {
    /// Templates and expressions this generator reads.
    pub(crate) fn walk(&self, f: &mut dyn FnMut(&crate::template::Source)) {
        match self {
            Gen::Template(t) => t.walk(f),
            Gen::Digest { of, .. } => of.walk(f),
            Gen::Reflect {
                expr, otherwise, ..
            } => {
                f(&expr.source);
                if let Some(t) = otherwise {
                    t.walk(f);
                }
            }
            Gen::Fact(p) => f(&crate::template::Source::Fact(p.clone())),
            Gen::FileTime {
                from: TimeSource::Fact(p),
                ..
            }
            | Gen::Uptime {
                boot: TimeSource::Fact(p),
                ..
            } => f(&crate::template::Source::Fact(p.clone())),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Extension registry
// ---------------------------------------------------------------------------------------------

/// What an extension generator may look at.
pub struct GenContext<'a> {
    pub env: &'a dyn Env,
    pub facts: &'a serde_json::Value,
    /// Absent when rendering texts outside a request.
    pub request: Option<&'a HttpRequestView>,
    pub conn: Option<&'a ConnInfo>,
}

/// An extension generator. Must be deterministic given its context (time and randomness
/// only through `ctx.env`).
pub trait Generator: Send + Sync + fmt::Debug {
    fn generate(&self, ctx: &GenContext<'_>) -> Result<Vec<u8>, String>;
}

/// Builds extension generators from `ext: { kind, params }`.
pub trait GeneratorFactory: Send + Sync {
    fn build(&self, params: &serde_json::Value) -> Result<Arc<dyn Generator>, String>;
}

/// Registry of extension generator kinds, consulted when a bundle is loaded.
#[derive(Clone, Default)]
pub struct GeneratorRegistry {
    factories: BTreeMap<String, Arc<dyn GeneratorFactory>>,
}

impl fmt::Debug for GeneratorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratorRegistry")
            .field("kinds", &self.factories.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl GeneratorRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `kind`. Replaces an earlier registration of the same kind.
    pub fn register(&mut self, kind: impl Into<String>, factory: Arc<dyn GeneratorFactory>) {
        self.factories.insert(kind.into(), factory);
    }

    /// Registered kinds.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.factories.keys().map(String::as_str)
    }

    pub(crate) fn build(
        &self,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<Arc<dyn Generator>, String> {
        let f = self
            .factories
            .get(kind)
            .ok_or_else(|| format!("unknown generator kind `{kind}`"))?;
        f.build(params)
    }
}

/// Parses a `time` format description (version 2).
pub(crate) fn parse_pattern(s: &str) -> Result<OwnedFormatItem, String> {
    time::format_description::parse_owned::<2>(s).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn number_format() {
        let nf = NumberFormat {
            hex: true,
            upper: false,
            width: 8,
        };
        assert_eq!(nf.format(255), b"000000ff");
        assert_eq!(NumberFormat::default().format(-42), b"-42");
    }

    #[test]
    fn time_formats() {
        // 1994-11-06T08:49:37Z
        let n = 784_111_777i128 * 1_000_000_000;
        assert_eq!(
            TimeFormat::HttpDate.format(n).expect("fmt"),
            b"Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(
            TimeFormat::Rfc850.format(n).expect("fmt"),
            b"Sunday, 06-Nov-94 08:49:37 GMT"
        );
        assert_eq!(
            TimeFormat::Asctime.format(n).expect("fmt"),
            b"Sun Nov  6 08:49:37 1994"
        );
        assert_eq!(
            TimeFormat::Rfc3339.format(n + 5).expect("fmt"),
            b"1994-11-06T08:49:37Z"
        );
        // FILETIME of the Unix epoch.
        assert_eq!(
            TimeFormat::Filetime(NumberFormat {
                hex: true,
                upper: false,
                width: 0
            })
            .format(0)
            .expect("fmt"),
            b"19db1ded53e8000"
        );
        let p = TimeFormat::Pattern(
            parse_pattern("[year]/[month]/[day] [hour]").expect("pattern"),
            UtcOffset::from_whole_seconds(3600).expect("offset"),
        );
        assert_eq!(p.format(n).expect("fmt"), b"1994/11/06 09");
        assert!(TimeFormat::HttpDate.format(i128::MAX).is_err());
    }

    #[test]
    fn random_shapes() {
        let env = TestEnv::default();
        let g = RandomGen::Guid {
            upper: false,
            braces: true,
            compact: false,
            version4: true,
        }
        .generate(&env);
        assert_eq!(g.len(), 38);
        assert_eq!(g[15], b'4');
        let c = RandomGen::Chars {
            length: 30,
            alphabet: b"ab".to_vec(),
        }
        .generate(&env);
        assert!(c.iter().all(|&b| b == b'a' || b == b'b'));
        let i = RandomGen::Integer {
            min: i64::MIN,
            max: i64::MAX,
            number: NumberFormat::default(),
        }
        .generate(&env);
        assert!(!i.is_empty());
        assert!(alphabet_chars(&AlphabetSpec::Custom("aa".into())).is_err());
    }

    #[test]
    fn digests() {
        assert_eq!(
            digest(DigestAlgorithmSpec::Md5, DigestEncodingSpec::Hex, b""),
            b"d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
