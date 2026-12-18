//! Format-faithful text encodings: a bijection between `[0, n)` and the strings a product
//! format allows.
//!
//! A [`SecretFormat`] is a union of templates; a template is a sequence of segments
//! (literal text, fixed-length runs over an alphabet, one word from a list with a case
//! style, or a checksum computed over what precedes it). The value space is the disjoint
//! union of the templates' mixed-radix spaces, so every string the format allows is reachable
//! and — once the envelope's keyed permutation is applied — equally likely.

use std::collections::HashMap;
use std::sync::Arc;

use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};
use serde::{Deserialize, Serialize};

use crate::error::{HoneytokenError, Result};

/// Most templates in one format.
pub const MAX_TEMPLATES: usize = 64;
/// Most segments in one template.
pub const MAX_SEGMENTS: usize = 64;
/// Longest string a format may render.
pub const MAX_TOKEN_LEN: usize = 1024;
/// Most words in one list.
pub const MAX_WORDS: usize = 1 << 20;
/// Longest word.
pub const MAX_WORD_LEN: usize = 64;
/// Most distinct parses of one candidate examined (ambiguous templates).
pub const MAX_PARSES: usize = 16;
/// Parse steps allowed per candidate per template.
const PARSE_BUDGET: usize = 4096;
/// Most bits a format's domain may have.
const MAX_DOMAIN_BITS: u64 = 8192;

/// A set of bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ByteSet([u64; 4]);

impl ByteSet {
    /// Adds `b`.
    pub fn insert(&mut self, b: u8) {
        let i = usize::from(b >> 6);
        if let Some(w) = self.0.get_mut(i) {
            *w |= 1u64 << (b & 63);
        }
    }

    /// Whether `b` is in the set.
    pub fn contains(&self, b: u8) -> bool {
        let i = usize::from(b >> 6);
        self.0.get(i).is_some_and(|w| w & (1u64 << (b & 63)) != 0)
    }

    /// Set from a byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut s = Self::default();
        for &b in bytes {
            s.insert(b);
        }
        s
    }

    /// Union.
    pub fn union(&self, other: &ByteSet) -> ByteSet {
        let mut out = *self;
        for (a, b) in out.0.iter_mut().zip(other.0.iter()) {
            *a |= *b;
        }
        out
    }

    /// Whether every byte of `self` is in `other`.
    pub fn is_subset(&self, other: &ByteSet) -> bool {
        self.0.iter().zip(other.0.iter()).all(|(a, b)| a & !b == 0)
    }
}

/// Case handling of a whole format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Case {
    /// Case is significant (passwords, base64…).
    #[default]
    Sensitive,
    /// Case-insensitive, rendered in lower case (hex session ids, DNS labels, e-mail).
    Lower,
    /// Case-insensitive, rendered in upper case.
    Upper,
}

impl Case {
    fn fold(self, b: u8) -> u8 {
        match self {
            Case::Sensitive => b,
            Case::Lower => b.to_ascii_lowercase(),
            Case::Upper => b.to_ascii_uppercase(),
        }
    }

    /// Whether the format ignores case.
    pub fn is_insensitive(self) -> bool {
        self != Case::Sensitive
    }
}

/// How a word from a list is cased when rendered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordCase {
    /// Exactly as listed.
    AsListed,
    /// All lower case.
    Lower,
    /// All upper case.
    Upper,
    /// First letter upper case, the rest lower case.
    Capitalized,
}

impl WordCase {
    fn byte(self, word: &[u8], j: usize) -> u8 {
        let b = word.get(j).copied().unwrap_or(0);
        match self {
            WordCase::AsListed => b,
            WordCase::Lower => b.to_ascii_lowercase(),
            WordCase::Upper => b.to_ascii_uppercase(),
            WordCase::Capitalized if j == 0 => b.to_ascii_uppercase(),
            WordCase::Capitalized => b.to_ascii_lowercase(),
        }
    }

    fn apply(self, word: &[u8]) -> Vec<u8> {
        (0..word.len()).map(|j| self.byte(word, j)).collect()
    }
}

/// Checksum conventions for API-key-like formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumAlgorithm {
    /// CRC-32 (IEEE 802.3, reflected) of the covered text, written big-endian in the
    /// checksum alphabet on `len` digits (modulo `base^len`).
    Crc32,
    /// Luhn mod-10 check digit over the covered decimal digits (`len` must be 1).
    Luhn,
}

/// A list of words with a case-insensitive index.
#[derive(Debug)]
pub struct WordList {
    words: Vec<Vec<u8>>,
    index: HashMap<Vec<u8>, Vec<u32>>,
    lengths: Vec<usize>,
    min_len: usize,
    max_len: usize,
}

impl WordList {
    /// Validates and indexes a word list: 1 to [`MAX_WORDS`] words of printable ASCII,
    /// 1 to [`MAX_WORD_LEN`] bytes, unique ignoring case.
    pub fn new(words: &[String]) -> Result<Arc<Self>> {
        if words.is_empty() || words.len() > MAX_WORDS {
            return Err(desc(format!("word list must hold 1..={MAX_WORDS} words")));
        }
        let mut index: HashMap<Vec<u8>, Vec<u32>> = HashMap::with_capacity(words.len());
        let mut lengths = Vec::new();
        let mut list = Vec::with_capacity(words.len());
        for (i, w) in words.iter().enumerate() {
            let b = w.as_bytes();
            if b.is_empty() || b.len() > MAX_WORD_LEN || !b.iter().all(|c| is_printable(*c)) {
                return Err(desc(format!("invalid word `{}`", w.escape_debug())));
            }
            let key = b.to_ascii_lowercase();
            if index.contains_key(&key) {
                return Err(desc(format!("duplicate word `{w}` (case-insensitive)")));
            }
            let id = u32::try_from(i).map_err(|_| desc("word list too long"))?;
            index.insert(key, vec![id]);
            if !lengths.contains(&b.len()) {
                lengths.push(b.len());
            }
            list.push(b.to_vec());
        }
        lengths.sort_unstable();
        let min_len = lengths.first().copied().unwrap_or(1);
        let max_len = lengths.last().copied().unwrap_or(1);
        Ok(Arc::new(Self {
            words: list,
            index,
            lengths,
            min_len,
            max_len,
        }))
    }

    /// Number of words.
    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// Whether the list is empty (never true for a validated list).
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    fn words(&self) -> impl Iterator<Item = &[u8]> {
        self.words.iter().map(Vec::as_slice)
    }
}

/// One segment as given to [`SecretFormat::build`].
#[derive(Clone, Debug)]
pub enum SegmentDef {
    /// Fixed text.
    Literal(Vec<u8>),
    /// `len` characters from `alphabet` (distinct printable ASCII bytes).
    Chars {
        /// The alphabet.
        alphabet: Vec<u8>,
        /// Number of characters.
        len: usize,
    },
    /// One word from `list`, in one of `cases`.
    Word {
        /// The word list.
        list: Arc<WordList>,
        /// Case styles (each multiplies the choices).
        cases: Vec<WordCase>,
    },
    /// A checksum over the preceding text of the template (must be last).
    Checksum {
        /// Algorithm.
        algorithm: ChecksumAlgorithm,
        /// Output alphabet.
        alphabet: Vec<u8>,
        /// Output length.
        len: usize,
        /// Exclude a leading literal (a vendor prefix) from the covered text.
        skip_prefix: bool,
    },
}

#[derive(Clone, Debug)]
struct Alphabet {
    chars: Vec<u8>,
    lookup: Box<[u8; 256]>,
}

impl Alphabet {
    fn new(chars: &[u8], case: Case) -> Result<Self> {
        let folded: Vec<u8> = chars.iter().map(|b| case.fold(*b)).collect();
        if folded.len() < 2 || folded.len() > 94 {
            return Err(desc("alphabet must hold 2..=94 characters"));
        }
        let mut lookup = Box::new([u8::MAX; 256]);
        for (i, &b) in folded.iter().enumerate() {
            if !is_printable(b) {
                return Err(desc(format!(
                    "alphabet byte 0x{b:02x} is not printable ASCII"
                )));
            }
            let slot = lookup
                .get_mut(usize::from(b))
                .ok_or_else(|| desc("alphabet byte out of range"))?;
            if *slot != u8::MAX {
                return Err(desc(format!(
                    "alphabet repeats `{}` (after case folding)",
                    char::from(b)
                )));
            }
            *slot = u8::try_from(i).map_err(|_| desc("alphabet too large"))?;
        }
        Ok(Self {
            chars: folded,
            lookup,
        })
    }

    fn radix(&self) -> u32 {
        u32::try_from(self.chars.len()).unwrap_or(u32::MAX)
    }

    fn digit(&self, b: u8) -> Option<u32> {
        let d = *self.lookup.get(usize::from(b))?;
        (d != u8::MAX).then_some(u32::from(d))
    }

    fn char(&self, d: u32) -> u8 {
        usize::try_from(d)
            .ok()
            .and_then(|i| self.chars.get(i))
            .copied()
            .unwrap_or(b'?')
    }
}

#[derive(Clone, Debug)]
enum Segment {
    Literal(Vec<u8>),
    Chars {
        alphabet: Alphabet,
        len: usize,
    },
    Word {
        list: Arc<WordList>,
        cases: Vec<WordCase>,
    },
    Checksum {
        algorithm: ChecksumAlgorithm,
        alphabet: Alphabet,
        len: usize,
        skip_prefix: bool,
    },
}

#[derive(Clone, Debug)]
struct Template {
    segments: Vec<Segment>,
    size: BigUint,
    suffix_min: Vec<usize>,
    suffix_max: Vec<usize>,
}

/// A validated format: bijection between `[0, size)` and allowed strings.
#[derive(Clone, Debug)]
pub struct SecretFormat {
    templates: Vec<Template>,
    offsets: Vec<BigUint>,
    case: Case,
    size: BigUint,
    universe: ByteSet,
    min_len: usize,
    max_len: usize,
}

impl SecretFormat {
    /// Validates and builds a format from templates of segments.
    pub fn build(templates: Vec<Vec<SegmentDef>>, case: Case) -> Result<Self> {
        if templates.is_empty() || templates.len() > MAX_TEMPLATES {
            return Err(desc(format!(
                "a format needs 1..={MAX_TEMPLATES} templates"
            )));
        }
        let mut built = Vec::with_capacity(templates.len());
        let mut universe_canon = ByteSet::default();
        for defs in templates {
            built.push(build_template(defs, case, &mut universe_canon)?);
        }
        let mut offsets = Vec::with_capacity(built.len());
        let mut size = BigUint::zero();
        for t in &built {
            offsets.push(size.clone());
            size += &t.size;
        }
        if size < BigUint::from(2u8) {
            return Err(desc("format allows fewer than two strings"));
        }
        if size.bits() > MAX_DOMAIN_BITS {
            return Err(desc("format domain exceeds 8192 bits"));
        }
        let mut universe = ByteSet::default();
        for b in 0u8..=255 {
            if universe_canon.contains(b) {
                universe.insert(b);
                if case.is_insensitive() {
                    universe.insert(b.to_ascii_lowercase());
                    universe.insert(b.to_ascii_uppercase());
                }
            }
        }
        let min_len = built
            .iter()
            .filter_map(|t| t.suffix_min.first().copied())
            .min()
            .unwrap_or(0);
        let max_len = built
            .iter()
            .filter_map(|t| t.suffix_max.first().copied())
            .max()
            .unwrap_or(0);
        Ok(Self {
            templates: built,
            offsets,
            case,
            size,
            universe,
            min_len,
            max_len,
        })
    }

    /// Number of strings the format allows.
    pub fn size(&self) -> &BigUint {
        &self.size
    }

    /// `floor(log2 size)`: the bits an envelope can use.
    pub fn capacity_bits(&self) -> u32 {
        u32::try_from(self.size.bits().saturating_sub(1)).unwrap_or(u32::MAX)
    }

    /// Case handling.
    pub fn case(&self) -> Case {
        self.case
    }

    /// Every byte a rendering may contain (both cases for case-insensitive formats).
    pub fn universe(&self) -> &ByteSet {
        &self.universe
    }

    /// Shortest rendering.
    pub fn min_len(&self) -> usize {
        self.min_len
    }

    /// Longest rendering.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Whether every rendering has the same length.
    pub fn is_fixed_len(&self) -> bool {
        self.min_len == self.max_len
    }

    /// Folds `s` to the format's canonical case.
    pub fn canonicalize(&self, s: &[u8]) -> Vec<u8> {
        s.iter().map(|b| self.case.fold(*b)).collect()
    }

    /// Renders `value` (`None` if `value >= size`).
    pub fn render(&self, value: &BigUint) -> Option<String> {
        if value >= &self.size {
            return None;
        }
        let idx = self.offsets.iter().rposition(|o| o <= value)?;
        let t = self.templates.get(idx)?;
        let local = value - self.offsets.get(idx)?;
        let bytes = self.render_template(t, local)?;
        String::from_utf8(bytes).ok()
    }

    fn render_template(&self, t: &Template, mut local: BigUint) -> Option<Vec<u8>> {
        let mut pieces: Vec<Vec<u8>> = vec![Vec::new(); t.segments.len()];
        for (i, seg) in t.segments.iter().enumerate().rev() {
            let piece = match seg {
                Segment::Literal(l) => l.clone(),
                Segment::Chars { alphabet, len } => {
                    let radix = alphabet.radix();
                    let mut buf = vec![0u8; *len];
                    for slot in buf.iter_mut().rev() {
                        let d = (&local % radix).to_u32()?;
                        local /= radix;
                        *slot = alphabet.char(d);
                    }
                    buf
                }
                Segment::Word { list, cases } => {
                    let nc = u32::try_from(cases.len()).ok()?;
                    let radix = u32::try_from(list.len()).ok()?.checked_mul(nc)?;
                    let d = (&local % radix).to_u32()?;
                    local /= radix;
                    let word = list.words.get(usize::try_from(d / nc).ok()?)?;
                    let case = cases.get(usize::try_from(d % nc).ok()?)?;
                    case.apply(word)
                        .iter()
                        .map(|b| self.case.fold(*b))
                        .collect()
                }
                Segment::Checksum { .. } => Vec::new(),
            };
            if let Some(p) = pieces.get_mut(i) {
                *p = piece;
            }
        }
        if !local.is_zero() {
            return None;
        }
        let mut out = Vec::new();
        for (seg, piece) in t.segments.iter().zip(pieces) {
            if let Segment::Checksum {
                algorithm,
                alphabet,
                len,
                skip_prefix,
            } = seg
            {
                let start = covered_start(t, *skip_prefix);
                let covered = out.get(start..)?;
                out.extend(checksum(*algorithm, alphabet, *len, covered)?);
            } else {
                out.extend(piece);
            }
        }
        Some(out)
    }

    /// Every value whose rendering equals `candidate` once folded to the format's case
    /// (at most [`MAX_PARSES`]). Hostile input yields an empty vector, never a panic.
    pub fn parse(&self, candidate: &[u8]) -> Vec<BigUint> {
        let mut out = Vec::new();
        if candidate.len() < self.min_len || candidate.len() > self.max_len {
            return out;
        }
        let folded = self.canonicalize(candidate);
        for (t, offset) in self.templates.iter().zip(&self.offsets) {
            let mut cx = ParseCtx {
                s: &folded,
                out: Vec::new(),
                budget: PARSE_BUDGET,
            };
            self.dfs(t, 0, 0, BigUint::zero(), &mut cx);
            for local in cx.out {
                if out.len() >= MAX_PARSES {
                    return out;
                }
                out.push(local + offset);
            }
        }
        out
    }

    fn dfs(&self, t: &Template, i: usize, pos: usize, acc: BigUint, cx: &mut ParseCtx<'_>) {
        if cx.budget == 0 || cx.out.len() >= MAX_PARSES {
            return;
        }
        cx.budget -= 1;
        let remaining = cx.s.len().saturating_sub(pos);
        let (Some(&smin), Some(&smax)) = (t.suffix_min.get(i), t.suffix_max.get(i)) else {
            return;
        };
        if remaining < smin || remaining > smax {
            return;
        }
        let Some(seg) = t.segments.get(i) else {
            if remaining == 0 {
                cx.out.push(acc);
            }
            return;
        };
        let rest = cx.s.get(pos..).unwrap_or_default();
        match seg {
            Segment::Literal(l) => {
                if rest.starts_with(l) {
                    self.dfs(t, i + 1, pos + l.len(), acc, cx);
                }
            }
            Segment::Chars { alphabet, len } => {
                let Some(chunk) = rest.get(..*len) else {
                    return;
                };
                let radix = alphabet.radix();
                let mut a = acc;
                for &b in chunk {
                    let Some(d) = alphabet.digit(b) else { return };
                    a = a * radix + d;
                }
                self.dfs(t, i + 1, pos + len, a, cx);
            }
            Segment::Word { list, cases } => {
                let Ok(nc) = u32::try_from(cases.len()) else {
                    return;
                };
                let Some(radix) = u32::try_from(list.len())
                    .ok()
                    .and_then(|l| l.checked_mul(nc))
                else {
                    return;
                };
                for &wl in &list.lengths {
                    let Some(slice) = rest.get(..wl) else { break };
                    let mut key = [0u8; MAX_WORD_LEN];
                    let Some(kslot) = key.get_mut(..wl) else {
                        break;
                    };
                    for (k, s) in kslot.iter_mut().zip(slice) {
                        *k = s.to_ascii_lowercase();
                    }
                    let Some(ids) = key.get(..wl).and_then(|k| list.index.get(k)) else {
                        continue;
                    };
                    for &id in ids {
                        let Some(word) = list.words.get(usize::try_from(id).unwrap_or(usize::MAX))
                        else {
                            continue;
                        };
                        for (ci, case) in cases.iter().enumerate() {
                            let matches = slice
                                .iter()
                                .enumerate()
                                .all(|(j, &b)| self.case.fold(case.byte(word, j)) == b);
                            if !matches {
                                continue;
                            }
                            let Ok(ci) = u32::try_from(ci) else { continue };
                            let Some(d) = id.checked_mul(nc).and_then(|v| v.checked_add(ci)) else {
                                continue;
                            };
                            let next = acc.clone() * radix + d;
                            self.dfs(t, i + 1, pos + wl, next, cx);
                        }
                    }
                }
            }
            Segment::Checksum {
                algorithm,
                alphabet,
                len,
                skip_prefix,
            } => {
                let start = covered_start(t, *skip_prefix);
                let (Some(covered), Some(got)) = (cx.s.get(start..pos), rest.get(..*len)) else {
                    return;
                };
                if checksum(*algorithm, alphabet, *len, covered).as_deref() == Some(got) {
                    self.dfs(t, i + 1, pos + len, acc, cx);
                }
            }
        }
    }

    /// Whether every rendering of every template contains at least one byte of `class`.
    pub(crate) fn always_contains(&self, class: &ByteSet) -> bool {
        self.templates.iter().all(|t| {
            t.segments.iter().any(|s| match s {
                Segment::Literal(l) => l.iter().any(|b| class.contains(*b)),
                Segment::Chars { alphabet, len } => {
                    *len > 0 && alphabet.chars.iter().all(|b| class.contains(*b))
                }
                Segment::Word { list, cases } => list.words().all(|w| {
                    cases.iter().all(|c| {
                        c.apply(w)
                            .iter()
                            .any(|b| class.contains(self.case.fold(*b)))
                    })
                }),
                Segment::Checksum { alphabet, len, .. } => {
                    *len > 0 && alphabet.chars.iter().all(|b| class.contains(*b))
                }
            })
        })
    }

    /// Per-template `(min_len, max_len)`.
    pub(crate) fn template_lengths(&self) -> Vec<(usize, usize)> {
        self.templates
            .iter()
            .map(|t| {
                (
                    t.suffix_min.first().copied().unwrap_or(0),
                    t.suffix_max.first().copied().unwrap_or(0),
                )
            })
            .collect()
    }
}

struct ParseCtx<'a> {
    s: &'a [u8],
    out: Vec<BigUint>,
    budget: usize,
}

fn covered_start(t: &Template, skip_prefix: bool) -> usize {
    match (skip_prefix, t.segments.first()) {
        (true, Some(Segment::Literal(l))) => l.len(),
        _ => 0,
    }
}

fn build_template(defs: Vec<SegmentDef>, case: Case, universe: &mut ByteSet) -> Result<Template> {
    if defs.is_empty() || defs.len() > MAX_SEGMENTS {
        return Err(desc(format!(
            "a template needs 1..={MAX_SEGMENTS} segments"
        )));
    }
    let count = defs.len();
    let mut segments = Vec::with_capacity(count);
    let mut size = BigUint::from(1u8);
    let mut lens: Vec<(usize, usize)> = Vec::with_capacity(count);
    for (i, def) in defs.into_iter().enumerate() {
        let seg = match def {
            SegmentDef::Literal(l) => {
                let l: Vec<u8> = l.iter().map(|b| case.fold(*b)).collect();
                if l.is_empty() || !l.iter().all(|b| is_printable(*b)) {
                    return Err(desc(
                        "literal must be non-empty printable ASCII without spaces",
                    ));
                }
                l.iter().for_each(|b| universe.insert(*b));
                lens.push((l.len(), l.len()));
                Segment::Literal(l)
            }
            SegmentDef::Chars { alphabet, len } => {
                let alphabet = Alphabet::new(&alphabet, case)?;
                if len == 0 || len > MAX_TOKEN_LEN {
                    return Err(desc("character run length must be 1..=1024"));
                }
                alphabet.chars.iter().for_each(|b| universe.insert(*b));
                size *= BigUint::from(alphabet.radix()).pow(u32::try_from(len).unwrap_or(0));
                lens.push((len, len));
                Segment::Chars { alphabet, len }
            }
            SegmentDef::Word { list, cases } => {
                if cases.is_empty() || cases.len() > 4 {
                    return Err(desc("a word segment needs 1..=4 case styles"));
                }
                if case.is_insensitive() && cases.len() != 1 {
                    return Err(desc(
                        "case-insensitive formats allow one case style per word",
                    ));
                }
                for (j, c) in cases.iter().enumerate() {
                    if cases.iter().skip(j + 1).any(|d| d == c) {
                        return Err(desc("repeated case style"));
                    }
                }
                // Distinct case styles must render every word differently, or one string
                // would encode two values.
                if cases.len() > 1 {
                    for w in list.words() {
                        let renders: Vec<Vec<u8>> = cases.iter().map(|c| c.apply(w)).collect();
                        for (j, r) in renders.iter().enumerate() {
                            if renders.iter().skip(j + 1).any(|o| o == r) {
                                return Err(desc(format!(
                                    "word `{}` renders identically under two case styles",
                                    String::from_utf8_lossy(w)
                                )));
                            }
                        }
                    }
                }
                for w in list.words() {
                    for c in &cases {
                        c.apply(w)
                            .iter()
                            .for_each(|b| universe.insert(case.fold(*b)));
                    }
                }
                let radix = list
                    .len()
                    .checked_mul(cases.len())
                    .ok_or_else(|| desc("word segment too large"))?;
                size *= BigUint::from(radix);
                lens.push((list.min_len, list.max_len));
                Segment::Word { list, cases }
            }
            SegmentDef::Checksum {
                algorithm,
                alphabet,
                len,
                skip_prefix,
            } => {
                if i + 1 != count {
                    return Err(desc("a checksum must be the last segment of its template"));
                }
                let alphabet = Alphabet::new(&alphabet, case)?;
                match algorithm {
                    ChecksumAlgorithm::Crc32 if !(1..=8).contains(&len) => {
                        return Err(desc("crc32 checksum length must be 1..=8"));
                    }
                    ChecksumAlgorithm::Luhn if len != 1 || alphabet.chars != b"0123456789" => {
                        return Err(desc("luhn checksum needs alphabet 0-9 and length 1"));
                    }
                    _ => {}
                }
                alphabet.chars.iter().for_each(|b| universe.insert(*b));
                lens.push((len, len));
                Segment::Checksum {
                    algorithm,
                    alphabet,
                    len,
                    skip_prefix,
                }
            }
        };
        segments.push(seg);
    }
    // Luhn covers digits only: every covered segment must render digits.
    if let Some(Segment::Checksum {
        algorithm: ChecksumAlgorithm::Luhn,
        skip_prefix,
        ..
    }) = segments.last()
    {
        let skip =
            usize::from(*skip_prefix && matches!(segments.first(), Some(Segment::Literal(_))));
        let digits = ByteSet::from_bytes(b"0123456789");
        let ok = segments.iter().take(count - 1).skip(skip).all(|s| match s {
            Segment::Literal(l) => l.iter().all(|b| digits.contains(*b)),
            Segment::Chars { alphabet, .. } => alphabet.chars.iter().all(|b| digits.contains(*b)),
            _ => false,
        });
        if !ok {
            return Err(desc("luhn checksum may only cover digits"));
        }
    }
    let mut suffix_min = vec![0usize; count + 1];
    let mut suffix_max = vec![0usize; count + 1];
    for i in (0..count).rev() {
        let (lo, hi) = lens.get(i).copied().unwrap_or((0, 0));
        let next_min = suffix_min.get(i + 1).copied().unwrap_or(0);
        let next_max = suffix_max.get(i + 1).copied().unwrap_or(0);
        if let Some(s) = suffix_min.get_mut(i) {
            *s = next_min.saturating_add(lo);
        }
        if let Some(s) = suffix_max.get_mut(i) {
            *s = next_max.saturating_add(hi);
        }
    }
    if suffix_max.first().copied().unwrap_or(0) > MAX_TOKEN_LEN {
        return Err(desc(format!(
            "template renders more than {MAX_TOKEN_LEN} bytes"
        )));
    }
    Ok(Template {
        segments,
        size,
        suffix_min,
        suffix_max,
    })
}

fn checksum(
    algorithm: ChecksumAlgorithm,
    alphabet: &Alphabet,
    len: usize,
    data: &[u8],
) -> Option<Vec<u8>> {
    match algorithm {
        ChecksumAlgorithm::Crc32 => {
            let mut v = u64::from(crc32(data));
            let base = u64::from(alphabet.radix());
            let mut buf = vec![0u8; len];
            for slot in buf.iter_mut().rev() {
                *slot = alphabet.char(u32::try_from(v % base).ok()?);
                v /= base;
            }
            Some(buf)
        }
        ChecksumAlgorithm::Luhn => {
            let mut sum = 0u32;
            for (k, &b) in data.iter().rev().enumerate() {
                if !b.is_ascii_digit() {
                    return None;
                }
                let mut d = u32::from(b - b'0');
                if k % 2 == 0 {
                    d *= 2;
                    if d > 9 {
                        d -= 9;
                    }
                }
                sum += d;
            }
            let check = (10 - sum % 10) % 10;
            Some(vec![alphabet.char(check)])
        }
    }
}

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320).
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Printable ASCII without space.
pub(crate) fn is_printable(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
}

fn desc(msg: impl Into<String>) -> HoneytokenError {
    HoneytokenError::Descriptor(msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars(a: &str, len: usize) -> SegmentDef {
        SegmentDef::Chars {
            alphabet: a.as_bytes().to_vec(),
            len,
        }
    }

    #[test]
    fn crc32_known_value() {
        // The standard check value of CRC-32/ISO-HDLC.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn luhn_known_value() {
        let a = Alphabet::new(b"0123456789", Case::Sensitive).unwrap();
        // 7992739871 has check digit 3 (the textbook Luhn example).
        assert_eq!(
            checksum(ChecksumAlgorithm::Luhn, &a, 1, b"7992739871"),
            Some(b"3".to_vec())
        );
    }

    #[test]
    fn hex_round_trip_and_case() {
        let f = SecretFormat::build(vec![vec![chars("0123456789abcdef", 8)]], Case::Lower).unwrap();
        assert_eq!(f.capacity_bits(), 32);
        let v = BigUint::from(0xdead_beefu32);
        let s = f.render(&v).unwrap();
        assert_eq!(s, "deadbeef");
        assert_eq!(f.parse(b"DEADBEEF"), vec![v.clone()]);
        assert_eq!(f.parse(b"deadbeef"), vec![v]);
        assert!(f.parse(b"deadbeeg").is_empty());
        assert!(f.parse(b"deadbee").is_empty());
    }

    #[test]
    fn words_and_union_round_trip() {
        let list = WordList::new(&["sun".into(), "sunday".into(), "day".into()]).unwrap();
        let f = SecretFormat::build(
            vec![
                vec![
                    SegmentDef::Word {
                        list: list.clone(),
                        cases: vec![WordCase::Capitalized, WordCase::Lower],
                    },
                    SegmentDef::Word {
                        list: list.clone(),
                        cases: vec![WordCase::Lower],
                    },
                    chars("0123456789", 2),
                ],
                vec![SegmentDef::Literal(b"x-".to_vec()), chars("ab", 3)],
            ],
            Case::Sensitive,
        )
        .unwrap();
        let total = 3 * 2 * 3 * 100 + 8;
        assert_eq!(f.size(), &BigUint::from(total as u32));
        for v in 0..total {
            let v = BigUint::from(v as u32);
            let s = f.render(&v).unwrap();
            let parsed = f.parse(s.as_bytes());
            assert!(parsed.contains(&v), "{s} -> {parsed:?}");
        }
    }

    #[test]
    fn checksum_crc_round_trip() {
        let f = SecretFormat::build(
            vec![vec![
                SegmentDef::Literal(b"tok_".to_vec()),
                chars("0123456789abcdefghijklmnopqrstuvwxyz", 10),
                SegmentDef::Checksum {
                    algorithm: ChecksumAlgorithm::Crc32,
                    alphabet: b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec(),
                    len: 6,
                    skip_prefix: true,
                },
            ]],
            Case::Sensitive,
        )
        .unwrap();
        let v = BigUint::from(123_456_789u64);
        let s = f.render(&v).unwrap();
        assert_eq!(s.len(), 4 + 10 + 6);
        assert_eq!(f.parse(s.as_bytes()), vec![v]);
        let mut bad = s.into_bytes();
        bad[5] = if bad[5] == b'a' { b'b' } else { b'a' };
        assert!(f.parse(&bad).is_empty());
    }

    #[test]
    fn rejects_bad_definitions() {
        assert!(SecretFormat::build(vec![vec![chars("aa", 3)]], Case::Sensitive).is_err());
        assert!(SecretFormat::build(vec![vec![chars("aA", 3)]], Case::Lower).is_err());
        assert!(SecretFormat::build(vec![vec![chars("a b", 3)]], Case::Sensitive).is_err());
        assert!(SecretFormat::build(vec![], Case::Sensitive).is_err());
        assert!(WordList::new(&["Ab".into(), "ab".into()]).is_err());
        let list = WordList::new(&["12".into()]).unwrap();
        assert!(
            SecretFormat::build(
                vec![vec![SegmentDef::Word {
                    list,
                    cases: vec![WordCase::Lower, WordCase::Upper]
                }]],
                Case::Sensitive
            )
            .is_err()
        );
    }

    #[test]
    fn universe_includes_both_cases_when_insensitive() {
        let f = SecretFormat::build(vec![vec![chars("abc", 4)]], Case::Lower).unwrap();
        assert!(f.universe().contains(b'A'));
        assert!(f.universe().contains(b'a'));
        assert!(!f.universe().contains(b'd'));
    }
}
