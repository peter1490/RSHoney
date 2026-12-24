//! A product's grammar of the request head as data, checked byte by byte while it arrives.
//!
//! Some servers parse the head with a state machine and answer at the first byte their
//! grammar rejects, long before the line or the head ends (an `\r` not followed by `\n`, a
//! lower-case method, a byte that cannot start a target, a space in a field name).
//! [`RequestLineRules`] and [`HeaderLineRules`] describe such a grammar: byte sets for each
//! part of a line and what may end it. Every value comes from the persona; the defaults
//! accept everything, so a rule set only constrains what it names.

use serde::{Deserialize, Serialize};

use crate::raw::RawBytes;

/// A named class of bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteClass {
    /// `tchar` of RFC 9110 §5.6.2.
    Tchar,
    /// `A-Z` and `a-z`.
    Alpha,
    /// `A-Z`.
    Upper,
    /// `a-z`.
    Lower,
    /// `0-9`.
    Digit,
    /// `0-9`, `A-F`, `a-f`.
    Hexdigit,
    /// Visible ASCII, `0x21..=0x7e`.
    Vchar,
    /// `0x80..=0xff`.
    ObsText,
    /// Controls, `0x00..=0x1f` and `0x7f`.
    Ctl,
    /// SP and HTAB.
    Whitespace,
}

impl ByteClass {
    /// Whether `b` belongs to the class.
    pub fn contains(self, b: u8) -> bool {
        match self {
            Self::Tchar => crate::head::is_tchar(b),
            Self::Alpha => b.is_ascii_alphabetic(),
            Self::Upper => b.is_ascii_uppercase(),
            Self::Lower => b.is_ascii_lowercase(),
            Self::Digit => b.is_ascii_digit(),
            Self::Hexdigit => b.is_ascii_hexdigit(),
            Self::Vchar => (0x21..=0x7e).contains(&b),
            Self::ObsText => b >= 0x80,
            Self::Ctl => b < 0x20 || b == 0x7f,
            Self::Whitespace => b == b' ' || b == b'\t',
        }
    }
}

/// A set of bytes: the union of `bytes`, `ranges` and `classes`, minus `except`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ByteSet {
    /// Individual bytes.
    pub bytes: RawBytes,
    /// Inclusive ranges `[low, high]`.
    pub ranges: Vec<[u8; 2]>,
    /// Named classes.
    pub classes: Vec<ByteClass>,
    /// Bytes removed from the union.
    pub except: RawBytes,
}

impl ByteSet {
    /// A set of exactly these bytes.
    pub fn of(bytes: impl Into<RawBytes>) -> Self {
        Self {
            bytes: bytes.into(),
            ..Self::default()
        }
    }

    /// A set of these classes.
    pub fn classes(classes: &[ByteClass]) -> Self {
        Self {
            classes: classes.to_vec(),
            ..Self::default()
        }
    }

    /// Whether `b` is in the set.
    pub fn contains(&self, b: u8) -> bool {
        if self.except.contains(&b) {
            return false;
        }
        self.bytes.contains(&b)
            || self.ranges.iter().any(|[lo, hi]| (*lo..=*hi).contains(&b))
            || self.classes.iter().any(|c| c.contains(b))
    }
}

/// The part of the request line a byte was rejected in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestLinePart {
    /// Empty lines before the request line.
    Leading,
    Method,
    /// Whitespace between tokens.
    Separator,
    Target,
    Version,
    /// Bytes after the version token, before the line ends.
    AfterVersion,
    /// The line terminator (a bare CR or LF where the grammar wants CRLF, or a line ending
    /// before a required part).
    LineEnd,
}

/// One element of a counted pattern: between `min` and `max` bytes of `set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repeat {
    /// Bytes the element accepts.
    pub set: ByteSet,
    /// Fewest repetitions.
    pub min: usize,
    /// Most repetitions; `None`: unbounded.
    #[serde(default)]
    pub max: Option<usize>,
    /// Largest number the digits the element takes may spell (leading zeros count for
    /// nothing): the digit that goes past it is rejected. `None`: no bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_value: Option<u64>,
}

/// A request-line grammar. Every field defaults to "accept": a rule set constrains only what
/// it names. Checking stops at the end of the request line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestLineRules {
    /// Empty lines (CRLF or LF) may come before the request line.
    pub leading_empty_lines: bool,
    /// Bytes allowed in the method; `None`: any byte that is not a separator.
    pub method: Option<ByteSet>,
    /// Longest method; the next method byte is rejected.
    pub max_method: Option<usize>,
    /// Bytes that separate the tokens; `None`: SP and HTAB.
    pub separator: Option<ByteSet>,
    /// More than one separator byte in a row.
    pub repeated_separators: bool,
    /// Bytes allowed as the first byte of the target; `None`: those of `target`.
    pub target_first: Option<ByteSet>,
    /// Bytes allowed in the target; `None`: any byte that is not a separator.
    pub target: Option<ByteSet>,
    /// The version token starts with exactly these bytes (compared as they arrive). Empty:
    /// no prefix check.
    pub version_prefix: RawBytes,
    /// Compare `version_prefix` ignoring ASCII case.
    pub version_prefix_case_insensitive: bool,
    /// Bytes allowed in the version token after its prefix; `None`: any non-separator.
    pub version: Option<ByteSet>,
    /// Longest version token after its prefix.
    pub max_version: Option<usize>,
    /// The shape of the version token after its prefix, as counted repetitions matched in
    /// order, each taking as many bytes as it can (no backtracking): for instance one digit,
    /// one dot, one digit. A token that leaves a required element short is rejected at the
    /// byte that ends it.
    pub version_pattern: Option<Vec<Repeat>>,
    /// Longest target; the next target byte is rejected.
    pub max_target: Option<usize>,
    /// Longest run of separator bytes between two tokens; the next one is rejected.
    pub max_separators: Option<usize>,
    /// Bytes allowed after the version token and before the line end (trailing separators
    /// included); `None`: any.
    pub after_version: Option<ByteSet>,
    /// A line may end after the method (`GET\r\n`).
    pub allow_missing_target: bool,
    /// A line may end after the target (`GET /\r\n`, HTTP/0.9 form).
    pub allow_missing_version: bool,
    /// A line may end with LF alone.
    pub bare_lf: bool,
    /// A CR must be followed by LF; otherwise the byte after the CR is rejected. When false,
    /// a CR not followed by LF is an ordinary byte of the part it is in.
    pub cr_requires_lf: bool,
    /// Judge the request line when it ends: a rejected byte is reported (with its own offset)
    /// once the LF of its line arrives, so a line that never ends is left to the header
    /// timer. A size limit broken before that wins. When false, the rejection is reported at
    /// the byte itself.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reject_at_line_end: bool,
}

impl Default for RequestLineRules {
    fn default() -> Self {
        Self {
            leading_empty_lines: true,
            method: None,
            max_method: None,
            separator: None,
            repeated_separators: true,
            target_first: None,
            target: None,
            version_prefix: RawBytes::new(),
            version_prefix_case_insensitive: false,
            version: None,
            max_version: None,
            version_pattern: None,
            max_target: None,
            max_separators: None,
            after_version: None,
            allow_missing_target: true,
            allow_missing_version: true,
            bare_lf: true,
            cr_requires_lf: false,
            reject_at_line_end: false,
        }
    }
}

impl RequestLineRules {
    fn is_sep(&self, b: u8) -> bool {
        match &self.separator {
            Some(s) => s.contains(b),
            None => b == b' ' || b == b'\t',
        }
    }
}

/// Outcome of checking the bytes received so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineCheck {
    NeedMore,
    /// The request line ended within the grammar.
    Done,
    /// The byte at `offset` is rejected.
    Reject {
        offset: usize,
        byte: u8,
        part: RequestLinePart,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum St {
    #[default]
    Leading,
    Method,
    AfterMethod,
    Target,
    AfterTarget,
    Version,
    AfterVersion,
    Done,
}

/// Incremental checker: each call looks only at bytes it has not seen.
#[derive(Clone, Debug, Default)]
pub(crate) struct LineChecker {
    pos: usize,
    st: St,
    /// Bytes of the current token (or separator run).
    run: usize,
    /// Element of `version_pattern` being matched, the bytes it has taken and the number
    /// their digits spell.
    element: usize,
    repeats: usize,
    value: u64,
    /// A rejection waiting for the end of the line (`reject_at_line_end`).
    held: Option<LineCheck>,
    /// The last byte judged; what follows it on the line is read for its end only.
    judged_to: Option<usize>,
}

impl LineChecker {
    /// Judges nothing after the byte at `offset`: it decided the version by its major number
    /// (`parse.version.major_decides_above`), so what follows it on the line has no meaning.
    pub(crate) fn judge_up_to(&mut self, offset: usize) {
        self.judged_to = Some(offset);
    }

    /// The byte whose arrival produced the rejection `step` returned for the byte at
    /// `offset`: that byte, or the LF of its line when the rejection waited for it.
    pub(crate) fn reported_at(&self, offset: usize) -> usize {
        self.held.map_or(offset, |_| self.pos)
    }

    /// Checks `buf` (the bytes of this request received so far; it only grows between
    /// calls).
    pub(crate) fn step(&mut self, buf: &[u8], rules: &RequestLineRules) -> LineCheck {
        loop {
            if self.st == St::Done {
                return LineCheck::Done;
            }
            let Some(&b) = buf.get(self.pos) else {
                return LineCheck::NeedMore;
            };
            let at = self.pos;
            if let Some(refusal) = self.held {
                if b == b'\n' {
                    return refusal;
                }
                self.pos = at.saturating_add(1);
                continue;
            }
            if self.judged_to.is_some_and(|last| at > last) {
                if b == b'\n' {
                    self.st = St::Done;
                } else {
                    self.pos = at.saturating_add(1);
                }
                continue;
            }
            // Line ends: CRLF, or LF when bare LF is allowed.
            if b == b'\r' {
                match buf.get(at.saturating_add(1)) {
                    None => return LineCheck::NeedMore,
                    Some(b'\n') => {
                        if let Some(r) = self.line_end(at, b, rules) {
                            return r;
                        }
                        self.pos = at.saturating_add(2);
                        continue;
                    }
                    Some(&next) => {
                        if rules.cr_requires_lf {
                            let refusal = LineCheck::Reject {
                                offset: at.saturating_add(1),
                                byte: next,
                                part: RequestLinePart::LineEnd,
                            };
                            if rules.reject_at_line_end {
                                self.held = Some(refusal);
                                self.pos = at.saturating_add(1);
                                continue;
                            }
                            return refusal;
                        }
                        // An ordinary byte of the current part.
                    }
                }
            } else if b == b'\n' {
                if !rules.bare_lf {
                    return reject(at, b, RequestLinePart::LineEnd);
                }
                if let Some(r) = self.line_end(at, b, rules) {
                    return r;
                }
                self.pos = at.saturating_add(1);
                continue;
            }
            if let Some(r) = self.byte(at, b, rules) {
                if !rules.reject_at_line_end {
                    return r;
                }
                self.held = Some(r);
            }
            self.pos = at.saturating_add(1);
        }
    }

    /// A line terminator at `at`. `Some` ends the check; `None` continues after it (empty
    /// leading lines).
    fn line_end(&mut self, at: usize, b: u8, rules: &RequestLineRules) -> Option<LineCheck> {
        match self.st {
            St::Leading => {
                if rules.leading_empty_lines {
                    return None;
                }
                Some(reject(at, b, RequestLinePart::Leading))
            }
            St::Method | St::AfterMethod => {
                if rules.allow_missing_target {
                    self.st = St::Done;
                    Some(LineCheck::Done)
                } else {
                    Some(reject(at, b, RequestLinePart::LineEnd))
                }
            }
            St::Target | St::AfterTarget => {
                if rules.allow_missing_version {
                    self.st = St::Done;
                    Some(LineCheck::Done)
                } else {
                    Some(reject(at, b, RequestLinePart::LineEnd))
                }
            }
            St::Version => {
                if self.run < rules.version_prefix.len() || !self.pattern_complete(rules) {
                    Some(reject(at, b, RequestLinePart::Version))
                } else {
                    self.st = St::Done;
                    Some(LineCheck::Done)
                }
            }
            St::AfterVersion | St::Done => {
                self.st = St::Done;
                Some(LineCheck::Done)
            }
        }
    }

    /// An ordinary byte at `at`. `Some` is a rejection.
    fn byte(&mut self, at: usize, b: u8, rules: &RequestLineRules) -> Option<LineCheck> {
        let sep = rules.is_sep(b);
        match self.st {
            St::Leading => {
                self.st = St::Method;
                self.run = 0;
                self.byte(at, b, rules)
            }
            St::Method => {
                if sep && (self.run > 0 || rules.method.is_none()) {
                    self.st = St::AfterMethod;
                    self.run = 1;
                    return None;
                }
                if rules.method.as_ref().is_some_and(|m| !m.contains(b)) {
                    return Some(reject(at, b, RequestLinePart::Method));
                }
                self.run = self.run.saturating_add(1);
                if rules.max_method.is_some_and(|max| self.run > max) {
                    return Some(reject(at, b, RequestLinePart::Method));
                }
                None
            }
            St::AfterMethod => {
                if sep {
                    return self.separator(at, b, rules);
                }
                let first = rules.target_first.as_ref().or(rules.target.as_ref());
                if first.is_some_and(|s| !s.contains(b)) {
                    return Some(reject(at, b, RequestLinePart::Target));
                }
                self.st = St::Target;
                self.run = 1;
                None
            }
            St::Target => {
                if sep {
                    self.st = St::AfterTarget;
                    self.run = 1;
                    return None;
                }
                if rules.target.as_ref().is_some_and(|s| !s.contains(b)) {
                    return Some(reject(at, b, RequestLinePart::Target));
                }
                self.run = self.run.saturating_add(1);
                if rules.max_target.is_some_and(|max| self.run > max) {
                    return Some(reject(at, b, RequestLinePart::Target));
                }
                None
            }
            St::AfterTarget => {
                if sep {
                    return self.separator(at, b, rules);
                }
                self.st = St::Version;
                self.run = 0;
                self.byte(at, b, rules)
            }
            St::Version => {
                let prefix = rules.version_prefix.as_slice();
                if sep {
                    if self.run < prefix.len() || !self.pattern_complete(rules) {
                        return Some(reject(at, b, RequestLinePart::Version));
                    }
                    self.st = St::AfterVersion;
                    return self.after_version(at, b, rules);
                }
                if let Some(&want) = prefix.get(self.run) {
                    let same = if rules.version_prefix_case_insensitive {
                        want.eq_ignore_ascii_case(&b)
                    } else {
                        want == b
                    };
                    if !same {
                        return Some(reject(at, b, RequestLinePart::Version));
                    }
                } else {
                    if rules.version.as_ref().is_some_and(|s| !s.contains(b)) {
                        return Some(reject(at, b, RequestLinePart::Version));
                    }
                    let after_prefix = self.run.saturating_sub(prefix.len()).saturating_add(1);
                    if rules.max_version.is_some_and(|max| after_prefix > max)
                        || !self.pattern_byte(b, rules)
                    {
                        return Some(reject(at, b, RequestLinePart::Version));
                    }
                }
                self.run = self.run.saturating_add(1);
                None
            }
            St::AfterVersion => self.after_version(at, b, rules),
            St::Done => None,
        }
    }

    fn separator(&mut self, at: usize, b: u8, rules: &RequestLineRules) -> Option<LineCheck> {
        self.run = self.run.saturating_add(1);
        if (!rules.repeated_separators && self.run > 1)
            || rules.max_separators.is_some_and(|max| self.run > max)
        {
            return Some(reject(at, b, RequestLinePart::Separator));
        }
        None
    }

    /// Takes `b` into the version pattern; false when the pattern does not allow it here.
    fn pattern_byte(&mut self, b: u8, rules: &RequestLineRules) -> bool {
        let Some(pattern) = &rules.version_pattern else {
            return true;
        };
        while let Some(e) = pattern.get(self.element) {
            if e.set.contains(b) && e.max.is_none_or(|max| self.repeats < max) {
                if b.is_ascii_digit() {
                    self.value = self
                        .value
                        .saturating_mul(10)
                        .saturating_add(u64::from(b.saturating_sub(b'0')));
                }
                if e.max_value.is_some_and(|max| self.value > max) {
                    return false;
                }
                self.repeats = self.repeats.saturating_add(1);
                return true;
            }
            if self.repeats < e.min {
                return false;
            }
            self.element = self.element.saturating_add(1);
            self.repeats = 0;
            self.value = 0;
        }
        false
    }

    /// Whether the version pattern may end here.
    fn pattern_complete(&self, rules: &RequestLineRules) -> bool {
        let Some(pattern) = &rules.version_pattern else {
            return true;
        };
        let mut rest = pattern.iter().skip(self.element);
        rest.next().is_none_or(|e| self.repeats >= e.min) && rest.all(|e| e.min == 0)
    }

    fn after_version(&mut self, at: usize, b: u8, rules: &RequestLineRules) -> Option<LineCheck> {
        if rules.after_version.as_ref().is_some_and(|s| !s.contains(b)) {
            return Some(reject(at, b, RequestLinePart::AfterVersion));
        }
        None
    }
}

fn reject(offset: usize, byte: u8, part: RequestLinePart) -> LineCheck {
    LineCheck::Reject { offset, byte, part }
}

// ---------------------------------------------------------------------------------------------
// Header lines
// ---------------------------------------------------------------------------------------------

/// The part of a header line a byte was rejected in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderLinePart {
    /// The first byte of a line that would continue the field before it.
    Continuation,
    /// The field name.
    Name,
    /// The colon that ends the name.
    Colon,
    /// What follows the colon, surrounding whitespace included.
    Value,
    /// The line terminator: a bare CR or LF where the grammar wants CRLF, or a line ending
    /// without a colon.
    LineEnd,
}

/// A header-field grammar. Every field defaults to "accept": a rule set constrains only what
/// it names. Checking runs from the end of the request line to the empty line that ends the
/// head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderLineRules {
    /// Bytes allowed as the first byte of a field name; `None`: those of `name`.
    pub name_first: Option<ByteSet>,
    /// Bytes allowed in a field name; `None`: any but the colon.
    pub name: Option<ByteSet>,
    /// Longest field name; the next name byte is rejected.
    pub max_name: Option<usize>,
    /// A line may start with the colon.
    pub empty_name: bool,
    /// SP and HTAB may stand between the name and the colon. When false they are rejected
    /// where `name` excludes them, and otherwise at the colon.
    pub space_before_colon: bool,
    /// A line may end without a colon.
    pub missing_colon: bool,
    /// Bytes allowed after the colon; `None`: any.
    pub value: Option<ByteSet>,
    /// A line starting with SP or HTAB continues the one before it (obs-fold).
    pub obs_fold: bool,
    /// Such a line may also come first, with nothing to continue.
    pub fold_before_first_field: bool,
    /// A line, the empty one ending the head included, may end with LF alone.
    pub bare_lf: bool,
    /// A CR must be followed by LF; otherwise the byte after the CR is rejected. When false,
    /// a CR not followed by LF is an ordinary byte of the part it is in.
    pub cr_requires_lf: bool,
}

impl Default for HeaderLineRules {
    fn default() -> Self {
        Self {
            name_first: None,
            name: None,
            max_name: None,
            empty_name: true,
            space_before_colon: true,
            missing_colon: true,
            value: None,
            obs_fold: true,
            fold_before_first_field: true,
            bare_lf: true,
            cr_requires_lf: false,
        }
    }
}

/// Outcome of checking the header lines received so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderCheck {
    NeedMore,
    /// The head ended within the grammar.
    Done,
    /// The byte at `offset`, in header line `line`, is rejected.
    Reject {
        line: usize,
        offset: usize,
        byte: u8,
        part: HeaderLinePart,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Field {
    #[default]
    Start,
    Name,
    /// Whitespace after a name that cannot hold it.
    BeforeColon,
    Value,
    Done,
}

/// Incremental checker of header lines: each call looks only at bytes it has not seen.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeaderChecker {
    /// The next byte to look at; `None` before the first call.
    pos: Option<usize>,
    st: Field,
    /// Header lines ended so far.
    line: usize,
    /// Bytes of the name being read.
    name: usize,
    /// The byte before this one was SP or HTAB, within a name.
    space: bool,
}

impl HeaderChecker {
    /// Checks `buf` (the bytes of this request received so far; it only grows between
    /// calls), whose header lines start at `from`.
    pub(crate) fn step(&mut self, buf: &[u8], from: usize, rules: &HeaderLineRules) -> HeaderCheck {
        loop {
            if self.st == Field::Done {
                return HeaderCheck::Done;
            }
            let at = self.pos.unwrap_or(from);
            let Some(&b) = buf.get(at) else {
                return HeaderCheck::NeedMore;
            };
            let mut ends = 0;
            if b == b'\r' {
                match buf.get(at.saturating_add(1)) {
                    None => return HeaderCheck::NeedMore,
                    Some(b'\n') => ends = 2,
                    Some(&next) => {
                        if rules.cr_requires_lf {
                            let at = at.saturating_add(1);
                            return self.reject(at, next, HeaderLinePart::LineEnd);
                        }
                    }
                }
            } else if b == b'\n' {
                if !rules.bare_lf {
                    return self.reject(at, b, HeaderLinePart::LineEnd);
                }
                ends = 1;
            }
            let refused = if ends > 0 {
                self.line_end(rules)
            } else {
                self.byte(b, rules)
            };
            if let Some(part) = refused {
                return self.reject(at, b, part);
            }
            self.pos = Some(at.saturating_add(ends.max(1)));
        }
    }

    fn reject(&self, offset: usize, byte: u8, part: HeaderLinePart) -> HeaderCheck {
        HeaderCheck::Reject {
            line: self.line,
            offset,
            byte,
            part,
        }
    }

    fn line_end(&mut self, rules: &HeaderLineRules) -> Option<HeaderLinePart> {
        match self.st {
            Field::Start | Field::Done => {
                self.st = Field::Done;
                return None;
            }
            Field::Name | Field::BeforeColon if !rules.missing_colon => {
                return Some(HeaderLinePart::LineEnd);
            }
            _ => {}
        }
        self.line = self.line.saturating_add(1);
        self.st = Field::Start;
        None
    }

    /// An ordinary byte; `Some` says in which part it is rejected.
    fn byte(&mut self, b: u8, rules: &HeaderLineRules) -> Option<HeaderLinePart> {
        let space = b == b' ' || b == b'\t';
        let outside = |set: &Option<ByteSet>| set.as_ref().is_some_and(|s| !s.contains(b));
        match self.st {
            Field::Start if space => {
                if !rules.obs_fold || (self.line == 0 && !rules.fold_before_first_field) {
                    return Some(HeaderLinePart::Continuation);
                }
                self.st = Field::Value;
                return self.byte(b, rules);
            }
            Field::Start if b == b':' => {
                if !rules.empty_name {
                    return Some(HeaderLinePart::Name);
                }
                self.st = Field::Value;
            }
            Field::Start => {
                let refused = match &rules.name_first {
                    Some(_) => outside(&rules.name_first),
                    None => outside(&rules.name),
                };
                if refused || rules.max_name == Some(0) {
                    return Some(HeaderLinePart::Name);
                }
                self.st = Field::Name;
                self.name = 1;
                self.space = space;
            }
            Field::Name if b == b':' => {
                if self.space && !rules.space_before_colon {
                    return Some(HeaderLinePart::Colon);
                }
                self.st = Field::Value;
            }
            Field::Name => {
                if outside(&rules.name) {
                    if space && rules.space_before_colon {
                        self.st = Field::BeforeColon;
                        return None;
                    }
                    return Some(HeaderLinePart::Name);
                }
                self.name = self.name.saturating_add(1);
                if rules.max_name.is_some_and(|max| self.name > max) {
                    return Some(HeaderLinePart::Name);
                }
                self.space = space;
            }
            Field::BeforeColon if b == b':' => self.st = Field::Value,
            Field::BeforeColon if space => {}
            Field::BeforeColon => return Some(HeaderLinePart::Name),
            Field::Value => {
                if outside(&rules.value) {
                    return Some(HeaderLinePart::Value);
                }
            }
            Field::Done => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict() -> RequestLineRules {
        RequestLineRules {
            method: Some(ByteSet {
                bytes: RawBytes::from("_-"),
                classes: vec![ByteClass::Upper],
                ..ByteSet::default()
            }),
            separator: Some(ByteSet::of(" ")),
            target_first: Some(ByteSet::of("/")),
            version_prefix: RawBytes::from("HTTP/"),
            version: Some(ByteSet {
                bytes: RawBytes::from("."),
                classes: vec![ByteClass::Digit],
                ..ByteSet::default()
            }),
            after_version: Some(ByteSet::of(" ")),
            allow_missing_target: false,
            cr_requires_lf: true,
            ..RequestLineRules::default()
        }
    }

    fn check(input: &[u8], rules: &RequestLineRules) -> LineCheck {
        let mut c = LineChecker::default();
        // Byte by byte, as the slowest client would send it.
        for n in 1..=input.len() {
            match c.step(&input[..n], rules) {
                LineCheck::NeedMore => {}
                other => return other,
            }
        }
        LineCheck::NeedMore
    }

    #[test]
    fn accepts_a_clean_line() {
        assert_eq!(check(b"GET / HTTP/1.1\r\n", &strict()), LineCheck::Done);
        assert_eq!(
            check(b"\r\nGET /x HTTP/1.0 \r\n", &strict()),
            LineCheck::Done
        );
        assert_eq!(check(b"GET /\r\n", &strict()), LineCheck::Done);
    }

    #[test]
    fn rejects_early() {
        let r = strict();
        assert_eq!(
            check(b"get / HTTP/1.1\r\n", &r),
            reject(0, b'g', RequestLinePart::Method)
        );
        assert_eq!(
            check(b"HELP\r\n", &r),
            reject(4, b'\r', RequestLinePart::LineEnd)
        );
        assert_eq!(
            check(b"GET / http/1.1\r\n", &r),
            reject(6, b'h', RequestLinePart::Version)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\rHost", &r),
            reject(15, b'H', RequestLinePart::LineEnd)
        );
        assert_eq!(
            check(b"GET x HTTP/1.1\r\n", &r),
            reject(4, b'x', RequestLinePart::Target)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1 x\r\n", &r),
            reject(15, b'x', RequestLinePart::AfterVersion)
        );
    }

    fn headers(input: &[u8], rules: &HeaderLineRules) -> HeaderCheck {
        let mut c = HeaderChecker::default();
        let mut whole = HeaderChecker::default();
        let at_once = whole.step(input, 0, rules);
        let mut slow = HeaderCheck::NeedMore;
        for n in 1..=input.len() {
            slow = c.step(&input[..n], 0, rules);
            if slow != HeaderCheck::NeedMore {
                break;
            }
        }
        assert_eq!(slow, at_once);
        slow
    }

    #[test]
    fn header_rules_reject_at_the_byte() {
        use HeaderLinePart::{Colon, Continuation, LineEnd, Name, Value};
        let strict = HeaderLineRules {
            name: Some(ByteSet::classes(&[ByteClass::Tchar])),
            max_name: Some(10),
            empty_name: false,
            space_before_colon: false,
            missing_colon: false,
            value: Some(ByteSet {
                classes: vec![ByteClass::Vchar, ByteClass::Whitespace],
                ..ByteSet::default()
            }),
            obs_fold: false,
            bare_lf: false,
            cr_requires_lf: true,
            ..HeaderLineRules::default()
        };
        assert_eq!(
            headers(b"Host: a b\r\nX:\r\n\r\nrest\x00", &strict),
            HeaderCheck::Done
        );
        assert_eq!(headers(b"Host: a\r\n", &strict), HeaderCheck::NeedMore);
        for (input, line, offset, part) in [
            (&b"Ho st: a"[..], 0, 2, Name),
            (b"A: 1\r\nB : 2", 1, 7, Name),
            (b": 1", 0, 0, Name),
            (b"Abcdefghijk: 1", 0, 10, Name),
            (b"Host\r\n", 0, 4, LineEnd),
            (b"A: \x01", 0, 3, Value),
            (b"A: 1\r\n b", 1, 6, Continuation),
            (b"A: 1\n", 0, 4, LineEnd),
            (b"A: 1\rx", 0, 5, LineEnd),
            (b"A: 1\r\n\n", 1, 6, LineEnd),
        ] {
            assert_eq!(
                headers(input, &strict),
                HeaderCheck::Reject {
                    line,
                    offset,
                    byte: input[offset],
                    part
                },
                "{input:?}"
            );
        }
        // Without a name set, whitespace before the colon is seen at the colon.
        let tight = HeaderLineRules {
            space_before_colon: false,
            fold_before_first_field: false,
            ..HeaderLineRules::default()
        };
        assert!(matches!(
            headers(b"Ho st : a", &tight),
            HeaderCheck::Reject {
                offset: 6,
                part: Colon,
                ..
            }
        ));
        assert!(matches!(
            headers(b" a: 1", &tight),
            HeaderCheck::Reject {
                offset: 0,
                part: Continuation,
                ..
            }
        ));
        assert_eq!(headers(b"A: 1\r\n b\r\n\r\n", &tight), HeaderCheck::Done);
        // A name that may be followed by whitespace takes nothing else after it.
        let spaced = HeaderLineRules {
            name: Some(ByteSet::classes(&[ByteClass::Tchar])),
            ..HeaderLineRules::default()
        };
        assert_eq!(headers(b"A \t: 1\r\n\r\n", &spaced), HeaderCheck::Done);
        assert!(matches!(
            headers(b"A b: 1", &spaced),
            HeaderCheck::Reject {
                offset: 2,
                part: Name,
                ..
            }
        ));
    }

    #[test]
    fn default_header_rules_accept_everything() {
        let r = HeaderLineRules::default();
        let input = b" x\r\n: y\nno colon\r\n\x00\xff :\x01\rz\n\r\n";
        assert_eq!(headers(input, &r), HeaderCheck::Done);
    }

    #[test]
    fn defaults_accept_everything() {
        let r = RequestLineRules::default();
        assert_eq!(check(b"\x16\x03 \x00 \x01\r\n", &r), LineCheck::Done);
        assert_eq!(check(b"a\rb c\n", &r), LineCheck::Done);
    }
}
