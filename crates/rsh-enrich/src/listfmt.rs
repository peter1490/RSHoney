//! Text list formats, merging, and allow-list overlap reports.
//!
//! Accepted line forms (one entry per line; anything after `#`, `;` or `//` is a comment;
//! fields after the first whitespace or comma are ignored):
//!
//! * a prefix, `192.0.2.0/24` or `2001:db8::/32` (host bits are cleared, with a warning);
//! * a bare address, `192.0.2.7` (a /32 or /128);
//! * an inclusive range, `192.0.2.10-192.0.2.20` (split into prefixes);
//! * an autonomous system, `AS64500` or `ASN64500` (any case); a bare number only in
//!   [`ListFormat::Asn`] lists.
//!
//! Two other layouts are read:
//!
//! * [`ListFormat::TorExitAddresses`]: the Tor exit list format, where each relay is a block
//!   of `keyword value…` lines; only `ExitAddress <address> <date> <time>` lines carry an
//!   entry, every other keyword is ignored;
//! * [`ListFormat::Csv`]: delimited text with the entry in a chosen column (1-based),
//!   optionally after a header line; fields may be quoted (`"…"`, `""` for a quote) and a
//!   quoted field may span lines, lines starting with `#` between records are comments.
//!   Lines are joined only when the quote that closes the field is followed by the
//!   delimiter or the end of its line, and the whole record fits
//!   [`ParseLimits::max_line_len`]; otherwise the line that opened the quote and those after
//!   it are read one by one, so that a stray quote cannot swallow entries. A line read on its
//!   own with an open quote keeps its entry when the column comes before the quote, and is
//!   reported otherwise.
//!
//! Parsing never fails as a whole: bad lines are reported in [`ParseReport::issues`] and
//! skipped, and limits bound memory on hostile or corrupted input.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Subnets, Ipv6Subnets};
use serde::{Deserialize, Serialize};

use crate::lists::{ListClass, ListEngine, ListError, ListMeta, NetList};

/// The layout of a list, and how to read bare numbers in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListFormat {
    /// Prefixes, addresses, ranges and `AS`-prefixed numbers.
    #[default]
    Auto,
    /// As [`ListFormat::Auto`], and a bare number is an autonomous-system number.
    Asn,
    /// Tor exit list: `ExitAddress <address> …` lines, other keywords ignored.
    TorExitAddresses,
    /// Delimited text with the entry in one column.
    Csv(CsvFormat),
}

/// Layout of a [`ListFormat::Csv`] list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CsvFormat {
    /// Column holding the entry, counted from 1.
    pub column: usize,
    /// Field delimiter.
    pub delimiter: char,
    /// The first line that is not a comment is a header, skipped.
    pub header: bool,
    /// A bare number in the column is an autonomous-system number.
    pub bare_asn: bool,
}

impl Default for CsvFormat {
    fn default() -> Self {
        Self {
            column: 1,
            delimiter: ',',
            header: false,
            bare_asn: false,
        }
    }
}

/// Field `column` (0-based) of one delimited line, quotes removed. `Err` when a quote is
/// not closed; `Ok(None)` when the line has fewer fields.
fn csv_field(line: &str, delimiter: char, column: usize) -> Result<Option<String>, ()> {
    let mut field = String::new();
    let mut index = 0usize;
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut at_start = true;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    if index == column {
                        field.push('"');
                    }
                } else {
                    in_quotes = false;
                }
            } else if index == column {
                field.push(c);
            }
            continue;
        }
        if c == delimiter {
            if index == column {
                return Ok(Some(field));
            }
            index = index.saturating_add(1);
            at_start = true;
            continue;
        }
        if c == '"' && at_start {
            in_quotes = true;
            at_start = false;
            continue;
        }
        if !c.is_whitespace() {
            at_start = false;
        }
        if index == column {
            field.push(c);
        }
    }
    if in_quotes {
        return Err(());
    }
    Ok((index == column).then_some(field))
}

/// Follows the quoting of a CSV record across its lines, as [`csv_field`] reads it.
struct QuoteScan {
    delimiter: char,
    in_quotes: bool,
    at_start: bool,
    /// A quote closed a field and something else followed it.
    broken: bool,
}

impl QuoteScan {
    fn new(delimiter: char) -> Self {
        Self {
            delimiter,
            in_quotes: false,
            at_start: true,
            broken: false,
        }
    }

    /// Reads one more line of the record (the line break before it is field data).
    fn line(&mut self, line: &str) {
        let mut chars = line.chars().peekable();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if self.in_quotes {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                    } else {
                        self.in_quotes = false;
                        closed = true;
                    }
                }
            } else if c == self.delimiter {
                self.at_start = true;
                closed = false;
            } else if c == '"' && self.at_start {
                self.in_quotes = true;
                self.at_start = false;
            } else if !c.is_whitespace() {
                self.at_start = false;
                self.broken |= closed;
            }
        }
    }
}

/// The records of a text: its lines, or for CSV the lines of a quoted field joined.
struct Records<'t> {
    lines: std::str::Lines<'t>,
    /// The CSV delimiter; `None` for line-based formats.
    quoting: Option<char>,
    max_len: usize,
    /// Lines read so far.
    read: usize,
    /// Lines up to this one were already scanned by a join that failed: they are not
    /// joined again, which keeps the work linear in the size of the text.
    no_join_through: usize,
    /// Lines looked at ahead of their turn.
    #[cfg(test)]
    scanned: usize,
}

impl<'t> Records<'t> {
    /// The next record and the number of its first line.
    fn next_record(&mut self) -> Option<(usize, Cow<'t, str>)> {
        let line = self.lines.next()?;
        self.read = self.read.saturating_add(1);
        let first = self.read;
        match self.join(line) {
            Some(record) => Some((first, Cow::Owned(record))),
            None => Some((first, Cow::Borrowed(line))),
        }
    }

    /// `line` with the lines that complete its open quoted field, if they do.
    fn join(&mut self, line: &'t str) -> Option<String> {
        let delimiter = self.quoting?;
        let start = line.trim_start();
        if self.read <= self.no_join_through || start.starts_with('#') || line.len() > self.max_len
        {
            return None;
        }
        let mut scan = QuoteScan::new(delimiter);
        scan.line(line);
        if !scan.in_quotes {
            return None;
        }
        let mut ahead = self.lines.clone();
        let mut record = line.to_owned();
        let mut taken = 0usize;
        for next in ahead.by_ref() {
            taken = taken.saturating_add(1);
            #[cfg(test)]
            {
                self.scanned += 1;
            }
            if record.len().saturating_add(next.len()).saturating_add(1) > self.max_len {
                break;
            }
            record.push('\n');
            record.push_str(next);
            scan.line(next);
            if scan.broken {
                break;
            }
            if !scan.in_quotes {
                self.lines = ahead;
                self.read = self.read.saturating_add(taken);
                return Some(record);
            }
        }
        self.no_join_through = self.read.saturating_add(taken);
        None
    }
}

/// What one line contributes, before the entry is parsed.
enum Extract<'a> {
    /// Nothing (comment, blank, ignored keyword, header).
    Skip,
    /// The entry text.
    Token(Cow<'a, str>),
    /// The line cannot hold an entry.
    Invalid,
}

/// Bounds applied while parsing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParseLimits {
    /// Lines longer than this are skipped; also the longest CSV record joined over lines.
    pub max_line_len: usize,
    /// Parsing stops after this many entries (prefixes plus ASNs).
    pub max_entries: usize,
    /// At most this many issues are kept in the report (all are counted).
    pub max_issues: usize,
    /// At most this many prefixes are produced from one range line.
    pub max_prefixes_per_range: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_line_len: 4096,
            max_entries: 20_000_000,
            max_issues: 100,
            max_prefixes_per_range: 256,
        }
    }
}

/// What was wrong with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    /// Not a prefix, address, range or ASN.
    Invalid,
    /// Host bits were set; the prefix was truncated to its network.
    HostBitsCleared,
    /// The line exceeded [`ParseLimits::max_line_len`].
    LineTooLong,
    /// The range produced more prefixes than [`ParseLimits::max_prefixes_per_range`].
    RangeTooWide,
    /// [`ParseLimits::max_entries`] was reached; the rest of the input was ignored.
    EntryLimitReached,
}

/// One problem found while parsing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseIssue {
    /// 1-based line number.
    pub line: usize,
    pub kind: IssueKind,
    /// The offending text, escaped and shortened.
    pub text: String,
}

/// Result of parsing a list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseReport {
    pub prefixes: Vec<IpNet>,
    pub asns: Vec<u32>,
    /// Lines read (including comments and blanks).
    pub lines: usize,
    /// Total number of issues (only the first [`ParseLimits::max_issues`] are kept).
    pub issue_count: usize,
    pub issues: Vec<ParseIssue>,
    /// True when [`ParseLimits::max_entries`] stopped the parse.
    pub truncated: bool,
}

impl ParseReport {
    fn issue(&mut self, limits: &ParseLimits, line: usize, kind: IssueKind, text: &str) {
        self.issue_count = self.issue_count.saturating_add(1);
        if self.issues.len() < limits.max_issues {
            self.issues.push(ParseIssue {
                line,
                kind,
                text: shorten(text, 120),
            });
        }
    }

    fn entries(&self) -> usize {
        self.prefixes.len().saturating_add(self.asns.len())
    }
}

/// Escapes control characters and cuts `s` to at most `max` characters.
pub(crate) fn shorten(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (count, c) in s.chars().enumerate() {
        if count >= max {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Strips comments and returns the entry of a line: its first field, or `a-b` when the
/// line is a range written with spaces around the dash.
fn first_field(line: &str) -> Cow<'_, str> {
    let mut end = line.len();
    for marker in ["#", ";", "//"] {
        if let Some(i) = line.find(marker) {
            end = end.min(i);
        }
    }
    let content = line.get(..end).unwrap_or("");
    let mut tokens = content
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty());
    let first = tokens.next().unwrap_or("");
    match (tokens.next(), tokens.next()) {
        (Some("-"), Some(last)) => Cow::Owned(format!("{first}-{last}")),
        _ => Cow::Borrowed(first),
    }
}

fn parse_asn(token: &str, bare_ok: bool) -> Option<u32> {
    let lower = token.to_ascii_lowercase();
    let digits = if let Some(rest) = lower.strip_prefix("asn") {
        rest
    } else if let Some(rest) = lower.strip_prefix("as") {
        rest
    } else if bare_ok {
        lower.as_str()
    } else {
        return None;
    };
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

enum Parsed {
    Net(IpNet, bool),
    Range(Vec<IpNet>),
    RangeTooWide,
    Asn(u32),
}

fn parse_range(a: &str, b: &str, max: usize) -> Option<Parsed> {
    let a: IpAddr = a.trim().parse().ok()?;
    let b: IpAddr = b.trim().parse().ok()?;
    let nets: Vec<IpNet> = match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => Ipv4Subnets::new(a, b, 0)
            .take(max.saturating_add(1))
            .map(IpNet::V4)
            .collect(),
        (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => Ipv6Subnets::new(a, b, 0)
            .take(max.saturating_add(1))
            .map(IpNet::V6)
            .collect(),
        _ => return None,
    };
    if nets.len() > max {
        Some(Parsed::RangeTooWide)
    } else {
        Some(Parsed::Range(nets))
    }
}

fn parse_token(token: &str, bare_asn: bool, limits: &ParseLimits) -> Option<Parsed> {
    if let Some(asn) = parse_asn(token, bare_asn) {
        return Some(Parsed::Asn(asn));
    }
    if let Some((a, b)) = token.split_once('-') {
        return parse_range(a, b, limits.max_prefixes_per_range);
    }
    if token.contains('/') {
        let net: IpNet = token.parse().ok()?;
        let trunc = net.trunc();
        return Some(Parsed::Net(trunc, trunc != net));
    }
    let ip: IpAddr = token.parse().ok()?;
    Some(Parsed::Net(IpNet::from(ip), false))
}

/// Parses a text list. Never panics; see the module documentation for accepted forms.
pub fn parse_list(text: &str, format: ListFormat, limits: &ParseLimits) -> ParseReport {
    parse_seen(text, format, limits, &mut |_, _, _| {})
}

/// One entry of a list as its source wrote it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListLine {
    /// Name of the list.
    pub list: String,
    /// 1-based number of the line (of the first line of a CSV record).
    pub line: usize,
    /// The line as written.
    pub text: String,
}

/// What one line of a list added.
pub(crate) enum Entries<'a> {
    Nets(&'a [IpNet]),
    Asn(u32),
}

/// The lines of a list whose entry holds `ip`, or names `asn`: at most `max` of them, with
/// their numbers, read as [`parse_list`] reads them.
pub(crate) fn lines_holding(
    text: &str,
    format: ListFormat,
    limits: &ParseLimits,
    ip: IpAddr,
    asn: Option<u32>,
    max: usize,
) -> Vec<(usize, String)> {
    let ip = crate::prefix::canonical_net(IpNet::from(ip)).addr();
    let mut out = Vec::new();
    parse_seen(text, format, limits, &mut |number, line, entries| {
        let holds = match entries {
            Entries::Nets(nets) => nets
                .iter()
                .any(|n| crate::prefix::canonical_net(*n).contains(&ip)),
            Entries::Asn(a) => asn == Some(a),
        };
        if holds && out.len() < max {
            out.push((number, line.to_owned()));
        }
    });
    out
}

/// [`parse_list`], telling `seen` what each line added.
fn parse_seen(
    text: &str,
    format: ListFormat,
    limits: &ParseLimits,
    seen: &mut dyn FnMut(usize, &str, Entries<'_>),
) -> ParseReport {
    match format {
        ListFormat::Auto => parse_with(text, limits, false, None, seen, |l| {
            Extract::Token(first_field(l))
        }),
        ListFormat::Asn => parse_with(text, limits, true, None, seen, |l| {
            Extract::Token(first_field(l))
        }),
        ListFormat::TorExitAddresses => parse_with(text, limits, false, None, seen, |l| {
            let mut fields = l.split_whitespace();
            match fields.next() {
                Some("ExitAddress") => match fields.next() {
                    Some(addr) => Extract::Token(Cow::Borrowed(addr)),
                    None => Extract::Invalid,
                },
                _ => Extract::Skip,
            }
        }),
        ListFormat::Csv(c) => {
            let column = c.column.saturating_sub(1);
            let mut header_pending = c.header;
            parse_with(
                text,
                limits,
                c.bare_asn,
                Some(c.delimiter),
                seen,
                move |l| {
                    let t = l.trim();
                    if t.is_empty() || t.starts_with('#') {
                        return Extract::Skip;
                    }
                    if header_pending {
                        header_pending = false;
                        return Extract::Skip;
                    }
                    if c.column == 0 {
                        return Extract::Invalid;
                    }
                    match csv_field(l, c.delimiter, column) {
                        Ok(Some(f)) => {
                            let f = f.trim();
                            if f.is_empty() {
                                Extract::Invalid
                            } else {
                                Extract::Token(Cow::Owned(f.to_owned()))
                            }
                        }
                        Ok(None) | Err(()) => Extract::Invalid,
                    }
                },
            )
        }
    }
}

fn parse_with(
    text: &str,
    limits: &ParseLimits,
    bare_asn: bool,
    quoting: Option<char>,
    seen: &mut dyn FnMut(usize, &str, Entries<'_>),
    mut extract: impl FnMut(&str) -> Extract<'_>,
) -> ParseReport {
    let mut report = ParseReport::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut records = Records {
        lines: text.lines(),
        quoting,
        max_len: limits.max_line_len,
        read: 0,
        no_join_through: 0,
        #[cfg(test)]
        scanned: 0,
    };
    while let Some((lineno, record)) = records.next_record() {
        let line: &str = &record;
        report.lines = records.read;
        if line.len() > limits.max_line_len {
            report.issue(limits, lineno, IssueKind::LineTooLong, line);
            continue;
        }
        let token = match extract(line) {
            Extract::Skip => continue,
            Extract::Invalid => {
                report.issue(limits, lineno, IssueKind::Invalid, line.trim());
                continue;
            }
            Extract::Token(t) => t,
        };
        let token = token.as_ref();
        if token.is_empty() {
            continue;
        }
        if report.entries() >= limits.max_entries {
            report.truncated = true;
            report.issue(limits, lineno, IssueKind::EntryLimitReached, token);
            break;
        }
        match parse_token(token, bare_asn, limits) {
            Some(Parsed::Net(net, cleared)) => {
                if cleared {
                    report.issue(limits, lineno, IssueKind::HostBitsCleared, token);
                }
                seen(lineno, line, Entries::Nets(&[net]));
                report.prefixes.push(net);
            }
            Some(Parsed::Range(nets)) => {
                let room = limits.max_entries.saturating_sub(report.entries());
                if nets.len() > room {
                    report.truncated = true;
                    seen(
                        lineno,
                        line,
                        Entries::Nets(nets.get(..room).unwrap_or(&nets)),
                    );
                    report.prefixes.extend(nets.into_iter().take(room));
                    report.issue(limits, lineno, IssueKind::EntryLimitReached, token);
                    break;
                }
                seen(lineno, line, Entries::Nets(&nets));
                report.prefixes.extend(nets);
            }
            Some(Parsed::RangeTooWide) => {
                report.issue(limits, lineno, IssueKind::RangeTooWide, token);
            }
            Some(Parsed::Asn(asn)) => {
                seen(lineno, line, Entries::Asn(asn));
                report.asns.push(asn);
            }
            None => report.issue(limits, lineno, IssueKind::Invalid, token),
        }
    }
    report
}

/// Sorts, deduplicates and merges prefixes: contained prefixes are dropped and adjacent ones
/// joined, giving the smallest equivalent set. IPv4-mapped IPv6 prefixes become IPv4.
pub fn aggregate(prefixes: &[IpNet]) -> Vec<IpNet> {
    let canonical: Vec<IpNet> = prefixes
        .iter()
        .map(|p| crate::prefix::canonical_net(*p))
        .collect();
    IpNet::aggregate(&canonical)
}

/// Merges several lists' contents into one aggregated set of prefixes and sorted, unique ASNs.
pub fn merge<'a, I>(parts: I) -> (Vec<IpNet>, Vec<u32>)
where
    I: IntoIterator<Item = (&'a [IpNet], &'a [u32])>,
{
    let mut prefixes = Vec::new();
    let mut asns = Vec::new();
    for (p, a) in parts {
        prefixes.extend_from_slice(p);
        asns.extend_from_slice(a);
    }
    asns.sort_unstable();
    asns.dedup();
    (aggregate(&prefixes), asns)
}

/// How a block candidate relates to an exempt prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapRelation {
    /// Same prefix.
    Equal,
    /// The candidate lies inside the exempt prefix: it must not be published.
    CandidateInsideExempt,
    /// The exempt prefix lies inside the candidate: publish only what remains, or nothing.
    ExemptInsideCandidate,
}

/// One overlap between a block candidate and an exempt list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlap {
    pub candidate: IpNet,
    pub exempt_prefix: IpNet,
    pub list: String,
    pub class: ListClass,
    pub reason: Option<String>,
    pub relation: OverlapRelation,
    /// When the exempt prefix comes from an ASN entry of the list, expanded through an ASN
    /// database ([`overlaps_with_asns`]): that ASN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_asn: Option<u32>,
}

/// Reports overlaps between block candidates and lists of the given classes (typically
/// [`ListClass::is_block_exempt`] classes, or only [`ListClass::Allow`]). At most
/// `limit_per_candidate` overlaps are reported per candidate.
///
/// Only prefix entries are compared; [`overlaps_with_asns`] also expands ASN entries through
/// an ASN database.
pub fn overlaps(
    engine: &ListEngine,
    candidates: &[IpNet],
    classes: &[ListClass],
    limit_per_candidate: usize,
) -> Vec<Overlap> {
    let mut out = Vec::new();
    for cand in candidates {
        let cand = crate::prefix::canonical_net(*cand);
        for (prefix, meta) in engine.overlapping(cand, classes, limit_per_candidate) {
            let relation = if prefix == cand {
                OverlapRelation::Equal
            } else if prefix.contains(&cand) {
                OverlapRelation::CandidateInsideExempt
            } else {
                OverlapRelation::ExemptInsideCandidate
            };
            out.push(Overlap {
                candidate: cand,
                exempt_prefix: prefix,
                list: meta.name,
                class: meta.class,
                reason: meta.reason,
                relation,
                via_asn: None,
            });
        }
    }
    out
}

fn relation(cand: IpNet, prefix: IpNet) -> OverlapRelation {
    if prefix == cand {
        OverlapRelation::Equal
    } else if prefix.contains(&cand) {
        OverlapRelation::CandidateInsideExempt
    } else {
        OverlapRelation::ExemptInsideCandidate
    }
}

/// [`overlaps`], plus the ASN entries of the lists, expanded to their prefixes through
/// `asn_db`. ASN-derived overlaps carry [`Overlap::via_asn`]; at most `limit_per_candidate`
/// overlaps are reported per candidate in all. ASNs the database does not know are reported
/// nowhere: check [`crate::asndb::AsnPrefixes::missing`] for them.
pub fn overlaps_with_asns(
    engine: &ListEngine,
    candidates: &[IpNet],
    classes: &[ListClass],
    limit_per_candidate: usize,
    asn_db: &crate::asndb::AsnPrefixes,
) -> Vec<Overlap> {
    let entries = engine.asn_entries(classes);
    let table = asn_db.table_for(entries.iter().map(|(asn, _)| *asn));
    let mut out = Vec::new();
    for cand in candidates {
        let cand = crate::prefix::canonical_net(*cand);
        let mut found = overlaps(engine, &[cand], classes, limit_per_candidate);
        let covering = table.covering(cand);
        let within = table.within(cand, limit_per_candidate);
        'outer: for m in covering.iter().chain(within.iter()) {
            for asn in m.value.iter() {
                for (entry_asn, meta) in &entries {
                    if found.len() >= limit_per_candidate {
                        break 'outer;
                    }
                    if entry_asn != asn {
                        continue;
                    }
                    let dup = found.iter().any(|o| {
                        o.exempt_prefix == m.prefix
                            && o.list == meta.name
                            && o.via_asn == Some(*asn)
                    });
                    if !dup {
                        found.push(Overlap {
                            candidate: cand,
                            exempt_prefix: m.prefix,
                            list: meta.name.clone(),
                            class: meta.class,
                            reason: meta.reason.clone(),
                            relation: relation(cand, m.prefix),
                            via_asn: Some(*asn),
                        });
                    }
                }
            }
        }
        found.truncate(limit_per_candidate);
        out.extend(found);
    }
    out
}

/// Every class that exempts an address from blocking feeds.
pub fn block_exempt_classes() -> Vec<ListClass> {
    vec![
        ListClass::Allow,
        ListClass::ResearchScanner,
        ListClass::Cdn,
        ListClass::SharedEgress,
        ListClass::OwnNetwork,
        ListClass::OwnTooling,
        ListClass::Internal,
    ]
}

/// A list read from a file, as described in configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSource {
    #[serde(flatten)]
    pub meta: ListMeta,
    pub path: PathBuf,
    #[serde(default)]
    pub format: ListFormat,
    /// Files larger than this are refused.
    #[serde(default = "default_max_list_bytes")]
    pub max_bytes: u64,
    /// The text of a list no larger than this is kept, so that the lines behind a match can
    /// be shown as the source wrote them (`Enricher::list_lines`). 0 keeps nothing.
    #[serde(default = "default_keep_lines_bytes")]
    pub keep_lines_bytes: u64,
    /// Scheduled refresh through a caller-supplied fetcher ([`crate::refresh`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<crate::refresh::RefreshSpec>,
}

fn default_max_list_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_keep_lines_bytes() -> u64 {
    16 * 1024 * 1024
}

/// Reads and parses a list file. When the configuration gives no `updated_at`, the file's
/// modification time is used as the list's freshness. Invalid UTF-8 is replaced, not fatal.
pub fn load_list(
    source: &ListSource,
    limits: &ParseLimits,
) -> Result<(NetList, ParseReport), ListError> {
    load_list_and_text(source, limits).map(|(list, report, _)| (list, report))
}

/// [`load_list`], with the text the list was read from.
pub(crate) fn load_list_and_text(
    source: &ListSource,
    limits: &ParseLimits,
) -> Result<(NetList, ParseReport, String), ListError> {
    let read_err = |e: std::io::Error| ListError::Read {
        name: source.meta.name.clone(),
        reason: e.to_string(),
    };
    let md = std::fs::metadata(&source.path).map_err(read_err)?;
    if md.len() > source.max_bytes {
        return Err(ListError::TooLarge {
            name: source.meta.name.clone(),
            limit: source.max_bytes,
        });
    }
    let bytes = read_bounded(&source.path, source.max_bytes).map_err(read_err)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let report = parse_list(&text, source.format, limits);
    let mut meta = source.meta.clone();
    if meta.updated_at.is_none() {
        meta.updated_at = md.modified().ok().map(crate::timeutil::to_offset);
    }
    let list = NetList {
        meta,
        prefixes: report.prefixes.clone(),
        asns: report.asns.clone(),
    };
    Ok((list, report, text))
}

fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Convenience: parse a list from text with a name, source and class.
pub fn list_from_text(
    meta: ListMeta,
    text: &str,
    format: ListFormat,
    limits: &ParseLimits,
) -> (NetList, ParseReport) {
    let report = parse_list(text, format, limits);
    (
        NetList {
            meta,
            prefixes: report.prefixes.clone(),
            asns: report.asns.clone(),
        },
        report,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> IpNet {
        s.parse().expect("prefix")
    }

    #[test]
    fn parses_common_forms() {
        let text = "\u{feff}# header comment\n\
            192.0.2.0/24 ; SBL-like trailing comment\n\
            198.51.100.7\n\
            2001:db8::/32 # v6\n\
            203.0.113.10-203.0.113.13\n\
            203.0.113.64 - 203.0.113.127\n\
            AS64500\n\
            asn64501, Example\n\
            10.1.2.3/8\n\
            \n\
            garbage here\n\
            1.2.3.4/33\n\
            64502\n";
        let r = parse_list(text, ListFormat::Auto, &ParseLimits::default());
        assert_eq!(
            r.prefixes,
            vec![
                p("192.0.2.0/24"),
                p("198.51.100.7/32"),
                p("2001:db8::/32"),
                p("203.0.113.10/31"),
                p("203.0.113.12/31"),
                p("203.0.113.64/26"),
                p("10.0.0.0/8"),
            ]
        );
        assert_eq!(r.asns, vec![64500, 64501]);
        let kinds: Vec<IssueKind> = r.issues.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            vec![
                IssueKind::HostBitsCleared,
                IssueKind::Invalid,
                IssueKind::Invalid,
                IssueKind::Invalid
            ]
        );
        assert_eq!(r.issues[1].line, 11);
        let asn = parse_list("64502\nAS1\n", ListFormat::Asn, &ParseLimits::default());
        assert_eq!(asn.asns, vec![64502, 1]);
    }

    #[test]
    fn limits_are_enforced() {
        let limits = ParseLimits {
            max_line_len: 30,
            max_entries: 2,
            max_issues: 1,
            max_prefixes_per_range: 4,
        };
        let r = parse_list(
            "0.0.0.1-255.255.255.254\n192.0.2.1 this line is far too long to keep\n1.1.1.1\n2.2.2.2\n3.3.3.3\n",
            ListFormat::Auto,
            &limits,
        );
        assert_eq!(r.prefixes.len(), 2);
        assert!(r.truncated);
        assert_eq!(r.issue_count, 3);
        assert_eq!(r.issues.len(), 1);
        assert_eq!(r.issues[0].kind, IssueKind::RangeTooWide);
    }

    #[test]
    fn aggregate_merges_adjacent_and_contained() {
        let merged = aggregate(&[
            p("192.0.2.0/25"),
            p("192.0.2.128/25"),
            p("192.0.2.7/32"),
            p("::ffff:198.51.100.0/120"),
            p("198.51.100.0/24"),
        ]);
        assert_eq!(merged, vec![p("192.0.2.0/24"), p("198.51.100.0/24")]);
        let (prefixes, asns) = merge([
            (&[p("10.0.0.0/9")][..], &[3u32, 1][..]),
            (&[p("10.128.0.0/9")][..], &[1u32][..]),
        ]);
        assert_eq!(prefixes, vec![p("10.0.0.0/8")]);
        assert_eq!(asns, vec![1, 3]);
    }

    #[test]
    fn overlap_report() {
        let mut allow = crate::lists::ListMeta {
            name: "allow-partners".into(),
            source: "test".into(),
            class: ListClass::Allow,
            updated_at: None,
            label: None,
            reason: Some("partner VPN".into()),
        };
        let engine = ListEngine::build(vec![
            NetList {
                meta: allow.clone(),
                prefixes: vec![p("198.51.100.0/24"), p("192.0.2.16/28")],
                asns: vec![],
            },
            NetList {
                meta: {
                    allow.name = "cdn".into();
                    allow.class = ListClass::Cdn;
                    allow.reason = None;
                    allow
                },
                prefixes: vec![p("203.0.113.0/24")],
                asns: vec![],
            },
        ])
        .expect("engine");
        let cands = [
            p("198.51.100.9/32"),
            p("192.0.2.0/24"),
            p("203.0.113.0/24"),
            p("8.8.8.8/32"),
        ];
        let only_allow = overlaps(&engine, &cands, &[ListClass::Allow], 10);
        assert_eq!(only_allow.len(), 2);
        assert_eq!(
            only_allow[0].relation,
            OverlapRelation::CandidateInsideExempt
        );
        assert_eq!(only_allow[0].reason.as_deref(), Some("partner VPN"));
        assert_eq!(
            only_allow[1].relation,
            OverlapRelation::ExemptInsideCandidate
        );
        let all = overlaps(&engine, &cands, &block_exempt_classes(), 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].relation, OverlapRelation::Equal);
        assert_eq!(all[2].class, ListClass::Cdn);
    }

    fn csv(text: &str, header: bool, max_line_len: usize) -> (Vec<IpNet>, Vec<usize>) {
        let format = ListFormat::Csv(CsvFormat {
            column: 2,
            header,
            ..CsvFormat::default()
        });
        let limits = ParseLimits {
            max_line_len,
            ..ParseLimits::default()
        };
        let r = parse_list(text, format, &limits);
        (r.prefixes, r.issues.iter().map(|i| i.line).collect())
    }

    #[test]
    fn quoted_csv_fields_span_lines() {
        // Line breaks, blank lines, `#` and address-like lines inside a field are data.
        let text = "\"a comment\nabout columns\",address,\"note\"\n\
            x,192.0.2.1,\"first line\n\
            \n\
            # 10.9.9.9 is not an entry\n\
            x,10.8.8.8,quoted \"\"twice\"\"\n\
            last\" ,tail\n\
            y,192.0.2.2,plain\n\
            \"multi\nline\",192.0.2.3,\"a\",\"b\n\
            c\"\n\
            z,\"192.0.2.4\",end\n";
        let (prefixes, issues) = csv(text, true, 4096);
        assert_eq!(
            prefixes,
            vec![
                p("192.0.2.1/32"),
                p("192.0.2.2/32"),
                p("192.0.2.3/32"),
                p("192.0.2.4/32")
            ]
        );
        assert!(issues.is_empty(), "{issues:?}");
        let windows = text.replace('\n', "\r\n");
        assert_eq!(csv(&windows, true, 4096).0, prefixes);
    }

    #[test]
    fn a_stray_quote_swallows_nothing() {
        // Never closed: the line with it is reported, the others are read.
        let text = "a,\"oops,192.0.2.1\nb,192.0.2.2\nc,192.0.2.3\n";
        assert_eq!(
            csv(text, false, 4096),
            (vec![p("192.0.2.2/32"), p("192.0.2.3/32")], vec![1])
        );
        // After the column, the entry of the line is kept.
        let text = "a,192.0.2.1,\"oops\nb,192.0.2.2\n";
        assert_eq!(
            csv(text, false, 4096),
            (vec![p("192.0.2.1/32"), p("192.0.2.2/32")], vec![])
        );
        // A second stray quote would \"close\" the first, but not as a field ends.
        let text = "a,\"oops\nb,192.0.2.2\nc,\"again\nd,192.0.2.4\n";
        assert_eq!(
            csv(text, false, 4096),
            (vec![p("192.0.2.2/32"), p("192.0.2.4/32")], vec![1, 3])
        );
        // Too long to be joined.
        let text = "a,\"0123456789012345\nb,192.0.2.2,0123456789\nc,x\"\n";
        let (prefixes, issues) = csv(text, false, 30);
        assert_eq!(prefixes, vec![p("192.0.2.2/32")]);
        assert_eq!(issues, vec![1, 3]);
    }

    #[test]
    fn joining_work_is_linear_in_the_text() {
        // Every line closes the previous quote properly and opens another: each would start
        // a scan of `max_len` bytes if a failed join were not remembered.
        let text = "\",192.0.2.1,\"\n".repeat(5_000);
        let mut records = Records {
            lines: text.lines(),
            quoting: Some(','),
            max_len: 4096,
            read: 0,
            no_join_through: 0,
            scanned: 0,
        };
        let mut n = 0;
        while records.next_record().is_some() {
            n += 1;
        }
        assert_eq!((n, records.read), (5_000, 5_000));
        assert!(records.scanned <= 2 * 5_000, "{}", records.scanned);
    }

    #[test]
    fn line_formats_take_no_notice_of_quotes() {
        let r = parse_list(
            "192.0.2.1 \"note\n192.0.2.2\nx\" \n",
            ListFormat::Auto,
            &ParseLimits::default(),
        );
        assert_eq!(r.prefixes, vec![p("192.0.2.1/32"), p("192.0.2.2/32")]);
        assert_eq!(r.lines, 3);
    }

    #[test]
    fn shorten_escapes_controls() {
        assert_eq!(shorten("a\u{0}b", 10), "a\\u{0}b");
        assert_eq!(shorten("abcdef", 3), "abc…");
    }
}
