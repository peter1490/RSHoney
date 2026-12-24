//! Where two observations differ.
//!
//! Each conversation's answers are reduced to what a prober can tell apart: header values,
//! flags, sequence numbers relative to the two initial ones, windows, option layouts, the
//! class (zero or not) of identifiers and flow labels, which of the prober's timestamps is
//! echoed, and the times between packets. A conversation that differs is put in the first
//! class whose allowance makes the two equal, so that a difference in PSH placement is not
//! mistaken for a different reply. Echoed timestamps are compared where the two sides answer
//! packet for packet (identical, timing and push); see `same_echoes` for where they say
//! anything.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::analyze::{self, Seen};
use super::decode::{Body, Tcp};
use super::{Conversation, Observation};
use crate::wire::tcp::TcpFlags;

/// Lines of each side kept for one differing conversation.
const SHOWN: usize = 6;
/// How long the prober must have been silent for the echo of a data segment to be compared.
const SETTLED_MS: f64 = 20.0;
/// Offsets from an initial sequence number beyond which a number is shown as it is.
const RELATIVE_SPAN: u32 = 1 << 24;

/// How two conversations differ, from the least to the most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Every answer the same, at the same times.
    Identical,
    /// The same answers; a time between them differs.
    Timing,
    /// Equal once PSH is ignored.
    Push,
    /// Equal once PSH and acknowledgments without data are ignored, apart from the flags
    /// such acknowledgments ever carry besides ACK.
    AckPacing,
    /// Equal once, besides, the windows of established segments are ignored.
    Window,
    /// Equal once, besides, the cutting of the byte stream into segments is ignored. Data
    /// segments are still held to the ranges of the stream they cover, whether any byte went
    /// twice, the header values, flags and option kinds that occur on them, and the last
    /// acknowledgment number they carry.
    Segmentation,
    /// The number of answers to a flood differs by more than a tenth.
    Count,
    /// Different answers.
    Different,
    /// The conversation is in one observation only.
    Missing,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Class::Identical => "identical",
            Class::Timing => "timing",
            Class::Push => "push",
            Class::AckPacing => "ack_pacing",
            Class::Window => "window",
            Class::Segmentation => "segmentation",
            Class::Count => "count",
            Class::Different => "different",
            Class::Missing => "missing",
        }
    }
}

/// A conversation that is not identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    /// The conversation.
    pub id: String,
    /// The configuration it was held under.
    pub variant: String,
    /// The kind of difference.
    pub class: Class,
    /// Answers of the reference, from the first one that differs.
    pub reference: Vec<String>,
    /// Answers of the observed system, likewise.
    pub observed: Vec<String>,
}

/// A reading of a fingerprinting tool that differs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDifference {
    /// The tool.
    pub tool: String,
    /// Lines the reference has and the observed system has not.
    pub reference: Vec<String>,
    /// Lines the observed system has and the reference has not.
    pub observed: Vec<String>,
}

/// The result of a comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The system taken as the truth.
    pub reference: String,
    /// The system held against it.
    pub observed: String,
    /// Conversations compared.
    pub conversations: usize,
    /// Conversations of each class.
    pub counts: BTreeMap<String, usize>,
    /// Readings the two have in common, tool by tool.
    pub tools_equal: BTreeMap<String, Vec<String>>,
    /// Readings that differ.
    pub tools: Vec<ToolDifference>,
    /// Every conversation that is not identical, the most different first.
    pub differences: Vec<Difference>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "reference: {}", self.reference)?;
        writeln!(f, "observed:  {}", self.observed)?;
        write!(f, "{} conversations:", self.conversations)?;
        for (class, n) in &self.counts {
            write!(f, " {class}={n}")?;
        }
        writeln!(f)?;
        for t in &self.tools {
            writeln!(f, "tool {}:", t.tool)?;
            for l in &t.reference {
                writeln!(f, "  - {l}")?;
            }
            for l in &t.observed {
                writeln!(f, "  + {l}")?;
            }
        }
        for d in &self.differences {
            writeln!(f, "{} [{}]: {}", d.id, d.variant, d.class.name())?;
            for l in &d.reference {
                writeln!(f, "  - {l}")?;
            }
            for l in &d.observed {
                writeln!(f, "  + {l}")?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Segment {
    ports: (u16, u16),
    flags: u8,
    seq: u32,
    seq_relative: bool,
    ack: String,
    window: u16,
    options: String,
    payload: u32,
    echo: Echo,
    /// The prober's packets that had left when this one came.
    after: usize,
    /// Whether the prober had been silent for a while.
    settled: bool,
}

/// Which timestamp of the prober a segment echoes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Echo {
    /// It carries no timestamp.
    Absent,
    Zero,
    /// The segments of the prober, counted per pair of ports, that carried the value: more
    /// than one when they left within a tick of its clock.
    Of(Vec<usize>),
    /// A value the prober never sent.
    Unsent,
}

impl Echo {
    /// Whether both can name the same segment.
    fn agrees(&self, other: &Echo) -> bool {
        match (self, other) {
            (Echo::Of(a), Echo::Of(b)) => a.iter().any(|i| b.contains(i)),
            (a, b) => a == b,
        }
    }
}

#[derive(Clone, Debug)]
enum Answer {
    Tcp(Segment),
    Other(String),
}

#[derive(Clone, Debug)]
struct Line {
    at_ms: f64,
    /// The values of the IP header that do not depend on the length.
    fixed: String,
    header: String,
    answer: Answer,
}

impl Line {
    fn text(&self) -> String {
        match &self.answer {
            Answer::Other(s) => format!("{} {s}", self.header),
            Answer::Tcp(t) => {
                let seq = if t.seq_relative {
                    format!("+{}", t.seq)
                } else {
                    t.seq.to_string()
                };
                format!(
                    "{} tcp {}>{} {} seq={seq} ack={} win={} len={} [{}]",
                    self.header,
                    t.ports.0,
                    t.ports.1,
                    TcpFlags(t.flags).letters(),
                    t.ack,
                    t.window,
                    t.payload,
                    t.options
                )
            }
        }
    }
}

fn relative(value: u32, base: Option<u32>) -> (u32, bool) {
    match base {
        Some(b) if value.wrapping_sub(b) < RELATIVE_SPAN => (value.wrapping_sub(b), true),
        _ => (value, false),
    }
}

fn options_of(t: &Tcp, peer_isn: Option<u32>) -> String {
    let mut out = Vec::new();
    let mut blocks = t.parsed.sack_blocks.iter();
    for o in &t.parsed.list {
        out.push(match o.kind {
            0 => "eol".to_owned(),
            1 => "nop".to_owned(),
            2 => format!("mss {}", t.parsed.mss.unwrap_or(0)),
            3 => format!("ws {}", t.parsed.window_scale.unwrap_or(0)),
            4 => "sackOK".to_owned(),
            5 => {
                let list: Vec<String> = blocks
                    .by_ref()
                    .map(|(l, r)| {
                        let (l, r) = (relative(*l, peer_isn).0, relative(*r, peer_isn).0);
                        format!("{l}-{r}")
                    })
                    .collect();
                format!("sack {}", list.join(" "))
            }
            8 => "TS".to_owned(),
            k => format!("opt{k}"),
        });
    }
    out.join(",")
}

/// The answers of a conversation, as lines.
fn answers(c: &Conversation) -> Vec<Line> {
    let neighbours = c.id.starts_with("ndp/");
    let seen: Vec<Seen> = if neighbours {
        analyze::all(c)
    } else {
        analyze::seen(c)
    };
    // The initial sequence numbers of each pair of ports: the prober's and the system's. The
    // prober's last SYN counts from the SYN-ACK that answers it, so that a SYN sent into an
    // open connection does not move the origin.
    let mut syns: HashMap<(u16, u16), u32> = HashMap::new();
    let mut ours: HashMap<(u16, u16), u32> = HashMap::new();
    let mut theirs: HashMap<(u16, u16), u32> = HashMap::new();
    // The prober's timestamp values, in the order sent.
    let mut stamps: HashMap<(u16, u16), Vec<u32>> = HashMap::new();
    let mut sent_at = f64::NEG_INFINITY;
    let mut sent = 0;
    // The port an outgoing connection leaves from is the system's choice each time.
    let outgoing = c.id.starts_with("active");
    let mut lines = Vec::new();
    // The system's flow labels, in the order they first appear: their values are its own
    // choice, when it changes them is not.
    let mut labels: Vec<u32> = Vec::new();
    for s in &seen {
        if s.tx() {
            sent_at = s.ms();
            sent += 1;
            if let Some(t) = s.tcp() {
                let key = (t.sport, if outgoing { 0 } else { t.dport });
                if t.syn() && !t.has_ack() {
                    syns.insert(key, t.seq);
                } else {
                    ours.entry(key).or_insert(t.seq);
                }
                if let Some((value, _)) = t.parsed.timestamp {
                    stamps.entry(key).or_default().push(value);
                }
            }
            continue;
        }
        let ip = &s.ip;
        let fragment = if ip.fragment {
            format!(
                " frag off={}{}",
                ip.offset,
                if ip.more { " more" } else { "" }
            )
        } else {
            String::new()
        };
        let fixed = if ip.src.is_ipv4() {
            format!(
                "ttl={} tos={:#04x}{}{}",
                ip.ttl,
                ip.tos,
                if ip.df { " df" } else { "" },
                if ip.id == 0 { " id=0" } else { " id=n" }
            )
        } else {
            let label = match ip.flow_label {
                0 => "0".to_owned(),
                l => {
                    let at = labels.iter().position(|x| *x == l).unwrap_or_else(|| {
                        labels.push(l);
                        labels.len() - 1
                    });
                    format!("n{}", at + 1)
                }
            };
            format!("hl={} tc={:#04x} fl={label}", ip.ttl, ip.tos)
        };
        let header = format!("{fixed} len={}{fragment}", ip.len);
        let answer = match &ip.body {
            Body::Tcp(t) => {
                let sport = if outgoing { 0 } else { t.sport };
                let key = (t.dport, sport);
                if t.syn() {
                    theirs.insert(key, t.seq);
                    if let Some(isn) = syns.get(&key) {
                        ours.insert(key, *isn);
                    }
                }
                let origin = ours.get(&key).or_else(|| syns.get(&key)).copied();
                let (seq, seq_relative) = relative(t.seq, theirs.get(&key).copied());
                let ack = if t.has_ack() {
                    match relative(t.ack, origin) {
                        (v, true) => format!("+{v}"),
                        (v, false) => v.to_string(),
                    }
                } else {
                    t.ack.to_string()
                };
                let echo = match t.parsed.timestamp {
                    None => Echo::Absent,
                    Some((_, 0)) => Echo::Zero,
                    Some((_, value)) => {
                        let sent = stamps.get(&key).map_or(&[][..], Vec::as_slice);
                        let of: Vec<usize> = (0..sent.len())
                            .filter(|i| sent.get(*i) == Some(&value))
                            .collect();
                        if of.is_empty() {
                            Echo::Unsent
                        } else {
                            Echo::Of(of)
                        }
                    }
                };
                Answer::Tcp(Segment {
                    ports: (sport, t.dport),
                    flags: t.flags,
                    seq,
                    seq_relative,
                    ack,
                    window: t.window,
                    options: options_of(t, origin),
                    payload: t.payload,
                    echo,
                    after: sent,
                    settled: s.ms() - sent_at >= SETTLED_MS,
                })
            }
            Body::Udp {
                sport,
                dport,
                payload,
            } => Answer::Other(format!("udp {sport}>{dport} data={payload}")),
            Body::Icmp {
                kind,
                code,
                rest,
                data,
                quote,
                ..
            } => {
                // Its own address resolution is not an answer.
                if neighbours && matches!(kind, 133 | 135 | 143) && !ip.src.is_ipv4() {
                    continue;
                }
                let quoted = quote.as_deref().map_or(String::new(), |q| {
                    format!(" quoting len={} tos={:#04x}", q.len, q.tos)
                });
                Answer::Other(format!(
                    "icmp type={kind} code={code} rest={:08x} data={data}{quoted}",
                    u32::from_be_bytes(*rest)
                ))
            }
            Body::Tail => Answer::Other("fragment data".into()),
            Body::Other(protocol) => Answer::Other(format!("protocol {protocol}")),
        };
        lines.push(Line {
            at_ms: s.ms(),
            fixed,
            header,
            answer,
        });
    }
    lines
}

/// What the data segments of one direction of a connection amount to, however they are cut.
#[derive(Default)]
struct Stream {
    ranges: Vec<(u32, u32)>,
    /// The header values, flags and option kinds seen on them.
    shapes: BTreeSet<String>,
    last_ack: String,
}

impl Stream {
    fn add(&mut self, fixed: &str, t: &Segment) {
        self.ranges.push((t.seq, t.seq.saturating_add(t.payload)));
        let kinds: Vec<&str> = t
            .options
            .split(',')
            .filter_map(|o| o.split(' ').next())
            .collect();
        self.shapes.insert(format!(
            "{fixed} {} [{}]",
            TcpFlags(t.flags).letters(),
            kinds.join(",")
        ));
        self.last_ack.clone_from(&t.ack);
    }

    fn text(mut self, ports: (u16, u16)) -> String {
        self.ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        let mut resent = false;
        for (a, b) in self.ranges {
            match merged.last_mut() {
                Some(last) if a <= last.1 => {
                    resent |= a < last.1;
                    last.1 = last.1.max(b);
                }
                _ => merged.push((a, b)),
            }
        }
        format!(
            "stream {}>{} {merged:?}{} ack={} as {:?}",
            ports.0,
            ports.1,
            if resent { " resent" } else { "" },
            self.last_ack,
            self.shapes
        )
    }
}

/// What may be ignored, cumulatively.
fn allow(lines: &[Line], class: Class) -> Vec<String> {
    let mut lines: Vec<Line> = lines.to_vec();
    // What is left of lines that are dropped.
    let mut remains: BTreeSet<String> = BTreeSet::new();
    if class >= Class::Push {
        for l in &mut lines {
            if let Answer::Tcp(t) = &mut l.answer {
                t.flags &= !TcpFlags::PSH;
            }
        }
    }
    if class >= Class::AckPacing {
        lines.retain(|l| match &l.answer {
            Answer::Tcp(t) => {
                let marks = t.flags & (TcpFlags::ECE | TcpFlags::CWR);
                let bare = t.payload == 0 && t.flags & !marks == TcpFlags::ACK;
                if bare && marks != 0 {
                    remains.insert(format!(
                        "bare acknowledgments with {}",
                        TcpFlags(marks).letters()
                    ));
                }
                !bare
            }
            Answer::Other(_) => true,
        });
    }
    if class >= Class::Window {
        for l in &mut lines {
            if let Answer::Tcp(t) = &mut l.answer
                && t.flags & TcpFlags::SYN == 0
                && t.flags & TcpFlags::RST == 0
            {
                t.window = 0;
            }
        }
    }
    if class >= Class::Segmentation {
        let mut streams: BTreeMap<(u16, u16), Stream> = BTreeMap::new();
        lines.retain(|l| match &l.answer {
            Answer::Tcp(t) if t.payload > 0 && t.seq_relative => {
                streams.entry(t.ports).or_default().add(&l.fixed, t);
                false
            }
            _ => true,
        });
        remains.extend(streams.into_iter().map(|(ports, s)| s.text(ports)));
    }
    lines.iter().map(Line::text).chain(remains).collect()
}

/// Whether two lists of answers that are equal line by line echo the same timestamps.
///
/// An echo says what had arrived when the segment left, so it is compared where the same
/// packets of the prober preceded it on both sides, and on data and FINs, which leave when
/// the application or a timer says, after a silence.
fn same_echoes(reference: &[Line], observed: &[Line]) -> bool {
    reference
        .iter()
        .zip(observed)
        .all(|(r, o)| match (&r.answer, &o.answer) {
            (Answer::Tcp(r), Answer::Tcp(o)) => {
                let own = |t: &Segment| t.payload > 0 || t.flags & TcpFlags::FIN != 0;
                r.after != o.after
                    || (own(r) && !(r.settled && o.settled))
                    || r.echo.agrees(&o.echo)
            }
            _ => true,
        })
}

/// Whether two lists of equal answers came at the same times: each time after the first
/// answer within a fifth of the reference's, with 200 ms of room.
fn in_time(reference: &[Line], observed: &[Line]) -> bool {
    let start = |v: &[Line]| v.first().map_or(0.0, |l| l.at_ms);
    let (r0, o0) = (start(reference), start(observed));
    reference.iter().zip(observed).all(|(r, o)| {
        let (r, o) = (r.at_ms - r0, o.at_ms - o0);
        (r - o).abs() <= (r * 0.2).max(200.0)
    })
}

fn classify(reference: &Conversation, observed: &Conversation) -> (Class, Vec<Line>, Vec<Line>) {
    let (r, o) = (answers(reference), answers(observed));
    let class = if reference.id.starts_with("rate") {
        let near = r.len().abs_diff(o.len()) <= (r.len() / 10).max(2);
        let kind = |v: &[Line]| v.first().map(|l| l.header.clone());
        match (near, kind(&r) == kind(&o)) {
            (true, true) => Class::Identical,
            (false, true) => Class::Count,
            _ => Class::Different,
        }
    } else if allow(&r, Class::Identical) == allow(&o, Class::Identical) {
        if !same_echoes(&r, &o) {
            Class::Different
        } else if in_time(&r, &o) {
            Class::Identical
        } else {
            Class::Timing
        }
    } else if allow(&r, Class::Push) == allow(&o, Class::Push) && !same_echoes(&r, &o) {
        Class::Different
    } else {
        [
            Class::Push,
            Class::AckPacing,
            Class::Window,
            Class::Segmentation,
        ]
        .into_iter()
        .find(|c| allow(&r, *c) == allow(&o, *c))
        .unwrap_or(Class::Different)
    };
    (class, r, o)
}

fn shown(mine: &[Line], theirs: &[Line]) -> Vec<String> {
    let first = mine
        .iter()
        .zip(theirs)
        .position(|(a, b)| {
            a.text() != b.text() || !same_echoes(std::slice::from_ref(a), std::slice::from_ref(b))
        })
        .unwrap_or_else(|| mine.len().min(theirs.len()));
    let first = if first >= mine.len() { 0 } else { first };
    mine.iter()
        .skip(first)
        .take(SHOWN)
        .map(|l| {
            let echo = match &l.answer {
                Answer::Tcp(t) => match &t.echo {
                    Echo::Of(of) => format!(" echoes #{of:?}"),
                    Echo::Unsent => " echoes a value never sent".into(),
                    Echo::Zero | Echo::Absent => String::new(),
                },
                Answer::Other(_) => String::new(),
            };
            format!("{:>8.0} ms {}{echo}", l.at_ms, l.text())
        })
        .collect()
}

/// The lines of a tool's reading that describe the observed system.
fn reading(tool: &str, lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if tool.starts_with("nmap") {
        let keep = [
            "OS details",
            "Running",
            "Aggressive OS guesses",
            "No exact OS matches",
            "IP ID Sequence Generation",
            "Network Distance",
        ];
        out.extend(
            lines
                .iter()
                .filter(|l| keep.iter().any(|k| l.starts_with(k)) || l.contains("/tcp "))
                .cloned(),
        );
        // The IPv4 fingerprint, test by test, without what differs from run to run.
        let joined: String = lines.iter().filter_map(|l| l.strip_prefix("OS:")).collect();
        for test in [
            "OPS", "WIN", "ECN", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "U1", "IE",
        ] {
            if let Some(body) = test_of(&joined, test)
                && !tool.ends_with('6')
            {
                out.push(format!("{test}({body})"));
            }
        }
        if let Some(seq) = test_of(&joined, "SEQ")
            && !tool.ends_with('6')
        {
            let stable: Vec<&str> = seq
                .split('%')
                .filter(|f| {
                    ["TI=", "CI=", "II=", "TS="]
                        .iter()
                        .any(|k| f.starts_with(k))
                })
                .collect();
            out.push(format!("SEQ({})", stable.join("%")));
        }
    } else if tool == "p0f" {
        let mut answer = false;
        for l in lines {
            if l.starts_with(".-[") {
                answer = l.contains("(syn+ack)") || l.contains("(uptime)");
            } else if answer {
                let l = l.trim_start_matches(['|', ' ']);
                if l.starts_with("raw_sig") || l.starts_with("os ") || l.starts_with("raw_freq") {
                    // The measured frequency wanders; its rounded value is what tells.
                    let l = match l.split_once('=') {
                        Some((k, v)) if k.trim() == "raw_freq" => {
                            let hz: f64 = v
                                .split_whitespace()
                                .next()
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0.0);
                            format!("raw_freq = {:.0} Hz", (hz / 10.0).round() * 10.0)
                        }
                        _ => l.to_owned(),
                    };
                    out.push(l);
                }
            }
        }
    } else {
        out.extend(lines.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

fn test_of<'a>(fingerprint: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("{name}(");
    let at = fingerprint.match_indices(&open).map(|(i, _)| i).find(|i| {
        // `T1(` must not be found inside another name.
        !fingerprint
            .get(..*i)
            .and_then(|p| p.chars().last())
            .is_some_and(|c| c.is_ascii_alphanumeric() && c != ')')
    })?;
    let rest = fingerprint.get(at + open.len()..)?;
    rest.get(..rest.find(')')?)
}

fn describe(o: &Observation) -> String {
    let r = &o.reference;
    format!("{} ({}), {}", r.system, r.kernel, r.observed_at)
}

/// Holds `observed` against `reference`.
#[must_use]
pub fn compare(reference: &Observation, observed: &Observation) -> Report {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut differences = Vec::new();
    let mut total = 0;
    let find = |o: &Observation, c: &Conversation| {
        o.conversations
            .iter()
            .find(|x| x.id == c.id && x.variant == c.variant)
            .cloned()
    };
    for c in &reference.conversations {
        total += 1;
        let (class, r, o) = match find(observed, c) {
            Some(other) => classify(c, &other),
            None => (Class::Missing, answers(c), Vec::new()),
        };
        *counts.entry(class.name().to_owned()).or_default() += 1;
        if class != Class::Identical {
            differences.push(Difference {
                id: c.id.clone(),
                variant: c.variant.clone(),
                class,
                reference: shown(&r, &o),
                observed: shown(&o, &r),
            });
        }
    }
    for c in &observed.conversations {
        if find(reference, c).is_none() {
            total += 1;
            *counts.entry(Class::Missing.name().to_owned()).or_default() += 1;
            differences.push(Difference {
                id: c.id.clone(),
                variant: c.variant.clone(),
                class: Class::Missing,
                reference: Vec::new(),
                observed: shown(&answers(c), &[]),
            });
        }
    }
    differences.sort_by(|a, b| b.class.cmp(&a.class).then_with(|| a.id.cmp(&b.id)));

    let mut tools = Vec::new();
    let mut tools_equal = BTreeMap::new();
    for (tool, lines) in &reference.tools {
        let ours = reading(tool, lines);
        let theirs = observed
            .tools
            .get(tool)
            .map(|l| reading(tool, l))
            .unwrap_or_default();
        let only = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|l| !b.contains(l)).cloned().collect()
        };
        let (reference, observed) = (only(&ours, &theirs), only(&theirs, &ours));
        tools_equal.insert(
            tool.clone(),
            ours.iter()
                .filter(|l| theirs.contains(l))
                .cloned()
                .collect(),
        );
        if !reference.is_empty() || !observed.is_empty() {
            tools.push(ToolDifference {
                tool: tool.clone(),
                reference,
                observed,
            });
        }
    }
    Report {
        reference: describe(reference),
        observed: describe(observed),
        conversations: total,
        counts,
        tools_equal,
        tools,
        differences,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_test_is_found_by_its_whole_name() {
        let f = "SEQ(SP=1%TI=Z)OPS(O1=M5B4)T1(R=Y%DF=Y)U1(P=1)";
        assert_eq!(test_of(f, "T1"), Some("R=Y%DF=Y"));
        assert_eq!(test_of(f, "SEQ"), Some("SP=1%TI=Z"));
        assert_eq!(test_of(f, "IE"), None);
    }
}
