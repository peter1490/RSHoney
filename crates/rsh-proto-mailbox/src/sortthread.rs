//! SORT and THREAD (RFC 5256): base subjects, sent dates and the two threading algorithms.
//!
//! Strings are compared after upper-casing, an approximation of the `i;unicode-casemap`
//! collation (no compatibility decomposition). Headers are attacker data: every traversal is
//! iterative and the work per message is bounded.

use std::collections::HashMap;

use crate::mime::{self, Address, MimeLimits};

/// Longest subject considered, in characters.
const MAX_SUBJECT: usize = 1000;
/// References kept per message (the closest ancestors).
const MAX_REFERENCES: usize = 50;
/// Longest message id, in bytes.
const MAX_ID: usize = 998;
/// Longest chain of ancestors followed; a link needing more is not made.
const MAX_ANCESTORS: usize = 256;

/// A sort key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SortKey {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
    /// RFC 5957: the display name, else the address.
    DisplayFrom,
    DisplayTo,
    /// Of a fuzzy search; every message matches alike here.
    Relevancy,
}

/// One sort criterion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Criterion {
    pub reverse: bool,
    pub key: SortKey,
}

/// What sorting and threading need of one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The number to report: sequence number or UID.
    pub number: u32,
    /// Position in the mailbox, the last criterion of every order.
    pub seq: u32,
    /// INTERNALDATE, seconds since the epoch.
    pub arrival: i64,
    /// Date: in UTC, or the arrival time without one.
    pub sent: i64,
    pub size: u64,
    pub cc: String,
    pub from: String,
    pub to: String,
    /// DISPLAYFROM and DISPLAYTO of RFC 5957, upper-cased.
    pub display_from: String,
    pub display_to: String,
    /// Base subject, upper-cased.
    pub subject: String,
    /// The subject marks a reply or forward.
    pub reply: bool,
    pub message_id: Option<String>,
    pub references: Vec<String>,
}

impl Entry {
    /// Reads the header fields of a message.
    pub(crate) fn read(
        number: u32,
        seq: u32,
        arrival: i64,
        size: u64,
        header: &[u8],
        limits: MimeLimits,
        missing_mailbox: &str,
    ) -> Self {
        let part = mime::parse(header, limits);
        let field = |name: &str| part.field(header, name);
        let mailbox = |name: &str| {
            field(name)
                .and_then(|v| {
                    mime::parse_addresses(v).into_iter().find_map(|a| match a {
                        Address::Mailbox { local, .. } => {
                            Some(local.unwrap_or_else(|| missing_mailbox.as_bytes().to_vec()))
                        }
                        Address::GroupStart(n) => Some(n),
                        Address::GroupEnd => None,
                    })
                })
                .map(|m| String::from_utf8_lossy(&m).to_uppercase())
                .unwrap_or_default()
        };
        let display = |name: &str| {
            field(name)
                .and_then(|v| {
                    mime::parse_addresses(v).into_iter().find_map(|a| match a {
                        Address::Mailbox { name: Some(n), .. } if !n.is_empty() => {
                            Some(mime::decode_words(&n))
                        }
                        Address::Mailbox { local, domain, .. } => {
                            let mut full =
                                local.unwrap_or_else(|| missing_mailbox.as_bytes().to_vec());
                            if let Some(d) = domain {
                                full.push(b'@');
                                full.extend(d);
                            }
                            Some(full)
                        }
                        Address::GroupStart(n) => Some(mime::decode_words(&n)),
                        Address::GroupEnd => None,
                    })
                })
                .map(|m| String::from_utf8_lossy(&m).to_uppercase())
                .unwrap_or_default()
        };
        let subject = field("Subject")
            .map(|v| String::from_utf8_lossy(&mime::decode_words(&mime::unfold(v))).into_owned())
            .unwrap_or_default();
        let (base, reply) = base_subject(&subject);
        let mut references = field("References").map(message_ids).unwrap_or_default();
        if references.is_empty() {
            references = field("In-Reply-To").map(message_ids).unwrap_or_default();
            references.truncate(1);
        }
        let extra = references.len().saturating_sub(MAX_REFERENCES);
        references.drain(..extra);
        Self {
            number,
            seq,
            arrival,
            sent: field("Date")
                .and_then(mime::header_date_unix)
                .unwrap_or(arrival),
            size,
            cc: mailbox("Cc"),
            from: mailbox("From"),
            to: mailbox("To"),
            display_from: display("From"),
            display_to: display("To"),
            subject: base.to_uppercase(),
            reply,
            message_id: field("Message-ID").and_then(|v| message_ids(v).into_iter().next()),
            references,
        }
    }
}

/// The message ids of a header value, with quoting removed.
fn message_ids(v: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut id: Option<Vec<u8>> = None;
    let mut quoted = false;
    let mut escaped = false;
    for &b in v {
        let Some(current) = id.as_mut() else {
            if b == b'<' {
                id = Some(Vec::new());
            }
            continue;
        };
        if escaped {
            escaped = false;
        } else if b == b'\\' && quoted {
            escaped = true;
            continue;
        } else if b == b'"' {
            quoted = !quoted;
            continue;
        } else if b == b'>' && !quoted {
            if current.contains(&b'@') {
                out.push(String::from_utf8_lossy(current).into_owned());
            }
            id = None;
            continue;
        } else if b == b'<' && !quoted {
            current.clear();
            continue;
        } else if b.is_ascii_whitespace() && !quoted {
            continue;
        }
        if current.len() < MAX_ID {
            current.push(b);
        }
    }
    out
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}

/// `subj-blob`: `[…]` and the blanks after it.
fn blob(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('[')?;
    let end = inner.find(['[', ']'])?;
    Some(inner.get(end..)?.strip_prefix(']')?.trim_start_matches(' '))
}

/// `subj-refwd`: `re`, `fw` or `fwd`, maybe a blob, and a colon.
fn refwd(s: &str) -> Option<&str> {
    let rest = strip_prefix_ci(s, "re")
        .or_else(|| strip_prefix_ci(s, "fwd"))
        .or_else(|| strip_prefix_ci(s, "fw"))?
        .trim_start_matches(' ');
    blob(rest).unwrap_or(rest).strip_prefix(':')
}

/// The base subject (§2.1) of a decoded subject, and whether something marking a reply or
/// forward was removed.
pub(crate) fn base_subject(subject: &str) -> (String, bool) {
    let collapsed = subject
        .split([' ', '\t', '\r', '\n'])
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let cut: String = collapsed.chars().take(MAX_SUBJECT).collect();
    let mut s: &str = &cut;
    let mut reply = false;
    loop {
        // (2) trailers.
        loop {
            s = s.trim_end_matches(' ');
            let Some(at) = s.len().checked_sub(5) else {
                break;
            };
            match s.get(at..) {
                Some(t) if t.eq_ignore_ascii_case("(fwd)") => {
                    s = s.get(..at).unwrap_or_default();
                    reply = true;
                }
                _ => break,
            }
        }
        // (3) to (5): leaders, and blobs which leave something behind.
        loop {
            s = s.trim_start_matches(' ');
            let mut after_blobs = s;
            while let Some(rest) = blob(after_blobs) {
                after_blobs = rest;
            }
            if let Some(rest) = refwd(after_blobs) {
                s = rest;
                reply = true;
                continue;
            }
            // Every leading blob but one which is all that is left.
            let mut t = s;
            while let Some(rest) = blob(t) {
                if rest.is_empty() {
                    break;
                }
                t = rest;
            }
            if t.len() == s.len() {
                break;
            }
            s = t;
        }
        // (6) `[fwd: …]`.
        match strip_prefix_ci(s, "[fwd:").and_then(|r| r.strip_suffix(']')) {
            Some(inner) => {
                s = inner;
                reply = true;
            }
            None => break,
        }
    }
    (s.to_owned(), reply)
}

/// The numbers of SORT: the entries in the order the criteria give.
pub(crate) fn sort(entries: &mut [Entry], criteria: &[Criterion]) -> Vec<u32> {
    entries.sort_by(|a, b| {
        for c in criteria {
            let order = match c.key {
                SortKey::Arrival => a.arrival.cmp(&b.arrival),
                SortKey::Cc => a.cc.cmp(&b.cc),
                SortKey::Date => a.sent.cmp(&b.sent),
                SortKey::From => a.from.cmp(&b.from),
                SortKey::Size => a.size.cmp(&b.size),
                SortKey::Subject => a.subject.cmp(&b.subject),
                SortKey::To => a.to.cmp(&b.to),
                SortKey::DisplayFrom => a.display_from.cmp(&b.display_from),
                SortKey::DisplayTo => a.display_to.cmp(&b.display_to),
                SortKey::Relevancy => std::cmp::Ordering::Equal,
            };
            let order = if c.reverse { order.reverse() } else { order };
            if order.is_ne() {
                return order;
            }
        }
        a.seq.cmp(&b.seq)
    });
    entries.iter().map(|e| e.number).collect()
}

/// A message, or a placeholder for one which is not there, and its replies.
#[derive(Default)]
struct Node {
    /// Index into the entries.
    message: Option<usize>,
    parent: Option<usize>,
    children: Vec<usize>,
}

/// The thread data of ORDEREDSUBJECT.
pub(crate) fn ordered_subject(entries: &[Entry]) -> String {
    let mut order: Vec<&Entry> = entries.iter().collect();
    order.sort_by(|a, b| (&a.subject, a.sent, a.seq).cmp(&(&b.subject, b.sent, b.seq)));
    let mut threads: Vec<&[&Entry]> = order.chunk_by(|a, b| a.subject == b.subject).collect();
    threads.sort_by_key(|t| t.first().map(|e| (e.sent, e.seq)));
    let mut out = String::new();
    for thread in threads {
        let Some((first, rest)) = thread.split_first() else {
            continue;
        };
        out.push('(');
        out.push_str(&first.number.to_string());
        match rest {
            [] => {}
            [only] => out.push_str(&format!(" {}", only.number)),
            many => {
                out.push(' ');
                for e in many {
                    out.push_str(&format!("({})", e.number));
                }
            }
        }
        out.push(')');
    }
    out
}

/// Whether `node` is `ancestor` or descends from it; also true when that cannot be told
/// within [`MAX_ANCESTORS`].
fn descends(nodes: &[Node], node: usize, ancestor: usize) -> bool {
    let mut at = Some(node);
    for _ in 0..MAX_ANCESTORS {
        match at {
            None => return false,
            Some(n) if n == ancestor => return true,
            Some(n) => at = nodes.get(n).and_then(|x| x.parent),
        }
    }
    at.is_some()
}

fn link(nodes: &mut [Node], parent: usize, child: usize) {
    if !descends(nodes, parent, child)
        && let Some(c) = nodes.get_mut(child)
    {
        c.parent = Some(parent);
    }
}

/// Step 1: the parent links the references give.
fn link_references(entries: &[Entry]) -> Vec<Node> {
    let mut nodes: Vec<Node> = Vec::new();
    let mut by_id: HashMap<&str, usize> = HashMap::new();
    let mut by_seq: Vec<usize> = (0..entries.len()).collect();
    by_seq.sort_by_key(|&i| entries.get(i).map(|e| e.seq));
    let new_node = |nodes: &mut Vec<Node>| {
        nodes.push(Node::default());
        nodes.len() - 1
    };
    for i in by_seq {
        let Some(e) = entries.get(i) else { continue };
        let node = match e.message_id.as_deref() {
            // The first message with an id takes it; later ones get one of their own.
            Some(id) => match by_id.get(id) {
                Some(&n) if nodes.get(n).is_some_and(|x| x.message.is_none()) => n,
                Some(_) => new_node(&mut nodes),
                None => {
                    let n = new_node(&mut nodes);
                    by_id.insert(id, n);
                    n
                }
            },
            None => new_node(&mut nodes),
        };
        if let Some(x) = nodes.get_mut(node) {
            x.message = Some(i);
        }
        let mut previous: Option<usize> = None;
        for reference in &e.references {
            let r = *by_id
                .entry(reference.as_str())
                .or_insert_with(|| new_node(&mut nodes));
            // 1.A: an existing link is not changed.
            if let Some(p) = previous
                && nodes.get(r).is_some_and(|x| x.parent.is_none())
            {
                link(&mut nodes, p, r);
            }
            previous = Some(r);
        }
        // 1.B: the last reference is the parent of this message.
        if let Some(x) = nodes.get_mut(node) {
            x.parent = None;
        }
        if let Some(p) = previous {
            link(&mut nodes, p, node);
        }
    }
    nodes
}

/// Every node under `top`, parents before children.
fn breadth_first(nodes: &[Node], top: &[usize]) -> Vec<usize> {
    let mut order = top.to_vec();
    let mut next = 0;
    while let Some(&n) = order.get(next) {
        next += 1;
        if let Some(x) = nodes.get(n) {
            order.extend_from_slice(&x.children);
        }
    }
    order
}

/// Sent date and position used to order a node among its siblings: its message, or else
/// (a placeholder) its first child's.
fn sort_key(nodes: &[Node], entries: &[Entry], n: usize) -> (i64, u32) {
    let own = |n: usize| {
        nodes
            .get(n)
            .and_then(|x| x.message)
            .and_then(|m| entries.get(m))
    };
    own(n)
        .or_else(|| own(*nodes.get(n)?.children.first()?))
        .map_or((0, 0), |e| (e.sent, e.seq))
}

fn sort_children(nodes: &mut [Node], entries: &[Entry], n: usize) {
    let Some(x) = nodes.get_mut(n) else { return };
    let mut children = std::mem::take(&mut x.children);
    children.sort_by_cached_key(|&c| sort_key(nodes, entries, c));
    if let Some(x) = nodes.get_mut(n) {
        x.children = children;
    }
}

/// Step 3: drops placeholders, moving their children up (but not to the top unless alone).
fn prune(nodes: &mut [Node], top: &[usize]) -> Vec<usize> {
    for &n in breadth_first(nodes, top).iter().rev() {
        let children = nodes
            .get_mut(n)
            .map(|x| std::mem::take(&mut x.children))
            .unwrap_or_default();
        let mut kept = Vec::with_capacity(children.len());
        for c in children {
            match nodes.get_mut(c) {
                Some(x) if x.message.is_none() => kept.append(&mut x.children),
                Some(_) => kept.push(c),
                None => {}
            }
        }
        if let Some(x) = nodes.get_mut(n) {
            x.children = kept;
        }
    }
    let mut out = Vec::new();
    for &n in top {
        let Some(x) = nodes.get(n) else { continue };
        match (x.message, x.children.as_slice()) {
            (None, []) => {}
            (None, [only]) => out.push(*only),
            _ => out.push(n),
        }
    }
    out
}

/// Step 5: threads with the same base subject become one.
fn merge_subjects(nodes: &mut Vec<Node>, entries: &[Entry], top: Vec<usize>) -> Vec<usize> {
    let message = |nodes: &[Node], n: usize| {
        let x = nodes.get(n)?;
        let m = x.message.or_else(|| {
            x.children
                .first()
                .and_then(|&c| nodes.get(c))
                .and_then(|c| c.message)
        })?;
        entries.get(m)
    };
    let dummy = |nodes: &[Node], n: usize| nodes.get(n).is_some_and(|x| x.message.is_none());
    // The subject table: for each subject, the position in `top` of its thread.
    let mut table: HashMap<&str, usize> = HashMap::new();
    for (i, &n) in top.iter().enumerate() {
        let Some(e) = message(nodes, n).filter(|e| !e.subject.is_empty()) else {
            continue;
        };
        let slot = table.entry(e.subject.as_str()).or_insert(i);
        let Some(&held) = top.get(*slot) else {
            continue;
        };
        if !dummy(nodes, held)
            && (dummy(nodes, n) || message(nodes, held).is_some_and(|h| h.reply) && !e.reply)
        {
            *slot = i;
        }
    }
    let mut top: Vec<Option<usize>> = top.into_iter().map(Some).collect();
    for i in 0..top.len() {
        let Some(Some(current)) = top.get(i).copied() else {
            continue;
        };
        let Some(e) = message(nodes, current).filter(|e| !e.subject.is_empty()) else {
            continue;
        };
        let Some(&slot) = table.get(e.subject.as_str()) else {
            continue;
        };
        if slot == i {
            continue;
        }
        let Some(Some(held)) = top.get(slot).copied() else {
            continue;
        };
        let current_reply = e.reply;
        let held_reply = message(nodes, held).is_some_and(|h| h.reply);
        match (dummy(nodes, held), dummy(nodes, current)) {
            (true, true) => {
                let mut moved = nodes
                    .get_mut(current)
                    .map(|x| std::mem::take(&mut x.children))
                    .unwrap_or_default();
                if let Some(x) = nodes.get_mut(held) {
                    x.children.append(&mut moved);
                }
            }
            (true, false) => {
                if let Some(x) = nodes.get_mut(held) {
                    x.children.push(current);
                }
            }
            (false, false) if current_reply && !held_reply => {
                if let Some(x) = nodes.get_mut(held) {
                    x.children.push(current);
                }
            }
            _ => {
                nodes.push(Node {
                    message: None,
                    parent: None,
                    children: vec![held, current],
                });
                if let Some(s) = top.get_mut(slot) {
                    *s = Some(nodes.len() - 1);
                }
            }
        }
        if let Some(s) = top.get_mut(i) {
            *s = None;
        }
    }
    top.into_iter().flatten().collect()
}

/// The thread data of REFERENCES.
pub(crate) fn references(entries: &[Entry]) -> String {
    let mut nodes = link_references(entries);
    for i in 0..nodes.len() {
        if let Some(p) = nodes.get(i).and_then(|x| x.parent)
            && let Some(x) = nodes.get_mut(p)
        {
            x.children.push(i);
        }
    }
    let roots: Vec<usize> = (0..nodes.len())
        .filter(|&i| nodes.get(i).is_some_and(|x| x.parent.is_none()))
        .collect();
    let mut top = prune(&mut nodes, &roots);
    // Step 4: by sent date; a placeholder's children first, so that its date is known.
    for &n in &top {
        sort_children(&mut nodes, entries, n);
    }
    top.sort_by_cached_key(|&n| sort_key(&nodes, entries, n));
    let mut top = merge_subjects(&mut nodes, entries, top);
    // Step 6: every set of siblings, the deepest first.
    for &n in breadth_first(&nodes, &top).iter().rev() {
        sort_children(&mut nodes, entries, n);
    }
    top.sort_by_cached_key(|&n| sort_key(&nodes, entries, n));
    write_threads(&nodes, entries, &top)
}

/// THREAD REFS: the threads of REFERENCES, in the order of their latest message.
pub(crate) fn refs(entries: &[Entry]) -> String {
    let threads = references(entries);
    let sent: std::collections::HashMap<u32, i64> =
        entries.iter().map(|e| (e.number, e.sent)).collect();
    // The lists of the top level, each with the latest date among its messages.
    let mut groups: Vec<(i64, &str)> = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, b) in threads.bytes().enumerate() {
        match b {
            b'(' => {
                if depth == 0 {
                    start = i;
                }
                depth = depth.saturating_add(1);
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let group = threads.get(start..=i).unwrap_or_default();
                    let latest = group
                        .split(|c: char| !c.is_ascii_digit())
                        .filter_map(|n| n.parse::<u32>().ok())
                        .filter_map(|n| sent.get(&n).copied())
                        .max()
                        .unwrap_or(i64::MIN);
                    groups.push((latest, group));
                }
            }
            _ => {}
        }
    }
    groups.sort_by_key(|g| g.0);
    groups.iter().map(|g| g.1).collect()
}

/// `thread-data` without the keyword: one parenthesised list per thread.
fn write_threads(nodes: &[Node], entries: &[Entry], top: &[usize]) -> String {
    enum Step {
        Open,
        Close,
        Space,
        Node(usize),
    }
    let mut out = String::new();
    let mut stack: Vec<Step> = Vec::new();
    for &n in top.iter().rev() {
        stack.extend([Step::Close, Step::Node(n), Step::Open]);
    }
    while let Some(step) = stack.pop() {
        match step {
            Step::Open => out.push('('),
            Step::Close => out.push(')'),
            Step::Space => out.push(' '),
            Step::Node(n) => {
                let Some(x) = nodes.get(n) else { continue };
                let number = x.message.and_then(|m| entries.get(m)).map(|e| e.number);
                if let Some(number) = number {
                    out.push_str(&number.to_string());
                }
                match x.children.as_slice() {
                    [only] if number.is_some() => {
                        stack.extend([Step::Node(*only), Step::Space]);
                    }
                    [] => {}
                    many => {
                        for &c in many.iter().rev() {
                            stack.extend([Step::Close, Step::Node(c), Step::Open]);
                        }
                        if number.is_some() {
                            stack.push(Step::Space);
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const LIMITS: MimeLimits = MimeLimits {
        keep_close_break: false,
        global_is_basic: false,
        header_ends_at_blank_line: false,
        depth: 4,
        parts: 16,
    };

    fn entry(seq: u32, header: &str) -> Entry {
        Entry::read(seq, seq, i64::from(seq), 0, header.as_bytes(), LIMITS, "")
    }

    /// A message with an id, a date `day` days into March 2000, references and a subject.
    fn message(seq: u32, id: &str, day: u32, references: &[&str], subject: &str) -> Entry {
        let mut h = format!(
            "Date: {day} Mar 2000 10:00:00 +0000\r\nSubject: {subject}\r\nMessage-ID: <{id}@x>\r\n"
        );
        if !references.is_empty() {
            h.push_str("References:");
            for r in references {
                h.push_str(&format!(" <{r}@x>"));
            }
            h.push_str("\r\n");
        }
        entry(seq, &h)
    }

    #[test]
    fn base_subjects_follow_section_2_1() {
        for (subject, base, reply) in [
            ("Hello", "Hello", false),
            ("  Re:  Hello \t there ", "Hello there", true),
            ("RE: re: Fwd: Hello", "Hello", true),
            ("fw: Hello (fwd) (FWD)  ", "Hello", true),
            ("[list] Re[2]: [tag] Hello", "Hello", true),
            ("Re [blob]: Hello", "Hello", true),
            ("[Fwd: Re: Hello]", "Hello", true),
            ("[fwd: [fwd: Hello]]", "Hello", true),
            // A blob alone is the subject.
            ("[list]", "[list]", false),
            ("[a] [b]", "[b]", false),
            ("Re:", "", true),
            ("Regarding: this", "Regarding: this", false),
            ("Reply: no", "Reply: no", false),
            ("", "", false),
        ] {
            assert_eq!(
                base_subject(subject),
                (base.to_owned(), reply),
                "{subject:?}"
            );
        }
    }

    #[test]
    fn message_ids_lose_their_quoting() {
        // §3, the REFERENCES algorithm: these two are the same id.
        assert_eq!(
            message_ids(br#"<"01KF8JCEOCBS0045PS"@xxx.yyy.com>"#),
            message_ids(b"<01KF8JCEOCBS0045PS@xxx.yyy.com>")
        );
        assert_eq!(
            message_ids(b"junk <a@b>\r\n <c@d> <no-at> <e@f"),
            ["a@b", "c@d"]
        );
    }

    #[test]
    fn sent_dates_are_utc() {
        // §2.2.
        let e = entry(1, "Date: 31 Dec 2000 16:01:33 -0800\r\n");
        let same = entry(2, "Date: Mon, 1 Jan 2001 00:01:33 +0000\r\n");
        assert_eq!(e.sent, same.sent);
        assert_eq!(e.sent, 978_307_293);
        // Without a usable date the arrival time stands in.
        assert_eq!(entry(7, "Date: yesterday\r\n").sent, 7);
        // Without a usable time: midnight; without a usable zone: UTC.
        assert_eq!(
            entry(1, "Date: 1 Jan 2001 25:99 +0000\r\n").sent,
            978_307_200
        );
        assert_eq!(
            entry(1, "Date: 1 Jan 2001 00:01:33 nowhere\r\n").sent,
            978_307_293
        );
    }

    fn criterion(reverse: bool, key: SortKey) -> Criterion {
        Criterion { reverse, key }
    }

    #[test]
    fn sorting_ties_end_in_mailbox_order() {
        let mut e = vec![
            message(1, "a", 3, &[], "beta"),
            message(2, "b", 1, &[], "Re: alpha"),
            message(3, "c", 2, &[], "ALPHA"),
            message(4, "d", 2, &[], ""),
        ];
        let subject = criterion(false, SortKey::Subject);
        assert_eq!(sort(&mut e, &[subject]), [4, 2, 3, 1]);
        // REVERSE turns one criterion round, not the mailbox order behind it.
        let reversed = criterion(true, SortKey::Subject);
        assert_eq!(sort(&mut e, &[reversed]), [1, 2, 3, 4]);
        let date = criterion(true, SortKey::Date);
        assert_eq!(sort(&mut e, &[subject, date]), [4, 3, 2, 1]);
    }

    #[test]
    fn ordered_subject_has_one_level_of_replies() {
        let e = vec![
            message(1, "a", 1, &[], "one"),
            message(2, "b", 2, &[], "two"),
            message(3, "c", 3, &[], "Re: one"),
            message(4, "d", 4, &[], "three"),
            message(5, "e", 5, &[], "Re: two"),
            message(6, "f", 6, &[], "Fwd: two"),
        ];
        // The shapes of the §3 example: (a b), (a (b)(c)) and (a).
        assert_eq!(ordered_subject(&e), "(1 3)(2 (5)(6))(4)");
        assert_eq!(ordered_subject(&[]), "");
    }

    #[test]
    fn references_builds_the_tree_of_section_4() {
        // §4 BASE.7.2: "(3 6 (4 23)(44 7 96))" beside a lone 2.
        let e = vec![
            message(2, "m2", 1, &[], "lone"),
            message(3, "m3", 2, &[], "top"),
            message(4, "m4", 4, &["m3", "m6"], "Re: top"),
            message(6, "m6", 3, &["m3"], "Re: top"),
            message(7, "m7", 7, &["m3", "m6", "m44"], "Re: top"),
            message(23, "m23", 8, &["m3", "m6", "m4"], "Re: top"),
            message(44, "m44", 5, &["m3", "m6"], "Re: top"),
            message(96, "m96", 9, &["m3", "m6", "m44", "m7"], "Re: top"),
        ];
        assert_eq!(references(&e), "(2)(3 6 (4 23)(44 7 96))");
    }

    #[test]
    fn a_missing_parent_groups_its_replies() {
        // §4: "((3)(5))", siblings of a parent which is not there.
        let e = vec![
            message(3, "m3", 1, &["gone"], "x"),
            message(5, "m5", 2, &["gone"], "y"),
        ];
        assert_eq!(references(&e), "((3)(5))");
        // A single child takes the placeholder's place.
        assert_eq!(references(&e[..1]), "(3)");
    }

    #[test]
    fn subjects_join_threads_without_references() {
        // Step 5: a reply goes under the original; two originals become siblings.
        let e = vec![
            message(1, "a", 1, &[], "plan"),
            message(2, "b", 2, &[], "Re: plan"),
            message(3, "c", 3, &[], "other"),
            message(4, "d", 4, &[], "other"),
        ];
        assert_eq!(references(&e), "(1 2)((3)(4))");
    }

    #[test]
    fn loops_and_duplicate_ids_do_no_harm() {
        let e = vec![
            message(1, "a", 1, &["b"], "s1"),
            message(2, "b", 2, &["a"], "s2"),
            message(3, "c", 3, &["c"], "s3"),
            message(4, "c", 4, &[], "s4"),
        ];
        let out = references(&e);
        for n in 1..=4 {
            assert!(out.contains(&n.to_string()), "{out}");
        }
    }

    #[test]
    fn a_very_long_chain_is_walked_without_recursion() {
        let ids: Vec<String> = (0..20_000).map(|i| format!("m{i}")).collect();
        let entries: Vec<Entry> = (1..20_000u32)
            .map(|i| Entry {
                number: i,
                seq: i,
                sent: i64::from(i),
                message_id: Some(ids[i as usize].clone()),
                references: vec![ids[i as usize - 1].clone()],
                ..Entry::default()
            })
            .collect();
        let out = references(&entries);
        assert!(out.starts_with("(1 2 3 "));
        assert_eq!(
            out.split(['(', ')', ' ']).filter(|w| !w.is_empty()).count(),
            19_999
        );
    }

    /// Every number once, and balanced parentheses.
    fn complete(out: &str, n: usize) {
        let mut depth = 0i64;
        let mut seen: Vec<u32> = Vec::new();
        for c in out.chars() {
            depth += i64::from(c == '(') - i64::from(c == ')');
            assert!(depth >= 0, "{out}");
        }
        assert_eq!(depth, 0, "{out}");
        seen.extend(
            out.split(['(', ')', ' '])
                .filter_map(|w| w.parse::<u32>().ok()),
        );
        seen.sort_unstable();
        assert_eq!(seen, (1..=n as u32).collect::<Vec<_>>(), "{out}");
    }

    proptest! {
        #[test]
        fn any_references_give_every_message_once(
            messages in proptest::collection::vec(
                (0u8..6, proptest::collection::vec(0u8..8, 0..5), "(Re: )?(a|b|)", 1u32..5),
                0..24,
            )
        ) {
            let entries: Vec<Entry> = messages
                .iter()
                .enumerate()
                .map(|(i, (id, refs, subject, day))| {
                    let refs: Vec<String> = refs.iter().map(|r| format!("m{r}")).collect();
                    let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
                    message(i as u32 + 1, &format!("m{id}"), *day, &refs, subject)
                })
                .collect();
            complete(&references(&entries), entries.len());
            complete(&ordered_subject(&entries), entries.len());
        }

        #[test]
        fn any_header_is_read(header in proptest::collection::vec(any::<u8>(), 0..2000)) {
            let e = Entry::read(1, 1, 0, 0, &header, LIMITS, "");
            prop_assert!(e.references.len() <= MAX_REFERENCES);
            let _ = references(std::slice::from_ref(&e));
        }

        #[test]
        fn any_subject_has_a_base(subject in "(Re:|Fwd:|\\[|\\]|\\(fwd\\)| |a|é){0,40}") {
            let (base, _) = base_subject(&subject);
            prop_assert!(base.len() <= subject.len());
        }
    }
}
