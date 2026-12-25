//! The ways a text can write an address of a network, and taking them out of it.
//!
//! Read and replaced by [`ERASED`]:
//! - IPv4 as four decimal numbers, also zero-padded (read both as decimal and as the octal a
//!   program that honours leading zeros would reach), and IPv6 in any form the standard parser
//!   reads (compressed, upper case, IPv4-mapped), with a port behind either;
//! - several addresses joined by colons in one run (`ip:port:ip:port`, `ip:ip`), all of them;
//! - IPv4 as `inet_aton` reads it: hexadecimal or octal numbers (`0xcb.0.0161.5`), two or
//!   three parts (`203.0.28933`), one number (`3405803781`, `0xcb007105`, octal). A single
//!   number or a short form counts only for a network of 24 bits or longer, and a short form
//!   of plain decimal numbers only when its last number is above 255 (`203.0.113` is a
//!   prefix, not an address);
//! - an IPv4 address inside an IPv6 one: the transition forms (IPv4-compatible and
//!   -translated, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo, ISATAP), whose
//!   whole address goes, and a dotted tail under any other prefix (`2001:db8::203.0.113.5`),
//!   which goes alone;
//! - percent-encoded once or twice, behind a label that reads as hexadecimal
//!   (`source:2001:db8::5`), "defanged" (`203[.]0[.]113[.]5`) and with the dots escaped as in
//!   a regular expression (`203\.0\.113\.5`).
//!
//! Not read: an IPv4 address written as hexadecimal groups under an ordinary IPv6 prefix
//! (`2001:db8::cb00:7105`), reverse-DNS names (`5.113.0.203.in-addr.arpa`) and host names made
//! of the numbers (`203-0-113-5.example.net`), bare hexadecimal (`cb007105`), numbers
//! separated by spaces or commas, a number glued to other characters (`ip_3405803781`), an
//! address inside a longer chain of dotted numbers (`203.0.113.5.80`, the port as `tcpdump`
//! writes it, or `203.0.113.5.1.2`), full-width or other Unicode digits, base64 or other
//! encodings of a text that holds an address, and an address written as a number in a JSON
//! document.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde_json::Value;

/// What replaces an erased address inside text.
pub const ERASED: &str = "[erased]";

/// Most readings of a text while each one uncovers another address.
const REWRITE_ROUNDS: usize = 8;
/// Percent-decoding rounds tried on a text.
const DECODE_ROUNDS: usize = 2;
/// Deepest JSON level a rewrite visits.
pub(super) const MAX_JSON_DEPTH: usize = 64;
/// Longest address notation looked for inside a longer run of address characters.
const MAX_NOTATION_BYTES: usize = 64;
/// Most places where a piece of a run may end that are read from one place where it begins.
const MAX_ADDRESS_PIECES: usize = 12;
/// Longest word read as a number of an address.
const MAX_ATON_BYTES: usize = 64;
/// Longest single number of an `inet_aton` form (zero padding included).
const MAX_ATON_PART_BYTES: usize = 32;
/// Shortest network for which one number, or a short form, is taken for an address: numbers
/// and version strings are common in text, and a wide network would take many of them.
const MIN_PREFIX_OF_NUMBERS: u8 = 24;

/// The address as the network sees it: IPv4-mapped IPv6 addresses as IPv4.
pub(super) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A network of IPv4-mapped IPv6 addresses as the IPv4 network it names.
pub(super) fn canonical_network(net: IpNet) -> IpNet {
    match (net, canonical(net.addr())) {
        (IpNet::V6(v6), IpAddr::V4(a)) if v6.prefix_len() >= 96 => {
            IpNet::new(IpAddr::V4(a), v6.prefix_len().saturating_sub(96)).map_or(net, |n| n.trunc())
        }
        _ => net.trunc(),
    }
}

/// Whether `ip` lies inside `net`.
pub fn in_network(net: &IpNet, ip: IpAddr) -> bool {
    net.contains(&canonical(ip))
}

/// The IPv4 addresses an IPv6 address carries by a transition mechanism (mapped addresses
/// aside, which are IPv4 addresses).
fn embedded_v4(a: Ipv6Addr) -> [Option<Ipv4Addr>; 2] {
    let s = a.segments();
    let v4 = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    let last = v4(s[6], s[7]);
    match s {
        // IPv4-compatible `::a.b.c.d` (not `::`, not `::1`).
        [0, 0, 0, 0, 0, 0, high, _] if high >> 8 != 0 => [Some(last), None],
        // IPv4-translated `::ffff:0:a.b.c.d`.
        [0, 0, 0, 0, 0xffff, 0, _, _] => [Some(last), None],
        // NAT64.
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 1, _, _, _, _, _] => [Some(last), None],
        // 6to4.
        [0x2002, high, low, ..] => [Some(v4(high, low)), None],
        // Teredo: the server, and the client's address inverted.
        [0x2001, 0, high, low, _, _, x, y] => [Some(v4(high, low)), Some(v4(!x, !y))],
        // ISATAP interface identifier.
        [_, _, _, _, 0 | 0x0200, 0x5efe, _, _] => [Some(last), None],
        _ => [None, None],
    }
}

/// Whether `ip` is an IPv6 address that carries an IPv4 address of `net`.
fn carries(net: &IpNet, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => embedded_v4(v6)
            .into_iter()
            .flatten()
            .any(|v4| net.contains(&IpAddr::V4(v4))),
        IpAddr::V4(_) => false,
    }
}

/// Whether `ip` is an address of `net`, directly or carried.
fn names(net: &IpNet, ip: IpAddr) -> bool {
    in_network(net, ip) || carries(net, ip)
}

/// An IPv4 address whose numbers may carry leading zeros, read as decimal (`010` is ten).
fn parse_padded_v4(s: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut octets {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 12 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let digits = p.trim_start_matches('0');
        *o = if digits.is_empty() {
            0
        } else {
            digits.parse().ok()?
        };
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

fn parse_address(s: &str) -> Option<IpAddr> {
    s.parse()
        .ok()
        .or_else(|| parse_padded_v4(s).map(IpAddr::V4))
}

/// One number as `inet_aton` reads it (decimal, `0x` hexadecimal, leading-zero octal), and
/// whether it was written with such a prefix.
fn aton_part(p: &str) -> Option<(u32, bool)> {
    if p.is_empty() || p.len() > MAX_ATON_PART_BYTES {
        return None;
    }
    let number = |digits: &str, radix: u32| {
        if !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        let digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            Some(0)
        } else {
            u32::from_str_radix(digits, radix).ok()
        }
    };
    if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
        return (!hex.is_empty())
            .then(|| number(hex, 16))
            .flatten()
            .map(|v| (v, true));
    }
    if p.len() > 1 && p.starts_with('0') {
        number(p, 8).map(|v| (v, true))
    } else {
        number(p, 10).map(|v| (v, false))
    }
}

/// `word` read as `inet_aton` reads an address, when it is written in another way than four
/// plain decimal numbers: the address, and whether it is one number or a short form (which
/// counts for narrow networks only).
fn parse_aton(word: &str) -> Option<(Ipv4Addr, bool)> {
    if word.len() > MAX_ATON_BYTES {
        return None;
    }
    let mut value = 0u32;
    let mut prefixed = false;
    let mut last = 0u32;
    let mut count = 0u32;
    let mut parts = word.split('.').peekable();
    while let Some(p) = parts.next() {
        let (number, written) = aton_part(p)?;
        prefixed |= written;
        count += 1;
        if parts.peek().is_some() {
            // Every number but the last is one byte.
            if count > 3 || number > 255 {
                return None;
            }
            value |= number << (32 - 8 * count);
        } else {
            last = number;
        }
    }
    // The last number fills the bytes that are left.
    let left = 5_u32.checked_sub(count)?;
    if u64::from(last) >= 1_u64 << (8 * left) {
        return None;
    }
    value |= last;
    let narrow_only = match count {
        4 => return prefixed.then(|| (Ipv4Addr::from(value), false)),
        // One number: as long as an address is, and not in the first /8.
        1 => (value >= 1 << 24).then_some(true),
        _ => (prefixed || last > 255).then_some(true),
    };
    narrow_only.map(|n| (Ipv4Addr::from(value), n))
}

/// Whether `word` is another way to write an address of `net`.
fn number_names(net: &IpNet, word: &str) -> bool {
    let IpNet::V4(v4net) = net else {
        return false;
    };
    parse_aton(word).is_some_and(|(ip, narrow_only)| {
        v4net.contains(&ip) && (!narrow_only || v4net.prefix_len() >= MIN_PREFIX_OF_NUMBERS)
    })
}

/// A byte of a text as read, with the range of the original it stands for.
#[derive(Clone, Copy)]
struct Token {
    byte: u8,
    from: usize,
    to: usize,
}

fn tokens_of(s: &str) -> Vec<Token> {
    s.bytes()
        .enumerate()
        .map(|(i, byte)| Token {
            byte,
            from: i,
            to: i.saturating_add(1),
        })
        .collect()
}

fn text_of(tokens: &[Token]) -> String {
    tokens.iter().map(|k| char::from(k.byte)).collect()
}

/// One round of percent-decoding; `None` when there was nothing to decode.
fn percent_decode(t: &[Token]) -> Option<Vec<Token>> {
    let hex = |k: &Token| char::from(k.byte).to_digit(16);
    let mut out = Vec::with_capacity(t.len());
    let mut changed = false;
    let mut i = 0usize;
    while let Some(k) = t.get(i) {
        if k.byte == b'%'
            && let Some(hi) = t.get(i + 1).and_then(hex)
            && let Some(low) = t.get(i + 2)
            && let Some(lo) = hex(low)
            && let Ok(byte) = u8::try_from(hi * 16 + lo)
        {
            out.push(Token {
                byte,
                from: k.from,
                to: low.to,
            });
            changed = true;
            i += 3;
        } else {
            out.push(*k);
            i += 1;
        }
    }
    changed.then_some(out)
}

/// The spellings that keep an address from being a link (`[.]`, `[dot]`, `[:]`), and a dot
/// escaped as in a regular expression (`\.`), read as what they stand for; `None` when there
/// is none.
fn refang(t: &[Token]) -> Option<Vec<Token>> {
    const SPELLINGS: [(&[u8], u8); 7] = [
        (b"\\.", b'.'),
        (b"[.]", b'.'),
        (b"(.)", b'.'),
        (b"{.}", b'.'),
        (b"[dot]", b'.'),
        (b"(dot)", b'.'),
        (b"[:]", b':'),
    ];
    let mut out = Vec::with_capacity(t.len());
    let mut changed = false;
    let mut i = 0usize;
    while let Some(k) = t.get(i) {
        let found = SPELLINGS.iter().find(|(spelling, _)| {
            t.get(i..i.saturating_add(spelling.len()))
                .is_some_and(|part| {
                    part.iter()
                        .zip(spelling.iter())
                        .all(|(a, b)| a.byte.eq_ignore_ascii_case(b))
                })
        });
        let end = found.and_then(|(spelling, byte)| {
            let last = t.get(i + spelling.len() - 1)?;
            Some((*byte, last.to, spelling.len()))
        });
        match end {
            Some((byte, to, len)) => {
                out.push(Token {
                    byte,
                    from: k.from,
                    to,
                });
                changed = true;
                i += len;
            }
            None => {
                out.push(*k);
                i += 1;
            }
        }
    }
    changed.then_some(out)
}

/// The text as written and every way it can be decoded.
fn readings(s: &str) -> Vec<Vec<Token>> {
    let mut out = vec![tokens_of(s)];
    for _ in 0..DECODE_ROUNDS {
        match out.last().and_then(|t| percent_decode(t)) {
            Some(decoded) => out.push(decoded),
            None => break,
        }
    }
    let refanged: Vec<Vec<Token>> = out.iter().filter_map(|t| refang(t)).collect();
    out.extend(refanged);
    out
}

fn is_addr_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

/// What stands at the start of a piece of text.
enum Seen {
    /// An address of the network, of this many bytes.
    Inside(usize),
    /// An address of another network.
    Outside,
    /// Not an address.
    Nothing,
}

/// `c` read as an address, an `address:port` or an IPv6 `address.port`.
fn read_address(net: &IpNet, c: &str) -> Seen {
    // No address, with its port, is longer (and reading a long run again and again would be
    // quadratic).
    if c.len() > MAX_NOTATION_BYTES {
        return Seen::Nothing;
    }
    let port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let found = parse_address(c)
        .map(|ip| (ip, c.len()))
        .or_else(|| {
            let (host, p) = c.rsplit_once(':')?;
            let ip = parse_padded_v4(host).filter(|_| port(p))?;
            Some((IpAddr::V4(ip), host.len()))
        })
        .or_else(|| {
            let (host, p) = c.rsplit_once('.')?;
            let ip = host.parse::<Ipv6Addr>().ok().filter(|_| port(p))?;
            Some((IpAddr::V6(ip), host.len()))
        })
        .or_else(|| {
            // `v6:port`: five digits are too many for a group of the address.
            let (host, p) = c.rsplit_once(':')?;
            let ip = host
                .parse::<Ipv6Addr>()
                .ok()
                .filter(|_| port(p) && p.len() == 5)?;
            Some((IpAddr::V6(ip), host.len()))
        });
    match found {
        Some((ip, len)) if names(net, ip) => Seen::Inside(len),
        Some(_) => Seen::Outside,
        None => Seen::Nothing,
    }
}

/// The byte ranges inside `run` (a maximal run of address characters) of addresses in `net`.
/// `word_before`: a letter, a digit, `_` or `-` stands right before the run.
fn addresses_in_run(net: &IpNet, run: &str, word_before: bool, out: &mut Vec<(usize, usize)>) {
    let core = run.trim_end_matches(['.', ':']);
    // A trailing `::` is part of the address (`2002:cb00:7105::`), a colon or a full stop
    // after it is not.
    let text = if run
        .get(core.len()..)
        .is_some_and(|rest| rest.starts_with("::"))
    {
        run.get(..core.len().saturating_add(2)).unwrap_or(core)
    } else {
        core
    };
    let whole = match read_address(net, text) {
        Seen::Nothing if text.len() != core.len() => read_address(net, core),
        seen => seen,
    };
    match whole {
        Seen::Inside(len) => out.push((0, len)),
        Seen::Outside => {
            // One address of another network, unless its start may be the end of a label
            // (`src:2001:db8::5` reads as `c:2001:db8::5`; `feed:` is all hexadecimal).
            let label = core.split(':').next().unwrap_or("");
            let letters = !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphabetic());
            if word_before || letters {
                addresses_between(net, text, false, out);
            }
        }
        Seen::Nothing => addresses_between(net, text, true, out),
    }
    // An IPv4 address between hexadecimal letters and colons (`cafe203.0.113.5`) or written as
    // the tail of an IPv6 address of another network (`2001:db8::203.0.113.5`).
    dotted_addresses(net, run, out);
}

/// The addresses that stand between colons of a run that is not one address
/// (`ip:port:ip:port`), or behind its label. `from_the_start`: the run does not read as an
/// address as a whole, so its first piece may be one.
///
/// Where the rest of the run reads as an address of another network its beginnings are not
/// taken for addresses of their own (`2001:db8::5:1` is not `2001:db8::5`).
fn addresses_between(net: &IpNet, text: &str, from_the_start: bool, out: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let colon = |i: usize| bytes.get(i) == Some(&b':');
    // Where an address may begin: the start, behind a colon, at a `::`.
    let begins = |i: usize| {
        (i == 0 && from_the_start) || (i > 0 && (colon(i - 1) || (colon(i) && colon(i + 1))))
    };
    // Where it may end: the end, before a colon, behind a `::`.
    let ends = |i: usize| i == bytes.len() || colon(i) || (i >= 2 && colon(i - 1) && colon(i - 2));
    let mut taken = 0usize;
    for from in 0..bytes.len() {
        if from < taken || !begins(from) {
            continue;
        }
        let Some(rest) = text.get(from..).filter(|r| *r != "::") else {
            continue;
        };
        match read_address(net, rest) {
            Seen::Inside(len) => {
                taken = from.saturating_add(len);
                out.push((from, taken));
            }
            // An IPv6 address of another network that ends in four numbers: only that tail can
            // name the network, and [`dotted_addresses`] takes it.
            Seen::Outside
                if rest
                    .rsplit_once(':')
                    .is_some_and(|(_, tail)| parse_padded_v4(tail).is_some()) =>
            {
                taken = bytes.len();
            }
            Seen::Outside => {}
            Seen::Nothing => {
                // The longest piece that is an address of the network. An address has no more
                // than eight colons, so no more pieces than that are read.
                let last = bytes.len().min(from.saturating_add(MAX_NOTATION_BYTES));
                let found = (from.saturating_add(1)..=last)
                    .filter(|to| ends(*to))
                    .take(MAX_ADDRESS_PIECES)
                    .filter(|to| {
                        text.get(from..*to)
                            .and_then(parse_address)
                            .is_some_and(|ip| names(net, ip))
                    })
                    .last();
                if let Some(to) = found {
                    taken = to;
                    out.push((from, to));
                }
            }
        }
    }
}

/// The IPv4 addresses written as four numbers anywhere in a run.
fn dotted_addresses(net: &IpNet, run: &str, out: &mut Vec<(usize, usize)>) {
    let mut at = 0usize;
    for part in run.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let trimmed = part.trim_start_matches('.');
        let start = at + (part.len() - trimmed.len());
        let trimmed = trimmed.trim_end_matches('.');
        if let Some(ip) = parse_padded_v4(trimmed)
            && in_network(net, IpAddr::V4(ip))
        {
            out.push((start, start + trimmed.len()));
        }
        at += part.len() + 1;
    }
}

/// The ranges of the original text that name an address of `net` as a number in this reading:
/// words of letters, digits, `_` and `.` that `inet_aton` reads.
fn find_numbers(net: &IpNet, tokens: &[Token], out: &mut Vec<(usize, usize)>) {
    if !matches!(net, IpNet::V4(_)) {
        return;
    }
    let word = |k: &Token| k.byte.is_ascii_alphanumeric() || matches!(k.byte, b'.' | b'_');
    for run in tokens.split(|k| !word(k)) {
        let start = run.iter().position(|k| k.byte != b'.');
        let end = run.iter().rposition(|k| k.byte != b'.');
        let Some(trimmed) = start.zip(end).and_then(|(a, b)| run.get(a..=b)) else {
            continue;
        };
        if trimmed.len() <= MAX_ATON_BYTES
            && number_names(net, &text_of(trimmed))
            && let (Some(first), Some(last)) = (trimmed.first(), trimmed.last())
        {
            out.push((first.from, last.to));
        }
    }
}

/// The ranges of the original text that name an address of `net` in this reading of it.
fn find_addresses(net: &IpNet, tokens: &[Token], out: &mut Vec<(usize, usize)>) {
    let mut found = Vec::new();
    let mut word_before = false;
    for run in tokens.split_inclusive(|k| !is_addr_byte(k.byte)) {
        // The run and, except at the end of the text, the byte that ends it.
        let (run, end) = match run.split_last() {
            Some((last, head)) if !is_addr_byte(last.byte) => (head, Some(last.byte)),
            _ => (run, None),
        };
        let joined = word_before;
        word_before = end.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if run.len() < 2 {
            continue;
        }
        let text = text_of(run);
        found.clear();
        addresses_in_run(net, &text, joined, &mut found);
        for (a, b) in &found {
            if let Some(first) = run.get(*a)
                && let Some(last) = b.checked_sub(1).and_then(|i| run.get(i))
            {
                out.push((first.from, last.to));
            }
        }
    }
    find_numbers(net, tokens, out);
}

/// `s` with every address of `net` replaced by [`ERASED`]; `None` when there is none. What is
/// returned names no address of `net` this function reads.
pub fn redact_addresses(s: &str, net: &IpNet) -> Option<String> {
    let mut out = replace_addresses(s, net)?;
    // Taking one address away can leave another one readable (`…5.3405803781`, a number
    // glued to the address before it): read again, a bounded number of times.
    for _ in 1..REWRITE_ROUNDS {
        match replace_addresses(&out, net) {
            Some(next) => out = next,
            None => return Some(out),
        }
    }
    // Addresses glued to one another beyond that: nothing of the text is kept.
    Some(ERASED.to_owned())
}

/// One reading of `s`: every address found in it replaced.
fn replace_addresses(s: &str, net: &IpNet) -> Option<String> {
    let mut ranges = Vec::new();
    for tokens in readings(s) {
        find_addresses(net, &tokens, &mut ranges);
    }
    if ranges.is_empty() {
        return None;
    }
    // Readings overlap: merge.
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last) if a < last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for (a, b) in merged {
        out.push_str(s.get(last..a).unwrap_or(""));
        out.push_str(ERASED);
        last = b;
    }
    out.push_str(s.get(last..).unwrap_or(""));
    Some(out)
}

/// Whether `s`, as a whole, names an address or a network inside `net` (also as a cluster
/// reference `source:<address>`).
pub fn names_network(net: &IpNet, s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix("source:").unwrap_or(t);
    readings(t).iter().any(|tokens| {
        let decoded = text_of(tokens);
        let plain = decoded.strip_prefix("source:").unwrap_or(&decoded);
        match parse_address(plain) {
            Some(ip) => names(net, ip),
            None => {
                number_names(net, plain)
                    || plain
                        .parse::<IpNet>()
                        .is_ok_and(|n| net.contains(&canonical_network(n)))
            }
        }
    })
}

/// Substrings a text naming `address` (canonical form) holds, one list per family of common
/// notations (decimal, mapped): every string of one list occurs in it, ignoring case.
/// Networks share lists.
fn fragments(address: &str) -> Vec<Vec<String>> {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            vec![
                // Dotted, padded or with encoded dots.
                longest(o.iter().take(3).map(u8::to_string).collect()),
                // IPv4-mapped, written in hexadecimal.
                vec![
                    "ffff".to_owned(),
                    format!("{:x}", u16::from_be_bytes([o[0], o[1]])),
                ],
            ]
        }
        Ok(IpAddr::V6(v6)) => {
            let groups = v6
                .segments()
                .iter()
                .filter(|g| **g != 0)
                .map(|g| format!("{g:x}"))
                .collect();
            vec![longest(groups)]
        }
        Err(_) => vec![vec![address.to_lowercase()]],
    }
}

/// The two longest distinct values.
fn longest(mut parts: Vec<String>) -> Vec<String> {
    parts.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    parts.dedup();
    parts.truncate(2);
    parts
}

/// The common prefix of two numbers written out.
fn common_prefix(a: &str, b: &str) -> String {
    a.chars()
        .zip(b.chars())
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x)
        .collect()
}

/// The substrings of the less common notations of `address`: octal and hexadecimal numbers,
/// one number for the whole address, addresses inside IPv6 ones, dotted tails.
fn rare_fragments(address: &str) -> Vec<Vec<String>> {
    /// Shortest shared prefix of a block's numbers used as a probe.
    const SHORTEST: usize = 4;
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, _, _] = v4.octets();
            let value = u32::from(v4);
            let block = value & !0xff;
            // Every dotted or short form starts with the first number.
            let mut out = vec![
                vec![format!("{a}.")],
                vec![format!("{a:o}.")],
                // Hexadecimal numbers, and the address inside an IPv6 one.
                vec!["0x".to_owned()],
                vec![format!("{:x}", u16::from_be_bytes([a, b]))],
                // Teredo writes a client's address inverted.
                vec![format!("{:x}", u16::from_be_bytes([!a, !b]))],
            ];
            // One number (never below 2^24): what the block's numbers begin with, else the
            // address's own.
            if a != 0 {
                for (lowest, highest, own) in [
                    (
                        block.to_string(),
                        (block | 0xff).to_string(),
                        value.to_string(),
                    ),
                    (
                        format!("{block:o}"),
                        format!("{:o}", block | 0xff),
                        format!("{value:o}"),
                    ),
                ] {
                    let shared = common_prefix(&lowest, &highest);
                    let whole = lowest.len() == highest.len() && shared.len() >= SHORTEST;
                    out.push(vec![if whole { shared } else { own }]);
                }
            }
            out
        }
        Ok(IpAddr::V6(v6)) => {
            // The last 32 bits may be written as four decimal numbers.
            let head = v6
                .segments()
                .iter()
                .take(6)
                .filter(|g| **g != 0)
                .map(|g| format!("{g:x}"))
                .collect();
            let mut parts = longest(head);
            parts.push(".".to_owned());
            vec![parts]
        }
        Err(_) => Vec::new(),
    }
}

/// The fragment lists that find, in a text column, a common notation of one of `addresses`.
pub(super) fn text_probes(addresses: &[String]) -> Vec<Vec<String>> {
    let mut out: BTreeSet<Vec<String>> = addresses
        .iter()
        .flat_map(|a| fragments(a))
        .filter(|f| !f.is_empty())
        .collect();
    if !addresses.is_empty() {
        // Characters of the address that are themselves percent-encoded: digits (`%32`),
        // colons, hexadecimal letters (`%41`, `%66`), and an encoding encoded again.
        out.insert(vec!["%".to_owned()]);
    }
    out.into_iter().collect()
}

/// The fragment lists that, with [`text_probes`], find every notation [`redact_addresses`]
/// reads.
pub(super) fn rare_probes(addresses: &[String]) -> Vec<Vec<String>> {
    let mut out: BTreeSet<Vec<String>> = addresses
        .iter()
        .flat_map(|a| rare_fragments(a))
        .filter(|f| !f.is_empty())
        .collect();
    if !addresses.is_empty() {
        // Defanged spellings and escaped dots.
        for spelling in ["[.", "(.", "{.", "[dot", "(dot", "[:", "\\."] {
            out.insert(vec![spelling.to_owned()]);
        }
    }
    out.into_iter().collect()
}

/// Removes every mention of an address of `net` from `v`: a string naming such an address
/// becomes `null` in an object and is dropped from an array; addresses inside other strings
/// are replaced by [`ERASED`]. Returns whether anything changed.
pub fn redact_json(v: &mut Value, net: &IpNet) -> bool {
    redact_json_at(v, net, 0)
}

fn redact_json_at(v: &mut Value, net: &IpNet, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match v {
        Value::String(s) => match redact_addresses(s, net) {
            Some(r) => {
                *s = r;
                true
            }
            None => false,
        },
        Value::Array(a) => {
            let before = a.len();
            a.retain(|x| !matches!(x, Value::String(s) if names_network(net, s)));
            let mut changed = a.len() != before;
            for x in a.iter_mut() {
                changed |= redact_json_at(x, net, depth + 1);
            }
            changed
        }
        Value::Object(o) => {
            let mut changed = redact_keys(o, net);
            for (_, x) in o.iter_mut() {
                if matches!(x, Value::String(s) if names_network(net, s)) {
                    *x = Value::Null;
                    changed = true;
                } else {
                    changed |= redact_json_at(x, net, depth + 1);
                }
            }
            changed
        }
        _ => false,
    }
}

/// Replaces the addresses of `net` in the object's keys; entries whose keys become equal are
/// told apart by their place.
fn redact_keys(o: &mut serde_json::Map<String, Value>, net: &IpNet) -> bool {
    if !o.keys().any(|k| redact_addresses(k, net).is_some()) {
        return false;
    }
    for (i, (key, value)) in std::mem::take(o).into_iter().enumerate() {
        let mut key = redact_addresses(&key, net).unwrap_or(key);
        while o.contains_key(&key) {
            key = format!("{key} {i}");
        }
        o.insert(key, value);
    }
    true
}

pub(super) fn redact_opt(s: &mut Option<String>, net: &IpNet) -> bool {
    match s.as_deref().and_then(|x| redact_addresses(x, net)) {
        Some(r) => {
            *s = Some(r);
            true
        }
        None => false,
    }
}

pub(super) fn redact_string(s: &mut String, net: &IpNet) -> bool {
    match redact_addresses(s, net) {
        Some(r) => {
            *s = r;
            true
        }
        None => false,
    }
}
