//! Command-line parsing: Telnet sequences on the control channel, verb and argument, and the
//! address arguments of `PORT`, `EPRT` and `EPSV`. Every function is total on arbitrary bytes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::persona::{TelnetHandling, WireRules};

const IAC: u8 = 255;
const IP: u8 = 244;
const DM: u8 = 242;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

/// Result of Telnet processing of one line.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TelnetResult {
    /// The line with sequences removed.
    pub cleaned: Vec<u8>,
    /// Sequences seen (each as its raw bytes), at most 32.
    pub sequences: Vec<Vec<u8>>,
    /// Refusals to send back (`IAC DONT x`, `IAC WONT x`).
    pub reply: Vec<u8>,
}

/// The byte that ends a line, taken as the option of a sequence cut short
/// ([`TelnetHandling::Negotiate`]).
const LINE_END_OPTION: u8 = b'\r';

/// Applies the persona's Telnet handling to a line.
pub(crate) fn strip_telnet(line: &[u8], mode: TelnetHandling) -> TelnetResult {
    let mut out = TelnetResult::default();
    if mode == TelnetHandling::Literal {
        out.cleaned = line.to_vec();
        return out;
    }
    let seq = |s: &[u8], out: &mut TelnetResult| {
        if out.sequences.len() < 32 {
            out.sequences.push(s.to_vec());
        }
    };
    let mut i = 0usize;
    while let Some(&b) = line.get(i) {
        if b != IAC {
            out.cleaned.push(b);
            i += 1;
            continue;
        }
        let negotiate = mode == TelnetHandling::Negotiate;
        match line.get(i + 1).copied() {
            None => {
                seq(&[IAC], &mut out);
                if negotiate {
                    out.cleaned.push(IAC);
                }
                i += 1;
            }
            Some(IAC) => {
                out.cleaned.push(IAC);
                i += 2;
            }
            Some(v @ (WILL | WONT | DO | DONT)) => {
                let opt = line.get(i + 2).copied();
                let end = (i + 3).min(line.len());
                seq(line.get(i..end).unwrap_or(&[]), &mut out);
                if mode == TelnetHandling::StripAndRefuse
                    && let Some(o) = opt
                {
                    match v {
                        WILL => out.reply.extend_from_slice(&[IAC, DONT, o]),
                        DO => out.reply.extend_from_slice(&[IAC, WONT, o]),
                        _ => {}
                    }
                }
                if negotiate && out.reply.len() < 96 {
                    let o = opt.unwrap_or(LINE_END_OPTION);
                    let answer = if v == WILL || v == WONT { DONT } else { WONT };
                    out.reply.extend_from_slice(&[IAC, answer, o]);
                }
                i = end;
            }
            // Only `IP` and `DM` are taken as commands; any other byte keeps its `IAC`.
            Some(c @ (IP | DM)) if negotiate => {
                seq(&[IAC, c], &mut out);
                i += 2;
            }
            Some(_) if negotiate => {
                seq(&[IAC], &mut out);
                out.cleaned.push(IAC);
                i += 1;
            }
            Some(SB) => {
                // Skip to IAC SE (or the end of the line).
                let start = i;
                let mut j = i + 2;
                while j < line.len() {
                    if line.get(j) == Some(&IAC) && line.get(j + 1) == Some(&SE) {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                let end = j.min(line.len());
                seq(
                    line.get(start..end.min(start + 64)).unwrap_or(&[]),
                    &mut out,
                );
                i = end;
            }
            Some(c) if c >= SE => {
                // IP, DM, AYT, NOP... : removed.
                seq(&[IAC, c], &mut out);
                i += 2;
            }
            Some(_) => {
                // IAC followed by a data byte: drop the IAC only (clients that send
                // `IAC IP IAC` in band and the DM as urgent data leave a lone IAC before
                // `ABOR`).
                seq(&[IAC], &mut out);
                i += 1;
            }
        }
    }
    out
}

/// A command line split into verb and argument.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// The verb as sent.
    pub verb_raw: Vec<u8>,
    /// The verb for matching: upper-cased when the persona is case-insensitive, `None` when
    /// it is not ASCII.
    pub verb: Option<String>,
    /// The argument, `None` when absent or empty.
    pub arg: Option<Vec<u8>>,
}

/// Splits a cleaned line into verb and argument per the persona.
pub(crate) fn split(line: &[u8], rules: &WireRules) -> Parsed {
    let line = match line.iter().position(|&b| b == 0) {
        Some(nul) if rules.nul_truncates => line.get(..nul).unwrap_or(&[]),
        _ => line,
    };
    // Trailing white space goes from the whole line (`NOOP` and a tab is `NOOP`), except
    // for the verbs that keep it.
    let mut trim = rules.trim_trailing_whitespace;
    let line = if trim {
        let n = line
            .iter()
            .rev()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\n'))
            .count();
        let cut = line.get(..line.len().saturating_sub(n)).unwrap_or(&[]);
        let verb = cut
            .split(|&b| is_separator(b, rules))
            .next()
            .unwrap_or_default();
        if rules
            .untrimmed_verbs
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(verb))
        {
            trim = false;
            line
        } else {
            cut
        }
    } else {
        line
    };
    let sp = line
        .iter()
        .position(|&b| is_separator(b, rules))
        .unwrap_or(line.len());
    let verb_raw = line.get(..sp).unwrap_or(&[]).to_vec();
    let mut rest = line.get(sp..).unwrap_or(&[]);
    if rules.skip_extra_spaces {
        let n = rest.iter().take_while(|&&b| b == b' ').count();
        rest = rest.get(n..).unwrap_or(&[]);
    } else if rest.first().is_some_and(|&b| is_separator(b, rules)) {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    if trim {
        let n = rest
            .iter()
            .rev()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        rest = rest.get(..rest.len().saturating_sub(n)).unwrap_or(&[]);
    }
    let verb = if !verb_raw.is_empty() && verb_raw.iter().all(|b| b.is_ascii_graphic()) {
        let v = String::from_utf8_lossy(&verb_raw).into_owned();
        Some(if rules.verbs_case_insensitive {
            v.to_ascii_uppercase()
        } else {
            v
        })
    } else {
        None
    };
    Parsed {
        verb_raw,
        verb,
        arg: (!rest.is_empty()).then(|| rest.to_vec()),
    }
}

/// Whether `b` ends the command word under `rules`.
pub(crate) fn is_separator(b: u8, rules: &WireRules) -> bool {
    b == b' ' || (b == b'\t' && rules.tab_separates)
}

/// `h1,h2,h3,h4,p1,p2`.
pub(crate) fn parse_port(arg: &[u8]) -> Option<SocketAddr> {
    let s = std::str::from_utf8(arg).ok()?.trim();
    let mut n = [0u8; 6];
    let mut count = 0usize;
    for part in s.split(',') {
        let slot = n.get_mut(count)?;
        let p = part.trim();
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = p.parse().ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    let ip = Ipv4Addr::new(n[0], n[1], n[2], n[3]);
    let port = u16::from(n[4]) << 8 | u16::from(n[5]);
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

/// Why an `EPRT` argument was rejected.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EprtError {
    Syntax,
    Protocol,
}

/// `<d>proto<d>address<d>port<d>` (RFC 2428).
pub(crate) fn parse_eprt(arg: &[u8]) -> Result<SocketAddr, EprtError> {
    let d = *arg.first().ok_or(EprtError::Syntax)?;
    if !(33..=126).contains(&d) {
        return Err(EprtError::Syntax);
    }
    let body = arg.get(1..).ok_or(EprtError::Syntax)?;
    let parts: Vec<&[u8]> = body.split(|&b| b == d).collect();
    if parts.len() != 4 || parts.get(3).is_some_and(|p| !p.is_empty()) {
        return Err(EprtError::Syntax);
    }
    let text = |p: &[u8]| {
        std::str::from_utf8(p)
            .map_err(|_| EprtError::Syntax)
            .map(str::to_owned)
    };
    let proto = text(parts.first().copied().unwrap_or_default())?;
    let addr = text(parts.get(1).copied().unwrap_or_default())?;
    let port = text(parts.get(2).copied().unwrap_or_default())?;
    let port: u16 = port.parse().map_err(|_| EprtError::Syntax)?;
    if port == 0 {
        return Err(EprtError::Syntax);
    }
    let ip = match proto.as_str() {
        "1" => IpAddr::V4(addr.parse::<Ipv4Addr>().map_err(|_| EprtError::Syntax)?),
        "2" => IpAddr::V6(addr.parse::<Ipv6Addr>().map_err(|_| EprtError::Syntax)?),
        p if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            return Err(EprtError::Protocol);
        }
        _ => return Err(EprtError::Syntax),
    };
    Ok(SocketAddr::new(ip, port))
}

/// `|proto|address|port|` read field by field, as servers built on C `atoi` do (see
/// [`crate::EprtParse::Lenient`]).
pub(crate) fn parse_eprt_lenient(arg: &[u8]) -> Result<SocketAddr, EprtError> {
    let (before, rest) = split_once(arg, b'|');
    if !before.is_empty() {
        return Err(EprtError::Syntax);
    }
    parse_eprt_fields(rest, b'|')
}

/// Like [`parse_eprt_lenient`], with whatever byte comes first as the delimiter (see
/// [`crate::EprtParse::ProtocolFirst`]).
pub(crate) fn parse_eprt_protocol_first(arg: &[u8]) -> Result<SocketAddr, EprtError> {
    let (&d, rest) = arg.split_first().ok_or(EprtError::Protocol)?;
    let (proto, rest) = split_once(rest, d);
    if atoi(proto) != 1 {
        return Err(EprtError::Protocol);
    }
    let (addr, rest) = split_once(rest, d);
    let ip = parse_dotted_quad(addr).ok_or(EprtError::Syntax)?;
    // The port must be closed by the delimiter; what follows that is not looked at.
    let end = rest.iter().position(|&b| b == d).ok_or(EprtError::Syntax)?;
    let port = rest.get(..end).unwrap_or_default();
    if !port.iter().all(u8::is_ascii_digit) {
        return Err(EprtError::Syntax);
    }
    // C `(unsigned short) atoi(port)`: the low 16 bits. No digits is port 0.
    let [low, high, ..] = atoi(port).to_le_bytes();
    let port = u16::from_le_bytes([low, high]);
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

/// `proto<d>address<d>port<d>` of an IPv4 control connection, the protocol looked at first.
fn parse_eprt_fields(rest: &[u8], d: u8) -> Result<SocketAddr, EprtError> {
    let (proto, rest) = split_once(rest, d);
    if atoi(proto) != 1 {
        return Err(EprtError::Protocol);
    }
    let (addr, rest) = split_once(rest, d);
    let ip = parse_dotted_quad(addr).ok_or(EprtError::Syntax)?;
    let (port, rest) = split_once(rest, d);
    if !rest.is_empty() || port.is_empty() {
        return Err(EprtError::Syntax);
    }
    let port = u16::try_from(atoi(port)).map_err(|_| EprtError::Syntax)?;
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

/// The bytes before the first `sep` and those after it (empty when absent).
fn split_once(v: &[u8], sep: u8) -> (&[u8], &[u8]) {
    match v.iter().position(|&b| b == sep) {
        Some(i) => (
            v.get(..i).unwrap_or_default(),
            v.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (v, &[]),
    }
}

/// C `atoi`: leading whitespace, an optional sign, then digits; 0 when there are none.
/// Saturates instead of overflowing.
fn atoi(v: &[u8]) -> i64 {
    let mut it = v
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .peekable();
    let negative = match it.peek() {
        Some(b'-') => {
            it.next();
            true
        }
        Some(b'+') => {
            it.next();
            false
        }
        _ => false,
    };
    let n = it.take_while(u8::is_ascii_digit).fold(0i64, |acc, b| {
        acc.saturating_mul(10)
            .saturating_add(i64::from(b.wrapping_sub(b'0')))
    });
    if negative { n.saturating_neg() } else { n }
}

/// Four decimal numbers from 0 to 255 separated by dots (leading zeros allowed).
fn parse_dotted_quad(v: &[u8]) -> Option<Ipv4Addr> {
    let mut out = [0u8; 4];
    let mut parts = v.split(|&b| b == b'.');
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || !p.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = p.iter().fold(0u32, |acc, &b| {
            acc.saturating_mul(10)
                .saturating_add(u32::from(b.wrapping_sub(b'0')))
        });
        *slot = u8::try_from(n).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(out))
}

/// Argument of `EPSV`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EpsvArg {
    None,
    All,
    Protocol(u8),
    Bad,
}

pub(crate) fn parse_epsv(arg: Option<&[u8]>, extra_words_ignored: bool) -> EpsvArg {
    if extra_words_ignored && let Some(a) = arg {
        let mut words = a.split(|&b| b == b' ').filter(|w| !w.is_empty());
        let Some(first) = words.next() else {
            return EpsvArg::None;
        };
        if words.next().is_some() {
            return EpsvArg::None;
        }
        if first.eq_ignore_ascii_case(b"ALL") {
            return EpsvArg::All;
        }
        let digits = first.strip_prefix(b"-").unwrap_or(first);
        if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
            let n = std::str::from_utf8(first)
                .ok()
                .and_then(|s| s.parse::<u8>().ok());
            // A number that is not a protocol is a wrong protocol.
            return EpsvArg::Protocol(n.unwrap_or(0));
        }
        return EpsvArg::Bad;
    }
    match arg {
        None => EpsvArg::None,
        Some(a) if a.eq_ignore_ascii_case(b"ALL") => EpsvArg::All,
        Some(a) => match std::str::from_utf8(a)
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
        {
            Some(p) => EpsvArg::Protocol(p),
            None => EpsvArg::Bad,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::{ExtraInput, FlushPolicy, LineEnding, PipeliningRules};
    use crate::reply::ReplyLineEnding;

    fn wire(ci: bool, skip: bool, trim: bool) -> WireRules {
        WireRules {
            verbs_case_insensitive: ci,
            line_ending: LineEnding::LfAccepted,
            reply_line_ending: ReplyLineEnding::Crlf,
            telnet: TelnetHandling::Strip,
            skip_extra_spaces: skip,
            tab_separates: false,
            trim_trailing_whitespace: trim,
            strip_trailing_crs: false,
            nul_truncates: false,
            untrimmed_verbs: Vec::new(),
            pipelining: PipeliningRules {
                extra_input: ExtraInput::Process,
                flush: FlushPolicy::EachReply,
            },
            unread_input_resets: false,
            echo_stops_at_newline: false,
            echo_max_bytes: None,
            leading_space_is_empty_line: false,
        }
    }

    #[test]
    fn telnet_table() {
        type Case<'a> = (&'a [u8], TelnetHandling, &'a [u8], usize, &'a [u8]);
        let cases: &[Case<'_>] = &[
            (
                b"\xff\xf4\xff\xf2ABOR",
                TelnetHandling::Strip,
                b"ABOR",
                2,
                b"",
            ),
            (b"\xff\xf4\xffABOR", TelnetHandling::Strip, b"ABOR", 2, b""),
            (
                b"STOR a\xff\xffb",
                TelnetHandling::Strip,
                b"STOR a\xffb",
                0,
                b"",
            ),
            (
                b"\xff\xfb\x01NOOP",
                TelnetHandling::StripAndRefuse,
                b"NOOP",
                1,
                b"\xff\xfe\x01",
            ),
            (
                b"\xff\xfd\x03NOOP",
                TelnetHandling::StripAndRefuse,
                b"NOOP",
                1,
                b"\xff\xfc\x03",
            ),
            (
                b"\xff\xfa\x18\x00xterm\xff\xf0NOOP",
                TelnetHandling::Strip,
                b"NOOP",
                1,
                b"",
            ),
            (
                b"\xff\xfa\x18unterminated",
                TelnetHandling::Strip,
                b"",
                1,
                b"",
            ),
            (b"\xff", TelnetHandling::Strip, b"", 1, b""),
            (b"\xff\xfb", TelnetHandling::StripAndRefuse, b"", 1, b""),
            (
                b"\xff\xf4ABOR",
                TelnetHandling::Literal,
                b"\xff\xf4ABOR",
                0,
                b"",
            ),
        ];
        for (input, mode, cleaned, n, reply) in cases {
            let r = strip_telnet(input, *mode);
            assert_eq!(r.cleaned.as_slice(), *cleaned, "{input:?}");
            assert_eq!(r.sequences.len(), *n, "{input:?}");
            assert_eq!(r.reply.as_slice(), *reply, "{input:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn eprt_lenient_never_panics(
            arg in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200),
        ) {
            let _ = parse_eprt_lenient(&arg);
        }

        #[test]
        fn eprt_lenient_reads_well_formed(a: u8, b: u8, c: u8, d: u8, port: u16) {
            let arg = format!("|1|{a}.{b}.{c}.{d}|{port}|");
            let want: std::net::SocketAddr = format!("{a}.{b}.{c}.{d}:{port}").parse().unwrap();
            proptest::prop_assert_eq!(parse_eprt_lenient(arg.as_bytes()), Ok(want));
        }
    }

    #[test]
    fn eprt_lenient_table() {
        use std::net::SocketAddr;
        let ok = |a: &str, want: &str| {
            assert_eq!(
                parse_eprt_lenient(a.as_bytes()),
                Ok(want.parse::<SocketAddr>().unwrap()),
                "{a}"
            );
        };
        ok("|1|10.0.0.1|2000|", "10.0.0.1:2000");
        ok("|1|10.0.0.1|2000", "10.0.0.1:2000");
        ok("|01|010.0.0.1|80|", "10.0.0.1:80");
        ok("| 1|10.0.0.1|0|", "10.0.0.1:0");
        ok("|1|10.0.0.1|2000abc|", "10.0.0.1:2000");
        for (a, e) in [
            ("", EprtError::Protocol),
            ("||10.0.0.1|2000|", EprtError::Protocol),
            ("|2|::1|2000|", EprtError::Protocol),
            ("|x|10.0.0.1|2000|", EprtError::Protocol),
            ("junk", EprtError::Syntax),
            ("x|1|10.0.0.1|2000|", EprtError::Syntax),
            ("|1|10.0.0|2000|", EprtError::Syntax),
            ("|1|10.0.0.256|2000|", EprtError::Syntax),
            ("|1|10.0.0.1||", EprtError::Syntax),
            ("|1|10.0.0.1|2000|x", EprtError::Syntax),
            ("|1|10.0.0.1|65536|", EprtError::Syntax),
            ("|1|10.0.0.1|-1|", EprtError::Syntax),
        ] {
            assert_eq!(parse_eprt_lenient(a.as_bytes()), Err(e), "{a}");
        }
    }

    #[test]
    fn split_table() {
        let p = split(b"user  bob ", &wire(true, true, true));
        assert_eq!(p.verb.as_deref(), Some("USER"));
        assert_eq!(p.arg.as_deref(), Some(&b"bob"[..]));
        let p = split(b"STOR  a b ", &wire(false, false, false));
        assert_eq!(p.arg.as_deref(), Some(&b" a b "[..]));
        let p = split(b"user x", &wire(false, true, true));
        assert_eq!(p.verb.as_deref(), Some("user"));
        let p = split(b"\x01\x02 x", &wire(true, true, true));
        assert_eq!(p.verb, None);
        let p = split(b"NOOP ", &wire(true, true, true));
        assert_eq!(p.arg, None);
        let p = split(b"", &wire(true, true, true));
        assert_eq!((p.verb, p.arg), (None, None));
    }

    #[test]
    fn port_table() {
        assert_eq!(
            parse_port(b"192,0,2,7,4,1"),
            Some("192.0.2.7:1025".parse().unwrap())
        );
        assert_eq!(
            parse_port(b" 10, 0,0,1,0,21 "),
            Some("10.0.0.1:21".parse().unwrap())
        );
        for bad in [
            &b"1,2,3,4,5"[..],
            b"1,2,3,4,5,6,7",
            b"256,0,0,1,0,1",
            b"a,b,c,d,e,f",
            b"",
            b"1,,3,4,5,6",
            b"0001,2,3,4,5,6",
        ] {
            assert_eq!(parse_port(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn eprt_table() {
        assert_eq!(
            parse_eprt(b"|1|192.0.2.7|6275|"),
            Ok("192.0.2.7:6275".parse().unwrap())
        );
        assert_eq!(
            parse_eprt(b"!2!2001:db8::1!80!"),
            Ok("[2001:db8::1]:80".parse().unwrap())
        );
        assert_eq!(parse_eprt(b"|3|x|1|"), Err(EprtError::Protocol));
        for bad in [
            &b"|1|192.0.2.7|0|"[..],
            b"|1|::1|80|",
            b"|1|1.2.3.4|80",
            b"",
            b" 1 1.2.3.4 80 ",
            b"|x|1.2.3.4|80|",
            b"|1|1.2.3.4|99999|",
        ] {
            assert_eq!(parse_eprt(bad), Err(EprtError::Syntax), "{bad:?}");
        }
    }

    #[test]
    fn epsv_table() {
        assert_eq!(parse_epsv(None, false), EpsvArg::None);
        assert_eq!(parse_epsv(Some(b"all"), false), EpsvArg::All);
        assert_eq!(parse_epsv(Some(b"2"), false), EpsvArg::Protocol(2));
        assert_eq!(parse_epsv(Some(b"x"), false), EpsvArg::Bad);
    }
}
