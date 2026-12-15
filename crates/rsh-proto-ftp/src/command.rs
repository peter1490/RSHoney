//! Command-line parsing: Telnet sequences on the control channel, verb and argument, and the
//! address arguments of `PORT`, `EPRT` and `EPSV`. Every function is total on arbitrary bytes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::persona::{TelnetHandling, WireRules};

const IAC: u8 = 255;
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
        match line.get(i + 1).copied() {
            None => {
                seq(&[IAC], &mut out);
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
                i = end;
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
    let sp = line.iter().position(|&b| b == b' ').unwrap_or(line.len());
    let verb_raw = line.get(..sp).unwrap_or(&[]).to_vec();
    let mut rest = line.get(sp..).unwrap_or(&[]);
    if rules.skip_extra_spaces {
        let n = rest.iter().take_while(|&&b| b == b' ').count();
        rest = rest.get(n..).unwrap_or(&[]);
    } else if rest.first() == Some(&b' ') {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    if rules.trim_trailing_whitespace {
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

/// Argument of `EPSV`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EpsvArg {
    None,
    All,
    Protocol(u8),
    Bad,
}

pub(crate) fn parse_epsv(arg: Option<&[u8]>) -> EpsvArg {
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
            trim_trailing_whitespace: trim,
            pipelining: PipeliningRules {
                extra_input: ExtraInput::Process,
                flush: FlushPolicy::EachReply,
            },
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
        assert_eq!(parse_epsv(None), EpsvArg::None);
        assert_eq!(parse_epsv(Some(b"all")), EpsvArg::All);
        assert_eq!(parse_epsv(Some(b"2")), EpsvArg::Protocol(2));
        assert_eq!(parse_epsv(Some(b"x")), EpsvArg::Bad);
    }
}
