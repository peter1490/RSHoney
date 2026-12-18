//! JA4D — DHCPv4 fingerprint (JA4+, FoxIO License 1.1, feature `ja4plus`).
//!
//! `{type}{size}{ip}{fqdn}_{options}_{request list}`, implemented from FoxIO's Wireshark
//! plugin (`packet-ja4.c`) and checked against the examples of FoxIO's JA4D article:
//!
//! * `type`: five letters for the DHCP message type (option 53; `disco`, `offer`, `reqst`,
//!   `dpack`…), else the number as five digits (`00000` without option 53);
//! * `size`: the maximum message size (option 57) as four digits, `9999` from 9999 up,
//!   `0000` without it;
//! * `ip`: `i` with a requested IP address (option 50), else `n`;
//! * `fqdn`: `d` with a client FQDN name (option 81), else `n`;
//! * `options`: every option number in order, without pad (0), requested IP (50), message
//!   type (53), client FQDN (81) and end (255), joined by `-`, `00` when none;
//! * `request list`: the parameter request list (option 55) in order, joined by `-`, `00`
//!   when none.
//!
//! Options carried in `file` and `sname` (option overload, 52) are read after the options
//! field, file first (RFC 2131 §4.1). DHCPv6 (JA4D6) is not implemented.

use serde::{Deserialize, Serialize};

use crate::FingerprintError;

/// DHCPv4 message type names (index = option 53 value).
const TYPE_CODES: [&str; 19] = [
    "", "disco", "offer", "reqst", "decln", "dpack", "dpnak", "relse", "infor", "frenw", "lqery",
    "lunas", "lunkn", "lactv", "blklq", "lqdon", "actlq", "lqsta", "dhtls",
];

/// Fixed BOOTP header before the magic cookie.
const BOOTP_LEN: usize = 236;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const SNAME: std::ops::Range<usize> = 44..108;
const FILE: std::ops::Range<usize> = 108..236;
/// Options read per message (all areas together).
const MAX_OPTIONS: usize = 512;

/// One option as read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpOption {
    /// Option code.
    pub code: u8,
    /// Option data.
    pub data: Vec<u8>,
}

/// A parsed DHCPv4 message (the parts JA4D uses).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpMessage {
    /// BOOTP op (1 request, 2 reply).
    pub op: u8,
    /// Options in order (options field, then file, then sname when overloaded).
    pub options: Vec<DhcpOption>,
    /// An option ran past its area.
    pub truncated: bool,
}

fn read_area(area: &[u8], out: &mut Vec<DhcpOption>, truncated: &mut bool) {
    let mut i = 0usize;
    while let Some(&code) = area.get(i) {
        if out.len() >= MAX_OPTIONS {
            return;
        }
        i = i.saturating_add(1);
        match code {
            0 => continue,
            255 => {
                out.push(DhcpOption {
                    code,
                    data: Vec::new(),
                });
                return;
            }
            _ => {
                let Some(&len) = area.get(i) else {
                    *truncated = true;
                    return;
                };
                i = i.saturating_add(1);
                let end = i.saturating_add(usize::from(len));
                let Some(data) = area.get(i..end) else {
                    *truncated = true;
                    out.push(DhcpOption {
                        code,
                        data: area.get(i..).unwrap_or(&[]).to_vec(),
                    });
                    return;
                };
                out.push(DhcpOption {
                    code,
                    data: data.to_vec(),
                });
                i = end;
            }
        }
    }
}

impl DhcpMessage {
    /// Parses a DHCPv4 message (UDP payload).
    pub fn parse(bytes: &[u8]) -> Result<Self, FingerprintError> {
        let op = *bytes
            .first()
            .ok_or(FingerprintError::Truncated("BOOTP header"))?;
        if bytes.len() < BOOTP_LEN.saturating_add(MAGIC.len()) {
            return Err(FingerprintError::Truncated("BOOTP header"));
        }
        if bytes.get(BOOTP_LEN..BOOTP_LEN.saturating_add(4)) != Some(MAGIC.as_slice()) {
            return Err(FingerprintError::Malformed("no DHCP magic cookie".into()));
        }
        let mut options = Vec::new();
        let mut truncated = false;
        read_area(
            bytes.get(BOOTP_LEN.saturating_add(4)..).unwrap_or(&[]),
            &mut options,
            &mut truncated,
        );
        let overload = options
            .iter()
            .find(|o| o.code == 52)
            .and_then(|o| o.data.first().copied())
            .unwrap_or(0);
        if overload & 1 != 0 {
            read_area(bytes.get(FILE).unwrap_or(&[]), &mut options, &mut truncated);
        }
        if overload & 2 != 0 {
            read_area(
                bytes.get(SNAME).unwrap_or(&[]),
                &mut options,
                &mut truncated,
            );
        }
        Ok(Self {
            op,
            options,
            truncated,
        })
    }

    fn option(&self, code: u8) -> Option<&DhcpOption> {
        self.options.iter().find(|o| o.code == code)
    }
}

/// The JA4D string of a parsed message.
pub fn ja4d(m: &DhcpMessage) -> String {
    let kind = match m.option(53).and_then(|o| o.data.first().copied()) {
        Some(t) => TYPE_CODES
            .get(usize::from(t))
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("{t:05}"), |s| (*s).to_owned()),
        None => "00000".to_owned(),
    };
    let size = match m.option(57).map(|o| o.data.as_slice()) {
        Some([a, b]) => {
            let v = u16::from_be_bytes([*a, *b]);
            if v < 9999 {
                format!("{v:04}")
            } else {
                "9999".to_owned()
            }
        }
        _ => "0000".to_owned(),
    };
    let ip = if m.option(50).is_some_and(|o| o.data.len() == 4) {
        'i'
    } else {
        'n'
    };
    // Option 81 = flags (1), RCODE1 (1), RCODE2 (1), then the name.
    let fqdn = if m.option(81).is_some_and(|o| o.data.len() > 3) {
        'd'
    } else {
        'n'
    };
    let opts: Vec<String> = m
        .options
        .iter()
        .filter(|o| !matches!(o.code, 0 | 50 | 53 | 81 | 255))
        .map(|o| o.code.to_string())
        .collect();
    let req: Vec<String> = m
        .options
        .iter()
        .filter(|o| o.code == 55)
        .flat_map(|o| o.data.iter().map(u8::to_string))
        .collect();
    let list = |v: Vec<String>| {
        if v.is_empty() {
            "00".to_owned()
        } else {
            v.join("-")
        }
    };
    format!("{kind}{size}{ip}{fqdn}_{}_{}", list(opts), list(req))
}
