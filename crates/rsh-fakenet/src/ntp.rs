//! Sans-IO NTP responder (RFC 5905 server mode) so that twin clocks look sane.
//!
//! Only client-mode (3) requests are answered, with a reply never larger than the request,
//! so the responder cannot be used for amplification. Control (6) and private (7) modes —
//! the classic reflection vectors — are recorded and never answered.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Seconds between 1900-01-01 (NTP era 0) and 1970-01-01.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// Server characteristics advertised in replies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NtpPersona {
    /// Leap indicator (0–3).
    pub leap: u8,
    /// Stratum (1–15).
    pub stratum: u8,
    /// Reference identifier: four ASCII characters for stratum 1 (`GPS`), or an IPv4
    /// address for higher strata.
    pub reference_id: String,
    /// Precision exponent (log2 seconds).
    pub precision: i8,
    /// Poll exponent advertised; `None` echoes the client's.
    pub poll: Option<i8>,
    /// Root delay in microseconds.
    pub root_delay_us: u32,
    /// Root dispersion in microseconds.
    pub root_dispersion_us: u32,
    /// Age of the reference timestamp, in seconds.
    pub reference_age_secs: u32,
}

impl Default for NtpPersona {
    fn default() -> Self {
        Self {
            leap: 0,
            stratum: 2,
            reference_id: "10.0.0.1".into(),
            precision: -23,
            poll: None,
            root_delay_us: 15_000,
            root_dispersion_us: 30_000,
            reference_age_secs: 64,
        }
    }
}

/// Result of handling one datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NtpOutcome {
    /// Reply to send, if any.
    pub reply: Option<Vec<u8>>,
    /// Version number from the request (0 if unparsable).
    pub version: u8,
    /// Mode from the request (0 if unparsable).
    pub mode: u8,
    /// Why no reply was sent, or a remark.
    pub note: Option<String>,
    /// The request looked like a reflection/amplification probe.
    pub reflection_probe: bool,
}

/// Sans-IO NTP responder.
#[derive(Clone, Debug)]
pub struct NtpResponder {
    persona: NtpPersona,
}

fn ntp_timestamp(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs().wrapping_add(NTP_UNIX_OFFSET) & 0xffff_ffff;
    let frac = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
    (secs << 32) | (frac & 0xffff_ffff)
}

/// Converts microseconds to the NTP short format (16.16 seconds).
fn short_format(us: u32) -> u32 {
    let v = (u64::from(us) << 16) / 1_000_000;
    u32::try_from(v).unwrap_or(u32::MAX)
}

impl NtpResponder {
    /// A responder for `persona`.
    pub fn new(persona: NtpPersona) -> Self {
        Self { persona }
    }

    fn reference_id(&self) -> [u8; 4] {
        if let Ok(ip) = self.persona.reference_id.parse::<std::net::Ipv4Addr>() {
            return ip.octets();
        }
        let mut out = [0u8; 4];
        for (slot, b) in out.iter_mut().zip(self.persona.reference_id.bytes()) {
            *slot = b;
        }
        out
    }

    /// Handles one datagram received at wall-clock time `now`.
    pub fn handle(&self, request: &[u8], now: SystemTime) -> NtpOutcome {
        let Some(&first) = request.first() else {
            return NtpOutcome {
                reply: None,
                version: 0,
                mode: 0,
                note: Some("empty datagram".into()),
                reflection_probe: false,
            };
        };
        let version = (first >> 3) & 0x07;
        let mode = first & 0x07;
        if mode == 6 || mode == 7 {
            return NtpOutcome {
                reply: None,
                version,
                mode,
                note: Some(format!("mode {mode} (control/private) not answered")),
                reflection_probe: true,
            };
        }
        if request.len() < 48 {
            return NtpOutcome {
                reply: None,
                version,
                mode,
                note: Some(format!("short request ({} bytes)", request.len())),
                reflection_probe: false,
            };
        }
        if mode != 3 {
            return NtpOutcome {
                reply: None,
                version,
                mode,
                note: Some(format!("mode {mode} not answered")),
                reflection_probe: false,
            };
        }
        if !(1..=4).contains(&version) {
            return NtpOutcome {
                reply: None,
                version,
                mode,
                note: Some(format!("version {version} not answered")),
                reflection_probe: false,
            };
        }
        let p = &self.persona;
        let mut reply = vec![0u8; 48];
        reply[0] = ((p.leap & 0x03) << 6) | (version << 3) | 4;
        reply[1] = p.stratum;
        let client_poll = request.get(2).copied().unwrap_or(6);
        reply[2] = p.poll.map(|v| v as u8).unwrap_or(client_poll);
        reply[3] = p.precision as u8;
        reply[4..8].copy_from_slice(&short_format(p.root_delay_us).to_be_bytes());
        reply[8..12].copy_from_slice(&short_format(p.root_dispersion_us).to_be_bytes());
        reply[12..16].copy_from_slice(&self.reference_id());
        let reference = now
            .checked_sub(std::time::Duration::from_secs(u64::from(
                p.reference_age_secs,
            )))
            .unwrap_or(now);
        reply[16..24].copy_from_slice(&ntp_timestamp(reference).to_be_bytes());
        // Origin timestamp = the client's transmit timestamp.
        if let Some(origin) = request.get(40..48) {
            reply[24..32].copy_from_slice(origin);
        }
        let ts = ntp_timestamp(now).to_be_bytes();
        reply[32..40].copy_from_slice(&ts);
        reply[40..48].copy_from_slice(&ts);
        NtpOutcome {
            reply: Some(reply),
            version,
            mode,
            note: None,
            reflection_probe: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn answers_client_mode() {
        let r = NtpResponder::new(NtpPersona::default());
        let mut req = vec![0u8; 48];
        req[0] = (4 << 3) | 3;
        req[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let now = UNIX_EPOCH + Duration::from_secs(1_767_225_600);
        let out = r.handle(&req, now);
        let reply = out.reply.unwrap();
        assert_eq!(reply.len(), 48);
        assert_eq!(reply[0] & 0x07, 4);
        assert_eq!((reply[0] >> 3) & 0x07, 4);
        assert_eq!(reply[1], 2);
        assert_eq!(&reply[12..16], &[10, 0, 0, 1]);
        assert_eq!(&reply[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let secs = u32::from_be_bytes([reply[40], reply[41], reply[42], reply[43]]);
        assert_eq!(u64::from(secs), 1_767_225_600 + NTP_UNIX_OFFSET);
    }

    #[test]
    fn refuses_reflection_and_short() {
        let r = NtpResponder::new(NtpPersona::default());
        let monlist = [0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0];
        let out = r.handle(&monlist, SystemTime::UNIX_EPOCH);
        assert!(out.reply.is_none() && out.reflection_probe);
        assert!(
            r.handle(&[0x1b; 10], SystemTime::UNIX_EPOCH)
                .reply
                .is_none()
        );
        assert!(r.handle(&[], SystemTime::UNIX_EPOCH).reply.is_none());
        let mut server_mode = vec![0u8; 48];
        server_mode[0] = (4 << 3) | 4;
        assert!(
            r.handle(&server_mode, SystemTime::UNIX_EPOCH)
                .reply
                .is_none()
        );
    }

    #[test]
    fn ascii_reference_id() {
        let r = NtpResponder::new(NtpPersona {
            stratum: 1,
            reference_id: "GPS".into(),
            ..NtpPersona::default()
        });
        let mut req = vec![0u8; 48];
        req[0] = (3 << 3) | 3;
        let reply = r.handle(&req, SystemTime::UNIX_EPOCH).reply.unwrap();
        assert_eq!(&reply[12..16], b"GPS\0");
    }
}
