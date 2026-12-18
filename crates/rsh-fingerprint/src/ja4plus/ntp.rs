//! JA4N — NTP fingerprint (JA4+, FoxIO License 1.1, feature `ja4plus`).
//!
//! FoxIO publishes no JA4N document; this follows the reference implementation in Arkime's
//! JA4+ plugin (`arkime/ja4`, `ja4plus.c`), which Zeek's JA4+ package also follows:
//!
//! `{mode}{version}-{leap}-{stratum}-{poll}-{precision}-{root delay}{root dispersion}_
//! {reference}{origin}{receive}{transmit}_{refid}_{poll seconds}`
//!
//! * mode: one of `0apcsbn7` (modes 0–7); version, leap: decimal;
//! * stratum: `1` when non-zero, else `0`; poll: the signed exponent; precision: 256 minus
//!   the precision octet;
//! * root delay / dispersion: `0` for zero, `1` for exactly one second (0x00010000), else `2`;
//! * each timestamp: `0` when zero, `1` within 30 days (whole seconds) of the first packet of
//!   the connection, else `2`;
//! * refid: `0000` when zero; `addr` at stratum 2 and above; at stratum 0–1 the four octets
//!   with NUL as `0` when every octet is NUL or ASCII alphanumeric; else `data`;
//! * poll seconds: the decimal digits of 2^poll without the decimal point (`1024`, `05` for
//!   2^-1, `00625` for 2^-4).
//!
//! Every UDP payload of 48 bytes or more is fingerprinted, whatever its mode or version.

use crate::FingerprintError;

/// Minimum NTP header.
pub const NTP_HEADER: usize = 48;
/// Seconds between the NTP era 0 epoch (1900) and the Unix epoch.
const NTP_UNIX_OFFSET: i64 = 2_208_988_800;
/// "Recent" window for timestamps, seconds.
const RECENT: i64 = 30 * 24 * 3600;

fn root_code(v: u32) -> char {
    match v {
        0 => '0',
        0x0001_0000 => '1',
        _ => '2',
    }
}

fn ts_code(ts: u64, now: i64) -> char {
    if ts == 0 {
        return '0';
    }
    let secs = i64::try_from(ts >> 32).unwrap_or(0) - NTP_UNIX_OFFSET;
    if secs.saturating_sub(now).unsigned_abs() <= RECENT.unsigned_abs() {
        '1'
    } else {
        '2'
    }
}

fn refid(id: [u8; 4], stratum: u8) -> String {
    if id == [0; 4] {
        return "0000".into();
    }
    if stratum > 1 {
        return "addr".into();
    }
    let mut s = String::with_capacity(4);
    for b in id {
        if b == 0 {
            s.push('0');
        } else if b.is_ascii_alphanumeric() {
            s.push(char::from(b));
        } else {
            return "data".into();
        }
    }
    s
}

/// Decimal digits of `base^exp` (little-endian digit vector arithmetic; exp <= 128).
fn pow_digits(base: u32, exp: u32) -> String {
    let mut digits: Vec<u32> = vec![1];
    for _ in 0..exp {
        let mut carry = 0u32;
        for d in &mut digits {
            let v = d.saturating_mul(base).saturating_add(carry);
            *d = v % 10;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push(carry % 10);
            carry /= 10;
        }
    }
    digits
        .iter()
        .rev()
        .filter_map(|d| char::from_digit(*d, 10))
        .collect()
}

/// 2^poll written without its decimal point.
pub fn poll_seconds(poll: i8) -> String {
    if poll >= 0 {
        return pow_digits(2, u32::from(poll.unsigned_abs()));
    }
    // 2^-n = 5^n / 10^n: "0" then 5^n left-padded with zeros to n digits.
    let n = u32::from(poll.unsigned_abs());
    let digits = pow_digits(5, n);
    let width = usize::try_from(n).unwrap_or(0);
    format!("0{digits:0>width$}")
}

/// The JA4N string of one NTP message. `first_packet_unix_secs` is the capture time of the
/// first packet of the connection, in whole seconds since the Unix epoch.
pub fn ja4n(payload: &[u8], first_packet_unix_secs: i64) -> Result<String, FingerprintError> {
    let h = payload
        .get(..NTP_HEADER)
        .ok_or(FingerprintError::Truncated("NTP header"))?;
    let byte = |i: usize| h.get(i).copied().unwrap_or(0);
    let u32_at = |i: usize| u32::from_be_bytes([byte(i), byte(i + 1), byte(i + 2), byte(i + 3)]);
    let u64_at = |i: usize| (u64::from(u32_at(i)) << 32) | u64::from(u32_at(i + 4));
    let flags = byte(0);
    let stratum = byte(1);
    let poll = i8::from_be_bytes([byte(2)]);
    let precision = byte(3);
    let mode = b"0apcsbn7"
        .get(usize::from(flags & 0x07))
        .copied()
        .map_or('0', char::from);
    let id = [byte(12), byte(13), byte(14), byte(15)];
    let now = first_packet_unix_secs;
    Ok(format!(
        "{mode}{}-{}-{}-{}-{}-{}{}_{}{}{}{}_{}_{}",
        (flags >> 3) & 0x07,
        (flags >> 6) & 0x03,
        u8::from(stratum != 0),
        poll,
        256u32.saturating_sub(u32::from(precision)),
        root_code(u32_at(4)),
        root_code(u32_at(8)),
        ts_code(u64_at(16), now),
        ts_code(u64_at(24), now),
        ts_code(u64_at(32), now),
        ts_code(u64_at(40), now),
        refid(id, stratum),
        poll_seconds(poll),
    ))
}
