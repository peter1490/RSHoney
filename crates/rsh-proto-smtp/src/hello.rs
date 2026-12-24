//! The first record a client sends after `220 ... Ready to start TLS`, judged before the
//! upgrader sees it.
//!
//! What a server says to bytes that are no ClientHello is its TLS library's choice, and the
//! library behind [`rsh_base::TlsUpgrader`] is another one, so the persona states it
//! ([`HelloAlerts`]). The judgement follows the order observed on OpenSSL: nothing is decided
//! before the five bytes of a record header, and no more than one record is ever waited for.
//! That bound is what keeps a client from making the engine hold what it sends: at most
//! [`MAX_RECORD`] bytes of one record, plus one read.

use crate::persona::HelloAlerts;

/// The most a first record may announce: the plain-text limit of TLS.
pub(crate) const MAX_RECORD: usize = 16_384;

/// Bytes of a record header.
pub(crate) const HEADER: usize = 5;
/// Record header and the four bytes of a handshake message header.
const HANDSHAKE_HEADER: usize = HEADER + 4;
/// The shortest body a ClientHello can have: version, random, an empty session id, one cipher
/// suite and one compression method.
const CLIENT_HELLO_MIN: usize = 38;
/// The shortest SSLv2 form of a ClientHello that announces its own lengths.
const SSLV2_MIN: usize = 9;

/// What the engine does with the bytes received so far.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Hello {
    /// Nothing can be said yet: at least this many bytes are needed, and never more than the
    /// record limit and a header.
    Wait(usize),
    /// A hello the upgrader is to answer.
    Pass,
    /// No hello: the connection closes, after the alert if the product sends one.
    Reject(Option<Vec<u8>>),
}

/// Whether `seen` starts with a record that has no body and that a server reads past: a
/// handshake or a ChangeCipherSpec record.
pub(crate) fn empty_record(seen: &[u8]) -> bool {
    matches!(
        seen.first_chunk::<HEADER>(),
        Some(&[0x14 | 0x16, 3, _, 0, 0])
    )
}

/// Judges the start of what followed STARTTLS.
pub(crate) fn judge(seen: &[u8], alerts: Option<&HelloAlerts>) -> Hello {
    let Some(&[kind, major, minor, high, low]) = seen.first_chunk::<HEADER>() else {
        return Hello::Wait(HEADER);
    };
    // The SSLv2 form of a ClientHello: a two-byte length with the top bit set, then the
    // message type, then the version the client offers.
    if kind & 0x80 != 0 && minor == 1 {
        let length = usize::from(u16::from_be_bytes([kind & 0x7f, major]));
        return sslv2(seen, length, [high, low], alerts);
    }
    if major != 3 {
        return Hello::Reject(None);
    }
    let length = usize::from(u16::from_be_bytes([high, low]));
    if length > MAX_RECORD {
        return Hello::Reject(alert(alerts, |a| a.oversized_record.as_ref()));
    }
    let Some(alerts) = alerts else {
        // Nothing is known of what the product says: a record of a type TLS has goes to the
        // upgrader, anything else is not the start of TLS.
        return if (0x14..=0x17).contains(&kind) {
            Hello::Pass
        } else {
            Hello::Reject(None)
        };
    };
    let record = HEADER.saturating_add(length);
    if kind == 0x16 {
        // A handshake message header may be spread over records: that is the upgrader's.
        if length < 4 {
            return Hello::Pass;
        }
        if seen.len() < HANDSHAKE_HEADER {
            return Hello::Wait(HANDSHAKE_HEADER);
        }
        let message = seen.get(HEADER).copied().unwrap_or_default();
        if message != 1 {
            return reject_or_pass(decode(alerts.not_client_hello.as_ref()));
        }
        let body = seen
            .get(HEADER + 1..HANDSHAKE_HEADER)
            .map_or(0, |b| b.iter().fold(0, |n, &x| n << 8 | usize::from(x)));
        if minor != 0 || body < CLIENT_HELLO_MIN {
            return Hello::Pass;
        }
        // A whole SSL 3.0 hello is read before it is refused.
        if seen.len() < record {
            return Hello::Wait(record);
        }
        return reject_or_pass(decode(alerts.ssl3_record.as_ref()));
    }
    // An empty ChangeCipherSpec is passed over in silence while more is waited for.
    if kind == 0x14 && length == 0 {
        return Hello::Pass;
    }
    // Any other record is read whole, then refused.
    if seen.len() < record {
        return Hello::Wait(record);
    }
    let (listed, echoes) = match kind {
        0x14 => (alerts.not_client_hello.as_ref(), false),
        0x15 => (alerts.alert_record.as_ref(), true),
        _ => (alerts.other_record.as_ref(), true),
    };
    let mut bytes = decode(listed);
    if echoes
        && alerts.echo_record_version
        && let Some(version) = bytes.as_mut().and_then(|b| b.get_mut(1..3))
    {
        version.copy_from_slice(&[major, minor]);
    }
    match bytes {
        Some(b) => Hello::Reject(Some(b)),
        // A record the persona says nothing of goes to the upgrader, unless its type is not
        // one TLS has.
        None if (0x14..=0x17).contains(&kind) => Hello::Pass,
        None => Hello::Reject(None),
    }
}

/// The SSLv2 form of a ClientHello that announces `length` bytes after its two-byte header.
fn sslv2(seen: &[u8], length: usize, version: [u8; 2], alerts: Option<&HelloAlerts>) -> Hello {
    if length > MAX_RECORD {
        return Hello::Reject(alert(alerts, |a| a.oversized_record.as_ref()));
    }
    if alerts.is_some() && length < SSLV2_MIN {
        return Hello::Reject(alert(alerts, |a| a.sslv2_short.as_ref()));
    }
    let record = length.saturating_add(2).max(HEADER);
    if seen.len() < record {
        return Hello::Wait(record);
    }
    let Some(alerts) = alerts else {
        return Hello::Pass;
    };
    match version {
        [3, 0] => reject_or_pass(decode(alerts.ssl3_record.as_ref())),
        // A TLS version in the old form: the reference negotiates it.
        [3, _] => Hello::Pass,
        _ => reject_or_pass(decode(alerts.sslv2_version.as_ref())),
    }
}

fn reject_or_pass(alert: Option<Vec<u8>>) -> Hello {
    match alert {
        Some(a) => Hello::Reject(Some(a)),
        None => Hello::Pass,
    }
}

fn alert(
    alerts: Option<&HelloAlerts>,
    field: impl Fn(&HelloAlerts) -> Option<&String>,
) -> Option<Vec<u8>> {
    decode(alerts.and_then(field))
}

fn decode(hex_digits: Option<&String>) -> Option<Vec<u8>> {
    hex_digits.and_then(|h| hex::decode(h).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn empty_records_are_told_apart() {
        for (input, empty) in [
            ("1603010000", true),
            ("1403030000", true),
            ("1603000000160301", true),
            ("1503010000", false),
            ("1703030000", false),
            ("1602010000", false),
            ("16030100", false),
            ("160301000101", false),
        ] {
            assert_eq!(empty_record(&bytes(input)), empty, "{input}");
        }
    }

    fn all() -> HelloAlerts {
        HelloAlerts {
            empty_records: None,
            excess_empty_record: None,
            version_after_empty_record: None,
            alert_record: Some("1503010002020a".into()),
            oversized_record: Some("15030300020216".into()),
            not_client_hello: Some("1503030002020a".into()),
            ssl3_record: Some("15030000020228".into()),
            other_record: Some("1503010002020a".into()),
            echo_record_version: true,
            sslv2_short: Some("15030300020232".into()),
            sslv2_version: Some("15030300020246".into()),
        }
    }

    fn bytes(hex_digits: &str) -> Vec<u8> {
        hex::decode(hex_digits).unwrap_or_default()
    }

    /// Every row was sent to Postfix 3.10.13 (OpenSSL 3.5.9) after STARTTLS; `None` is a
    /// close without a byte, `Some("")` a connection that was still waiting.
    #[test]
    fn as_the_reference_answered() {
        let rows: &[(&str, Option<&str>)] = &[
            ("802e01000200150000001001008002008003", Some("")),
            ("8009010002000000000000", Some("15030300020246")),
            ("8008010002", Some("15030300020232")),
            ("8000010002", Some("15030300020232")),
            ("8000", Some("")),
            ("800001", Some("")),
            ("ffff010002", Some("15030300020216")),
            ("c001010002", Some("15030300020216")),
            ("c000010002", Some("")),
            ("8009010100000000000000", Some("15030300020246")),
            ("8009010400000000000000", Some("15030300020246")),
            ("8009020002000000000000", None),
            ("8080808080", None),
            ("ffffffffff", None),
            ("9003030005616263 6465", Some("1503030002020a")),
            ("160301ffff", Some("15030300020216")),
            ("180301ffff", Some("15030300020216")),
            ("1603014001", Some("15030300020216")),
            ("1603014000", Some("")),
            ("1803010005", Some("")),
            ("180301000301ffff", Some("1503010002020a")),
            ("1803010000", Some("1503010002020a")),
            ("19030100050100000000", Some("1503010002020a")),
            ("15030100020228", Some("1503010002020a")),
            ("15030300020200", Some("1503030002020a")),
            ("1503010000", Some("1503010002020a")),
            ("140301000101", Some("1503030002020a")),
            ("170301000105", Some("1503010002020a")),
            ("1703030000", Some("1503030002020a")),
            ("160301000402000000", Some("1503030002020a")),
            ("160401000501000001aa", None),
            ("160201000501000001aa", None),
            ("5155495400", None),
            ("0d0a", Some("")),
            ("16", Some("")),
        ];
        let alerts = all();
        for (sent, expected) in rows {
            let sent = bytes(&sent.replace(' ', ""));
            let got = judge(&sent, Some(&alerts));
            match expected {
                None => assert_eq!(got, Hello::Reject(None), "{sent:02x?}"),
                Some("") => assert!(matches!(got, Hello::Wait(_) | Hello::Pass), "{sent:02x?}"),
                Some(a) => assert_eq!(got, Hello::Reject(Some(bytes(a))), "{sent:02x?}"),
            }
        }
    }

    #[test]
    fn a_hello_is_left_to_the_upgrader() {
        // The head of a ClientHello of TLS 1.3 clients: record 3.1, message type 1.
        let hello = bytes("160301013101000 12d0303".replace(' ', "").as_str());
        assert_eq!(judge(&hello, Some(&all())), Hello::Pass);
        assert_eq!(judge(&hello, None), Hello::Pass);
        // An SSL 3.0 hello is refused once it is all there.
        let mut old = bytes("160300002f0100002b0300");
        assert!(matches!(judge(&old, Some(&all())), Hello::Wait(52)));
        old.resize(52, 0x11);
        assert_eq!(
            judge(&old, Some(&all())),
            Hello::Reject(Some(bytes("15030000020228")))
        );
    }

    proptest! {
        /// Whatever a client sends, the engine never asks for more than one record.
        #[test]
        fn never_asks_for_more_than_a_record(seen in proptest::collection::vec(any::<u8>(), 0..64),
                                             with_alerts in any::<bool>()) {
            let alerts = all();
            if let Hello::Wait(n) = judge(&seen, with_alerts.then_some(&alerts)) {
                prop_assert!(n > seen.len());
                prop_assert!(n <= HEADER + MAX_RECORD);
            }
        }
    }
}
