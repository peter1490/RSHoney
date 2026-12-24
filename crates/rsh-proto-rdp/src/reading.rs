//! Readings of a client's data that a server makes by offset rather than by structure, and
//! the refusals that follow from them. Which of them apply is the persona's choice
//! ([`ByOffsetRules`], [`ClientInfoRules`]); these functions only carry them out. Every byte
//! is the client's: nothing here indexes past what was sent.

use crate::codec::gcc;
use crate::codec::rdp::info;
use crate::persona::{
    ByOffsetRules, CapabilityReading, ClientInfoRules, ExtendedInfoRules, MonitorRules,
};

/// Most channel names kept from repeated `CS_NET` blocks (the `userData` limit of a
/// Connect Initial bounds them further).
const MAX_NAMES: usize = 1024;
/// `RNS_UD_CS_WANT_32BPP_SESSION`.
const WANT_32BPP: u16 = 0x0002;
/// `RNS_UD_32BPP_SUPPORT`.
const SUPPORT_32BPP: u16 = 0x0008;

/// One monitor of a `CS_MONITOR` block, as the Monitor Layout PDU writes it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Monitor {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub primary: u32,
}

/// What a server that reads by offset takes from the client data blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientView {
    /// Width and height of the desktop: of the last `CS_CORE`, or of the monitors.
    pub desktop: (u16, u16),
    /// The colour depth asked for, before the server's cap.
    pub color_depth: u16,
    pub early_capability_flags: u16,
    /// A `CS_NET` block was read.
    pub has_network: bool,
    /// Names of the channels that are assigned, in order of assignment.
    pub channels: Vec<[u8; 8]>,
    pub monitors: Vec<Monitor>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16_at(data, at)?) | (u32::from(u16_at(data, at.checked_add(2)?)?) << 16))
}

fn i32_at(data: &[u8], at: usize) -> Option<i32> {
    u32_at(data, at).map(|v| v as i32)
}

/// `PDUTYPE_CONFIRMACTIVEPDU` in the low bits of `pduType`.
const CONFIRM_ACTIVE: u16 = 0x0003;
/// `CAPSTYPE_GENERAL`.
const GENERAL: u16 = 0x0001;
/// Offset of `extraFlags` in the data of the General Capability Set.
const EXTRA_FLAGS_AT: usize = 10;
/// `FASTPATH_OUTPUT_SUPPORTED`.
const FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;

/// Whether `pdu`, one Share Control PDU, is a Confirm Active in which a server that reads the
/// capability sets one by one ([`CapabilityReading`]) gets to a General set saying that the
/// client takes no fast-path output.
pub fn refuses_fast_path(rules: &CapabilityReading, pdu: &[u8]) -> bool {
    if u16_at(pdu, 2).is_none_or(|t| t & 0x000F != CONFIRM_ACTIVE) {
        return false;
    }
    // shareControlHeader, shareId, originatorId, then the two lengths.
    let Some(source) = u16_at(pdu, 12) else {
        return false;
    };
    let mut at = 16usize.saturating_add(usize::from(source));
    let Some(count) = u16_at(pdu, at) else {
        return false;
    };
    at = at.saturating_add(4);
    let mut refused = false;
    for _ in 0..count {
        let (Some(kind), Some(length)) = (u16_at(pdu, at), u16_at(pdu, at.saturating_add(2)))
        else {
            break;
        };
        let Some(end) = usize::from(length)
            .checked_sub(4)
            .and_then(|n| at.saturating_add(4).checked_add(n))
        else {
            break;
        };
        let Some(data) = pdu.get(at.saturating_add(4)..end) else {
            break;
        };
        let least = rules
            .minimum_data
            .iter()
            .find(|m| m.capability_type == kind)
            .map_or(0, |m| usize::from(m.length));
        if data.len() < least {
            break;
        }
        if kind == GENERAL
            && u16_at(data, EXTRA_FLAGS_AT).is_some_and(|f| f & FASTPATH_OUTPUT_SUPPORTED == 0)
        {
            refused = true;
        }
        at = end;
    }
    refused
}

/// Reads the client data blocks. `data` starts at the first block header. An error is the
/// reason to refuse the connection.
pub fn read_client_data(
    data: &[u8],
    rules: &ByOffsetRules,
    max_channels: u16,
    require_terminated_names: bool,
) -> Result<ClientView, String> {
    let mut view = ClientView::default();
    let mut pos = 0usize;
    // Blocks as many as the headers say, while they fit.
    while let (Some(tag), Some(size)) = (u16_at(data, pos), u16_at(data, pos.saturating_add(2))) {
        let size = usize::from(size);
        let body = pos.saturating_add(4);
        if size < 4 || body.saturating_add(size - 4) > data.len() {
            break;
        }
        // Fields are read from the body to the end of the data, not of the block.
        let rest = data.get(body..).unwrap_or_default();
        match tag {
            gcc::CS_CORE => core(&mut view, rest, rules)?,
            gcc::CS_SECURITY => {
                if rest.len() < usize::from(rules.security_min_length) {
                    return Err("CS_SECURITY cut short".into());
                }
            }
            gcc::CS_NET => network(&mut view, rest, max_channels, require_terminated_names)?,
            gcc::CS_MONITOR => {
                if let Some(m) = &rules.monitors {
                    monitors(&mut view, rest, m)?;
                }
            }
            gcc::CS_MONITOR_EX => {
                if let Some(m) = &rules.monitors {
                    monitors_ex(&view, rest, m)?;
                }
            }
            _ => {}
        }
        pos = pos.saturating_add(size);
    }
    Ok(view)
}

fn core(view: &mut ClientView, rest: &[u8], rules: &ByOffsetRules) -> Result<(), String> {
    if rest.len() < usize::from(rules.core_min_length) {
        return Err(format!("CS_CORE of {} bytes", rest.len()));
    }
    let (Some(width), Some(height), Some(depth)) =
        (u16_at(rest, 4), u16_at(rest, 6), u16_at(rest, 8))
    else {
        return Ok(());
    };
    view.desktop = (width, height);
    if rules.last_color_depth_wins {
        match depth {
            0xCA00 => view.color_depth = 4,
            0xCA01 => view.color_depth = 8,
            _ => {}
        }
    }
    // The optional fields, each present when what came before it was.
    let Some(post_beta2) = u16_at(rest, 128) else {
        return Ok(());
    };
    if rules.last_color_depth_wins {
        view.color_depth = match post_beta2 {
            0xCA00 => 4,
            0xCA01 => 8,
            0xCA02 => 15,
            0xCA03 => 16,
            0xCA04 => 24,
            _ => view.color_depth,
        };
    }
    // clientProductId (2), serialNumber (4).
    let Some(high) = u16_at(rest, 136) else {
        return Ok(());
    };
    if rules.last_color_depth_wins {
        view.color_depth = high;
    }
    let (Some(supported), Some(early)) = (u16_at(rest, 138), u16_at(rest, 140)) else {
        return Ok(());
    };
    view.early_capability_flags = early;
    if early & WANT_32BPP != 0 && supported & SUPPORT_32BPP != 0 {
        view.color_depth = 32;
    }
    Ok(())
}

fn network(
    view: &mut ClientView,
    rest: &[u8],
    max_channels: u16,
    require_terminated_names: bool,
) -> Result<(), String> {
    let Some(count) = u32_at(rest, 0) else {
        return Err("CS_NET cut short".into());
    };
    if count > u32::from(max_channels) {
        return Err(format!("{count} static channels"));
    }
    view.has_network = true;
    for index in 0..usize::try_from(count).unwrap_or(0) {
        let at = index.saturating_mul(12).saturating_add(4);
        let Some(def) = rest.get(at..at.saturating_add(12)) else {
            return Err("CS_NET channel definition cut short".into());
        };
        let mut name = [0u8; 8];
        for (to, from) in name.iter_mut().zip(def) {
            *to = *from;
        }
        let terminated = name.iter().position(|&b| b == 0).is_some_and(|end| end > 0);
        if (terminated || !require_terminated_names) && view.channels.len() < MAX_NAMES {
            view.channels.push(name);
        }
    }
    Ok(())
}

fn monitors(view: &mut ClientView, rest: &[u8], rules: &MonitorRules) -> Result<(), String> {
    let (Some(flags), Some(count)) = (u32_at(rest, 0), u32_at(rest, 4)) else {
        return Err("CS_MONITOR cut short".into());
    };
    if flags != 0 {
        return Err(format!("CS_MONITOR flags 0x{flags:08x}"));
    }
    if count >= u32::from(rules.count_limit) {
        return Err(format!("{count} monitors"));
    }
    let mut list = Vec::new();
    for index in 0..usize::try_from(count).unwrap_or(0) {
        let at = index.saturating_mul(20).saturating_add(8);
        let (Some(left), Some(top), Some(right), Some(bottom), Some(primary)) = (
            i32_at(rest, at),
            i32_at(rest, at.saturating_add(4)),
            i32_at(rest, at.saturating_add(8)),
            i32_at(rest, at.saturating_add(12)),
            u32_at(rest, at.saturating_add(16)),
        ) else {
            return Err("CS_MONITOR definition cut short".into());
        };
        list.push(Monitor {
            left,
            top,
            right,
            bottom,
            primary,
        });
    }
    let left = list.iter().map(|m| i64::from(m.left)).min().unwrap_or(0);
    let top = list.iter().map(|m| i64::from(m.top)).min().unwrap_or(0);
    let right = list.iter().map(|m| i64::from(m.right)).max().unwrap_or(0);
    let bottom = list.iter().map(|m| i64::from(m.bottom)).max().unwrap_or(0);
    if right <= left || bottom <= top {
        return Err("monitors enclose no desktop".into());
    }
    let side = |from: i64, to: i64| -> Result<u16, String> {
        u16::try_from(to - from + 1)
            .ok()
            .filter(|n| *n >= rules.min_desktop && *n <= rules.max_desktop)
            .ok_or_else(|| format!("a desktop side of {} pixels", to - from + 1))
    };
    view.desktop = (side(left, right)?, side(top, bottom)?);
    // One primary at most; without one, the monitor at the corner of the desktop is it.
    let mut seen = false;
    for m in &mut list {
        if m.primary == 1 {
            if seen {
                m.primary = 0;
            }
            seen = true;
        }
    }
    if !seen
        && let Some(m) = list
            .iter_mut()
            .find(|m| i64::from(m.left) == left && i64::from(m.top) == top)
    {
        m.primary = 1;
    }
    view.monitors = list;
    Ok(())
}

fn monitors_ex(view: &ClientView, rest: &[u8], rules: &MonitorRules) -> Result<(), String> {
    let (Some(flags), Some(size), Some(count)) =
        (u32_at(rest, 0), u32_at(rest, 4), u32_at(rest, 8))
    else {
        return Err("CS_MONITOR_EX cut short".into());
    };
    if flags != 0 {
        return Err(format!("CS_MONITOR_EX flags 0x{flags:08x}"));
    }
    if size != rules.attribute_size {
        return Err(format!("monitorAttributeSize {size}"));
    }
    if usize::try_from(count) != Ok(view.monitors.len()) {
        return Err(format!(
            "CS_MONITOR_EX of {count} monitors after {}",
            view.monitors.len()
        ));
    }
    let needed = view
        .monitors
        .len()
        .saturating_mul(usize::try_from(size).unwrap_or(usize::MAX))
        .saturating_add(12);
    if rest.len() < needed {
        return Err("CS_MONITOR_EX attributes cut short".into());
    }
    Ok(())
}

/// Why the persona's rules refuse a Client Info PDU whose five strings are whole (`body` is
/// the `TS_INFO_PACKET`).
pub fn client_info_refusal(rules: &ClientInfoRules, flags: u32, body: &[u8]) -> Option<String> {
    if flags & rules.required_flags != rules.required_flags {
        return Some(format!(
            "flags 0x{flags:08x} lack some of 0x{:08x}",
            rules.required_flags
        ));
    }
    // cbDomain, cbUserName, cbPassword, cbAlternateShell and cbWorkingDir follow the code
    // page and the flags.
    let mut counts = [0u16; 5];
    for (i, count) in counts.iter_mut().enumerate() {
        *count = u16_at(body, i.saturating_mul(2).saturating_add(8))?;
    }
    if let Some(n) = counts.iter().find(|&&n| n >= rules.max_field_bytes) {
        return Some(format!("a field of {n} bytes"));
    }
    if rules.strings.is_none() && rules.extended.is_none() {
        return None;
    }
    let mut at = 18usize;
    for (index, &count) in counts.iter().enumerate() {
        let size = usize::from(count);
        let skipped = index == 2 && flags & info::AUTOLOGON == 0;
        if body.len() < at.saturating_add(size).saturating_add(2) {
            return Some("a string past the end of the packet".into());
        }
        if skipped {
            at = at.saturating_add(size).saturating_add(2);
            continue;
        }
        let units = size / 2;
        let text = body.get(at..at.saturating_add(units.saturating_mul(2)))?;
        at = at.saturating_add(text.len());
        if let Some(s) = &rules.strings {
            let utf8: usize = char::decode_utf16(text.chunks_exact(2).filter_map(|c| u16_at(c, 0)))
                .map(|c| c.map_or(3, char::len_utf8))
                .sum();
            if utf8 > usize::from(s.max_utf8_bytes) {
                return Some(format!("a string of {utf8} bytes in UTF-8"));
            }
            if s.check_terminators && u16_at(body, at) != Some(0) {
                return Some("a string without its terminator".into());
            }
        }
        at = at.saturating_add(2);
    }
    let e = rules.extended.as_ref().filter(|e| flags & e.flag != 0)?;
    extended_refusal(e, body, at)
}

/// Why the extended info packet at `at` is refused.
fn extended_refusal(rules: &ExtendedInfoRules, body: &[u8], at: usize) -> Option<String> {
    let remaining = |from: usize| body.len().saturating_sub(from);
    let Some(address) = u16_at(body, at.saturating_add(2)) else {
        return Some("no extended info".into());
    };
    let at = at.saturating_add(4);
    if address > rules.max_client_address_len || usize::from(address) > remaining(at) {
        return Some(format!("a client address of {address} bytes"));
    }
    let at = at.saturating_add(usize::from(address));
    let Some(dir) = u16_at(body, at) else {
        return Some("extended info without a client directory".into());
    };
    let at = at.saturating_add(2);
    if dir > rules.max_client_dir_len || usize::from(dir) > remaining(at) {
        return Some(format!("a client directory of {dir} bytes"));
    }
    let at = at.saturating_add(usize::from(dir));
    (remaining(at) < usize::from(rules.fixed_len)).then(|| "extended info cut short".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::StringRules;

    fn rules() -> ByOffsetRules {
        ByOffsetRules {
            core_min_length: 128,
            security_min_length: 4,
            last_color_depth_wins: true,
            monitors: Some(MonitorRules {
                count_limit: 16,
                min_desktop: 200,
                max_desktop: 32766,
                attribute_size: 20,
            }),
        }
    }

    fn block(tag: u16, body: &[u8]) -> Vec<u8> {
        let mut out = tag.to_le_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn core_body(len: usize, high: u16) -> Vec<u8> {
        let mut body = vec![0u8; 216];
        body[4..6].copy_from_slice(&1024u16.to_le_bytes());
        body[6..8].copy_from_slice(&768u16.to_le_bytes());
        body[8..10].copy_from_slice(&0xCA01u16.to_le_bytes());
        body[136..138].copy_from_slice(&high.to_le_bytes());
        body.truncate(len);
        body
    }

    fn monitor_block(monitors: &[(i32, i32, i32, i32, u32)], flags: u32, count: u32) -> Vec<u8> {
        let mut body = flags.to_le_bytes().to_vec();
        body.extend_from_slice(&count.to_le_bytes());
        for m in monitors {
            for v in [m.0, m.1, m.2, m.3] {
                body.extend_from_slice(&v.to_le_bytes());
            }
            body.extend_from_slice(&m.4.to_le_bytes());
        }
        block(gcc::CS_MONITOR, &body)
    }

    #[test]
    fn a_short_core_takes_the_bytes_of_the_next_block() {
        // 128 bytes of CS_CORE, then CS_SECURITY: highColorDepth is read from it.
        let mut data = block(gcc::CS_CORE, &core_body(128, 24));
        data.extend_from_slice(&block(gcc::CS_SECURITY, &[0; 8]));
        let view = read_client_data(&data, &rules(), 31, true).unwrap();
        assert_eq!(view.desktop, (1024, 768));
        assert_eq!(view.color_depth, 0);
        let whole = block(gcc::CS_CORE, &core_body(216, 24));
        assert_eq!(
            read_client_data(&whole, &rules(), 31, true)
                .unwrap()
                .color_depth,
            24
        );
        assert!(
            read_client_data(&block(gcc::CS_CORE, &core_body(127, 0)), &rules(), 31, true).is_err()
        );
    }

    #[test]
    fn repeated_network_blocks_add_channels_again() {
        let mut net = 1u32.to_le_bytes().to_vec();
        net.extend_from_slice(b"rdpdr\0\0\0\0\0\0\0");
        let mut data = block(gcc::CS_NET, &net);
        data.extend_from_slice(&block(gcc::CS_NET, &net));
        let view = read_client_data(&data, &rules(), 31, true).unwrap();
        assert_eq!(view.channels.len(), 2);
        let too_many = block(gcc::CS_NET, &32u32.to_le_bytes());
        assert!(read_client_data(&too_many, &rules(), 31, true).is_err());
        let cut = block(gcc::CS_NET, &2u32.to_le_bytes());
        assert!(read_client_data(&cut, &rules(), 31, true).is_err());
    }

    #[test]
    fn monitors_make_the_desktop() {
        let two = [(0, 0, 1023, 767, 1), (1024, 0, 2047, 767, 0)];
        let mut data = block(gcc::CS_CORE, &core_body(216, 16));
        data.extend_from_slice(&monitor_block(&two, 0, 2));
        let view = read_client_data(&data, &rules(), 31, true).unwrap();
        assert_eq!(view.desktop, (2048, 768));
        assert_eq!(view.monitors.len(), 2);
        // Above and to the left of the origin, no primary: the corner monitor is marked.
        let negative = [(0, 0, 799, 599, 0), (-800, -600, -1, -1, 0)];
        let view = read_client_data(&monitor_block(&negative, 0, 2), &rules(), 31, true).unwrap();
        assert_eq!(view.desktop, (1600, 1200));
        assert_eq!(
            view.monitors.iter().map(|m| m.primary).collect::<Vec<_>>(),
            [0, 1]
        );
        for bad in [
            monitor_block(&two, 1, 2),
            monitor_block(&two, 0, 16),
            monitor_block(&two, 0, 3),
            monitor_block(&[], 0, 0),
            block(gcc::CS_MONITOR, &[]),
            monitor_block(&[(0, 0, 100, 100, 1)], 0, 1),
            monitor_block(&[(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 1)], 0, 1),
        ] {
            assert!(
                read_client_data(&bad, &rules(), 31, true).is_err(),
                "{bad:?}"
            );
        }
    }

    fn info(flags: u32, fields: [&str; 5], ext: &[u8]) -> Vec<u8> {
        let raw: Vec<Vec<u8>> = fields
            .iter()
            .map(|f| f.encode_utf16().flat_map(u16::to_le_bytes).collect())
            .collect();
        let mut out = vec![0u8; 4];
        out.extend_from_slice(&flags.to_le_bytes());
        for r in &raw {
            out.extend_from_slice(&u16::try_from(r.len()).unwrap().to_le_bytes());
        }
        for r in &raw {
            out.extend_from_slice(r);
            out.extend_from_slice(&[0, 0]);
        }
        out.extend_from_slice(ext);
        out
    }

    #[test]
    fn extended_info_is_read_only_under_its_flag() {
        let rules = ClientInfoRules {
            required_flags: 0x33,
            max_field_bytes: 512,
            strings: Some(StringRules {
                max_utf8_bytes: 512,
                check_terminators: true,
            }),
            extended: Some(ExtendedInfoRules {
                flag: 0x100,
                max_client_address_len: 80,
                max_client_dir_len: 512,
                fixed_len: 180,
            }),
        };
        let fields = ["", "jsmith", "secret", "", ""];
        assert!(client_info_refusal(&rules, 0x33, &info(0x33, fields, &[0xFF; 7])).is_none());
        assert!(client_info_refusal(&rules, 0x133, &info(0x133, fields, &[])).is_some());
        let mut ext = vec![2, 0, 2, 0, 0, 0, 2, 0, 0, 0];
        ext.extend_from_slice(&[0; 180]);
        assert!(client_info_refusal(&rules, 0x133, &info(0x133, fields, &ext)).is_none());
        assert!(client_info_refusal(&rules, 0x133, &info(0x133, fields, &ext[..100])).is_some());
        // 200 euro signs are 400 bytes of UTF-16 and 600 of UTF-8.
        let euros = "\u{20ac}".repeat(200);
        let long = info(0x33, ["", &euros, "", "", ""], &[]);
        assert!(client_info_refusal(&rules, 0x33, &long).is_some());
        let mut unterminated = info(0x33, fields, &[]);
        let last = unterminated.len() - 1;
        unterminated[last] = b'A';
        assert!(client_info_refusal(&rules, 0x33, &unterminated).is_some());
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_client_data_never_panics(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..600),
            tag in proptest::sample::select(vec![
                gcc::CS_CORE, gcc::CS_SECURITY, gcc::CS_NET, gcc::CS_MONITOR, gcc::CS_MONITOR_EX,
            ]),
        ) {
            let _ = read_client_data(&data, &rules(), 31, true);
            // The same bytes as the body of one block of each kind.
            let _ = read_client_data(&block(tag, &data), &rules(), u16::MAX, false);
        }

        #[test]
        fn arbitrary_info_packets_never_panic(
            body in proptest::collection::vec(proptest::num::u8::ANY, 0..700),
            flags in proptest::num::u32::ANY,
        ) {
            let rules = ClientInfoRules {
                required_flags: 0,
                max_field_bytes: u16::MAX,
                strings: Some(StringRules { max_utf8_bytes: 512, check_terminators: true }),
                extended: Some(ExtendedInfoRules {
                    flag: 0x100,
                    max_client_address_len: u16::MAX,
                    max_client_dir_len: u16::MAX,
                    fixed_len: 180,
                }),
            };
            let _ = client_info_refusal(&rules, flags, &body);
        }
    }
}
