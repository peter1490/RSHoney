//! TCP option layouts: which options, in which order, with which padding — conditional on
//! what the peer's SYN offered (or, for established segments, on what was negotiated).

use serde::{Deserialize, Serialize};

use super::HexBytes;
use crate::wire::tcp::{MAX_OPTIONS_LEN, opt};

/// The four negotiable options.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptKind {
    /// Maximum segment size.
    Mss,
    /// Window scale.
    WindowScale,
    /// SACK permitted.
    SackPermitted,
    /// Timestamps.
    Timestamp,
}

/// What a peer's SYN offered, as seen by layout conditions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynView {
    /// MSS offered.
    pub mss: Option<u16>,
    /// Window-scale shift offered.
    pub window_scale: Option<u8>,
    /// SACK-permitted offered.
    pub sack_permitted: bool,
    /// Timestamps offered.
    pub timestamp: bool,
    /// The SYN requested ECN (ECE and CWR set).
    pub ecn_setup: bool,
}

impl SynView {
    /// True when `kind` was offered.
    pub fn offered(&self, kind: OptKind) -> bool {
        match kind {
            OptKind::Mss => self.mss.is_some(),
            OptKind::WindowScale => self.window_scale.is_some(),
            OptKind::SackPermitted => self.sack_permitted,
            OptKind::Timestamp => self.timestamp,
        }
    }
}

/// A condition on a peer's SYN.
///
/// Written externally tagged: `always`, `{ offered: timestamp }`, `{ all: [ … ] }`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynCondition {
    /// Always true.
    #[default]
    Always,
    /// The option was offered.
    Offered(OptKind),
    /// The option was not offered.
    NotOffered(OptKind),
    /// The peer offered an MSS below this value.
    PeerMssBelow(u16),
    /// The peer offered an MSS of at least this value.
    PeerMssAtLeast(u16),
    /// The peer offered a window-scale shift above this value.
    PeerWindowScaleAbove(u8),
    /// The SYN requested ECN.
    EcnSetup,
    /// Every condition holds.
    All(Vec<SynCondition>),
    /// At least one condition holds.
    Any(Vec<SynCondition>),
    /// The condition does not hold.
    Not(Box<SynCondition>),
}

impl SynCondition {
    /// Evaluates the condition. Nesting deeper than 16 levels evaluates to false.
    pub fn eval(&self, v: &SynView) -> bool {
        self.eval_depth(v, 0)
    }

    fn eval_depth(&self, v: &SynView, depth: u8) -> bool {
        if depth > 16 {
            return false;
        }
        let d = depth.saturating_add(1);
        match self {
            SynCondition::Always => true,
            SynCondition::Offered(k) => v.offered(*k),
            SynCondition::NotOffered(k) => !v.offered(*k),
            SynCondition::PeerMssBelow(x) => v.mss.is_some_and(|m| m < *x),
            SynCondition::PeerMssAtLeast(x) => v.mss.is_some_and(|m| m >= *x),
            SynCondition::PeerWindowScaleAbove(x) => v.window_scale.is_some_and(|w| w > *x),
            SynCondition::EcnSetup => v.ecn_setup,
            SynCondition::All(cs) => cs.iter().all(|c| c.eval_depth(v, d)),
            SynCondition::Any(cs) => cs.iter().any(|c| c.eval_depth(v, d)),
            SynCondition::Not(c) => !c.eval_depth(v, d),
        }
    }
}

/// One option (or raw bytes) in a layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionSlot {
    /// NOP (kind 1).
    Nop,
    /// End of option list (kind 0).
    Eol,
    /// MSS with the persona's value.
    Mss,
    /// Window scale with the persona's shift.
    WindowScale,
    /// SACK permitted.
    SackPermitted,
    /// Timestamps with the clock's TSval and the applicable TSecr.
    Timestamp,
    /// An option with an arbitrary kind and data; the length byte is computed.
    Raw {
        /// Kind.
        kind: u8,
        /// Data after the length byte.
        data: HexBytes,
    },
    /// Bytes emitted verbatim (for malformed or unusual layouts).
    Bytes(HexBytes),
    /// SACK blocks (kind 5) of the out-of-order data held, as many as fit in the options
    /// area. A layout item containing this slot is emitted only when there are blocks to
    /// report; in a plain slot list it renders nothing then.
    SackBlocks,
}

/// Padding of an options area to a multiple of four bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Padding {
    /// EOL bytes (zero).
    #[default]
    Eol,
    /// NOP bytes.
    Nop,
}

/// A group of slots emitted when a condition holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutItem {
    /// Condition (default `always`).
    #[serde(default)]
    pub when: SynCondition,
    /// Slots emitted, in order.
    pub emit: Vec<OptionSlot>,
}

/// An ordered, conditional option layout.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionLayout {
    /// Items in order.
    pub items: Vec<LayoutItem>,
    /// Padding.
    #[serde(default)]
    pub padding: Padding,
}

/// Values substituted into option slots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OptionValues {
    /// MSS.
    pub mss: u16,
    /// Window-scale shift.
    pub window_scale: u8,
    /// TSval and TSecr.
    pub timestamp: (u32, u32),
    /// SACK blocks to report, most important first.
    pub sack_blocks: SackBlocks,
}

/// Up to four SACK blocks (left edge, right edge), in the order they are reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SackBlocks {
    blocks: [(u32, u32); 4],
    len: u8,
}

impl SackBlocks {
    /// Appends a block; false when four are already held.
    pub fn push(&mut self, block: (u32, u32)) -> bool {
        match self.blocks.get_mut(usize::from(self.len)) {
            Some(slot) => {
                *slot = block;
                self.len = self.len.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// The blocks.
    pub fn as_slice(&self) -> &[(u32, u32)] {
        self.blocks.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// True when there is nothing to report.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A rendered options area and which negotiable options it carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenderedOptions {
    /// Bytes, padded to a multiple of four, at most 40.
    pub bytes: Vec<u8>,
    /// MSS emitted.
    pub mss: bool,
    /// Window scale emitted.
    pub window_scale: bool,
    /// SACK-permitted emitted.
    pub sack_permitted: bool,
    /// Timestamps emitted.
    pub timestamp: bool,
}

impl OptionLayout {
    /// Renders the slots whose conditions hold for `view`.
    pub fn render(&self, view: &SynView, values: &OptionValues) -> RenderedOptions {
        let slots = self
            .items
            .iter()
            .filter(|i| {
                i.when.eval(view)
                    && !(values.sack_blocks.is_empty() && i.emit.contains(&OptionSlot::SackBlocks))
            })
            .flat_map(|i| i.emit.iter());
        render_slots(slots, self.padding, values)
    }

    /// Structural checks (slot encodability, bounded size).
    pub fn check(&self) -> Result<(), String> {
        if self.items.len() > 40 {
            return Err("at most 40 items".into());
        }
        for item in &self.items {
            check_slots(&item.emit, self.padding)?;
        }
        Ok(())
    }
}

/// Checks that each slot can be encoded and the list is bounded.
pub(crate) fn check_slots(slots: &[OptionSlot], _padding: Padding) -> Result<(), String> {
    if slots.len() > 40 {
        return Err("at most 40 slots".into());
    }
    for s in slots {
        match s {
            OptionSlot::Raw { data, .. } if data.0.len() > MAX_OPTIONS_LEN - 2 => {
                return Err("raw option data above 38 bytes".into());
            }
            OptionSlot::Bytes(b) if b.0.len() > MAX_OPTIONS_LEN => {
                return Err("raw bytes above 40".into());
            }
            _ => {}
        }
    }
    Ok(())
}

fn encode(slot: &OptionSlot, v: &OptionValues) -> Vec<u8> {
    match slot {
        OptionSlot::Nop => vec![opt::NOP],
        OptionSlot::Eol => vec![opt::EOL],
        OptionSlot::Mss => {
            let m = v.mss.to_be_bytes();
            vec![opt::MSS, 4, m[0], m[1]]
        }
        OptionSlot::WindowScale => vec![opt::WSCALE, 3, v.window_scale],
        OptionSlot::SackPermitted => vec![opt::SACK_PERM, 2],
        OptionSlot::Timestamp => {
            let mut b = vec![opt::TIMESTAMP, 10];
            b.extend_from_slice(&v.timestamp.0.to_be_bytes());
            b.extend_from_slice(&v.timestamp.1.to_be_bytes());
            b
        }
        OptionSlot::Raw { kind, data } => {
            let len = u8::try_from(data.0.len().saturating_add(2)).unwrap_or(u8::MAX);
            let mut b = vec![*kind, len];
            b.extend_from_slice(&data.0);
            b
        }
        OptionSlot::Bytes(b) => b.0.clone(),
        OptionSlot::SackBlocks => sack_option(&v.sack_blocks, MAX_OPTIONS_LEN),
    }
}

/// A SACK option with as many of `blocks` as fit in `room` bytes (nothing when none fits).
fn sack_option(blocks: &SackBlocks, room: usize) -> Vec<u8> {
    let fit = room.saturating_sub(2) / 8;
    let n = blocks.as_slice().len().min(fit);
    if n == 0 {
        return Vec::new();
    }
    let mut b = vec![opt::SACK, u8::try_from(2 + 8 * n).unwrap_or(34)];
    for (l, r) in blocks.as_slice().iter().take(n) {
        b.extend_from_slice(&l.to_be_bytes());
        b.extend_from_slice(&r.to_be_bytes());
    }
    b
}

/// Renders `slots` in order, stopping before any slot that would overflow 40 bytes.
pub(crate) fn render_slots<'a>(
    slots: impl Iterator<Item = &'a OptionSlot>,
    padding: Padding,
    values: &OptionValues,
) -> RenderedOptions {
    let mut out = RenderedOptions::default();
    for slot in slots {
        let enc = match slot {
            OptionSlot::SackBlocks => sack_option(
                &values.sack_blocks,
                MAX_OPTIONS_LEN.saturating_sub(out.bytes.len()),
            ),
            _ => encode(slot, values),
        };
        if out.bytes.len().saturating_add(enc.len()) > MAX_OPTIONS_LEN {
            break;
        }
        out.bytes.extend_from_slice(&enc);
        match slot {
            OptionSlot::Mss => out.mss = true,
            OptionSlot::WindowScale => out.window_scale = true,
            OptionSlot::SackPermitted => out.sack_permitted = true,
            OptionSlot::Timestamp => out.timestamp = true,
            _ => {}
        }
    }
    let pad = match padding {
        Padding::Eol => opt::EOL,
        Padding::Nop => opt::NOP,
    };
    while out.bytes.len() % 4 != 0 {
        out.bytes.push(pad);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> OptionLayout {
        OptionLayout {
            items: vec![
                LayoutItem {
                    when: SynCondition::Always,
                    emit: vec![OptionSlot::Mss],
                },
                LayoutItem {
                    when: SynCondition::All(vec![
                        SynCondition::Offered(OptKind::SackPermitted),
                        SynCondition::Offered(OptKind::Timestamp),
                    ]),
                    emit: vec![OptionSlot::SackPermitted, OptionSlot::Timestamp],
                },
                LayoutItem {
                    when: SynCondition::All(vec![
                        SynCondition::NotOffered(OptKind::SackPermitted),
                        SynCondition::Offered(OptKind::Timestamp),
                    ]),
                    emit: vec![OptionSlot::Nop, OptionSlot::Nop, OptionSlot::Timestamp],
                },
                LayoutItem {
                    when: SynCondition::Offered(OptKind::WindowScale),
                    emit: vec![OptionSlot::Nop, OptionSlot::WindowScale],
                },
            ],
            padding: Padding::Eol,
        }
    }

    const VALUES: OptionValues = OptionValues {
        mss: 1460,
        window_scale: 7,
        timestamp: (1, 2),
        sack_blocks: SackBlocks {
            blocks: [(0, 0); 4],
            len: 0,
        },
    };

    #[test]
    fn conditional_layout() {
        let full = SynView {
            mss: Some(1460),
            window_scale: Some(10),
            sack_permitted: true,
            timestamp: true,
            ecn_setup: false,
        };
        let r = layout().render(&full, &VALUES);
        assert_eq!(
            r.bytes,
            vec![
                2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7
            ]
        );
        assert!(r.timestamp && r.window_scale && r.sack_permitted && r.mss);
        let no_sack = SynView {
            sack_permitted: false,
            ..full
        };
        let r = layout().render(&no_sack, &VALUES);
        assert_eq!(&r.bytes[4..8], &[1, 1, 8, 10]);
        let bare = SynView::default();
        let r = layout().render(&bare, &VALUES);
        assert_eq!(r.bytes, vec![2, 4, 5, 180]);
        assert!(!r.timestamp);
    }

    #[test]
    fn padding_and_overflow() {
        let l = OptionLayout {
            items: vec![LayoutItem {
                when: SynCondition::Always,
                emit: vec![OptionSlot::WindowScale; 20],
            }],
            padding: Padding::Nop,
        };
        let r = l.render(&SynView::default(), &VALUES);
        assert!(r.bytes.len() <= 40);
        assert_eq!(r.bytes.len() % 4, 0);
        assert_eq!(*r.bytes.last().expect("non-empty"), 1);
    }

    #[test]
    fn deep_conditions_are_bounded() {
        let mut c = SynCondition::Always;
        for _ in 0..100 {
            c = SynCondition::Not(Box::new(c));
        }
        let _ = c.eval(&SynView::default());
    }
}
