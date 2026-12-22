//! A classic BPF socket filter for the capture socket, built from the decoy set.
//!
//! The capture socket (`AF_PACKET`, `ETH_P_ALL`) otherwise copies every frame of the capture
//! interface to user space, where non-decoy packets are classified and ignored
//! (`not_decoy`). The filter makes the kernel do that test before the copy. It passes:
//!
//! * every ARP frame and every IPv6 neighbour-discovery message (ICMPv6 types 133–137 right
//!   after the fixed header), which on-link claims need;
//! * IPv4 packets whose destination (bytes 16–19) is a decoy address or in a decoy prefix;
//! * IPv6 packets whose destination (bytes 24–39) is a decoy address or in a decoy prefix.
//!
//! It drops frames the host sent itself, frames for other hosts (the runtime skips those
//! anyway) and frames tagged for a VLAN. A packet too short to hold its destination is
//! dropped, as user space would drop it (no readable destination). The program is portable
//! data; the Linux runtime attaches it with `SO_ATTACH_FILTER`. Offsets are from the network
//! header (`SOCK_DGRAM` packet sockets run filters there).
//!
//! # VLAN tags
//!
//! Linux removes one VLAN tag before a packet socket sees a frame, so a tagged frame would
//! otherwise look like an untagged one, and the sensor, which cannot send tagged frames,
//! would answer it on the wrong network. A frame with a non-zero VLAN identifier belongs to
//! a VLAN interface, not to the captured one, and is dropped here (identifier 0 only marks a
//! priority and passes). To serve decoys on a VLAN, capture on its VLAN interface, where the
//! tag is already gone. Because this must hold with the decoy filter off too, the runtime
//! always attaches at least [`guard_filter`].

use ipnet::IpNet;

/// Longest program the kernel accepts (`BPF_MAXINSNS`).
pub const MAX_INSNS: usize = 4096;

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Opcode.
    pub code: u16,
    /// Jump offset when the condition holds.
    pub jt: u8,
    /// Jump offset when it does not.
    pub jf: u8,
    /// Operand.
    pub k: u32,
}

/// The program could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterError {
    /// The decoy set needs more instructions than the kernel accepts.
    #[error("the decoy set needs {needed} BPF instructions (the kernel accepts {MAX_INSNS})")]
    TooLong {
        /// Instructions the program would need.
        needed: usize,
    },
}

// Opcodes (include/uapi/linux/bpf_common.h, filter.h).
const LD_W_ABS: u16 = 0x20;
const LD_B_ABS: u16 = 0x30;
/// Loads the packet length.
const LD_W_LEN: u16 = 0x80;
const ALU_AND_K: u16 = 0x54;
const JMP_JA: u16 = 0x05;
const JMP_JEQ_K: u16 = 0x15;
const JMP_JGT_K: u16 = 0x25;
const JMP_JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;

/// Ancillary loads (`SKF_AD_OFF` + field).
const SKF_AD_OFF: u32 = 0xffff_f000;
const SKF_AD_PROTOCOL: u32 = 0;
const SKF_AD_PKTTYPE: u32 = 4;
const SKF_AD_VLAN_TAG: u32 = 44;
const SKF_AD_VLAN_TAG_PRESENT: u32 = 48;
/// The VLAN identifier bits of a tag (the rest is priority and drop eligibility).
const VLAN_ID_MASK: u32 = 0x0fff;

const PACKET_OTHERHOST: u32 = 3;
const PACKET_OUTGOING: u32 = 4;
const ETH_P_IP: u32 = 0x0800;
const ETH_P_ARP: u32 = 0x0806;
const ETH_P_IPV6: u32 = 0x86dd;

/// Return value that keeps the whole packet.
const ACCEPT: u32 = u32::MAX;
const DROP: u32 = 0;

fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

fn mask(bits: u8) -> u32 {
    match bits {
        0 => 0,
        b if b >= 32 => u32::MAX,
        b => u32::MAX << (32 - u32::from(b)),
    }
}

fn ipv4_block(decoys: &[IpNet]) -> Vec<Insn> {
    let mut exact: Vec<u32> = Vec::new();
    let mut nets: Vec<(u32, u8)> = Vec::new();
    for d in decoys {
        if let IpNet::V4(n) = d.trunc() {
            let a = u32::from(n.network());
            if n.prefix_len() == 32 {
                exact.push(a);
            } else {
                nets.push((a, n.prefix_len()));
            }
        }
    }
    exact.sort_unstable();
    exact.dedup();
    nets.sort_unstable();
    nets.dedup();
    let mut p = Vec::new();
    if !exact.is_empty() {
        p.push(stmt(LD_W_ABS, 16));
        for a in exact {
            p.push(jump(JMP_JEQ_K, a, 0, 1));
            p.push(stmt(RET_K, ACCEPT));
        }
    }
    for (net, len) in nets {
        if len == 0 {
            p.push(stmt(RET_K, ACCEPT));
            continue;
        }
        p.push(stmt(LD_W_ABS, 16));
        p.push(stmt(ALU_AND_K, mask(len)));
        p.push(jump(JMP_JEQ_K, net & mask(len), 0, 1));
        p.push(stmt(RET_K, ACCEPT));
    }
    p.push(stmt(RET_K, DROP));
    p
}

fn ipv6_block(decoys: &[IpNet]) -> Vec<Insn> {
    let mut p = vec![
        // Neighbour discovery: next header 58 and ICMPv6 type 133..=137. The length test
        // comes first: a load past the end of the packet would drop it, even one addressed
        // to a decoy.
        stmt(LD_B_ABS, 6),
        jump(JMP_JEQ_K, 58, 0, 6),
        stmt(LD_W_LEN, 0),
        jump(JMP_JGE_K, 41, 0, 4),
        stmt(LD_B_ABS, 40),
        jump(JMP_JGE_K, 133, 0, 2),
        jump(JMP_JGT_K, 137, 1, 0),
        stmt(RET_K, ACCEPT),
    ];
    let mut nets: Vec<([u32; 4], u8)> = decoys
        .iter()
        .filter_map(|d| match d.trunc() {
            IpNet::V6(n) => {
                let o = n.network().octets();
                let w = |i: usize| u32::from_be_bytes([o[i], o[i + 1], o[i + 2], o[i + 3]]);
                Some(([w(0), w(4), w(8), w(12)], n.prefix_len()))
            }
            IpNet::V4(_) => None,
        })
        .collect();
    nets.sort_unstable();
    nets.dedup();
    for (words, len) in nets {
        let full = usize::from(len / 32);
        let rem = len % 32;
        let mut block: Vec<(Insn, bool)> = Vec::new(); // (insn, is a skip-on-mismatch jump)
        for (i, w) in words.iter().enumerate().take(full) {
            let off = 24 + 4 * u32::try_from(i).unwrap_or(0);
            block.push((stmt(LD_W_ABS, off), false));
            block.push((jump(JMP_JEQ_K, *w, 0, 0), true));
        }
        if rem > 0
            && let Some(w) = words.get(full)
        {
            let off = 24 + 4 * u32::try_from(full).unwrap_or(0);
            block.push((stmt(LD_W_ABS, off), false));
            block.push((stmt(ALU_AND_K, mask(rem)), false));
            block.push((jump(JMP_JEQ_K, w & mask(rem), 0, 0), true));
        }
        block.push((stmt(RET_K, ACCEPT), false));
        let len_block = block.len();
        for (j, (mut insn, skip)) in block.into_iter().enumerate() {
            if skip {
                // Past the end of this block (at most 10 instructions long).
                insn.jf = u8::try_from(len_block - (j + 1)).unwrap_or(u8::MAX);
            }
            p.push(insn);
        }
    }
    p.push(stmt(RET_K, DROP));
    p
}

/// The frames that are never captured, whatever the decoy set.
fn prologue() -> Vec<Insn> {
    vec![
        stmt(LD_W_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
        jump(JMP_JEQ_K, PACKET_OUTGOING, 0, 1),
        stmt(RET_K, DROP),
        jump(JMP_JEQ_K, PACKET_OTHERHOST, 0, 1),
        stmt(RET_K, DROP),
        stmt(LD_W_ABS, SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT),
        jump(JMP_JEQ_K, 0, 4, 0), // untagged: go on
        stmt(LD_W_ABS, SKF_AD_OFF + SKF_AD_VLAN_TAG),
        stmt(ALU_AND_K, VLAN_ID_MASK),
        jump(JMP_JEQ_K, 0, 1, 0), // identifier 0: go on
        stmt(RET_K, DROP),
    ]
}

/// The filter for a capture socket without a decoy-set filter: it keeps everything except the
/// host's own frames, frames for other hosts and frames tagged for a VLAN.
pub fn guard_filter() -> Vec<Insn> {
    let mut p = prologue();
    p.push(stmt(RET_K, ACCEPT));
    p
}

/// Builds the capture filter for `decoys`.
pub fn capture_filter(decoys: &[IpNet]) -> Result<Vec<Insn>, FilterError> {
    let v4 = ipv4_block(decoys);
    let v6 = ipv6_block(decoys);
    let mut p = prologue();
    p.extend([
        stmt(LD_W_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
        jump(JMP_JEQ_K, ETH_P_ARP, 0, 1),
        stmt(RET_K, ACCEPT),
        jump(JMP_JEQ_K, ETH_P_IP, 0, 1),
    ]);
    // Two unconditional jumps into the blocks, patched once the header is complete.
    let to_v4 = p.len();
    p.push(stmt(JMP_JA, 0));
    p.push(jump(JMP_JEQ_K, ETH_P_IPV6, 0, 1));
    let to_v6 = p.len();
    p.push(stmt(JMP_JA, 0));
    p.push(stmt(RET_K, DROP));
    let header = p.len();
    let needed = header.saturating_add(v4.len()).saturating_add(v6.len());
    if needed > MAX_INSNS {
        return Err(FilterError::TooLong { needed });
    }
    // `ja k` continues at pc + 1 + k.
    for (at, target) in [(to_v4, header), (to_v6, header + v4.len())] {
        if let Some(ja) = p.get_mut(at) {
            ja.k = u32::try_from(target.saturating_sub(at + 1)).unwrap_or(0);
        }
    }
    p.extend(v4);
    p.extend(v6);
    Ok(p)
}
