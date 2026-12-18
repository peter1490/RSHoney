//! Netlink message builders and parsers for the small part of nftables the sensor uses.
//!
//! Pure byte manipulation (portable and unit-tested on any OS); the Linux runtime sends the
//! messages ([`crate::linux::nft`]). The sensor installs exactly one table:
//!
//! ```text
//! table netdev rsh_edge {            # flags owner: removed by the kernel when the
//!   chain ingress {                  # sensor's netlink socket closes, even on a crash
//!     type filter hook ingress device <capture interface> priority -500; policy accept;
//!     meta protocol ip  ip  daddr <decoy/prefix> counter drop    # one rule per entry
//!     meta protocol ip6 ip6 daddr <decoy/prefix> counter drop
//!   }
//! }
//! ```
//!
//! Why the netdev ingress hook: packet sockets (`AF_PACKET`, how the sensor captures) receive
//! a copy of every frame in `__netif_receive_skb_core` *before* the ingress hook runs; the
//! drop rule then stops the frame before the IP layer. The kernel therefore never routes,
//! reassembles, conntracks or answers a decoy packet (no RST, no ICMP, no ARP for it), while
//! the sensor still sees every frame, fragments included, exactly as received.

use ipnet::IpNet;

/// `NFNL_SUBSYS_NFTABLES`.
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;
/// `NFNL_MSG_BATCH_BEGIN` / `END`.
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;

/// nftables message types.
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_DELRULE: u16 = 8;

/// Netlink flags.
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

/// Netlink control message types.
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

/// Protocol families.
pub const NFPROTO_UNSPEC: u8 = 0;
pub const NFPROTO_NETDEV: u8 = 5;

/// Table flags.
pub const NFT_TABLE_F_OWNER: u32 = 0x2;

const NLA_F_NESTED: u16 = 0x8000;

// Attribute numbers (include/uapi/linux/netfilter/nf_tables.h).
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_HOOK_DEV: u16 = 3;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_COUNTER_BYTES: u16 = 1;
const NFTA_COUNTER_PACKETS: u16 = 2;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

const NF_NETDEV_INGRESS: u32 = 0;
const NFT_META_PROTOCOL: u32 = 1;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_CMP_EQ: u32 = 0;
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

/// Name of the sensor's table.
pub const TABLE_NAME: &str = "rsh_edge";
/// Name of its chain.
pub const CHAIN_NAME: &str = "ingress";
/// Hook priority of the chain.
pub const CHAIN_PRIORITY: i32 = -500;

/// Builds one netlink message: header, `nfgenmsg`, attributes.
#[derive(Debug)]
struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    fn new(msg_type: u16, flags: u16, seq: u32, family: u8, res_id: u16) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // length, patched in finish()
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // port id: kernel
        buf.push(family);
        buf.push(0); // NFNETLINK_V0
        buf.extend_from_slice(&res_id.to_be_bytes());
        Self {
            buf,
            nests: Vec::new(),
        }
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    fn attr(&mut self, kind: u16, payload: &[u8]) -> &mut Self {
        let len = u16::try_from(4 + payload.len()).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad();
        self
    }

    fn str(&mut self, kind: u16, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.attr(kind, &v)
    }

    fn u32be(&mut self, kind: u16, v: u32) -> &mut Self {
        self.attr(kind, &v.to_be_bytes())
    }

    fn u64be(&mut self, kind: u16, v: u64) -> &mut Self {
        self.attr(kind, &v.to_be_bytes())
    }

    fn begin(&mut self, kind: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    fn end(&mut self) -> &mut Self {
        if let Some(start) = self.nests.pop() {
            let len = u16::try_from(self.buf.len() - start).unwrap_or(u16::MAX);
            if let Some(slot) = self.buf.get_mut(start..start + 2) {
                slot.copy_from_slice(&len.to_ne_bytes());
            }
        }
        self
    }

    fn finish(mut self) -> Vec<u8> {
        self.pad();
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        if let Some(slot) = self.buf.get_mut(0..4) {
            slot.copy_from_slice(&len.to_ne_bytes());
        }
        self.buf
    }
}

fn nft_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | msg
}

fn batch(kind: u16, seq: u32) -> Vec<u8> {
    Msg::new(
        kind,
        NLM_F_REQUEST,
        seq,
        NFPROTO_UNSPEC,
        NFNL_SUBSYS_NFTABLES,
    )
    .finish()
}

fn expr(m: &mut Msg, name: &str, data: impl FnOnce(&mut Msg)) {
    m.begin(NFTA_LIST_ELEM);
    m.str(NFTA_EXPR_NAME, name);
    m.begin(NFTA_EXPR_DATA);
    data(m);
    m.end();
    m.end();
}

fn rule_for(net: &IpNet, seq: u32) -> Vec<u8> {
    let (proto, offset, len, addr, mask): (u16, u32, u32, Vec<u8>, Vec<u8>) = match net {
        IpNet::V4(n) => (
            0x0800,
            16,
            4,
            n.network().octets().to_vec(),
            n.netmask().octets().to_vec(),
        ),
        IpNet::V6(n) => (
            0x86dd,
            24,
            16,
            n.network().octets().to_vec(),
            n.netmask().octets().to_vec(),
        ),
    };
    let full = mask.iter().all(|b| *b == 0xff);
    let mut m = Msg::new(
        nft_type(NFT_MSG_NEWRULE),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
        seq,
        NFPROTO_NETDEV,
        0,
    );
    m.str(NFTA_RULE_TABLE, TABLE_NAME);
    m.str(NFTA_RULE_CHAIN, CHAIN_NAME);
    m.begin(NFTA_RULE_EXPRESSIONS);
    expr(&mut m, "meta", |m| {
        m.u32be(NFTA_META_DREG, NFT_REG_1);
        m.u32be(NFTA_META_KEY, NFT_META_PROTOCOL);
    });
    expr(&mut m, "cmp", |m| {
        m.u32be(NFTA_CMP_SREG, NFT_REG_1);
        m.u32be(NFTA_CMP_OP, NFT_CMP_EQ);
        m.begin(NFTA_CMP_DATA);
        m.attr(NFTA_DATA_VALUE, &proto.to_be_bytes());
        m.end();
    });
    expr(&mut m, "payload", |m| {
        m.u32be(NFTA_PAYLOAD_DREG, NFT_REG_1);
        m.u32be(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
        m.u32be(NFTA_PAYLOAD_OFFSET, offset);
        m.u32be(NFTA_PAYLOAD_LEN, len);
    });
    if !full {
        expr(&mut m, "bitwise", |m| {
            m.u32be(NFTA_BITWISE_SREG, NFT_REG_1);
            m.u32be(NFTA_BITWISE_DREG, NFT_REG_1);
            m.u32be(NFTA_BITWISE_LEN, len);
            m.begin(NFTA_BITWISE_MASK);
            m.attr(NFTA_DATA_VALUE, &mask);
            m.end();
            m.begin(NFTA_BITWISE_XOR);
            m.attr(NFTA_DATA_VALUE, &vec![0u8; mask.len()]);
            m.end();
        });
    }
    expr(&mut m, "cmp", |m| {
        m.u32be(NFTA_CMP_SREG, NFT_REG_1);
        m.u32be(NFTA_CMP_OP, NFT_CMP_EQ);
        m.begin(NFTA_CMP_DATA);
        m.attr(NFTA_DATA_VALUE, &addr);
        m.end();
    });
    expr(&mut m, "counter", |m| {
        m.u64be(NFTA_COUNTER_BYTES, 0);
        m.u64be(NFTA_COUNTER_PACKETS, 0);
    });
    expr(&mut m, "immediate", |m| {
        m.u32be(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        m.begin(NFTA_IMMEDIATE_DATA);
        m.begin(NFTA_DATA_VERDICT);
        m.u32be(NFTA_VERDICT_CODE, NF_DROP);
        m.end();
        m.end();
    });
    m.end();
    m.finish()
}

/// The batch that creates the table, the chain on `device` and one drop rule per decoy
/// entry. `owner` sets `NFT_TABLE_F_OWNER` (kernel ≥ 5.12). Returns the bytes and the number
/// of messages that request an acknowledgement.
pub fn install_batch(device: &str, decoys: &[IpNet], owner: bool, seq: u32) -> (Vec<u8>, usize) {
    let mut out = batch(NFNL_MSG_BATCH_BEGIN, seq);
    let mut acks = 0usize;
    let mut s = seq.wrapping_add(1);
    let mut t = Msg::new(
        nft_type(NFT_MSG_NEWTABLE),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        s,
        NFPROTO_NETDEV,
        0,
    );
    t.str(NFTA_TABLE_NAME, TABLE_NAME);
    t.u32be(NFTA_TABLE_FLAGS, if owner { NFT_TABLE_F_OWNER } else { 0 });
    out.extend_from_slice(&t.finish());
    acks += 1;
    s = s.wrapping_add(1);
    let mut c = Msg::new(
        nft_type(NFT_MSG_NEWCHAIN),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
        s,
        NFPROTO_NETDEV,
        0,
    );
    c.str(NFTA_CHAIN_TABLE, TABLE_NAME);
    c.str(NFTA_CHAIN_NAME, CHAIN_NAME);
    c.begin(NFTA_CHAIN_HOOK);
    c.u32be(NFTA_HOOK_HOOKNUM, NF_NETDEV_INGRESS);
    c.attr(NFTA_HOOK_PRIORITY, &CHAIN_PRIORITY.to_be_bytes());
    c.str(NFTA_HOOK_DEV, device);
    c.end();
    c.u32be(NFTA_CHAIN_POLICY, NF_ACCEPT);
    c.str(NFTA_CHAIN_TYPE, "filter");
    out.extend_from_slice(&c.finish());
    acks += 1;
    for net in decoys {
        s = s.wrapping_add(1);
        out.extend_from_slice(&rule_for(net, s));
        acks += 1;
    }
    s = s.wrapping_add(1);
    out.extend_from_slice(&batch(NFNL_MSG_BATCH_END, s));
    (out, acks)
}

/// The batch that atomically replaces every rule of the chain with rules for `decoys`.
pub fn replace_batch(decoys: &[IpNet], seq: u32) -> (Vec<u8>, usize) {
    let mut out = batch(NFNL_MSG_BATCH_BEGIN, seq);
    let mut s = seq.wrapping_add(1);
    // DELRULE with table and chain but no handle flushes the chain.
    let mut d = Msg::new(
        nft_type(NFT_MSG_DELRULE),
        NLM_F_REQUEST | NLM_F_ACK,
        s,
        NFPROTO_NETDEV,
        0,
    );
    d.str(NFTA_RULE_TABLE, TABLE_NAME);
    d.str(NFTA_RULE_CHAIN, CHAIN_NAME);
    out.extend_from_slice(&d.finish());
    let mut acks = 1usize;
    for net in decoys {
        s = s.wrapping_add(1);
        out.extend_from_slice(&rule_for(net, s));
        acks += 1;
    }
    s = s.wrapping_add(1);
    out.extend_from_slice(&batch(NFNL_MSG_BATCH_END, s));
    (out, acks)
}

/// The batch that deletes the table (and with it the chain and rules).
pub fn delete_batch(seq: u32) -> (Vec<u8>, usize) {
    let mut out = batch(NFNL_MSG_BATCH_BEGIN, seq);
    let mut t = Msg::new(
        nft_type(NFT_MSG_DELTABLE),
        NLM_F_REQUEST | NLM_F_ACK,
        seq.wrapping_add(1),
        NFPROTO_NETDEV,
        0,
    );
    t.str(NFTA_TABLE_NAME, TABLE_NAME);
    out.extend_from_slice(&t.finish());
    out.extend_from_slice(&batch(NFNL_MSG_BATCH_END, seq.wrapping_add(2)));
    (out, 1)
}

/// A dump request for every table of every family.
pub fn list_tables_request(seq: u32) -> Vec<u8> {
    Msg::new(
        nft_type(NFT_MSG_GETTABLE),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        NFPROTO_UNSPEC,
        0,
    )
    .finish()
}

/// One message parsed from a netlink reply buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// `NLMSG_ERROR`: 0 is an acknowledgement, otherwise a negative errno.
    Ack { seq: u32, error: i32 },
    /// `NLMSG_DONE`.
    Done,
    /// A table from a dump: family and name.
    Table { family: u8, name: String },
    /// Something else.
    Other(u16),
}

/// Parses every netlink message in `buf`. Never panics on malformed input.
pub fn parse_replies(buf: &[u8]) -> Vec<Reply> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while let Some(hdr) = off
        .checked_add(16)
        .and_then(|end| buf.get(off..end))
        .and_then(|h| <[u8; 16]>::try_from(h).ok())
    {
        let len = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let kind = u16::from_ne_bytes([hdr[4], hdr[5]]);
        let seq = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if len < 16 {
            break;
        }
        let Some(body) = off.checked_add(len).and_then(|end| buf.get(off + 16..end)) else {
            break;
        };
        match kind {
            NLMSG_ERROR => {
                let error = body
                    .get(0..4)
                    .and_then(|b| b.try_into().ok())
                    .map(i32::from_ne_bytes)
                    .unwrap_or(-1);
                out.push(Reply::Ack { seq, error });
            }
            NLMSG_DONE => out.push(Reply::Done),
            k if k == nft_type(NFT_MSG_NEWTABLE) => {
                let family = body.first().copied().unwrap_or(0);
                let mut name = String::new();
                let mut a = 4usize; // after nfgenmsg
                while let Some(ah) = body.get(a..a + 4).and_then(|h| <[u8; 4]>::try_from(h).ok()) {
                    let alen = usize::from(u16::from_ne_bytes([ah[0], ah[1]]));
                    let akind = u16::from_ne_bytes([ah[2], ah[3]]) & !NLA_F_NESTED;
                    if alen < 4 {
                        break;
                    }
                    if akind == NFTA_TABLE_NAME
                        && let Some(v) = body.get(a + 4..a + alen)
                    {
                        name = String::from_utf8_lossy(v).trim_end_matches('\0').to_owned();
                    }
                    a += (alen + 3) & !3;
                }
                out.push(Reply::Table { family, name });
            }
            other => out.push(Reply::Other(other)),
        }
        match off.checked_add((len + 3) & !3) {
            Some(next) => off = next,
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Walks the messages of a batch and returns (type, flags) of each.
    fn headers(buf: &[u8]) -> Vec<(u16, u16)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + 16 <= buf.len() {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4")) as usize;
            assert!(len >= 20 && len.is_multiple_of(4), "bad length {len}");
            out.push((
                u16::from_ne_bytes(buf[off + 4..off + 6].try_into().expect("2")),
                u16::from_ne_bytes(buf[off + 6..off + 8].try_into().expect("2")),
            ));
            off += len;
        }
        assert_eq!(off, buf.len());
        out
    }

    #[test]
    fn install_batch_structure() {
        let decoys: Vec<IpNet> = vec![
            "198.51.100.20/32".parse().expect("net"),
            "203.0.113.0/28".parse().expect("net"),
            "2001:db8::/64".parse().expect("net"),
        ];
        let (buf, acks) = install_batch("eth0", &decoys, true, 100);
        assert_eq!(acks, 5);
        let h = headers(&buf);
        assert_eq!(h.len(), 7);
        assert_eq!(h[0].0, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(h[1].0, (10 << 8) | NFT_MSG_NEWTABLE);
        assert_eq!(h[2].0, (10 << 8) | NFT_MSG_NEWCHAIN);
        assert!(
            h[3..6]
                .iter()
                .all(|(t, f)| *t == (10 << 8) | NFT_MSG_NEWRULE && f & NLM_F_APPEND != 0)
        );
        assert_eq!(h[6].0, NFNL_MSG_BATCH_END);
        // The interface name and table name are in the bytes, NUL-terminated.
        assert!(buf.windows(5).any(|w| w == b"eth0\0"));
        assert!(buf.windows(9).any(|w| w == b"rsh_edge\0"));
        // The /28 rule carries a bitwise mask, the /32 does not.
        let r32 = rule_for(&decoys[0], 1);
        let r28 = rule_for(&decoys[1], 1);
        assert!(!r32.windows(8).any(|w| w == b"bitwise\0"));
        assert!(r28.windows(8).any(|w| w == b"bitwise\0"));
        assert!(r28.windows(4).any(|w| w == [255, 255, 255, 240]));
    }

    #[test]
    fn replace_and_delete_batches() {
        let (buf, acks) = replace_batch(&["198.51.100.20/32".parse().expect("net")], 1);
        assert_eq!(acks, 2);
        assert_eq!(headers(&buf)[1].0, (10 << 8) | NFT_MSG_DELRULE);
        let (buf, acks) = delete_batch(9);
        assert_eq!(acks, 1);
        assert_eq!(headers(&buf)[1].0, (10 << 8) | NFT_MSG_DELTABLE);
    }

    #[test]
    fn parses_acks_tables_and_garbage() {
        // An ack.
        let mut ack = Vec::new();
        ack.extend_from_slice(&36u32.to_ne_bytes());
        ack.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack.extend_from_slice(&0u16.to_ne_bytes());
        ack.extend_from_slice(&7u32.to_ne_bytes());
        ack.extend_from_slice(&0u32.to_ne_bytes());
        ack.extend_from_slice(&(-17i32).to_ne_bytes());
        ack.extend_from_slice(&[0u8; 16]);
        // A table.
        let mut t = Msg::new(
            nft_type(NFT_MSG_NEWTABLE),
            NLM_F_MULTI,
            8,
            NFPROTO_NETDEV,
            0,
        );
        t.str(NFTA_TABLE_NAME, "rsh_edge");
        ack.extend_from_slice(&t.finish());
        let r = parse_replies(&ack);
        assert_eq!(
            r,
            vec![
                Reply::Ack { seq: 7, error: -17 },
                Reply::Table {
                    family: NFPROTO_NETDEV,
                    name: "rsh_edge".into()
                }
            ]
        );
        for n in 0..ack.len() {
            let _ = parse_replies(&ack[..n]);
        }
        let _ = parse_replies(&[0xff; 64]);
    }
}
