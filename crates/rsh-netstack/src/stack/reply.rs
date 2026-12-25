//! Emission: IP header fields per reply class (IPv4 and IPv6), stateless TCP replies, ICMP and
//! ICMPv6 replies and errors, neighbour advertisements.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;

use super::conn::{SegOut, urgent_value};
use super::{Host, Output};
use crate::events::{ConnId, LimitKind, LimitReached, NetEvent};
use crate::generators::{Rng, ip_bytes, keyed_hash};
use crate::persona::{
    AckRule, ChecksumRule, CodeRule, DfRule, EchoSpec, FieldRule16, FlowLabelRule, IpOverride,
    NeighborSpec, OptionValues, PayloadIntegrity, PayloadRule, QuoteRule, ReplyClass, SackBlocks,
    SeqRule, TcpReply, TosRule, layout_render_slots,
};
use crate::wire::icmp6::{self, Solicitation};
use crate::wire::tcp::{self, ParsedOptions, TcpFlags, TcpHeader, TcpOut};
use crate::wire::{checksum, icmp, ipv4, ipv6, udp};

/// IP-level facts about the packet being answered.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReqMeta {
    pub df: bool,
    pub tos: u8,
    pub id: Option<u16>,
    /// IPv6 flow label (0 for IPv4).
    pub flow: u32,
}

/// Resolved IPv4 fields of one class.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClassIp {
    pub ttl: u8,
    pub df: DfRule,
    pub tos: TosRule,
    pub id_gen: usize,
}

/// Resolved IPv6 fields of one class.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClassIp6 {
    pub hop_limit: u8,
    pub tclass: TosRule,
    pub flow: FlowLabelRule,
}

impl Host {
    /// IPv4 fields for `class`, with an optional per-reply override.
    pub(crate) fn class_ip(&self, class: ReplyClass, ov: Option<&IpOverride>) -> ClassIp {
        let mut c = self
            .class_ip
            .get(class.index())
            .copied()
            .unwrap_or(ClassIp {
                ttl: 64,
                df: DfRule::Clear,
                tos: TosRule::Zero,
                id_gen: 0,
            });
        if let Some(o) = ov {
            if let Some(t) = o.ttl {
                c.ttl = t;
            }
            if let Some(d) = o.df {
                c.df = d;
            }
            if let Some(t) = o.tos {
                c.tos = t;
            }
            if let Some(g) = o.ip_id.as_ref().and_then(|n| self.gen_index.get(n)) {
                c.id_gen = *g;
            }
        }
        c
    }

    /// IPv6 fields for `class`. A per-reply IPv4 override's TTL and TOS apply to the hop
    /// limit and traffic class.
    pub(crate) fn class_ip6(&self, class: ReplyClass, ov: Option<&IpOverride>) -> ClassIp6 {
        let mut c = self
            .class_ip6
            .get(class.index())
            .copied()
            .unwrap_or(ClassIp6 {
                hop_limit: 64,
                tclass: TosRule::Zero,
                flow: FlowLabelRule::Zero,
            });
        if let Some(o) = ov {
            if let Some(t) = o.ttl {
                c.hop_limit = t;
            }
            if let Some(t) = o.tos {
                c.tclass = t;
            }
        }
        c
    }
}

impl Output {
    pub(crate) fn event(&mut self, e: NetEvent) {
        if self.events.len() < self.max_events {
            self.events.push(e);
        } else {
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
    }

    pub(crate) fn packet(&mut self, p: Vec<u8>) {
        if self.transmit.len() < self.max_transmit {
            self.transmit.push(Bytes::from(p));
        } else {
            self.transmit_full();
        }
    }

    /// The fragments of one datagram: all of them or none.
    fn fragments(&mut self, pieces: Vec<Vec<u8>>) {
        if pieces.len() <= self.max_transmit.saturating_sub(self.transmit.len()) {
            self.transmit.extend(pieces.into_iter().map(Bytes::from));
        } else {
            self.transmit_full();
        }
    }

    fn transmit_full(&mut self) {
        if !self.transmit_limited {
            self.transmit_limited = true;
            self.event(NetEvent::Limit(LimitReached {
                kind: LimitKind::Transmit,
                peer: None,
            }));
        }
    }
}

fn tos_of(rule: TosRule, req: Option<ReqMeta>) -> u8 {
    match rule {
        TosRule::Zero => 0,
        TosRule::Echo => req.map(|r| r.tos).unwrap_or(0),
        TosRule::EchoDscp => req.map(|r| r.tos).unwrap_or(0) & 0xfc,
        TosRule::Fixed(v) => v,
        TosRule::InternetControl => (req.map(|r| r.tos).unwrap_or(0) & 0x1e) | 0xc0,
    }
}

/// Which IPv6 flow label a packet takes under [`FlowLabelRule::PerConnection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Belongs to no connection: a hash of the addresses, the protocol and the ports, or the
    /// type and code of an ICMPv6 message.
    Stateless,
    /// A connection's label, as redrawn this many times.
    Connection(ConnId, u32),
    /// A label of this one packet (the SYN-ACK of a SYN cookie).
    Fresh,
}

/// Wraps an L4 payload in an IP header for `class` and queues it. `protocol` is the IPv4
/// protocol or IPv6 next header. `hop_override` forces the TTL or hop limit (neighbour
/// discovery).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_ip(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    class: ReplyClass,
    ov: Option<&IpOverride>,
    dst: IpAddr,
    protocol: u8,
    l4: &[u8],
    req: Option<ReqMeta>,
    tos_or: u8,
    hop_override: Option<u8>,
    flow_of: Flow,
) {
    match (host.addr, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst4)) => {
            let cls = host.class_ip(class, ov);
            let req_df = req.map(|r| r.df);
            let df = match cls.df {
                DfRule::Set => true,
                DfRule::Clear => false,
                DfRule::Echo => req_df.unwrap_or(false),
                DfRule::Invert => !req_df.unwrap_or(false),
            };
            let tos = tos_of(cls.tos, req) | tos_or;
            // What the link and the path to this peer take.
            let learned = host.path_mtus.get(dst, out.now);
            let mtu = host.persona.ip.mtu.into_iter();
            let mtu = mtu.chain(learned.map(|l| l.mtu)).min();
            let split = mtu.filter(|m| l4.len().saturating_add(20) > usize::from(*m));
            let df = df
                && !learned.is_some_and(|l| {
                    l.below_floor
                        && host.persona.ip.path_mtu.is_some_and(|p| {
                            p.clear_df_below_min
                                && !(p.keep_df_on_syn_ack && class == ReplyClass::SynAck)
                        })
                });
            let id_gen = split
                .and(host.persona.ip.fragment_ip_id.as_ref())
                .and_then(|name| host.gen_index.get(name).copied())
                .unwrap_or(cls.id_gen);
            let ports = if protocol == ipv4::proto::TCP || protocol == ipv4::proto::UDP {
                l4.get(..4).unwrap_or(&[])
            } else {
                &[]
            };
            let id = match host.gens.get_mut(id_gen) {
                Some(g) => g.next(rng, out.now, dst, ports, req.and_then(|r| r.id)),
                None => 0,
            };
            let header = ipv4::Ipv4Out {
                tos,
                id,
                df,
                ttl: hop_override.unwrap_or(cls.ttl),
                protocol,
                src,
                dst: dst4,
            };
            match split {
                Some(mtu) => out.fragments(ipv4::fragments(&header, l4, mtu)),
                None => out.packet(ipv4::build(&header, l4)),
            }
        }
        (IpAddr::V6(src), IpAddr::V6(dst6)) => {
            let cls = host.class_ip6(class, ov);
            let tclass = tos_of(cls.tclass, req) | tos_or;
            // Neighbour discovery is sent outside any flow.
            let discovery = protocol == ipv6::next::ICMPV6
                && l4.first().is_some_and(|k| (133..=137).contains(k));
            let flow = match cls.flow {
                _ if discovery => 0,
                FlowLabelRule::Zero => 0,
                FlowLabelRule::Echo => req.map(|r| r.flow).unwrap_or(0),
                FlowLabelRule::PerFlow => {
                    let ports = if protocol == ipv6::next::TCP || protocol == ipv6::next::UDP {
                        l4.get(..4).unwrap_or(&[])
                    } else {
                        &[]
                    };
                    let h = keyed_hash(
                        host.flow_key,
                        &[&ip_bytes(host.addr), &ip_bytes(dst), &[protocol], ports],
                    );
                    u32::try_from(h & 0x000f_ffff).unwrap_or(0)
                }
                FlowLabelRule::PerConnection => {
                    let h = match flow_of {
                        Flow::Stateless => {
                            let what = match protocol {
                                ipv6::next::TCP | ipv6::next::UDP => l4.get(..4),
                                ipv6::next::ICMPV6 => l4.get(..2),
                                _ => None,
                            };
                            keyed_hash(
                                host.flow_key,
                                &[
                                    &ip_bytes(host.addr),
                                    &ip_bytes(dst),
                                    &[protocol],
                                    what.unwrap_or(&[]),
                                ],
                            )
                        }
                        Flow::Connection(id, generation) => keyed_hash(
                            host.flow_key,
                            &[b"connection", &id.to_be_bytes(), &generation.to_be_bytes()],
                        ),
                        Flow::Fresh => u64::from(rng.u32()),
                    };
                    u32::try_from(h & 0x000f_ffff).unwrap_or(0)
                }
                FlowLabelRule::Random => rng.u32() & 0x000f_ffff,
            };
            let header = ipv6::Ipv6Out {
                traffic_class: tclass,
                flow_label: flow,
                next_header: protocol,
                hop_limit: hop_override.unwrap_or(cls.hop_limit),
                src,
                dst: dst6,
            };
            match host
                .mtu6(dst, out.now)
                .filter(|m| l4.len().saturating_add(ipv6::HEADER_LEN) > usize::from(*m))
            {
                Some(mtu) => {
                    let id = rng.u32();
                    out.fragments(ipv6::fragments(&header, l4, mtu, id));
                }
                None => out.packet(ipv6::build(&header, l4)),
            }
        }
        _ => {}
    }
}

/// Builds and queues a TCP segment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_tcp(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    local: SocketAddr,
    remote: SocketAddr,
    seg: &SegOut,
    ov: Option<&IpOverride>,
    req: Option<ReqMeta>,
    flow_of: Flow,
) {
    let bytes = tcp::build(
        &TcpOut {
            src_port: local.port(),
            dst_port: remote.port(),
            seq: seg.seq,
            ack: seg.ack,
            x2: seg.x2,
            flags: seg.flags,
            window: seg.window,
            urgent: seg.urgent,
            options: &seg.options,
            payload: &seg.payload,
        },
        local.ip(),
        remote.ip(),
    );
    let ect = if seg.ect { 0x02 } else { 0 };
    emit_ip(
        host,
        rng,
        out,
        seg.class,
        ov,
        remote.ip(),
        ipv4::proto::TCP,
        &bytes,
        req,
        ect | seg.tos,
        None,
        flow_of,
    );
}

/// A stateless reply to a probe segment, per the persona.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tcp_stateless(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    class: ReplyClass,
    reply: &TcpReply,
    local: SocketAddr,
    remote: SocketAddr,
    probe: &TcpHeader,
    probe_opts: &ParsedOptions,
    probe_payload_len: usize,
    req: ReqMeta,
    flow: Flow,
) {
    let seq = match reply.seq {
        SeqRule::Zero => 0,
        SeqRule::ProbeAck => probe.ack,
        SeqRule::ProbeAckPlus1 => probe.ack.wrapping_add(1),
        SeqRule::Random => rng.u32(),
        SeqRule::Isn => host.isn.next(rng, now, local, remote),
    };
    let mut seg_len = u32::try_from(probe_payload_len).unwrap_or(0);
    if probe.flags.any(TcpFlags::SYN) {
        seg_len = seg_len.wrapping_add(1);
    }
    if probe.flags.any(TcpFlags::FIN) {
        seg_len = seg_len.wrapping_add(1);
    }
    let ack = match reply.ack {
        AckRule::Zero => 0,
        AckRule::ProbeSeq => probe.seq,
        AckRule::ProbeSeqPlus1 => probe.seq.wrapping_add(1),
        AckRule::ProbeSeqPlusLen => probe.seq.wrapping_add(seg_len),
        AckRule::ProbeAck => probe.ack,
        AckRule::Random => rng.u32(),
    };
    let persona = host.persona.clone();
    let ts_off = host.ts.offset(rng, local.ip(), remote.ip());
    let values = OptionValues {
        mss: host.own_mss(),
        window_scale: persona.tcp.syn_ack.window_scale,
        timestamp: (
            host.ts.value(now, ts_off),
            probe_opts.timestamp.map(|t| t.0).unwrap_or(0),
        ),
        sack_blocks: SackBlocks::default(),
    };
    let opts = layout_render_slots(reply.options.iter(), reply.padding, &values);
    let seg = SegOut {
        seq,
        ack,
        flags: reply.flags,
        window: reply.window,
        x2: reply.quirks.x2,
        urgent: urgent_value(reply.quirks.urgent, probe.urgent),
        options: opts.bytes,
        payload: reply.data.0.clone(),
        class,
        ect: false,
        tos: 0,
    };
    send_tcp(
        host,
        rng,
        out,
        local,
        remote,
        &seg,
        Some(&reply.ip),
        Some(req),
        flow,
    );
}

/// An ICMPv4 error (`kind`, `code`) quoting `packet` (the offending IP packet, header first)
/// per the persona's quoting rules. Returns whether it was sent (rate limits may refuse).
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp_error(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    kind: u8,
    code: u8,
    // The four bytes after the checksum when the message has a use for them (the pointer of a
    // parameter problem); else the persona's.
    rest: Option<[u8; 4]>,
    peer: IpAddr,
    packet: &[u8],
    req: ReqMeta,
) -> bool {
    let persona = host.persona.clone();
    let spec = &persona.icmp.unreachable;
    if let Some(rl) = host.unreach_rl.as_mut()
        && !rl.allow(now, peer)
    {
        out.event(NetEvent::Limit(LimitReached {
            kind: LimitKind::IcmpRate,
            peer: Some(peer),
        }));
        return false;
    }
    let ihl = packet
        .first()
        .map(|b| usize::from(b & 0x0f) * 4)
        .unwrap_or(20)
        .max(20);
    let limit = match spec.quote {
        QuoteRule::HeaderPlus { bytes } => ihl.saturating_add(usize::from(bytes)),
        QuoteRule::UpTo { max_reply_len } => usize::from(max_reply_len).saturating_sub(28),
    };
    let mut q = packet
        .get(..packet.len().min(limit))
        .unwrap_or(&[])
        .to_vec();
    let r = spec.returned;
    if q.len() >= 20 {
        apply16(&mut q, 2, r.total_length);
        apply16(&mut q, 4, r.id);
        let original = [q[10], q[11]];
        q[10] = 0;
        q[11] = 0;
        let header_end = ihl.min(q.len());
        let fresh = checksum::checksum(&q[..header_end]).to_be_bytes();
        let v = match r.ip_checksum {
            ChecksumRule::Echo => original,
            ChecksumRule::Zero => [0, 0],
            ChecksumRule::Recompute => fresh,
            ChecksumRule::Invalid => [!fresh[0], !fresh[1]],
        };
        q[10] = v[0];
        q[11] = v[1];
        let proto = q[9];
        if proto == ipv4::proto::UDP && q.len() >= ihl + 8 {
            let uck = ihl + 6;
            let original = [q[uck], q[uck + 1]];
            let fresh = recompute_udp(packet, ihl).unwrap_or(original);
            let v = match r.udp_checksum {
                ChecksumRule::Echo => original,
                ChecksumRule::Zero => [0, 0],
                ChecksumRule::Recompute => fresh,
                ChecksumRule::Invalid => [!fresh[0], !fresh[1]],
            };
            q[uck] = v[0];
            q[uck + 1] = v[1];
            if r.payload == PayloadIntegrity::Zero
                && let Some(rest) = q.get_mut(ihl + 8..)
            {
                rest.fill(0);
            }
        } else if r.payload == PayloadIntegrity::Zero
            && let Some(rest) = q.get_mut(ihl + 8..)
        {
            rest.fill(0);
        }
    }
    let rest = rest.unwrap_or_else(|| spec.unused.to_be_bytes());
    let msg = icmp::build(kind, code, rest, &q);
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpError,
        None,
        peer,
        ipv4::proto::ICMP,
        &msg,
        Some(req),
        0,
        None,
        Flow::Stateless,
    );
    true
}

fn apply16(buf: &mut [u8], at: usize, rule: FieldRule16) {
    let Some(f) = buf.get_mut(at..at + 2) else {
        return;
    };
    let v = u16::from_be_bytes([f[0], f[1]]);
    let n = match rule {
        FieldRule16::Echo => v,
        FieldRule16::ByteSwapped => v.swap_bytes(),
        FieldRule16::Zero => 0,
        FieldRule16::Fixed(x) => x,
        FieldRule16::Add(d) => {
            let w = i64::from(v).wrapping_add(i64::from(d)).rem_euclid(65_536);
            u16::try_from(w).unwrap_or(0)
        }
    };
    f.copy_from_slice(&n.to_be_bytes());
}

fn recompute_udp(packet: &[u8], ihl: usize) -> Option<[u8; 2]> {
    let ip = ipv4::parse(packet).ok()?;
    let seg = packet.get(ihl..)?;
    let mut d = seg.to_vec();
    if d.len() < 8 {
        return None;
    }
    d[6] = 0;
    d[7] = 0;
    let mut c = checksum::transport_checksum(
        IpAddr::V4(ip.header.src),
        IpAddr::V4(ip.header.dst),
        ipv4::proto::UDP,
        &d,
    );
    if c == 0 {
        c = 0xffff;
    }
    Some(c.to_be_bytes())
}

/// Data of an echo reply per `spec`, or `None` when the request is not answered.
fn echo_data(spec: &EchoSpec, msg: &icmp::IcmpMessage<'_>) -> Option<(u8, Vec<u8>)> {
    if !spec.respond || (msg.code != 0 && !spec.respond_to_nonzero_code) {
        return None;
    }
    if let Some(max) = spec.max_request_payload
        && msg.data.len() > usize::from(max)
    {
        return None;
    }
    let code = match spec.code {
        CodeRule::Zero => 0,
        CodeRule::Echo => msg.code,
        CodeRule::Fixed(v) => v,
    };
    let data: Vec<u8> = match spec.payload {
        PayloadRule::Echo => msg.data.to_vec(),
        PayloadRule::Truncate { max } => msg
            .data
            .get(..msg.data.len().min(usize::from(max)))
            .unwrap_or(&[])
            .to_vec(),
        PayloadRule::Zero => vec![0; msg.data.len()],
        PayloadRule::Empty => Vec::new(),
    };
    Some((code, data))
}

/// Echo reply per the persona. Returns whether one was sent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp_echo_reply(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    peer: IpAddr,
    msg: &icmp::IcmpMessage<'_>,
    req: ReqMeta,
) -> bool {
    let persona = host.persona.clone();
    let Some((code, data)) = echo_data(&persona.icmp.echo, msg) else {
        return false;
    };
    if let Some(rl) = host.echo_rl.as_mut()
        && !rl.allow(now, peer)
    {
        out.event(NetEvent::Limit(LimitReached {
            kind: LimitKind::IcmpRate,
            peer: Some(peer),
        }));
        return false;
    }
    let reply = icmp::build(icmp::kind::ECHO_REPLY, code, msg.rest, &data);
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpEchoReply,
        None,
        peer,
        ipv4::proto::ICMP,
        &reply,
        Some(req),
        0,
        None,
        Flow::Stateless,
    );
    true
}

/// Timestamp or address-mask reply.
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp_info_reply(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    peer: IpAddr,
    kind: u8,
    rest: [u8; 4],
    data: &[u8],
    req: ReqMeta,
) {
    let reply = icmp::build(kind, 0, rest, data);
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpInfoReply,
        None,
        peer,
        ipv4::proto::ICMP,
        &reply,
        Some(req),
        0,
        None,
        Flow::Stateless,
    );
}

/// A UDP datagram from a service.
pub(crate) fn send_udp(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    local: SocketAddr,
    remote: SocketAddr,
    payload: &[u8],
) {
    let d = udp::build(
        local.port(),
        remote.port(),
        payload,
        local.ip(),
        remote.ip(),
    );
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::Udp,
        None,
        remote.ip(),
        ipv4::proto::UDP,
        &d,
        None,
        0,
        None,
        Flow::Stateless,
    );
}

// ---------------------------------------------------------------------------------------------
// ICMPv6
// ---------------------------------------------------------------------------------------------

/// An ICMPv6 error quoting as much of `packet` as fits in the persona's maximum error size.
/// Returns whether it was sent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp6_error(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    kind: u8,
    code: u8,
    rest: Option<[u8; 4]>,
    peer: IpAddr,
    packet: &[u8],
    req: ReqMeta,
) -> bool {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (host.addr, peer) else {
        return false;
    };
    let persona = host.persona.clone();
    let Some(v6) = persona.ipv6.as_ref() else {
        return false;
    };
    if let Some(rl) = host.err6_rl.as_mut()
        && !rl.allow(now, peer)
    {
        out.event(NetEvent::Limit(LimitReached {
            kind: LimitKind::IcmpRate,
            peer: Some(peer),
        }));
        return false;
    }
    let room = usize::from(v6.errors.max_reply_len).saturating_sub(ipv6::HEADER_LEN + 8);
    let q = packet.get(..packet.len().min(room)).unwrap_or(&[]);
    let rest = rest.unwrap_or(v6.errors.unused.to_be_bytes());
    let msg = icmp6::build(src, dst, kind, code, rest, q);
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpError,
        None,
        peer,
        ipv6::next::ICMPV6,
        &msg,
        Some(req),
        0,
        None,
        Flow::Stateless,
    );
    true
}

/// ICMPv6 echo reply per the persona's IPv6 echo rules. Returns whether one was sent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp6_echo_reply(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    peer: IpAddr,
    msg: &icmp::IcmpMessage<'_>,
    req: ReqMeta,
) -> bool {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (host.addr, peer) else {
        return false;
    };
    let persona = host.persona.clone();
    let Some(v6) = persona.ipv6.as_ref() else {
        return false;
    };
    let Some((code, data)) = echo_data(&v6.echo, msg) else {
        return false;
    };
    if let Some(rl) = host.echo6_rl.as_mut()
        && !rl.allow(now, peer)
    {
        out.event(NetEvent::Limit(LimitReached {
            kind: LimitKind::IcmpRate,
            peer: Some(peer),
        }));
        return false;
    }
    let reply = icmp6::build(src, dst, icmp6::kind::ECHO_REPLY, code, msg.rest, &data);
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpEchoReply,
        None,
        peer,
        ipv6::next::ICMPV6,
        &reply,
        Some(req),
        0,
        None,
        Flow::Stateless,
    );
    true
}

/// Neighbour advertisement answering `ns` from `peer` (the unspecified address for duplicate
/// address detection, answered to all nodes). Hop limit 255 (RFC 4861 §7.1.2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn neighbor_advert(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    spec: &NeighborSpec,
    peer: Ipv6Addr,
    ns: &Solicitation,
    multicast: bool,
    req: ReqMeta,
) {
    let IpAddr::V6(src) = host.addr else {
        return;
    };
    let dad = peer.is_unspecified();
    let dst = if dad {
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)
    } else {
        peer
    };
    // Linux leaves the override flag and the address option out of a unicast reply.
    let bare = spec.bare_unicast_reply && !multicast && !dad;
    let link_address = spec.link_address.as_ref().filter(|_| !bare);
    let (rest, data) = icmp6::advertisement(
        spec.router,
        !dad,
        spec.override_flag && !bare,
        ns.target,
        link_address.map(|l| l.0.as_slice()),
    );
    let msg = icmp6::build(
        src,
        dst,
        icmp6::kind::NEIGHBOR_ADVERTISEMENT,
        0,
        rest,
        &data,
    );
    emit_ip(
        host,
        rng,
        out,
        ReplyClass::IcmpInfoReply,
        None,
        IpAddr::V6(dst),
        ipv6::next::ICMPV6,
        &msg,
        Some(req),
        0,
        Some(255),
        Flow::Stateless,
    );
}
