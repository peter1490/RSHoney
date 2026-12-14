//! Emission: IP header fields per reply class, stateless TCP replies, ICMP replies and errors.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;

use super::conn::{SegOut, urgent_value};
use super::{Host, Output};
use crate::events::{LimitKind, LimitReached, NetEvent};
use crate::generators::Rng;
use crate::persona::{
    AckRule, ChecksumRule, CodeRule, DfRule, FieldRule16, IpOverride, OptionValues,
    PayloadIntegrity, PayloadRule, QuoteRule, ReplyClass, SeqRule, TcpReply, TosRule,
    layout_render_slots,
};
use crate::wire::tcp::{self, ParsedOptions, TcpFlags, TcpHeader, TcpOut};
use crate::wire::{checksum, icmp, ipv4, udp};

/// IP-level facts about the packet being answered.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReqMeta {
    pub df: bool,
    pub tos: u8,
    pub id: Option<u16>,
}

/// Resolved IP-level fields of one class.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClassIp {
    pub ttl: u8,
    pub df: DfRule,
    pub tos: TosRule,
    pub id_gen: usize,
}

impl Host {
    /// Fields for `class`, with an optional per-reply override.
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
        } else if !self.transmit_limited {
            self.transmit_limited = true;
            self.event(NetEvent::Limit(LimitReached {
                kind: LimitKind::Transmit,
                peer: None,
            }));
        }
    }
}

/// Wraps an L4 payload in an IP header for `class` and queues it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_ip(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    cls: ClassIp,
    dst: IpAddr,
    protocol: u8,
    l4: &[u8],
    req: Option<ReqMeta>,
    tos_or: u8,
) {
    let (IpAddr::V4(src), IpAddr::V4(dst4)) = (host.addr, dst) else {
        return;
    };
    let req_df = req.map(|r| r.df);
    let df = match cls.df {
        DfRule::Set => true,
        DfRule::Clear => false,
        DfRule::Echo => req_df.unwrap_or(false),
        DfRule::Invert => !req_df.unwrap_or(false),
    };
    let tos = match cls.tos {
        TosRule::Zero => 0,
        TosRule::Echo => req.map(|r| r.tos).unwrap_or(0),
        TosRule::Fixed(v) => v,
    } | tos_or;
    let id = match host.gens.get_mut(cls.id_gen) {
        Some(g) => g.next(rng, dst, req.and_then(|r| r.id)),
        None => 0,
    };
    let pkt = ipv4::build(
        &ipv4::Ipv4Out {
            tos,
            id,
            df,
            ttl: cls.ttl,
            protocol,
            src,
            dst: dst4,
        },
        l4,
    );
    out.packet(pkt);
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
    let cls = host.class_ip(seg.class, ov);
    let ect = if seg.ect { 0x02 } else { 0 };
    emit_ip(
        host,
        rng,
        out,
        cls,
        remote.ip(),
        ipv4::proto::TCP,
        &bytes,
        req,
        ect,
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
        mss: persona.tcp.syn_ack.mss.value,
        window_scale: persona.tcp.syn_ack.window_scale,
        timestamp: (
            host.ts.value(now, ts_off),
            probe_opts.timestamp.map(|t| t.0).unwrap_or(0),
        ),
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
    );
}

/// Destination unreachable quoting `packet` (the offending IP packet, header first).
/// Returns whether it was sent (rate limits may refuse).
#[allow(clippy::too_many_arguments)]
pub(crate) fn icmp_unreachable(
    host: &mut Host,
    rng: &mut Rng,
    out: &mut Output,
    now: Duration,
    code: u8,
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
    let msg = icmp::build(
        icmp::kind::DEST_UNREACHABLE,
        code,
        spec.unused.to_be_bytes(),
        &q,
    );
    let cls = host.class_ip(ReplyClass::IcmpError, None);
    emit_ip(
        host,
        rng,
        out,
        cls,
        peer,
        ipv4::proto::ICMP,
        &msg,
        Some(req),
        0,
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
    let e = &persona.icmp.echo;
    if !e.respond || (msg.code != 0 && !e.respond_to_nonzero_code) {
        return false;
    }
    if let Some(max) = e.max_request_payload
        && msg.data.len() > usize::from(max)
    {
        return false;
    }
    if let Some(rl) = host.echo_rl.as_mut()
        && !rl.allow(now, peer)
    {
        out.event(NetEvent::Limit(LimitReached {
            kind: LimitKind::IcmpRate,
            peer: Some(peer),
        }));
        return false;
    }
    let code = match e.code {
        CodeRule::Zero => 0,
        CodeRule::Echo => msg.code,
        CodeRule::Fixed(v) => v,
    };
    let data: Vec<u8> = match e.payload {
        PayloadRule::Echo => msg.data.to_vec(),
        PayloadRule::Truncate { max } => msg
            .data
            .get(..msg.data.len().min(usize::from(max)))
            .unwrap_or(&[])
            .to_vec(),
        PayloadRule::Zero => vec![0; msg.data.len()],
        PayloadRule::Empty => Vec::new(),
    };
    let reply = icmp::build(icmp::kind::ECHO_REPLY, code, msg.rest, &data);
    let cls = host.class_ip(ReplyClass::IcmpEchoReply, None);
    emit_ip(
        host,
        rng,
        out,
        cls,
        peer,
        ipv4::proto::ICMP,
        &reply,
        Some(req),
        0,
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
    let cls = host.class_ip(ReplyClass::IcmpInfoReply, None);
    emit_ip(
        host,
        rng,
        out,
        cls,
        peer,
        ipv4::proto::ICMP,
        &reply,
        Some(req),
        0,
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
    let cls = host.class_ip(ReplyClass::Udp, None);
    emit_ip(
        host,
        rng,
        out,
        cls,
        remote.ip(),
        ipv4::proto::UDP,
        &d,
        None,
        0,
    );
}
