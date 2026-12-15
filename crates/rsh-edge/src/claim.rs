//! Claiming on-link decoy addresses: ARP (IPv4) and neighbour discovery (IPv6), sans-IO.
//!
//! Only the addresses listed in `claim.addresses` are ever answered for, and only after a
//! probe found nobody else using them (RFC 5227 ARP probes; IPv6 duplicate address
//! detection). If another host answers for a claimed address later, the sensor **stops
//! claiming it** and reports an [`EdgeEvent::AddressConflict`]: on a production network the
//! real host wins, always.
//!
//! The sensor never assigns decoy addresses to its kernel: these answers come from user space,
//! so the kernel keeps treating decoy addresses as foreign (and the nftables drop keeps it from
//! seeing their packets at all).
//!
//! The decoy's link-layer address is the sensor's interface MAC; its vendor prefix is visible
//! to on-link observers (topology T3), see the crate README.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::config::ClaimConfig;
use crate::event::{ConflictPhase, EdgeEvent};
use crate::packet::internet_checksum;

/// Ethernet broadcast.
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
/// Size of an Ethernet/IPv4 ARP payload.
pub const ARP_LEN: usize = 28;
const ICMPV6: u8 = 58;
const ND_NS: u8 = 135;
const ND_NA: u8 = 136;
/// Time between runtime-conflict reports for the same address.
const CONFLICT_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Formats a MAC address.
pub fn mac_string(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Solicited-node multicast address of `addr` (ff02::1:ffXX:XXXX).
pub fn solicited_node(addr: Ipv6Addr) -> Ipv6Addr {
    let o = addr.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    )
}

/// Ethernet multicast MAC of an IPv6 multicast address (33:33 + low 32 bits).
pub fn multicast_mac(addr: Ipv6Addr) -> [u8; 6] {
    let o = addr.octets();
    [0x33, 0x33, o[12], o[13], o[14], o[15]]
}

/// A parsed Ethernet/IPv4 ARP payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    pub oper: u16,
    pub sha: [u8; 6],
    pub spa: Ipv4Addr,
    pub tha: [u8; 6],
    pub tpa: Ipv4Addr,
}

impl Arp {
    /// Parses an ARP payload (no link header). `None` unless it is Ethernet/IPv4.
    pub fn parse(b: &[u8]) -> Option<Arp> {
        let get6 = |at: usize| -> Option<[u8; 6]> { b.get(at..at + 6)?.try_into().ok() };
        let get4 = |at: usize| -> Option<Ipv4Addr> {
            let a: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
            Some(Ipv4Addr::from(a))
        };
        if b.get(0..6)? != [0, 1, 8, 0, 6, 4] {
            return None;
        }
        Some(Arp {
            oper: u16::from_be_bytes([*b.get(6)?, *b.get(7)?]),
            sha: get6(8)?,
            spa: get4(14)?,
            tha: get6(18)?,
            tpa: get4(24)?,
        })
    }

    /// Serialises the payload.
    pub fn encode(&self) -> [u8; ARP_LEN] {
        let mut out = [0u8; ARP_LEN];
        let mut v = Vec::with_capacity(ARP_LEN);
        v.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
        v.extend_from_slice(&self.oper.to_be_bytes());
        v.extend_from_slice(&self.sha);
        v.extend_from_slice(&self.spa.octets());
        v.extend_from_slice(&self.tha);
        v.extend_from_slice(&self.tpa.octets());
        out.copy_from_slice(&v);
        out
    }
}

/// A parsed neighbour solicitation or advertisement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nd {
    pub kind: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub target: Ipv6Addr,
    /// Source (NS) or target (NA) link-layer address option.
    pub lladdr: Option<[u8; 6]>,
}

impl Nd {
    /// Parses an IPv6 packet carrying NS or NA directly after the fixed header, with hop
    /// limit 255 and a valid checksum (RFC 4861 §7.1.1). `None` otherwise.
    pub fn parse(p: &[u8]) -> Option<Nd> {
        if p.first()? >> 4 != 6 || *p.get(6)? != ICMPV6 || *p.get(7)? != 255 {
            return None;
        }
        let plen = usize::from(u16::from_be_bytes([*p.get(4)?, *p.get(5)?]));
        let icmp = p.get(40..40usize.checked_add(plen)?)?;
        let kind = *icmp.first()?;
        if (kind != ND_NS && kind != ND_NA) || *icmp.get(1)? != 0 || icmp.len() < 24 {
            return None;
        }
        let src: [u8; 16] = p.get(8..24)?.try_into().ok()?;
        let dst: [u8; 16] = p.get(24..40)?.try_into().ok()?;
        let (src, dst) = (Ipv6Addr::from(src), Ipv6Addr::from(dst));
        if icmpv6_checksum(src, dst, icmp) != 0 {
            return None;
        }
        let target: [u8; 16] = icmp.get(8..24)?.try_into().ok()?;
        let want_opt = if kind == ND_NS { 1 } else { 2 };
        let mut lladdr = None;
        let mut off = 24usize;
        while let (Some(t), Some(l)) = (icmp.get(off), icmp.get(off + 1)) {
            let len = usize::from(*l) * 8;
            if len == 0 {
                return None;
            }
            if *t == want_opt && len == 8 {
                lladdr = icmp.get(off + 2..off + 8).and_then(|m| m.try_into().ok());
            }
            off = off.checked_add(len)?;
        }
        Some(Nd {
            kind,
            src,
            dst,
            target: Ipv6Addr::from(target),
            lladdr,
        })
    }
}

/// ICMPv6 checksum over the pseudo-header and `icmp` (0 when verifying a correct message).
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> u16 {
    let len = u32::try_from(icmp.len()).unwrap_or(u32::MAX).to_be_bytes();
    internet_checksum(&[&src.octets(), &dst.octets(), &len, &[0, 0, 0, ICMPV6], icmp])
}

/// Builds an IPv6 NS or NA packet with hop limit 255 and a correct checksum.
pub fn build_nd(
    kind: u8,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    flags: u8,
    target: Ipv6Addr,
    lladdr: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut icmp = vec![kind, 0, 0, 0, flags, 0, 0, 0];
    icmp.extend_from_slice(&target.octets());
    if let Some(mac) = lladdr {
        icmp.push(if kind == ND_NS { 1 } else { 2 });
        icmp.push(1);
        icmp.extend_from_slice(&mac);
    }
    let c = icmpv6_checksum(src, dst, &icmp);
    if let Some(slot) = icmp.get_mut(2..4) {
        slot.copy_from_slice(&c.to_be_bytes());
    }
    let plen = u16::try_from(icmp.len()).unwrap_or(0);
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&plen.to_be_bytes());
    p.push(ICMPV6);
    p.push(255);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&icmp);
    p
}

/// A frame the runtime must send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimFrame {
    /// An ARP payload to `dest_mac` (EtherType 0x0806).
    Arp {
        dest_mac: [u8; 6],
        payload: [u8; ARP_LEN],
    },
    /// An IPv6 packet to `dest_mac` (EtherType 0x86dd).
    Ipv6 { dest_mac: [u8; 6], packet: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Probing {
        sent: u8,
        next_at: Duration,
    },
    Claimed {
        last_conflict_report: Option<Duration>,
    },
    Released,
}

/// The claims of one interface.
#[derive(Clone, Debug)]
pub struct Claims {
    mac: [u8; 6],
    cfg: ClaimConfig,
    states: BTreeMap<IpAddr, State>,
}

impl Claims {
    /// Starts probing every configured address at `now`. `mac` is the interface address.
    pub fn new(cfg: ClaimConfig, mac: [u8; 6], now: Duration) -> Self {
        let states = cfg
            .addresses
            .iter()
            .map(|a| {
                (
                    *a,
                    State::Probing {
                        sent: 0,
                        next_at: now,
                    },
                )
            })
            .collect();
        Self { mac, cfg, states }
    }

    /// Addresses currently claimed.
    pub fn claimed(&self) -> Vec<IpAddr> {
        self.states
            .iter()
            .filter(|(_, s)| matches!(s, State::Claimed { .. }))
            .map(|(a, _)| *a)
            .collect()
    }

    /// True while some address is still being probed.
    pub fn probing(&self) -> bool {
        self.states
            .values()
            .any(|s| matches!(s, State::Probing { .. }))
    }

    /// IPv6 multicast groups the interface must receive (solicited-node of each address).
    pub fn multicast_groups(&self) -> Vec<[u8; 6]> {
        self.states
            .keys()
            .filter_map(|a| match a {
                IpAddr::V6(v6) => Some(multicast_mac(solicited_node(*v6))),
                IpAddr::V4(_) => None,
            })
            .collect()
    }

    fn conflict(
        &mut self,
        addr: IpAddr,
        other: [u8; 6],
        now: Duration,
        events: &mut Vec<EdgeEvent>,
    ) {
        let Some(state) = self.states.get_mut(&addr) else {
            return;
        };
        match *state {
            State::Probing { .. } => {
                *state = State::Released;
                events.push(EdgeEvent::AddressConflict {
                    address: addr,
                    other_mac: mac_string(&other),
                    phase: ConflictPhase::Probe,
                });
            }
            State::Claimed {
                last_conflict_report,
            } => {
                let report = last_conflict_report
                    .is_none_or(|t| now.saturating_sub(t) >= CONFLICT_REPORT_INTERVAL);
                *state = State::Released;
                if report {
                    events.push(EdgeEvent::AddressConflict {
                        address: addr,
                        other_mac: mac_string(&other),
                        phase: ConflictPhase::Runtime,
                    });
                }
            }
            State::Released => {}
        }
    }

    /// Handles an ARP payload received from `src_mac`.
    pub fn on_arp(
        &mut self,
        now: Duration,
        src_mac: [u8; 6],
        payload: &[u8],
        out: &mut Vec<ClaimFrame>,
        events: &mut Vec<EdgeEvent>,
    ) {
        let Some(arp) = Arp::parse(payload) else {
            return;
        };
        if arp.sha == self.mac || src_mac == self.mac {
            return;
        }
        // Someone else uses a claimed address as its own (reply, announcement, request).
        if self.states.contains_key(&IpAddr::V4(arp.spa)) {
            self.conflict(IpAddr::V4(arp.spa), arp.sha, now, events);
            return;
        }
        // Another host probing for an address we are probing: conflict (RFC 5227 §2.1.1).
        if arp.oper == 1
            && arp.spa.is_unspecified()
            && let Some(State::Probing { .. }) = self.states.get(&IpAddr::V4(arp.tpa))
        {
            self.conflict(IpAddr::V4(arp.tpa), arp.sha, now, events);
            return;
        }
        if arp.oper == 1
            && matches!(
                self.states.get(&IpAddr::V4(arp.tpa)),
                Some(State::Claimed { .. })
            )
        {
            let reply = Arp {
                oper: 2,
                sha: self.mac,
                spa: arp.tpa,
                tha: arp.sha,
                tpa: arp.spa,
            };
            out.push(ClaimFrame::Arp {
                dest_mac: src_mac,
                payload: reply.encode(),
            });
        }
    }

    /// Handles an IPv6 packet that may be neighbour discovery, received from `src_mac`.
    /// Returns true when it was neighbour discovery for a claimed address (the caller must
    /// then not forward it to the farm).
    pub fn on_ipv6(
        &mut self,
        now: Duration,
        src_mac: [u8; 6],
        packet: &[u8],
        out: &mut Vec<ClaimFrame>,
        events: &mut Vec<EdgeEvent>,
    ) -> bool {
        let Some(nd) = Nd::parse(packet) else {
            return false;
        };
        if src_mac == self.mac || nd.lladdr == Some(self.mac) {
            return false;
        }
        let target = IpAddr::V6(nd.target);
        let Some(state) = self.states.get(&target).copied() else {
            return false;
        };
        let other = nd.lladdr.unwrap_or(src_mac);
        match nd.kind {
            ND_NA => self.conflict(target, other, now, events),
            ND_NS if nd.src.is_unspecified() => match state {
                // Another host's duplicate address detection for our address.
                State::Probing { .. } => self.conflict(target, other, now, events),
                State::Claimed { .. } => {
                    let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
                    out.push(ClaimFrame::Ipv6 {
                        dest_mac: multicast_mac(all_nodes),
                        packet: build_nd(
                            ND_NA,
                            nd.target,
                            all_nodes,
                            0x20,
                            nd.target,
                            Some(self.mac),
                        ),
                    });
                }
                State::Released => {}
            },
            ND_NS => {
                if let State::Claimed { .. } = state {
                    // Solicited, override.
                    out.push(ClaimFrame::Ipv6 {
                        dest_mac: nd.lladdr.unwrap_or(src_mac),
                        packet: build_nd(ND_NA, nd.target, nd.src, 0x60, nd.target, Some(self.mac)),
                    });
                }
            }
            _ => return false,
        }
        true
    }

    /// Sends probes and announcements as they fall due.
    pub fn tick(&mut self, now: Duration, out: &mut Vec<ClaimFrame>, events: &mut Vec<EdgeEvent>) {
        let interval = Duration::from_millis(u64::from(self.cfg.probe_interval_ms));
        let wait = Duration::from_millis(u64::from(self.cfg.probe_wait_ms));
        let count = self.cfg.probe_count.max(1);
        let mac = self.mac;
        let announce = self.cfg.announce;
        for (addr, state) in self.states.iter_mut() {
            let State::Probing { sent, next_at } = *state else {
                continue;
            };
            if now < next_at {
                continue;
            }
            if sent < count {
                out.push(probe_frame(*addr, mac));
                let next = if sent + 1 < count { interval } else { wait };
                *state = State::Probing {
                    sent: sent + 1,
                    next_at: now.saturating_add(next),
                };
            } else {
                *state = State::Claimed {
                    last_conflict_report: None,
                };
                events.push(EdgeEvent::AddressClaimed { address: *addr });
                if announce {
                    out.push(announce_frame(*addr, mac));
                }
            }
        }
    }
}

fn probe_frame(addr: IpAddr, mac: [u8; 6]) -> ClaimFrame {
    match addr {
        IpAddr::V4(a) => ClaimFrame::Arp {
            dest_mac: BROADCAST_MAC,
            payload: Arp {
                oper: 1,
                sha: mac,
                spa: Ipv4Addr::UNSPECIFIED,
                tha: [0; 6],
                tpa: a,
            }
            .encode(),
        },
        IpAddr::V6(a) => {
            let group = solicited_node(a);
            ClaimFrame::Ipv6 {
                dest_mac: multicast_mac(group),
                packet: build_nd(ND_NS, Ipv6Addr::UNSPECIFIED, group, 0, a, None),
            }
        }
    }
}

fn announce_frame(addr: IpAddr, mac: [u8; 6]) -> ClaimFrame {
    match addr {
        IpAddr::V4(a) => ClaimFrame::Arp {
            dest_mac: BROADCAST_MAC,
            payload: Arp {
                oper: 1,
                sha: mac,
                spa: a,
                tha: [0; 6],
                tpa: a,
            }
            .encode(),
        },
        IpAddr::V6(a) => {
            let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
            ClaimFrame::Ipv6 {
                dest_mac: multicast_mac(all_nodes),
                packet: build_nd(ND_NA, a, all_nodes, 0x20, a, Some(mac)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    const THEIRS: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

    fn cfg(addrs: &[&str]) -> ClaimConfig {
        ClaimConfig {
            addresses: addrs.iter().map(|a| a.parse().expect("ip")).collect(),
            probe_count: 2,
            probe_interval_ms: 100,
            probe_wait_ms: 200,
            announce: true,
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn settle(c: &mut Claims) -> (Vec<ClaimFrame>, Vec<EdgeEvent>) {
        let mut out = Vec::new();
        let mut ev = Vec::new();
        for t in (0..=1000).step_by(50) {
            c.tick(ms(t), &mut out, &mut ev);
        }
        (out, ev)
    }

    #[test]
    fn probes_then_claims_and_answers_arp() {
        let mut c = Claims::new(cfg(&["10.9.0.100"]), OURS, ms(0));
        let (out, ev) = settle(&mut c);
        // Two probes (sender 0.0.0.0) then one announcement.
        let arps: Vec<Arp> = out
            .iter()
            .filter_map(|f| match f {
                ClaimFrame::Arp { payload, .. } => Arp::parse(payload),
                ClaimFrame::Ipv6 { .. } => None,
            })
            .collect();
        assert_eq!(arps.len(), 3);
        assert!(arps[0].spa.is_unspecified() && arps[1].spa.is_unspecified());
        assert_eq!(arps[2].spa, arps[2].tpa);
        assert_eq!(
            ev,
            vec![EdgeEvent::AddressClaimed {
                address: "10.9.0.100".parse().expect("ip")
            }]
        );
        // A request for the claimed address gets a reply to the requester.
        let req = Arp {
            oper: 1,
            sha: THEIRS,
            spa: "10.9.0.2".parse().expect("ip"),
            tha: [0; 6],
            tpa: "10.9.0.100".parse().expect("ip"),
        };
        let mut out = Vec::new();
        let mut ev = Vec::new();
        c.on_arp(ms(2000), THEIRS, &req.encode(), &mut out, &mut ev);
        let Some(ClaimFrame::Arp { dest_mac, payload }) = out.first() else {
            panic!("no reply");
        };
        assert_eq!(*dest_mac, THEIRS);
        let rep = Arp::parse(payload).expect("arp");
        assert_eq!(
            (rep.oper, rep.sha, rep.spa, rep.tpa),
            (2, OURS, req.tpa, req.spa)
        );
        // A request for an unclaimed address gets nothing.
        let mut other = req;
        other.tpa = "10.9.0.101".parse().expect("ip");
        out.clear();
        c.on_arp(ms(2000), THEIRS, &other.encode(), &mut out, &mut ev);
        assert!(out.is_empty());
    }

    #[test]
    fn refuses_to_claim_an_address_in_use() {
        let mut c = Claims::new(cfg(&["10.9.0.100"]), OURS, ms(0));
        let mut out = Vec::new();
        let mut ev = Vec::new();
        c.tick(ms(0), &mut out, &mut ev);
        let reply = Arp {
            oper: 2,
            sha: THEIRS,
            spa: "10.9.0.100".parse().expect("ip"),
            tha: OURS,
            tpa: Ipv4Addr::UNSPECIFIED,
        };
        c.on_arp(ms(10), THEIRS, &reply.encode(), &mut out, &mut ev);
        let (_, later) = settle(&mut c);
        assert!(later.is_empty(), "never claimed: {later:?}");
        assert!(c.claimed().is_empty());
        assert!(matches!(
            ev.as_slice(),
            [EdgeEvent::AddressConflict {
                phase: ConflictPhase::Probe,
                ..
            }]
        ));
    }

    #[test]
    fn runtime_conflict_releases_the_address() {
        let mut c = Claims::new(cfg(&["10.9.0.100"]), OURS, ms(0));
        settle(&mut c);
        let garp = Arp {
            oper: 1,
            sha: THEIRS,
            spa: "10.9.0.100".parse().expect("ip"),
            tha: [0; 6],
            tpa: "10.9.0.100".parse().expect("ip"),
        };
        let mut out = Vec::new();
        let mut ev = Vec::new();
        c.on_arp(ms(5000), THEIRS, &garp.encode(), &mut out, &mut ev);
        assert!(matches!(
            ev.as_slice(),
            [EdgeEvent::AddressConflict {
                phase: ConflictPhase::Runtime,
                ..
            }]
        ));
        assert!(c.claimed().is_empty());
    }

    #[test]
    fn neighbour_discovery_claim() {
        let addr: Ipv6Addr = "fd00:9::100".parse().expect("ip");
        let mut c = Claims::new(cfg(&["fd00:9::100"]), OURS, ms(0));
        assert_eq!(
            c.multicast_groups(),
            vec![[0x33, 0x33, 0xff, 0, 0x01, 0x00]]
        );
        let (out, ev) = settle(&mut c);
        // DAD probes: NS from :: to the solicited-node group, valid checksum.
        let ClaimFrame::Ipv6 { dest_mac, packet } = &out[0] else {
            panic!("expected ND");
        };
        assert_eq!(*dest_mac, [0x33, 0x33, 0xff, 0, 0x01, 0x00]);
        let nd = Nd::parse(packet).expect("valid NS");
        assert_eq!(
            (nd.kind, nd.src, nd.target),
            (ND_NS, Ipv6Addr::UNSPECIFIED, addr)
        );
        assert_eq!(ev.len(), 1);
        // A solicitation from a neighbour gets a solicited NA with our MAC.
        let client: Ipv6Addr = "fd00:9::2".parse().expect("ip");
        let ns = build_nd(ND_NS, client, solicited_node(addr), 0, addr, Some(THEIRS));
        let mut out = Vec::new();
        let mut ev = Vec::new();
        assert!(c.on_ipv6(ms(3000), THEIRS, &ns, &mut out, &mut ev));
        let ClaimFrame::Ipv6 { dest_mac, packet } = &out[0] else {
            panic!("expected NA");
        };
        assert_eq!(*dest_mac, THEIRS);
        let na = Nd::parse(packet).expect("valid NA");
        assert_eq!(
            (na.kind, na.src, na.dst, na.target, na.lladdr),
            (ND_NA, addr, client, addr, Some(OURS))
        );
        // An advertisement from someone else is a runtime conflict.
        let na_other = build_nd(ND_NA, addr, client, 0x20, addr, Some(THEIRS));
        c.on_ipv6(ms(4000), THEIRS, &na_other, &mut out, &mut ev);
        assert!(matches!(
            ev.last(),
            Some(EdgeEvent::AddressConflict {
                phase: ConflictPhase::Runtime,
                ..
            })
        ));
        // Bad checksum or hop limit: ignored.
        let mut bad = ns.clone();
        bad[7] = 64;
        assert!(Nd::parse(&bad).is_none());
    }

    #[test]
    fn parsers_never_panic() {
        for n in 0..80 {
            let junk = vec![0x60u8; n];
            let _ = Nd::parse(&junk);
            let _ = Arp::parse(&junk);
        }
    }
}
