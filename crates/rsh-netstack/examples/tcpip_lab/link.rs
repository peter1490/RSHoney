//! A packet socket the prober talks through.
//!
//! The prober uses source addresses that no interface owns, one per conversation, so that its
//! own kernel never answers what comes back (no reset, no ICMP). On an Ethernet link it answers
//! the ARP requests and neighbour solicitations for those addresses itself; on a TUN link there
//! is nothing below IP.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::{
    AddressFamily, LinkAddr, MsgFlags, SockFlag, SockProtocol, SockType, bind, recv, recvfrom,
    send, sendto, socket,
};
use rsh_netstack::wire::{icmp6, ipv6};

const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86dd;

pub type Inbox = Receiver<(Instant, Vec<u8>)>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct State {
    peer_mac: Option<[u8; 6]>,
    inboxes: HashMap<IpAddr, Sender<(Instant, Vec<u8>)>>,
}

/// The link address of a device that has none of its own: that of a packet seen on it, caused
/// by sending a datagram towards `target`.
fn device_address(fd: &OwnedFd, interface: &str, target: Ipv4Addr) -> io::Result<LinkAddr> {
    let index = usize::try_from(if_nametoindex(interface)?).unwrap_or(usize::MAX);
    let wake = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let mut buf = [0u8; 2048];
    for _ in 0..200 {
        wake.send_to(b"wake", (target, 9))?;
        if let (_, Some(a)) = recvfrom::<LinkAddr>(fd.as_raw_fd(), &mut buf)?
            && a.ifindex() == index
        {
            return Ok(a);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("nothing seen on {interface}"),
    ))
}

/// A link to the system under observation.
pub struct Link {
    fd: OwnedFd,
    /// Our hardware address; absent on a raw-IP (TUN) link.
    mac: Option<[u8; 6]>,
    /// A TUN device has no link address to bind to: the socket stays unbound, packets of other
    /// interfaces are dropped, and packets are sent to this address.
    device: Option<LinkAddr>,
    state: Mutex<State>,
}

impl Link {
    /// Opens `interface`. `target` is resolved to a hardware address on an Ethernet link.
    pub fn open(interface: &str, ethernet: bool, target: Ipv4Addr) -> io::Result<Arc<Link>> {
        let fd = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::empty(),
            SockProtocol::EthAll,
        )?;
        let mut address = None;
        let mut mac = None;
        for ifa in getifaddrs()? {
            if ifa.interface_name != interface {
                continue;
            }
            if let Some(a) = ifa.address
                && let Some(l) = a.as_link_addr()
            {
                mac = l.addr();
                address = Some(*l);
            }
        }
        let mut device = None;
        match address {
            Some(address) => bind(fd.as_raw_fd(), &address)?,
            None if ethernet => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no interface {interface}"),
                ));
            }
            None => device = Some(device_address(&fd, interface, target)?),
        }
        // A large receive buffer: bursts of data segments must not be lost.
        nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::RcvBuf, &(8 << 20))?;
        let link = Arc::new(Link {
            fd,
            mac: if ethernet { mac } else { None },
            device,
            state: Mutex::new(State {
                peer_mac: None,
                inboxes: HashMap::new(),
            }),
        });
        let reader = link.clone();
        std::thread::spawn(move || reader.read_loop());
        if ethernet {
            link.resolve(target)?;
        }
        Ok(link)
    }

    /// Whether frames carry Ethernet headers.
    pub fn ethernet(&self) -> bool {
        self.mac.is_some()
    }

    /// Packets sent to `address` from now on land in the returned inbox.
    pub fn claim(&self, address: IpAddr) -> Inbox {
        let (tx, rx) = channel();
        lock(&self.state).inboxes.insert(address, tx);
        rx
    }

    fn resolve(&self, target: Ipv4Addr) -> io::Result<()> {
        let mac = self.mac.unwrap_or_default();
        // Our own address on this subnet is irrelevant to the reply: a probe of RFC 5227.
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend_from_slice(&mac);
        arp.extend_from_slice(&[0, 0, 0, 0]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&target.octets());
        for _ in 0..50 {
            self.frame([0xff; 6], ETH_ARP, &arp)?;
            std::thread::sleep(Duration::from_millis(100));
            if lock(&self.state).peer_mac.is_some() {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no ARP reply from the target",
        ))
    }

    fn frame(&self, destination: [u8; 6], ethertype: u16, payload: &[u8]) -> io::Result<()> {
        let mut f = Vec::with_capacity(payload.len() + 14);
        f.extend_from_slice(&destination);
        f.extend_from_slice(&self.mac.unwrap_or_default());
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        send(self.fd.as_raw_fd(), &f, MsgFlags::empty())?;
        Ok(())
    }

    /// Sends an IP packet to the system under observation.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        if let Some(device) = &self.device {
            sendto(self.fd.as_raw_fd(), packet, device, MsgFlags::empty())?;
            return Ok(());
        }
        if self.mac.is_none() {
            send(self.fd.as_raw_fd(), packet, MsgFlags::empty())?;
            return Ok(());
        }
        let v6 = packet.first().is_some_and(|b| b >> 4 == 6);
        let ethertype = if v6 { ETH_IPV6 } else { ETH_IPV4 };
        let peer = lock(&self.state).peer_mac.unwrap_or([0xff; 6]);
        let destination = match ipv6::parse(packet) {
            Ok(p) if v6 && p.dst.is_multicast() => {
                let o = p.dst.octets();
                [0x33, 0x33, o[12], o[13], o[14], o[15]]
            }
            _ => peer,
        };
        self.frame(destination, ethertype, packet)
    }

    fn read_loop(&self) {
        let mut buf = vec![0u8; 70_000];
        loop {
            let received = match &self.device {
                Some(device) => recvfrom::<LinkAddr>(self.fd.as_raw_fd(), &mut buf)
                    .map(|(n, a)| a.filter(|a| a.ifindex() == device.ifindex()).map(|_| n)),
                None => recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()).map(Some),
            };
            let n = match received {
                Ok(Some(n)) => n,
                Ok(None) | Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => {
                    eprintln!("link: receive failed: {e}");
                    return;
                }
            };
            let at = Instant::now();
            let frame = &buf[..n];
            match self.mac {
                None => self.deliver(at, frame),
                Some(mac) => {
                    if frame.len() < 14 || frame[6..12] == mac {
                        continue;
                    }
                    let mut from = [0u8; 6];
                    from.copy_from_slice(&frame[6..12]);
                    match u16::from_be_bytes([frame[12], frame[13]]) {
                        ETH_ARP => self.arp(&frame[14..]),
                        ETH_IPV4 => self.deliver(at, &frame[14..]),
                        ETH_IPV6 if !self.solicitation(from, &frame[14..]) => {
                            self.deliver(at, &frame[14..]);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn deliver(&self, at: Instant, packet: &[u8]) {
        let destination = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => {
                let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                let mut a = [0u8; 4];
                a.copy_from_slice(&packet[16..20]);
                Some((IpAddr::V4(a.into()), total))
            }
            Some(6) => ipv6::parse(packet)
                .ok()
                .map(|p| (IpAddr::V6(p.dst), p.packet.len())),
            _ => None,
        };
        let Some((destination, length)) = destination else {
            return;
        };
        // Ethernet pads short frames.
        let packet = packet.get(..length).unwrap_or(packet);
        if let Some(tx) = lock(&self.state).inboxes.get(&destination) {
            let _ = tx.send((at, packet.to_vec()));
        }
    }

    fn arp(&self, a: &[u8]) {
        if a.len() < 28 || a[..6] != [0, 1, 8, 0, 6, 4] {
            return;
        }
        let mut sender_mac = [0u8; 6];
        sender_mac.copy_from_slice(&a[8..14]);
        let sender = Ipv4Addr::new(a[14], a[15], a[16], a[17]);
        let target = Ipv4Addr::new(a[24], a[25], a[26], a[27]);
        match a[7] {
            1 => {
                if !lock(&self.state).inboxes.contains_key(&IpAddr::V4(target)) {
                    return;
                }
                let mut reply = vec![0, 1, 8, 0, 6, 4, 0, 2];
                reply.extend_from_slice(&self.mac.unwrap_or_default());
                reply.extend_from_slice(&target.octets());
                reply.extend_from_slice(&sender_mac);
                reply.extend_from_slice(&sender.octets());
                let _ = self.frame(sender_mac, ETH_ARP, &reply);
            }
            2 => {
                lock(&self.state).peer_mac.get_or_insert(sender_mac);
            }
            _ => {}
        }
    }

    /// Answers a neighbour solicitation for one of the claimed addresses.
    fn solicitation(&self, from: [u8; 6], packet: &[u8]) -> bool {
        let Ok(p) = ipv6::parse(packet) else {
            return false;
        };
        if p.next_header != ipv6::next::ICMPV6
            || p.payload.first() != Some(&icmp6::kind::NEIGHBOR_SOLICITATION)
            || p.payload.len() < 24
        {
            return false;
        }
        let mut t = [0u8; 16];
        t.copy_from_slice(&p.payload[8..24]);
        let target = Ipv6Addr::from(t);
        if !lock(&self.state).inboxes.contains_key(&IpAddr::V6(target)) {
            return false;
        }
        // Record what the system asked, for the conversation that owns the address.
        if let Some(tx) = lock(&self.state).inboxes.get(&IpAddr::V6(target)) {
            let _ = tx.send((Instant::now(), packet.to_vec()));
        }
        let mac = self.mac.unwrap_or_default();
        let (rest, data) = icmp6::advertisement(false, true, true, target, Some(&mac));
        let msg = icmp6::build(
            target,
            p.src,
            icmp6::kind::NEIGHBOR_ADVERTISEMENT,
            0,
            rest,
            &data,
        );
        let reply = ipv6::build(
            &ipv6::Ipv6Out {
                traffic_class: 0,
                flow_label: 0,
                next_header: ipv6::next::ICMPV6,
                hop_limit: 255,
                src: target,
                dst: p.src,
            },
            &msg,
        );
        let _ = self.frame(from, ETH_IPV6, &reply);
        true
    }
}
