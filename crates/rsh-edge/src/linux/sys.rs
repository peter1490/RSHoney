//! The crate's only `unsafe` code: thin wrappers over the `AF_PACKET` and `setsockopt` calls
//! that neither std, tokio nor nix expose safely (nix has no safe constructor for a
//! `sockaddr_ll` carrying a hardware address, and no `IP_MTU_DISCOVER`, `PACKET_QDISC_BYPASS`,
//! `PACKET_ADD_MEMBERSHIP` or `SO_ATTACH_FILTER` options).
//!
//! Audit rules followed by every function: pointers come from live Rust references or slices
//! with their exact lengths; every return value is checked; descriptors are wrapped in
//! `OwnedFd` immediately so they are closed exactly once; no function keeps a pointer past
//! the call.
#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// EtherTypes used by the runtime (host byte order).
pub const ETH_P_ALL: u16 = 0x0003;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_IPV6: u16 = 0x86dd;

// Kernel ABI constants (include/uapi/linux/if_packet.h, in.h, in6.h).
const SOL_PACKET: libc::c_int = 263;
const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
const PACKET_MR_MULTICAST: libc::c_ushort = 0;
const PACKET_QDISC_BYPASS: libc::c_int = 20;
const IP_MTU_DISCOVER: libc::c_int = 10;
const IPV6_MTU_DISCOVER: libc::c_int = 23;
/// `SOL_SOCKET` option attaching a classic BPF program (copied by the kernel during the call).
const SO_ATTACH_FILTER: libc::c_int = libc::SO_ATTACH_FILTER;
/// `IP_PMTUDISC_DONT`: DF clear, the kernel fragments.
pub const PMTUDISC_DONT: libc::c_int = 0;
/// `IP_PMTUDISC_DO`: DF set, `EMSGSIZE` above the known path MTU.
pub const PMTUDISC_DO: libc::c_int = 2;
/// `IP_PMTUDISC_PROBE`: DF set, ignoring the cached path MTU (used by path probes).
pub const PMTUDISC_PROBE: libc::c_int = 3;

/// `sll_pkttype` of a received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    /// Addressed to this host's MAC.
    Host,
    Broadcast,
    Multicast,
    /// Addressed to another host (promiscuous mode only).
    OtherHost,
    /// Sent by this host (looped back to taps).
    Outgoing,
    Other(u8),
}

impl PacketType {
    fn from_raw(v: u8) -> Self {
        match v {
            0 => Self::Host,
            1 => Self::Broadcast,
            2 => Self::Multicast,
            3 => Self::OtherHost,
            4 => Self::Outgoing,
            x => Self::Other(x),
        }
    }
}

/// Metadata of a received frame.
#[derive(Clone, Copy, Debug)]
pub struct RecvMeta {
    /// Bytes copied into the buffer.
    pub len: usize,
    /// The frame's real length (larger than `len` when the buffer was too small).
    pub full_len: usize,
    /// EtherType (host byte order).
    pub protocol: u16,
    pub ifindex: i32,
    pub pkttype: PacketType,
    /// Source hardware address, when it is a 6-byte MAC.
    pub src_mac: Option<[u8; 6]>,
}

fn sockaddr_ll(ifindex: i32, protocol: u16, mac: Option<[u8; 6]>) -> libc::sockaddr_ll {
    let mut addr = [0u8; 8];
    let mut halen = 0u8;
    if let Some(m) = mac {
        addr[..6].copy_from_slice(&m);
        halen = 6;
    }
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::c_ushort,
        sll_protocol: protocol.to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: halen,
        sll_addr: addr,
    }
}

const SLL_LEN: libc::socklen_t = size_of::<libc::sockaddr_ll>() as libc::socklen_t;

/// A non-blocking `AF_PACKET`/`SOCK_DGRAM` socket for `protocol` (0: send only). Needs
/// `CAP_NET_RAW` at creation and never again.
pub fn packet_socket(protocol: u16) -> io::Result<OwnedFd> {
    // SAFETY: a plain syscall with integer arguments; the result is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(protocol.to_be()),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly created descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Binds a packet socket to one interface and protocol.
pub fn bind_packet(fd: &OwnedFd, ifindex: i32, protocol: u16) -> io::Result<()> {
    let sa = sockaddr_ll(ifindex, protocol, None);
    // SAFETY: `sa` is a valid sockaddr_ll that outlives the call; the length is its size.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast::<libc::sockaddr>(),
            SLL_LEN,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives one frame (network-layer payload: `SOCK_DGRAM` strips the link header).
pub fn recv_packet(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<RecvMeta> {
    let mut sa = sockaddr_ll(0, 0, None);
    let mut sa_len = SLL_LEN;
    // SAFETY: `buf` is a live mutable slice of `buf.len()` bytes; `sa`/`sa_len` are live and
    // sized for a sockaddr_ll. MSG_TRUNC only changes the return value.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            (&raw mut sa).cast::<libc::sockaddr>(),
            &raw mut sa_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let full_len = usize::try_from(n).unwrap_or(0);
    let src_mac = (sa.sll_halen == 6).then(|| {
        let mut m = [0u8; 6];
        m.copy_from_slice(&sa.sll_addr[..6]);
        m
    });
    Ok(RecvMeta {
        len: full_len.min(buf.len()),
        full_len,
        protocol: u16::from_be(sa.sll_protocol),
        ifindex: sa.sll_ifindex,
        pkttype: PacketType::from_raw(sa.sll_pkttype),
        src_mac,
    })
}

/// Sends `data` as the payload of a frame with EtherType `protocol` to `dst` on `ifindex`.
/// The kernel adds the link header with the interface's own source address. Never blocks.
pub fn send_packet(
    fd: &OwnedFd,
    ifindex: i32,
    protocol: u16,
    dst: [u8; 6],
    data: &[u8],
) -> io::Result<usize> {
    let sa = sockaddr_ll(ifindex, protocol, Some(dst));
    // SAFETY: `data` is a live slice of `data.len()` bytes; `sa` is a valid sockaddr_ll.
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            data.as_ptr().cast::<libc::c_void>(),
            data.len(),
            libc::MSG_DONTWAIT,
            (&raw const sa).cast::<libc::sockaddr>(),
            SLL_LEN,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(n).unwrap_or(0))
}

fn set_int(
    fd: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `value` is a live c_int; the length is its size.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const value).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `PACKET_QDISC_BYPASS`: injected frames go straight to the driver, so no queueing
/// discipline can delay, reorder or ECN-mark them.
pub fn set_qdisc_bypass(fd: &OwnedFd) -> io::Result<()> {
    set_int(fd, SOL_PACKET, PACKET_QDISC_BYPASS, 1)
}

/// `SO_RCVBUF` (the kernel doubles it and caps it at `rmem_max`).
pub fn set_recv_buffer(fd: &impl AsRawFd, bytes: u32) -> io::Result<()> {
    set_int(
        fd,
        libc::SOL_SOCKET,
        libc::SO_RCVBUF,
        libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX),
    )
}

/// `SO_SNDBUF`.
pub fn set_send_buffer(fd: &impl AsRawFd, bytes: u32) -> io::Result<()> {
    set_int(
        fd,
        libc::SOL_SOCKET,
        libc::SO_SNDBUF,
        libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX),
    )
}

/// Sets the DF behaviour of a UDP socket (`IP_MTU_DISCOVER` or `IPV6_MTU_DISCOVER`).
pub fn set_pmtu_discover(fd: &impl AsRawFd, ipv6: bool, mode: libc::c_int) -> io::Result<()> {
    if ipv6 {
        set_int(fd, libc::IPPROTO_IPV6, IPV6_MTU_DISCOVER, mode)
    } else {
        set_int(fd, libc::IPPROTO_IP, IP_MTU_DISCOVER, mode)
    }
}

#[repr(C)]
struct PacketMreq {
    mr_ifindex: libc::c_int,
    mr_type: libc::c_ushort,
    mr_alen: libc::c_ushort,
    mr_address: [libc::c_uchar; 8],
}

/// Attaches (or atomically replaces) the socket's classic BPF filter. The kernel copies the
/// program during the call; nothing points into `prog` afterwards.
pub fn attach_filter(fd: &impl AsRawFd, prog: &[crate::bpf::Insn]) -> io::Result<()> {
    let mut insns: Vec<libc::sock_filter> = prog
        .iter()
        .map(|i| libc::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect();
    let len =
        u16::try_from(insns.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if len == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let fprog = libc::sock_fprog {
        len,
        filter: insns.as_mut_ptr(),
    };
    // SAFETY: `fprog` points at `insns`, a live vector of exactly `len` instructions; both
    // outlive the call, and the kernel copies the program before returning.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_ATTACH_FILTER,
            (&raw const fprog).cast::<libc::c_void>(),
            libc::socklen_t::try_from(size_of::<libc::sock_fprog>()).unwrap_or(0),
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Adds a link-layer multicast address to the interface filter for this socket (IPv6
/// solicited-node groups of claimed addresses).
pub fn add_multicast(fd: &OwnedFd, ifindex: i32, mac: [u8; 6]) -> io::Result<()> {
    let mut addr = [0u8; 8];
    addr[..6].copy_from_slice(&mac);
    let mreq = PacketMreq {
        mr_ifindex: ifindex,
        mr_type: PACKET_MR_MULTICAST,
        mr_alen: 6,
        mr_address: addr,
    };
    // SAFETY: `mreq` is a live #[repr(C)] packet_mreq; the length is its size.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            SOL_PACKET,
            PACKET_ADD_MEMBERSHIP,
            (&raw const mreq).cast::<libc::c_void>(),
            size_of::<PacketMreq>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Registers an owned descriptor with the tokio reactor (Interest: readable).
pub fn async_fd(fd: OwnedFd) -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and keeps returning
    // the same number from `as_raw_fd`, until the `AsyncFd` that owns it is dropped.
    unsafe { tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }
        .map_err(io::Error::from)
}
