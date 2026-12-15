//! The nftables netlink conversation (messages built by [`crate::nftables`]).
//!
//! Every change is one atomic batch. The table is created with `NFT_TABLE_F_OWNER` where the
//! kernel supports it (≥ 5.12): the kernel then deletes it when this socket closes, so a
//! crashed or killed sensor leaves nothing behind. Older kernels get an ownerless table that
//! [`Nft::remove`] deletes on a clean stop and the next start replaces.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use ipnet::IpNet;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv, sendto,
    setsockopt, socket, sockopt,
};
use nix::sys::time::TimeVal;

use crate::nftables::{self, Reply};

/// A failed nftables operation.
#[derive(Debug, thiserror::Error)]
pub enum NftError {
    #[error("netlink socket: {0}")]
    Io(#[from] io::Error),
    #[error("nftables refused the change: {0}")]
    Kernel(io::Error),
    #[error("no answer from nftables")]
    Timeout,
    #[error("an nftables table named {0} exists and is owned by another process")]
    Owned(&'static str),
}

impl NftError {
    fn errno(&self) -> Option<i32> {
        match self {
            NftError::Kernel(e) => e.raw_os_error(),
            _ => None,
        }
    }
}

fn nix_io(e: nix::Error) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

/// An open `NETLINK_NETFILTER` socket. Sending requires `CAP_NET_ADMIN` both when the socket
/// is opened and when each message is sent.
#[derive(Debug)]
pub struct Nft {
    fd: OwnedFd,
    seq: u32,
    /// Whether the installed table carries the owner flag.
    pub owner: bool,
    installed: bool,
}

impl Nft {
    /// Opens the socket.
    pub fn open() -> Result<Self, NftError> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkNetFilter,
        )
        .map_err(nix_io)?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).map_err(nix_io)?;
        setsockopt(
            &fd,
            sockopt::ReceiveTimeout,
            &TimeVal::from(libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            }),
        )
        .map_err(nix_io)?;
        Ok(Self {
            fd,
            seq: 1,
            owner: false,
            installed: false,
        })
    }

    fn next_seq(&mut self, count: usize) -> u32 {
        let s = self.seq;
        let step = u32::try_from(count).unwrap_or(u32::MAX).saturating_add(2);
        self.seq = self.seq.wrapping_add(step);
        s
    }

    /// Sends a batch whose acknowledged messages carry sequence numbers `first+1 ..= first+acks`
    /// and waits for every acknowledgement or the first error.
    fn transact(&mut self, batch: &[u8], first: u32, acks: usize) -> Result<(), NftError> {
        sendto(
            self.fd.as_raw_fd(),
            batch,
            &NetlinkAddr::new(0, 0),
            MsgFlags::empty(),
        )
        .map_err(nix_io)?;
        let lo = first.wrapping_add(1);
        let span = u32::try_from(acks).unwrap_or(u32::MAX);
        let mut pending = acks;
        let mut buf = vec![0u8; 65_536];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while pending > 0 {
            if std::time::Instant::now() > deadline {
                return Err(NftError::Timeout);
            }
            let n = match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(n) => n,
                Err(nix::Error::EAGAIN) => return Err(NftError::Timeout),
                Err(nix::Error::EINTR) => continue,
                Err(e) => return Err(NftError::Io(nix_io(e))),
            };
            for reply in nftables::parse_replies(buf.get(..n).unwrap_or_default()) {
                if let Reply::Ack { seq, error } = reply {
                    if seq.wrapping_sub(lo) >= span {
                        continue; // stale answer to an earlier request
                    }
                    if error != 0 {
                        return Err(NftError::Kernel(io::Error::from_raw_os_error(
                            error.saturating_neg(),
                        )));
                    }
                    pending = pending.saturating_sub(1);
                }
            }
        }
        Ok(())
    }

    fn try_install(&mut self, device: &str, decoys: &[IpNet], owner: bool) -> Result<(), NftError> {
        let seq = self.next_seq(decoys.len() + 4);
        let (batch, acks) = nftables::install_batch(device, decoys, owner, seq);
        self.transact(&batch, seq, acks)
    }

    /// Creates the table, the ingress chain on `device` and one drop rule per decoy entry.
    /// A stale ownerless table from an earlier run is replaced.
    pub fn install(&mut self, device: &str, decoys: &[IpNet]) -> Result<(), NftError> {
        let mut owner = true;
        for _ in 0..3 {
            match self.try_install(device, decoys, owner) {
                Ok(()) => {
                    self.owner = owner;
                    self.installed = true;
                    return Ok(());
                }
                Err(e) if owner && e.errno() == Some(libc::EOPNOTSUPP) => owner = false,
                Err(e) if e.errno() == Some(libc::EEXIST) => match self.delete() {
                    Ok(()) => {}
                    Err(d) if d.errno() == Some(libc::EPERM) => {
                        return Err(NftError::Owned(nftables::TABLE_NAME));
                    }
                    Err(d) => return Err(d),
                },
                Err(e) => return Err(e),
            }
        }
        Err(NftError::Kernel(io::Error::from_raw_os_error(libc::EEXIST)))
    }

    /// Atomically replaces the drop rules (configuration change or rollback).
    pub fn replace(&mut self, decoys: &[IpNet]) -> Result<(), NftError> {
        let seq = self.next_seq(decoys.len() + 2);
        let (batch, acks) = nftables::replace_batch(decoys, seq);
        self.transact(&batch, seq, acks)
    }

    fn delete(&mut self) -> Result<(), NftError> {
        let seq = self.next_seq(1);
        let (batch, acks) = nftables::delete_batch(seq);
        self.transact(&batch, seq, acks)
    }

    /// Deletes the table if this instance installed it. Absent already counts as success.
    pub fn remove(&mut self) -> Result<(), NftError> {
        if !self.installed {
            return Ok(());
        }
        match self.delete() {
            Ok(()) => {}
            Err(e) if e.errno() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
        self.installed = false;
        Ok(())
    }

    /// Every nftables table: (family, name). Used by audits and tests.
    pub fn list_tables(&mut self) -> Result<Vec<(u8, String)>, NftError> {
        let seq = self.next_seq(1);
        let req = nftables::list_tables_request(seq);
        sendto(
            self.fd.as_raw_fd(),
            &req,
            &NetlinkAddr::new(0, 0),
            MsgFlags::empty(),
        )
        .map_err(nix_io)?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(n) => n,
                Err(nix::Error::EAGAIN) => return Err(NftError::Timeout),
                Err(nix::Error::EINTR) => continue,
                Err(e) => return Err(NftError::Io(nix_io(e))),
            };
            for reply in nftables::parse_replies(buf.get(..n).unwrap_or_default()) {
                match reply {
                    Reply::Table { family, name } => out.push((family, name)),
                    Reply::Done => return Ok(out),
                    Reply::Ack { error, .. } if error != 0 => {
                        return Err(NftError::Kernel(io::Error::from_raw_os_error(
                            error.saturating_neg(),
                        )));
                    }
                    _ => {}
                }
            }
        }
    }
}
