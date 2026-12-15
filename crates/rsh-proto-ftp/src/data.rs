//! Data connections. The engine never binds, listens or dials: it asks the caller's
//! [`DataChannelProvider`] for a passive listener, or for an outbound connection in active
//! mode.

use std::net::{IpAddr, SocketAddr};

use rsh_base::{BoxFuture, BoxedIo, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::persona::PortRange;

/// Address family of a data connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl AddressFamily {
    /// Family of an address.
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// What the engine asks of a passive listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveRequest {
    /// Family the client will connect with.
    pub family: AddressFamily,
    /// Ports the persona's product would use.
    pub port_range: Option<PortRange>,
    /// `EPSV` (true) or `PASV` (false).
    pub extended: bool,
}

/// Why a data channel could not be provided.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataError {
    /// Refused by policy (the default for active mode).
    #[error("refused by policy")]
    Refused,
    /// No resource available (no free port, quota).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Transport error.
    #[error("i/o: {0}")]
    Io(String),
}

/// A passive listener opened by the caller for one control connection.
pub trait PassiveListener: Send {
    /// Address the listener is bound to.
    fn local_addr(&self) -> SocketAddr;
    /// Waits for the next connection; returns the stream and the peer address. Must be
    /// cancel-safe (the engine races it against a timeout).
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>>;
}

/// Provides data channels. Implemented by the caller (the farm), which owns sockets.
pub trait DataChannelProvider: Send + Sync + 'static {
    /// Opens a passive listener for `conn` (the control connection). The caller binds in the
    /// decoy's address pool, within `request.port_range` when given; the engine announces the
    /// listener's address or the persona's override.
    fn open_passive<'a>(
        &'a self,
        conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>>;

    /// Active mode (`PORT`/`EPRT`): an outbound connection to an address the attacker chose.
    ///
    /// The default refuses, and the engine answers with the persona's `cant_open` reply, the
    /// way a device behind a firewall would. A caller may allow it **only through the
    /// platform's fetch-proxy policy path** (rule 3: no outbound connection derived from input
    /// otherwise). The engine itself never dials.
    fn connect_active<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _target: SocketAddr,
    ) -> BoxFuture<'a, Result<BoxedIo, DataError>> {
        Box::pin(std::future::ready(Err(DataError::Refused)))
    }
}

/// A provider that refuses everything: no passive listener, no active connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDataChannels;

impl DataChannelProvider for NoDataChannels {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(std::future::ready(Err(DataError::Refused)))
    }
}

/// `h1,h2,h3,h4,p1,p2` for a PASV reply, or `None` for an IPv6 address.
pub(crate) fn pasv_tuple(ip: IpAddr, port: u16) -> Option<String> {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    let o = v4.octets();
    Some(format!(
        "{},{},{},{},{},{}",
        o[0],
        o[1],
        o[2],
        o[3],
        port >> 8,
        port & 0xff
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn pasv_tuple_layout() {
        assert_eq!(
            pasv_tuple(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 50_123).as_deref(),
            Some("198,51,100,20,195,203")
        );
        assert_eq!(pasv_tuple(IpAddr::V6(Ipv6Addr::LOCALHOST), 21), None);
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert_eq!(pasv_tuple(mapped, 1).as_deref(), Some("10,0,0,1,0,1"));
        assert_eq!(AddressFamily::of(mapped), AddressFamily::V4);
    }

    #[tokio::test]
    async fn active_is_refused_by_default() {
        let p = NoDataChannels;
        let conn = ConnInfo::for_test();
        let r = p
            .connect_active(&conn, "192.0.2.1:80".parse().unwrap())
            .await;
        assert!(matches!(r, Err(DataError::Refused)));
    }
}
