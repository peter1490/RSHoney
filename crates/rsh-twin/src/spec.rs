//! Twin descriptors: what a twin of a given kind is made of.
//!
//! Everything here is deserialised from operator configuration with unknown fields rejected,
//! and validated before any driver runs. Resource limits and network parameters are visible
//! from inside a twin (memory size, CPU count, resolver address), so they are descriptor data
//! and never constants in driver logic.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::driver::docker::DockerSpec;
use crate::driver::firecracker::FirecrackerSpec;
use crate::driver::qemu::QemuSpec;
use crate::error::TwinError;
use crate::id::{TwinKind, is_label};

/// Per-twin resource limits. Drivers enforce what they can and report the rest through
/// [`crate::driver::DriverCapabilities`]; the relay always enforces the bandwidth limit on
/// relayed traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// CPU in thousandths of a core (1000 = one core).
    pub cpu_millis: u32,
    /// Memory in MiB.
    pub memory_mib: u32,
    /// Writable disk in MiB.
    pub disk_mib: u32,
    /// Bandwidth in kilobits per second, per direction.
    pub bandwidth_kbit: u32,
    /// Maximum number of processes (containers) where the driver supports it.
    pub max_pids: u32,
}

impl ResourceLimits {
    /// Small limits suited to a single-service Linux twin. A starting point for configuration,
    /// not a profile: the values are visible inside the twin.
    pub const fn conservative() -> Self {
        Self {
            cpu_millis: 500,
            memory_mib: 256,
            disk_mib: 256,
            bandwidth_kbit: 4096,
            max_pids: 128,
        }
    }

    /// Bandwidth as bytes per second (never zero).
    pub fn bandwidth_bytes_per_sec(&self) -> u64 {
        (u64::from(self.bandwidth_kbit) * 1000 / 8).max(1)
    }

    /// Whether no limit is above `max`'s.
    pub fn within(&self, max: &Self) -> bool {
        self.cpu_millis <= max.cpu_millis
            && self.memory_mib <= max.memory_mib
            && self.disk_mib <= max.disk_mib
            && self.bandwidth_kbit <= max.bandwidth_kbit
            && self.max_pids <= max.max_pids
    }

    /// Checks every limit is non-zero and within sane bounds.
    pub fn validate(&self) -> Result<(), TwinError> {
        let checks: [(&str, u32, u32); 5] = [
            ("cpu_millis", self.cpu_millis, 64_000),
            ("memory_mib", self.memory_mib, 1_048_576),
            ("disk_mib", self.disk_mib, 16_777_216),
            ("bandwidth_kbit", self.bandwidth_kbit, 100_000_000),
            ("max_pids", self.max_pids, 1_000_000),
        ];
        for (name, value, max) in checks {
            if value == 0 || value > max {
                return Err(TwinError::config(format!(
                    "limit {name} = {value} is outside 1..={max}"
                )));
            }
        }
        Ok(())
    }
}

/// An IPv4 network in CIDR notation, serialised as `"10.0.0.0/24"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    /// A network from an address and a prefix length (host bits are cleared).
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, TwinError> {
        if !(8..=30).contains(&prefix) {
            return Err(TwinError::config(format!(
                "prefix /{prefix} outside /8../30"
            )));
        }
        let mask = Self::mask_bits(prefix);
        Ok(Self {
            network: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        })
    }

    fn mask_bits(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }

    /// Network address.
    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Netmask as an address.
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(Self::mask_bits(self.prefix))
    }

    /// Whether `ip` is inside the network.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask_bits(self.prefix) == u32::from(self.network)
    }

    /// The `n`-th host address (1 is the first usable), if it is a usable host address.
    pub fn host(&self, n: u32) -> Option<Ipv4Addr> {
        let size = 1u32.checked_shl(32 - u32::from(self.prefix))?;
        if n == 0 || n >= size.checked_sub(1)? {
            return None;
        }
        u32::from(self.network).checked_add(n).map(Ipv4Addr::from)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = TwinError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| TwinError::config(format!("{s:?} is not a CIDR network")))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| TwinError::config(format!("{s:?} is not a CIDR network")))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| TwinError::config(format!("{s:?} is not a CIDR network")))?;
        let cidr = Self::new(addr, prefix)?;
        if cidr.network != addr {
            return Err(TwinError::config(format!("{s:?} has host bits set")));
        }
        Ok(cidr)
    }
}

impl TryFrom<String> for Ipv4Cidr {
    type Error = TwinError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<Ipv4Cidr> for String {
    fn from(value: Ipv4Cidr) -> Self {
        value.to_string()
    }
}

/// How a twin is attached to its isolated network. The fake internet (`rsh-fakenet`) supplies
/// the resolver and gateway addresses; this crate only points the twin at them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAttachment {
    /// Subnet of the isolated twin network. `None` lets the driver allocate one.
    #[serde(default)]
    pub subnet: Option<Ipv4Cidr>,
    /// The twin's own address. `None` lets the driver choose one.
    #[serde(default)]
    pub twin_address: Option<Ipv4Addr>,
    /// Default gateway the twin should use: the fake internet's router. `None` means no
    /// default route at all (every off-subnet destination is unreachable).
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// Resolvers the twin should use: the fake internet's DNS sinkhole. At most three.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
}

impl NetworkAttachment {
    /// Checks addresses are consistent with the subnet.
    pub fn validate(&self) -> Result<(), TwinError> {
        if self.dns_servers.len() > 3 {
            return Err(TwinError::config("at most three DNS servers"));
        }
        if let Some(subnet) = self.subnet {
            for (what, ip) in [
                ("twin_address", self.twin_address),
                ("gateway", self.gateway),
            ] {
                if let Some(ip) = ip
                    && (!subnet.contains(ip) || ip == subnet.network())
                {
                    return Err(TwinError::config(format!(
                        "{what} {ip} is not a host address of {subnet}"
                    )));
                }
            }
        } else if self.twin_address.is_some() || self.gateway.is_some() {
            return Err(TwinError::config(
                "twin_address and gateway need an explicit subnet",
            ));
        }
        if self.twin_address.is_some() && self.twin_address == self.gateway {
            return Err(TwinError::config("twin_address equals gateway"));
        }
        Ok(())
    }
}

/// A TCP service the twin exposes to the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePort {
    /// Name the relay uses to pick the service (`http`, `ssh`, `rdp`…).
    pub name: String,
    /// Port inside the twin.
    pub port: u16,
}

/// Driver-specific part of a twin descriptor. The driver rejects a variant written for
/// another driver.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "snake_case")]
pub enum BackendSpec {
    /// A container (development and Linux-container twins).
    Docker(DockerSpec),
    /// A Firecracker micro-VM (Linux twins).
    Firecracker(FirecrackerSpec),
    /// A QEMU/KVM virtual machine (Windows and vendor images).
    Qemu(QemuSpec),
}

impl BackendSpec {
    /// Name of the driver this descriptor is written for.
    pub fn driver_name(&self) -> &'static str {
        match self {
            Self::Docker(_) => "docker",
            Self::Firecracker(_) => "firecracker",
            Self::Qemu(_) => "qemu",
        }
    }
}

/// Everything needed to create one twin of a kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinSpec {
    /// Pool key.
    pub kind: TwinKind,
    /// Services the relay may reach. One to sixteen, unique names and ports.
    pub services: Vec<ServicePort>,
    /// Resource limits.
    pub limits: ResourceLimits,
    /// Isolated network attachment.
    #[serde(default)]
    pub network: NetworkAttachment,
    /// Driver-specific descriptor.
    pub backend: BackendSpec,
}

impl TwinSpec {
    /// Why `limits.disk_mib` must not be lowered to `to`, when it must not: a twin's disks
    /// have sizes the limit does not set, and a limit under them refuses every twin.
    pub fn disk_held_above(&self, to: u32) -> Option<String> {
        if to >= self.limits.disk_mib {
            return None;
        }
        match &self.backend {
            BackendSpec::Firecracker(fc) => fc.fixed_disk().map(str::to_owned),
            BackendSpec::Docker(d) => {
                let tmpfs: u64 = d.tmpfs.iter().map(|t| u64::from(t.size_mib)).sum();
                (d.read_only_root && tmpfs > u64::from(to))
                    .then(|| format!("its tmpfs mounts take {tmpfs} MiB"))
            }
            // The limit bounds what an overlay may grow to.
            BackendSpec::Qemu(_) => None,
        }
    }

    /// Validates the generic part and the backend descriptor.
    pub fn validate(&self) -> Result<(), TwinError> {
        self.limits.validate()?;
        self.network.validate()?;
        if self.services.is_empty() || self.services.len() > 16 {
            return Err(TwinError::config(format!(
                "kind {}: between 1 and 16 services required",
                self.kind
            )));
        }
        let mut names = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for s in &self.services {
            if !is_label(&s.name, 32) {
                return Err(TwinError::config(format!(
                    "invalid service name {:?}",
                    s.name
                )));
            }
            if s.port == 0 {
                return Err(TwinError::config(format!("service {} has port 0", s.name)));
            }
            if !names.insert(s.name.as_str()) || !ports.insert(s.port) {
                return Err(TwinError::config(format!(
                    "kind {}: duplicate service name or port",
                    self.kind
                )));
            }
        }
        match &self.backend {
            BackendSpec::Docker(d) => d.validate(&self.limits),
            BackendSpec::Firecracker(f) => f.validate(&self.network),
            BackendSpec::Qemu(q) => q.validate(),
        }
    }

    /// The service with this name.
    pub fn service(&self, name: &str) -> Option<&ServicePort> {
        self.services.iter().find(|s| s.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parses_and_computes_hosts() {
        let c: Ipv4Cidr = "10.20.0.0/24".parse().expect("cidr");
        assert_eq!(c.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(c.host(1), Some(Ipv4Addr::new(10, 20, 0, 1)));
        assert_eq!(c.host(254), Some(Ipv4Addr::new(10, 20, 0, 254)));
        assert_eq!(c.host(255), None);
        assert_eq!(c.host(0), None);
        assert!(c.contains(Ipv4Addr::new(10, 20, 0, 77)));
        assert!(!c.contains(Ipv4Addr::new(10, 20, 1, 77)));
        assert!("10.20.0.1/24".parse::<Ipv4Cidr>().is_err());
        assert!("10.20.0.0/31".parse::<Ipv4Cidr>().is_err());
        assert!("10.20.0.0".parse::<Ipv4Cidr>().is_err());
        assert!("x/24".parse::<Ipv4Cidr>().is_err());
    }

    #[test]
    fn attachment_rejects_inconsistent_addresses() {
        let subnet: Ipv4Cidr = "10.9.0.0/24".parse().expect("cidr");
        let mut a = NetworkAttachment {
            subnet: Some(subnet),
            twin_address: Some(Ipv4Addr::new(10, 9, 0, 10)),
            gateway: Some(Ipv4Addr::new(10, 9, 0, 1)),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))],
        };
        assert!(a.validate().is_ok());
        a.gateway = Some(Ipv4Addr::new(10, 8, 0, 1));
        assert!(a.validate().is_err());
        a.gateway = a.twin_address;
        assert!(a.validate().is_err());
        let b = NetworkAttachment {
            twin_address: Some(Ipv4Addr::new(10, 9, 0, 10)),
            ..Default::default()
        };
        assert!(b.validate().is_err());
    }

    #[test]
    fn limits_must_be_positive() {
        assert!(ResourceLimits::conservative().validate().is_ok());
        let mut l = ResourceLimits::conservative();
        l.memory_mib = 0;
        assert!(l.validate().is_err());
        assert_eq!(
            ResourceLimits::conservative().bandwidth_bytes_per_sec(),
            512_000
        );
    }
}
