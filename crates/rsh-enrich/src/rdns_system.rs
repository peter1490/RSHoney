//! [`SystemResolver`]: a [`Resolver`] on top of the pure-Rust `hickory` stub resolver.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use rsh_base::BoxFuture;

use crate::rdns::{ResolveError, Resolver};

/// DNS resolution through the operating system's configuration (`/etc/resolv.conf`) or an
/// explicit list of name servers.
///
/// Prefer [`SystemResolver::with_nameservers`] with resolvers that cannot be traced to the
/// organisation: PTR queries for attacker addresses reach the attacker's DNS server.
pub struct SystemResolver {
    inner: TokioResolver,
}

impl std::fmt::Debug for SystemResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemResolver").finish_non_exhaustive()
    }
}

fn map_err(e: NetError) -> ResolveError {
    if e.is_no_records_found() || e.is_nx_domain() {
        return ResolveError::NotFound;
    }
    let text = e.to_string();
    if text.contains("timed out") || text.contains("timeout") {
        ResolveError::Timeout
    } else {
        ResolveError::Failed(crate::listfmt::shorten(&text, 200))
    }
}

impl SystemResolver {
    /// Uses the operating system's resolver configuration. Must be called inside a Tokio
    /// runtime.
    pub fn from_system_conf(timeout: Duration) -> Result<Self, ResolveError> {
        let mut builder =
            TokioResolver::builder_tokio().map_err(|e| ResolveError::Failed(e.to_string()))?;
        let opts = builder.options_mut();
        opts.timeout = timeout;
        opts.attempts = 1;
        let inner = builder
            .build()
            .map_err(|e| ResolveError::Failed(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Uses the given name servers (UDP, falling back to TCP) and nothing else. Must be
    /// called inside a Tokio runtime.
    pub fn with_nameservers(servers: &[IpAddr], timeout: Duration) -> Result<Self, ResolveError> {
        if servers.is_empty() {
            return Err(ResolveError::Failed("no name server configured".into()));
        }
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            servers
                .iter()
                .map(|ip| NameServerConfig::udp_and_tcp(*ip))
                .collect(),
        );
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        let opts = builder.options_mut();
        opts.timeout = timeout;
        opts.attempts = 1;
        let inner = builder
            .build()
            .map_err(|e| ResolveError::Failed(e.to_string()))?;
        Ok(Self { inner })
    }
}

impl Resolver for SystemResolver {
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<Vec<String>, ResolveError>> {
        Box::pin(async move {
            let lookup = self.inner.reverse_lookup(ip).await.map_err(map_err)?;
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::PTR(ptr) => Some(ptr.0.to_string()),
                    _ => None,
                })
                .collect())
        })
    }

    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, ResolveError>> {
        Box::pin(async move {
            // Fully qualified: never apply the local search domains to an attacker's name.
            let fqdn = format!("{name}.");
            let lookup = self.inner.lookup_ip(fqdn.as_str()).await.map_err(map_err)?;
            Ok(lookup.iter().collect())
        })
    }
}
