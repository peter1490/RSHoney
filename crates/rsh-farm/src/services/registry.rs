//! The single list of services. Add a service here (one line) after creating its directory
//! under `src/services/<name>/`; see `SERVICES.md`.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::Transport;

use super::Service;

/// Every built-in service. Each service module exports `service()`; the `svc-*` features
/// select which modules are compiled.
pub fn builtin() -> Vec<Arc<dyn Service>> {
    #[allow(unused_mut)]
    let mut services: Vec<Arc<dyn Service>> = vec![Arc::new(super::http::HttpService)];
    #[cfg(feature = "svc-shell")]
    {
        services.push(super::ssh::service());
        services.push(super::telnet::service());
    }
    #[cfg(feature = "svc-ftp")]
    services.push(super::ftp::service());
    #[cfg(feature = "svc-mail")]
    {
        services.push(super::smtp::service());
        services.push(super::imap::service());
        services.push(super::pop3::service());
    }
    #[cfg(feature = "svc-windows")]
    {
        services.push(super::smb::service());
        services.push(super::rdp::service());
    }
    #[cfg(feature = "svc-directory")]
    {
        services.push(super::ldap::service());
        services.push(super::kerberos::service());
    }
    #[cfg(feature = "svc-datagram")]
    {
        services.push(super::snmp::service());
        services.push(super::ike::service());
    }
    #[cfg(feature = "svc-postgres")]
    services.push(super::postgres::service());
    #[cfg(feature = "svc-tds")]
    services.push(super::tds::service());
    #[cfg(feature = "svc-mysql")]
    services.push(super::mysql::service());
    #[cfg(feature = "svc-redis")]
    services.push(super::redis::service());
    services
}

/// Services by surface protocol.
#[derive(Clone, Default)]
pub struct Registry {
    by_protocol: BTreeMap<String, Arc<dyn Service>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("protocols", &self.by_protocol.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Registry {
    /// The built-in services.
    pub fn builtin() -> Self {
        Self::from_services(builtin())
    }

    /// A registry over `services`; a later service claiming the same protocol wins (tests
    /// use this to add or replace services).
    pub fn from_services(services: Vec<Arc<dyn Service>>) -> Self {
        let mut by_protocol = BTreeMap::new();
        for s in services {
            for p in s.protocols() {
                by_protocol.insert((*p).to_owned(), s.clone());
            }
        }
        Self { by_protocol }
    }

    /// Adds or replaces a service.
    pub fn with(mut self, service: Arc<dyn Service>) -> Self {
        for p in service.protocols() {
            self.by_protocol.insert((*p).to_owned(), service.clone());
        }
        self
    }

    /// The service for `protocol` over `transport`.
    pub fn find(&self, protocol: &str, transport: Transport) -> Option<&Arc<dyn Service>> {
        self.by_protocol
            .get(&protocol.to_ascii_lowercase())
            .filter(|s| s.transports().contains(&transport))
    }

    /// Protocols served.
    pub fn protocols(&self) -> Vec<String> {
        self.by_protocol.keys().cloned().collect()
    }
}
