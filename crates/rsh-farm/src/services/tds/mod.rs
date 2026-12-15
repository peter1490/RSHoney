//! The `tds` service (rsh-proto-tds (Microsoft SQL Server)). Placeholder: it claims no protocol until the service is
//! written, so `tds` surfaces stay closed (see `SERVICES.md`).

use std::sync::Arc;

use rsh_base::Transport;

use crate::services::{DecoyContext, Service, ServiceInstance};

struct Unattached;

impl Service for Unattached {
    fn name(&self) -> &'static str {
        "tds"
    }

    fn protocols(&self) -> &'static [&'static str] {
        &[]
    }

    fn transports(&self) -> &'static [Transport] {
        &[]
    }

    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Err("the tds service is not attached yet".to_owned())
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(Unattached)
}
