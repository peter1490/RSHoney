//! IMAP and IMAPS, backed by `rsh-proto-mailbox`.
//!
//! The service descriptor is `descriptor("imap", <profile name>)` ([`mailbox::MailboxDescriptor`]):
//! the engine persona, TLS for STARTTLS and implicit TLS, the NTLM persona, and the mailbox
//! seed of the decoy's mail store. Everything else (store, event translation, build, serve)
//! is shared with POP3 in [`mailbox`]; see `../smtp/README.md`.

pub(crate) mod mailbox;

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, Transport};

use self::mailbox::{MailboxInstance, Proto};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};

/// Engine name in events and metrics.
pub const ENGINE: &str = "imap";

/// The IMAP service.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImapService;

/// One built IMAP surface.
#[derive(Debug)]
pub struct ImapInstance(Arc<MailboxInstance>);

impl Service for ImapService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["imap", "imaps"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        MailboxInstance::build(ctx, Proto::Imap)
            .map(|i| Arc::new(ImapInstance(Arc::new(i))) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(ImapService)
}

impl ServiceInstance for ImapInstance {
    fn profile(&self) -> Option<String> {
        self.0.profile()
    }

    fn warnings(&self) -> Vec<String> {
        self.0.warnings()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        self.0.clone().serve(io, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_its_protocols_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["imap", "imaps"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }
}
