//! POP3 and POP3S, backed by `rsh-proto-mailbox`.
//!
//! The service descriptor is `descriptor("pop3", <profile name>)`
//! ([`crate::services::imap::mailbox::MailboxDescriptor`]): the engine persona, TLS for STLS
//! and implicit TLS, the NTLM persona, and the mailbox
//! seed of the decoy's mail store. Everything else (store, event translation, build, serve)
//! is shared with IMAP in [`crate::services::imap::mailbox`]; see `../smtp/README.md`.

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, Transport};

use crate::services::imap::mailbox::{MailboxInstance, Proto};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};

/// Engine name in events and metrics.
pub const ENGINE: &str = "pop3";

/// The POP3 service.
#[derive(Debug, Default, Clone, Copy)]
pub struct Pop3Service;

/// One built POP3 surface.
#[derive(Debug)]
pub struct Pop3Instance(Arc<MailboxInstance>);

impl Service for Pop3Service {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["pop3", "pop3s"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        MailboxInstance::build(ctx, Proto::Pop3)
            .map(|i| Arc::new(Pop3Instance(Arc::new(i))) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(Pop3Service)
}

impl ServiceInstance for Pop3Instance {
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
        assert_eq!(s.protocols(), &["pop3", "pop3s"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }
}
