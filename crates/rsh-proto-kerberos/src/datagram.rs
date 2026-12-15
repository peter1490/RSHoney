//! Datagram transport (UDP), sans-IO: the caller receives datagrams, passes them to
//! [`KdcDatagram::handle_datagram`] and performs the returned actions.
//!
//! Every reply is bounded by the persona's `max_reply_bytes` and, when configured, by an
//! amplification bound relative to the request size. A reply over either bound is replaced
//! by the `response_too_big` outcome (which tells a real client to retry over TCP); if that
//! too exceeds the bound, nothing is sent. Per-source and global token buckets bound the work
//! a spoofed flood can cause.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use rsh_base::{ConnInfo, Env, Transport};

use crate::events::{AnomalyKind, KdcEventKind};
use crate::handler::KdcHandler;
use crate::kdc::{self, Ctx};
use crate::persona::{KdcPersona, Outcome, OverBudget, PersonaError};
use crate::state::OverBudgetScope;

/// What the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatagramAction {
    /// Send `bytes` to `to` from the address the request arrived at, after `delay`.
    Send {
        /// Destination (the request's source).
        to: SocketAddr,
        /// Payload.
        bytes: Vec<u8>,
        /// Delay before sending (persona pacing).
        delay: Duration,
    },
}

/// The datagram service of one decoy: port 88 (KDC) or port 464 (password change).
pub struct KdcDatagram {
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    env: Arc<dyn Env>,
    decoy_id: String,
    kpasswd: bool,
    seq: AtomicU64,
}

impl std::fmt::Debug for KdcDatagram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdcDatagram")
            .field("decoy_id", &self.decoy_id)
            .field("kpasswd", &self.kpasswd)
            .finish_non_exhaustive()
    }
}

impl KdcDatagram {
    /// The KDC service (port 88). Validates the persona.
    pub fn new(
        persona: Arc<KdcPersona>,
        handler: Arc<dyn KdcHandler>,
        env: Arc<dyn Env>,
        decoy_id: impl Into<String>,
    ) -> Result<Self, PersonaError> {
        persona.validate()?;
        Ok(Self {
            persona,
            handler,
            env,
            decoy_id: decoy_id.into(),
            kpasswd: false,
            seq: AtomicU64::new(0),
        })
    }

    /// The password-change service (port 464). Validates the persona.
    pub fn kpasswd(
        persona: Arc<KdcPersona>,
        handler: Arc<dyn KdcHandler>,
        env: Arc<dyn Env>,
        decoy_id: impl Into<String>,
    ) -> Result<Self, PersonaError> {
        let mut s = Self::new(persona, handler, env, decoy_id)?;
        s.kpasswd = true;
        Ok(s)
    }

    /// The largest reply allowed for a request of `request_len` octets.
    pub fn reply_limit(&self, request_len: usize) -> usize {
        let d = &self.persona.transport.datagram;
        match d.max_amplification_percent {
            None => d.max_reply_bytes,
            Some(pct) => {
                let amp =
                    request_len.saturating_mul(usize::try_from(pct).unwrap_or(usize::MAX)) / 100;
                d.max_reply_bytes.min(amp)
            }
        }
    }

    /// Handles one datagram. `now` is the caller's monotonic clock (rate budgets, lockouts,
    /// facts); wall-clock time and randomness come from the `Env`.
    pub async fn handle_datagram(
        &self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Vec<DatagramAction> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let conn = ConnInfo {
            peer,
            local,
            transport: Transport::Udp,
            decoy_id: self.decoy_id.clone(),
            session_id: format!("{}-udp-{n}", self.decoy_id),
            tls: None,
        };
        let credentials = AtomicU32::new(0);
        let ctx = Ctx {
            persona: &self.persona,
            handler: self.handler.as_ref(),
            env: self.env.as_ref(),
            conn: &conn,
            mono: now,
            credentials: &credentials,
        };
        let d = &self.persona.transport.datagram;
        let now_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        let limit = self.reply_limit(bytes.len());
        if let Err(scope) = self
            .handler
            .state()
            .admit_datagram(&d.rate, now_ms, peer.ip())
        {
            let scope_name = match scope {
                OverBudgetScope::Source => "source",
                OverBudgetScope::Global => "global",
            };
            if d.rate.over_budget == OverBudget::Silence {
                ctx.emit(KdcEventKind::RateLimited {
                    scope: scope_name,
                    answered: false,
                });
                return Vec::new();
            }
            let ans = kdc::transport_error(&ctx, Outcome::RateLimited, Some(limit));
            ctx.emit(KdcEventKind::RateLimited {
                scope: scope_name,
                answered: ans.bytes.is_some(),
            });
            return Self::actions(peer, ans);
        }
        if bytes.len() > d.max_request_bytes {
            ctx.anomaly(
                AnomalyKind::Oversize,
                format!("datagram of {} octets dropped", bytes.len()),
            );
            return Vec::new();
        }
        let mut ans = if self.kpasswd {
            kdc::process_kpasswd(&ctx, bytes, Some(limit))
        } else {
            kdc::process(&ctx, bytes, Some(limit)).await
        };
        kdc::report(&ctx, &mut ans);
        Self::actions(peer, ans)
    }

    fn actions(peer: SocketAddr, ans: kdc::Answer) -> Vec<DatagramAction> {
        match ans.bytes {
            Some(bytes) => vec![DatagramAction::Send {
                to: peer,
                bytes,
                delay: Duration::from_millis(ans.delay_ms),
            }],
            None => Vec::new(),
        }
    }
}
