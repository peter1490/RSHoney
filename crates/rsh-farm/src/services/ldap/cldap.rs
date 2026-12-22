//! CLDAP: the root-entry query over UDP, through the engine's sans-IO responder.
//!
//! Every reply stays inside two bounds: the engine persona's (`cldap.max_response_bytes`,
//! `request × cldap.max_amplification`, a per-source token bucket) and the node's
//! (`limits.datagram.amplification_ratio × request`, without the guard's allowance, so a
//! source never gets more than the ratio of what it sent whatever the guard's state). Replies
//! go only to the datagram's source. Events are aggregated per source and window
//! (descriptor `node.events`).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::event::{LdapDetail, Payload};
use rsh_proto_ldap::{CldapAction, CldapResponder, LdapEvent};
use serde_json::json;

use crate::events::anomaly_payload;
use crate::metrics::Metrics;
use crate::services::ldap::telemetry::Telemetry;
use crate::services::{DatagramIn, DatagramOut, ServiceInstance, SessionCtx, SessionEnd, TickCtx};
use crate::shared::boxed;
use crate::shared::window::{
    AggregationSettings, Aggregator, WindowSummary, reply_bound, summary_event,
};

/// One CLDAP surface of one decoy.
pub struct CldapInstance {
    profile: String,
    warnings: Vec<String>,
    responder: Mutex<CldapResponder>,
    telemetry: Arc<Telemetry>,
    aggregator: Mutex<Aggregator>,
    ratio: f64,
}

impl std::fmt::Debug for CldapInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CldapInstance")
            .field("profile", &self.profile)
            .field("ratio", &self.ratio)
            .finish_non_exhaustive()
    }
}

impl CldapInstance {
    /// An instance answering with `responder`; `ratio` is the node's amplification ratio.
    pub fn new(
        profile: String,
        warnings: Vec<String>,
        responder: CldapResponder,
        telemetry: Arc<Telemetry>,
        events: AggregationSettings,
        ratio: f64,
        now: Duration,
    ) -> Self {
        Self {
            profile,
            warnings,
            responder: Mutex::new(responder),
            telemetry,
            aggregator: Mutex::new(Aggregator::new(events, now)),
            ratio,
        }
    }

    /// The replies and the engine events of one datagram, the replies within the node's bound.
    fn handle(&self, ctx: &SessionCtx, payload: &[u8]) -> (Vec<Bytes>, Vec<LdapEvent>, bool) {
        let peer = ctx.conn.peer;
        let actions = self
            .responder
            .lock()
            .handle_datagram(ctx.env.now(), peer, payload);
        let mut replies = Vec::new();
        let mut events = Vec::new();
        for a in actions {
            match a {
                CldapAction::Reply { to, payload } if to == peer => {
                    replies.push(Bytes::from(payload));
                }
                // Never anywhere but the source.
                CldapAction::Reply { .. } => {}
                CldapAction::Event(e) => events.push(*e),
            }
        }
        let total: usize = replies.iter().map(Bytes::len).sum();
        let over = total > reply_bound(self.ratio, payload.len());
        if over {
            for _ in &replies {
                Metrics::inc(&ctx.metrics.datagram_amplification_refused);
            }
            replies.clear();
        }
        (replies, events, over)
    }

    fn summary_payload(s: &WindowSummary) -> Payload {
        let mut d = LdapDetail {
            operation: Some("cldap".into()),
            ..LdapDetail::default()
        };
        d.extra.insert(
            "aggregate".into(),
            serde_json::to_value(s).unwrap_or(serde_json::Value::Null),
        );
        Payload::Ldap(d)
    }

    async fn publish(&self, ctx: &TickCtx, summaries: Vec<WindowSummary>) {
        for s in summaries {
            let e = summary_event(&ctx.emitter, Self::summary_payload(&s), &s);
            ctx.emitter.emit(e).await;
        }
    }
}

impl ServiceInstance for CldapInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(
        self: Arc<Self>,
        _io: rsh_base::BoxedIo,
        _ctx: SessionCtx,
    ) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async { SessionEnd::reason("not_a_stream_service") })
    }

    fn datagram(
        self: Arc<Self>,
        datagram: DatagramIn,
        ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(async move {
            let payload = datagram.payload;
            let (replies, events, over) = self.handle(&ctx, &payload);
            let mono = ctx.env.monotonic();
            let wall = Timestamp::now(ctx.env.as_ref());
            let ip = ctx.conn.peer.ip();
            let mut publish = Vec::new();
            {
                let mut agg = self.aggregator.lock();
                agg.datagram(
                    mono,
                    wall,
                    &ctx.conn,
                    ctx.actor.as_deref(),
                    payload.len(),
                    &replies,
                );
                if over && agg.offer(mono, ip, "node_amplification_bound", "node-bound", false) {
                    let mut p = anomaly_payload(
                        "cldap",
                        "reply_over_node_amplification",
                        "the reply exceeded the node's amplification ratio and was not sent",
                    );
                    if let Payload::Anomaly(a) = &mut p {
                        a.extra.insert("request_bytes".into(), json!(payload.len()));
                    }
                    publish.push(boxed::event(&ctx.emitter, p));
                }
                for e in &events {
                    let (category, dedup) = Telemetry::cldap_kind(e);
                    if agg.offer(mono, ip, &category, &dedup, false) {
                        publish.extend(self.telemetry.events(&ctx.emitter, e));
                    }
                }
            }
            for e in publish {
                boxed::emit(&ctx.emitter, e).await;
            }
            replies
        })
    }

    fn wants_tick(&self) -> bool {
        true
    }

    fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>> {
        Box::pin(async move {
            let due = self.aggregator.lock().close_due(now);
            self.publish(&ctx, due).await;
            Vec::new()
        })
    }

    fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let now = ctx.env.monotonic();
            let all = self.aggregator.lock().close_all(now);
            self.publish(&ctx, all).await;
        })
    }
}
