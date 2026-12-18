//! Lab replay requests (docs/05 §2.5): what the lab needs to replay a candidate against
//! reference builds. Data only — this crate never sends anything.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::candidate::Candidate;
use crate::followup::FollowUpEvidence;
use crate::span::Evidence;

/// One later request to replay after the first one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayStep {
    /// Delay after the first request, in milliseconds, as observed.
    pub delay_ms: u64,
    /// Protocol of the later request.
    pub protocol: String,
    /// The later request (capped when it was recorded).
    #[serde(with = "crate::b64serde::bytes")]
    pub raw: Bytes,
    /// The bytes were cut when recorded.
    pub raw_truncated: bool,
    /// Why it is part of the sequence (`payload echo of …`, `second stage after …`).
    pub reason: String,
    /// Template of the later request.
    pub template: String,
}

/// A replay request for the lab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayRequest {
    /// Candidate id.
    pub candidate: String,
    /// Template id.
    pub template: String,
    /// Human-readable template.
    pub template_text: String,
    /// Protocol of the best example.
    pub protocol: String,
    /// The best example's request bytes.
    #[serde(with = "crate::b64serde::bytes")]
    pub raw: Bytes,
    /// The bytes were cut at `max_example_bytes`.
    pub raw_truncated: bool,
    /// Product of the best example.
    pub product: String,
    /// Versions seen on that product (replay against these first).
    pub versions: BTreeSet<String>,
    /// Every product and versions the candidate touched.
    pub products: BTreeMap<String, BTreeSet<String>>,
    /// The surface answered without authentication.
    pub pre_auth: bool,
    /// Follow-up requests, in observed order, to replay after `raw`.
    pub follow_ups: Vec<ReplayStep>,
    /// Score when the request was built.
    pub score: f64,
    /// Where the payload is in `raw` (byte offsets).
    pub evidence: Vec<Evidence>,
}

/// One step per later request: several kinds of evidence about the same later request
/// (a payload echo that is also a second stage) are merged, reasons joined.
fn steps<'a>(evidence: impl Iterator<Item = &'a FollowUpEvidence>) -> Vec<ReplayStep> {
    let mut out: Vec<(String, ReplayStep)> = Vec::new();
    for f in evidence {
        if let Some((_, s)) = out.iter_mut().find(|(id, _)| *id == f.later_obs) {
            s.reason.push_str("; ");
            s.reason.push_str(&f.kind.describe());
            continue;
        }
        out.push((
            f.later_obs.clone(),
            ReplayStep {
                delay_ms: f.delay_ms,
                protocol: f.later_protocol.clone(),
                raw: f.later_raw.clone(),
                raw_truncated: f.later_raw_truncated,
                reason: f.kind.describe(),
                template: f.later_template.clone(),
            },
        ));
    }
    let mut v: Vec<ReplayStep> = out.into_iter().map(|(_, s)| s).collect();
    v.sort_by_key(|s| s.delay_ms);
    v
}

/// Builds the replay request of a candidate. Follow-ups of the best example come first; when
/// it has none, those attached to other observations of the candidate show the sequence.
pub fn replay_request(c: &Candidate) -> ReplayRequest {
    let best = &c.best;
    let product = best.obs.context.product.clone();
    let mut follow_ups = steps(c.follow_ups.iter().filter(|f| f.earlier_obs == best.obs.id));
    if follow_ups.is_empty() {
        follow_ups = steps(c.follow_ups.iter());
    }
    ReplayRequest {
        candidate: c.id.clone(),
        template: c.template.clone(),
        template_text: c.template_text.clone(),
        protocol: best.obs.protocol.clone(),
        raw: best.obs.raw.clone(),
        raw_truncated: best.raw_truncated,
        versions: c.products.get(&product).cloned().unwrap_or_default(),
        product,
        products: c.products.clone(),
        pre_auth: best.inputs.pre_auth,
        follow_ups,
        score: c.score.total,
        evidence: best.score.evidence.clone(),
    }
}
