//! Over-long fields: absolute thresholds from the descriptor, and outliers against a learned
//! per-route baseline of log-lengths (Welford mean and variance).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared};
use crate::span::{Evidence, Field, Span, lossy_name};

/// Measures kept per observation (bounds the baseline state per route).
pub const MAX_MEASURES: usize = 32;

/// Running statistics of `ln(1 + length)` for one route field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LengthStats {
    /// Samples.
    pub n: u64,
    /// Running mean of `ln(1 + len)`.
    pub mean: f64,
    /// Running sum of squared deviations.
    pub m2: f64,
}

impl LengthStats {
    /// Adds one length.
    pub fn push(&mut self, len: usize) {
        let x = (len as f64).ln_1p();
        self.n = self.n.saturating_add(1);
        let d = x - self.mean;
        self.mean += d / self.n as f64;
        self.m2 += d * (x - self.mean);
    }

    /// Sample standard deviation (0 with fewer than two samples).
    pub fn std(&self) -> f64 {
        if self.n < 2 {
            0.0
        } else {
            (self.m2 / (self.n - 1) as f64).max(0.0).sqrt()
        }
    }

    /// Combines two summaries of disjoint samples (Chan's parallel formula): the result is
    /// what one summary fed both sample sets would hold, up to rounding. A non-finite result
    /// (from a crafted snapshot) keeps `self` unchanged.
    pub fn merge(&mut self, other: &LengthStats) {
        if other.n == 0 {
            return;
        }
        if self.n == 0 {
            *self = *other;
            return;
        }
        let n = self.n.saturating_add(other.n);
        let (na, nb, nn) = (self.n as f64, other.n as f64, n as f64);
        let delta = other.mean - self.mean;
        let mean = self.mean + delta * nb / nn;
        let m2 = self.m2 + other.m2 + delta * delta * na * nb / nn;
        if mean.is_finite() && m2.is_finite() {
            *self = LengthStats { n, mean, m2 };
        }
    }

    /// Standard score of `len` against this baseline (std floored at 0.25).
    pub fn z(&self, len: usize) -> f64 {
        ((len as f64).ln_1p() - self.mean) / self.std().max(0.25)
    }
}

/// Baselines of the current route, by measure key.
pub type LengthBaselines = BTreeMap<String, LengthStats>;

/// One length measured on an observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LengthMeasure {
    /// `line`, `path`, `seg`, `q:<name>`, `h:<name>`, `body` or `raw`.
    pub key: String,
    /// Length in bytes.
    pub len: usize,
    /// Where it is.
    pub span: Span,
    /// Which field.
    pub field: Field,
}

/// The lengths measured on an observation (at most [`MAX_MEASURES`]).
pub fn length_measures(p: &Prepared<'_>) -> Vec<LengthMeasure> {
    let raw = p.raw;
    let mut out = Vec::new();
    let push = |out: &mut Vec<LengthMeasure>, key: String, span: Span, field: Field| {
        if out.len() < MAX_MEASURES {
            out.push(LengthMeasure {
                key,
                len: span.len(),
                span,
                field,
            });
        }
    };
    match p.http {
        Some(v) => {
            push(&mut out, "line".into(), v.request_line, Field::RequestLine);
            push(&mut out, "path".into(), v.path, Field::Path);
            // Longest path segment.
            let pb = v.path.slice(raw);
            let mut best = Span::new(v.path.start, v.path.start);
            let mut start = 0usize;
            for i in 0..=pb.len() {
                if i == pb.len() || pb.get(i) == Some(&b'/') {
                    if i - start > best.len() {
                        best = Span::new(v.path.start + start, v.path.start + i);
                    }
                    start = i + 1;
                }
            }
            push(&mut out, "seg".into(), best, Field::Path);
            if !v.body.is_empty() {
                push(&mut out, "body".into(), v.body, Field::Body);
            }
            for q in &v.query_pairs {
                if let Some(val) = q.value {
                    let name = lossy_name(q.key.slice(raw), 64);
                    push(&mut out, format!("q:{name}"), val, Field::QueryValue(name));
                }
            }
            for h in &v.headers {
                let name = v.header_name(raw, h);
                push(
                    &mut out,
                    format!("h:{name}"),
                    h.value,
                    Field::HeaderValue(name),
                );
            }
        }
        None => push(&mut out, "raw".into(), Span::new(0, raw.len()), Field::Raw),
    }
    out
}

fn threshold(m: &CompiledMarkers, key: &str) -> usize {
    let l = &m.desc.lengths;
    match key {
        "line" => l.request_line,
        "path" => l.path,
        "seg" => l.path_segment,
        "body" => l.body,
        "raw" => l.raw,
        k if k.starts_with("q:") => l.query_value,
        k if k.starts_with("h:") => l.header_value,
        _ => usize::MAX,
    }
}

/// Runs the length extractor against the route's baselines.
pub fn extract(
    p: &Prepared<'_>,
    m: &CompiledMarkers,
    baselines: &LengthBaselines,
) -> Option<FeatureResult> {
    let l = &m.desc.lengths;
    let mut c = Collector::new(FeatureKind::Length, m.limits().max_evidence);
    for ms in length_measures(p) {
        let abs = threshold(m, &ms.key).max(1);
        if ms.len > abs {
            let ratio = ms.len as f64 / abs as f64;
            c.raise(0.5 + 0.25 * ratio.log2());
            let label = format!(
                "over-long {} ({} bytes, limit {abs})",
                ms.field.label(),
                ms.len
            );
            c.label(format!("over-long {}", ms.field.label()));
            c.evidence(Evidence::new(p.raw, ms.span, ms.field.clone(), label));
        }
        if let Some(st) = baselines.get(&ms.key)
            && st.n >= l.min_samples
            && ms.len >= l.min_outlier_len
        {
            let z = st.z(ms.len);
            if z >= l.z_threshold {
                c.raise(0.4 + 0.1 * (z - l.z_threshold));
                c.label(format!(
                    "length outlier for this route: {}",
                    ms.field.label()
                ));
                let label = format!("length outlier (z = {z:.1}, {} bytes)", ms.len);
                c.evidence(Evidence::new(p.raw, ms.span, ms.field.clone(), label));
            }
        }
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};

    fn run(req: &[u8], b: &LengthBaselines) -> Option<FeatureResult> {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let v = parse_http(req, &HttpLimits::default());
        let p = prepare(req, Some(&v), "http", &m);
        extract(&p, &m, b)
    }

    #[test]
    fn absolute_threshold() {
        let mut req = b"GET /a?id=".to_vec();
        req.extend(std::iter::repeat_n(b'A', 5000));
        req.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let r = run(&req, &LengthBaselines::new()).unwrap();
        assert!(r.value >= 0.5);
        assert!(r.evidence.iter().all(|e| e.span.within(req.len())));
        assert!(run(b"GET /a?id=12 HTTP/1.1\r\n\r\n", &LengthBaselines::new()).is_none());
    }

    #[test]
    fn baseline_outlier() {
        let mut st = LengthStats::default();
        for i in 0..100 {
            st.push(8 + (i % 5));
        }
        let mut b = LengthBaselines::new();
        b.insert("q:id".into(), st);
        let mut req = b"GET /a?id=".to_vec();
        req.extend(std::iter::repeat_n(b'7', 400));
        req.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let r = run(&req, &b).unwrap();
        assert!(r.labels.iter().any(|l| l.contains("outlier")), "{r:?}");
        // Same length without a baseline: below the absolute threshold, nothing.
        assert!(run(&req, &LengthBaselines::new()).is_none());
        // A normal length against the baseline: nothing.
        assert!(run(b"GET /a?id=123456789 HTTP/1.1\r\n\r\n", &b).is_none());
    }

    #[test]
    fn welford_matches_direct_computation() {
        let xs = [3usize, 10, 100, 7, 7, 64];
        let mut st = LengthStats::default();
        for &x in &xs {
            st.push(x);
        }
        let logs: Vec<f64> = xs.iter().map(|&x| (x as f64).ln_1p()).collect();
        let mean = logs.iter().sum::<f64>() / logs.len() as f64;
        let var = logs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (logs.len() - 1) as f64;
        assert!((st.mean - mean).abs() < 1e-12);
        assert!((st.std() - var.sqrt()).abs() < 1e-12);
    }
}
