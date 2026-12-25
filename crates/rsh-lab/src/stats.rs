//! Statistics for the timing gate (docs/01 §4 C7, docs/03 §10–§11).
//!
//! * Two-sample Kolmogorov–Smirnov test per route class, with the **exact** permutation
//!   distribution of the statistic (no-ties lattice-path recursion) when `n·m` is small enough,
//!   else the asymptotic Kolmogorov distribution. With ties the exact no-ties p-value is
//!   conservative.
//! * The van Elteren stratified Wilcoxon test over all classes (strata): one omnibus test with
//!   power against a shift that is consistent across classes, which per-class tests with few
//!   samples cannot see.
//! * Holm–Bonferroni step-down adjustment over the family of tests, so the gate's family-wise
//!   false-alarm rate is at most the nominal level whatever the dependence between tests.

use serde::{Deserialize, Serialize};

/// Largest `n·m` for which the exact KS distribution is computed (O(n·m) time, O(n+m) memory).
pub const KS_EXACT_MAX_CELLS: usize = 4_000_000;

/// Result of a two-sample KS test.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct KsResult {
    /// Largest distance between the two empirical distribution functions.
    pub d: f64,
    /// Two-sided p-value: exact (permutation, no ties) when `exact`, else asymptotic
    /// (Numerical Recipes `probks` with the small-sample correction).
    pub p_value: f64,
    pub n: usize,
    pub m: usize,
    /// The p-value is the exact one.
    #[serde(default)]
    pub exact: bool,
}

/// Kolmogorov distribution tail `Q_KS(λ) = 2 Σ (-1)^(j-1) exp(-2 j² λ²)`.
pub fn q_ks(lambda: f64) -> f64 {
    if lambda < 0.2 {
        return 1.0;
    }
    let a2 = -2.0 * lambda * lambda;
    let mut sum = 0.0;
    let mut sign = 1.0;
    let mut prev = 0.0f64;
    for j in 1..=200 {
        let jf = f64::from(j);
        let term = sign * 2.0 * (a2 * jf * jf).exp();
        sum += term;
        if term.abs() <= 1e-10 * prev.abs() || term.abs() <= 1e-12 * sum.abs() {
            return sum.clamp(0.0, 1.0);
        }
        sign = -sign;
        prev = term;
    }
    1.0
}

fn ks_asymptotic_p(d: f64, n: usize, m: usize) -> f64 {
    let ne = (n as f64 * m as f64) / (n as f64 + m as f64);
    let sq = ne.sqrt();
    q_ks((sq + 0.12 + 0.11 / sq) * d)
}

/// Exact `P(D ≥ d)` under the null for samples of sizes `n` and `m` without ties
/// (Hodges' lattice-path count, normalised at each step so nothing overflows). `None` when
/// `n·m` exceeds [`KS_EXACT_MAX_CELLS`] or a size is zero.
pub fn ks_exact_p(d: f64, n: usize, m: usize) -> Option<f64> {
    if n == 0 || m == 0 || n.checked_mul(m)? > KS_EXACT_MAX_CELLS || !d.is_finite() {
        return None;
    }
    let (small, large) = if n <= m { (n, m) } else { (m, n) };
    let (md, nd) = (small as f64, large as f64);
    // Paths with |i/md - j/nd| > q are excluded: q sits half a grid step below d, so the
    // recursion gives P(D < d) for the attainable values of D.
    let q = (0.5 + (d * md * nd - 1e-7).floor()) / (md * nd);
    let mut u = vec![0.0f64; large + 1];
    for (j, uj) in u.iter_mut().enumerate() {
        *uj = if (j as f64 / nd) > q { 0.0 } else { 1.0 };
    }
    for i in 1..=small {
        let w = i as f64 / (i + large) as f64;
        let fi = i as f64 / md;
        let first = if fi > q {
            0.0
        } else {
            w * u.first().copied().unwrap_or(0.0)
        };
        if let Some(u0) = u.get_mut(0) {
            *u0 = first;
        }
        for j in 1..=large {
            let prev = u.get(j - 1).copied().unwrap_or(0.0);
            if let Some(uj) = u.get_mut(j) {
                *uj = if (fi - j as f64 / nd).abs() > q {
                    0.0
                } else {
                    w * *uj + prev
                };
            }
        }
    }
    let below = u.get(large).copied().unwrap_or(0.0);
    Some((1.0 - below).clamp(0.0, 1.0))
}

/// Two-sided p-value of a KS distance `d` for sizes `n`, `m` (exact when possible).
pub fn ks_p_value(d: f64, n: usize, m: usize) -> (f64, bool) {
    match ks_exact_p(d, n, m) {
        Some(p) => (p, true),
        None => (ks_asymptotic_p(d, n, m), false),
    }
}

/// Two-sample KS test. `None` when a sample is empty or contains NaN.
pub fn ks_two_sample(a: &[f64], b: &[f64]) -> Option<KsResult> {
    if a.is_empty() || b.is_empty() || a.iter().chain(b).any(|x| x.is_nan()) {
        return None;
    }
    let mut x = a.to_vec();
    let mut y = b.to_vec();
    x.sort_by(f64::total_cmp);
    y.sort_by(f64::total_cmp);
    let (n, m) = (x.len(), y.len());
    let d = ks_distance(&x, &y)?;
    let (p_value, exact) = ks_p_value(d, n, m);
    Some(KsResult {
        d,
        p_value,
        n,
        m,
        exact,
    })
}

/// The KS statistic of two samples sorted in ascending order. `None` when one is empty.
pub fn ks_distance(x: &[f64], y: &[f64]) -> Option<f64> {
    let (n, m) = (x.len(), y.len());
    if n == 0 || m == 0 {
        return None;
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut d = 0.0f64;
    while i < n && j < m {
        let (xi, yj) = (x.get(i).copied()?, y.get(j).copied()?);
        let v = xi.min(yj);
        while i < n && x.get(i).is_some_and(|&t| t <= v) {
            i += 1;
        }
        while j < m && y.get(j).is_some_and(|&t| t <= v) {
            j += 1;
        }
        let fa = i as f64 / n as f64;
        let fb = j as f64 / m as f64;
        d = d.max((fa - fb).abs());
    }
    Some(d)
}

/// Smallest p-value the KS test can produce for sizes `n`, `m` (at `D = 1`).
pub fn ks_min_p(n: usize, m: usize) -> f64 {
    ks_p_value(1.0, n, m).0
}

/// Smallest KS distance whose p-value is at most `alpha` for sizes `n`, `m`; `None` when no
/// distance reaches it (the test cannot reject at that level).
pub fn ks_critical_d(n: usize, m: usize, alpha: f64) -> Option<f64> {
    if n == 0 || m == 0 || ks_min_p(n, m) > alpha {
        return None;
    }
    // Attainable distances |i/n − j/m| are the multiples of 1/lcm(n, m); p is non-increasing
    // in d.
    let cells = n.checked_mul(m)? / gcd(n, m);
    let (mut lo, mut hi) = (0usize, cells);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let d = mid as f64 / cells as f64;
        if ks_p_value(d, n, m).0 <= alpha {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(hi as f64 / cells as f64)
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a.max(1)
}

/// Holm–Bonferroni adjusted p-values, in the input order: reject hypothesis `i` at family-wise
/// level `α` exactly when `adjusted[i] ≤ α`.
pub fn holm_adjust(p: &[f64]) -> Vec<f64> {
    let k = p.len();
    let mut order: Vec<usize> = (0..k).collect();
    order.sort_by(|&a, &b| {
        p.get(a)
            .copied()
            .unwrap_or(1.0)
            .total_cmp(&p.get(b).copied().unwrap_or(1.0))
    });
    let mut out = vec![1.0f64; k];
    let mut running = 0.0f64;
    for (rank, &i) in order.iter().enumerate() {
        let pi = p.get(i).copied().unwrap_or(1.0);
        let pi = if pi.is_nan() { 1.0 } else { pi };
        let adj = ((k - rank) as f64 * pi).min(1.0);
        running = running.max(adj);
        if let Some(o) = out.get_mut(i) {
            *o = running;
        }
    }
    out
}

/// Complementary error function (Numerical Recipes `erfcc`, fractional error < 1.2e-7).
pub fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.265_512_23
            + t * (1.000_023_68
                + t * (0.374_091_96
                    + t * (0.096_784_18
                        + t * (-0.186_288_06
                            + t * (0.278_868_07
                                + t * (-1.135_203_98
                                    + t * (1.488_515_87
                                        + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

/// Two-sided normal p-value of a z statistic.
pub fn normal_two_sided_p(z: f64) -> f64 {
    if !z.is_finite() {
        return if z.is_nan() { 1.0 } else { 0.0 };
    }
    erfc(z.abs() / std::f64::consts::SQRT_2).clamp(0.0, 1.0)
}

/// Standard normal quantile (Acklam's rational approximation, relative error < 1.2e-9).
pub fn normal_quantile(p: f64) -> f64 {
    if p <= 0.0 {
        return f64::NEG_INFINITY;
    }
    if p >= 1.0 {
        return f64::INFINITY;
    }
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996,
        3.754_408_661_907_416,
    ];
    let low = 0.024_25;
    if p < low {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= 1.0 - low {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

/// Result of the van Elteren stratified rank-sum test.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct VanElteren {
    /// Strata used (both samples non-empty).
    pub strata: usize,
    /// Standardised statistic: positive when the second sample (candidate) is larger.
    pub z: f64,
    /// Two-sided normal p-value.
    pub p_value: f64,
    /// Pooled estimate of P(candidate > reference) (ties count one half).
    pub superiority: f64,
    /// `Σ nᵢmᵢ/(nᵢ+mᵢ+1)`: the information of the design (sets the detectable shift).
    pub information: f64,
}

/// Midranks (1-based) of `v`.
fn midranks(v: &[f64]) -> (Vec<f64>, f64) {
    let mut idx: Vec<usize> = (0..v.len()).collect();
    idx.sort_by(|&a, &b| {
        v.get(a)
            .copied()
            .unwrap_or(0.0)
            .total_cmp(&v.get(b).copied().unwrap_or(0.0))
    });
    let mut ranks = vec![0.0f64; v.len()];
    let mut ties = 0.0f64;
    let mut s = 0usize;
    while s < idx.len() {
        let vs = idx.get(s).and_then(|&i| v.get(i)).copied().unwrap_or(0.0);
        let mut e = s + 1;
        while e < idx.len() && idx.get(e).and_then(|&i| v.get(i)).copied() == Some(vs) {
            e += 1;
        }
        let r = (s + e + 1) as f64 / 2.0;
        for &i in idx.get(s..e).unwrap_or(&[]) {
            if let Some(x) = ranks.get_mut(i) {
                *x = r;
            }
        }
        let t = (e - s) as f64;
        ties += t * t * t - t;
        s = e;
    }
    (ranks, ties)
}

/// Van Elteren test over strata `(reference, candidate)`: Mann–Whitney statistics per stratum,
/// weighted by `1/(nᵢ+mᵢ+1)`, tie-corrected variance, normal approximation. `None` when no
/// stratum has both samples, or the variance is zero.
pub fn van_elteren(strata: &[(Vec<f64>, Vec<f64>)]) -> Option<VanElteren> {
    let (mut t, mut var, mut used, mut info, mut wu) = (0.0f64, 0.0f64, 0usize, 0.0f64, 0.0f64);
    for (a, b) in strata {
        if a.is_empty() || b.is_empty() || a.iter().chain(b).any(|x| x.is_nan()) {
            continue;
        }
        let (n, m) = (a.len() as f64, b.len() as f64);
        let total = n + m;
        let pooled: Vec<f64> = a.iter().chain(b).copied().collect();
        let (ranks, ties) = midranks(&pooled);
        let w_rank: f64 = ranks.get(a.len()..).unwrap_or(&[]).iter().sum();
        let u = w_rank - m * (m + 1.0) / 2.0;
        let w = 1.0 / (total + 1.0);
        let v_u = if total > 1.0 {
            n * m / 12.0 * ((total + 1.0) - ties / (total * (total - 1.0)))
        } else {
            0.0
        };
        t += w * (u - n * m / 2.0);
        var += w * w * v_u;
        info += n * m / (total + 1.0);
        wu += w * u;
        used += 1;
    }
    if used == 0 || var <= 0.0 {
        return None;
    }
    let z = t / var.sqrt();
    Some(VanElteren {
        strata: used,
        z,
        p_value: normal_two_sided_p(z),
        superiority: if info > 0.0 { wu / info } else { 0.5 },
        information: info,
    })
}

/// Smallest `|P(candidate > reference) − ½|` the van Elteren test detects with probability
/// `power` at two-sided level `alpha`, for a design of the given information.
pub fn van_elteren_detectable(information: f64, alpha: f64, power: f64) -> f64 {
    if information <= 0.0 {
        return f64::INFINITY;
    }
    let z = normal_quantile(1.0 - alpha / 2.0) + normal_quantile(power);
    z / (12.0 * information).sqrt()
}

/// Median of a sample (0 when empty).
pub fn median_u64(v: &[u64]) -> u64 {
    let mut s = v.to_vec();
    s.sort_unstable();
    match s.len() {
        0 => 0,
        n => s.get(n / 2).copied().unwrap_or(0),
    }
}

/// The `q` quantile (0..=1) of a sample, by nearest rank (0 when empty).
pub fn quantile_u64(v: &[u64], q: f64) -> u64 {
    let mut s = v.to_vec();
    s.sort_unstable();
    let last = s.len().saturating_sub(1);
    let at = (q.clamp(0.0, 1.0) * last as f64).round() as usize;
    s.get(at.min(last)).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_take_the_nearest_rank() {
        let v = [5, 1, 4, 2, 3];
        assert_eq!(quantile_u64(&v, 0.0), 1);
        assert_eq!(quantile_u64(&v, 0.25), 2);
        assert_eq!(quantile_u64(&v, 0.75), 4);
        assert_eq!(quantile_u64(&v, 2.0), 5);
        assert_eq!(quantile_u64(&[], 0.5), 0);
    }

    #[test]
    fn identical_samples_pass() {
        let a: Vec<f64> = (0..20).map(f64::from).collect();
        let r = ks_two_sample(&a, &a).unwrap();
        assert_eq!(r.d, 0.0);
        assert!((r.p_value - 1.0).abs() < 1e-9);
        assert!(r.exact);
    }

    #[test]
    fn separated_samples_fail() {
        let a: Vec<f64> = (0..8).map(|i| 100.0 + f64::from(i)).collect();
        let b: Vec<f64> = (0..5).map(|i| 30_000.0 + f64::from(i)).collect();
        let r = ks_two_sample(&a, &b).unwrap();
        assert_eq!(r.d, 1.0);
        // Exact: 2 / C(13, 5).
        assert!((r.p_value - 2.0 / 1287.0).abs() < 1e-12, "{}", r.p_value);
    }

    #[test]
    fn exact_distribution_known_values() {
        // D = 1 with n = m = 5: only the two fully separated orderings, 2 / C(10, 5).
        assert!((ks_min_p(5, 5) - 2.0 / 252.0).abs() < 1e-12);
        // D = 1 with n = m = 10: 2 / C(20, 10).
        assert!((ks_min_p(10, 10) - 2.0 / 184_756.0).abs() < 1e-15);
        // n = m = 3: P(D ≥ 2/3) = 0.6 (enumeration of the 20 orderings: 12 reach 2/3).
        let p = ks_exact_p(2.0 / 3.0, 3, 3).unwrap();
        assert!((p - 0.6).abs() < 1e-12, "{p}");
        assert_eq!(ks_exact_p(0.0, 3, 3), Some(1.0));
        // Symmetric in the sizes.
        let a = ks_exact_p(0.5, 4, 6).unwrap();
        let b = ks_exact_p(0.5, 6, 4).unwrap();
        assert!((a - b).abs() < 1e-12);
    }

    #[test]
    fn exact_agrees_with_asymptotic_for_large_samples() {
        let (n, m) = (400, 400);
        let d = 0.1;
        let e = ks_exact_p(d, n, m).unwrap();
        let a = ks_asymptotic_p(d, n, m);
        assert!((e - a).abs() < 0.01, "{e} vs {a}");
    }

    #[test]
    fn critical_distance() {
        // n = m = 5: no distance reaches 0.001; D = 1 reaches 0.01.
        assert_eq!(ks_critical_d(5, 5, 0.001), None);
        assert_eq!(ks_critical_d(5, 5, 0.01), Some(1.0));
        let d = ks_critical_d(40, 40, 0.05).unwrap();
        assert!(ks_p_value(d, 40, 40).0 <= 0.05);
        assert!(ks_p_value(d - 1.0 / 40.0, 40, 40).0 > 0.05);
        assert!(d > 0.25 && d < 0.35, "{d}");
    }

    #[test]
    fn holm_step_down() {
        let adj = holm_adjust(&[0.01, 0.04, 0.03, 0.5]);
        // Sorted: 0.01×4 = 0.04, 0.03×3 = 0.09, 0.04×2 = 0.08 → monotone 0.09, 0.5×1.
        assert!((adj[0] - 0.04).abs() < 1e-12);
        assert!((adj[2] - 0.09).abs() < 1e-12);
        assert!((adj[1] - 0.09).abs() < 1e-12);
        assert!((adj[3] - 0.5).abs() < 1e-12);
        assert!(holm_adjust(&[]).is_empty());
        assert_eq!(holm_adjust(&[0.9, 0.9]), vec![1.0, 1.0]);
    }

    #[test]
    fn normal_helpers() {
        assert!((normal_two_sided_p(1.959_964) - 0.05).abs() < 1e-6);
        assert!((normal_quantile(0.975) - 1.959_964).abs() < 1e-6);
        assert!((normal_quantile(0.8) - 0.841_621).abs() < 1e-6);
        assert!((normal_quantile(1e-6) + 4.753_424).abs() < 1e-5);
        assert_eq!(normal_two_sided_p(0.0), 1.0);
    }

    #[test]
    fn van_elteren_detects_a_consistent_shift_that_strata_cannot() {
        // 60 strata of 5 vs 5, candidate shifted by +1 inside interleaved values.
        let strata: Vec<(Vec<f64>, Vec<f64>)> = (0..60)
            .map(|s| {
                let base = f64::from(s) * 100.0;
                let a: Vec<f64> = (0..5).map(|i| base + f64::from(i) * 2.0).collect();
                let b: Vec<f64> = (0..5).map(|i| base + f64::from(i) * 2.0 + 3.0).collect();
                (a, b)
            })
            .collect();
        let v = van_elteren(&strata).unwrap();
        assert_eq!(v.strata, 60);
        assert!(v.z > 0.0 && v.p_value < 1e-6, "{v:?}");
        assert!(v.superiority > 0.5);
        // No stratum alone can reject at α = 0.05/61.
        assert!(ks_min_p(5, 5) > 0.05 / 61.0);
        let same: Vec<(Vec<f64>, Vec<f64>)> =
            strata.iter().map(|(a, _)| (a.clone(), a.clone())).collect();
        let v = van_elteren(&same).unwrap();
        assert!(v.z.abs() < 1e-9 && v.p_value > 0.99, "{v:?}");
        assert!(van_elteren(&[]).is_none());
        let d = van_elteren_detectable(227.0, 0.05 / 108.0, 0.8);
        assert!(d > 0.07 && d < 0.1, "{d}");
    }

    #[test]
    fn known_value() {
        // Q_KS(1.36) ≈ 0.049 (the 5 % critical value).
        assert!((q_ks(1.36) - 0.0494).abs() < 0.002, "{}", q_ks(1.36));
        assert!(ks_two_sample(&[], &[1.0]).is_none());
        assert!(ks_two_sample(&[f64::NAN], &[1.0]).is_none());
        assert_eq!(median_u64(&[3, 1, 2]), 2);
    }

    #[test]
    fn interleaved_samples_pass() {
        let a: Vec<f64> = (0..30).map(|i| f64::from(i * 2)).collect();
        let b: Vec<f64> = (0..30).map(|i| f64::from(i * 2 + 1)).collect();
        let r = ks_two_sample(&a, &b).unwrap();
        assert!(r.p_value > 0.5, "{r:?}");
    }
}
