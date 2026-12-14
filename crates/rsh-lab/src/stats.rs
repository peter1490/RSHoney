//! Statistics: two-sample Kolmogorov–Smirnov test (docs/01 §4 C7, docs/03 §11).

use serde::{Deserialize, Serialize};

/// Result of a two-sample KS test.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct KsResult {
    /// Largest distance between the two empirical distribution functions.
    pub d: f64,
    /// Asymptotic p-value (Numerical Recipes `probks` with the small-sample correction).
    pub p_value: f64,
    pub n: usize,
    pub m: usize,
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
    let ne = (n as f64 * m as f64) / (n as f64 + m as f64);
    let sq = ne.sqrt();
    let p_value = q_ks((sq + 0.12 + 0.11 / sq) * d);
    Some(KsResult { d, p_value, n, m })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_samples_pass() {
        let a: Vec<f64> = (0..20).map(f64::from).collect();
        let r = ks_two_sample(&a, &a).unwrap();
        assert_eq!(r.d, 0.0);
        assert!((r.p_value - 1.0).abs() < 1e-9);
    }

    #[test]
    fn separated_samples_fail() {
        let a: Vec<f64> = (0..8).map(|i| 100.0 + f64::from(i)).collect();
        let b: Vec<f64> = (0..5).map(|i| 30_000.0 + f64::from(i)).collect();
        let r = ks_two_sample(&a, &b).unwrap();
        assert_eq!(r.d, 1.0);
        assert!(r.p_value < 0.01, "{}", r.p_value);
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
