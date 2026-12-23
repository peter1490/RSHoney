//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rsh_base::Env;

use rsh_publish::indicator::{EvidenceRef, ExploitStage, HashAlgorithm, SourceClass};
use rsh_publish::net::Cidr;
use rsh_publish::policy::{FeedPolicy, FeedPurpose};
use rsh_publish::{IndicatorCandidate, IndicatorKind, IndicatorValue, Timestamp};

/// Compile time used throughout: 2025-12-06T05:46:40Z.
pub const T0: i64 = 1_765_000_000;

/// An `Env` whose clocks follow tokio's (paused) time, with seeded randomness.
pub struct TokioEnv {
    start: tokio::time::Instant,
    rng: Mutex<u64>,
}

impl TokioEnv {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: tokio::time::Instant::now(),
            rng: Mutex::new(7),
        })
    }
}

impl Env for TokioEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(T0 as u64) + self.monotonic()
    }
    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        let mut s = self.rng.lock();
        for b in buf {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
    }
}

/// `T0 + offset` seconds.
pub fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::from_unix_secs(T0 + offset_secs)
}

/// `T0 + offset` milliseconds.
pub fn ts_ms(offset_ms: i64) -> Timestamp {
    Timestamp::from_unix_millis(T0 * 1000 + offset_ms)
}

pub fn now() -> Timestamp {
    ts(0)
}

pub fn ip(s: &str) -> IpAddr {
    IpAddr::from_str(s).unwrap()
}

pub fn addr(s: &str) -> IndicatorValue {
    IndicatorValue::Address { value: ip(s) }
}

pub fn net(s: &str) -> IndicatorValue {
    IndicatorValue::Network {
        value: Cidr::parse(s).unwrap(),
    }
}

pub fn url(s: &str) -> IndicatorValue {
    IndicatorValue::Url { value: s.into() }
}

pub fn domain(s: &str) -> IndicatorValue {
    IndicatorValue::Domain { value: s.into() }
}

pub fn hash(algorithm: HashAlgorithm, s: &str) -> IndicatorValue {
    IndicatorValue::FileHash {
        algorithm,
        value: s.into(),
    }
}

pub fn fp(method: &str, value: &str) -> IndicatorValue {
    IndicatorValue::ClientFingerprint {
        method: method.into(),
        value: value.into(),
    }
}

pub fn ev(id: &str, stage: Option<ExploitStage>, honey: bool) -> EvidenceRef {
    EvidenceRef {
        session_id: id.into(),
        observed_at: ts(-60),
        stage,
        honey_credential: honey,
        vulns: Vec::new(),
    }
}

/// A candidate that every default policy accepts: exploit execution, confidence 80, seen in the
/// last hour, expiring in a day.
pub fn cand(indicator: IndicatorValue) -> IndicatorCandidate {
    IndicatorCandidate {
        indicator,
        confidence: 80,
        first_seen: ts(-3600),
        last_seen: ts(-60),
        expires: Some(ts(86_400)),
        source_class: SourceClass::ExploitSprayer,
        tags: BTreeSet::new(),
        evidence: vec![ev("sess-0001", Some(ExploitStage::Execution), false)],
    }
}

/// A blocking feed for addresses and networks, 7-day TTL.
pub fn blocking() -> FeedPolicy {
    FeedPolicy::blocking("block-v4v6", "Blocking feed", 7 * 86_400)
}

/// An indicator-set feed carrying every kind, 30-day TTL.
pub fn indicator_set() -> FeedPolicy {
    let mut p = FeedPolicy::blocking("intel-all", "Indicator set", 30 * 86_400);
    p.purpose = FeedPurpose::IndicatorSet;
    p.kinds = [
        IndicatorKind::Address,
        IndicatorKind::Network,
        IndicatorKind::Url,
        IndicatorKind::Domain,
        IndicatorKind::FileHash,
        IndicatorKind::ClientFingerprint,
    ]
    .into_iter()
    .collect();
    p
}

pub const SHA256_A: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
pub const MD5_A: &str = "098f6bcd4621d373cade4e832627b4f6";
pub const SHA1_A: &str = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";

/// A mixed candidate set used by the format and determinism tests. Values are synthetic and
/// chosen from ranges that are not protected (198.18.0.0/15, 2001:2::/48) and from the
/// non-existent `zz` top-level label; several carry attacker-style strings.
pub fn mixed_candidates() -> Vec<IndicatorCandidate> {
    let mut out = Vec::new();
    let mut a = cand(addr("198.18.0.10"));
    a.tags = ["exploit".to_string(), "cve-2024-21762".to_string()]
        .into_iter()
        .collect();
    a.evidence = vec![
        EvidenceRef {
            vulns: vec!["CVE-2024-21762".into()],
            ..ev("sess-a1", Some(ExploitStage::PayloadDelivery), false)
        },
        ev("sess-a2", Some(ExploitStage::Trigger), false),
    ];
    out.push(a);
    let mut b = cand(addr("2001:2::beef"));
    b.confidence = 95;
    b.source_class = SourceClass::HandsOnOperator;
    b.evidence = vec![ev("sess-b1", None, true)];
    out.push(b);
    out.push(cand(net("198.18.1.0/24")));
    let mut u = cand(url(
        "http://evil.zz/=cmd|' /C calc'!A0?q=<script>alert(1)</script>",
    ));
    u.confidence = 70;
    out.push(u);
    out.push(cand(domain("C2.Evil.ZZ.")));
    out.push(cand(hash(HashAlgorithm::Sha256, SHA256_A)));
    out.push(cand(hash(HashAlgorithm::Md5, MD5_A)));
    out.push(cand(fp("ja4", "t13d1516h2_8daaf6152771_02713d6af862")));
    // Strings that pass validation yet start with spreadsheet formula triggers.
    let mut t = cand(addr("198.18.0.11"));
    t.tags = ["=1+2".to_string(), "-sum".to_string()]
        .into_iter()
        .collect();
    // ("=1+2" is not a valid tag: the compiler drops it with a warning.)
    t.evidence = vec![ev("-2-3", Some(ExploitStage::Trigger), false)];
    out.push(t);
    out.push(cand(fp("hassh", "@SUM(1+1)*cmd|'/C.calc'!A0")));
    out
}

/// Path of a golden fixture.
pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// The header every golden fixture starts with (it imitates what a consumer would ingest, and
/// was not captured from one).
pub const UNVERIFIED: &str = "UNVERIFIED — not captured from a reference system";

/// Compares `actual` with the golden file `name` (after its header line). With
/// `RSH_PUBLISH_BLESS=1` the file is (re)written instead.
pub fn golden(name: &str, actual: &[u8]) {
    let path = fixture(name);
    let header = format!("# {UNVERIFIED}\n");
    if std::env::var_os("RSH_PUBLISH_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = header.clone().into_bytes();
        bytes.extend_from_slice(actual);
        std::fs::write(&path, bytes).unwrap();
        return;
    }
    let stored = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden file {} ({e}); run with RSH_PUBLISH_BLESS=1",
            path.display()
        )
    });
    let body = stored.strip_prefix(header.as_bytes()).unwrap_or_else(|| {
        panic!(
            "{} does not start with the UNVERIFIED header",
            path.display()
        )
    });
    if body != actual {
        panic!(
            "golden mismatch for {name}\n--- expected\n{}\n--- actual\n{}",
            String::from_utf8_lossy(body),
            String::from_utf8_lossy(actual)
        );
    }
}
