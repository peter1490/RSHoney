//! Dry runs over a generated two-day event stream.

mod common;

use rsh_alert::{
    BacktestOptions, EngineConfig, Millis, RulePack, Timestamp, backtest, backtest_ndjson,
};
use serde_json::{Value, json};

const T0: i64 = 1_797_206_400_000; // 2026-12-14T00:00:00Z

fn at(ms: i64) -> String {
    Timestamp(T0 + ms).to_rfc3339()
}

/// Two days of synthetic traffic: commodity scanning every minute, a research scanner
/// probing a product we run every ten minutes, one brute-force burst, an exploit sprayer
/// three times, and one internal decoy touch.
fn stream() -> Vec<Value> {
    let mut out = Vec::new();
    let mut lcg: u64 = 42;
    let mut next = || {
        lcg = lcg.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        lcg >> 33
    };
    for minute in 0..(2 * 24 * 60) {
        let t = minute * 60_000;
        out.push(
            json!({"@timestamp": at(t), "event": {"dataset": "rshoney.http"},
            "source": {"ip": format!("192.0.2.{}", next() % 50)},
            "rshoney": {"decoy": {"id": "dcy_edge1", "exposure": "external_unattributed"},
                        "attribution": {"source_class": "commodity_bot", "stage": "check"}}}),
        );
        if minute % 10 == 0 {
            out.push(json!({"@timestamp": at(t + 1_000), "event": {"dataset": "rshoney.http"},
                "source": {"ip": "198.51.100.200", "as": {"organization": {"name": "Example Research"}}},
                "rshoney": {"decoy": {"id": "dcy_edge1", "exposure": "external_unattributed"},
                            "attribution": {"source_class": "research_scanner", "vuln": ["CVE-2024-21762"], "stage": "check"},
                            "estate": {"product_run": true}}}));
        }
        if [3 * 60, 9 * 60, 15 * 60].contains(&minute) {
            out.push(json!({"@timestamp": at(t + 2_000), "event": {"dataset": "rshoney.http"},
                "source": {"ip": format!("203.0.113.{}", minute / 60)},
                "rshoney": {"decoy": {"id": "dcy_edge1", "exposure": "external_unattributed"},
                            "attribution": {"source_class": "exploit_sprayer", "vuln": ["CVE-2024-3400"], "stage": "trigger"},
                            "estate": {"product_run": true, "exposed_assets": 0}}}));
        }
        if (5 * 60..5 * 60 + 5).contains(&minute) {
            for k in 0..6 {
                out.push(json!({"@timestamp": at(t + 3_000 + k * 1_000), "event": {"dataset": "rshoney.credential"},
                    "source": {"ip": "203.0.113.66"}, "user": {"name": format!("user{}", (minute * 6 + k) % 17)},
                    "rshoney": {"decoy": {"id": "dcy_owa", "exposure": "external_unattributed"},
                                "credential": {"result": "rejected", "directory_match": false}}}));
            }
        }
        if minute == 20 * 60 {
            out.push(
                json!({"@timestamp": at(t + 4_000), "event": {"dataset": "rshoney.smb"},
                "source": {"ip": "10.12.0.33"},
                "rshoney": {"decoy": {"id": "dcy_fs1", "exposure": "internal"}}}),
            );
        }
    }
    out
}

#[test]
fn default_pack_over_two_days() {
    let events = stream();
    let n = events.len() as u64;
    let report = backtest(
        &RulePack::default_pack().unwrap(),
        &EngineConfig::default(),
        events,
        &BacktestOptions::default(),
    )
    .unwrap();
    assert_eq!(report.events, n);
    assert_eq!(report.start, Some(Timestamp(T0)));
    assert!(report.ticks >= 2 * 24 * 60 - 1);
    let rule = |id: &str| report.rules.iter().find(|r| r.rule_id == id).unwrap();

    let crit = rule("crit.internal-decoy-interaction");
    assert_eq!(crit.alerts_opened, 1);
    assert_eq!(crit.notifications.get("paging"), Some(&1));

    let med = rule("med.known-exploit-product-run");
    assert_eq!(
        med.suppressed_by.get("known_scanner:known-scanners"),
        Some(&288)
    );
    assert_eq!(med.alerts_opened, 1, "sprayer: one alert per vulnerability");
    assert_eq!(med.alerts_updated, 2);

    let info = rule("info.research-scanner");
    assert_eq!(info.suppressed, 0);
    assert_eq!(info.firings, 288);
    assert_eq!(
        info.alerts_opened, 1,
        "never quiet for 24 h: one collapsed alert"
    );

    let brute = rule("low.bruteforce-generic");
    assert_eq!(brute.alerts_opened, 1);
    assert_eq!(brute.firings, 30 - 9);
    assert_eq!(
        brute.peak_hour.map(|p| p.0),
        Some(Timestamp(T0 + 5 * 3_600_000))
    );

    let scan = rule("info.commodity-scanning");
    assert_eq!(scan.per_day.len(), 2);
    assert_eq!(scan.firings, 2 * 24 * 60);
    assert!(scan.notifications.is_empty());

    // Only medium and above reach the SIEM.
    let siem_rules = rsh_alert::backtest::notified_rules(&report, "siem");
    assert!(siem_rules.contains(&"crit.internal-decoy-interaction".to_owned()));
    assert!(siem_rules.contains(&"med.known-exploit-product-run".to_owned()));
    assert!(!siem_rules.contains(&"info.commodity-scanning".to_owned()));
    assert!(!siem_rules.contains(&"low.bruteforce-generic".to_owned()));
}

#[test]
fn dry_run_of_one_disabled_rule() {
    let examples = RulePack::example_pack().unwrap();
    let one = examples.only("ex.distinct-usernames").unwrap();
    let mut opts = BacktestOptions {
        force_enable: false,
        ..BacktestOptions::default()
    };
    let mut disabled = one.clone();
    disabled.rules[0].enabled = false;
    let r = backtest(&disabled, &EngineConfig::default(), stream(), &opts).unwrap();
    assert_eq!(r.rules[0].firings, 0);
    assert!(!r.rules[0].enabled_in_pack);

    opts.force_enable = true;
    let r = backtest(&disabled, &EngineConfig::default(), stream(), &opts).unwrap();
    let rb = &r.rules[0];
    assert_eq!(rb.alerts_opened, 1);
    assert!(rb.firings > 0);
    assert_eq!(rb.samples.len(), 1);
    assert!(rb.samples[0].title.contains("203.0.113.66"));
}

#[test]
fn absence_plays_out_during_drain() {
    let examples = RulePack::example_pack().unwrap();
    let one = examples.only("ex.decoy-silent").unwrap();
    let events = vec![
        json!({"@timestamp": at(0), "rshoney": {"decoy": {"id": "dcy_quiet"}}}),
        json!({"@timestamp": at(60_000), "rshoney": {"decoy": {"id": "dcy_busy"}}}),
    ];
    let opts = BacktestOptions {
        drain: Millis::hours(13),
        ..BacktestOptions::default()
    };
    let r = backtest(&one, &EngineConfig::default(), events, &opts).unwrap();
    let rb = &r.rules[0];
    // Each decoy reported at 6 h and again at 12 h of silence; the alert auto-closes after
    // 1 h, so each report opens a new alert.
    assert_eq!(rb.alerts_opened, 4);
    assert_eq!(r.end, Some(Timestamp(T0 + 60_000 + 13 * 3_600_000)));
}

#[test]
fn ndjson_input_counts_bad_lines() {
    let mut text = String::new();
    for e in stream().into_iter().take(500) {
        text.push_str(&e.to_string());
        text.push('\n');
    }
    text.push_str("not json\n\n{\"truncated\": \n");
    text.push_str(&format!("{}\n", "x".repeat(10_000)));
    let r = backtest_ndjson(
        &RulePack::default_pack().unwrap(),
        &EngineConfig::default(),
        std::io::Cursor::new(text.into_bytes()),
        4_096,
        &BacktestOptions::default(),
    )
    .unwrap();
    assert_eq!(r.events, 500);
    assert_eq!(r.unparsable, 3);
}
