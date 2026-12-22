//! Maintenance windows in named time zones: instants against Python's `zoneinfo`
//! (`fixtures/make_zones.py`), and the two daylight-saving changes.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_alert::{CalendarSpec, EngineConfig, MaintenanceSpec, Millis, Timestamp};

const REFERENCE: &str = include_str!("fixtures/zones.tsv");
const HOUR: i64 = 3_600_000;

fn calendar(yaml: &str) -> CalendarSpec {
    serde_yaml_ng::from_str(yaml).unwrap()
}

fn utc(rfc3339: &str) -> Timestamp {
    serde_json::from_value(serde_json::json!(rfc3339)).unwrap()
}

/// The occurrence of `calendar` covering `now`, without a limit on the period.
fn at(calendar: &CalendarSpec, now: Timestamp) -> Option<(Timestamp, Timestamp)> {
    calendar.occurrence_at(now, Timestamp(0), Timestamp(i64::MAX))
}

#[test]
fn local_times_agree_with_zoneinfo() {
    let mut checked = 0;
    for line in REFERENCE.lines().filter(|l| !l.starts_with('#')) {
        let mut fields = line.split('\t');
        let (zone, date, time, ms) = (
            fields.next().unwrap(),
            fields.next().unwrap(),
            fields.next().unwrap(),
            fields.next().unwrap(),
        );
        let expected = Timestamp(ms.parse().unwrap());
        let month: u8 = date[5..7].parse().unwrap();
        let day: i8 = date[8..10].parse().unwrap();
        let c = calendar(&format!(
            "{{months: [{month}], days: [{day}], at: '{time}', duration: 1h, time_zone: {zone}}}"
        ));
        let after = Timestamp(expected.0 - 40 * HOUR);
        let found = c.next_occurrence(after, Timestamp(i64::MAX), 5);
        assert_eq!(found.map(|o| o.0), Some(expected), "{line}");
        assert_eq!(at(&c, expected).map(|o| o.0), Some(expected), "{line}");
        assert_eq!(
            at(&c, Timestamp(expected.0 + HOUR - 1)).map(|o| o.0),
            Some(expected),
            "{line}"
        );
        assert_eq!(at(&c, Timestamp(expected.0 - 1)), None, "{line}");
        assert_eq!(at(&c, Timestamp(expected.0 + HOUR)), None, "{line}");
        checked += 1;
    }
    assert!(checked > 1_500, "{checked}");
}

#[test]
fn a_weekly_window_follows_the_wall_clock_through_both_changes() {
    let paris =
        calendar("{weekdays: [sunday], at: '04:00', duration: 2h, time_zone: Europe/Paris}");
    // Winter (UTC+1), summer (UTC+2), winter again.
    for (inside, start) in [
        ("2027-03-21T03:30:00Z", "2027-03-21T03:00:00Z"),
        ("2027-03-28T02:30:00Z", "2027-03-28T02:00:00Z"),
        ("2027-10-24T02:30:00Z", "2027-10-24T02:00:00Z"),
        ("2027-10-31T03:30:00Z", "2027-10-31T03:00:00Z"),
    ] {
        assert_eq!(
            at(&paris, utc(inside)).map(|o| o.0),
            Some(utc(start)),
            "{inside}"
        );
    }
}

#[test]
fn a_time_the_clocks_skip_or_repeat_gives_one_occurrence_of_the_stated_length() {
    let c = calendar("{at: '02:30', duration: 1h, time_zone: Europe/Paris}");
    // 28 March 2027: 02:00 to 03:00 does not exist, so 02:30 happens at 03:30 (01:30Z).
    let spring = at(&c, utc("2027-03-28T01:45:00Z")).unwrap();
    assert_eq!(
        spring,
        (utc("2027-03-28T01:30:00Z"), utc("2027-03-28T02:30:00Z"))
    );
    assert_eq!(at(&c, utc("2027-03-28T01:15:00Z")), None);
    // 31 October 2027: 02:30 is shown twice; the first one (00:30Z) starts the window, and
    // the second does not start another.
    let autumn = at(&c, utc("2027-10-31T00:45:00Z")).unwrap();
    assert_eq!(
        autumn,
        (utc("2027-10-31T00:30:00Z"), utc("2027-10-31T01:30:00Z"))
    );
    assert_eq!(at(&c, utc("2027-10-31T01:45:00Z")), None);
    // The duration is elapsed time: 3 hours from 01:00 ends at 05:00 on the spring night.
    let long = calendar("{at: '01:00', duration: 3h, time_zone: Europe/Paris}");
    let night = at(&long, utc("2027-03-28T00:30:00Z")).unwrap();
    assert_eq!(
        night,
        (utc("2027-03-28T00:00:00Z"), utc("2027-03-28T03:00:00Z"))
    );
}

#[test]
fn a_window_in_a_zone_suppresses_at_the_local_hour() {
    let window: MaintenanceSpec = serde_yaml_ng::from_str(
        "{id: patch, reason: r, decoys: [d], start: '2027-01-01T00:00:00Z', \
         end: '2028-01-01T00:00:00Z', \
         calendar: {weekdays: [sunday], nth: [-1], months: [3, 10], at: '23:00', \
                    duration: 2h, time_zone: America/New_York}}",
    )
    .unwrap();
    // The last Sunday of March 2027 is the 28th, New York on UTC-4 by then.
    assert!(window.active_at(utc("2027-03-29T03:30:00Z")));
    assert!(window.active_at(utc("2027-03-29T04:59:00Z")));
    assert!(!window.active_at(utc("2027-03-29T02:59:00Z")));
    assert!(!window.active_at(utc("2027-03-22T03:30:00Z")));
    let next = window.next_occurrence(utc("2027-04-01T00:00:00Z")).unwrap();
    assert_eq!(next.0, utc("2027-11-01T03:00:00Z"));
}

#[test]
fn zones_are_validated() {
    let check = |calendar: &str| {
        let yaml = format!(
            "maintenance: [{{id: w, reason: r, decoys: [d], start: '2027-01-01T00:00:00Z', \
             end: '2028-01-01T00:00:00Z', calendar: {calendar}}}]"
        );
        let config = EngineConfig::from_yaml(&yaml).unwrap();
        rsh_alert::Engine::with_config(
            rsh_alert::RulePack::default(),
            Box::new(rsh_alert::MemoryStateStore::default()),
            env(),
            config,
        )
        .map(drop)
        .map_err(|e| e.to_string())
    };
    check("{at: '02:00', duration: 1h, time_zone: Pacific/Chatham}").unwrap();
    for bad in ["Mars/Olympus", "", "../../etc/localtime", "+01:00"] {
        let e = check(&format!(
            "{{at: '02:00', duration: 1h, time_zone: '{bad}'}}"
        ))
        .unwrap_err();
        assert!(
            e.contains("maintenance[0].calendar.time_zone"),
            "{bad}: {e}"
        );
    }
    let both = "{at: '02:00', duration: 1h, time_zone: UTC, utc_offset: '+01:00'}";
    assert!(check(both).unwrap_err().contains("not both"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn whatever_the_instant_an_occurrence_covers_it(
        zone in prop_oneof![
            Just("Europe/Paris"), Just("Pacific/Apia"), Just("Pacific/Kiritimati"),
            Just("America/Havana"), Just("Asia/Gaza"),
        ],
        minute in 0u32..1440,
        length in 1i64..10_080,
        now in any::<i64>(),
        near in 0i64..4_000_000_000_000,
    ) {
        let mut c = calendar("{at: '00:00', duration: 1h}");
        c.at = format!("{:02}:{:02}", minute / 60, minute % 60);
        c.duration = Millis::mins(length);
        c.time_zone = Some(zone.to_owned());
        for now in [now, near] {
            if let Some((start, end)) = at(&c, Timestamp(now)) {
                prop_assert!(start.0 <= now && now < end.0);
                prop_assert_eq!(end.0 - start.0, length * 60_000);
            }
            c.next_occurrence(Timestamp(now), Timestamp(i64::MAX), 40);
        }
    }
}
