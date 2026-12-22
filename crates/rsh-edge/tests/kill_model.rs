//! The kill list against random histories: kills, releases, restarts, wrong clocks, backups
//! restored, answers that never came and recorded lists played back. The sensor sees only
//! documents and its own clocks; this file knows the true time and judges by it.
//!
//! * **A** a kill the control plane signed is in force once its list was pulled;
//! * **B** the sensor does not go dark while a list was heard within the last day. A list of a
//!   generation below one seen before (a restored control plane) is heard once it is current:
//!   with a clock that is off, only when the signer was seen to sign twice since the start;
//! * **C** only a list of at least the generation of every list given before, signed a moment
//!   ago, releases a switch, and nothing unsigned changes anything;
//! * **D** it is dark once every list it has was signed more than a day ago.
//!
//! `RSH_EDGE_MODEL_RUNS` sets the number of histories per test (24 by default).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rsh_edge::config::ControlConfig;
use rsh_edge::control::{ControlError, sign_document};
use rsh_edge::kill::{Identity, KILL_SWITCH_KIND, KillSwitches};
use serde_json::json;

const DECOYS: u64 = 6;
const EPOCH: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
/// `kill_current_secs`, and how often the control plane signs again.
const CURRENT: i64 = 300;
const RESIGN: i64 = 30;
/// `max_clock_skew_secs`: how far a recording can get past a sensor that just started.
const SKEW: i64 = 3600;

#[derive(Clone, Debug)]
enum Step {
    Wait(i64),
    Engage(u64),
    Release(u64),
    Backup,
    RestoreBackup,
    Pull,
    /// An answer that is no signed list.
    Junk(u64),
    /// Somebody serves lists recorded earlier: one, or two in a row at their own pace.
    Replay(usize),
    ReplayTwo(usize),
    Restart,
    SensorClock(i64),
    SignerClock(i64),
}

#[derive(Clone, Copy, Default)]
struct World {
    replay: bool,
    backups: bool,
    sensor_clock: i64,
    signer_clock: i64,
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn within(&mut self, limit: i64) -> i64 {
        i64::try_from(self.below(2 * limit.unsigned_abs() + 1)).unwrap() - limit
    }

    fn step(&mut self, w: World) -> Step {
        loop {
            return match self.below(26) {
                0..=4 => Step::Wait([1, 15, 31, 60, 299, 301, 3000][self.below(7) as usize]),
                5 => Step::Wait([3600, 20_000, 43_000, 86_000, 90_000][self.below(5) as usize]),
                6..=8 => Step::Engage(self.below(DECOYS)),
                9..=10 => Step::Release(self.below(DECOYS)),
                11 if w.backups => Step::Backup,
                12 if w.backups => Step::RestoreBackup,
                13..=17 => Step::Pull,
                18 | 19 => Step::Junk(self.below(6)),
                20 | 21 if w.replay => Step::Replay(self.below(1000) as usize),
                22 if w.replay => Step::ReplayTwo(self.below(1000) as usize),
                23 => Step::Restart,
                24 if w.sensor_clock > 0 => Step::SensorClock(self.within(w.sensor_clock)),
                25 if w.signer_clock > 0 => Step::SignerClock(self.within(w.signer_clock)),
                _ => continue,
            };
        }
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

#[derive(Clone)]
struct Signed {
    bytes: Vec<u8>,
    generation: u64,
    engaged: BTreeSet<u64>,
    at: i64,
}

/// What the control plane has: the engaged decoys and the ids of their switches.
#[derive(Clone, Default)]
struct Switches {
    generation: u64,
    engaged: BTreeMap<u64, String>,
}

impl Switches {
    fn sign(&self, now: i64, clock: i64) -> Signed {
        let issued_at = time::OffsetDateTime::from_unix_timestamp(EPOCH + now + clock)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let engaged: Vec<_> = self
            .engaged
            .iter()
            .map(|(d, id)| json!({"id": id, "scope": "decoy", "target": format!("d{d}")}))
            .collect();
        let body =
            json!({"generation": self.generation, "issued_at": issued_at, "engaged": engaged});
        Signed {
            bytes: sign_document(KILL_SWITCH_KIND, body.to_string(), &key(), "k"),
            generation: self.generation,
            engaged: self.engaged.keys().copied().collect(),
            at: now,
        }
    }
}

fn config(dir: &Path) -> ControlConfig {
    let public: String = key()
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut c: ControlConfig = serde_yaml_ng::from_str(&format!(
        "url: \"https://control.example/d\"\ntrusted_keys: {{k: \"{public}\"}}\ntoken_file: /t\n"
    ))
    .unwrap();
    c.kill_state_file = Some(dir.join("kill.json"));
    c
}

fn address(decoy: u64) -> IpAddr {
    IpAddr::from([198, 51, 100, decoy as u8 + 1])
}

struct Sensor {
    kill: KillSwitches,
    me: Identity,
    boot: i64,
    clock: i64,
}

impl Sensor {
    fn mono(&self, now: i64) -> Duration {
        Duration::from_secs((now - self.boot).unsigned_abs())
    }

    fn wall(&self, now: i64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs((EPOCH + now + self.clock).unsigned_abs())
    }

    fn give(&mut self, bytes: &[u8], now: i64) {
        let _ = self.kill.accept(bytes, self.wall(now), self.mono(now));
    }

    /// Why it is dark, and the decoys withheld.
    fn state(&self, now: i64) -> (Option<String>, BTreeSet<u64>) {
        let w = self.kill.withheld(&self.me, self.mono(now));
        let withheld = (0..DECOYS)
            .filter(|d| w.addresses.contains(&address(*d)))
            .collect();
        (w.dark, withheld)
    }
}

fn play(steps: &[Step], w: World) -> Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let mut sensor = Sensor {
        kill: KillSwitches::new(&cfg).unwrap(),
        me: Identity {
            local_id: "l".into(),
            sensor_id: Some("s".into()),
            group: Some("g".into()),
            decoys: (0..DECOYS)
                .map(|d| (format!("d{d}"), [address(d)].into()))
                .collect(),
        },
        boot: 0,
        clock: 0,
    };
    let mut api = Switches {
        generation: 1,
        ..Switches::default()
    };
    let (mut backup, mut served, mut serial, mut signer_clock) = (None, None::<Signed>, 0, 0);
    let mut recorded: Vec<Signed> = Vec::new();
    // True times: of the newest signature given to the sensor, and of its last pull.
    let (mut newest, mut pulled) = (None::<i64>, None::<i64>);
    // The highest generation of any signed list given to the sensor.
    let mut highest = 0;
    // The signing time of the first list pulled since the sensor started.
    let mut first_pulled: Option<i64> = None;
    let mut now = 0;
    // What the clocks may be wrong by, and what a recording can add to that.
    let clocks = w.sensor_clock + 2 * w.signer_clock;
    let recording = if w.replay && w.sensor_clock > 0 {
        SKEW
    } else {
        0
    };
    for (i, step) in steps.iter().enumerate() {
        let (_, before) = sensor.state(now);
        let was_dark = sensor.state(now).0.is_some();
        let mut given = None;
        let mut junk = false;
        match step {
            Step::Wait(s) => now += s,
            Step::Engage(d) => {
                if !api.engaged.contains_key(d) {
                    serial += 1;
                    api.engaged.insert(*d, format!("ksw_{serial}"));
                    api.generation += 1;
                    served = None;
                }
            }
            Step::Release(d) => {
                if api.engaged.remove(d).is_some() {
                    api.generation += 1;
                    served = None;
                }
            }
            Step::Backup => backup = Some(api.clone()),
            Step::RestoreBackup => {
                if let Some(b) = &backup {
                    api = b.clone();
                    served = None;
                    // A restore takes longer than the second a list is dated to.
                    now += 1;
                }
            }
            Step::Pull => {
                let list = match served.take().filter(|s| now - s.at < RESIGN) {
                    Some(s) => s,
                    None => {
                        let s = api.sign(now, signer_clock);
                        recorded.push(s.clone());
                        s
                    }
                };
                served = Some(list.clone());
                if list.generation >= highest || first_pulled.is_some_and(|at| list.at > at) {
                    pulled = Some(now);
                }
                first_pulled.get_or_insert(list.at);
                given = Some(list);
            }
            Step::Junk(kind) => {
                junk = true;
                match (kind, recorded.last()) {
                    (0, _) => sensor.kill.fetch_failed(&ControlError::Status(404)),
                    (1, _) => sensor.kill.fetch_failed(&ControlError::TooLarge(1)),
                    (2, _) => sensor.give(b"<html>", now),
                    (3, Some(list)) => {
                        let mut forged = list.bytes.clone();
                        let at = forged.len() - 5;
                        forged[at] ^= 1;
                        sensor.give(&forged, now);
                    }
                    (4, _) => sensor.give(b"", now),
                    _ => sensor
                        .kill
                        .fetch_failed(&ControlError::Fetch("timed out".into())),
                }
            }
            Step::Replay(n) if !recorded.is_empty() => {
                given = Some(recorded[n % recorded.len()].clone());
            }
            Step::ReplayTwo(n) if recorded.len() > 1 => {
                let n = n % (recorded.len() - 1);
                sensor.give(&recorded[n].bytes, now);
                newest = newest.max(Some(recorded[n].at));
                highest = highest.max(recorded[n].generation);
                now += recorded[n + 1].at - recorded[n].at;
                given = Some(recorded[n + 1].clone());
            }
            Step::Replay(_) | Step::ReplayTwo(_) => {}
            Step::Restart => {
                sensor.boot = now;
                first_pulled = None;
                sensor.kill = KillSwitches::new(&cfg).unwrap();
                let wall = sensor.wall(now);
                let _ = sensor.kill.restore(wall, Duration::ZERO);
            }
            Step::SensorClock(c) => sensor.clock = *c,
            Step::SignerClock(c) => {
                signer_clock = *c;
                served = None;
            }
        }
        if let Some(list) = &given {
            sensor.give(&list.bytes, now);
            newest = newest.max(Some(list.at));
            highest = highest.max(list.generation);
        }
        let (dark, withheld) = sensor.state(now);
        let wrong = |rule: &str| Err(format!("{rule} at step {i} ({step:?}), second {now}"));
        if junk && (was_dark != dark.is_some() || before != withheld) {
            return wrong("C: an unsigned answer changed something");
        }
        if matches!(step, Step::Pull)
            && dark.is_none()
            && api.engaged.keys().any(|d| !withheld.contains(d))
        {
            return wrong("A: a kill is not in force");
        }
        // A recording that the clocks cannot tell from a current list is one of the last hour.
        let moment = CURRENT + 2 * RESIGN + clocks + recording;
        for d in before.difference(&withheld) {
            let may = given.as_ref().is_some_and(|l| {
                !l.engaged.contains(d) && l.generation >= highest && now - l.at <= moment
            });
            if !may {
                return wrong("C: a switch was released");
            }
        }
        if newest.is_none_or(|n| now - n > DAY + 2 * RESIGN + clocks + recording) && dark.is_none()
        {
            return wrong("D: nobody controls it and it captures");
        }
        // Beyond the tolerated error nothing is promised about staying up.
        if clocks <= SKEW
            && pulled.is_some_and(|p| now - p < DAY - CURRENT - 2 * RESIGN - clocks)
            && dark.is_some()
        {
            return wrong("B: dark too early");
        }
    }
    Ok(())
}

fn explore(w: World) {
    let runs = std::env::var("RSH_EDGE_MODEL_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(24);
    for run in 1..=runs {
        let mut random = Random(0x9E37_79B9_7F4A_7C15_u64.wrapping_mul(run) | 1);
        let mut steps: Vec<Step> = (0..60).map(|_| random.step(w)).collect();
        let Err(mut why) = play(&steps, w) else {
            continue;
        };
        // Leave out every step the violation does not need.
        let mut i = 0;
        while i < steps.len() {
            let mut fewer = steps.clone();
            fewer.remove(i);
            match play(&fewer, w) {
                Err(e) => (steps, why, i) = (fewer, e, 0),
                Ok(()) => i += 1,
            }
        }
        panic!("run {run}: {why}\n{steps:#?}");
    }
}

#[test]
fn histories_with_right_clocks() {
    explore(World::default());
}

#[test]
fn histories_with_a_sensor_clock_off_by_minutes() {
    explore(World {
        sensor_clock: 600,
        ..World::default()
    });
}

#[test]
fn histories_with_a_signer_clock_off_by_minutes() {
    explore(World {
        signer_clock: 600,
        ..World::default()
    });
}

#[test]
fn histories_with_backups_restored() {
    explore(World {
        backups: true,
        ..World::default()
    });
}

#[test]
fn histories_with_recorded_lists_played_back() {
    explore(World {
        replay: true,
        ..World::default()
    });
}

#[test]
fn histories_with_recorded_lists_and_a_clock_off_by_minutes() {
    explore(World {
        replay: true,
        sensor_clock: 600,
        ..World::default()
    });
}

#[test]
fn histories_with_backups_recordings_and_a_clock_off_by_minutes() {
    explore(World {
        replay: true,
        backups: true,
        sensor_clock: 600,
        ..World::default()
    });
}

#[test]
fn histories_with_backups_and_a_clock_off_by_a_day() {
    explore(World {
        backups: true,
        sensor_clock: 100_000,
        ..World::default()
    });
}
