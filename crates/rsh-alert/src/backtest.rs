//! Dry runs: replay a recorded event stream through a rule or a pack and report what would
//! have fired, how often, and which suppressions would have applied. Nothing is delivered.
//!
//! The replay clock follows the stream: before each event the clock moves to the event's
//! time (never backwards), and the engine is ticked at every `tick_every` boundary crossed,
//! so absence rules, re-notification and auto-close behave as they would have live.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::alert::{AlertAction, Severity};
use crate::config::EngineConfig;
use crate::engine::{Engine, EngineStats, process_with_clock, tick_with_clock};
use crate::error::ConfigError;
use crate::path::FieldPath;
use crate::rule::RulePack;
use crate::state::MemoryStateStore;
use crate::time::{Millis, Timestamp};

/// A clock that only moves when the replay tells it to, with seeded randomness.
#[derive(Debug)]
pub struct ReplayEnv {
    now_ms: AtomicI64,
    rng: AtomicU64,
}

impl ReplayEnv {
    /// A clock at `start` with random stream `seed`.
    pub fn new(start: Timestamp, seed: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(start.0),
            rng: AtomicU64::new(seed),
        }
    }

    /// Sets the clock.
    pub fn set(&self, t: Timestamp) {
        self.now_ms.store(t.0, Ordering::SeqCst);
    }

    /// Reads the clock.
    pub fn get(&self) -> Timestamp {
        Timestamp(self.now_ms.load(Ordering::SeqCst))
    }
}

impl Env for ReplayEnv {
    fn now(&self) -> SystemTime {
        self.get().to_system()
    }

    fn monotonic(&self) -> Duration {
        Duration::from_millis(u64::try_from(self.get().0.max(0)).unwrap_or(0))
    }

    fn fill_random(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
            let mut z = self
                .rng
                .fetch_add(GAMMA, Ordering::SeqCst)
                .wrapping_add(GAMMA);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let n = chunk.len().min(8);
            chunk[..n].copy_from_slice(&bytes[..n]);
        }
    }
}

/// Options of a back-test.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BacktestOptions {
    /// Tick interval of the replay clock.
    pub tick_every: Millis,
    /// Evaluate rules even when disabled in the pack (the console tests a rule before
    /// enabling it).
    pub force_enable: bool,
    /// After the last event, keep ticking for this long (lets absence and auto-close play
    /// out). Zero: stop at the last event.
    pub drain: Millis,
    /// Alerts sampled per rule.
    pub max_samples: usize,
    /// Most ticks run to bridge one gap between events; beyond it the clock jumps.
    pub max_ticks_per_gap: u64,
    /// Seed of the replay's random stream (alert identifiers).
    pub seed: u64,
}

impl Default for BacktestOptions {
    fn default() -> Self {
        Self {
            tick_every: Millis::mins(1),
            force_enable: true,
            drain: Millis(0),
            max_samples: 5,
            max_ticks_per_gap: 10_000,
            seed: 1,
        }
    }
}

/// A sampled alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SampleAlert {
    /// Title.
    pub title: String,
    /// Deduplication key.
    pub dedup_key: String,
    /// Firings merged at the end of the replay (or at closing).
    pub count: u64,
    /// First triggering event time.
    pub first_seen: Timestamp,
    /// Latest triggering event time.
    pub last_seen: Timestamp,
}

/// What one rule would have done.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleBacktest {
    /// Rule.
    pub rule_id: String,
    /// Version.
    pub version: u32,
    /// Severity.
    pub severity: Option<Severity>,
    /// Whether the rule was enabled in the pack.
    pub enabled_in_pack: bool,
    /// Events that passed its filter.
    pub matched: u64,
    /// Firings (before suppression).
    pub firings: u64,
    /// Alerts that would have opened.
    pub alerts_opened: u64,
    /// Firings merged into open alerts.
    pub alerts_updated: u64,
    /// Alerts closed.
    pub alerts_closed: u64,
    /// Firings suppressed.
    pub suppressed: u64,
    /// Suppressed firings per suppression (`kind:id`).
    pub suppressed_by: BTreeMap<String, u64>,
    /// Firings superseded by a more severe rule of the same exclusive group.
    pub superseded: u64,
    /// Notifications per destination.
    pub notifications: BTreeMap<String, u64>,
    /// First firing (replay clock).
    pub first_fired: Option<Timestamp>,
    /// Latest firing.
    pub last_fired: Option<Timestamp>,
    /// Firings per UTC day (`YYYY-MM-DD`).
    pub per_day: BTreeMap<String, u64>,
    /// The busiest UTC hour and its firings.
    pub peak_hour: Option<(Timestamp, u64)>,
    /// Sample of alerts.
    pub samples: Vec<SampleAlert>,
    /// Events too late for the rule's windows.
    pub late_events: u64,
}

/// What the whole replay would have done.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BacktestReport {
    /// Events read.
    pub events: u64,
    /// Lines that were not JSON (for stream input).
    pub unparsable: u64,
    /// Replay start.
    pub start: Option<Timestamp>,
    /// Replay end.
    pub end: Option<Timestamp>,
    /// Ticks run.
    pub ticks: u64,
    /// Per rule, in pack order.
    pub rules: Vec<RuleBacktest>,
    /// Notifications per destination, all rules.
    pub notifications: BTreeMap<String, u64>,
    /// Engine counters at the end.
    pub stats: EngineStats,
}

struct Runner {
    engine: Engine,
    env: Arc<ReplayEnv>,
    opts: BacktestOptions,
    time_path: Option<FieldPath>,
    clock: Option<Timestamp>,
    next_tick: Option<Timestamp>,
    report: BacktestReport,
    index: BTreeMap<String, usize>,
    hours: Vec<BTreeMap<i64, u64>>,
}

impl Runner {
    fn new(
        pack: &RulePack,
        config: &EngineConfig,
        opts: &BacktestOptions,
    ) -> Result<Self, ConfigError> {
        let mut pack = pack.clone();
        let enabled: Vec<bool> = pack.rules.iter().map(|r| r.enabled).collect();
        if opts.force_enable {
            for r in pack.rules.iter_mut() {
                r.enabled = true;
            }
        }
        let env = Arc::new(ReplayEnv::new(Timestamp(0), opts.seed));
        // Mutes and windows are evaluated against the replay clock, so validate them there
        // instead of at the epoch.
        let mut cfg = config.clone();
        let mutes = std::mem::take(&mut cfg.mutes);
        let windows = std::mem::take(&mut cfg.maintenance);
        // A backtest counts what each rule would raise: nothing is coalesced.
        cfg.update_burst = 0;
        let mut engine = Engine::with_config(
            pack.clone(),
            Box::new(MemoryStateStore::default()),
            env.clone(),
            cfg,
        )?;
        let earliest = mutes
            .iter()
            .map(|m| m.starts_at.unwrap_or(m.expires_at))
            .chain(windows.iter().map(|w| w.start))
            .min();
        if let Some(t) = earliest {
            env.set(t);
        }
        for m in mutes {
            engine.add_mute(m)?;
        }
        for w in windows {
            engine.add_maintenance(w)?;
        }
        let rules = pack
            .rules
            .iter()
            .zip(enabled)
            .map(|(r, en)| RuleBacktest {
                rule_id: r.id.clone(),
                version: r.version,
                severity: Some(r.severity),
                enabled_in_pack: en,
                ..RuleBacktest::default()
            })
            .collect::<Vec<_>>();
        let index = pack
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.clone(), i))
            .collect();
        let n = pack.rules.len();
        Ok(Self {
            engine,
            env,
            opts: opts.clone(),
            time_path: FieldPath::parse(&config.time_field).ok(),
            clock: None,
            next_tick: None,
            report: BacktestReport {
                rules,
                ..BacktestReport::default()
            },
            index,
            hours: vec![BTreeMap::new(); n],
        })
    }

    fn advance(&mut self, to: Timestamp) {
        let step = self.opts.tick_every.0.max(1_000);
        let mut ticks = 0u64;
        while let Some(nt) = self.next_tick {
            if nt > to {
                break;
            }
            if ticks >= self.opts.max_ticks_per_gap {
                // Jump: one tick at the destination, then resume the cadence from there.
                self.tick(to);
                self.next_tick = Some(to.plus(Millis(step)));
                return;
            }
            self.tick(nt);
            self.next_tick = Some(nt.plus(Millis(step)));
            ticks += 1;
        }
    }

    fn tick(&mut self, t: Timestamp) {
        self.env.set(t);
        self.clock = Some(t);
        self.report.ticks += 1;
        let actions = tick_with_clock(&mut self.engine, t);
        self.account(&actions, t, false);
    }

    fn event(&mut self, ev: &Value) {
        self.report.events += 1;
        let t = self
            .time_path
            .as_ref()
            .and_then(|p| p.first(ev))
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_rfc3339);
        let now = match (t, self.clock) {
            (Some(t), Some(c)) => t.max(c),
            (Some(t), None) => t,
            (None, Some(c)) => c,
            (None, None) => self.env.get(),
        };
        if self.report.start.is_none() {
            self.report.start = Some(now);
            self.next_tick = Some(now.plus(Millis(self.opts.tick_every.0.max(1_000))));
        }
        self.advance(now);
        self.env.set(now);
        self.clock = Some(now);
        let actions = process_with_clock(&mut self.engine, ev, now);
        self.account(&actions, now, true);
    }

    fn rule_mut(&mut self, id: &str) -> Option<(usize, &mut RuleBacktest)> {
        let i = *self.index.get(id)?;
        self.report.rules.get_mut(i).map(|r| (i, r))
    }

    fn account(&mut self, actions: &[AlertAction], t: Timestamp, from_event: bool) {
        let max_samples = self.opts.max_samples;
        for a in actions {
            for route in a.routes() {
                *self
                    .report
                    .notifications
                    .entry(route.destination.clone())
                    .or_insert(0) += 1;
            }
            let (rule_id, is_firing) = match a {
                AlertAction::Opened { alert, .. } => (alert.rule_id.clone(), true),
                AlertAction::Updated { alert, .. } => (alert.rule_id.clone(), from_event),
                AlertAction::Closed { alert, .. } => (alert.rule_id.clone(), false),
                AlertAction::Suppressed { firing } => (firing.rule_id.clone(), true),
                AlertAction::Digest { digest } => {
                    *self
                        .report
                        .notifications
                        .entry(digest.destination.clone())
                        .or_insert(0) += 1;
                    continue;
                }
            };
            let Some((i, r)) = self.rule_mut(&rule_id) else {
                continue;
            };
            for route in a.routes() {
                *r.notifications
                    .entry(route.destination.clone())
                    .or_insert(0) += 1;
            }
            match a {
                AlertAction::Opened { alert, .. } => {
                    r.alerts_opened += 1;
                    if r.samples.len() < max_samples {
                        r.samples.push(SampleAlert {
                            title: alert.title.clone(),
                            dedup_key: alert.dedup_key.clone(),
                            count: alert.count,
                            first_seen: alert.first_seen,
                            last_seen: alert.last_seen,
                        });
                    }
                }
                AlertAction::Updated { alert, .. } => {
                    if from_event {
                        r.alerts_updated += 1;
                    }
                    if let Some(s) = r
                        .samples
                        .iter_mut()
                        .find(|s| s.dedup_key == alert.dedup_key)
                    {
                        s.count = alert.count;
                        s.last_seen = alert.last_seen;
                    }
                }
                AlertAction::Closed { .. } => r.alerts_closed += 1,
                AlertAction::Suppressed { firing } => {
                    r.suppressed += 1;
                    for b in &firing.by {
                        *r.suppressed_by
                            .entry(format!("{}:{}", b.kind, b.id))
                            .or_insert(0) += 1;
                    }
                }
                AlertAction::Digest { .. } => {}
            }
            if is_firing {
                r.firings += 1;
                r.first_fired = Some(r.first_fired.map_or(t, |f| f.min(t)));
                r.last_fired = Some(r.last_fired.map_or(t, |l| l.max(t)));
                let day = t.to_rfc3339().get(..10).unwrap_or("").to_owned();
                *r.per_day.entry(day).or_insert(0) += 1;
                if let Some(h) = self.hours.get_mut(i) {
                    *h.entry(t.0.div_euclid(3_600_000)).or_insert(0) += 1;
                }
            }
        }
    }

    fn finish(mut self) -> BacktestReport {
        if let Some(c) = self.clock
            && self.opts.drain.0 > 0
        {
            let end = c.plus(self.opts.drain);
            self.advance(end);
            self.tick(end);
        }
        self.report.end = self.clock;
        let stats = self.engine.stats();
        for (r, hours) in self.report.rules.iter_mut().zip(&self.hours) {
            if let Some(rs) = stats.rules.get(&r.rule_id) {
                r.superseded = rs.superseded;
                r.matched = rs.matched;
                r.late_events = rs.late_events;
                // Superseded firings never produce an action; count them as firings.
                r.firings += rs.superseded;
            }
            r.peak_hour = hours
                .iter()
                .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
                .map(|(h, n)| (Timestamp(h.saturating_mul(3_600_000)), *n));
        }
        self.report.stats = stats;
        self.report
    }
}

/// Replays `events` through `pack` with `config` and reports what would have happened.
pub fn backtest(
    pack: &RulePack,
    config: &EngineConfig,
    events: impl IntoIterator<Item = Value>,
    opts: &BacktestOptions,
) -> Result<BacktestReport, ConfigError> {
    let mut runner = Runner::new(pack, config, opts)?;
    for ev in events {
        runner.event(&ev);
    }
    Ok(runner.finish())
}

/// Replays a newline-delimited JSON stream (one event per line; blank lines skipped; lines
/// longer than `max_line` bytes or that are not JSON are counted as unparsable).
pub fn backtest_ndjson(
    pack: &RulePack,
    config: &EngineConfig,
    reader: impl BufRead,
    max_line: usize,
    opts: &BacktestOptions,
) -> Result<BacktestReport, ConfigError> {
    let mut runner = Runner::new(pack, config, opts)?;
    let mut unparsable = 0u64;
    for line in reader.split(b'\n') {
        let Ok(line) = line else {
            unparsable += 1;
            break;
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if line.len() > max_line {
            unparsable += 1;
            continue;
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(v) => runner.event(&v),
            Err(_) => unparsable += 1,
        }
    }
    let mut report = runner.finish();
    report.unparsable = unparsable;
    Ok(report)
}

/// The rules that a notification reached, for quick reading of a report.
pub fn notified_rules(report: &BacktestReport, destination: &str) -> Vec<String> {
    report
        .rules
        .iter()
        .filter(|r| r.notifications.contains_key(destination))
        .map(|r| r.rule_id.clone())
        .collect()
}
