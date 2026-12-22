//! `drift` (docs/03 §13): fresh captures of a reference compared with the captures a bundle was
//! compiled from. Every difference is classified:
//!
//! * **behavioural** — structure, status line, header names or order, framing, connection
//!   outcome, or a timing class that no longer passes the KS test;
//! * **new variability** — a segment that was constant now varies across the fresh runs, or a
//!   classified field no longer fits its class (the generator would be wrong);
//! * **content change** — a constant segment that changed, consistently, in every fresh run.
//!
//! A probe's class is the most severe of its items (behavioural > new variability > content).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rsh_base::Env;
use rsh_profile::spec::MeasuredReference;
use serde::{Deserialize, Serialize};

use crate::analysis::{AnalyzeOptions, analyze, model::Analysis};
use crate::capture::view::Captures;
use crate::compiler::Source;
use crate::compiler::build::add_references;
use crate::differ::{Check, DiffOptions, diff};

/// Schema of the drift report.
pub const DRIFT_SCHEMA: &str = "rsh-lab/drift@1";

/// Change classes, least severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriftClass {
    ContentChange,
    NewVariability,
    BehaviouralChange,
}

impl DriftClass {
    fn name(self) -> &'static str {
        match self {
            DriftClass::ContentChange => "content-change",
            DriftClass::NewVariability => "new-variability",
            DriftClass::BehaviouralChange => "behavioural-change",
        }
    }
}

/// One classified difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftItem {
    pub set: String,
    pub probe: String,
    pub class: DriftClass,
    /// Differ check, or `timing`.
    pub check: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub detail: String,
    /// Fresh runs showing it, out of the fresh runs of the probe.
    pub runs: usize,
}

/// Per-probe verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeDrift {
    pub set: String,
    pub probe: String,
    /// `None`: unchanged.
    pub class: Option<DriftClass>,
}

/// The profile the captures were compared with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftProfile {
    pub id: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub build: String,
    /// `Bundle::content_sha256`: which build of the profile.
    pub content_sha256: String,
}

/// The drift report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    pub schema: String,
    /// Tool and version that wrote the report. Empty until [`DriftReport::identify`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    /// RFC 3339, UTC.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<DriftProfile>,
    /// The reference as it is now: what the fresh captures were taken from.
    #[serde(default)]
    pub reference: Vec<MeasuredReference>,
    /// The reference as the profile knows it: what it was compiled from.
    #[serde(default)]
    pub baseline: Vec<MeasuredReference>,
    /// Whether response times were compared. `false`: nothing is said about them.
    #[serde(default)]
    pub timing_compared: bool,
    /// `true` when any probe differs.
    #[serde(default)]
    pub drifted: bool,
    pub compared: usize,
    pub unchanged: usize,
    pub by_class: BTreeMap<String, usize>,
    pub probes: Vec<ProbeDrift>,
    pub items: Vec<DriftItem>,
    /// Notes (fresh analysis unavailable, probes missing from the fresh captures…).
    pub notes: Vec<String>,
}

impl DriftReport {
    /// `true` when nothing changed.
    pub fn is_clean(&self) -> bool {
        self.items.is_empty()
    }

    /// Says what was compared with what, so that the report can be read on its own.
    pub fn identify(
        &mut self,
        profile: DriftProfile,
        baseline: &[&Captures],
        fresh: &[&Captures],
        timing_compared: bool,
        env: &dyn Env,
    ) {
        self.schema = DRIFT_SCHEMA.into();
        self.tool = format!("rsh-lab {}", env!("CARGO_PKG_VERSION"));
        self.generated_at = crate::capture::rfc3339(env);
        self.profile = Some(profile);
        self.baseline.clear();
        self.reference.clear();
        for c in baseline {
            add_references(&mut self.baseline, c);
        }
        for c in fresh {
            add_references(&mut self.reference, c);
        }
        self.timing_compared = timing_compared;
        self.drifted = !self.items.is_empty();
        let versions = |r: &[MeasuredReference]| -> BTreeSet<String> {
            r.iter().filter_map(|x| x.version.clone()).collect()
        };
        let (old, new) = (versions(&self.baseline), versions(&self.reference));
        if !old.is_empty() && !new.is_empty() && old != new {
            let list = |v: BTreeSet<String>| v.into_iter().collect::<Vec<_>>().join(", ");
            self.notes.push(format!(
                "the reference is version {} now; the profile was compiled from {}",
                list(new),
                list(old)
            ));
        }
    }

    /// Merges another report (one per corpus set).
    pub fn merge(&mut self, o: DriftReport) {
        self.schema = DRIFT_SCHEMA.into();
        self.drifted |= o.drifted || !o.items.is_empty();
        self.compared += o.compared;
        self.unchanged += o.unchanged;
        for (k, v) in o.by_class {
            *self.by_class.entry(k).or_insert(0) += v;
        }
        self.probes.extend(o.probes);
        self.items.extend(o.items);
        self.notes.extend(o.notes);
    }
}

fn varying_segments(an: &Analysis) -> HashSet<(String, usize, String)> {
    an.fields
        .iter()
        .map(|f| (f.probe.clone(), f.step, f.segment.clone()))
        .collect()
}

/// Segment key of a finding without the field suffix (`m0/h/date/0` stays, `m0/body` stays).
fn seg_key(s: &str) -> String {
    s.to_owned()
}

/// Finding group: (check, segment, field).
type GroupKey = (Check, Option<String>, Option<String>);
/// Group content: (actual values, runs, first message).
type GroupVal = (BTreeSet<String>, BTreeSet<String>, String);

/// Compares fresh captures with one source.
pub fn drift(old: &Source, fresh: &Captures, opts: &DiffOptions) -> DriftReport {
    let set = old.analysis.corpus.set.clone();
    let mut report = DriftReport {
        schema: DRIFT_SCHEMA.into(),
        ..DriftReport::default()
    };
    let d = diff(&old.analysis, fresh, opts);
    let fresh_an = match analyze(fresh, &AnalyzeOptions::default()) {
        Ok(a) => Some(a),
        Err(e) => {
            report
                .notes
                .push(format!("{set}: fresh captures not analysed ({e}); new variability is inferred from run disagreement only"));
            None
        }
    };
    let fresh_vary = fresh_an.as_ref().map(varying_segments).unwrap_or_default();
    let old_vary = varying_segments(&old.analysis);
    let fresh_probes: BTreeSet<String> = fresh.probe_ids().into_iter().collect();
    // Timing classes that fail.
    let failing_timing: BTreeSet<String> = d
        .timing
        .iter()
        .filter(|t| t.passed == Some(false))
        .map(|t| t.class.clone())
        .collect();
    for p in &d.probes {
        if !fresh_probes.contains(&p.probe) {
            report
                .notes
                .push(format!("{set}/{}: not in the fresh captures", p.probe));
            continue;
        }
        report.compared += 1;
        let runs_total = fresh.runs_of(&p.probe).len();
        // (check, segment, field) → (actual values, runs, message)
        let mut groups: BTreeMap<GroupKey, GroupVal> = BTreeMap::new();
        for f in &p.findings {
            let g = groups
                .entry((f.check, f.segment.as_deref().map(seg_key), f.field.clone()))
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), f.message.clone()));
            g.0.insert(f.actual.clone().unwrap_or_default());
            if let Some(r) = &f.run {
                g.1.insert(r.clone());
            }
        }
        let mut items = Vec::new();
        for ((check, segment, field), (actuals, runs, message)) in groups {
            let step_seg = |seg: &str| -> bool {
                let has = |set: &HashSet<(String, usize, String)>| {
                    set.iter().any(|(pr, _, s)| pr == &p.probe && s == seg)
                };
                has(&fresh_vary) && !has(&old_vary)
            };
            let class = match check {
                Check::Structure
                | Check::StatusLine
                | Check::HeaderNames
                | Check::Framing
                | Check::Outcome => DriftClass::BehaviouralChange,
                Check::Variables => DriftClass::NewVariability,
                Check::HeaderValues | Check::Body => {
                    // A mismatched field, several new values, a segment that now varies, or a
                    // change in some runs only: the value varies now.
                    if field.is_some()
                        || actuals.len() > 1
                        || segment.as_deref().is_some_and(step_seg)
                        || runs.len() < runs_total
                    {
                        DriftClass::NewVariability
                    } else {
                        DriftClass::ContentChange
                    }
                }
            };
            items.push(DriftItem {
                set: set.clone(),
                probe: p.probe.clone(),
                class,
                check: check.to_string(),
                segment,
                field,
                detail: message,
                runs: runs.len(),
            });
        }
        if failing_timing.contains(&p.route_class) {
            items.push(DriftItem {
                set: set.clone(),
                probe: p.probe.clone(),
                class: DriftClass::BehaviouralChange,
                check: "timing".into(),
                segment: None,
                field: None,
                detail: format!("route class {} fails the timing test", p.route_class),
                runs: runs_total,
            });
        }
        let class = items.iter().map(|i| i.class).max();
        match class {
            None => report.unchanged += 1,
            Some(c) => *report.by_class.entry(c.name().to_owned()).or_insert(0) += 1,
        }
        report.probes.push(ProbeDrift {
            set: set.clone(),
            probe: p.probe.clone(),
            class,
        });
        report.items.extend(items);
    }
    report
}

/// Markdown rendering.
pub fn markdown(r: &DriftReport) -> String {
    let mut s = String::from("# Drift\n\n");
    if let Some(p) = &r.profile {
        s.push_str(&format!(
            "Profile {} ({} {} {}), content {}.\n",
            p.id, p.vendor, p.product, p.version, p.content_sha256
        ));
        for (what, list) in [
            ("Compiled from", &r.baseline),
            ("Compared with", &r.reference),
        ] {
            for x in list {
                s.push_str(&format!(
                    "{what} {} version {}, image {}, captured {}.\n",
                    x.id,
                    x.version.as_deref().unwrap_or("unknown"),
                    x.image.as_deref().unwrap_or("unknown"),
                    x.captured.as_deref().unwrap_or("unknown")
                ));
            }
        }
        if !r.timing_compared {
            s.push_str("Response times were not compared.\n");
        }
        s.push('\n');
    }
    s.push_str(&format!(
        "{} probe(s) compared, {} unchanged; {}.\n\n",
        r.compared,
        r.unchanged,
        if r.by_class.is_empty() {
            "no change".to_owned()
        } else {
            r.by_class
                .iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    if !r.items.is_empty() {
        s.push_str("| probe | class | check | segment | detail |\n|---|---|---|---|---|\n");
        for i in &r.items {
            s.push_str(&format!(
                "| {}/{} | {} | {} | {} | {} |\n",
                i.set,
                i.probe,
                i.class.name(),
                i.check,
                i.segment.as_deref().unwrap_or("-"),
                i.detail.replace('|', "\\|")
            ));
        }
    }
    for n in &r.notes {
        s.push_str(&format!("\n- {n}"));
    }
    s.push('\n');
    s
}
