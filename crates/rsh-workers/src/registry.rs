//! The stage registry and the execution plan.
//!
//! The built-in list lives in `src/stages/mod.rs` (one line per stage). [`Registry::plan`]
//! selects the enabled stages, orders them by their `after`/`before` constraints (registry order
//! breaks ties), checks that every `needs` is produced earlier, and groups consecutive stages
//! with compatible partitions into segments.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::WorkerError;
use crate::partition::Partition;
use crate::stage::{StageRegistration, valid_stage_name};

/// The known stages.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    entries: Vec<StageRegistration>,
}

/// Which stages to run.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageSelection {
    /// Run exactly these (in dependency order). `None`: every registered stage.
    #[serde(default)]
    pub only: Option<Vec<String>>,
    /// Never run these.
    #[serde(default)]
    pub disabled: Vec<String>,
}

/// A run of consecutive stages sharing one set of lanes.
#[derive(Clone, Debug)]
pub struct SegmentPlan {
    /// Partition of the segment.
    pub partition: Partition,
    /// Stages, in order.
    pub stages: Vec<StageRegistration>,
}

/// The ordered, grouped stage list.
#[derive(Clone, Debug)]
pub struct Plan {
    /// Segments, in order.
    pub segments: Vec<SegmentPlan>,
}

impl Plan {
    /// Stage names, in order.
    pub fn stage_names(&self) -> Vec<&'static str> {
        self.segments
            .iter()
            .flat_map(|s| s.stages.iter().map(|r| r.spec.name))
            .collect()
    }
}

impl Registry {
    /// No stage.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The built-in stages (see `src/stages/mod.rs`).
    pub fn builtin() -> Self {
        let mut r = Self::empty();
        for reg in crate::stages::registrations() {
            // Built-in names are unique and valid; a mistake there is caught by the tests.
            let _ = r.register(reg);
        }
        r
    }

    /// Adds a stage. Fails on an invalid or duplicate name.
    pub fn register(&mut self, reg: StageRegistration) -> Result<(), WorkerError> {
        let name = reg.spec.name;
        if !valid_stage_name(name) {
            return Err(WorkerError::Graph(format!("invalid stage name {name:?}")));
        }
        if self.get(name).is_some() {
            return Err(WorkerError::Graph(format!(
                "stage `{name}` registered twice"
            )));
        }
        self.entries.push(reg);
        Ok(())
    }

    /// Adds a stage, builder style (panics never; a duplicate replaces nothing and is
    /// reported by [`Registry::plan`] through the original).
    pub fn with(mut self, reg: StageRegistration) -> Self {
        if let Err(e) = self.register(reg) {
            tracing::warn!(error = %e, "stage not registered");
        }
        self
    }

    /// The stage named `name`.
    pub fn get(&self, name: &str) -> Option<&StageRegistration> {
        self.entries.iter().find(|r| r.spec.name == name)
    }

    /// All registrations, in registry order.
    pub fn entries(&self) -> &[StageRegistration] {
        &self.entries
    }

    /// Builds the execution plan.
    pub fn plan(&self, selection: &StageSelection) -> Result<Plan, WorkerError> {
        for name in selection.only.iter().flatten().chain(&selection.disabled) {
            if self.get(name).is_none() {
                return Err(WorkerError::Graph(format!("unknown stage `{name}`")));
            }
        }
        let chosen: Vec<&StageRegistration> = self
            .entries
            .iter()
            .filter(|r| {
                selection
                    .only
                    .as_ref()
                    .is_none_or(|o| o.iter().any(|n| n == r.spec.name))
                    && !selection.disabled.iter().any(|n| n == r.spec.name)
            })
            .collect();
        let ordered = order(&chosen)?;
        check_needs(&ordered)?;
        Ok(Plan {
            segments: segment(&ordered),
        })
    }
}

/// Topological order (Kahn), ties broken by registry position.
fn order<'a>(chosen: &[&'a StageRegistration]) -> Result<Vec<&'a StageRegistration>, WorkerError> {
    let index: BTreeMap<&str, usize> = chosen
        .iter()
        .enumerate()
        .map(|(i, r)| (r.spec.name, i))
        .collect();
    let n = chosen.len();
    let mut preds: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (i, r) in chosen.iter().enumerate() {
        for a in r.spec.after {
            if let Some(&j) = index.get(a) {
                preds[i].insert(j);
            }
        }
        for b in r.spec.before {
            if let Some(&j) = index.get(b) {
                preds[j].insert(i);
            }
        }
    }
    let mut done = vec![false; n];
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let next = (0..n).find(|&i| !done[i] && preds[i].iter().all(|&p| done[p]));
        match next {
            Some(i) => {
                done[i] = true;
                out.push(chosen[i]);
            }
            None => {
                let stuck: Vec<&str> = (0..n)
                    .filter(|&i| !done[i])
                    .map(|i| chosen[i].spec.name)
                    .collect();
                return Err(WorkerError::Graph(format!(
                    "ordering constraints form a cycle among {stuck:?}"
                )));
            }
        }
    }
    Ok(out)
}

fn check_needs(ordered: &[&StageRegistration]) -> Result<(), WorkerError> {
    let mut produced: BTreeSet<&str> = BTreeSet::new();
    for r in ordered {
        for need in r.spec.needs {
            if !produced.contains(need) {
                return Err(WorkerError::Graph(format!(
                    "stage `{}` needs `{need}`, which no earlier stage produces",
                    r.spec.name
                )));
            }
        }
        produced.extend(r.spec.produces.iter().copied());
    }
    Ok(())
}

fn segment(ordered: &[&StageRegistration]) -> Vec<SegmentPlan> {
    let mut segments: Vec<SegmentPlan> = Vec::new();
    for r in ordered {
        let p = r.spec.partition;
        match segments.last_mut() {
            Some(last) if p == Partition::Any || p == last.partition => {
                last.stages.push((*r).clone());
            }
            Some(last) if last.partition == Partition::Any => {
                // A leading run of `Any` stages adopts the first real partition.
                last.partition = p;
                last.stages.push((*r).clone());
            }
            _ => segments.push(SegmentPlan {
                partition: p,
                stages: vec![(*r).clone()],
            }),
        }
    }
    for s in &mut segments {
        if s.partition == Partition::Any {
            s.partition = Partition::Single;
        }
    }
    segments
}
