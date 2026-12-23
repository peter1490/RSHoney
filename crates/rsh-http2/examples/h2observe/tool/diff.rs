//! Where a candidate run of a probe differs from the reference's runs.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::model::{Event, Observation, ProbeRecord};
use super::observe::{close_after, frame_times, normalise_for, same};
use super::replay::{Candidate, over_tcp};

/// Probes checked at once, and runs before a difference is reported.
const PARALLEL: usize = 6;
const ATTEMPTS: u32 = 3;

/// One probe whose candidate run matches none of the reference's runs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Difference {
    /// The probe and the first differing event, counted after normalisation.
    pub field: String,
    pub reference: String,
    pub candidate: String,
}

/// An event without its payload bytes, as one line.
fn line(e: Option<&Event>) -> String {
    let Some(e) = e else {
        return "nothing".into();
    };
    let mut e = e.clone();
    if let Event::Frame(f) = &mut e {
        f.body = None;
        f.sha256 = None;
    }
    serde_json::to_string(&e).unwrap_or_default()
}

/// `None` when `candidate` behaves as one of the reference's runs of the probe did.
pub fn difference(probe: &ProbeRecord, candidate: &[Event]) -> Option<Difference> {
    let mut reference = std::iter::once(&probe.events).chain(probe.variants.iter());
    if reference.any(|r| same(&probe.id, r, candidate)) {
        return None;
    }
    let a = normalise_for(&probe.id, &probe.events);
    let b = normalise_for(&probe.id, candidate);
    let at = (0..a.len().max(b.len())).find(|&i| a.get(i) != b.get(i));
    Some(match at {
        Some(i) => Difference {
            field: format!("{}: event {i}", probe.id),
            reference: line(a.get(i)),
            candidate: line(b.get(i)),
        },
        None => Difference {
            field: format!("{}: times in seconds", probe.id),
            reference: format!(
                "frames {:?}, closed {:?}",
                frame_times(&probe.events),
                close_after(&probe.events)
            ),
            candidate: format!(
                "frames {:?}, closed {:?}",
                frame_times(candidate),
                close_after(candidate)
            ),
        },
    })
}

/// Serves the candidate persona for every probe of `obs` (or those in `only`) over loopback
/// TCP and returns the probes where no run behaves as the reference did.
pub async fn check(
    candidate: &Candidate,
    obs: &Observation,
    only: &[String],
    show: bool,
) -> Result<Vec<Difference>, String> {
    let fast = Arc::new(Semaphore::new(PARALLEL));
    let slow = Arc::new(Semaphore::new(64));
    let mut set = JoinSet::new();
    for (i, probe) in obs.probes.iter().enumerate() {
        if !only.is_empty() && !only.contains(&probe.id) {
            continue;
        }
        let limit = if probe.slow {
            slow.clone()
        } else {
            fast.clone()
        };
        let (candidate, probe) = (candidate.clone(), probe.clone());
        set.spawn(async move {
            let Ok(_permit) = limit.acquire().await else {
                return Err("closed".to_string());
            };
            let mut found = None;
            for _ in 0..ATTEMPTS {
                let events = over_tcp(&candidate, &probe).await?;
                found = difference(&probe, &events);
                if show {
                    for e in &events {
                        println!("{} {}", probe.id, line(Some(e)));
                    }
                }
                if found.is_none() {
                    break;
                }
            }
            Ok((i, found))
        });
    }
    let mut differences = Vec::new();
    while let Some(joined) = set.join_next().await {
        let (i, found) = joined.map_err(|e| e.to_string())??;
        differences.extend(found.map(|d| (i, d)));
    }
    differences.sort_by_key(|(i, _)| *i);
    Ok(differences.into_iter().map(|(_, d)| d).collect())
}
