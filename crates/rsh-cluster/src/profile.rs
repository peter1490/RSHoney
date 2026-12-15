//! Actor profiles: a derived, recomputable summary. Never the source of truth.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::engine::Clusterer;
use crate::evidence::{EvidenceClass, EvidenceKind, SourceClass, Stage, Value};
use crate::explain::Cohesion;
use crate::ids::{ActorId, SourceId, Timestamp, ValueDigest};

/// A credential word list to compare attempts with. Entries are digests of the same keyed
/// hashes the pipeline puts in [`crate::Activity::credentials`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordList {
    /// Name (`rockyou-top-10k`, `mirai-defaults`).
    pub name: String,
    /// Entry digests.
    pub entries: BTreeSet<ValueDigest>,
}

impl WordList {
    /// Builds a word list from keyed credential hashes.
    pub fn from_values<V: Into<Value>>(
        name: impl Into<String>,
        values: impl IntoIterator<Item = V>,
    ) -> Self {
        Self {
            name: name.into(),
            entries: values
                .into_iter()
                .map(|v| credential_digest(&v.into()))
                .collect(),
        }
    }
}

/// Digest of a credential value as stored per source.
pub fn credential_digest(v: &Value) -> ValueDigest {
    ValueDigest::of("credential", &[v.as_bytes()])
}

/// One source of an actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSummary {
    /// The source.
    pub source: SourceId,
    /// Classes assigned by attribution, most frequent first.
    pub classes: Vec<SourceClass>,
    /// First seen.
    pub first_seen: Timestamp,
    /// Last seen.
    pub last_seen: Timestamp,
    /// Observations.
    pub observations: u64,
    /// Addresses.
    pub addresses: Vec<String>,
    /// Networks.
    pub networks: Vec<String>,
    /// Autonomous systems.
    pub autonomous_systems: Vec<String>,
    /// Hosting classes.
    pub hosting: Vec<String>,
}

/// A hint at the operator's time zone from the quietest hours. A hint only: automation,
/// shift work and deliberate scheduling defeat it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimezoneHint {
    /// UTC offset that would put the quiet window at 01:00–07:00 local time.
    pub likely_utc_offset_hours: i8,
    /// Start of the quietest six-hour window, UTC hour.
    pub quiet_window_start_utc: u8,
    /// 0–1: how much quieter the window is than average, scaled by sample size.
    pub confidence: f64,
    /// Always present.
    pub caveat: String,
}

/// A fingerprint seen on an actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintSeen {
    /// Kind.
    pub kind: EvidenceKind,
    /// Printable value.
    pub value: String,
    /// Sources of the actor showing it.
    pub sources: u32,
    /// Sources overall showing it.
    pub population: u32,
}

/// Tooling of an actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tooling {
    /// Tools identified by attribution.
    pub tools: Vec<String>,
    /// Client fingerprints, rarest first.
    pub fingerprints: Vec<FingerprintSeen>,
}

/// Overlap of an actor's credential attempts with a word list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WordListOverlap {
    /// Word list.
    pub name: String,
    /// Distinct credentials attempted by the actor.
    pub attempted: usize,
    /// Of which in the list.
    pub matched: usize,
    /// `matched / attempted`.
    pub fraction: f64,
}

/// Sophistication indicators.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sophistication {
    /// Changed behaviour in reaction to responses.
    pub reacts_to_responses: bool,
    /// Removed files, logs or history.
    pub cleans_up: bool,
    /// Typed interactive commands.
    pub interactive: bool,
    /// Share of the actor's addresses seen with no other source (fresh infrastructure).
    pub fresh_infrastructure_ratio: f64,
    /// Distinct networks used.
    pub distinct_networks: usize,
    /// Distinct autonomous systems used.
    pub distinct_autonomous_systems: usize,
    /// Furthest exploit stage reached.
    pub max_stage: Option<Stage>,
    /// Plain-text indicators.
    pub indicators: Vec<String>,
}

/// Derived summary of an actor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActorProfile {
    /// The actor.
    pub actor: ActorId,
    /// Analyst-given name.
    pub name: Option<String>,
    /// When computed (processing time).
    pub generated_at: Timestamp,
    /// Sources.
    pub sources: Vec<SourceSummary>,
    /// Source classes across sources.
    pub source_classes: BTreeMap<SourceClass, u32>,
    /// Observations per UTC hour.
    pub active_hours_utc: [u32; 24],
    /// Time-zone hint (needs at least 20 observations).
    pub timezone_hint: Option<TimezoneHint>,
    /// Tooling.
    pub tooling: Tooling,
    /// Word-list overlap, for the lists supplied.
    pub wordlist_overlap: Vec<WordListOverlap>,
    /// Products targeted.
    pub products_targeted: Vec<String>,
    /// Vulnerabilities targeted.
    pub vulns: Vec<String>,
    /// Techniques seen.
    pub techniques: Vec<String>,
    /// Sophistication indicators.
    pub sophistication: Sophistication,
    /// First seen.
    pub first_seen: Option<Timestamp>,
    /// Last seen.
    pub last_seen: Option<Timestamp>,
    /// Confidence in the cluster's cohesion.
    pub cohesion: Cohesion,
}

fn timezone_hint(hours: &[u32; 24]) -> Option<TimezoneHint> {
    let total: u64 = hours.iter().map(|&h| u64::from(h)).sum();
    if total < 20 {
        return None;
    }
    let window = |start: usize| -> u64 {
        (0..6)
            .map(|i| u64::from(hours.get((start + i) % 24).copied().unwrap_or(0)))
            .sum()
    };
    let (start, quiet) = (0..24usize)
        .map(|s| (s, window(s)))
        .min_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)))?;
    let expected = total as f64 * 6.0 / 24.0;
    let quietness = (1.0 - quiet as f64 / expected).clamp(0.0, 1.0);
    let sample = (total as f64 / 100.0).min(1.0);
    // Local quiet window assumed to start at 01:00: offset = 1 - start (mod 24), in -11..=12.
    let mut offset = (1i32 - start as i32).rem_euclid(24);
    if offset > 12 {
        offset -= 24;
    }
    Some(TimezoneHint {
        likely_utc_offset_hours: i8::try_from(offset).unwrap_or(0),
        quiet_window_start_utc: u8::try_from(start).unwrap_or(0),
        confidence: (quietness * sample * 1000.0).round() / 1000.0,
        caveat: "hint only: assumes a human operator who sleeps around 01:00-07:00 local time"
            .into(),
    })
}

impl Clusterer {
    /// Computes the profile of an actor. `wordlists` may be empty.
    pub fn profile(&self, id: &ActorId, wordlists: &[WordList]) -> Option<ActorProfile> {
        let rec = self.actor(id)?;
        let mut sources = Vec::new();
        let mut classes: BTreeMap<SourceClass, u32> = BTreeMap::new();
        let mut hours = [0u32; 24];
        let mut tools = BTreeSet::new();
        let mut products = BTreeSet::new();
        let mut vulns = BTreeSet::new();
        let mut techniques = BTreeSet::new();
        let mut credentials: BTreeSet<ValueDigest> = BTreeSet::new();
        let mut fps: BTreeMap<(EvidenceKind, ValueDigest), (String, u32)> = BTreeMap::new();
        let (mut reacts, mut cleans, mut interactive) = (false, false, false);
        let mut max_stage = None;
        let mut networks = BTreeSet::new();
        let mut asns = BTreeSet::new();
        let (mut addresses, mut fresh) = (0usize, 0usize);
        let (mut first, mut last): (Option<Timestamp>, Option<Timestamp>) = (None, None);
        for s in &rec.members {
            let Some(st) = self.st.sources.get(s) else {
                continue;
            };
            first = Some(first.map_or(st.first_seen, |f| f.min(st.first_seen)));
            last = Some(last.map_or(st.last_seen, |l| l.max(st.last_seen)));
            for (h, v) in hours.iter_mut().zip(st.hours.iter()) {
                *h = h.saturating_add(*v);
            }
            for (c, n) in &st.classes {
                let e = classes.entry(*c).or_insert(0);
                *e = e.saturating_add(*n);
            }
            tools.extend(st.tools.iter().cloned());
            products.extend(st.products.iter().cloned());
            vulns.extend(st.vulns.iter().cloned());
            techniques.extend(st.techniques.iter().cloned());
            credentials.extend(st.credentials.iter().copied());
            reacts |= st.signals.reacted_to_response > 0;
            cleans |= st.signals.cleanup > 0;
            interactive |= st.signals.interactive > 0;
            max_stage = max_stage.max(st.max_stage);
            let mut summary = SourceSummary {
                source: s.clone(),
                classes: {
                    let mut v: Vec<(SourceClass, u32)> =
                        st.classes.iter().map(|(c, n)| (*c, *n)).collect();
                    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                    v.into_iter().map(|(c, _)| c).collect()
                },
                first_seen: st.first_seen,
                last_seen: st.last_seen,
                observations: st.observations,
                addresses: Vec::new(),
                networks: Vec::new(),
                autonomous_systems: Vec::new(),
                hosting: Vec::new(),
            };
            for (k, e) in &st.evidence {
                match k.kind {
                    EvidenceKind::Address => {
                        addresses += 1;
                        if self.st.index.df(k) <= 1 {
                            fresh += 1;
                        }
                        summary.addresses.push(e.display.clone());
                    }
                    EvidenceKind::Network => {
                        networks.insert(k.digest);
                        summary.networks.push(e.display.clone());
                    }
                    EvidenceKind::AutonomousSystem => {
                        asns.insert(k.digest);
                        summary.autonomous_systems.push(e.display.clone());
                    }
                    EvidenceKind::HostingClass => summary.hosting.push(e.display.clone()),
                    kind if kind.class() == EvidenceClass::Fingerprint => {
                        let entry = fps
                            .entry((kind, k.digest))
                            .or_insert((e.display.clone(), 0));
                        entry.1 = entry.1.saturating_add(1);
                    }
                    _ => {}
                }
            }
            sources.push(summary);
        }
        let mut fingerprints: Vec<FingerprintSeen> = fps
            .into_iter()
            .map(|((kind, digest), (value, n))| FingerprintSeen {
                kind,
                value,
                sources: n,
                population: self.st.index.df(&crate::index::IndexKey::new(kind, digest)),
            })
            .collect();
        fingerprints.sort_by(|a, b| {
            a.population
                .cmp(&b.population)
                .then(a.kind.cmp(&b.kind))
                .then(a.value.cmp(&b.value))
        });
        let wordlist_overlap = wordlists
            .iter()
            .map(|w| {
                let matched = credentials.intersection(&w.entries).count();
                let attempted = credentials.len();
                WordListOverlap {
                    name: w.name.clone(),
                    attempted,
                    matched,
                    fraction: if attempted == 0 {
                        0.0
                    } else {
                        ((matched as f64 / attempted as f64) * 1000.0).round() / 1000.0
                    },
                }
            })
            .collect();
        let fresh_ratio = if addresses == 0 {
            0.0
        } else {
            ((fresh as f64 / addresses as f64) * 1000.0).round() / 1000.0
        };
        let mut indicators = Vec::new();
        if reacts {
            indicators.push("adapts to responses".to_string());
        }
        if cleans {
            indicators.push("cleans up after itself".to_string());
        }
        if interactive {
            indicators.push("works interactively".to_string());
        }
        if addresses >= 2 && fresh_ratio >= 0.8 {
            indicators.push("uses fresh infrastructure".to_string());
        }
        if networks.len() >= 3 {
            indicators.push(format!("rotates across {} networks", networks.len()));
        }
        Some(ActorProfile {
            actor: id.clone(),
            name: rec.name.clone(),
            generated_at: self.now(),
            sources,
            source_classes: classes,
            active_hours_utc: hours,
            timezone_hint: timezone_hint(&hours),
            tooling: Tooling {
                tools: tools.into_iter().collect(),
                fingerprints,
            },
            wordlist_overlap,
            products_targeted: products.into_iter().collect(),
            vulns: vulns.into_iter().collect(),
            techniques: techniques.into_iter().collect(),
            sophistication: Sophistication {
                reacts_to_responses: reacts,
                cleans_up: cleans,
                interactive,
                fresh_infrastructure_ratio: fresh_ratio,
                distinct_networks: networks.len(),
                distinct_autonomous_systems: asns.len(),
                max_stage,
                indicators,
            },
            first_seen: first,
            last_seen: last,
            cohesion: self.cohesion_of(&rec.members),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_hint_finds_quiet_window() {
        let mut h = [10u32; 24];
        h[22..].fill(0);
        h[..4].fill(0);
        let hint = timezone_hint(&h).unwrap();
        assert_eq!(hint.quiet_window_start_utc, 22);
        assert_eq!(hint.likely_utc_offset_hours, 3);
        assert!(hint.confidence > 0.9);
        assert!(timezone_hint(&[0; 24]).is_none());
    }
}
