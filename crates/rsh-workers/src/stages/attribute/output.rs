//! What the stage writes: `rshoney.attribution` and `rshoney.actor` on the event, and finding
//! records.
//!
//! Merging with what the producer already put in the event: vulnerabilities and techniques
//! are unions (the producer's first), the stage is the furthest of both, and tool, source
//! class and confidence are replaced only by a value the stage found. The tri-state of
//! `rshoney.attribution` is kept: a field the stage evaluated and found nothing for is written
//! as `null` when the producer had nothing either.

use rsh_attrib::{Attribution, Classification, SourceClass as AClass, Stage};
use rsh_core::event::ActorBlock;
use rsh_core::ids::ActorId;
use rsh_core::{AttackStage, Event, SourceClass};

/// Most vulnerabilities or techniques kept on an event.
const MAX_TAGS: usize = 16;

/// The rsh-core stage of an rsh-attrib stage.
pub fn core_stage(s: Stage) -> AttackStage {
    match s {
        Stage::Check => AttackStage::Check,
        Stage::Trigger => AttackStage::Trigger,
        Stage::PayloadDelivery => AttackStage::PayloadDelivery,
        Stage::Execution => AttackStage::Execution,
        Stage::Interactive => AttackStage::Interactive,
    }
}

/// The rsh-core class of an rsh-attrib class (`unknown` has none).
pub fn core_class(c: AClass) -> Option<SourceClass> {
    match c {
        AClass::ResearchScanner => Some(SourceClass::ResearchScanner),
        AClass::OwnTooling => Some(SourceClass::OwnTooling),
        AClass::CommodityBot => Some(SourceClass::CommodityBot),
        AClass::ExploitSprayer => Some(SourceClass::ExploitSprayer),
        AClass::HandsOnOperator => Some(SourceClass::HandsOnOperator),
        AClass::Targeted => Some(SourceClass::Targeted),
        AClass::Unknown => None,
    }
}

/// Rank of a stage, `-1` for none.
pub fn rank(s: Option<Stage>) -> i8 {
    match s {
        None => -1,
        Some(Stage::Check) => 0,
        Some(Stage::Trigger) => 1,
        Some(Stage::PayloadDelivery) => 2,
        Some(Stage::Execution) => 3,
        Some(Stage::Interactive) => 4,
    }
}

/// `T1234` or `T1234.567`.
pub fn is_technique(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    match b {
        [b'T', rest @ ..] if rest.len() == 4 => digits(rest),
        [b'T', rest @ ..] if rest.len() == 8 => {
            digits(rest.get(..4).unwrap_or(&[]))
                && rest.get(4) == Some(&b'.')
                && digits(rest.get(5..).unwrap_or(&[]))
        }
        _ => false,
    }
}

fn merge_tags(existing: Option<Vec<String>>, ours: impl Iterator<Item = String>) -> Vec<String> {
    let mut out = existing.unwrap_or_default();
    out.truncate(MAX_TAGS);
    for t in ours {
        if out.len() >= MAX_TAGS {
            break;
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// The class decided for the event's source.
#[derive(Clone, Debug)]
pub enum ClassOutcome {
    /// Nothing evaluated (no classifier, no class from enrichment).
    NotEvaluated,
    /// The enrich stage's list-based class.
    Enriched(SourceClass),
    /// The classifier's decision.
    Classified(Classification),
}

/// Writes the stage's result into `rshoney.attribution`.
pub fn write_attribution(ev: &mut Event, a: Option<&Attribution>, class: &ClassOutcome) {
    if a.is_none() && matches!(class, ClassOutcome::NotEvaluated) {
        return;
    }
    let out = ev.attribution_mut();
    if let Some(a) = a {
        let vulns = a.vulns.iter().filter(|v| rsh_attrib::is_cve(v)).cloned();
        out.vuln = Some(merge_tags(out.vuln.take(), vulns));
        let techniques = a.techniques.iter().filter(|t| is_technique(t)).cloned();
        out.technique = Some(merge_tags(out.technique.take(), techniques));
        let ours = a.stage.map(core_stage);
        let theirs = out.stage.flatten();
        out.stage = Some(match (theirs, ours) {
            (Some(t), Some(o)) => Some(t.max(o)),
            (t, o) => t.or(o),
        });
        out.tool = Some(match &a.tool {
            Some(t) => Some(t.chars().take(128).collect()),
            None => out.tool.clone().flatten(),
        });
        let conf = a
            .primary
            .is_some()
            .then_some(a.confidence)
            .filter(|c| c.is_finite())
            .map(|c| c.clamp(0.0, 1.0));
        out.confidence = Some(conf.or(out.confidence.flatten()));
    }
    match class {
        ClassOutcome::NotEvaluated => {}
        ClassOutcome::Enriched(c) => out.source_class = Some(Some(*c)),
        ClassOutcome::Classified(c) => {
            out.source_class = Some(core_class(c.class).or(out.source_class.flatten()));
        }
    }
}

/// Writes `rshoney.actor` when `actor` is a valid identifier and confidence.
pub fn write_actor(ev: &mut Event, actor: Option<(String, f64)>) -> bool {
    let Some((id, conf)) = actor else {
        return false;
    };
    if id.parse::<ActorId>().is_err() || !(conf.is_finite() && (0.0..=1.0).contains(&conf)) {
        return false;
    }
    let block = ev.rshoney.actor.get_or_insert_with(ActorBlock::default);
    block.id = Some(id);
    block.confidence = Some(conf);
    true
}
