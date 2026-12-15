//! Analyst feedback: verdicts, priors and suppression descriptors.
//!
//! A verdict moves a candidate to a state and adjusts two kinds of priors, in integer *steps*:
//!
//! * a per-template prior (points added to every score of that template);
//! * per-feature priors (multipliers on feature terms, for every template).
//!
//! Priors are the clamped sum of the steps of all *active* verdicts, so they are bounded
//! (clamped at read time by [`crate::ScoringConfig`]) and exactly reversible (reverting a
//! verdict subtracts its integer steps). Every verdict is logged with what it changed. A
//! verdict may also create a [`Suppression`] ("this template is scanner X"), applied by the
//! engine from then on; reverting the verdict removes it.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::candidate::CandidateState;
use crate::error::NoveltyError;
use crate::features::FeatureKind;
use crate::observation::Millis;

/// An analyst's conclusion about a candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "label", rename_all = "snake_case")]
pub enum VerdictLabel {
    /// An analyst is looking at it.
    Triaging,
    /// A variant of a known flaw (`of`: its reference, if known).
    KnownVariant {
        /// Reference of the known flaw.
        #[serde(default)]
        of: Option<String>,
    },
    /// A broken or misconfigured scanner (`tool`, if known).
    BrokenScanner {
        /// Scanner name.
        #[serde(default)]
        tool: Option<String>,
    },
    /// A candidate new flaw, confirmed by lab replay.
    ConfirmedNew,
    /// Not interesting.
    Dismissed,
}

impl VerdictLabel {
    /// The state the verdict moves the candidate to.
    pub fn state(&self) -> CandidateState {
        match self {
            VerdictLabel::Triaging => CandidateState::Triaging,
            VerdictLabel::KnownVariant { .. } => CandidateState::KnownVariant,
            VerdictLabel::BrokenScanner { .. } => CandidateState::BrokenScanner,
            VerdictLabel::ConfirmedNew => CandidateState::ConfirmedNew,
            VerdictLabel::Dismissed => CandidateState::Dismissed,
        }
    }
}

/// Which observations a suppression created by a verdict covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionScope {
    /// Exactly this template.
    Template,
    /// The template family (any length bucket).
    Family,
}

/// A suppression requested with a verdict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SuppressionRequest {
    /// For example `scanner X`.
    pub label: String,
    /// Template or family.
    pub scope: SuppressionScope,
    /// Restrict to the candidate's product.
    #[serde(default)]
    pub product_only: bool,
    /// Score multiplier for matching observations (0 = silence).
    #[serde(default = "default_factor")]
    pub factor: f64,
}

fn default_factor() -> f64 {
    0.1
}

/// An analyst verdict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// Unique identifier (supplied by the console).
    pub id: String,
    /// Candidate id.
    pub candidate: String,
    /// Analyst identifier.
    pub analyst: String,
    /// When.
    pub at: Millis,
    /// Conclusion (flattened: `"label": "dismissed"`…).
    #[serde(flatten)]
    pub label: VerdictLabel,
    /// Free text.
    #[serde(default)]
    pub note: Option<String>,
    /// Suppression to create with the verdict.
    #[serde(default)]
    pub suppress: Option<SuppressionRequest>,
}

/// A suppression descriptor: observations matching it are discounted and, if a candidate
/// exists in `new` state, it is resolved as `resolve_as`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Suppression {
    /// Unique identifier (`sup-<verdict id>` when created by a verdict).
    pub id: String,
    /// What it is, for example `scanner X`.
    pub label: String,
    /// Template id to match.
    #[serde(default)]
    pub template: Option<String>,
    /// Family id to match.
    #[serde(default)]
    pub family: Option<String>,
    /// Product to match (any when absent).
    #[serde(default)]
    pub product: Option<String>,
    /// Closed state given to matching new candidates.
    pub resolve_as: CandidateState,
    /// Score multiplier for matching observations (0 silences).
    pub factor: f64,
    /// When it was created.
    pub created_at: Millis,
    /// Verdict that created it, if any.
    #[serde(default)]
    pub created_by: Option<String>,
}

impl Suppression {
    /// Checks that the descriptor names a template or a family and a sane factor.
    pub fn validate(&self) -> Result<(), NoveltyError> {
        if self.template.is_none() && self.family.is_none() {
            return Err(NoveltyError::Config(format!(
                "suppression {:?} names neither a template nor a family",
                self.id
            )));
        }
        if !(0.0..=1.0).contains(&self.factor) {
            return Err(NoveltyError::Config(format!(
                "suppression {:?}: factor outside 0..=1",
                self.id
            )));
        }
        if !self.resolve_as.is_closed() {
            return Err(NoveltyError::Config(format!(
                "suppression {:?}: resolve_as must be a closed state",
                self.id
            )));
        }
        Ok(())
    }

    /// True when the observation's template, family and product match every field set.
    pub fn matches(&self, template: &str, family: &str, product: &str) -> bool {
        self.template.as_deref().is_none_or(|t| t == template)
            && self.family.as_deref().is_none_or(|f| f == family)
            && self.product.as_deref().is_none_or(|p| p == product)
            && (self.template.is_some() || self.family.is_some())
    }
}

/// Prior steps per verdict label.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PriorConfig {
    /// Template steps for `known_variant`.
    pub template_known_variant: i32,
    /// Template steps for `broken_scanner`.
    pub template_broken_scanner: i32,
    /// Template steps for `dismissed`.
    pub template_dismissed: i32,
    /// Template steps for `confirmed_new`.
    pub template_confirmed_new: i32,
    /// Feature steps for `known_variant`.
    pub feature_known_variant: i32,
    /// Feature steps for `broken_scanner`.
    pub feature_broken_scanner: i32,
    /// Feature steps for `dismissed`.
    pub feature_dismissed: i32,
    /// Feature steps for `confirmed_new`.
    pub feature_confirmed_new: i32,
    /// Verdicts kept in the log; older ones stay applied but can no longer be reverted.
    pub max_log: usize,
}

impl Default for PriorConfig {
    fn default() -> Self {
        Self {
            template_known_variant: -2,
            template_broken_scanner: -3,
            template_dismissed: -2,
            template_confirmed_new: 2,
            feature_known_variant: 0,
            feature_broken_scanner: -1,
            feature_dismissed: -1,
            feature_confirmed_new: 1,
            max_log: 10_000,
        }
    }
}

impl PriorConfig {
    /// (template steps, feature steps) of a label.
    pub fn steps(&self, label: &VerdictLabel) -> (i32, i32) {
        match label {
            VerdictLabel::Triaging => (0, 0),
            VerdictLabel::KnownVariant { .. } => {
                (self.template_known_variant, self.feature_known_variant)
            }
            VerdictLabel::BrokenScanner { .. } => {
                (self.template_broken_scanner, self.feature_broken_scanner)
            }
            VerdictLabel::Dismissed => (self.template_dismissed, self.feature_dismissed),
            VerdictLabel::ConfirmedNew => (self.template_confirmed_new, self.feature_confirmed_new),
        }
    }
}

/// One logged verdict and everything it changed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FeedbackEntry {
    /// The verdict.
    pub verdict: Verdict,
    /// State before.
    pub previous_state: CandidateState,
    /// State after.
    pub new_state: CandidateState,
    /// Template of the candidate.
    pub template: String,
    /// Template prior steps added.
    pub template_delta: i32,
    /// Feature prior steps added.
    pub feature_deltas: BTreeMap<FeatureKind, i32>,
    /// Suppression created, if any.
    pub suppression: Option<String>,
    /// When it was reverted, if it was.
    pub reverted_at: Option<Millis>,
}

/// Feedback store: priors, suppressions, log.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Feedback {
    /// Template prior steps (sum of active verdicts).
    pub template_steps: BTreeMap<String, i32>,
    /// Feature prior steps (sum of active verdicts).
    pub feature_steps: BTreeMap<FeatureKind, i32>,
    /// Suppressions in force, by id.
    pub suppressions: BTreeMap<String, Suppression>,
    /// Verdict log, oldest first (capped).
    pub log: VecDeque<FeedbackEntry>,
    /// Verdicts dropped from the log (still applied, no longer revertible).
    pub consolidated: u64,
}

impl Feedback {
    /// Template prior steps (unclamped).
    pub fn template_steps(&self, template: &str) -> i32 {
        self.template_steps.get(template).copied().unwrap_or(0)
    }

    /// True when a verdict with this id is in the log.
    pub fn has_verdict(&self, id: &str) -> bool {
        self.log.iter().any(|e| e.verdict.id == id)
    }

    /// The first matching suppression (by id), preferring the strongest (lowest factor).
    pub fn matching_suppression(
        &self,
        template: &str,
        family: &str,
        product: &str,
    ) -> Option<&Suppression> {
        self.suppressions
            .values()
            .filter(|s| s.matches(template, family, product))
            .min_by(|a, b| a.factor.total_cmp(&b.factor).then(a.id.cmp(&b.id)))
    }

    /// Applies and logs an entry.
    pub fn apply(&mut self, entry: FeedbackEntry, max_log: usize) {
        if entry.template_delta != 0 {
            let s = self
                .template_steps
                .entry(entry.template.clone())
                .or_insert(0);
            *s = s.saturating_add(entry.template_delta);
            if *s == 0 {
                self.template_steps.remove(&entry.template);
            }
        }
        for (k, d) in &entry.feature_deltas {
            let s = self.feature_steps.entry(*k).or_insert(0);
            *s = s.saturating_add(*d);
            if *s == 0 {
                self.feature_steps.remove(k);
            }
        }
        self.log.push_back(entry);
        while self.log.len() > max_log.max(1) {
            self.log.pop_front();
            self.consolidated += 1;
        }
    }

    /// Reverts a logged verdict: subtracts its steps and removes its suppression.
    pub fn revert(&mut self, id: &str, at: Millis) -> Result<FeedbackEntry, NoveltyError> {
        let entry = self
            .log
            .iter_mut()
            .find(|e| e.verdict.id == id && e.reverted_at.is_none())
            .ok_or_else(|| NoveltyError::UnknownVerdict(id.to_owned()))?;
        entry.reverted_at = Some(at);
        let e = entry.clone();
        if e.template_delta != 0 {
            let s = self.template_steps.entry(e.template.clone()).or_insert(0);
            *s = s.saturating_sub(e.template_delta);
            if *s == 0 {
                self.template_steps.remove(&e.template);
            }
        }
        for (k, d) in &e.feature_deltas {
            let s = self.feature_steps.entry(*k).or_insert(0);
            *s = s.saturating_sub(*d);
            if *s == 0 {
                self.feature_steps.remove(k);
            }
        }
        if let Some(sid) = &e.suppression {
            self.suppressions.remove(sid);
        }
        Ok(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, t: i32, f: i32) -> FeedbackEntry {
        FeedbackEntry {
            verdict: Verdict {
                id: id.into(),
                candidate: "c".into(),
                analyst: "a".into(),
                at: Millis(1),
                label: VerdictLabel::Dismissed,
                note: None,
                suppress: None,
            },
            previous_state: CandidateState::New,
            new_state: CandidateState::Dismissed,
            template: "t".into(),
            template_delta: t,
            feature_deltas: [(FeatureKind::Traversal, f)].into_iter().collect(),
            suppression: None,
            reverted_at: None,
        }
    }

    #[test]
    fn apply_and_revert_are_exact() {
        let mut fb = Feedback::default();
        let before = fb.clone();
        fb.apply(entry("v1", -2, -1), 100);
        fb.apply(entry("v2", 3, 1), 100);
        assert_eq!(fb.template_steps("t"), 1);
        fb.revert("v1", Millis(5)).unwrap();
        fb.revert("v2", Millis(6)).unwrap();
        assert_eq!(fb.template_steps, before.template_steps);
        assert_eq!(fb.feature_steps, before.feature_steps);
        assert!(fb.revert("v2", Millis(7)).is_err());
        assert!(fb.revert("zz", Millis(7)).is_err());
    }

    #[test]
    fn log_is_bounded() {
        let mut fb = Feedback::default();
        for i in 0..10 {
            fb.apply(entry(&format!("v{i}"), 0, 0), 4);
        }
        assert_eq!(fb.log.len(), 4);
        assert_eq!(fb.consolidated, 6);
        assert!(fb.revert("v0", Millis(1)).is_err());
    }

    #[test]
    fn suppression_matching() {
        let s = Suppression {
            id: "s".into(),
            label: "scanner X".into(),
            template: None,
            family: Some("f1".into()),
            product: Some("p".into()),
            resolve_as: CandidateState::BrokenScanner,
            factor: 0.1,
            created_at: Millis(0),
            created_by: None,
        };
        assert!(s.validate().is_ok());
        assert!(s.matches("any", "f1", "p"));
        assert!(!s.matches("any", "f1", "q"));
        assert!(!s.matches("any", "f2", "p"));
        let mut bad = s.clone();
        bad.family = None;
        assert!(bad.validate().is_err());
        assert!(!bad.matches("any", "f1", "p"));
        let json = r#"{"id":"v","candidate":"c","analyst":"a","at":5,"label":"broken_scanner","tool":"X","suppress":{"label":"X","scope":"family"}}"#;
        let v: Verdict = serde_json::from_str(json).unwrap();
        assert_eq!(
            v.label,
            VerdictLabel::BrokenScanner {
                tool: Some("X".into())
            }
        );
        assert_eq!(v.suppress.unwrap().factor, 0.1);
    }
}
