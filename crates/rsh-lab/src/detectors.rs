//! Honeypot detectors (docs/03 §10 "Detectors", §12): what was checked, what fired, and the
//! record the gate reads.
//!
//! Two sources: public honeypot-detection template sets, run by `lab/tools/honeypot.sh`
//! against the reference and the decoy ([`crate::runner::gate`]), and the checklist of
//! docs/03 §12 as far as it can be automated from a bundle and a served decoy
//! ([`crate::detectors_checks`]). A detector that also fires on the real reference says nothing
//! about the decoy: it is reported and not counted.

use rsh_profile::{CheckRecord, CheckState};
use serde::{Deserialize, Serialize};

/// Items of docs/03 §12 no program here can judge, listed in every report so that a pass is not
/// read as covering them.
pub const NOT_AUTOMATED: [&str; 3] = [
    "hosting network, reverse DNS and neighbouring addresses plausible for the persona",
    "how public search engines tag a deployed decoy",
    "no more vulnerable than a real host of that patch level (covered only as far as the tool \
     verdicts report vulnerabilities)",
];

/// Most evidence lines kept per list of one check.
const MAX_LINES: usize = 40;
/// Longest evidence line.
const MAX_LINE: usize = 400;

/// How a check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Ran and found nothing that sets the decoy apart.
    Clean,
    /// Found something an attacker could tell the decoy by.
    Hit,
    /// Could not run, completely or in part, and found nothing where it did.
    NotRun,
    /// Has nothing to say about this product.
    NotApplicable,
}

impl CheckStatus {
    /// The words used in reports.
    pub fn name(self) -> &'static str {
        match self {
            CheckStatus::Clean => "clean",
            CheckStatus::Hit => "HIT",
            CheckStatus::NotRun => "not run",
            CheckStatus::NotApplicable => "not applicable",
        }
    }
}

/// One check.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Short name.
    pub check: String,
    /// The item of docs/03 §12 it stands for, or what it is.
    pub item: String,
    /// What was compared.
    #[serde(default)]
    pub compared: String,
    /// What sets the decoy apart. Each line counts as one detector hit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<String>,
    /// Seen on the real reference too: reported, not counted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_reference: Vec<String>,
    /// What did not run, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_run: Vec<String>,
    /// Why the check has nothing to say here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_applicable: Option<String>,
}

fn clip(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_LINE)
        .collect();
    s
}

impl CheckResult {
    /// A check of `item`, comparing `compared`.
    pub fn new(check: &str, item: &str, compared: impl Into<String>) -> Self {
        Self {
            check: check.into(),
            item: item.into(),
            compared: compared.into(),
            ..Self::default()
        }
    }

    fn push(list: &mut Vec<String>, line: &str) {
        let line = clip(line);
        if list.len() < MAX_LINES && !list.contains(&line) {
            list.push(line);
        }
    }

    /// Records a hit. Lines beyond the first [`MAX_LINES`] are not kept.
    pub fn hit(&mut self, line: impl AsRef<str>) {
        Self::push(&mut self.hits, line.as_ref());
    }

    /// Records something the real reference shows too.
    pub fn also_on_reference(&mut self, line: impl AsRef<str>) {
        Self::push(&mut self.on_reference, line.as_ref());
    }

    /// Records a part that did not run.
    pub fn skipped(&mut self, why: impl AsRef<str>) {
        Self::push(&mut self.not_run, why.as_ref());
    }

    /// Splits findings: what `reference` shows too is reported, the rest of `decoy` counts.
    pub fn judge(&mut self, reference: &[String], decoy: &[String]) {
        for d in decoy {
            if reference.contains(d) {
                self.also_on_reference(d);
            } else {
                self.hit(d);
            }
        }
    }

    pub fn status(&self) -> CheckStatus {
        if !self.hits.is_empty() {
            CheckStatus::Hit
        } else if !self.not_run.is_empty() {
            CheckStatus::NotRun
        } else if self.not_applicable.is_some() {
            CheckStatus::NotApplicable
        } else {
            CheckStatus::Clean
        }
    }
}

/// Every check of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorReport {
    pub checks: Vec<CheckResult>,
}

impl DetectorReport {
    /// Detections counted: every hit of every check.
    pub fn hits(&self) -> usize {
        self.checks.iter().map(|c| c.hits.len()).sum()
    }

    fn named(&self, status: CheckStatus) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|c| c.status() == status)
            .map(|c| c.check.as_str())
            .collect()
    }

    /// The `detectors` record of a measurement: failed on any hit; incomplete when a check
    /// could not run; passed, with a count of zero, only when everything ran.
    pub fn record(&self) -> CheckRecord {
        let hits = self.hits();
        let ran = self
            .checks
            .iter()
            .filter(|c| matches!(c.status(), CheckStatus::Clean | CheckStatus::Hit))
            .count();
        let not_run: Vec<&str> = self
            .checks
            .iter()
            .filter(|c| !c.not_run.is_empty())
            .map(|c| c.check.as_str())
            .collect();
        let shared: usize = self.checks.iter().map(|c| c.on_reference.len()).sum();
        let state = if hits > 0 {
            CheckState::Failed
        } else if ran == 0 {
            CheckState::NotMeasured
        } else if !not_run.is_empty() {
            CheckState::Incomplete
        } else {
            CheckState::Passed
        };
        let mut detail = format!("{hits} hit(s)");
        let hit_checks = self.named(CheckStatus::Hit);
        if !hit_checks.is_empty() {
            detail.push_str(&format!(" in {}", hit_checks.join(", ")));
        }
        detail.push_str(&format!(
            "; {ran} of {} check(s) ran; {shared} finding(s) also on the reference",
            self.checks.len()
        ));
        if !not_run.is_empty() {
            detail.push_str(&format!("; not run: {}", not_run.join(", ")));
        }
        CheckRecord {
            state,
            value: (state != CheckState::NotMeasured).then_some(hits as f64),
            detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str) -> CheckResult {
        CheckResult::new(name, "item", "compared")
    }

    #[test]
    fn a_record_passes_only_when_everything_ran_and_nothing_fired() {
        let clean = DetectorReport {
            checks: vec![check("a"), check("b")],
        };
        let r = clean.record();
        assert_eq!(r.state, CheckState::Passed, "{}", r.detail);
        assert_eq!(r.value, Some(0.0));

        let mut partial = clean.clone();
        partial.checks[0].skipped("no docker");
        let r = partial.record();
        assert_eq!(r.state, CheckState::Incomplete, "{}", r.detail);
        assert!(r.detail.contains("not run: a"), "{}", r.detail);

        let mut hit = partial.clone();
        hit.checks[1].hit("seen");
        hit.checks[1].hit("seen");
        hit.checks[1].hit("also seen");
        let r = hit.record();
        assert_eq!((r.state, r.value), (CheckState::Failed, Some(2.0)));

        let mut none = check("c");
        none.skipped("nothing to reach");
        let r = DetectorReport { checks: vec![none] }.record();
        assert_eq!((r.state, r.value), (CheckState::NotMeasured, None));
    }

    #[test]
    fn what_the_reference_shows_is_not_counted() {
        let mut c = check("a");
        c.judge(
            &["both".to_owned()],
            &["both".to_owned(), "decoy only".to_owned()],
        );
        assert_eq!(c.hits, ["decoy only"]);
        assert_eq!(c.on_reference, ["both"]);
    }
}
