//! Tool verdicts (docs/03 §10 "Tool verdicts") and public honeypot detectors, both from the
//! pinned wrappers of `lab/tools`, run against the reference and against the decoy behind the
//! lab's gateway.
//!
//! A wrapper that ends well says nothing about what it reached: nuclei writes no file when
//! nothing matched, and also when nothing answered. So a run against the decoy counts only when
//! the decoy handled at least one request while it ran ([`Seen`]).

use std::collections::BTreeSet;
use std::path::Path;

use rsh_profile::{CheckRecord, CheckState};
use serde::{Deserialize, Serialize};

use super::wrappers::{Compared, Wrappers};
use crate::detectors::CheckResult;

/// How the verdict of one tool came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolState {
    /// The same conclusions for the reference and the decoy.
    Same,
    Different,
    /// The tool concluded differently about the reference itself on two runs.
    Unstable,
    /// It did not run.
    NotRun,
}

impl ToolState {
    pub fn name(self) -> &'static str {
        match self {
            ToolState::Same => "same verdict",
            ToolState::Different => "DIFFERENT",
            ToolState::Unstable => "unstable on the reference",
            ToolState::NotRun => "not run",
        }
    }
}

/// The verdict of one tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVerdict {
    pub tool: String,
    pub state: ToolState,
    /// The difference, or why there is no verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Every tool's verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolReport {
    pub tools: Vec<ToolVerdict>,
}

impl ToolReport {
    /// Tools with the same verdict, and tools that gave one.
    pub fn counts(&self) -> (usize, usize) {
        let same = self
            .tools
            .iter()
            .filter(|t| t.state == ToolState::Same)
            .count();
        let judged = self
            .tools
            .iter()
            .filter(|t| matches!(t.state, ToolState::Same | ToolState::Different))
            .count();
        (same, judged)
    }

    /// The `tools` record of a measurement: failed when a tool concluded differently,
    /// incomplete when one gave no verdict, passed only when every tool gave the same one.
    pub fn record(&self) -> CheckRecord {
        let (same, judged) = self.counts();
        let state = if judged > same {
            CheckState::Failed
        } else if judged == 0 {
            CheckState::NotMeasured
        } else if judged < self.tools.len() {
            CheckState::Incomplete
        } else {
            CheckState::Passed
        };
        let each: Vec<String> = self
            .tools
            .iter()
            .map(|t| format!("{}: {}", t.tool, t.state.name()))
            .collect();
        CheckRecord {
            state,
            value: (judged > 0).then(|| same as f64 / judged as f64),
            detail: format!(
                "{same}/{judged} tools with the same verdict ({})",
                each.join("; ")
            ),
        }
    }
}

/// The tools run against a reference: wpscan only where the product is WordPress.
pub fn tools_for(reference: &str) -> &'static [&'static str] {
    if reference.starts_with("wordpress-") {
        &["nmap", "whatweb", "nuclei", "wpscan"]
    } else {
        &["nmap", "whatweb", "nuclei"]
    }
}

/// Where the tools are pointed.
#[derive(Clone, Debug)]
pub struct ToolSides {
    pub reference: String,
    pub variant: String,
    /// The candidate's lab name (`cand-<name>`).
    pub candidate: String,
}

/// Requests the decoy has handled so far.
pub type Seen<'a> = &'a (dyn Fn() -> u64 + Sync);

/// Why a run that the decoy never saw gives no verdict.
const NEVER_REACHED: &str = "the decoy handled no request while the tool ran against it: it \
                             was not reached";

/// Runs a wrapper against the decoy, which must see it.
async fn against_decoy(
    wrappers: &Wrappers,
    sides: &ToolSides,
    tool: &str,
    role: &str,
    seen: Seen<'_>,
) -> Result<std::path::PathBuf, String> {
    let before = seen();
    let run = wrappers.run(tool, &sides.candidate, None, role).await?;
    if seen() == before {
        return Err(format!("{tool} {}: {NEVER_REACHED}", sides.candidate));
    }
    Ok(run)
}

/// Runs each tool against the reference and the candidate and compares. A difference is kept
/// only when the tool concludes the same about the reference twice.
pub async fn tool_verdicts(wrappers: &Wrappers, sides: &ToolSides, seen: Seen<'_>) -> ToolReport {
    let mut report = ToolReport::default();
    for tool in tools_for(&sides.reference) {
        let verdict = one_tool(wrappers, sides, tool, seen).await;
        tracing::info!(tool, state = verdict.state.name(), "tool verdict");
        report.tools.push(verdict);
    }
    report
}

async fn one_tool(
    wrappers: &Wrappers,
    sides: &ToolSides,
    tool: &str,
    seen: Seen<'_>,
) -> ToolVerdict {
    let not_run = |why: String| ToolVerdict {
        tool: tool.to_owned(),
        state: ToolState::NotRun,
        evidence: vec![why],
    };
    let variant = Some(sides.variant.as_str());
    let reference = match wrappers
        .run(
            tool,
            &sides.reference,
            variant,
            &format!("reference-{tool}"),
        )
        .await
    {
        Ok(d) => d,
        Err(e) => return not_run(e),
    };
    let candidate = match against_decoy(wrappers, sides, tool, &format!("decoy-{tool}"), seen).await
    {
        Ok(d) => d,
        Err(e) => return not_run(e),
    };
    let diff = match wrappers.compare(tool, &reference, &candidate).await {
        Ok(Compared::Same) => {
            return ToolVerdict {
                tool: tool.to_owned(),
                state: ToolState::Same,
                evidence: Vec::new(),
            };
        }
        Ok(Compared::Different(d)) => d,
        Err(e) => return not_run(e),
    };
    let again = match wrappers
        .run(tool, &sides.reference, variant, &format!("again-{tool}"))
        .await
    {
        Ok(d) => wrappers.compare(tool, &reference, &d).await,
        Err(e) => Err(e),
    };
    let (state, mut evidence) = match again {
        Ok(Compared::Same) => (ToolState::Different, diff),
        Ok(Compared::Different(own)) => {
            let mut e = vec!["two runs against the reference differ:".to_owned()];
            e.extend(own);
            (ToolState::Unstable, e)
        }
        Err(e) => (ToolState::NotRun, vec![e]),
    };
    evidence.retain(|l| !l.is_empty());
    ToolVerdict {
        tool: tool.to_owned(),
        state,
        evidence,
    }
}

/// What a detector template concluded: its identifier, the matcher and the protocol.
fn findings(run: &Path) -> Result<BTreeSet<String>, String> {
    let path = run.join("nuclei.jsonl");
    let text = match std::fs::read(&path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        // nuclei writes no file when nothing matched.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("reading the detector results: {e}")),
    };
    let mut out = BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| format!("a line of the detector results is not JSON: {e}"))?;
        let field = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default();
        let matcher = match field("matcher-name") {
            "" => String::new(),
            m => format!(" [{m}]"),
        };
        out.insert(format!(
            "{}{matcher} over {}",
            field("template-id"),
            field("type")
        ));
    }
    Ok(out)
}

/// What the public detectors compare.
const PUBLIC_COMPARED: &str = "nuclei's honeypot templates and UnaPibaGeek/honeypots-detection, \
                               against the reference and the decoy";

/// The public detectors, when they could not be pointed at the decoy.
pub fn public_detectors_skipped(why: &str) -> CheckResult {
    let mut check = CheckResult::new(
        "public-detectors",
        "public honeypot-detection tools",
        PUBLIC_COMPARED,
    );
    check.skipped(why);
    check
}

/// The public honeypot templates against the reference and the decoy.
pub async fn public_detectors(
    wrappers: &Wrappers,
    sides: &ToolSides,
    seen: Seen<'_>,
) -> CheckResult {
    let mut check = CheckResult::new(
        "public-detectors",
        "public honeypot-detection tools",
        PUBLIC_COMPARED,
    );
    let runs = async {
        let r = wrappers
            .run(
                "honeypot",
                &sides.reference,
                Some(&sides.variant),
                "reference-honeypot",
            )
            .await?;
        let c = against_decoy(wrappers, sides, "honeypot", "decoy-honeypot", seen).await?;
        Ok::<_, String>((findings(&r)?, findings(&c)?))
    };
    match runs.await {
        Ok((reference, decoy)) => judge(&mut check, &reference, &decoy),
        Err(e) => check.skipped(e),
    }
    check
}

/// Counts what only the decoy matches; what both match is reported.
fn judge(check: &mut CheckResult, reference: &BTreeSet<String>, decoy: &BTreeSet<String>) {
    let reference: Vec<String> = reference.iter().cloned().collect();
    let decoy: Vec<String> = decoy.iter().cloned().collect();
    check.judge(&reference, &decoy);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(tool: &str, state: ToolState) -> ToolVerdict {
        ToolVerdict {
            tool: tool.into(),
            state,
            evidence: Vec::new(),
        }
    }

    #[test]
    fn the_tool_record_counts_verdicts_and_never_passes_a_part() {
        let report = |states: &[ToolState]| ToolReport {
            tools: states.iter().map(|s| verdict("t", *s)).collect(),
        };
        let r = report(&[ToolState::Same, ToolState::Same]).record();
        assert_eq!((r.state, r.value), (CheckState::Passed, Some(1.0)));
        let r = report(&[ToolState::Same, ToolState::Different]).record();
        assert_eq!((r.state, r.value), (CheckState::Failed, Some(0.5)));
        for partial in [ToolState::Unstable, ToolState::NotRun] {
            let r = report(&[ToolState::Same, partial]).record();
            assert_eq!(r.state, CheckState::Incomplete, "{}", r.detail);
        }
        for none in [vec![], vec![ToolState::NotRun]] {
            let r = report(&none).record();
            assert_eq!((r.state, r.value), (CheckState::NotMeasured, None));
        }
    }

    #[test]
    fn a_template_matching_the_reference_too_is_not_counted() {
        let dir = tempfile::tempdir().expect("dir");
        let line = |id: &str| {
            format!("{{\"template-id\":\"{id}\",\"type\":\"http\",\"matcher-name\":\"m\"}}\n")
        };
        std::fs::write(
            dir.path().join("nuclei.jsonl"),
            line("both") + &line("only-decoy"),
        )
        .expect("write");
        let decoy = findings(dir.path()).expect("findings");
        let reference = BTreeSet::from(["both [m] over http".to_owned()]);
        let mut check = CheckResult::new("public-detectors", "i", "c");
        judge(&mut check, &reference, &decoy);
        assert_eq!(check.hits, ["only-decoy [m] over http"]);
        assert_eq!(check.on_reference, ["both [m] over http"]);

        let empty = tempfile::tempdir().expect("dir");
        assert!(findings(empty.path()).expect("no file").is_empty());
        std::fs::write(empty.path().join("nuclei.jsonl"), "not json\n").expect("write");
        assert!(findings(empty.path()).is_err());
    }

    #[test]
    fn wpscan_runs_for_wordpress_only() {
        assert!(tools_for("wordpress-6.8").contains(&"wpscan"));
        assert!(!tools_for("nginx-1.30.9").contains(&"wpscan"));
    }
}
