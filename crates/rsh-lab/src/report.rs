//! Readable Markdown reports for analysis, diff, tool parity and score documents.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::analysis::model::{Analysis, Field, TPart};
use crate::differ::{DiffReport, render_template};
use crate::runner::gate::Evidence;
use crate::score::{ComponentState, GateVerdict, ScoreReport};
use crate::tools::ToolParityReport;
use crate::util::escape_bytes;

const MAX_FINDINGS_PER_PROBE: usize = 25;

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Analysis report: unclassified fields and blocking issues first.
pub fn analysis_markdown(a: &Analysis) -> String {
    let mut o = String::new();
    let v = &a.verdict;
    let _ = writeln!(
        o,
        "# Variability analysis — {} v{}\n",
        a.corpus.set, a.corpus.version
    );
    let open: Vec<_> = a.issues.iter().filter(|i| i.explained.is_none()).collect();
    if v.ok {
        let _ = writeln!(o, "**PASS** — every varying byte is classified.\n");
    } else {
        let _ = writeln!(
            o,
            "**FAIL — {} unexplained issue(s), {} unclassified field(s).** The profile cannot be \
             compiled until each is classified or explained (`--explain`).\n",
            open.len(),
            v.unclassified
        );
        let _ = writeln!(o, "## Unexplained issues\n");
        let _ = writeln!(
            o,
            "| Kind | Probe | Step | Segment | Reason | Hint | Examples |"
        );
        let _ = writeln!(o, "|---|---|---|---|---|---|---|");
        for i in &open {
            let ex = i
                .examples
                .iter()
                .take(3)
                .map(|e| format!("`{}`", md(&escape_bytes(&e.0, 60))))
                .collect::<Vec<_>>()
                .join("<br>");
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} | {} |",
                i.kind,
                md(&i.probe),
                i.step.map_or_else(String::new, |s| s.to_string()),
                md(i.segment.as_deref().unwrap_or("")),
                md(&i.reason),
                md(&i.hint),
                ex
            );
        }
        o.push('\n');
    }
    let _ = writeln!(o, "## Summary\n");
    let _ = writeln!(
        o,
        "- captures: {}",
        a.captures
            .iter()
            .map(|c| format!(
                "{} ({} {}, {} runs)",
                c.id, c.variant, c.condition.kind, c.runs
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        o,
        "- responses: {}, constant segments: {}, fields: {}, explained issues: {}",
        v.responses, v.constant_segments, v.fields, v.explained
    );
    for (k, n) in &v.by_class {
        let _ = writeln!(o, "- {k}: {n}");
    }
    let _ = writeln!(o, "\n## Fields\n");
    let _ = writeln!(o, "| Field | Class | Length | Varies with | Example |");
    let _ = writeln!(o, "|---|---|---|---|---|");
    for f in &a.fields {
        let _ = writeln!(
            o,
            "| `{}` | {} | {}–{} | {} | `{}` |",
            md(&f.id),
            md(&f.class.describe()),
            f.len_min,
            f.len_max,
            f.varies_with
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            md(&f
                .examples
                .first()
                .map_or_else(String::new, |e| escape_bytes(&e.0, 50)))
        );
    }
    let fields: HashMap<&str, &Field> = a.fields.iter().map(|f| (f.id.as_str(), f)).collect();
    let _ = writeln!(o, "\n## Templates\n");
    for p in &a.probes {
        let _ = writeln!(
            o,
            "### {} ({} runs, outcome {} by {:?}{})\n",
            p.probe,
            p.runs,
            p.outcome.kind,
            p.outcome.by,
            if p.outcome.consistent {
                ""
            } else {
                ", inconsistent"
            }
        );
        for r in &p.responses {
            let _ = writeln!(o, "step {} ({:?}):\n\n```text", r.step, r.protocol);
            for m in &r.messages {
                for s in m.head.iter().chain(&m.body) {
                    let opt = if s.optional { " (optional)" } else { "" };
                    let _ = writeln!(o, "{}{}", render_template(&s.template, &fields, 160), opt);
                }
            }
            let _ = writeln!(o, "```\n");
        }
    }
    o
}

/// Diff report: failures first with precise locations.
pub fn diff_markdown(d: &DiffReport) -> String {
    let mut o = String::new();
    let failed: Vec<_> = d.probes.iter().filter(|p| !p.passed).collect();
    let _ = writeln!(
        o,
        "# Differential report — {} v{}\n",
        d.corpus.set, d.corpus.version
    );
    let _ = writeln!(
        o,
        "**Byte parity {}/{} ({:.1} %)** — timing: {}{}\n",
        d.byte_parity.passed,
        d.byte_parity.total,
        d.byte_parity.ratio * 100.0,
        match d.timing_passed {
            Some(true) => "passed",
            Some(false) => "FAILED",
            None if d.timing_skipped => "not measured (not compared)",
            None => "not measured",
        },
        if d.reference_ok {
            ""
        } else {
            " — WARNING: the reference analysis has unexplained issues"
        }
    );
    let _ = writeln!(o, "- reference: {}", d.reference.join(", "));
    let _ = writeln!(
        o,
        "- candidate: {}\n",
        d.candidate
            .iter()
            .map(|c| format!("{} ({} {}, {} runs)", c.id, c.ref_id, c.variant, c.runs))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !failed.is_empty() {
        let _ = writeln!(o, "## Failing probes\n");
        for p in failed {
            let checks: Vec<String> = p
                .checks
                .iter()
                .filter(|(_, s)| !s.passed)
                .map(|(c, s)| format!("{c} ({})", s.findings))
                .collect();
            let _ = writeln!(o, "### {} — {}\n", p.probe, checks.join(", "));
            for f in p.findings.iter().take(MAX_FINDINGS_PER_PROBE) {
                let mut line = format!("- **{}**", f.check);
                if let Some(s) = &f.segment {
                    let _ = write!(line, " `{s}`");
                }
                if let Some(s) = f.step {
                    let _ = write!(line, " step {s}");
                }
                if let Some(r) = &f.run {
                    let _ = write!(line, " run {r}");
                }
                let _ = write!(line, ": {}", f.message);
                if let Some(fid) = &f.field {
                    let _ = write!(line, " (field `{fid}`)");
                }
                let _ = writeln!(o, "{line}");
                if let Some(e) = &f.expected {
                    let _ = writeln!(o, "  - expected: `{e}`");
                }
                if let Some(a) = &f.actual {
                    let _ = writeln!(o, "  - actual:   `{a}`");
                }
            }
            if p.findings.len() > MAX_FINDINGS_PER_PROBE {
                let _ = writeln!(
                    o,
                    "- … {} more in the JSON report",
                    p.findings.len() - MAX_FINDINGS_PER_PROBE
                );
            }
            o.push('\n');
        }
    }
    timing_markdown(&mut o, d);
    let _ = writeln!(o, "\n## All probes\n");
    for p in &d.probes {
        let _ = writeln!(
            o,
            "- {} {} ({} runs, class {})",
            if p.passed { "✓" } else { "✗" },
            p.probe,
            p.runs,
            p.route_class
        );
    }
    o
}

/// The timing section of a diff report: the procedure, the omnibus test, then one row per
/// route class with what was tested and with how many samples.
fn timing_markdown(o: &mut String, d: &DiffReport) {
    let _ = writeln!(o, "## Timing per route class\n");
    if d.timing_skipped {
        let _ = writeln!(o, "Response times were not compared.\n");
        return;
    }
    if let Some(tp) = &d.timing_procedure {
        let _ = writeln!(
            o,
            "Procedure: {} step-down over a family of {} tests ({} classes tested alone; {} \
             covered by the omnibus test only, having fewer than {} samples on a side or a \
             smallest attainable p above Tarone's level {:.2e}{}), family-wise false-alarm \
             rate at most {}.\n",
            tp.method,
            tp.family,
            tp.classes_tested,
            tp.classes_untested,
            tp.min_samples,
            tp.class_level,
            if tp.omnibus.is_some() {
                ", plus one stratified omnibus test"
            } else {
                ""
            },
            tp.alpha
        );
        if let Some(om) = &tp.omnibus {
            let _ = writeln!(
                o,
                "Omnibus ({}, {} strata): z = {:.3}, p = {:.4}, Holm-adjusted p = {:.4}, \
                 P(candidate slower) = {:.3}; detects |P − ½| ≥ {:.3} with 80 % power — {}\n",
                om.test,
                om.strata,
                om.z,
                om.p_value,
                om.p_adjusted,
                om.superiority,
                om.detectable_shift,
                if om.passed { "pass" } else { "FAIL" }
            );
        }
    }
    let _ = writeln!(
        o,
        "| Class | n ref | n cand | median ref µs | median cand µs | test | D | critical D | p | Holm p | Result |"
    );
    let _ = writeln!(o, "|---|---|---|---|---|---|---|---|---|---|---|");
    let num =
        |x: Option<f64>, prec: usize| x.map_or_else(|| "–".to_owned(), |v| format!("{v:.prec$}"));
    let pval = |x: Option<f64>| x.map_or_else(|| "–".to_owned(), |v| format!("{v:.3e}"));
    for t in &d.timing {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            md(&t.class),
            t.reference_n,
            t.candidate_n,
            t.reference_median_us,
            t.candidate_median_us,
            if t.test.is_empty() {
                "–"
            } else {
                t.test.as_str()
            },
            num(t.ks_d, 3),
            num(t.critical_d, 3),
            pval(t.p_value),
            pval(t.p_adjusted),
            match t.passed {
                Some(true) => "pass",
                Some(false) => "FAIL",
                None => "omnibus only",
            }
        );
    }
}

/// Tool-parity report.
pub fn tools_markdown(t: &ToolParityReport) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# Tool-verdict parity — {}/{} tools\n",
        t.passed, t.total
    );
    for c in &t.tools {
        let _ = writeln!(
            o,
            "## {} {} (`{}`)\n",
            if c.passed { "✓" } else { "✗" },
            c.name,
            c.image
        );
        if let Some(e) = &c.error {
            let _ = writeln!(o, "error: {e}\n");
        }
        if !c.diff.is_empty() {
            let _ = writeln!(o, "```diff\n{}\n```\n", c.diff.join("\n"));
        }
    }
    o
}

/// Score report.
pub fn score_markdown(s: &ScoreReport) -> String {
    let mut o = String::new();
    let v = match s.verdict {
        GateVerdict::Pass => "PASS",
        GateVerdict::Fail => "FAIL",
        GateVerdict::Incomplete => "INCOMPLETE",
    };
    let _ = writeln!(o, "# Fidelity gate: **{v}** (score {:.1})\n", s.score);
    let _ = writeln!(o, "| Component | State | Value | Threshold | Detail |");
    let _ = writeln!(o, "|---|---|---|---|---|");
    for c in &s.components {
        let st = match c.state {
            ComponentState::Passed => "passed",
            ComponentState::Failed => "FAILED",
            ComponentState::NotMeasured => "not measured",
            ComponentState::Waived => "waived",
        };
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} |",
            c.name,
            st,
            c.value
                .map_or_else(|| "–".into(), |x| format!("{:.1} %", x * 100.0)),
            c.threshold
                .map_or_else(|| "–".into(), |x| format!("{:.1} %", x * 100.0)),
            md(&c.detail)
        );
    }
    o
}

/// Most lines of one tool's difference shown in a verdict.
const MAX_SHOWN: usize = 12;

/// The evidence behind one gate check, line by line; empty for checks `rsh-lab measure` does
/// not measure.
pub fn evidence_lines(check: rsh_profile::GateCheck, e: &Evidence) -> Vec<String> {
    use rsh_profile::GateCheck;
    let mut out = Vec::new();
    match check {
        GateCheck::Tools => {
            let Some(t) = &e.tools else { return out };
            out.push(format!("measured {} against {}", t.at, t.reference));
            for tool in &t.report.tools {
                out.push(format!("{}: {}", tool.tool, tool.state.name()));
                for line in tool.evidence.iter().take(MAX_SHOWN) {
                    out.push(format!("  {line}"));
                }
                if tool.evidence.len() > MAX_SHOWN {
                    out.push(format!(
                        "  … {} more line(s) in .lab/measure.json",
                        tool.evidence.len() - MAX_SHOWN
                    ));
                }
            }
        }
        GateCheck::Detectors => {
            let Some(d) = &e.detectors else { return out };
            out.push(format!("measured {} against {}", d.at, d.reference));
            for c in &d.report.checks {
                out.push(format!(
                    "{}: {} — {}",
                    c.check,
                    c.status().name(),
                    c.compared
                ));
                for h in &c.hits {
                    out.push(format!("  hit: {h}"));
                }
                for h in &c.on_reference {
                    out.push(format!("  on the reference too (not counted): {h}"));
                }
                for h in &c.not_run {
                    out.push(format!("  not run: {h}"));
                }
                if let Some(why) = &c.not_applicable {
                    out.push(format!("  not applicable: {why}"));
                }
            }
            out.push("not automated (docs/03 §12):".into());
            for n in crate::detectors::NOT_AUTOMATED {
                out.push(format!("  {n}"));
            }
        }
        GateCheck::Timing => {
            let Some(t) = &e.timing else { return out };
            out.push(format!("measured {} against {}", t.at, t.reference));
            out.push(t.report.reason.clone());
            out.push(format!("test: {}", t.report.procedure));
            if let Some(p) = &t.report.path {
                out.push(format!(
                    "floor of the decoy's path: {} µs in the warm-up rounds (answers padded by \
                     it), {} µs (IQR {}) in the measured rounds, {} calibration request(s) \
                     unanswered",
                    p.floor_us, p.rounds_us, p.iqr_us, p.lost
                ));
            }
            for c in &t.report.classes {
                let lost = &c.unanswered;
                let lost = match (lost.reference, lost.control, lost.decoy) {
                    (0, 0, 0) => String::new(),
                    (r, k, d) => format!(
                        "; no first byte in {r} (reference), {k} (control), {d} (decoy) of {} \
                         rounds, the decoy unlike the reference in {}, the reference unlike \
                         itself in {}",
                        c.rounds, c.decoy_differs, c.reference_unsteady
                    ),
                };
                let unpadded = match c.unpadded {
                    0 => String::new(),
                    n => format!(
                        "; {n} of {} answers due sooner than the floor, not padded",
                        c.paced
                    ),
                };
                out.push(format!(
                    "class {}: n={}, median µs reference {} (IQR {}), control {}, decoy {}{}; \
                     {}{lost}{unpadded}",
                    c.class,
                    c.samples,
                    c.reference_median_us,
                    c.reference_iqr_us,
                    c.control_median_us,
                    c.decoy_median_us,
                    c.profile_median_us
                        .map_or_else(String::new, |m| format!(" (profile's class {m})")),
                    match (c.passed, c.p_adjusted) {
                        (Some(p), Some(a)) =>
                            format!("p {a:.4} ({})", if p { "no difference" } else { "differs" }),
                        _ => "not tested".into(),
                    }
                ));
            }
        }
        _ => {}
    }
    out
}

/// The verdict of a bundle as Markdown: every check, its reason and its evidence.
pub fn verdict_markdown(
    bundle: &str,
    report: &rsh_profile::GateReport,
    status: &str,
    evidence: Option<&Evidence>,
) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# Fidelity gate of {bundle}: **{status}**\n");
    if let (Some(at), Some(by)) = (&report.measured_at, &report.measured_by) {
        let _ = writeln!(o, "Measured {at} by {by}.\n");
    }
    let _ = writeln!(o, "| Check | Required | State | Reason |");
    let _ = writeln!(o, "|---|---|---|---|");
    for c in &report.checks {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} |",
            c.check,
            if c.required { "yes" } else { "no" },
            c.state,
            md(&c.reason)
        );
    }
    if let Some(e) = evidence {
        for c in &report.checks {
            evidence_section(&mut o, c.check, e);
        }
    }
    o
}

/// The evidence of one check as a section of a report; nothing when there is none.
fn evidence_section(o: &mut String, check: rsh_profile::GateCheck, e: &Evidence) {
    let lines = evidence_lines(check, e);
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(o, "\n## {check}\n\n```text");
    for l in lines {
        let _ = writeln!(o, "{}", l.replace("```", "~~~"));
    }
    let _ = writeln!(o, "```");
}

/// What `rsh-lab measure --no-record` just measured, as Markdown: the gate recorded in the
/// bundle says nothing about it.
pub fn measurement_markdown(
    bundle: &str,
    records: &[(rsh_profile::GateCheck, rsh_profile::CheckRecord)],
    evidence: &Evidence,
) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# Measurement of {bundle} (not recorded in the bundle)\n"
    );
    let _ = writeln!(o, "| Check | State | Detail |");
    let _ = writeln!(o, "|---|---|---|");
    for (check, record) in records {
        let _ = writeln!(o, "| {check} | {} | {} |", record.state, md(&record.detail));
    }
    for (check, _) in records {
        evidence_section(&mut o, *check, evidence);
    }
    o
}

/// A template rendered on one line (used by the CLI).
pub fn template_line(parts: &[TPart], a: &Analysis) -> String {
    let fields: HashMap<&str, &Field> = a.fields.iter().map(|f| (f.id.as_str(), f)).collect();
    render_template(parts, &fields, 200)
}

#[cfg(test)]
mod tests {
    use rsh_profile::{CheckRecord, CheckState, GateCheck};

    use super::*;

    #[test]
    fn the_evidence_of_timing_says_the_floor_and_what_was_not_padded() {
        let evidence: Evidence = serde_json::from_str(
            r#"{"schema":"rsh-lab/measure@1","content_sha256":"00","timing":{"at":"t",
            "reference":"r/a","report":{"verdict":"refused","reason":"why","procedure":"p",
            "shift_us":1000,"alpha":0.05,"path":{"floor_us":310,"rounds_us":290,"iqr_us":40,
            "lost":0},"classes":[{"class":"root","samples":40,"paced":40,"unpadded":3,
            "reference_median_us":900,"control_median_us":910,"decoy_median_us":920,
            "reference_iqr_us":50}]}}}"#,
        )
        .expect("evidence");
        let lines = evidence_lines(GateCheck::Timing, &evidence).join("\n");
        assert!(
            lines.contains("floor of the decoy's path: 310 µs in the warm-up rounds"),
            "{lines}"
        );
        assert!(lines.contains("290 µs (IQR 40)"), "{lines}");
        assert!(
            lines.contains("3 of 40 answers due sooner than the floor"),
            "{lines}"
        );
    }

    #[test]
    fn a_measurement_that_is_not_recorded_can_still_be_reported() {
        let record = CheckRecord {
            state: CheckState::NotMeasured,
            value: None,
            detail: "refused: a | b".into(),
        };
        let evidence: Evidence =
            serde_json::from_str(r#"{"schema":"rsh-lab/measure@1","content_sha256":"00"}"#)
                .expect("evidence");
        let md = measurement_markdown("x/1", &[(GateCheck::Timing, record)], &evidence);
        assert!(
            md.contains("# Measurement of x/1 (not recorded in the bundle)"),
            "{md}"
        );
        assert!(md.contains("| timing | "), "{md}");
        assert!(md.contains(r"refused: a \| b"), "{md}");
    }
}
