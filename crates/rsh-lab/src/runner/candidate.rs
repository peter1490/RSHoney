//! The route a miss replay proposes: the miss's capture compiled on its own, with the
//! published bundle's compiler settings. A candidate is a file of the lab: nothing publishes it,
//! and the control plane marks it unapproved.

use std::path::Path;
use std::sync::Arc;

use rsh_base::Env;

use super::JobError;
use super::refs::{Lab, Published, Reference};
use super::wire::RouteCandidate;
use crate::analysis::model::Explanations;
use crate::analysis::{AnalyzeOptions, analyze};
use crate::capture::view::Captures;
use crate::compiler::{Source, compile, write_bundle};

/// Most characters of one field of a candidate.
const MAX_TEXT: usize = 400;

fn cut(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// The analysis options of a reference: its recorded explanations, if it has any.
pub(super) fn analyze_options(reference: &Reference) -> Result<AnalyzeOptions, JobError> {
    let mut opts = AnalyzeOptions::default();
    let path = reference.dir.join("explain.yaml");
    if path.is_file() {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| JobError::refused(format!("explain.yaml: {e}")))?;
        let e: Explanations = serde_yaml_ng::from_str(&text)
            .map_err(|e| JobError::refused(format!("explain.yaml: {e}")))?;
        opts.explanations = e.explanations;
    }
    Ok(opts)
}

/// Compiles the capture of one replayed request. `Ok` with no candidate says why.
pub(super) async fn propose(
    lab: &Lab,
    published: &Published,
    reference: &Reference,
    capture: &Path,
    out: &Path,
    env: Arc<dyn Env>,
) -> Result<(RouteCandidate, String), String> {
    let mut config = lab.sources(published).map_err(|e| e.reason)?.config;
    config.partial = true;
    // The miss is not one of the probes an explicit miss answer names.
    config.miss = Default::default();
    let opts = analyze_options(reference).map_err(|e| e.reason)?;
    let captures = Captures::load(&[capture.to_path_buf()]).map_err(|e| e.to_string())?;
    let analysis = analyze(&captures, &opts).map_err(|e| e.to_string())?;
    let analysis_path = capture.with_extension("analysis.json");
    let text = serde_json::to_string(&analysis).map_err(|e| e.to_string())?;
    std::fs::write(&analysis_path, text).map_err(|e| e.to_string())?;
    let source =
        Source::load(&analysis_path, &[capture.to_path_buf()]).map_err(|e| e.to_string())?;
    let compiled = compile(&[source], &config, env)
        .await
        .map_err(|e| cut(&e.to_string()))?;
    let probe = compiled.report.probes.first();
    let Some((probe, route)) = probe.and_then(|p| p.routes.first().map(|r| (p, r))) else {
        let why = probe
            .and_then(|p| p.errors.first().cloned())
            .or_else(|| compiled.report.errors.first().map(ToString::to_string))
            .unwrap_or_else(|| "the compiler made no route of this request".into());
        return Err(cut(&why));
    };
    write_bundle(&compiled, out).map_err(|e| e.to_string())?;
    let kept = out
        .strip_prefix(lab.root())
        .unwrap_or(out)
        .display()
        .to_string();
    Ok((
        RouteCandidate {
            route_id: cut(route),
            tier: cut(&probe.tier),
            detail: Some(cut(&format!(
                "compiled from the replay of this request alone against {}; kept by the lab in \
                 {kept}; not part of any bundle",
                reference.name
            ))),
        },
        probe.tier.clone(),
    ))
}
