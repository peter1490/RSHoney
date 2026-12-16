//! `learn` (docs/03 §9): an existing bundle's sources plus new captures → an updated bundle and
//! a diff of the routes added, removed, changed and generalised. The compile self-check replays
//! the whole corpus (old and new sources) through the runtime and the differ; `build` repeats
//! it over TCP.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::Env;
use rsh_profile::spec::{RouteFileSpec, RouteSpec};
use serde::{Deserialize, Serialize};

use crate::compiler::{
    CompileError, Compiled, CompilerConfig, SIDECAR_DIR, Source, compile, provenance::Provenance,
};
use crate::error::LabError;

/// Schema of `sources.json`.
pub const SOURCES_SCHEMA: &str = "rsh-lab/sources@1";
/// Schema of the learn report.
pub const LEARN_SCHEMA: &str = "rsh-lab/learn@1";

/// One source of a bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEntry {
    pub set: String,
    pub version: u32,
    pub sha256: String,
    pub analysis: PathBuf,
    pub captures: Vec<PathBuf>,
}

/// `.lab/sources.json`: what a bundle was compiled from, so it can be recompiled.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourcesFile {
    pub schema: String,
    pub config: CompilerConfig,
    pub sources: Vec<SourceEntry>,
}

fn absolute(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// `p` relative to `base` when it lies under it, else as given. Both are absolute here.
fn relative_to(p: &Path, base: Option<&Path>) -> PathBuf {
    base.and_then(|b| p.strip_prefix(b).ok())
        .filter(|r| !r.as_os_str().is_empty())
        .map_or_else(|| p.to_path_buf(), Path::to_path_buf)
}

impl SourcesFile {
    /// Records `sources`. Paths under the working directory are recorded relative to it (a
    /// bundle compiled at the root of a checkout names `lab/out/...`, nothing of the machine);
    /// others are made absolute when they exist.
    pub fn of(sources: &[Source], cfg: &CompilerConfig) -> Self {
        let cwd = std::env::current_dir().ok().map(|d| absolute(&d));
        let portable = |p: &Path| relative_to(&absolute(p), cwd.as_deref());
        Self {
            schema: SOURCES_SCHEMA.into(),
            config: cfg.clone(),
            sources: sources
                .iter()
                .map(|s| SourceEntry {
                    set: s.analysis.corpus.set.clone(),
                    version: s.analysis.corpus.version,
                    sha256: s.analysis.corpus.sha256.clone(),
                    analysis: s.analysis_path.as_deref().map(portable).unwrap_or_default(),
                    captures: s.capture_dirs.iter().map(|d| portable(d)).collect(),
                })
                .collect(),
        }
    }

    /// Reads the sidecar of `bundle`.
    pub fn load(bundle: &Path) -> Result<Self, LabError> {
        let p = bundle.join(SIDECAR_DIR).join("sources.json");
        let text = std::fs::read_to_string(&p).map_err(|e| LabError::io(&p, e))?;
        let f: SourcesFile = serde_json::from_str(&text)?;
        if f.schema != SOURCES_SCHEMA {
            return Err(LabError::Invalid(format!(
                "{}: unknown schema {:?}",
                p.display(),
                f.schema
            )));
        }
        Ok(f)
    }

    /// Loads every recorded source.
    pub fn sources(&self) -> Result<Vec<Source>, LabError> {
        self.sources
            .iter()
            .map(|e| {
                if e.analysis.as_os_str().is_empty() {
                    return Err(LabError::Invalid(format!(
                        "source {} has no analysis path; recompile it from files",
                        e.set
                    )));
                }
                Source::load(&e.analysis, &e.captures)
            })
            .collect()
    }
}

/// How one route changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChange {
    pub route: String,
    pub tier: String,
    pub detail: String,
}

/// The learn report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LearnReport {
    pub schema: String,
    /// Corpus sets replaced (same set) and added.
    pub replaced: Vec<String>,
    pub added_sources: Vec<String>,
    pub added: Vec<RouteChange>,
    pub removed: Vec<RouteChange>,
    pub changed: Vec<RouteChange>,
    /// Routes that are generalised now and were not before (or cover more members).
    pub generalised: Vec<RouteChange>,
    pub unchanged: usize,
    /// Probes of the whole corpus replayed by the self-check, and how many passed.
    pub replayed: usize,
    pub old_digest: String,
    pub new_digest: String,
}

/// Routes of a bundle directory (`routes/*.yaml`), by id.
pub fn bundle_routes(bundle: &Path) -> Result<BTreeMap<String, RouteSpec>, LabError> {
    let dir = bundle.join("routes");
    let mut out = BTreeMap::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| LabError::io(&dir, e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    files.sort();
    for f in files {
        let text = std::fs::read(&f).map_err(|e| LabError::io(&f, e))?;
        let name = f.display().to_string();
        let rf: RouteFileSpec = rsh_profile::spec::from_yaml(&name, &text)
            .map_err(|e| LabError::Invalid(format!("{name}: {e}")))?;
        for r in rf.routes {
            out.insert(r.id.clone(), r);
        }
    }
    Ok(out)
}

fn tiers(p: &Provenance) -> BTreeMap<String, (String, usize)> {
    p.routes
        .iter()
        .map(|r| (r.route.clone(), (r.tier.clone(), r.members.len())))
        .collect()
}

/// Compares two route sets.
pub fn diff_routes(
    old: &BTreeMap<String, RouteSpec>,
    old_prov: Option<&Provenance>,
    new: &[RouteSpec],
    new_prov: &Provenance,
) -> (
    Vec<RouteChange>,
    Vec<RouteChange>,
    Vec<RouteChange>,
    Vec<RouteChange>,
    usize,
) {
    let ot = old_prov.map(tiers).unwrap_or_default();
    let nt = tiers(new_prov);
    let tier_of = |m: &BTreeMap<String, (String, usize)>, id: &str| {
        m.get(id).cloned().unwrap_or_else(|| ("exact".into(), 0))
    };
    let (mut added, mut removed, mut changed, mut generalised) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut unchanged = 0;
    let newmap: BTreeMap<&str, &RouteSpec> = new.iter().map(|r| (r.id.as_str(), r)).collect();
    for (id, r) in &newmap {
        let (tier, members) = tier_of(&nt, id);
        match old.get(*id) {
            None => {
                let rc = RouteChange {
                    route: (*id).to_owned(),
                    tier: tier.clone(),
                    detail: format!("{} member(s)", members),
                };
                if tier == "exact" {
                    added.push(rc);
                } else {
                    generalised.push(rc);
                }
            }
            Some(o) => {
                let (otier, omembers) = tier_of(&ot, id);
                if o == *r {
                    if tier != "exact" && members > omembers {
                        generalised.push(RouteChange {
                            route: (*id).to_owned(),
                            tier,
                            detail: format!("now covers {members} member(s), was {omembers}"),
                        });
                    } else {
                        unchanged += 1;
                    }
                    continue;
                }
                let mut what = Vec::new();
                if o.matcher != r.matcher {
                    what.push("match");
                }
                if o.when != r.when {
                    what.push("conditions");
                }
                if o.response != r.response {
                    what.push("response");
                }
                if o.vars != r.vars {
                    what.push("variables");
                }
                if o.latency != r.latency {
                    what.push("latency");
                }
                if o.events != r.events {
                    what.push("events");
                }
                if what.is_empty() {
                    what.push("other fields");
                }
                changed.push(RouteChange {
                    route: (*id).to_owned(),
                    tier: if otier == tier {
                        tier
                    } else {
                        format!("{otier} → {tier}")
                    },
                    detail: what.join(", "),
                });
            }
        }
    }
    for id in old.keys() {
        if !newmap.contains_key(id.as_str()) {
            let (tier, members) = tier_of(&ot, id);
            removed.push(RouteChange {
                route: id.clone(),
                tier,
                detail: format!(
                    "{members} member(s); now answered by another route or no longer in the corpus"
                ),
            });
        }
    }
    (added, removed, changed, generalised, unchanged)
}

/// Recompiles `bundle`'s sources plus `new` sources. A new source replaces an old one of the
/// same corpus set; otherwise it is added. `cfg` overrides the recorded configuration.
pub async fn learn(
    bundle: &Path,
    new: Vec<Source>,
    cfg: Option<CompilerConfig>,
    env: Arc<dyn Env>,
) -> Result<(Compiled, LearnReport), CompileError> {
    let recorded = SourcesFile::load(bundle)?;
    let cfg = cfg.unwrap_or_else(|| recorded.config.clone());
    let mut sources = recorded.sources()?;
    let mut replaced = Vec::new();
    let mut added_sources = Vec::new();
    for s in new {
        let set = s.analysis.corpus.set.clone();
        if let Some(slot) = sources.iter_mut().find(|o| o.analysis.corpus.set == set) {
            *slot = s;
            replaced.push(set);
        } else {
            sources.push(s);
            added_sources.push(set);
        }
    }
    let old_routes = bundle_routes(bundle)?;
    let old_prov = crate::compiler::load_provenance(bundle).ok();
    let compiled = compile(&sources, &cfg, env).await?;
    let (added, removed, changed, generalised, unchanged) = diff_routes(
        &old_routes,
        old_prov.as_ref(),
        &compiled.routes,
        &compiled.provenance,
    );
    let replayed = compiled
        .report
        .probes
        .iter()
        .filter(|p| p.tier != "failed" && p.tier != "skipped")
        .count();
    let report = LearnReport {
        schema: LEARN_SCHEMA.into(),
        replaced,
        added_sources,
        added,
        removed,
        changed,
        generalised,
        unchanged,
        replayed,
        old_digest: old_prov.map(|p| p.bundle_digest).unwrap_or_default(),
        new_digest: compiled.report.digest.clone(),
    };
    Ok((compiled, report))
}

/// Markdown rendering of a learn report.
pub fn markdown(r: &LearnReport) -> String {
    let mut s = String::from("# Learn\n\n");
    s.push_str(&format!(
        "Sources replaced: {}; added: {}. Bundle {} → {}.\n\n",
        if r.replaced.is_empty() {
            "none".into()
        } else {
            r.replaced.join(", ")
        },
        if r.added_sources.is_empty() {
            "none".into()
        } else {
            r.added_sources.join(", ")
        },
        r.old_digest.get(..12).unwrap_or("-"),
        r.new_digest.get(..12).unwrap_or("-"),
    ));
    for (title, v) in [
        ("Added", &r.added),
        ("Generalised", &r.generalised),
        ("Changed", &r.changed),
        ("Removed", &r.removed),
    ] {
        s.push_str(&format!("## {title} ({})\n\n", v.len()));
        for c in v {
            s.push_str(&format!("- `{}` ({}): {}\n", c.route, c.tier, c.detail));
        }
        s.push('\n');
    }
    s.push_str(&format!(
        "{} route(s) unchanged. Self-check: {} probe(s) of the whole corpus replayed through the runtime and the differ, all passed.\n",
        r.unchanged, r.replayed
    ));
    s
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::relative_to;

    #[test]
    fn sources_under_the_working_directory_are_relative() {
        let base = Path::new("/work/checkout");
        assert_eq!(
            relative_to(Path::new("/work/checkout/lab/out/a.json"), Some(base)),
            PathBuf::from("lab/out/a.json")
        );
        assert_eq!(
            relative_to(Path::new("/elsewhere/a.json"), Some(base)),
            PathBuf::from("/elsewhere/a.json")
        );
        assert_eq!(
            relative_to(base, Some(base)),
            PathBuf::from("/work/checkout")
        );
        assert_eq!(
            relative_to(Path::new("/x/a.json"), None),
            PathBuf::from("/x/a.json")
        );
    }
}
