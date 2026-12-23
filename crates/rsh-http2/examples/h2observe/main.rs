//! See `tool`: `h2observe site | observe | compile | check | compare` (README.md, "Captured
//! personas and the observation tool").

mod tool;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tool::probes::{SITE_FILES, site_file};

fn arg(args: &[String], name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).cloned()
}

fn need(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("missing {name}"))
}

fn load(path: &std::path::Path) -> Result<tool::model::Observation, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &std::path::Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("site") => {
            let dir = PathBuf::from(args.get(1).ok_or("site <directory>")?);
            for (name, len) in SITE_FILES {
                std::fs::write(dir.join(name), site_file(len)).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        Some("observe") => {
            let addr: SocketAddr = need(&args, "--addr")?
                .parse()
                .map_err(|e| format!("--addr: {e}"))?;
            let authority = need(&args, "--authority")?;
            let out = need(&args, "--out")?;
            let runs = arg(&args, "--runs")
                .map(|r| r.parse().map_err(|e| format!("--runs: {e}")))
                .transpose()?
                .unwrap_or(3);
            let only: Vec<String> = arg(&args, "--only")
                .map(|s| s.split(',').map(str::to_string).collect())
                .unwrap_or_default();
            let mut observation = tool::observe::observe(addr, &authority, &only, runs).await;
            observation.trim();
            std::fs::write(&out, observation.to_json()?).map_err(|e| e.to_string())?;
            for p in &observation.probes {
                if p.matching != p.runs {
                    eprintln!(
                        "unstable: {} ({} of {} runs agree)",
                        p.id, p.matching, p.runs
                    );
                }
            }
            eprintln!("{} probes written to {out}", observation.probes.len());
            Ok(())
        }
        Some("compile") => {
            let dir = PathBuf::from(
                args.get(1)
                    .ok_or("compile <profile directory> --label <text>")?,
            );
            let label = need(&args, "--label")?;
            let o = load(&dir.join("observation.json"))?;
            let compiled = tool::compile::compile(&label, &o)?;
            write(
                &dir.join("persona.yaml"),
                &tool::compile::persona_yaml(&compiled.persona)?,
            )?;
            let provenance = serde_json::json!({ "provenance": compiled.provenance });
            let text = serde_json::to_string_pretty(&provenance).map_err(|e| e.to_string())?;
            write(&dir.join("provenance.json"), &(text + "\n"))
        }
        Some("check") => {
            let dir = PathBuf::from(args.get(1).ok_or("check <profile directory>")?);
            let o = load(&dir.join("observation.json"))?;
            let path = dir.join("persona.yaml");
            let yaml = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let persona: rsh_http2::H2Persona =
                serde_yaml_ng::from_str(&yaml).map_err(|e| format!("persona.yaml: {e}"))?;
            persona.validate()?;
            let only: Vec<String> = arg(&args, "--only")
                .map(|s| s.split(',').map(str::to_string).collect())
                .unwrap_or_default();
            let candidate = tool::replay::Candidate {
                tls: tool::replay::acceptor(&o.authority)?,
                persona: Arc::new(persona),
                site: Arc::new(tool::replay::Site::new(&o)),
                authority: o.authority.clone(),
            };
            let show = args.iter().any(|a| a == "--show");
            let differences = tool::diff::check(&candidate, &o, &only, show).await?;
            for d in &differences {
                println!(
                    "{}\n  reference {}\n  candidate {}",
                    d.field, d.reference, d.candidate
                );
            }
            eprintln!("{} probes differ", differences.len());
            if only.is_empty() {
                let text = serde_json::to_string_pretty(&differences).map_err(|e| e.to_string())?;
                write(&dir.join("check.json"), &(text + "\n"))?;
            }
            Ok(())
        }
        Some("compare") => {
            // The probes of a second observation that behave as no run of the first did:
            // a reference observed again, or another server.
            let (first, second) = (
                args.get(1)
                    .ok_or("compare <observation.json> <other.json>")?,
                args.get(2)
                    .ok_or("compare <observation.json> <other.json>")?,
            );
            let a = load(std::path::Path::new(first))?;
            let b = load(std::path::Path::new(second))?;
            let mut differ = 0;
            let mut compared = 0;
            for p in &a.probes {
                let Some(other) = b.probes.iter().find(|q| q.id == p.id) else {
                    continue;
                };
                compared += 1;
                if let Some(d) = tool::diff::difference(p, &other.events) {
                    differ += 1;
                    println!(
                        "{}\n  first  {}\n  second {}",
                        d.field, d.reference, d.candidate
                    );
                }
            }
            eprintln!("{differ} of {compared} probes differ");
            Ok(())
        }
        Some("trim") => {
            // Rewrites an observation in the stored form (`Observation::trim`).
            let path = PathBuf::from(args.get(1).ok_or("trim <observation.json>")?);
            let mut o = load(&path)?;
            o.trim();
            write(&path, &o.to_json()?)
        }
        Some("stability") => {
            // Recomputes which probes agree across their recorded runs.
            let path = args.get(1).ok_or("stability <observation.json>")?;
            let o = load(std::path::Path::new(path))?;
            for p in &o.probes {
                let a = tool::observe::normalise_for(&p.id, &p.events);
                for v in &p.variants {
                    let b = tool::observe::normalise_for(&p.id, v);
                    if a == b {
                        continue;
                    }
                    let at = (0..a.len().max(b.len())).find(|&i| a.get(i) != b.get(i));
                    let show = |e: Option<&tool::model::Event>| {
                        let mut text = e.map_or("none".to_owned(), |e| {
                            serde_json::to_string(e).unwrap_or_default()
                        });
                        if args.get(2).is_none() {
                            text = text.chars().take(160).collect();
                        }
                        text
                    };
                    println!("{}: event {at:?} differs", p.id);
                    println!("  - {}", show(at.and_then(|i| a.get(i))));
                    println!("  + {}", show(at.and_then(|i| b.get(i))));
                }
            }
            Ok(())
        }
        _ => Err(
            "usage: h2observe site|observe|compile|check|compare|stability|trim (see README.md)"
                .into(),
        ),
    }
}
