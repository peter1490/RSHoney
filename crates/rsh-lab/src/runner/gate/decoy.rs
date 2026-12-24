//! The two sides of a measurement: a running lab reference and decoys of the bundle, served as
//! `rsh-lab serve-bundle` serves them, and put behind the lab's gateway for the tools.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_profile::{Bundle, LoadOptions, MeasuredReference, MeasuredTlsPersona};
use serde_json::Value;
use tokio::process::Command;

use crate::compiler::lab_runtime;
use crate::detectors_checks::Endpoint;
use crate::detectors_net::{Conn, Tls};
use crate::error::LabError;
use crate::isolation::DockerCli;
use crate::replica::{self, Replica, ReplicaTls};
use crate::target::{ServiceDef, TargetDef, load_target};
use crate::tlsref::certificate;

fn invalid(what: impl Into<String>) -> LabError {
    LabError::Invalid(what.into())
}

/// The target definition of variant `variant` of reference `id`.
pub fn target_of(lab: &Path, id: &str, variant: &str) -> Result<TargetDef, LabError> {
    let plain = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if !plain(id) || !plain(variant) {
        return Err(invalid(format!("{id}/{variant} is not a reference name")));
    }
    load_target(&lab.join("refs").join(id).join(variant).join("target.yaml"))
}

/// The ports the product has on an installation: the lab's `internal_*` endpoints.
pub fn product_ports(target: &TargetDef) -> Vec<u16> {
    let mut out: Vec<u16> = target
        .product
        .as_ref()
        .and_then(|p| p.get("deployment"))
        .and_then(Value::as_object)
        .map(|d| {
            d.iter()
                .filter(|(k, _)| k.starts_with("internal_"))
                .filter_map(|(_, v)| v.as_str()?.rsplit(':').next()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    out.sort_unstable();
    out.dedup();
    out
}

fn address(s: &ServiceDef) -> Option<SocketAddr> {
    let host = if s.host == "localhost" {
        "127.0.0.1"
    } else {
        s.host.as_str()
    };
    Some(SocketAddr::new(host.parse::<IpAddr>().ok()?, s.port))
}

/// Where a target's web services are, and its host name.
pub fn endpoint_of(target: &TargetDef) -> Result<Endpoint, LabError> {
    let service = |name: &str| target.service(name).and_then(address);
    let http = service("http");
    let https = service("https");
    let named = target
        .service("http")
        .or_else(|| target.service("https"))
        .ok_or_else(|| invalid(format!("{}: no http or https service", target.ref_id)))?;
    Ok(Endpoint {
        http,
        https,
        host: target.host_for(named),
    })
}

/// A running reference.
pub struct Reference {
    pub target: TargetDef,
    pub endpoint: Endpoint,
    pub record: MeasuredReference,
}

/// Loads a reference and checks that what runs is what its target declares.
pub fn reference(
    lab: &Path,
    id: &str,
    variant: &str,
    captured_at: &str,
) -> Result<Reference, LabError> {
    let target = target_of(lab, id, variant)?;
    let docker = DockerCli::local()?;
    let running = crate::reference::look_up(&docker, &target)?.ok_or_else(|| {
        invalid(format!(
            "reference {id}/{variant} is not running (lab/up.sh {id})"
        ))
    })?;
    crate::reference::confirm(&target, &running)?;
    let text = |key: &str| {
        target
            .product
            .as_ref()
            .and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let image = match crate::reference::declared_image(&target) {
        Some(d) if d.contains('@') => d.to_owned(),
        _ => format!("{}@{}", running.name, running.id),
    };
    let record = MeasuredReference {
        id: target.ref_id.clone(),
        variant: Some(target.variant.clone()),
        version: text("version"),
        image: Some(image),
        captured: Some(captured_at.to_owned()),
    };
    Ok(Reference {
        endpoint: endpoint_of(&target)?,
        record,
        target,
    })
}

/// The TLS persona file and what a measurement records of it.
pub struct TlsPersonaFile {
    pub persona: rsh_tls::TlsPersona,
    pub record: MeasuredTlsPersona,
}

/// Loads a TLS persona; it must be the one the bundle's TLS surfaces name.
pub fn tls_persona(bundle: &Bundle, path: &Path) -> Result<TlsPersonaFile, LabError> {
    let bytes = std::fs::read(path).map_err(|e| LabError::io(path, e))?;
    let persona: rsh_tls::TlsPersona = serde_yaml_ng::from_slice(&bytes)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
    persona
        .validate()
        .map_err(|e| invalid(format!("{}: {:?}", path.display(), e.problems)))?;
    let named: std::collections::BTreeSet<&str> = bundle
        .surfaces()
        .iter()
        .filter(|s| s.tls)
        .filter_map(|s| s.tls_persona.as_deref())
        .collect();
    let mut names = named.iter();
    let (Some(&name), None) = (names.next(), names.next()) else {
        return Err(invalid(format!(
            "{}: the bundle's TLS surfaces do not name one TLS persona ({named:?})",
            path.display()
        )));
    };
    if persona.name != name && persona.name != name.replace('/', "-") {
        return Err(invalid(format!(
            "{}: the persona is `{}`, and the bundle names `{name}`",
            path.display(),
            persona.name
        )));
    }
    Ok(TlsPersonaFile {
        record: MeasuredTlsPersona {
            name: name.to_owned(),
            sha256: crate::util::sha256_hex(&bytes),
        },
        persona,
    })
}

/// The certificate chain the reference presents.
pub async fn chain_of(e: &Endpoint) -> Result<Vec<Vec<u8>>, LabError> {
    let addr = e
        .https
        .ok_or_else(|| invalid("the reference has no TLS service"))?;
    let tls = Tls::new(&e.host, &["http/1.1"], addr)?;
    let conn = Conn::open(addr, Some(&tls))
        .await
        .ok_or_else(|| invalid("no TLS connection to the reference"))?;
    Ok(conn.chain)
}

/// The DNS names of a chain's leaf.
fn names_of(chain: &[Vec<u8>]) -> Vec<String> {
    chain
        .first()
        .and_then(|der| rsh_fingerprint::x509::parse_certificate(der).ok())
        .map(|p| {
            p.values
                .subject_alt_names
                .iter()
                .filter_map(|n| n.strip_prefix("dns:").map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Serves the bundle with `persona` on loopback ports, with TLS under a certificate shaped like
/// `chain` when a TLS persona is given: what `rsh-lab serve-bundle` does, with the chain read
/// from the running reference rather than from the captures.
pub async fn serve(
    bundle_dir: &Path,
    persona: Value,
    tls: Option<(&rsh_tls::TlsPersona, &[Vec<u8>])>,
    env: Arc<dyn Env>,
) -> Result<Replica, LabError> {
    let bundle = Bundle::load_dir(bundle_dir, &LoadOptions::default())
        .map_err(|e| invalid(e.to_string()))?;
    let policy = replica::policy_of(&bundle).map_err(invalid)?;
    let runtime =
        lab_runtime(Arc::new(bundle), persona, env.clone()).map_err(|e| invalid(e.to_string()))?;
    let tls = tls
        .map(|(p, chain)| {
            let identity = certificate::identity_of(chain, names_of(chain), env.as_ref())?;
            Ok::<_, LabError>(ReplicaTls {
                persona: Arc::new(p.clone()),
                identity: Arc::new(identity),
            })
        })
        .transpose()?;
    replica::start(Arc::new(runtime), policy, "rsh-lab", env, tls)
        .await
        .map_err(|e| invalid(format!("replica: {e}")))
}

// ---- the persona of the second installation -----------------------------------------------

/// The facts of a target definition, with its host name under `host`.
fn facts_of(t: &TargetDef) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = t
        .facts
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(h) = &t.host {
        out.push(("host".into(), vec![h.clone()]));
    }
    out
}

/// The persona of installation `b`, in the shape of the persona `base` of installation `a`:
/// every value of `base` that is a fact of `a` is replaced by the same fact of `b`. Returns
/// also the paths that could not be matched, whose values stay as in `base`.
pub fn persona_for(base: &Value, a: &TargetDef, b: &TargetDef) -> (Value, Vec<String>) {
    let (fa, fb) = (facts_of(a), facts_of(b));
    let mut unmapped = Vec::new();
    let value = translate("", base, &fa, &fb, &mut unmapped);
    (value, unmapped)
}

/// The fact of `a` holding `text` at `path` (preferred) or anywhere.
fn source<'a>(path: &str, text: &str, a: &'a [(String, Vec<String>)]) -> Option<(&'a str, usize)> {
    let at = |(k, v): &'a (String, Vec<String>)| {
        v.iter().position(|x| x == text).map(|i| (k.as_str(), i))
    };
    a.iter()
        .filter(|(k, _)| k == path)
        .find_map(at)
        .or_else(|| a.iter().find_map(at))
}

fn translate(
    path: &str,
    v: &Value,
    a: &[(String, Vec<String>)],
    b: &[(String, Vec<String>)],
    unmapped: &mut Vec<String>,
) -> Value {
    let child = |k: &str| {
        if path.is_empty() {
            k.to_owned()
        } else {
            format!("{path}.{k}")
        }
    };
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), translate(&child(k), x, a, b, unmapped)))
                .collect(),
        ),
        // A list that is a fact of its own changes as a whole.
        Value::Array(items) => match b.iter().find(|(k, _)| k == path) {
            Some((_, values)) if a.iter().any(|(k, _)| k == path) => {
                Value::Array(values.iter().cloned().map(Value::String).collect())
            }
            _ => Value::Array(
                items
                    .iter()
                    .map(|x| translate(path, x, a, b, unmapped))
                    .collect(),
            ),
        },
        Value::String(s) => match source(path, s, a) {
            Some((key, i)) => b
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, values)| values.get(i).or_else(|| values.first()))
                .map_or_else(
                    || {
                        unmapped.push(path.to_owned());
                        v.clone()
                    },
                    |x| Value::String(x.clone()),
                ),
            None => {
                unmapped.push(path.to_owned());
                v.clone()
            }
        },
        other => other.clone(),
    }
}

// ---- the gateway --------------------------------------------------------------------------

/// Longest a `lab/candidate.sh` call may take.
const GATEWAY_LIMIT: Duration = Duration::from_secs(300);

/// A decoy put behind the lab's gateway with `lab/candidate.sh`, taken down when dropped.
pub struct Gateway {
    script: PathBuf,
    pub name: String,
    /// The target definition of the candidate: its services lead to the gateway.
    pub target: TargetDef,
    up: bool,
}

async fn script(path: &Path, args: &[String]) -> Result<(), LabError> {
    let run = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(GATEWAY_LIMIT, run)
        .await
        .map_err(|_| invalid(format!("{}: not done in time", path.display())))?
        .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    let last: Vec<&str> = text.lines().rev().take(4).collect();
    Err(invalid(format!(
        "{} {}: {}: {}",
        path.display(),
        args.first().map_or("", String::as_str),
        out.status,
        last.into_iter().rev().collect::<Vec<_>>().join(" | ")
    )))
}

impl Gateway {
    /// Puts the decoy's ports behind the gateway. `ports` holds (service, port of the product,
    /// port of the decoy on 127.0.0.1); `like` is `<reference>/<variant>`.
    pub async fn up(
        lab: &Path,
        name: &str,
        like: &str,
        ports: &[(&str, u16, u16)],
    ) -> Result<Self, LabError> {
        let path = lab.join("candidate.sh");
        let mut args = vec!["up".to_owned(), name.to_owned()];
        args.extend(
            ports
                .iter()
                .map(|(service, port, host)| format!("{service}={port}:{host}")),
        );
        args.extend(["--like".to_owned(), like.to_owned()]);
        let result = script(&path, &args).await;
        let target = result.and_then(|()| {
            load_target(
                &lab.join("out")
                    .join("candidates")
                    .join(name)
                    .join("target.yaml"),
            )
        });
        match target {
            Ok(target) => Ok(Self {
                script: path,
                name: name.to_owned(),
                target,
                up: true,
            }),
            Err(e) => {
                // A gateway half made is removed.
                let _ = script(&path, &["down".to_owned(), name.to_owned()]).await;
                Err(e)
            }
        }
    }

    /// Takes the gateway down.
    pub async fn down(mut self) -> Result<(), LabError> {
        self.up = false;
        script(&self.script, &["down".to_owned(), self.name.clone()]).await
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        // Reached only when a measurement is abandoned: the gateway must not stay.
        if self.up {
            let _ = std::process::Command::new(&self.script)
                .args(["down", &self.name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, city: &str, names: [&str; 2], address: &str) -> TargetDef {
        serde_yaml_ng::from_str(&format!(
            "ref: illustrative\nvariant: A\nhost: {host}\n\
             services:\n  http: {{ host: \"127.0.0.1\", port: 1 }}\n\
             facts:\n  city: [{city}]\n  server_names: [{}, {}]\n  addresses.server: [{address}]\n\
             product:\n  deployment:\n    internal_http: web:80\n    internal_https: web:443\n",
            names[0], names[1]
        ))
        .expect("target")
    }

    #[test]
    fn the_second_persona_takes_the_second_installations_facts() {
        let a = target("www.a.test", "London", ["www.a.test", "a.test"], "10.0.0.1");
        let b = target("www.b.test", "Lyon", ["www.b.test", "b.test"], "10.0.0.2");
        let base = serde_json::json!({
            "canonical_host": "www.a.test",
            "city": "London",
            "server_names": ["www.a.test", "a.test"],
            "addresses": {"server": "10.0.0.1"},
            "motto": "not a fact of the target",
        });
        let (b_persona, unmapped) = persona_for(&base, &a, &b);
        assert_eq!(
            b_persona,
            serde_json::json!({
                "canonical_host": "www.b.test",
                "city": "Lyon",
                "server_names": ["www.b.test", "b.test"],
                "addresses": {"server": "10.0.0.2"},
                "motto": "not a fact of the target",
            })
        );
        assert_eq!(unmapped, ["motto"]);
        assert_eq!(product_ports(&a), [80, 443]);
    }

    #[test]
    fn reference_names_are_plain() {
        for (id, v) in [("..", "a"), ("x/y", "a"), ("nginx", "../a"), ("", "a")] {
            assert!(target_of(Path::new("lab"), id, v).is_err(), "{id} {v}");
        }
    }
}
