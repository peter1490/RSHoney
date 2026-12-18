//! Target definitions (`lab/refs/<ref>/target.yaml`): services, variant label, persona facts.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::error::LabError;

/// Largest target definition accepted.
pub const MAX_TARGET_BYTES: u64 = 1024 * 1024;

/// A reachable service of a target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDef {
    /// Host name or IP address to connect to.
    pub host: String,
    pub port: u16,
    /// TLS server name to send (default: `vhost`/`host` when it is a DNS name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Value of `{{target.host}}` for this service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhost: Option<String>,
}

/// A reference instance or a candidate decoy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TargetDef {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub variant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Free-form product description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<serde_json::Value>,
    /// Value of `{{target.host}}` for every service without `vhost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub services: BTreeMap<String, ServiceDef>,
    /// Persona facts, flattened to dotted keys; every value of a list is a fact value.
    #[serde(default)]
    pub facts: BTreeMap<String, Vec<String>>,
    /// Top-level keys that were not understood.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
}

/// How the lab restarts a reference (`product.deployment.restart` in the target definition):
/// used before each run of a probe that needs a fresh server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartSpec {
    /// Command and arguments, run without a shell.
    pub argv: Vec<String>,
    /// Longest wait for the command (`restart_timeout_ms`, default 120 000).
    pub timeout_ms: u64,
    /// Longest wait for the service to accept connections afterwards (`restart_ready_ms`,
    /// default 60 000).
    pub ready_ms: u64,
    /// Pause after the first accepted connection (`restart_settle_ms`, default 500).
    pub settle_ms: u64,
}

impl TargetDef {
    /// The restart command of the reference, from `product.deployment.restart` (a list of
    /// strings), if any.
    pub fn restart(&self) -> Option<RestartSpec> {
        let dep = self.product.as_ref()?.get("deployment")?;
        let argv: Vec<String> = dep
            .get("restart")?
            .as_array()?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        if argv.is_empty() {
            return None;
        }
        let ms = |k: &str, d: u64| dep.get(k).and_then(serde_json::Value::as_u64).unwrap_or(d);
        Some(RestartSpec {
            argv,
            timeout_ms: ms("restart_timeout_ms", 120_000).clamp(1, 600_000),
            ready_ms: ms("restart_ready_ms", 60_000).clamp(1, 600_000),
            settle_ms: ms("restart_settle_ms", 500).min(60_000),
        })
    }

    /// The service called `name`.
    pub fn service(&self, name: &str) -> Option<&ServiceDef> {
        self.services.get(name)
    }

    /// Value of `{{target.host}}` for a service.
    pub fn host_for(&self, svc: &ServiceDef) -> String {
        svc.vhost
            .clone()
            .or_else(|| self.host.clone())
            .unwrap_or_else(|| svc.host.clone())
    }

    /// TLS server name for a service; `None` when the name would be an IP address.
    pub fn sni_for(&self, svc: &ServiceDef) -> Option<String> {
        if let Some(s) = &svc.sni {
            return Some(s.clone());
        }
        let h = self.host_for(svc);
        if h.parse::<IpAddr>().is_ok() {
            None
        } else {
            Some(h)
        }
    }

    /// Every fact value with its key, in key order.
    pub fn fact_values(&self) -> Vec<(&str, &str)> {
        self.facts
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
            .collect()
    }

    /// Parses a target definition. `default_ref` is used when the file has no `ref`.
    pub fn from_yaml(text: &str, default_ref: &str) -> Result<Self, LabError> {
        let root: Value = serde_yaml_ng::from_str(text)?;
        let map = root
            .as_mapping()
            .ok_or_else(|| LabError::Target("top level must be a mapping".into()))?;
        let mut def = TargetDef {
            ref_id: default_ref.to_owned(),
            variant: "A".into(),
            description: None,
            product: None,
            host: None,
            services: BTreeMap::new(),
            facts: BTreeMap::new(),
            unknown_keys: Vec::new(),
        };
        for (k, v) in map {
            let key = k.as_str().unwrap_or("");
            match key {
                "ref" | "reference" | "name" | "id" => {
                    def.ref_id = scalar(v).ok_or_else(|| bad(key))?;
                }
                "variant" => def.variant = scalar(v).ok_or_else(|| bad(key))?,
                "description" => def.description = scalar(v),
                "product" => {
                    def.product = Some(
                        serde_json::to_value(v)
                            .map_err(|e| LabError::Target(format!("product: {e}")))?,
                    );
                }
                "host" => def.host = Some(scalar(v).ok_or_else(|| bad(key))?),
                "services" => {
                    let sm = v
                        .as_mapping()
                        .ok_or_else(|| LabError::Target("services must be a mapping".into()))?;
                    for (sk, sv) in sm {
                        let name = sk.as_str().ok_or_else(|| {
                            LabError::Target("service names must be strings".into())
                        })?;
                        def.services
                            .insert(name.to_owned(), parse_service(name, sv)?);
                    }
                }
                "facts" | "persona" | "persona_facts" => flatten_facts("", v, &mut def.facts)?,
                other => def.unknown_keys.push(other.to_owned()),
            }
        }
        if def.services.is_empty() {
            return Err(LabError::Target("no services".into()));
        }
        Ok(def)
    }
}

fn bad(key: &str) -> LabError {
    LabError::Target(format!("`{key}` must be a scalar"))
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_service(name: &str, v: &Value) -> Result<ServiceDef, LabError> {
    match v {
        Value::String(s) => {
            let (host, port) = split_host_port(s)
                .ok_or_else(|| LabError::Target(format!("service {name}: expected host:port")))?;
            Ok(ServiceDef {
                host,
                port,
                sni: None,
                vhost: None,
            })
        }
        Value::Mapping(m) => {
            let mut host = None;
            let mut port = None;
            let mut sni = None;
            let mut vhost = None;
            for (k, val) in m {
                match k.as_str().unwrap_or("") {
                    "host" | "addr" | "address" => host = scalar(val),
                    "port" => {
                        port = val
                            .as_u64()
                            .and_then(|p| u16::try_from(p).ok())
                            .or_else(|| val.as_str().and_then(|s| s.parse::<u16>().ok()));
                    }
                    "sni" => sni = scalar(val),
                    "vhost" => vhost = scalar(val),
                    // Free-form notes (transport, description…) are accepted and ignored.
                    _ => {}
                }
            }
            let (host, port) = match (host, port) {
                (Some(h), Some(p)) => (h, p),
                (Some(h), None) => split_host_port(&h)
                    .ok_or_else(|| LabError::Target(format!("service {name}: missing port")))?,
                _ => return Err(LabError::Target(format!("service {name}: missing host"))),
            };
            Ok(ServiceDef {
                host,
                port,
                sni,
                vhost,
            })
        }
        _ => Err(LabError::Target(format!(
            "service {name}: expected \"host:port\" or a mapping"
        ))),
    }
}

/// Splits `host:port` or `[v6]:port`.
pub fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_owned(), p.parse().ok()?));
    }
    let (h, p) = s.rsplit_once(':')?;
    if h.is_empty() || h.contains(':') {
        return None;
    }
    Some((h.to_owned(), p.parse().ok()?))
}

fn flatten_facts(
    prefix: &str,
    v: &Value,
    out: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), LabError> {
    match v {
        Value::Mapping(m) => {
            for (k, val) in m {
                let key = scalar(k)
                    .ok_or_else(|| LabError::Target("fact keys must be scalars".into()))?;
                let full = if prefix.is_empty() {
                    key
                } else {
                    format!("{prefix}.{key}")
                };
                flatten_facts(&full, val, out)?;
            }
        }
        Value::Sequence(seq) => {
            for item in seq {
                match item {
                    Value::Mapping(_) | Value::Sequence(_) => flatten_facts(prefix, item, out)?,
                    _ => {
                        if let Some(s) = scalar(item) {
                            out.entry(prefix.to_owned()).or_default().push(s);
                        }
                    }
                }
            }
        }
        Value::Null => {}
        Value::Tagged(t) => flatten_facts(prefix, &t.value, out)?,
        other => {
            if prefix.is_empty() {
                return Err(LabError::Target("facts must be a mapping".into()));
            }
            if let Some(s) = scalar(other) {
                out.entry(prefix.to_owned()).or_default().push(s);
            }
        }
    }
    Ok(())
}

/// Loads `target.yaml` (or a directory containing it).
pub fn load_target(path: &Path) -> Result<TargetDef, LabError> {
    let file = if path.is_dir() {
        path.join("target.yaml")
    } else {
        path.to_path_buf()
    };
    let meta = std::fs::metadata(&file).map_err(|e| LabError::io(&file, e))?;
    if meta.len() > MAX_TARGET_BYTES {
        return Err(LabError::Target(format!(
            "{}: file too large",
            file.display()
        )));
    }
    let text = std::fs::read_to_string(&file).map_err(|e| LabError::io(&file, e))?;
    let default_ref = file
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("target")
        .to_owned();
    TargetDef::from_yaml(&text, &default_ref)
        .map_err(|e| LabError::Target(format!("{}: {e}", file.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_service_forms_and_flattens_facts() {
        let t = TargetDef::from_yaml(
            r#"
ref: nginx-default
variant: B
host: www.example.test
product: { name: nginx, version: 1.27.3 }
services:
  http: 10.20.0.5:80
  v6: "[2001:db8::1]:8443"
  https: { host: 10.20.0.5, port: 443, sni: tls.example.test }
  alt: { host: "10.0.0.1:81", vhost: alt.example.test }
facts:
  hostname: web01
  addresses: [10.20.0.5, 10.20.0.6]
  tls: { cn: www.example.test, sans: [a.example.test] }
  port: 80
weird: 1
"#,
            "dir",
        )
        .unwrap();
        assert_eq!(t.ref_id, "nginx-default");
        assert_eq!(t.variant, "B");
        assert_eq!(t.services["http"].port, 80);
        assert_eq!(t.services["v6"].host, "2001:db8::1");
        assert_eq!(t.services["alt"].port, 81);
        assert_eq!(t.host_for(&t.services["http"]), "www.example.test");
        assert_eq!(t.host_for(&t.services["alt"]), "alt.example.test");
        assert_eq!(
            t.sni_for(&t.services["https"]).as_deref(),
            Some("tls.example.test")
        );
        assert_eq!(t.facts["addresses"], vec!["10.20.0.5", "10.20.0.6"]);
        assert_eq!(t.facts["tls.cn"], vec!["www.example.test"]);
        assert_eq!(t.facts["tls.sans"], vec!["a.example.test"]);
        assert_eq!(t.facts["port"], vec!["80"]);
        assert_eq!(t.unknown_keys, vec!["weird"]);
        assert_eq!(t.fact_values().len(), 6);
    }

    #[test]
    fn defaults_and_errors() {
        let t = TargetDef::from_yaml("services: { http: '127.0.0.1:8080' }", "myref").unwrap();
        assert_eq!(t.ref_id, "myref");
        assert_eq!(t.variant, "A");
        assert_eq!(t.sni_for(&t.services["http"]), None);
        assert!(TargetDef::from_yaml("services: {}", "x").is_err());
        assert!(TargetDef::from_yaml("services: { http: 'nope' }", "x").is_err());
        assert!(TargetDef::from_yaml("[1]", "x").is_err());
        assert_eq!(split_host_port("a:1"), Some(("a".into(), 1)));
        assert_eq!(split_host_port("a::1:1"), None);
    }
}
