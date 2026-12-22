//! Persona separation: facts the bundle reads, the reference's own values as an illustrative
//! fact sheet (testing only), and the check that no reference-specific literal survives in a
//! compiled response.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::compiler::generate::FactNeed;
use crate::recognise::Transform;
use crate::target::TargetDef;
use crate::util::find;

/// A fact the bundle reads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequiredFact {
    pub path: String,
    pub note: String,
}

/// Facts collected while compiling.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// Path → (value, note).
    pub map: BTreeMap<String, (serde_json::Value, String)>,
}

impl Facts {
    /// Adds a fact; the same path with another value is an error.
    pub fn add(&mut self, f: &FactNeed) -> Result<(), String> {
        match self.map.get(&f.path) {
            Some((v, _)) if *v != f.value => Err(format!(
                "persona fact {} would need two values ({v} and {})",
                f.path, f.value
            )),
            Some(_) => Ok(()),
            None => {
                self.map
                    .insert(f.path.clone(), (f.value.clone(), f.note.clone()));
                Ok(())
            }
        }
    }

    /// The required facts.
    pub fn required(&self) -> Vec<RequiredFact> {
        self.map
            .iter()
            .map(|(p, (_, n))| RequiredFact {
                path: p.clone(),
                note: n.clone(),
            })
            .collect()
    }

    /// Nested JSON fact sheet with the reference's values.
    pub fn to_json(&self) -> Result<serde_json::Value, String> {
        let mut root = serde_json::Map::new();
        for (path, (v, _)) in &self.map {
            insert(&mut root, path, v.clone())?;
        }
        Ok(serde_json::Value::Object(root))
    }
}

fn insert(
    root: &mut serde_json::Map<String, serde_json::Value>,
    path: &str,
    v: serde_json::Value,
) -> Result<(), String> {
    let segs: Vec<&str> = path.split('.').collect();
    let Some((last, parents)) = segs.split_last() else {
        return Err("empty fact path".into());
    };
    let mut cur = root;
    for s in parents {
        let e = cur
            .entry((*s).to_owned())
            .or_insert_with(|| serde_json::Value::Object(Default::default()));
        cur = match e {
            serde_json::Value::Object(m) => m,
            _ => return Err(format!("fact path {path} crosses the scalar fact {s}")),
        };
    }
    if cur.contains_key(*last) {
        return Err(format!("fact path {path} is both a value and a group"));
    }
    cur.insert((*last).to_owned(), v);
    Ok(())
}

/// Flattens a JSON fact sheet into the lab's dotted form (lists keep every value).
pub fn flatten(v: &serde_json::Value) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    flat_into("", v, &mut out);
    out
}

fn flat_into(prefix: &str, v: &serde_json::Value, out: &mut BTreeMap<String, Vec<String>>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flat_into(&p, val, out);
            }
        }
        serde_json::Value::Array(items) => {
            for i in items {
                match i {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        flat_into(prefix, i, out)
                    }
                    other => {
                        if let Some(s) = scalar(other) {
                            out.entry(prefix.to_owned()).or_default().push(s);
                        }
                    }
                }
            }
        }
        other => {
            if let Some(s) = scalar(other) {
                out.entry(prefix.to_owned()).or_default().push(s);
            }
        }
    }
}

fn scalar(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The illustrative fact sheet as YAML, marked as such.
pub fn illustrative_yaml(facts: &Facts, reference: &str) -> Result<String, String> {
    let json = facts.to_json()?;
    let body = serde_yaml_ng::to_string(&json).map_err(|e| e.to_string())?;
    Ok(format!(
        "# ILLUSTRATIVE — the persona values of reference {reference}, extracted from its target\n\
         # definition. For lab replays only: a deployed decoy must use its own persona.\n{body}"
    ))
}

/// A reference-specific value found in a compiled file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverHit {
    pub file: String,
    pub offset: usize,
    /// What the value is (`target host`, `fact hostname (Upper)`, …), never the value itself.
    pub what: String,
}

/// Needles: reference-specific values that must not appear literally in compiled responses.
pub fn needles(
    targets: &[&TargetDef],
    certs: &[Vec<u8>],
    min_len: usize,
) -> Vec<(Vec<u8>, String)> {
    let mut out: Vec<(Vec<u8>, String)> = Vec::new();
    let mut push = |v: &str, what: String| {
        if v.len() >= min_len && !out.iter().any(|(n, _)| n == v.as_bytes()) {
            out.push((v.as_bytes().to_vec(), what));
        }
    };
    for t in targets {
        if let Some(h) = &t.host
            && !is_loopback(h)
        {
            push(h, "target host".into());
        }
        for (name, s) in &t.services {
            if !is_loopback(&s.host) {
                push(&s.host, format!("host of service {name}"));
            }
            if let Some(v) = &s.vhost {
                push(v, format!("virtual host of service {name}"));
            }
            if let Some(v) = &s.sni {
                push(v, format!("SNI of service {name}"));
            }
        }
        for (k, vs) in &t.facts {
            // The length that counts is the value's, not that of its spelling: two letters in
            // hexadecimal are four digits, which any number may hold.
            for v in vs.iter().filter(|v| v.len() >= min_len) {
                for tr in [
                    Transform::Identity,
                    Transform::Lower,
                    Transform::Upper,
                    Transform::Hex,
                    Transform::Base64,
                    Transform::UrlEncoded,
                ] {
                    if tr.distinct_for(v) && !is_loopback(v) {
                        push(&tr.apply(v), format!("persona fact {k} ({tr:?})"));
                    }
                }
            }
        }
    }
    for (i, c) in certs.iter().enumerate() {
        if c.len() >= 32 {
            out.push((c.clone(), format!("certificate {i} (DER)")));
        }
    }
    out
}

fn is_loopback(s: &str) -> bool {
    s == "localhost"
        || s.parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        || s.split(':')
            .next()
            .and_then(|h| h.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
}

/// Scans compiled files for needles. `allow` lists accepted strings.
pub fn scan(
    files: &BTreeMap<String, Vec<u8>>,
    needles: &[(Vec<u8>, String)],
    allow: &[String],
) -> Vec<LeftoverHit> {
    let mut hits = Vec::new();
    for (name, data) in files {
        for (n, what) in needles {
            if allow.iter().any(|a| a.as_bytes() == n.as_slice()) {
                continue;
            }
            if let Some(off) = find(data, n) {
                hits.push(LeftoverHit {
                    file: name.clone(),
                    offset: off,
                    what: what.clone(),
                });
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_json_and_back() {
        let mut f = Facts::default();
        f.add(&FactNeed {
            path: "host.name".into(),
            value: "web-a01".into(),
            note: String::new(),
        })
        .unwrap();
        f.add(&FactNeed {
            path: "addrs".into(),
            value: serde_json::json!(["10.0.0.1", "10.0.0.2"]),
            note: String::new(),
        })
        .unwrap();
        assert!(
            f.add(&FactNeed {
                path: "host.name".into(),
                value: "other".into(),
                note: String::new()
            })
            .is_err()
        );
        let j = f.to_json().unwrap();
        assert_eq!(j["host"]["name"], "web-a01");
        let flat = flatten(&j);
        assert_eq!(flat["addrs"], vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(flat["host.name"], vec!["web-a01"]);
    }

    #[test]
    fn scan_finds_transformed_facts_but_not_allowed_ones() {
        let t = TargetDef::from_yaml(
            "ref: r\nservices:\n  http: \"127.0.0.1:80\"\nfacts:\n  hostname: web-a01\n",
            "r",
        )
        .unwrap();
        let n = needles(&[&t], &[], 4);
        let mut files = BTreeMap::new();
        files.insert("routes/a.yaml".to_owned(), b"x: WEB-A01\n".to_vec());
        files.insert("blobs/b".to_owned(), b"clean".to_vec());
        let hits = scan(&files, &n, &[]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file, "routes/a.yaml");
        assert!(hits[0].what.contains("Upper"));
        assert!(scan(&files, &n, &["WEB-A01".into()]).is_empty());
    }

    #[test]
    fn a_value_too_short_to_search_is_not_searched_in_another_spelling() {
        let t = TargetDef::from_yaml(
            "ref: r\nservices:\n  http: \"127.0.0.1:80\"\nfacts:\n  country: GB\n",
            "r",
        )
        .unwrap();
        // `4742` is `GB` in hexadecimal, and a number any file may hold.
        let mut files = BTreeMap::new();
        files.insert("profile.yaml".to_owned(), b"samples_us: [4742]\n".to_vec());
        assert!(scan(&files, &needles(&[&t], &[], 4), &[]).is_empty());
    }
}
