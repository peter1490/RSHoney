//! The learning loop (docs/03 §9): requests a decoy could not answer, exported by the
//! platform, turned into probes and replayed on the reference.
//!
//! **An attacker wrote these requests.** They are only ever sent to a reference started for
//! the run with no network at all ([`crate::isolation`]). Anything that cannot be verified
//! is refused, and nothing is sent.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::LabError;
use crate::util::sha256_hex;

/// Largest export document read.
pub const MAX_DOCUMENT_BYTES: u64 = 8 << 20;
/// Most records read from one document.
pub const MAX_RECORDS: usize = 10_000;
/// Largest request replayed.
pub const MAX_REQUEST_BYTES: u64 = 64 << 10;
/// Probes generated unless asked otherwise.
pub const DEFAULT_MAX_PROBES: usize = 500;
/// Most probes generated at all.
pub const MAX_PROBES: usize = 5_000;
/// Most request bytes in one probe set.
pub const MAX_TOTAL_BYTES: usize = 8 << 20;
/// Most miss identifiers kept per probe.
const MAX_IDS: usize = 16;

/// The fields of a platform miss this loop uses; others are ignored.
#[derive(Clone, Debug, Deserialize)]
pub struct MissRecord {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub count: u64,
    pub request: MissRecordRequest,
}

/// The request of a miss.
#[derive(Clone, Debug, Deserialize)]
pub struct MissRecordRequest {
    pub protocol: String,
    /// The raw bytes, in the object store under this SHA-256.
    #[serde(default)]
    pub request_sha256: Option<String>,
}

/// The records of an export, read one at a time.
#[derive(Default)]
struct Records {
    records: Vec<MissRecord>,
    /// Elements that are not miss records.
    bad: usize,
    /// The export holds more than [`MAX_RECORDS`] elements: reading stopped there.
    too_many: bool,
}

impl Records {
    /// Takes one element; false once there are too many, and nothing more is read.
    fn push(&mut self, value: Value) -> bool {
        if self.records.len() + self.bad >= MAX_RECORDS {
            self.too_many = true;
        } else {
            match serde_json::from_value(value) {
                Ok(r) => self.records.push(r),
                Err(_) => self.bad += 1,
            }
        }
        !self.too_many
    }
}

/// An array of elements, each taken as it is read.
struct Items<'a>(&'a mut Records);

impl<'de> Visitor<'de> for Items<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(value) = seq.next_element::<Value>()? {
            if !self.0.push(value) {
                return Err(serde::de::Error::custom("too many records"));
            }
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Items<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

/// A whole export: an array, or an object that is a page (`items`) or one miss. False when it
/// is an object that is neither.
struct Export<'a>(&'a mut Records);

impl<'de> Visitor<'de> for Export<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an array or an object")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<bool, A::Error> {
        Items(self.0).visit_seq(seq).map(|()| true)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut items = false;
        // The fields of a single miss; anything else is read past, not kept.
        let mut single = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "items" => {
                    map.next_value_seed(Items(&mut *self.0))?;
                    items = true;
                }
                "id" | "profile" | "count" | "request" => {
                    let value = map.next_value::<Value>()?;
                    single.insert(key, value);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if items {
            return Ok(true);
        }
        if !single.contains_key("request") {
            return Ok(false);
        }
        self.0.push(Value::Object(single));
        Ok(true)
    }
}

/// Reads an export: a page of the miss list (`{"items": […]}`), an array, or one miss per
/// line. Records that are not misses are counted, not fatal. The document is read element by
/// element: no more than [`MAX_RECORDS`] are ever held.
pub fn parse_misses(document: &[u8]) -> Result<(Vec<MissRecord>, usize), LabError> {
    if document.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(LabError::Invalid(format!(
            "misses: the document is larger than {MAX_DOCUMENT_BYTES} bytes"
        )));
    }
    let too_many = || LabError::Invalid(format!("misses: more than {MAX_RECORDS} records"));
    let mut out = Records::default();
    let mut d = serde_json::Deserializer::from_slice(document);
    let whole = d
        .deserialize_any(Export(&mut out))
        .and_then(|known| d.end().map(|()| known));
    if out.too_many {
        return Err(too_many());
    }
    match whole {
        Ok(true) => {}
        Ok(false) => {
            return Err(LabError::Invalid(
                "misses: an object without `items`".into(),
            ));
        }
        // Not one document: JSON lines.
        Err(_) => {
            out = Records::default();
            for line in document.split(|b| *b == b'\n') {
                if line.trim_ascii().is_empty() {
                    continue;
                }
                let value = serde_json::from_slice(line)
                    .map_err(|e| LabError::Invalid(format!("misses: not JSON: {e}")))?;
                if !out.push(value) {
                    return Err(too_many());
                }
            }
        }
    }
    Ok((out.records, out.bad))
}

/// One distinct request to replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissProbe {
    pub sha256: String,
    /// `http` or `https`: the target service it is sent to.
    pub service: String,
    pub bytes: Vec<u8>,
    /// Sightings over every record with these bytes.
    pub count: u64,
    /// Some of the misses it stands for.
    pub misses: Vec<String>,
}

/// What an import made of the records.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportReport {
    pub records: usize,
    /// Distinct requests that became probes.
    pub probes: usize,
    /// Records naming bytes another record already named.
    pub duplicates: usize,
    /// Reason → records left out for it.
    pub skipped: BTreeMap<String, usize>,
    /// Profile versions the replayed misses came from.
    pub profiles: BTreeSet<String>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn object(objects: &Path, sha: &str) -> Result<Vec<u8>, &'static str> {
    let file = std::fs::File::open(objects.join(sha)).map_err(|_| "raw request not found")?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("raw request not found");
    }
    let mut bytes = Vec::new();
    file.take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "raw request not readable")?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("raw request too large");
    }
    if sha256_hex(&bytes) != sha {
        return Err("raw request does not match its SHA-256");
    }
    Ok(bytes)
}

/// Deduplicates the records by the bytes of the request and reads those bytes from
/// `objects/<sha256>`. The most frequent requests come first; at most `max_probes`.
pub fn select(
    records: &[MissRecord],
    objects: &Path,
    max_probes: usize,
) -> (Vec<MissProbe>, ImportReport) {
    let mut report = ImportReport {
        records: records.len(),
        ..ImportReport::default()
    };
    let skip = |report: &mut ImportReport, why: &str| {
        *report.skipped.entry(why.to_owned()).or_insert(0) += 1;
    };
    // Bytes named → (service, count, ids, profiles).
    type Seen = (String, u64, Vec<String>, Vec<String>, usize);
    let mut seen: BTreeMap<&str, Seen> = BTreeMap::new();
    for r in records {
        let protocol = r.request.protocol.to_ascii_lowercase();
        if protocol != "http" && protocol != "https" {
            // Another protocol's request means nothing without the session before it.
            skip(&mut report, "not an HTTP request");
            continue;
        }
        let Some(sha) = r.request.request_sha256.as_deref() else {
            skip(&mut report, "raw request not kept");
            continue;
        };
        if !is_sha256(sha) {
            skip(&mut report, "request_sha256 is not a SHA-256");
            continue;
        }
        let e = seen
            .entry(sha)
            .or_insert_with(|| (protocol, 0, Vec::new(), Vec::new(), 0));
        e.1 = e.1.saturating_add(r.count.max(1));
        e.4 += 1;
        if let Some(id) = &r.id
            && e.2.len() < MAX_IDS
        {
            e.2.push(id.chars().take(64).collect());
        }
        if let Some(p) = &r.profile
            && e.3.len() < MAX_IDS
        {
            e.3.push(p.chars().take(128).collect());
        }
    }
    let mut order: Vec<(&str, Seen)> = seen.into_iter().collect();
    order.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(a.0.cmp(b.0)));
    let max = max_probes.min(MAX_PROBES);
    let mut probes = Vec::new();
    let mut total = 0usize;
    for (sha, (service, count, misses, profiles, records)) in order {
        let why = if probes.len() >= max {
            "over the probe limit"
        } else {
            match object(objects, sha) {
                Ok(bytes) if total + bytes.len() > MAX_TOTAL_BYTES => "over the size limit",
                Ok(bytes) if bytes.is_empty() => "empty request",
                Ok(bytes) => {
                    total += bytes.len();
                    report.duplicates += records - 1;
                    report.profiles.extend(profiles);
                    probes.push(MissProbe {
                        sha256: sha.to_owned(),
                        service,
                        bytes,
                        count,
                        misses,
                    });
                    continue;
                }
                Err(why) => why,
            }
        };
        *report.skipped.entry(why.to_owned()).or_insert(0) += records;
    }
    report.probes = probes.len();
    (probes, report)
}

/// Writes the probes as a corpus set named `set` under `dir`, returning the set directory.
/// The bytes are sent as they are (`send_b64`): nothing in them is read as a placeholder.
pub fn write_probe_set(dir: &Path, set: &str, probes: &[MissProbe]) -> Result<PathBuf, LabError> {
    let valid = !set.is_empty()
        && set
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(LabError::Invalid(format!("misses: set name {set:?}")));
    }
    let out = dir.join(set);
    std::fs::create_dir_all(&out).map_err(|e| LabError::io(&out, e))?;
    let mut yaml = format!(
        "# Generated by rsh-lab import-misses. The requests were written by attackers: send\n\
         # them only with `rsh-lab import-misses`, which starts a reference without network.\n\
         set: {set}\nversion: 1\nprobes:\n"
    );
    for p in probes {
        let transport = if p.service == "https" { "tls" } else { "tcp" };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&p.bytes);
        let id = p.sha256.get(..16).unwrap_or(&p.sha256);
        yaml.push_str(&format!(
            "  - id: miss-{id}\n    transport: {transport}\n    service: {}\n    \
             tags: [\"class:miss\", \"{UNTRUSTED_TAG}\"]\n    steps:\n      - send_b64: {b64}\n      \
             - recv: {{ until: idle, idle_ms: 2000, timeout_ms: 15000, max_bytes: 1048576 }}\n",
            p.service
        ));
    }
    let path = out.join("probes.yaml");
    std::fs::write(&path, yaml).map_err(|e| LabError::io(&path, e))?;
    Ok(out)
}

/// Tag of probes holding attacker requests: the rig sends them only through a
/// [`crate::isolation::Route`].
pub const UNTRUSTED_TAG: &str = "untrusted";
