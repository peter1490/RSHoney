//! MaxMind-format (`.mmdb`) databases: geography, ASN, and class flags, with hot reload.
//!
//! Fields are read through configurable paths (JSON-pointer syntax, `/country/iso_code`), so
//! any vendor's MaxMind-format database can be used. The defaults follow the published
//! GeoIP2/GeoLite2 City and ASN record layouts. Databases are not shipped with the crate.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use maxminddb::{PathElement, Reader};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::context::{Geo, NetworkOwner};
use crate::lists::ListClass;

/// A path into a database record, in JSON-pointer syntax: `/subdivisions/0/iso_code`.
/// Numeric segments index arrays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FieldPath {
    raw: String,
    segments: Vec<Segment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Key(String),
    Index(usize),
}

impl FieldPath {
    /// Parses a path. It must start with `/`; `~1` and `~0` escape `/` and `~`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let rest = raw
            .strip_prefix('/')
            .ok_or_else(|| format!("field path {raw:?} must start with '/'"))?;
        if raw.len() > 512 {
            return Err("field path longer than 512 bytes".into());
        }
        let segments = rest
            .split('/')
            .map(|s| {
                let s = s.replace("~1", "/").replace("~0", "~");
                match s.parse::<usize>() {
                    Ok(i) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                        Segment::Index(i)
                    }
                    _ => Segment::Key(s),
                }
            })
            .collect();
        Ok(Self {
            raw: raw.to_owned(),
            segments,
        })
    }

    /// The path as written.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    fn elements(&self) -> Vec<PathElement<'_>> {
        self.segments
            .iter()
            .map(|s| match s {
                Segment::Key(k) => PathElement::Key(k.as_str()),
                Segment::Index(i) => PathElement::Index(*i),
            })
            .collect()
    }
}

impl TryFrom<String> for FieldPath {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<FieldPath> for String {
    fn from(value: FieldPath) -> Self {
        value.raw
    }
}

fn fp(s: &str) -> Option<FieldPath> {
    FieldPath::parse(s).ok()
}

/// Where geography fields live in a record. `None` disables a field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoFields {
    pub country_iso: Option<FieldPath>,
    pub country_name: Option<FieldPath>,
    pub region_iso: Option<FieldPath>,
    pub region_name: Option<FieldPath>,
    pub city: Option<FieldPath>,
    pub latitude: Option<FieldPath>,
    pub longitude: Option<FieldPath>,
    pub accuracy_radius_km: Option<FieldPath>,
}

impl Default for GeoFields {
    /// The GeoIP2/GeoLite2 City (and Country) layout.
    fn default() -> Self {
        Self {
            country_iso: fp("/country/iso_code"),
            country_name: fp("/country/names/en"),
            region_iso: fp("/subdivisions/0/iso_code"),
            region_name: fp("/subdivisions/0/names/en"),
            city: fp("/city/names/en"),
            latitude: fp("/location/latitude"),
            longitude: fp("/location/longitude"),
            accuracy_radius_km: fp("/location/accuracy_radius"),
        }
    }
}

/// Where ASN fields live in a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AsnFields {
    pub number: Option<FieldPath>,
    pub organisation: Option<FieldPath>,
}

impl Default for AsnFields {
    /// The GeoLite2/GeoIP2 ASN layout.
    fn default() -> Self {
        Self {
            number: fp("/autonomous_system_number"),
            organisation: fp("/autonomous_system_organization"),
        }
    }
}

/// A rule deriving a class flag from a record field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassField {
    pub path: FieldPath,
    /// The value that sets the class. When absent, the field must be boolean `true`.
    #[serde(default)]
    pub equals: Option<Value>,
    pub class: ListClass,
}

/// Configuration of one database file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmdbConfig {
    /// Name used in provenance records.
    pub name: String,
    pub path: PathBuf,
    /// Files larger than this are refused.
    #[serde(default = "default_max_db_bytes")]
    pub max_bytes: u64,
    /// Run the library's full structural verification on every load (slow on large files).
    #[serde(default)]
    pub verify_on_load: bool,
    /// Read geography from this database.
    #[serde(default)]
    pub geo: Option<GeoFields>,
    /// Read the autonomous system from this database.
    #[serde(default)]
    pub asn: Option<AsnFields>,
    /// Derive class flags from fields (connection type, anonymiser flags…).
    #[serde(default)]
    pub classes: Vec<ClassField>,
}

fn default_max_db_bytes() -> u64 {
    1024 * 1024 * 1024
}

/// Errors from loading or reading a database.
#[derive(Debug, thiserror::Error)]
pub enum MmdbError {
    #[error("cannot read {path}: {reason}")]
    Io { path: PathBuf, reason: String },
    #[error("{path} is larger than the limit of {limit} bytes")]
    TooLarge { path: PathBuf, limit: u64 },
    #[error("invalid database {path}: {reason}")]
    Format { path: PathBuf, reason: String },
    #[error("lookup failed: {0}")]
    Lookup(String),
}

/// What is known about a loaded database file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseInfo {
    pub name: String,
    pub path: PathBuf,
    /// `database_type` from the file's metadata.
    pub database_type: String,
    /// When the database was built (from its metadata): the freshness of its facts.
    #[serde(with = "time::serde::rfc3339")]
    pub build_time: OffsetDateTime,
    pub ip_version: u16,
}

/// A database's answer for one address.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MmdbRecord {
    /// The database network containing the address.
    pub network: Option<IpNet>,
    pub geo: Option<Geo>,
    pub owner: Option<NetworkOwner>,
    /// Classes derived from fields, with the field path that set each.
    pub classes: Vec<(ListClass, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

impl FileStamp {
    fn of(path: &Path) -> Result<Self, MmdbError> {
        let md = std::fs::metadata(path).map_err(|e| MmdbError::Io {
            path: path.to_owned(),
            reason: e.to_string(),
        })?;
        Ok(Self {
            modified: md.modified().ok(),
            len: md.len(),
        })
    }
}

struct Loaded {
    reader: Reader<Vec<u8>>,
    stamp: FileStamp,
    info: DatabaseInfo,
}

/// A database file, reloaded when it changes on disk.
pub struct MmdbDatabase {
    config: MmdbConfig,
    state: RwLock<Arc<Loaded>>,
}

impl std::fmt::Debug for MmdbDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmdbDatabase")
            .field("name", &self.config.name)
            .field("path", &self.config.path)
            .finish_non_exhaustive()
    }
}

fn load(config: &MmdbConfig) -> Result<Loaded, MmdbError> {
    let path = &config.path;
    let stamp = FileStamp::of(path)?;
    if stamp.len > config.max_bytes {
        return Err(MmdbError::TooLarge {
            path: path.clone(),
            limit: config.max_bytes,
        });
    }
    let bytes = {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|e| MmdbError::Io {
            path: path.clone(),
            reason: e.to_string(),
        })?;
        let mut buf = Vec::new();
        file.take(config.max_bytes)
            .read_to_end(&mut buf)
            .map_err(|e| MmdbError::Io {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        buf
    };
    let format_err = |e: maxminddb::MaxMindDbError| MmdbError::Format {
        path: path.clone(),
        reason: e.to_string(),
    };
    let reader = Reader::from_source(bytes).map_err(format_err)?;
    if config.verify_on_load {
        reader.verify().map_err(format_err)?;
    }
    let md = reader.metadata();
    let info = DatabaseInfo {
        name: config.name.clone(),
        path: path.clone(),
        database_type: md.database_type.clone(),
        build_time: crate::timeutil::from_unix(i64::try_from(md.build_epoch).unwrap_or(i64::MAX)),
        ip_version: md.ip_version,
    };
    Ok(Loaded {
        reader,
        stamp,
        info,
    })
}

fn as_string(v: Value) -> Option<String> {
    match v {
        Value::String(s) => Some(crate::listfmt::shorten(&s, 256)),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn as_f64(v: Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

fn as_u32(v: Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

impl MmdbDatabase {
    /// Loads the database now. Fails when the file is missing, too large or malformed.
    pub fn open(config: MmdbConfig) -> Result<Self, MmdbError> {
        let loaded = load(&config)?;
        Ok(Self {
            config,
            state: RwLock::new(Arc::new(loaded)),
        })
    }

    /// The configuration.
    pub fn config(&self) -> &MmdbConfig {
        &self.config
    }

    /// Description of the currently loaded file.
    pub fn info(&self) -> DatabaseInfo {
        self.state.read().info.clone()
    }

    /// Reloads the file if its modification time or size changed. On failure the previous
    /// content stays in use. Blocking I/O: call from a blocking context in async code.
    pub fn reload_if_changed(&self) -> Result<bool, MmdbError> {
        let stamp = FileStamp::of(&self.config.path)?;
        if stamp == self.state.read().stamp {
            return Ok(false);
        }
        self.reload()?;
        Ok(true)
    }

    /// Reloads the file unconditionally. On failure the previous content stays in use.
    pub fn reload(&self) -> Result<(), MmdbError> {
        let loaded = load(&self.config)?;
        tracing::info!(
            database = %self.config.name,
            build_time = %loaded.info.build_time,
            "enrichment database reloaded"
        );
        *self.state.write() = Arc::new(loaded);
        Ok(())
    }

    /// Polls the file every `every` and reloads it when it changes. Requires a Tokio runtime.
    pub fn spawn_watcher(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let db = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every.max(Duration::from_millis(10)));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let db2 = Arc::clone(&db);
                match tokio::task::spawn_blocking(move || db2.reload_if_changed()).await {
                    Ok(Err(e)) => {
                        tracing::warn!(database = %db.config.name, error = %e, "reload failed; keeping previous content")
                    }
                    Err(e) => {
                        tracing::warn!(database = %db.config.name, error = %e, "reload task failed")
                    }
                    Ok(Ok(_)) => {}
                }
            }
        })
    }

    /// Calls `f` with every network of the database and its ASN (the configured
    /// `asn.number` field) until `f` returns false. Records without a readable ASN are counted
    /// in `invalid`. Returns whether `f` stopped the walk. Blocking, proportional to the file;
    /// fails when the database has no `asn` fields configured.
    pub fn for_each_asn_network(
        &self,
        mut f: impl FnMut(IpNet, u32) -> bool,
        invalid: &mut usize,
    ) -> Result<bool, MmdbError> {
        let Some(path) = self.config.asn.as_ref().and_then(|a| a.number.clone()) else {
            return Err(MmdbError::Lookup(format!(
                "database {:?} has no asn.number field configured",
                self.config.name
            )));
        };
        let loaded = Arc::clone(&self.state.read());
        let walk = loaded
            .reader
            .networks(maxminddb::WithinOptions::default())
            .map_err(|e| MmdbError::Lookup(e.to_string()))?;
        let elements = path.elements();
        for item in walk {
            let Ok(r) = item else {
                *invalid = invalid.saturating_add(1);
                continue;
            };
            let net = r
                .network()
                .ok()
                .and_then(|n| IpNet::new(n.ip(), n.prefix()).ok());
            let asn = r
                .decode_path::<Value>(&elements)
                .ok()
                .flatten()
                .and_then(as_u32);
            match (net, asn) {
                (Some(net), Some(asn)) => {
                    if !f(net, asn) {
                        return Ok(true);
                    }
                }
                _ => *invalid = invalid.saturating_add(1),
            }
        }
        Ok(false)
    }

    /// Looks up `ip`. IPv4-mapped IPv6 addresses are looked up as IPv4; an IPv6 address in an
    /// IPv4-only database yields `None`. Fields that are missing or of an unexpected type
    /// are left empty.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbRecord>, MmdbError> {
        let loaded = Arc::clone(&self.state.read());
        let ip = ip.to_canonical();
        if ip.is_ipv6() && loaded.info.ip_version == 4 {
            return Ok(None);
        }
        let result = loaded
            .reader
            .lookup(ip)
            .map_err(|e| MmdbError::Lookup(e.to_string()))?;
        if !result.has_data() {
            return Ok(None);
        }
        let get = |path: &Option<FieldPath>| -> Option<Value> {
            let path = path.as_ref()?;
            result.decode_path::<Value>(&path.elements()).ok().flatten()
        };
        let mut record = MmdbRecord {
            network: result
                .network()
                .ok()
                .and_then(|n| IpNet::new(n.ip(), n.prefix()).ok()),
            ..MmdbRecord::default()
        };
        if let Some(f) = &self.config.geo {
            let geo = Geo {
                country_iso: get(&f.country_iso).and_then(as_string),
                country_name: get(&f.country_name).and_then(as_string),
                region_iso: get(&f.region_iso).and_then(as_string),
                region_name: get(&f.region_name).and_then(as_string),
                city: get(&f.city).and_then(as_string),
                latitude: get(&f.latitude).and_then(as_f64),
                longitude: get(&f.longitude).and_then(as_f64),
                accuracy_radius_km: get(&f.accuracy_radius_km).and_then(as_u32),
            };
            if !geo.is_empty() {
                record.geo = Some(geo);
            }
        }
        if let Some(f) = &self.config.asn {
            let owner = NetworkOwner {
                asn: get(&f.number).and_then(as_u32),
                organisation: get(&f.organisation).and_then(as_string),
                prefix: record.network,
            };
            if owner.asn.is_some() || owner.organisation.is_some() {
                record.owner = Some(owner);
            }
        }
        for rule in &self.config.classes {
            let Some(v) = get(&Some(rule.path.clone())) else {
                continue;
            };
            let hit = match &rule.equals {
                None => v == Value::Bool(true),
                Some(expected) => &v == expected,
            };
            if hit && !record.classes.iter().any(|(c, _)| *c == rule.class) {
                record
                    .classes
                    .push((rule.class, rule.path.as_str().to_owned()));
            }
        }
        Ok(Some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_paths() {
        let p = FieldPath::parse("/subdivisions/0/names/en").expect("path");
        assert_eq!(
            p.segments,
            vec![
                Segment::Key("subdivisions".into()),
                Segment::Index(0),
                Segment::Key("names".into()),
                Segment::Key("en".into())
            ]
        );
        assert!(FieldPath::parse("country").is_err());
        let esc = FieldPath::parse("/a~1b/c~0d").expect("path");
        assert_eq!(esc.segments[0], Segment::Key("a/b".into()));
        assert_eq!(esc.segments[1], Segment::Key("c~d".into()));
        let json = serde_json::to_string(&p).expect("ser");
        assert_eq!(json, "\"/subdivisions/0/names/en\"");
        let back: FieldPath = serde_json::from_str(&json).expect("de");
        assert_eq!(back, p);
    }

    #[test]
    fn missing_file_is_an_error() {
        let err = MmdbDatabase::open(MmdbConfig {
            name: "geo".into(),
            path: "/nonexistent/rsh-enrich/geo.mmdb".into(),
            max_bytes: 10,
            verify_on_load: false,
            geo: Some(GeoFields::default()),
            asn: None,
            classes: vec![],
        })
        .expect_err("missing");
        assert!(matches!(err, MmdbError::Io { .. }));
    }
}
