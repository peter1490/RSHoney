//! SIEM hunt queries (docs/05 W2, W3, W6): the indicators of a session, an artifact or a
//! directory match, written as query text for the organisation's own SIEM, over Elastic Common
//! Schema field names (the platform's own event schema): KQL, Lucene and a `kind,value` list
//! for a lookup or watch list. The API runs nothing against a SIEM.
//!
//! What it looks for: the sources and accounts the attacker used (ANDed with each other: "the
//! same sources and the same accounts"), and where it reached (destination addresses, domains,
//! URLs, file digests, ORed: "prior contact with those"), within a time window.
//!
//! Every value is attacker text. Control characters are removed, values are bounded in number
//! ([`MAX_HUNT_VALUES`] of a kind) and length ([`MAX_HUNT_VALUE_LENGTH`]), and each is a quoted
//! phrase with backslash and double quote escaped, so no value can change the structure of a
//! query; the value list neutralises a leading formula character, as the table exports do.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use rsh_core::{Dataset, SessionId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::SessionStore;
use crate::app::{ApiQuery, Ctx, Registrar};
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::macros::api_enum;
use crate::modules::artifacts::model::ArtifactCatalog;
use crate::modules::credentials::CredentialStore;
use crate::modules::credentials::directory::DirectoryIndex;

/// Most values of one kind put in a query.
pub const MAX_HUNT_VALUES: usize = 200;
/// Longest value put in a query, characters.
pub const MAX_HUNT_VALUE_LENGTH: usize = 512;
/// Most transactions of a session read for its indicators.
pub const MAX_HUNT_TRANSACTIONS: usize = 5_000;
/// Longest window, days.
pub const MAX_HUNT_DAYS: u64 = 366;
/// Default look-back before the subject was first seen, days.
pub const DEFAULT_LOOKBACK_DAYS: u64 = 30;
const DAY: Duration = Duration::from_secs(86_400);

/// Registers the route.
pub fn register(r: &mut Registrar) {
    r.add(
        Op::get(
            "/api/v1/hunt-queries",
            "buildHuntQuery",
            Access::Permission(Permission::Read),
        )
        .summary("SIEM hunt query for the indicators of a session, artifact or directory match")
        .describe(
            "Name exactly one subject: `session`, `artifact` (SHA-256) or `directory_match` \
             (row identifier of `listDirectoryMatches`). The answer is query text for the \
             organisation's SIEM over Elastic Common Schema fields, in KQL and Lucene, and the \
             bare values as `kind,value` lines: sources and accounts ANDed, destinations, \
             domains, URLs and digests ORed, within the window (default: 30 days before the \
             subject was first seen until now; at most 366 days). Values are attacker text: \
             quoted and escaped for each syntax, control characters removed, at most 200 of a \
             kind and 512 characters each (`omitted` counts what was left out). The API runs \
             nothing against a SIEM.",
        )
        .query::<HuntParams>()
        .ok::<HuntQuery>(200, "The hunt.")
        .error(ErrorCode::InvalidParameter),
        build,
    );
}

/// Query of `buildHuntQuery`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HuntParams {
    /// Session whose indicators to hunt for.
    #[serde(default)]
    pub session: Option<SessionId>,
    /// Artifact (SHA-256) whose indicators to hunt for.
    #[serde(default)]
    pub artifact: Option<Sha256Digest>,
    /// Directory match (row identifier of `listDirectoryMatches`).
    #[serde(default)]
    pub directory_match: Option<String>,
    /// Window start (inclusive, RFC 3339).
    #[serde(default)]
    pub from: Option<Timestamp>,
    /// Window end (exclusive, RFC 3339; default now).
    #[serde(default)]
    pub to: Option<Timestamp>,
}

api_enum! {
    /// What a hunt is built from.
    pub enum HuntSubjectKind {
        /// A session.
        Session => "session",
        /// An artifact.
        Artifact => "artifact",
        /// A directory match.
        DirectoryMatch => "directory_match",
    }
}

/// The subject of a hunt.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct HuntSubject {
    /// Kind.
    pub kind: HuntSubjectKind,
    /// Identifier.
    pub id: String,
}

/// The indicators a hunt looks for, as put in the queries (cleaned, bounded, deduplicated).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct HuntIndicators {
    /// Addresses that connected to the decoys (`source.ip`).
    pub sources: Vec<String>,
    /// Account names tried or used (`user.name`).
    pub accounts: Vec<String>,
    /// Addresses contacted (`destination.ip`).
    pub destination_addresses: Vec<String>,
    /// Domains contacted (`destination.domain`, `url.domain`, `dns.question.name`).
    pub destination_domains: Vec<String>,
    /// URLs fetched (`url.original`).
    pub urls: Vec<String>,
    /// File digests (`file.hash.*`, `process.hash.sha256`).
    pub hashes: Vec<String>,
}

/// A hunt, as query text.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct HuntQuery {
    /// What it is about.
    pub title: String,
    /// The subject.
    pub subject: HuntSubject,
    /// Window start (inclusive).
    pub from: Timestamp,
    /// Window end (exclusive).
    pub to: Timestamp,
    /// The indicators in the queries.
    pub indicators: HuntIndicators,
    /// Kibana Query Language.
    pub kql: String,
    /// Lucene query syntax.
    pub lucene: String,
    /// `kind,value` lines, one value per line (header first).
    pub values: String,
    /// Values in the queries.
    pub count: u64,
    /// Values left out (over the number or length bound).
    pub omitted: u64,
}

/// Values of one kind as gathered, before cleaning: distinct, bounded at four times the
/// query bound; values past it are only counted.
#[derive(Default)]
struct Bag {
    values: Vec<String>,
    seen: BTreeSet<String>,
    overflow: u64,
}

/// Indicators as gathered, before cleaning.
#[derive(Default)]
struct Raw {
    sources: Bag,
    accounts: Bag,
    destination_addresses: Bag,
    destination_domains: Bag,
    urls: Bag,
    hashes: Bag,
}

impl Raw {
    fn add(bag: &mut Bag, v: &str) {
        if v.trim().is_empty() || bag.seen.contains(v) {
            return;
        }
        if bag.values.len() >= MAX_HUNT_VALUES.saturating_mul(4) {
            bag.overflow = bag.overflow.saturating_add(1);
            return;
        }
        bag.seen.insert(v.to_owned());
        bag.values.push(v.to_owned());
    }
}

fn is_control(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

/// Cleaned values: control characters removed, trimmed, deduplicated, bounded.
fn clean(bag: &Bag) -> (Vec<String>, u64) {
    let mut kept: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut omitted = bag.overflow;
    for raw in &bag.values {
        let v: String = raw.chars().filter(|c| !is_control(*c)).collect();
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        if v.chars().count() > MAX_HUNT_VALUE_LENGTH {
            omitted = omitted.saturating_add(1);
            continue;
        }
        if seen.contains(v) {
            continue;
        }
        if seen.len() >= MAX_HUNT_VALUES {
            omitted = omitted.saturating_add(1);
            continue;
        }
        seen.insert(v.to_owned());
        kept.push(v.to_owned());
    }
    (kept, omitted)
}

/// A KQL or Lucene phrase: double quotes, backslash and quote escaped.
pub fn quote_phrase(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for c in value.chars().filter(|c| !is_control(*c)) {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Clause<'a> {
    fields: &'a [&'a str],
    values: &'a [String],
}

fn clause(c: &Clause<'_>, or: &str) -> String {
    let any = c
        .values
        .iter()
        .map(|v| quote_phrase(v))
        .collect::<Vec<_>>()
        .join(&format!(" {or} "));
    let parts: Vec<String> = c.fields.iter().map(|f| format!("{f}:({any})")).collect();
    match parts.as_slice() {
        [one] => one.clone(),
        _ => format!("({})", parts.join(&format!(" {or} "))),
    }
}

fn build_text(
    who: &[Clause<'_>],
    wher: &[Clause<'_>],
    and: &str,
    or: &str,
    time: String,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !who.is_empty() {
        parts.push(
            who.iter()
                .map(|c| clause(c, or))
                .collect::<Vec<_>>()
                .join(&format!(" {and} ")),
        );
    }
    if !wher.is_empty() {
        let any = wher
            .iter()
            .map(|c| clause(c, or))
            .collect::<Vec<_>>()
            .join(&format!(" {or} "));
        parts.push(if wher.len() > 1 {
            format!("({any})")
        } else {
            any
        });
    }
    parts.push(time);
    parts.join(&format!(" {and} "))
}

/// A CSV cell: a leading formula character neutralised, quoted when needed.
fn cell(v: &str) -> String {
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else {
        v.to_owned()
    };
    if v.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

const SOURCE_FIELDS: &[&str] = &["source.ip"];
const ACCOUNT_FIELDS: &[&str] = &["user.name"];
const DESTINATION_FIELDS: &[&str] = &["destination.ip"];
const DOMAIN_FIELDS: &[&str] = &["destination.domain", "url.domain", "dns.question.name"];
const URL_FIELDS: &[&str] = &["url.original"];
const HASH_FIELDS: &[&str] = &[
    "file.hash.sha256",
    "file.hash.sha1",
    "file.hash.md5",
    "process.hash.sha256",
];

/// The queries of `raw` over `[from, to)`.
fn queries(
    title: String,
    subject: HuntSubject,
    from: Timestamp,
    to: Timestamp,
    raw: &Raw,
) -> HuntQuery {
    let (sources, o1) = clean(&raw.sources);
    let (accounts, o2) = clean(&raw.accounts);
    let (destination_addresses, o3) = clean(&raw.destination_addresses);
    let (destination_domains, o4) = clean(&raw.destination_domains);
    let (urls, o5) = clean(&raw.urls);
    let (hashes, o6) = clean(&raw.hashes);
    let mut who = Vec::new();
    if !sources.is_empty() {
        who.push(Clause {
            fields: SOURCE_FIELDS,
            values: &sources,
        });
    }
    if !accounts.is_empty() {
        who.push(Clause {
            fields: ACCOUNT_FIELDS,
            values: &accounts,
        });
    }
    let mut wher = Vec::new();
    for (fields, values) in [
        (DESTINATION_FIELDS, &destination_addresses),
        (DOMAIN_FIELDS, &destination_domains),
        (URL_FIELDS, &urls),
        (HASH_FIELDS, &hashes),
    ] {
        if !values.is_empty() {
            wher.push(Clause { fields, values });
        }
    }
    let (f, t) = (from.to_string(), to.to_string());
    let kql = build_text(
        &who,
        &wher,
        "and",
        "or",
        format!(
            "@timestamp >= {} and @timestamp < {}",
            quote_phrase(&f),
            quote_phrase(&t)
        ),
    );
    let lucene = build_text(
        &who,
        &wher,
        "AND",
        "OR",
        format!("@timestamp:[{} TO {}}}", quote_phrase(&f), quote_phrase(&t)),
    );
    let mut rows = vec!["kind,value".to_owned()];
    for (kind, values) in [
        ("source_ip", &sources),
        ("user_name", &accounts),
        ("destination_ip", &destination_addresses),
        ("domain", &destination_domains),
        ("url", &urls),
        ("file_hash", &hashes),
    ] {
        rows.extend(values.iter().map(|v| format!("{kind},{}", cell(v))));
    }
    let count = [
        &sources,
        &accounts,
        &destination_addresses,
        &destination_domains,
        &urls,
        &hashes,
    ]
    .iter()
    .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
    .fold(0u64, u64::saturating_add);
    let omitted = [o1, o2, o3, o4, o5, o6]
        .into_iter()
        .fold(0u64, u64::saturating_add);
    HuntQuery {
        title,
        subject,
        from,
        to,
        indicators: HuntIndicators {
            sources,
            accounts,
            destination_addresses,
            destination_domains,
            urls,
            hashes,
        },
        kql,
        lucene,
        values: rows.join("\n"),
        count,
        omitted,
    }
}

fn hex64(s: &str) -> Option<String> {
    let t = s.trim();
    (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

/// The indicators of one event of a session.
fn event_indicators(ev: &rsh_core::Event, raw: &mut Raw) {
    if let Some(ip) = ev.source.as_ref().and_then(|s| s.ip) {
        Raw::add(&mut raw.sources, &ip.to_string());
    }
    if let Some(u) = ev.user.as_ref().and_then(|u| u.name.as_deref()) {
        Raw::add(&mut raw.accounts, u);
    }
    match ev.dataset() {
        Dataset::Outbound => {
            let d = ev.destination.as_ref();
            if let Some(ip) = d.and_then(|d| d.ip) {
                Raw::add(&mut raw.destination_addresses, &ip.to_string());
            }
            if let Some(dom) = d.and_then(|d| d.domain.as_deref()) {
                Raw::add(&mut raw.destination_domains, dom);
            }
            if let Some(q) = ev
                .dns
                .as_ref()
                .and_then(|d| d.question.as_ref())
                .and_then(|q| q.name.as_deref())
            {
                Raw::add(&mut raw.destination_domains, q);
            }
            let url = ev
                .rshoney
                .outbound
                .as_ref()
                .and_then(|o| o.url.as_deref())
                .or_else(|| ev.url.as_ref().and_then(|u| u.original.as_deref()));
            if let Some(u) = url {
                Raw::add(&mut raw.urls, u);
            }
        }
        Dataset::File => {
            let art = ev.rshoney.artifact.as_ref();
            let sha = art
                .and_then(|a| a.object.as_ref())
                .and_then(|o| o.sha256.as_deref())
                .and_then(hex64)
                .or_else(|| {
                    ev.file
                        .as_ref()
                        .and_then(|f| f.hash.as_ref())
                        .and_then(|h| h.sha256.as_deref())
                        .and_then(hex64)
                });
            if let Some(sha) = sha {
                Raw::add(&mut raw.hashes, &sha);
            }
            if let Some(u) = art.and_then(|a| a.source_url.as_deref()) {
                Raw::add(&mut raw.urls, u);
            }
        }
        _ => {}
    }
}

/// The window: `from` (default the look-back before `first_seen`) to `to` (default now).
fn window(
    p: &HuntParams,
    first_seen: Timestamp,
    now: Timestamp,
) -> Result<(Timestamp, Timestamp), ApiError> {
    let to = p.to.unwrap_or(now);
    let from = p.from.unwrap_or_else(|| {
        first_seen
            .min(to)
            .checked_sub(DAY.saturating_mul(u32::try_from(DEFAULT_LOOKBACK_DAYS).unwrap_or(30)))
            .unwrap_or(first_seen)
    });
    if from >= to {
        return Err(
            ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                Location::Query,
                "from",
                "must be before `to`",
            )),
        );
    }
    let max = DAY.saturating_mul(u32::try_from(MAX_HUNT_DAYS).unwrap_or(366));
    if from.checked_add(max).is_some_and(|limit| to > limit) {
        return Err(
            ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                Location::Query,
                "from",
                format!("the window is at most {MAX_HUNT_DAYS} days"),
            )),
        );
    }
    Ok((from, to))
}

async fn session_hunt(ctx: &Ctx, p: &HuntParams, id: SessionId) -> Result<HuntQuery, ApiError> {
    let (record, _) = ctx
        .port::<dyn SessionStore>()?
        .get(id, MAX_HUNT_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let mut raw = Raw::default();
    if let Some(ip) = record.summary.source_ip {
        Raw::add(&mut raw.sources, &ip.to_string());
    }
    for t in &record.transactions {
        event_indicators(&t.event, &mut raw);
    }
    let (from, to) = window(p, record.summary.started_at, ctx.now())?;
    Ok(queries(
        format!("Session {id}: the same sources and accounts, and what it reached"),
        HuntSubject {
            kind: HuntSubjectKind::Session,
            id: id.to_string(),
        },
        from,
        to,
        &raw,
    ))
}

async fn artifact_hunt(
    ctx: &Ctx,
    p: &HuntParams,
    sha: Sha256Digest,
) -> Result<HuntQuery, ApiError> {
    let stored = ctx
        .port::<dyn ArtifactCatalog>()?
        .get(&sha)
        .await?
        .ok_or_else(|| ApiError::not_found("artifact"))?
        .value;
    let a = &stored.artifact;
    let mut raw = Raw::default();
    Raw::add(&mut raw.hashes, &a.sha256.to_hex());
    for h in [&a.sha1, &a.md5] {
        if !h.is_empty() {
            Raw::add(&mut raw.hashes, h);
        }
    }
    for ip in &a.source_ips {
        Raw::add(&mut raw.sources, &ip.to_string());
    }
    if let Some(an) = &stored.analysis {
        for n in &an.next_stages {
            Raw::add(&mut raw.urls, &n.url);
        }
        for i in &an.indicators {
            match i.kind.as_str() {
                "url" => Raw::add(&mut raw.urls, &i.value),
                "domain" | "hostname" => Raw::add(&mut raw.destination_domains, &i.value),
                "ipv4" | "ipv6" | "ip" => Raw::add(&mut raw.destination_addresses, &i.value),
                "hash" | "sha256" | "sha1" | "md5" => Raw::add(&mut raw.hashes, &i.value),
                _ => {}
            }
        }
    }
    if let Some(sb) = &stored.sandbox {
        for c in &sb.network {
            match c.destination.parse::<IpAddr>() {
                Ok(ip) => Raw::add(&mut raw.destination_addresses, &ip.to_string()),
                Err(_) => Raw::add(&mut raw.destination_domains, &c.destination),
            }
            if let Some(u) = &c.url {
                Raw::add(&mut raw.urls, u);
            }
        }
    }
    let (from, to) = window(p, a.first_seen, ctx.now())?;
    Ok(queries(
        format!(
            "Artifact {}: the file, where it came from and what it reaches",
            a.sha256.to_hex()
        ),
        HuntSubject {
            kind: HuntSubjectKind::Artifact,
            id: a.sha256.to_hex(),
        },
        from,
        to,
        &raw,
    ))
}

async fn directory_hunt(ctx: &Ctx, p: &HuntParams, id: &str) -> Result<HuntQuery, ApiError> {
    if id.is_empty() || id.len() > 128 {
        return Err(
            ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                Location::Query,
                "directory_match",
                "1 to 128 characters",
            )),
        );
    }
    let store = ctx.port::<dyn CredentialStore>()?;
    let index = ctx.port::<dyn DirectoryIndex>()?;
    let row = crate::modules::credentials::directory_matches(store.as_ref(), index.as_ref())
        .await?
        .into_iter()
        .map(|(_, r)| r)
        .find(|r| r.id == id)
        .ok_or_else(|| ApiError::not_found("directory match"))?;
    let mut raw = Raw::default();
    Raw::add(&mut raw.accounts, &row.username);
    if let Some(d) = &row.domain {
        Raw::add(&mut raw.accounts, &format!("{d}\\{}", row.username));
        Raw::add(&mut raw.accounts, &format!("{}@{d}", row.username));
    }
    for ip in &row.source_ips {
        Raw::add(&mut raw.sources, &ip.to_string());
    }
    let (from, to) = window(p, row.first_seen, ctx.now())?;
    Ok(queries(
        format!(
            "Account name {}: the same name from the same sources",
            crate::error::clip(&row.username, 128)
        ),
        HuntSubject {
            kind: HuntSubjectKind::DirectoryMatch,
            id: row.id.clone(),
        },
        from,
        to,
        &raw,
    ))
}

async fn build(ctx: Ctx, ApiQuery(p): ApiQuery<HuntParams>) -> Result<Json<HuntQuery>, ApiError> {
    let named = usize::from(p.session.is_some())
        + usize::from(p.artifact.is_some())
        + usize::from(p.directory_match.is_some());
    if named != 1 {
        return Err(
            ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                Location::Query,
                "session",
                "name exactly one of `session`, `artifact`, `directory_match`",
            )),
        );
    }
    let q = match (&p.session, &p.artifact, &p.directory_match) {
        (Some(id), _, _) => session_hunt(&ctx, &p, *id).await?,
        (_, Some(sha), _) => artifact_hunt(&ctx, &p, *sha).await?,
        (_, _, Some(id)) => directory_hunt(&ctx, &p, id.trim()).await?,
        _ => return Err(ApiError::internal()),
    };
    Ok(Json(q))
}
