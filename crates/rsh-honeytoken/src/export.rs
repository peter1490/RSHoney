//! Detection content for a SIEM: what it needs to spot planted tokens in production logs
//! without holding the platform key.
//!
//! Two modes:
//!
//! * [`ExportMode::Exact`] — the literal strings (lookup-table / list match). Anyone who can
//!   read the SIEM list can read the tokens.
//! * [`ExportMode::SaltedSha256`] — `hex(SHA-256(salt_hex ‖ normalised value))` with one
//!   random salt per bundle, so the SIEM computes one hash per candidate field and compares
//!   it against the list. This hides high-entropy tokens (session ids, API keys, keys of
//!   ≥ 64 bits) from list readers; it does **not** protect low-entropy values (passwords
//!   from a word-list policy, user names) against someone who knows the policy and can hash
//!   its whole space — it only raises the cost.
//!
//! Every entry carries `not_after`; the bundle carries `expires_at` (refresh deadline).
//! [`DetectionExport::prune_expired`] and [`DetectionExport::withdrawn_since`] give the
//! removals to push to the SIEM.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_base::{Env, unix_seconds};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registry::{RegistryRecord, token_id};
use crate::types::{ExactValue, KindClass, PlacementId, Token};

/// Bundle format version.
pub const EXPORT_VERSION: u32 = 1;

/// How values are exported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportMode {
    /// Literal values.
    Exact,
    /// Salted SHA-256 of the normalised value.
    SaltedSha256,
}

/// Normalisation the SIEM applies to a candidate before comparing or hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Normalisation {
    /// Use the value as logged.
    None,
    /// Lower-case ASCII letters (case-insensitive formats: hex ids, DNS names, e-mail).
    AsciiLowercase,
}

/// Encoding of the exported value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Variant {
    /// The token as planted.
    Raw,
    /// Percent-encoded (as it appears in URLs and form bodies).
    UrlEncoded,
    /// The base64 part of an HTTP `Basic` credential for a user/password pair.
    BasicAuth,
    /// One line of a multi-line token (PEM body).
    Line,
}

/// Export options.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportOptions {
    /// Mode.
    pub mode: ExportMode,
    /// Lifetime of every entry from generation time (combined with token expiry).
    pub ttl_secs: Option<u64>,
    /// Also export percent-encoded variants (when they differ).
    pub url_encoded_variants: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            mode: ExportMode::SaltedSha256,
            ttl_secs: Some(90 * 86_400),
            url_encoded_variants: true,
        }
    }
}

/// One detection entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportEntry {
    /// The value (exact mode) or its salted hash (hex).
    pub matcher: String,
    /// Normalisation before comparing / hashing.
    pub normalisation: Normalisation,
    /// Encoding of the value.
    pub variant: Variant,
    /// Kind id.
    pub kind: String,
    /// Family.
    pub class: KindClass,
    /// Carrier role, if the value is one carrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Placement.
    pub placement: PlacementId,
    /// Registry token id.
    pub token_id: String,
    /// After this Unix time the entry must be removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
}

/// A detection bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionExport {
    /// Format version.
    pub version: u32,
    /// Generation time.
    pub generated_at: u64,
    /// Refresh deadline of the bundle as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Mode.
    pub mode: ExportMode,
    /// Salt (hex string, used as text) for salted mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// The matching procedure, in words, for whoever writes the SIEM rule.
    pub procedure: String,
    /// Entries.
    pub entries: Vec<ExportEntry>,
}

const PROCEDURE_EXACT: &str = "For each candidate field value v: if the entry's normalisation is ascii_lowercase, \
lower-case the ASCII letters of v. Alert when v equals `matcher` and now < `not_after` (when set). \
Variant basic_auth matches the base64 text after `Basic ` in an Authorization header; variant line matches one line \
of a multi-line secret.";

const PROCEDURE_SALTED: &str = "For each candidate field value v: if the entry's normalisation is ascii_lowercase, \
lower-case the ASCII letters of v. Compute h = lower-case hex of SHA-256 over the UTF-8 text `salt` immediately \
followed by v (string concatenation, no separator). Alert when h equals `matcher` and now < `not_after` (when set). \
Variant basic_auth hashes the base64 text after `Basic `; variant line hashes one line of a multi-line secret.";

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn salted(salt: &str, v: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(v.as_bytes());
    hex::encode(h.finalize())
}

struct Source<'a> {
    kind: &'a str,
    class: KindClass,
    placement: PlacementId,
    token_id: String,
    expires_at: Option<u64>,
    values: &'a [ExactValue],
}

/// Builds a bundle from minted tokens. `pairs` are (user-name token, password token) pairs
/// to export as HTTP `Basic` credentials.
pub fn export(
    tokens: &[Token],
    pairs: &[(&Token, &Token)],
    opts: &ExportOptions,
    env: &dyn Env,
) -> DetectionExport {
    let sources: Vec<Source<'_>> = tokens
        .iter()
        .map(|t| Source {
            kind: &t.kind,
            class: t.class,
            placement: t.placement,
            token_id: token_id(&t.kind, &t.value),
            expires_at: t.expires_at,
            values: &t.exact_values,
        })
        .collect();
    let mut bundle = build(&sources, opts, env);
    for (user, pw) in pairs {
        let b64 = STANDARD.encode(format!("{}:{}", user.value, pw.value));
        let not_after = min_opt(
            pw.expires_at.or(user.expires_at),
            opts.ttl_secs.map(|t| bundle.generated_at.saturating_add(t)),
        );
        let entry = ExportEntry {
            matcher: match &bundle.salt {
                Some(s) => salted(s, &b64),
                None => b64,
            },
            normalisation: Normalisation::None,
            variant: Variant::BasicAuth,
            kind: pw.kind.clone(),
            class: pw.class,
            role: None,
            placement: pw.placement,
            token_id: token_id(&pw.kind, &pw.value),
            not_after,
        };
        bundle.entries.push(entry);
    }
    bundle
}

/// Builds a bundle from registry records (those that kept their exact values).
pub fn export_records(
    records: &[RegistryRecord],
    opts: &ExportOptions,
    env: &dyn Env,
) -> DetectionExport {
    let sources: Vec<Source<'_>> = records
        .iter()
        .map(|r| Source {
            kind: &r.kind,
            class: r.class,
            placement: r.placement,
            token_id: r.token_id.clone(),
            expires_at: r.expires_at,
            values: &r.exact_values,
        })
        .collect();
    build(&sources, opts, env)
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn build(sources: &[Source<'_>], opts: &ExportOptions, env: &dyn Env) -> DetectionExport {
    let now = unix_seconds(env);
    let salt = match opts.mode {
        ExportMode::Exact => None,
        ExportMode::SaltedSha256 => Some(hex::encode(rsh_base::random_array::<16>(env))),
    };
    let ttl_end = opts.ttl_secs.map(|t| now.saturating_add(t));
    let mut entries = Vec::new();
    for s in sources {
        let not_after = min_opt(s.expires_at, ttl_end);
        let mut push = |raw: &str, ci: bool, variant: Variant, role: Option<String>| {
            let norm = if ci {
                Normalisation::AsciiLowercase
            } else {
                Normalisation::None
            };
            let v = if ci {
                raw.to_ascii_lowercase()
            } else {
                raw.to_owned()
            };
            let matcher = match &salt {
                Some(salt) => salted(salt, &v),
                None => v,
            };
            if entries
                .iter()
                .any(|e: &ExportEntry| e.matcher == matcher && e.token_id == s.token_id)
            {
                return;
            }
            entries.push(ExportEntry {
                matcher,
                normalisation: norm,
                variant,
                kind: s.kind.to_owned(),
                class: s.class,
                role,
                placement: s.placement,
                token_id: s.token_id.clone(),
                not_after,
            });
        };
        for v in s.values {
            if v.value.contains('\n') {
                for line in v.value.lines() {
                    let line = line.trim();
                    if line.len() >= 16 && !line.starts_with("-----") {
                        push(line, false, Variant::Line, v.role.clone());
                    }
                }
                continue;
            }
            push(&v.value, v.case_insensitive, Variant::Raw, v.role.clone());
            if opts.url_encoded_variants {
                let enc = percent_encode(&v.value);
                if enc != v.value {
                    push(&enc, false, Variant::UrlEncoded, v.role.clone());
                }
            }
        }
    }
    DetectionExport {
        version: EXPORT_VERSION,
        generated_at: now,
        expires_at: ttl_end,
        mode: opts.mode,
        salt,
        procedure: match opts.mode {
            ExportMode::Exact => PROCEDURE_EXACT,
            ExportMode::SaltedSha256 => PROCEDURE_SALTED,
        }
        .to_owned(),
        entries,
    }
}

impl DetectionExport {
    /// Whether the bundle is past its refresh deadline.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    /// Removes expired entries and returns them (what to delete from the SIEM list).
    pub fn prune_expired(&mut self, now: u64) -> Vec<ExportEntry> {
        let (expired, live): (Vec<_>, Vec<_>) = self
            .entries
            .drain(..)
            .partition(|e| e.not_after.is_some_and(|n| now >= n));
        self.entries = live;
        expired
    }

    /// Entries of `previous` absent from `self` (by token id and variant): what to withdraw
    /// when replacing one bundle by the next. Hash matchers differ between salted bundles,
    /// so comparison is by identity, not matcher.
    pub fn withdrawn_since(&self, previous: &DetectionExport) -> Vec<ExportEntry> {
        previous
            .entries
            .iter()
            .filter(|p| {
                !self
                    .entries
                    .iter()
                    .any(|e| e.token_id == p.token_id && e.variant == p.variant && e.role == p.role)
            })
            .cloned()
            .collect()
    }

    /// Reference implementation of [`DetectionExport::procedure`]: entries matching an
    /// observed field value at `now`.
    pub fn matches(&self, observed: &str, now: u64) -> Vec<&ExportEntry> {
        let lower = observed.to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| e.not_after.is_none_or(|n| now < n))
            .filter(|e| {
                let v = match e.normalisation {
                    Normalisation::None => observed,
                    Normalisation::AsciiLowercase => lower.as_str(),
                };
                match &self.salt {
                    Some(s) => salted(s, v) == e.matcher,
                    None => v == e.matcher,
                }
            })
            .collect()
    }

    /// CSV lookup table: `matcher,normalisation,variant,kind,class,role,placement,token_id,not_after`.
    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "matcher,normalisation,variant,kind,class,role,placement,token_id,not_after\n",
        );
        for e in &self.entries {
            let fields = [
                e.matcher.clone(),
                enum_name(&e.normalisation),
                enum_name(&e.variant),
                e.kind.clone(),
                enum_name(&e.class),
                e.role.clone().unwrap_or_default(),
                e.placement.0.to_string(),
                e.token_id.clone(),
                e.not_after.map(|n| n.to_string()).unwrap_or_default(),
            ];
            let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
            out.push_str(&line.join(","));
            out.push('\n');
        }
        out
    }
}

fn enum_name<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn csv_field(f: &str) -> String {
    let needs_quotes = f.contains([',', '"', '\n', '\r']);
    // Neutralise spreadsheet formula injection.
    let f = if f.starts_with(['=', '+', '-', '@']) {
        format!("'{f}")
    } else {
        f.to_owned()
    };
    if needs_quotes {
        format!("\"{}\"", f.replace('"', "\"\""))
    } else {
        f
    }
}
