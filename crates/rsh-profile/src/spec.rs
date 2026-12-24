//! On-disk schema of a profile bundle: the serde types of `profile.yaml`, `routes/*.yaml`,
//! `flows/*.yaml`, `vuln-packs/<id>/pack.yaml`, `manifest.yaml` and `signature.yaml`.
//!
//! Every struct rejects unknown fields. Enums are written as YAML strings (unit variants)
//! or single-key maps (`{ all: [...] }`). See `FORMAT.md` for the reference.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

pub use crate::form::{BodyForm, FormSpec, HostForm};
use crate::lit::{ByteLit, TemplateSource};

/// Format identifier of `profile.yaml` this crate reads.
pub const PROFILE_FORMAT: &str = "rsh-profile/1";
/// Format identifier of `manifest.yaml`.
pub const MANIFEST_FORMAT: &str = "rsh-profile-manifest/1";

/// Parses one bundle document (`profile.yaml`, a route file, `pack.yaml`…) the way the loader
/// does: enums as single-key maps, unknown fields refused, errors located by YAML path, line
/// and column. `file` names the document in the diagnostic.
pub fn from_yaml<T: serde::de::DeserializeOwned>(
    file: &str,
    bytes: &[u8],
) -> Result<T, crate::Diagnostic> {
    crate::bundle::parse_yaml(file, bytes)
}

/// Serialises a bundle document in the form [`from_yaml`] and the loader read back (enums as
/// single-key maps rather than YAML tags). For compilers that generate bundles.
pub fn to_yaml<T: Serialize>(value: &T) -> Result<String, String> {
    let mut out = Vec::new();
    let mut ser = serde_yaml_ng::Serializer::new(&mut out);
    serde_yaml_ng::with::singleton_map_recursive::serialize(value, &mut ser)
        .map_err(|e| e.to_string())?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// Free-form JSON with the keys of every object in one order.
///
/// `serde_json` keeps the order of the file in a program where any dependency turns on its
/// `preserve_order` feature, and sorts the keys in the others. The digest a fidelity gate is
/// bound to covers these values, so a node must not read them in another order than the lab.
fn sorted_json<'de, D: serde::Deserializer<'de>>(d: D) -> Result<serde_json::Value, D::Error> {
    let mut value = serde_json::Value::deserialize(d)?;
    value.sort_all_objects();
    Ok(value)
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(v: &f64) -> bool {
    *v == 0.0
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------------------------
// profile.yaml
// ---------------------------------------------------------------------------------------------

/// `profile.yaml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSpec {
    /// Must be [`PROFILE_FORMAT`].
    pub format: String,
    /// Profile identifier, `[a-z0-9][a-z0-9._-]*`.
    pub id: String,
    pub product: ProductSpec,
    pub source: SourceSpec,
    #[serde(default)]
    pub surfaces: Vec<SurfaceSpec>,
    /// Passed through untouched to the engines (timeouts, limits, keep-alive policy…).
    #[serde(default, deserialize_with = "sorted_json")]
    pub connection_policy: serde_json::Value,
    pub fidelity_gate: FidelityGateSpec,
    /// Named encoders usable as template filters (`${req.path | my_html}`).
    #[serde(default)]
    pub encoders: IndexMap<String, EncoderSpec>,
    /// Profile-wide variables.
    #[serde(default)]
    pub variables: IndexMap<String, VariableSpec>,
    /// Named texts for non-HTTP use (banners, greetings).
    #[serde(default)]
    pub texts: IndexMap<String, TemplateSource>,
    #[serde(default)]
    pub latency: LatencySpec,
    /// Front-end layers, outermost first. Empty means one implicit layer named `default`.
    #[serde(default)]
    pub layers: Vec<LayerSpec>,
    /// Credential extraction points.
    #[serde(default)]
    pub credentials: Vec<CredentialSpec>,
    /// Profile-level honeytokens.
    #[serde(default)]
    pub honeytokens: Vec<HoneytokenSpec>,
    #[serde(default)]
    pub miss: MissSpec,
    #[serde(default)]
    pub limits: LimitsSpec,
    /// The product answers `HEAD` as it answers `GET`: a `HEAD` request no route answers is
    /// answered by the route a `GET` of the same target selects, and no answer to `HEAD`
    /// carries a body. Off by default: set it only when captures show it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub head_as_get: bool,
    /// Spellings of a request target the reference treats as one. A request that no route
    /// answers as it was spelled is looked up again under its canonical target. Off by
    /// default: each step belongs in a profile only when captures show it.
    #[serde(default, skip_serializing_if = "CanonicalSpec::is_empty")]
    pub canonical: CanonicalSpec,
}

/// How the reference spells one request target in several ways (FORMAT.md §7.2.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalSpec {
    /// Steps applied to the path, in this order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<CanonicalStep>,
    /// A target in absolute form (`http://host/path`) is read as its path.
    #[serde(default, skip_serializing_if = "is_false")]
    pub absolute_form: bool,
    /// A `Host` that is an IP address is served as a host name is: the reference has a default
    /// server that answers any name. Routes captured for a name then answer such a request,
    /// rendered with the `Host` as sent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub address_host: bool,
}

impl CanonicalSpec {
    /// Whether no spelling is treated as another.
    pub fn is_empty(&self) -> bool {
        self.path.is_empty() && !self.absolute_form && !self.address_host
    }
}

/// One step of [`CanonicalSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalStep {
    /// `%41` is `A`: escapes of unreserved characters are decoded.
    PercentDecodeUnreserved,
    /// Every well-formed escape is decoded (a decoded control character, `?`, `#` or `%`
    /// refuses the spelling).
    PercentDecode,
    /// `//` is `/`.
    MergeSlashes,
    /// `.` and `..` segments are resolved; climbing above the root refuses the spelling.
    DotSegments,
    /// `\` is `/`.
    BackslashToSlash,
    /// ASCII case does not matter.
    Lowercase,
    /// A final `/` does not matter.
    TrailingSlash,
}

/// What product and build the profile describes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductSpec {
    pub vendor: String,
    pub name: String,
    pub version: String,
    /// Pinned build identifier. Vuln packs are checked against it.
    pub build: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

/// Where the profile's evidence comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpec {
    /// Reference installation in the lab.
    pub reference: String,
    /// Capture date, `YYYY-MM-DD`.
    pub captured: String,
    /// Corpus versions replayed.
    #[serde(default)]
    pub corpus: Vec<String>,
    /// Compiler that produced the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
}

/// Transport of a surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportSpec {
    #[default]
    Tcp,
    Udp,
}

/// A port surface of the product.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceSpec {
    /// Protocol name, for example `http`, `https`, `ssh`.
    pub proto: String,
    #[serde(default)]
    pub transport: TransportSpec,
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_persona: Option<String>,
    /// Opaque engine options.
    #[serde(default, deserialize_with = "sorted_json")]
    pub options: serde_json::Value,
}

/// Parity thresholds the profile must meet, and optionally what the differ measured.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FidelityGateSpec {
    pub tool_parity: f64,
    pub byte_parity: f64,
    pub detector_hits: u32,
    #[serde(default)]
    pub consistency_contradictions: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fingerprints_equal: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub timing_test: bool,
    /// Share of the held-out probes (never seen by the compiler) the profile must answer like
    /// the reference. Zero: not required.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub held_out_parity: f64,
    /// What the lab measured on exactly this content (absent: nothing was measured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured: Option<GateMeasurement>,
}

/// One check of the fidelity gate (docs/03 §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateCheck {
    /// Status line, header names, order and casing, values, body, framing, outcome, variables.
    Bytes,
    /// Verdicts of external tools (scanners, fingerprinters).
    Tools,
    /// TLS, SSH, TCP and HTTP/2 server fingerprints.
    Fingerprints,
    /// Honeypot detectors.
    Detectors,
    /// Persona facts as seen through every protocol.
    Consistency,
    /// Distribution of response times per route class.
    Timing,
    /// Byte parity over held-out probes, which the compiler never saw: what the profile does
    /// with requests it was not made from.
    Generalisation,
}

/// Outcome of one check of a measurement. A check that did not run is `not_measured`, never
/// `passed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Passed,
    Failed,
    NotMeasured,
    /// The check ran over only part of its probe set: not a pass, whatever that part showed.
    Incomplete,
}

/// What the lab recorded about one check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRecord {
    pub state: CheckState,
    /// The measured value: a ratio for `bytes` and `tools`, a count for `detectors` and
    /// `consistency`. Absent when not measured, and for `fingerprints` and `timing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    /// What was compared, or why nothing was.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// A reference installation a measurement compared with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredReference {
    /// Lab reference identifier.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Product version the reference ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Image of the reference, pinned by digest where the lab has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// When the reference was captured (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured: Option<String>,
}

/// A TLS persona a measurement served the profile's TLS surfaces with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredTlsPersona {
    /// The name `surfaces[].tls_persona` gives it, for example `nginx/1.30.9`.
    pub name: String,
    /// SHA-256 of the persona file that was served, in hexadecimal.
    pub sha256: String,
}

/// A probe set a measurement replayed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredCorpus {
    pub set: String,
    pub version: u32,
    /// SHA-256 of the probe set.
    pub sha256: String,
    /// Probes of the set.
    pub probes: u32,
    /// Probes replayed against the decoy and compared.
    pub replayed: u32,
    /// Replayed probes that matched the reference.
    pub passed: u32,
    /// Repetitions of each probe.
    pub repetitions: u32,
}

/// The results of a differential run over this content (`fidelity_gate.measured`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateMeasurement {
    /// When it was measured (RFC 3339, UTC).
    pub at: String,
    /// The tool and version that measured, for example `rsh-lab 0.1.0`.
    pub by: String,
    /// [`crate::content_digest`] of the bundle that was measured. A measurement taken over
    /// other content counts as none.
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<MeasuredReference>,
    /// The TLS personas the replica served. What was measured over TLS holds for these
    /// personas only: a host that configures others compares these digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_personas: Vec<MeasuredTlsPersona>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corpus: Vec<MeasuredCorpus>,
    /// The held-out sets, which the compiler never saw (the `generalisation` check).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_out: Vec<MeasuredCorpus>,
    /// One entry per check; a missing entry is `not_measured`, a second one is refused.
    #[serde(default, deserialize_with = "one_record_per_check")]
    pub checks: IndexMap<GateCheck, CheckRecord>,
    /// Everything that was not measured, in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_measured: Vec<String>,
}

/// Refuses a check named twice: the last record would silently replace the first.
fn one_record_per_check<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<IndexMap<GateCheck, CheckRecord>, D::Error> {
    struct Checks;
    impl<'de> serde::de::Visitor<'de> for Checks {
        type Value = IndexMap<GateCheck, CheckRecord>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of gate checks")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = IndexMap::new();
            while let Some((check, record)) = map.next_entry::<GateCheck, CheckRecord>()? {
                if out.insert(check, record).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "check {check} is recorded twice"
                    )));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Checks)
}

/// A named encoder (filter). Exactly one field must be set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncoderSpec {
    /// Byte-for-string replacement table. Keys are single bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escape: Option<IndexMap<String, String>>,
    /// Percent-encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<PercentSpec>,
    /// JSON string escaping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<JsonEscapeSpec>,
}

/// Percent-encoding parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PercentSpec {
    /// Keep ASCII letters and digits unescaped.
    #[serde(default)]
    pub keep_alnum: bool,
    /// Further ASCII characters kept unescaped.
    #[serde(default)]
    pub keep: String,
    /// Upper-case hexadecimal digits.
    #[serde(default)]
    pub upper: bool,
    /// Encode space as `+`.
    #[serde(default)]
    pub space_as_plus: bool,
}

/// JSON string escaping parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonEscapeSpec {
    /// Escape every non-ASCII character as `\uXXXX`.
    #[serde(default)]
    pub ascii_only: bool,
    /// Escape `/` as `\/`.
    #[serde(default)]
    pub escape_slash: bool,
    /// Upper-case hexadecimal digits in `\u` escapes.
    #[serde(default)]
    pub upper: bool,
    /// Escape `<`, `>`, `&` and `'` as `\u` sequences.
    #[serde(default)]
    pub escape_html: bool,
}

/// How long the product takes to answer, per route class.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencySpec {
    /// Class applied to routes that name none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub classes: IndexMap<String, DistributionSpec>,
}

/// An empirical distribution of processing times.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DistributionSpec {
    /// Always this many microseconds.
    FixedUs(u64),
    /// Equal-probability quantile boundaries in microseconds, ascending: `[min, q1, …, max]`.
    /// The runtime picks a segment uniformly, then a value uniformly inside it.
    QuantilesUs(Vec<u64>),
    /// Weighted buckets.
    Histogram(HistogramSpec),
    /// Separate distributions for the first byte, the pause before each further chunk of a
    /// chunked body, and the pause before the end of the body (FORMAT.md §7.6). The answer's
    /// delay is the first-byte time; the rest is reported in `Annotations::timing`.
    Split(Box<SplitTimingSpec>),
}

/// Timing of one answer, split along the response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitTimingSpec {
    /// Time from the end of the request to the first byte of the answer.
    pub first_byte: DistributionSpec,
    /// Pause before each chunk after the first, for chunked bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_chunk: Option<DistributionSpec>,
    /// Pause between the first byte and the last part of the answer (the terminating chunk
    /// of a chunked body, the body of any other framing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_byte: Option<DistributionSpec>,
}

/// Weighted histogram buckets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistogramSpec {
    /// Lower bound of the first bucket.
    #[serde(default)]
    pub from_us: u64,
    /// Buckets in ascending order of `upto_us`.
    pub buckets: Vec<BucketSpec>,
}

/// One histogram bucket covering `[previous upto, upto_us)`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketSpec {
    pub upto_us: u64,
    pub weight: u32,
}

/// What to do when a layer answers but none of its routes match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoMatchSpec {
    /// The request is a miss.
    #[default]
    Miss,
    /// Pass the request to the next layer.
    Next,
}

/// A front-end layer (kernel driver, web server, framework…).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The layer answers when this holds. Absent: it answers everything that reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers_when: Option<ConditionSpec>,
    #[serde(default)]
    pub on_no_match: NoMatchSpec,
    /// Route used as the degraded answer for misses in this layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// What this layer does to answers from the layers behind it (listed after it) on their
    /// way out: a reverse proxy rewriting headers, a framework adding its own (FORMAT.md §7.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wrap: Vec<LayerWrapSpec>,
}

/// One rewrite a layer applies to the HTTP answers of the layers behind it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerWrapSpec {
    /// Applies when this holds over the request. Absent: always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionSpec>,
    /// Applies to answers whose status code is in this range. Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RangeSpec>,
    /// Header names removed (ASCII case-insensitive), every occurrence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_headers: Vec<ByteLit>,
    /// Headers replacing the first header of the same name in place (later ones of that
    /// name are removed), or appended when the answer has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_headers: Vec<HeaderSpec>,
    /// Headers inserted before the answer's first header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prepend_headers: Vec<HeaderSpec>,
    /// Headers added after the answer's last header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub append_headers: Vec<HeaderSpec>,
}

/// Where a credential field is read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldSourceSpec {
    /// `application/x-www-form-urlencoded` body field.
    Form(String),
    /// Query-string parameter.
    Query(String),
    /// Header value (first occurrence).
    Header(String),
    /// Cookie value.
    Cookie(String),
    /// Top-level string member of a JSON object body.
    Json(String),
    /// User part of an `Authorization: Basic` header.
    BasicUsername,
    /// Password part of an `Authorization: Basic` header.
    BasicPassword,
}

/// How to split `DOMAIN\user` or `user@domain`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitDomainSpec {
    #[default]
    None,
    Backslash,
    At,
}

/// A credential extraction point.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSpec {
    pub id: String,
    pub when: ConditionSpec,
    /// Mechanism name reported in `CapturedCredential::mechanism` (`form`, `basic`…).
    pub mechanism: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<FieldSourceSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<FieldSourceSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<FieldSourceSpec>,
    #[serde(default)]
    pub split_domain: SplitDomainSpec,
    /// A challenge–response scheme read from an authorization header, instead of fields
    /// (FORMAT.md §7.5). `username`, `password` and `domain` are then not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<AuthSchemeSpec>,
}

/// A challenge–response HTTP authentication scheme.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthSchemeSpec {
    /// A multi-leg token exchange (NTLM, Negotiate) run by the caller's
    /// `rsh_base::TokenExchangeFactory`, one exchange per connection.
    TokenExchange(TokenExchangeSpec),
    /// HTTP Digest (RFC 7616 and RFC 2617), verified against the auth policy's known
    /// password of the account.
    Digest(DigestAuthSpec),
    /// A verdict reached outside the runtime (an engine running the NTLM or Negotiate
    /// exchange itself), handed to the runtime with the request
    /// ([`crate::RequestExtras::with_verdict`], FORMAT.md §7.5). The extractor reads nothing
    /// from the request; without a verdict for its mechanism it extracts nothing.
    External(ExternalAuthSpec),
}

/// An extractor fed by an external verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthSpec {
    /// Mechanism of the verdicts it takes, compared without case. Absent: the extractor's
    /// `mechanism`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
}

/// Mechanism of a token exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenMechanismSpec {
    /// Raw NTLMSSP messages (`NTLM` scheme).
    Ntlm,
    /// SPNEGO (`Negotiate` scheme).
    Spnego,
}

/// A token exchange carried in an authorization header: `<scheme> <base64 token>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenExchangeSpec {
    pub mechanism: TokenMechanismSpec,
    /// Scheme token, compared without case (`NTLM`, `Negotiate`).
    pub scheme: String,
    /// Request header carrying the token (first occurrence).
    #[serde(default = "default_authorization")]
    pub header: String,
    /// Service name given to the token exchange and the auth policy.
    #[serde(default = "default_http")]
    pub service: String,
}

/// HTTP Digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestAuthSpec {
    /// Realm the server announces; a response naming another realm is rejected. Persona
    /// facts and literals only.
    pub realm: TemplateSource,
    /// Scheme token, compared without case.
    #[serde(default = "default_digest")]
    pub scheme: String,
    /// Request header carrying the response (first occurrence).
    #[serde(default = "default_authorization")]
    pub header: String,
    /// Algorithms accepted in responses (`algorithm=` absent means MD5).
    pub algorithms: Vec<DigestAuthAlgorithmSpec>,
    /// Shape of the nonces this server issues as `${auth.challenge}`.
    pub nonce: DigestNonceSpec,
    /// Service name given to the auth policy.
    #[serde(default = "default_http")]
    pub service: String,
    /// Quality-of-protection forms accepted in responses. Absent: `none` (RFC 2069, no
    /// `qop`) and `auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qop: Option<Vec<DigestQopSpec>>,
    /// Track the nonce count (`nc`) of each nonce, so that a replayed response is told
    /// apart (`auth: { state: failed, failure: replayed }`). Absent: not tracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_count: Option<NonceCountSpec>,
}

/// A Digest quality of protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestQopSpec {
    /// No `qop` parameter (RFC 2069 responses).
    #[serde(rename = "none")]
    None,
    /// `qop=auth`.
    #[serde(rename = "auth")]
    Auth,
    /// `qop=auth-int`: the request body is part of the digest. Verified when the engine
    /// passed the whole body; otherwise the response is `failed` (`unsupported`).
    #[serde(rename = "auth-int")]
    AuthInt,
}

/// Nonce-count tracking of a Digest extractor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonceCountSpec {
    /// Nonces tracked at once, 1 to 100 000; the nonce first tracked is forgotten first.
    pub max_nonces: usize,
    /// What a fresh `nc` must be.
    #[serde(default)]
    pub mode: NonceCountModeSpec,
}

/// Rule a nonce count follows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonceCountModeSpec {
    /// Greater than every count verified before for the nonce.
    #[default]
    Increasing,
    /// Exactly one more than the last count verified for the nonce (the first is 1).
    Sequential,
}

/// A Digest algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DigestAuthAlgorithmSpec {
    /// `MD5` (also when `algorithm=` is absent).
    Md5,
    /// `MD5-sess`.
    Md5Sess,
    /// `SHA-256`.
    #[serde(rename = "sha-256")]
    Sha256,
    /// `SHA-256-sess`.
    #[serde(rename = "sha-256-sess")]
    Sha256Sess,
}

/// Issued nonces: a timestamp and a keyed hash, so that no state is kept per nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestNonceSpec {
    /// Raw nonce length in bytes before encoding (8 of them are the issue time); 16 to 64.
    pub bytes: usize,
    pub encoding: DigestEncodingSpec,
    /// A nonce older than this is refused.
    pub lifetime_secs: u64,
}

fn default_authorization() -> String {
    "authorization".to_owned()
}

fn default_http() -> String {
    "http".to_owned()
}

fn default_digest() -> String {
    "Digest".to_owned()
}

/// A honeytoken placeholder, resolved at render time through
/// [`crate::HoneytokenSource`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokenSpec {
    pub id: String,
    /// Kind of secret (`password`, `api_key`, `session_cookie`, `hash`…).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Profile-wide miss policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissSpec {
    /// Route used as the degraded answer when no layer-level fallback applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Route used in place of `fallback` over TLS, for a server whose page differs there (one
    /// that names its port or scheme). Absent: `fallback` on both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fallback: Option<String>,
}

/// Runtime limits. Every field is optional; defaults are in [`crate::Limits`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inspect_body: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_render_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reflect_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fields: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_headers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_eval_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_state_retries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_auth_exchanges: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_auth_token_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handler_effects: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handler_state_keys: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handler_state_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_held_bytes: Option<usize>,
}

// ---------------------------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------------------------

/// Lifetime of a generated value.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ValueScope {
    /// Generated afresh for every response (memoised within one response).
    #[default]
    Request,
    /// Stable for the session.
    Session,
    /// Stable for the actor.
    Actor,
    /// Stable for the decoy.
    Decoy,
}

/// A variable definition. Exactly one generator field must be set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal: Option<ByteLit>,
    /// Dotted path into the persona fact tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<TemplateSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<ClockSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_time: Option<FileTimeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime: Option<UptimeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub random: Option<RandomSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<CounterSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflect: Option<ReflectSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<DigestSpec>,
    /// Generator from the extension registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<ExtSpec>,
    /// Lifetime of the value (not allowed on `counter`, which has its own).
    #[serde(default)]
    pub scope: ValueScope,
    /// The value the captured instance of the reference had. It is what the variable renders
    /// when the runtime stands in for that instance (`RuntimeDeps::with_reference_values`,
    /// used to compare a replica with the captures); otherwise the generator draws.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<ByteLit>,
}

/// How a time is written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TimeFormatSpec {
    /// IMF-fixdate, `Sun, 06 Nov 1994 08:49:37 GMT`.
    HttpDate,
    /// RFC 850, `Sunday, 06-Nov-94 08:49:37 GMT`.
    Rfc850,
    /// C `asctime`, `Sun Nov  6 08:49:37 1994`.
    Asctime,
    /// RFC 3339 in UTC with `Z`.
    Rfc3339,
    /// A number of units since the Unix epoch.
    Unix(UnixTimeSpec),
    /// Windows FILETIME (100 ns intervals since 1601-01-01).
    Filetime(NumberFormatSpec),
    /// A `time` crate format description (version 2), in the given UTC offset.
    Pattern(PatternSpec),
}

/// Unix time format.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnixTimeSpec {
    #[serde(default)]
    pub unit: TimeUnitSpec,
    #[serde(default)]
    pub number: NumberFormatSpec,
}

/// Custom time pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternSpec {
    /// For example `[year]-[month]-[day]T[hour]:[minute]:[second]`.
    pub format: String,
    /// Offset from UTC in seconds applied before formatting.
    #[serde(default)]
    pub utc_offset_secs: i32,
}

/// Unit of a time count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeUnitSpec {
    #[default]
    Seconds,
    Centiseconds,
    Milliseconds,
    Microseconds,
    Nanoseconds,
}

/// How an integer is written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberFormatSpec {
    #[serde(default)]
    pub base: NumberBaseSpec,
    /// Upper-case hexadecimal digits.
    #[serde(default)]
    pub upper: bool,
    /// Minimum width, zero-padded.
    #[serde(default)]
    pub width: u8,
}

/// Number base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumberBaseSpec {
    #[default]
    Decimal,
    Hex,
}

/// Where a point in time comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TimeSourceSpec {
    /// A persona fact holding Unix seconds or an RFC 3339 string.
    Fact(String),
    /// Unix seconds.
    Unix(i64),
    /// An RFC 3339 timestamp.
    Rfc3339(String),
}

/// Current time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockSpec {
    pub format: TimeFormatSpec,
    /// Seconds added to the current time.
    #[serde(default)]
    pub offset_secs: i64,
}

/// A time derived from a file or other fixed point in time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTimeSpec {
    pub from: TimeSourceSpec,
    pub format: TimeFormatSpec,
}

/// Time elapsed since boot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UptimeSpec {
    pub boot: TimeSourceSpec,
    #[serde(default)]
    pub unit: TimeUnitSpec,
    #[serde(default)]
    pub number: NumberFormatSpec,
}

/// Random values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RandomSpec {
    /// `length` characters drawn uniformly from `alphabet`.
    Chars(CharsSpec),
    /// A GUID (version 4 unless `version4: false`).
    Guid(GuidSpec),
    /// `bytes` random bytes, hexadecimal.
    Hex(HexSpec),
    /// `bytes` random bytes, base64.
    Base64(Base64Spec),
    /// Integer uniformly in `[min, max]`.
    Integer(IntegerSpec),
    /// One of fixed values, uniformly or by weight.
    OneOf(OneOfSpec),
    /// Characters drawn uniformly from `alphabet`, their number drawn uniformly in
    /// `[min_length, max_length]`.
    CharsRange(CharsRangeSpec),
    /// Random bytes, their number drawn uniformly in `[min_length, max_length]`, written in
    /// `encoding`.
    Bytes(RandomBytesSpec),
}

/// A choice among fixed values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneOfSpec {
    /// The values, 1 to 4096 of them, each at most 4096 bytes.
    pub values: Vec<ByteLit>,
    /// One weight per value (relative frequencies). Empty: uniform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weights: Vec<u32>,
}

/// Random characters of a varying length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharsRangeSpec {
    /// Shortest value (0 allowed).
    pub min_length: usize,
    /// Longest value, at most 4096.
    pub max_length: usize,
    pub alphabet: AlphabetSpec,
}

/// Random bytes of a varying length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RandomBytesSpec {
    /// Fewest raw bytes (0 allowed).
    pub min_length: usize,
    /// Most raw bytes, at most 4096 (before encoding).
    pub max_length: usize,
    #[serde(default)]
    pub encoding: BytesEncodingSpec,
}

/// How random bytes are written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BytesEncodingSpec {
    /// The bytes themselves (binary).
    #[default]
    Raw,
    /// Lower-case hexadecimal.
    Hex,
    /// Upper-case hexadecimal.
    HexUpper,
    /// Standard base64 with padding.
    Base64,
    /// Standard base64 without padding.
    Base64NoPad,
    /// URL-safe base64 with padding.
    Base64Url,
    /// URL-safe base64 without padding.
    Base64UrlNoPad,
}

/// Random characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharsSpec {
    pub length: usize,
    pub alphabet: AlphabetSpec,
}

/// Alphabet of random characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AlphabetSpec {
    Digits,
    HexLower,
    HexUpper,
    Lower,
    Upper,
    LowerAlnum,
    UpperAlnum,
    Alnum,
    Base64,
    Base64Url,
    /// Explicit ASCII characters, each at most once.
    Custom(String),
}

/// GUID format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuidSpec {
    #[serde(default)]
    pub upper: bool,
    #[serde(default)]
    pub braces: bool,
    /// Omit hyphens.
    #[serde(default)]
    pub compact: bool,
    #[serde(default = "default_true")]
    pub version4: bool,
}

/// Random hexadecimal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HexSpec {
    pub bytes: usize,
    #[serde(default)]
    pub upper: bool,
}

/// Random base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base64Spec {
    pub bytes: usize,
    #[serde(default)]
    pub url_safe: bool,
    #[serde(default = "default_true")]
    pub pad: bool,
}

/// Random integer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegerSpec {
    pub min: i64,
    pub max: i64,
    #[serde(default)]
    pub number: NumberFormatSpec,
}

/// Monotonic counter shared at `scope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CounterSpec {
    #[serde(default)]
    pub start: i64,
    #[serde(default = "default_step")]
    pub step: i64,
    /// Sharing scope of the counter (`request` is not allowed).
    pub scope: ValueScope,
    #[serde(default)]
    pub number: NumberFormatSpec,
}

fn default_step() -> i64 {
    1
}

/// Reflection of a request part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectSpec {
    /// Source, as in templates without `${}`: `req.path`, `req.header.User-Agent`,
    /// `req.cookie.ASP.NET_SessionId`… The part after the namespace may contain dots.
    pub part: String,
    /// Encoders applied in order.
    #[serde(default)]
    pub encode: Vec<String>,
    /// Maximum bytes of the reflected value before encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<usize>,
    /// Value when the part is absent.
    #[serde(default)]
    pub default: ByteLit,
    /// Reflect the part only when all of it matches this regular expression (over bytes): the
    /// shapes of a value the reference was seen to write back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<String>,
    /// Rendered when the part is absent or `only` rejects it, in place of `default`, and put
    /// through the same encoders as the part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otherwise: Option<TemplateSource>,
}

/// Digest algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithmSpec {
    Md5,
    Sha1,
    Sha256,
}

/// Encoding of a digest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestEncodingSpec {
    #[default]
    Hex,
    HexUpper,
    Base64,
    Base64Url,
}

/// Digest of a rendered template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestSpec {
    pub algorithm: DigestAlgorithmSpec,
    pub of: TemplateSource,
    #[serde(default)]
    pub encoding: DigestEncodingSpec,
    /// Keep only this many leading characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncate: Option<usize>,
}

/// Extension generator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtSpec {
    /// Registered generator kind.
    pub kind: String,
    #[serde(default, deserialize_with = "sorted_json")]
    pub params: serde_json::Value,
}

// ---------------------------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------------------------

/// Path or target normalisation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormaliseSpec {
    /// Decode `%XX` when it encodes an unreserved character.
    PercentDecodeUnreserved,
    /// Decode every valid `%XX`.
    PercentDecode,
    /// Upper-case the hexadecimal digits of `%xx`.
    UppercasePercent,
    /// RFC 3986 `remove_dot_segments`.
    DotSegments,
    /// Collapse runs of `/`.
    MergeSlashes,
    /// Replace `\` with `/`.
    BackslashToSlash,
    /// ASCII lower-case.
    Lowercase,
}

/// Inclusive integer range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
}

/// A matcher over bytes. Every field that is set must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytesMatchSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalise: Vec<NormaliseSpec>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<ByteLit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<ByteLit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<ByteLit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<ByteLit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<ByteLit>,
    /// Regular expression over bytes (`regex` crate syntax, linear time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<RangeSpec>,
}

/// Which occurrences of a header a value matcher applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceSpec {
    #[default]
    Any,
    First,
    Last,
    All,
}

/// Header condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderCondSpec {
    pub name: ByteLit,
    /// Compare the name with exact case.
    #[serde(default, skip_serializing_if = "is_false")]
    pub name_case_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<BytesMatchSpec>,
    #[serde(default)]
    pub occurrence: OccurrenceSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<RangeSpec>,
}

/// Header-order comparison mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderModeSpec {
    /// The request's header names are exactly these, in order.
    Exact,
    /// The request starts with these header names, in order.
    Prefix,
    /// These names appear in this relative order (others may interleave).
    #[default]
    Subsequence,
}

/// Header-order condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderOrderSpec {
    pub names: Vec<ByteLit>,
    #[serde(default)]
    pub mode: OrderModeSpec,
    #[serde(default, skip_serializing_if = "is_false")]
    pub case_sensitive: bool,
}

/// Body condition.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyCondSpec {
    /// Total body length as declared or observed by the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<RangeSpec>,
    /// Matcher over the inspected prefix of the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<BytesMatchSpec>,
}

/// Source of a named field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldFromSpec {
    Query,
    Form,
    Cookie,
    Param,
}

/// Named field condition (query parameter, form field, cookie, path parameter).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldCondSpec {
    pub from: FieldFromSpec,
    pub name: ByteLit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<BytesMatchSpec>,
    /// Persona facts the value must be one of, byte for byte: each a dotted path to a scalar
    /// or to a list of scalars (`users.logins`). What tells an account the decoy has from one
    /// it has not, whatever the decoy is called.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fact: Vec<String>,
}

/// Flow-state condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowStateCondSpec {
    pub flow: String,
    #[serde(rename = "in")]
    pub in_states: Vec<String>,
}

/// Flow-variable condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowVarCondSpec {
    pub flow: String,
    pub var: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int: Option<RangeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<BytesMatchSpec>,
}

/// Verdict of the auth policy on the credentials extracted from this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStateSpec {
    /// No credential was extracted.
    None,
    /// A credential was extracted and accepted.
    Accepted,
    /// A credential was extracted and rejected.
    Rejected,
    /// A token exchange (NTLM, Negotiate) is under way: the client sent a leg that calls
    /// for another, carried by `${auth.challenge}`. Digest extractors never produce this
    /// state: a request without a Digest response is `none` (its nonce is still in
    /// `${auth.challenge}`).
    Challenged,
    /// The client's token or Digest response was malformed, out of sequence or stale.
    Failed,
}

/// Auth condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthCondSpec {
    pub state: AuthStateSpec,
    /// Restrict to one extraction point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extractor: Option<String>,
    /// With `state: failed`: only failures of this kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<AuthFailureSpec>,
}

/// Why a token or Digest response failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFailureSpec {
    /// Unparsable, oversized or incomplete (a token that does not decode, a Digest response
    /// missing a field, an exchange that refused the token).
    Malformed,
    /// A form the profile does not accept (algorithm, `qop`, `userhash`, `auth-int` without
    /// the body, no token-exchange factory).
    Unsupported,
    /// For another realm or request-target, or a nonce this server did not issue.
    Mismatch,
    /// A nonce this server issued, older than its lifetime.
    Stale,
    /// A nonce count already used (`nonce_count` tracking).
    Replayed,
}

/// A condition over the request, the connection and the flow state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConditionSpec {
    All(Vec<ConditionSpec>),
    Any(Vec<ConditionSpec>),
    Not(Box<ConditionSpec>),
    /// Constant.
    Always(bool),
    Method(BytesMatchSpec),
    /// Raw request-target.
    Target(BytesMatchSpec),
    /// Path part of the target (before `?`; for absolute-form, after the authority).
    Path(BytesMatchSpec),
    /// Query part (after the first `?`), empty when absent.
    Query(BytesMatchSpec),
    /// Whether the target has a `?`.
    QueryPresent(bool),
    Version(BytesMatchSpec),
    Header(HeaderCondSpec),
    /// The first header of a name equals a value made of literals and persona facts: what a
    /// client sends back of what the decoy told it (an `ETag` in `If-None-Match`).
    HeaderFacts(HeaderFactsSpec),
    HeaderOrder(HeaderOrderSpec),
    /// Number of header lines.
    HeaderCount(RangeSpec),
    /// The first header of a name asks for one part of a body of a given length, in one of the
    /// kinds listed.
    ByteRange(ByteRangeSpec),
    Body(BodyCondSpec),
    Field(FieldCondSpec),
    /// Connection is TLS.
    Tls(bool),
    /// Server name indicated by the client.
    Sni(BytesMatchSpec),
    /// The engine reported this anomaly.
    Anomaly(String),
    FlowState(FlowStateCondSpec),
    FlowVar(FlowVarCondSpec),
    Auth(AuthCondSpec),
    /// Number of requests so far in a scope, this one included (1 for the first).
    RequestCount(RequestCountSpec),
}

/// What a `Range`-like value asks of a body ([`crate::byte_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeAsk {
    /// `first-last`, both inside the body.
    Closed,
    /// `first-last` with `last` past the end.
    ClosedPastEnd,
    /// `first-`.
    Open,
    /// `-count`, no more than the body.
    Suffix,
    /// `-count`, more than the body.
    SuffixPastStart,
    /// Nothing of the body is named (`first` past the end, or `-0`).
    Unsatisfiable,
}

/// A condition on the part of a body a request asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRangeSpec {
    /// Header name, compared without case.
    pub header: ByteLit,
    /// The range unit, written before `=`.
    pub unit: String,
    /// Length of the body asked of.
    pub length: u64,
    /// The kinds of value that hold.
    pub asks: Vec<RangeAsk>,
}

/// The part of a body served in place of the whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceSpec {
    /// Header that names the part.
    pub header: ByteLit,
    /// The range unit, written before `=`.
    pub unit: String,
}

/// A header compared with a value of the decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderFactsSpec {
    /// Header name, compared without case.
    pub name: ByteLit,
    /// The value, piece after piece; at most 16 pieces.
    pub equals: Vec<ValuePieceSpec>,
    /// The header is a comma-separated list, one of whose items is the value.
    #[serde(default, skip_serializing_if = "is_false")]
    pub list: bool,
}

/// One piece of a value: a literal or a persona fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ValuePieceSpec {
    Literal(ByteLit),
    /// Dotted path of a scalar fact.
    Fact(String),
}

/// Scope of a request count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountScopeSpec {
    /// One session (`ConnInfo::session_id`: one connection for HTTP/1).
    #[default]
    Session,
    /// One actor, across sessions.
    Actor,
    /// Every request to the decoy.
    Decoy,
}

/// Request-count condition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestCountSpec {
    #[serde(default)]
    pub scope: CountScopeSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// `routes/*.yaml` and `vuln-packs/<id>/routes/*.yaml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteFileSpec {
    pub routes: Vec<RouteSpec>,
}

/// `interim/*.yaml`: interim (1xx) responses that precede the answers of routes
/// (FORMAT.md §7.8).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterimFileSpec {
    pub interim: Vec<InterimSpec>,
}

/// When an interim response is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterimPhaseSpec {
    /// Before the final answer, once the request is complete (`103 Early Hints`,
    /// `102 Processing`).
    #[default]
    Answer,
    /// As soon as the head is complete, before the body is read (`100 Continue`): given by
    /// `Runtime::check_head`; otherwise sent before the final answer like `answer`.
    Body,
}

/// One interim response of a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterimSpec {
    /// The route (profile or vuln-pack) whose answers it precedes.
    pub route: String,
    /// Sent when this holds (evaluated like the route's `when`). Absent: always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionSpec>,
    #[serde(default)]
    pub before: InterimPhaseSpec,
    /// Raw status line without line ending; its code is 100 to 199, not 101.
    pub status: TemplateSource,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderSpec>,
    #[serde(default)]
    pub line_ending: LineEndingSpec,
    /// Latency class of its due time, counted from the end of the request (of the head for
    /// `before: body`). Absent: due at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<String>,
}

/// Matching tier and its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // Parsed once per route; keeps the public shape simple.
pub enum MatchSpec {
    /// Raw method and raw request-target, byte for byte.
    Exact(ExactMatchSpec),
    /// Raw method and a request-target rendered once per decoy from persona facts
    /// (`${fact.*}` with filters, nothing request-dependent), then matched byte for byte like
    /// `exact`. For targets that hold the decoy's own name (`http://<host>/`, `<host>:80`).
    ExactRendered(ExactRenderedMatchSpec),
    /// Path pattern with `{name}` segments and an optional trailing `{name*}`.
    Parametric(ParametricMatchSpec),
    /// A rule over a family of requests, selected by `when`.
    Class(ClassMatchSpec),
}

/// Exact key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactMatchSpec {
    pub method: ByteLit,
    pub target: ByteLit,
}

/// Exact key whose target is rendered from persona facts when the profile is instantiated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactRenderedMatchSpec {
    pub method: ByteLit,
    /// Template of the request-target: literals and `${fact.<path>}` expressions only.
    pub target: TemplateSource,
}

/// Parametric key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParametricMatchSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<BytesMatchSpec>,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalise: Vec<NormaliseSpec>,
    /// Literal segments compare without case.
    #[serde(default, skip_serializing_if = "is_false")]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<BytesMatchSpec>,
}

/// Class rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassMatchSpec {
    /// Validated against the reference by property-based comparison. Only validated rules
    /// answer as `class`; others are used only as degraded answers.
    #[serde(default)]
    pub validated: bool,
    /// Reference of the validation run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<String>,
}

/// Vuln-pack stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageSpec {
    Detect,
    Trigger,
    Outcome,
}

/// A flow event emitted by a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventSpec {
    pub flow: String,
    pub event: String,
}

/// One route: matcher, response template and effects.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<String>,
    #[serde(rename = "match")]
    pub matcher: MatchSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionSpec>,
    /// The request forms this route answers: the ones it was captured with. A request of
    /// another form is not answered by it. Empty: any form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<FormSpec>,
    /// Higher first within a tier.
    #[serde(default)]
    pub priority: i32,
    pub response: ResponseSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<String>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub vars: IndexMap<String, VariableSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<EventSpec>,
    /// Attribution signature identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Vuln-pack stage (pack routes only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageSpec>,
    /// Report the pack's hand-off descriptor with this answer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub handoff: bool,
    /// Capture reference this route was compiled from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Answer as soon as the request head is complete, before its body is read (FORMAT.md
    /// §4.6). Absent: the route answers complete requests only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_body: Option<BeforeBodySpec>,
}

/// An answer given before the request body is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeforeBodySpec {
    /// What becomes of the unread body.
    #[serde(default)]
    pub body: BodyFate,
}

/// What becomes of a request body after an answer given before it was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyFate {
    /// Read by its framing and discarded; the route's connection disposition applies once
    /// it is gone (a closing route closes after the body, or at the body timeout).
    #[default]
    Drain,
    /// Not read: a closing route closes at once; on a kept-alive connection what follows the
    /// head is parsed as the next request.
    Ignore,
}

/// Response template.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseSpec {
    /// Raw status line without line ending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TemplateSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BodySpec>,
    #[serde(default)]
    pub framing: FramingSpec,
    #[serde(default)]
    pub connection: ConnectionSpec,
    #[serde(default)]
    pub line_ending: LineEndingSpec,
    /// Compute the body (for `${body.length}`) but do not send it (HEAD).
    #[serde(default = "default_true")]
    pub send_body: bool,
    /// Whole wire bytes, sent as is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<BodySpec>,
    /// Delegate to a handler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<HandlerRefSpec>,
    /// Send nothing.
    #[serde(default, skip_serializing_if = "is_false")]
    pub silent: bool,
}

/// One header line: `[name, value]`, `{ name, value, separator }` or `{ raw }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderSpec {
    Pair {
        name: ByteLit,
        value: TemplateSource,
        /// Between name and value; default `": "`.
        separator: Option<ByteLit>,
    },
    /// The whole line without line ending.
    Raw(TemplateSource),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderMapForm {
    #[serde(default)]
    name: Option<ByteLit>,
    #[serde(default)]
    value: Option<TemplateSource>,
    #[serde(default)]
    separator: Option<ByteLit>,
    #[serde(default)]
    raw: Option<TemplateSource>,
}

impl<'de> Deserialize<'de> for HeaderSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HeaderSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("[name, value], { name, value, separator } or { raw }")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<HeaderSpec, A::Error> {
                let name: ByteLit = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let value: TemplateSource = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(3, &self));
                }
                Ok(HeaderSpec::Pair {
                    name,
                    value,
                    separator: None,
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<HeaderSpec, A::Error> {
                let f = HeaderMapForm::deserialize(de::value::MapAccessDeserializer::new(map))?;
                match f {
                    HeaderMapForm {
                        raw: Some(raw),
                        name: None,
                        value: None,
                        separator: None,
                    } => Ok(HeaderSpec::Raw(raw)),
                    HeaderMapForm {
                        raw: None,
                        name: Some(name),
                        value: Some(value),
                        separator,
                    } => Ok(HeaderSpec::Pair {
                        name,
                        value,
                        separator,
                    }),
                    _ => Err(de::Error::custom(
                        "a header map has either `raw`, or `name` and `value` (and optionally `separator`)",
                    )),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl Serialize for HeaderSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            HeaderSpec::Pair {
                name,
                value,
                separator: None,
            } => {
                let mut s = serializer.serialize_seq(Some(2))?;
                s.serialize_element(name)?;
                s.serialize_element(value)?;
                s.end()
            }
            HeaderSpec::Pair {
                name,
                value,
                separator: Some(sep),
            } => {
                let mut m = serializer.serialize_map(Some(3))?;
                m.serialize_entry("name", name)?;
                m.serialize_entry("value", value)?;
                m.serialize_entry("separator", sep)?;
                m.end()
            }
            HeaderSpec::Raw(raw) => {
                let mut m = serializer.serialize_map(Some(1))?;
                m.serialize_entry("raw", raw)?;
                m.end()
            }
        }
    }
}

/// A substitution inside a blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpliceSpec {
    /// Byte offset in the blob.
    pub at: usize,
    /// Number of blob bytes replaced.
    pub len: usize,
    pub value: TemplateSource,
}

/// Body source. Exactly one of `blob`, `text`, `literal`, `seeded` must be set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodySpec {
    /// SHA-256 (lower-case hex) of a file in `blobs/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    /// Interpolate `${…}` inside the blob.
    #[serde(default, skip_serializing_if = "is_false")]
    pub interpolate: bool,
    /// Substitutions at byte offsets of the blob (sorted, non-overlapping).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub splices: Vec<SpliceSpec>,
    /// Inline template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<TemplateSource>,
    /// Inline literal bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal: Option<ByteLit>,
    /// Seeded content of the route's vuln pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seeded: Option<String>,
    /// Content coding applied to the rendered body (FORMAT.md §4.3). Every parameter of the
    /// encoder comes from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encode: Option<ContentCodingSpec>,
    /// Serve the one part of the body the request asks for; `${range.first}`,
    /// `${range.last}` and `${range.total}` name it in the status and headers. The whole body
    /// when the request names no part of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<SliceSpec>,
}

/// A content coding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ContentCodingSpec {
    /// RFC 1952 member: a 10-byte header from the fields below, DEFLATE data, CRC-32, size.
    Gzip(GzipSpec),
    /// RFC 1950 zlib stream (`Content-Encoding: deflate`), or raw RFC 1951 data.
    Deflate(DeflateSpec),
}

/// Gzip encoder parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GzipSpec {
    /// Compression level, 0 to 9 (10 is the encoder's maximum effort).
    pub level: u8,
    /// MTIME header field, Unix seconds (0: none).
    pub mtime: u32,
    /// XFL header field.
    pub xfl: u8,
    /// OS header field.
    pub os: u8,
    /// FNAME header field (sets FLG.FNAME).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ByteLit>,
}

/// Deflate encoder parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeflateSpec {
    /// Compression level, 0 to 10.
    pub level: u8,
    /// Wrap in a zlib header and Adler-32 trailer.
    pub zlib: bool,
}

/// Message framing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FramingSpec {
    /// Body sent as is; the template carries `Content-Length` itself.
    #[default]
    ContentLength,
    /// Body sent as is and ended by closing the connection.
    CloseDelimited,
    /// No body is sent.
    None,
    /// Chunked transfer coding with explicit chunk sizes.
    Chunked(ChunkedSpec),
}

/// Chunk layout.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedSpec {
    /// Sizes of the first chunks, in order.
    #[serde(default)]
    pub sizes: Vec<usize>,
    /// Size of each chunk after `sizes` (0: the rest in one chunk).
    #[serde(default)]
    pub rest: usize,
    /// Sizes of the last chunks, in order, counted from the end of the body: what `sizes` and
    /// `rest` split is what comes before them. A server flushes at a place in its output, not
    /// at a byte count, so the chunk that holds an echoed value is the one that grows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tail: Vec<usize>,
    /// Upper-case hexadecimal chunk sizes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub upper: bool,
    /// Minimum width of chunk sizes, zero-padded.
    #[serde(default)]
    pub width: u8,
    /// Trailer lines after the last chunk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<HeaderSpec>,
}

/// What happens to the connection after the response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectionSpec {
    #[default]
    KeepAlive,
    Close,
    Reset,
    /// Keep the connection open without reading further, for at most `max_ms`.
    Hang(HangSpec),
}

/// Hang duration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HangSpec {
    pub max_ms: u64,
}

/// Line ending of the head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEndingSpec {
    #[default]
    Crlf,
    Lf,
}

/// Handler reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerRefSpec {
    /// `handlers/<name>.wasm`.
    pub name: String,
    #[serde(default, deserialize_with = "sorted_json")]
    pub config: serde_json::Value,
}

// ---------------------------------------------------------------------------------------------
// Flows
// ---------------------------------------------------------------------------------------------

/// Where a flow instance lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowScopeSpec {
    Session,
    Actor,
    Decoy,
}

/// `flows/*.yaml`: one state machine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSpec {
    pub id: String,
    pub scope: FlowScopeSpec,
    pub initial: String,
    /// Expiry of the stored instance after its last update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub vars: IndexMap<String, FlowVarSpec>,
    pub states: IndexMap<String, FlowStateSpec>,
    #[serde(default)]
    pub transitions: Vec<TransitionSpec>,
}

/// Initial value of a flow variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FlowVarSpec {
    Int(i64),
    Text(ByteLit),
}

/// A flow state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowStateSpec {
    /// Leave the state automatically after this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_secs: Option<u64>,
    /// State entered on expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then: Option<String>,
    /// Variables reset to their initial value on expiry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset_on_expiry: Vec<String>,
}

/// A transition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionSpec {
    /// Event name.
    pub on: String,
    /// Source states (empty: any).
    #[serde(default)]
    pub from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<ConditionSpec>,
    /// Target state (absent: stay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
}

/// A transition action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionSpec {
    /// Set a text variable from a template.
    Set(SetActionSpec),
    /// Add to an integer variable.
    Incr(IncrActionSpec),
    /// Reset one variable to its initial value.
    Reset(String),
    /// Reset every variable.
    ResetAll,
}

/// `set` action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetActionSpec {
    pub var: String,
    pub value: TemplateSource,
}

/// `incr` action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncrActionSpec {
    pub var: String,
    #[serde(default = "default_step")]
    pub by: i64,
}

// ---------------------------------------------------------------------------------------------
// Vuln packs
// ---------------------------------------------------------------------------------------------

/// What the attacker obtains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKindSpec {
    FileRead,
    InfoDisclosure,
    MemoryDisclosure,
    AuthBypass,
    Session,
    CommandExecution,
    Crash,
    Other,
}

/// Outcome of the exploit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeSpec {
    pub kind: OutcomeKindSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Where the session continues.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffKindSpec {
    /// Per-actor virtual filesystem.
    Vfs,
    /// CLI emulator.
    Cli,
    /// Real software in a disposable VM.
    Twin,
    /// Contained VM dressed as the appliance.
    DressedTwin,
}

/// Hand-off descriptor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffSpec {
    pub kind: HandoffKindSpec,
    /// Target image, emulator or filesystem name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, deserialize_with = "sorted_json")]
    pub params: serde_json::Value,
}

/// Attribution signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureRefSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// ATT&CK technique identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
}

/// Content seeded by a pack (disclosed files, configuration dumps).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeededSpec {
    pub id: String,
    /// Path in the persona's virtual filesystem.
    pub path: String,
    pub body: BodySpec,
    /// Opaque metadata for the virtual filesystem (mode, owner, times).
    #[serde(default, deserialize_with = "sorted_json")]
    pub metadata: serde_json::Value,
}

/// `vuln-packs/<id>/pack.yaml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackSpec {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// Date added to the known-exploited catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_added: Option<String>,
    /// Builds the flaw affects. An entry ending in `*` matches by prefix.
    pub affected_builds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_builds: Vec<String>,
    pub signature: SignatureRefSpec,
    pub outcome: OutcomeSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffSpec>,
    #[serde(default)]
    pub variables: IndexMap<String, VariableSpec>,
    #[serde(default)]
    pub honeytokens: Vec<HoneytokenSpec>,
    #[serde(default)]
    pub seeded_content: Vec<SeededSpec>,
}

// ---------------------------------------------------------------------------------------------
// Integrity
// ---------------------------------------------------------------------------------------------

/// `manifest.yaml`: every other file of the bundle with its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSpec {
    /// Must be [`MANIFEST_FORMAT`].
    pub format: String,
    /// Sorted by path (byte order).
    pub files: Vec<ManifestEntry>,
}

/// One file of the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// `signature.yaml`: a detached signature over the bytes of `manifest.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureSpec {
    pub algorithm: String,
    pub key_id: String,
    /// Base64 signature.
    pub signature: String,
}

/// Generic text templates (non-HTTP banners) usable without a bundle.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextTemplatesSpec {
    #[serde(default)]
    pub encoders: IndexMap<String, EncoderSpec>,
    #[serde(default)]
    pub variables: IndexMap<String, VariableSpec>,
    pub templates: IndexMap<String, TemplateSource>,
}
