//! Marker descriptor: the data tables the feature extractors use.
//!
//! The descriptor is JSON (see `README.md` for the format). Everything an extractor looks for —
//! traversal shapes, serialisation magic bytes and textual markers, injection shapes, header
//! lists, length thresholds, entropy thresholds — comes from here, never from constants in the
//! extractors. The crate ships a *starter* descriptor (`descriptors/starter-heuristics.json`):
//! it is a set of generic attack-shape heuristics, **not** product facts captured from a
//! reference system.

use std::collections::{BTreeMap, BTreeSet};

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::NoveltyError;
use crate::http::AnomalyKind;

/// Value of [`MarkerDescriptor::format`].
pub const DESCRIPTOR_FORMAT: &str = "rsh-novelty/markers";

/// The starter descriptor, embedded at build time.
pub const STARTER_DESCRIPTOR_JSON: &str = include_str!("../descriptors/starter-heuristics.json");

/// Top-level marker descriptor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerDescriptor {
    /// Must be [`DESCRIPTOR_FORMAT`].
    pub format: String,
    /// Version of this descriptor's content (bumped on every change).
    pub version: u32,
    /// Where the tables come from. The starter says: heuristics, not product facts.
    pub provenance: String,
    /// Work caps per observation.
    #[serde(default)]
    pub limits: ScanLimits,
    /// Path-traversal patterns and strengths.
    pub traversal: TraversalMarkers,
    /// Serialised-object markers.
    pub serialisation: Vec<SerialMarker>,
    /// Injection-shape patterns.
    pub injection: Vec<PatternMarker>,
    /// Encoding thresholds and strengths.
    #[serde(default)]
    pub encoding: EncodingMarkers,
    /// Header tables.
    pub headers: HeaderMarkers,
    /// Length ceilings and baseline test.
    #[serde(default)]
    pub lengths: LengthMarkers,
    /// Binary-where-text thresholds.
    #[serde(default)]
    pub binary: BinaryMarkers,
    /// Protocol-violation tables.
    #[serde(default)]
    pub protocol: ProtocolMarkers,
    /// Follow-up token tables.
    pub follow_up: FollowUpMarkers,
    /// HTTP body decoding (chunked re-assembly, gzip and deflate) before scanning.
    #[serde(default)]
    pub body: BodyMarkers,
}

/// How HTTP request bodies are decoded before the extractors scan them
/// ([`crate::body::decode_body`]). Transfer codings are undone first (`chunked`, named by
/// [`HeaderMarkers::chunked`] on the [`HeaderMarkers::transfer_encoding`] header), then
/// content codings in reverse order of application. Every stage is bounded by `max_output`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BodyMarkers {
    /// Decode bodies at all.
    pub enabled: bool,
    /// Name of the content-coding header (lower case).
    pub content_encoding: String,
    /// Coding tokens meaning gzip (lower case).
    pub gzip: Vec<String>,
    /// Coding tokens meaning deflate (lower case; zlib framing, raw DEFLATE accepted too).
    pub deflate: Vec<String>,
    /// Coding tokens meaning Brotli (lower case).
    pub brotli: Vec<String>,
    /// Coding tokens meaning Zstandard (lower case).
    pub zstd: Vec<String>,
    /// Largest Zstandard window accepted, in bytes (RFC 9659 allows 8 MiB on HTTP).
    pub zstd_max_window: u64,
    /// Inflate a body that starts with the gzip magic even without a coding header.
    pub sniff_gzip: bool,
    /// Bytes produced by each decoding stage (the rest is dropped and noted as truncated).
    pub max_output: usize,
    /// Chunks re-assembled; further chunks are ignored and noted.
    pub max_chunks: usize,
    /// Content codings undone (a chain such as `gzip, gzip` beyond this is left encoded).
    pub max_codings: usize,
    /// Split a `multipart/*` body into its parts, each scanned as its own field.
    pub split_multipart: bool,
    /// Parts split; whatever follows them is scanned as one field.
    pub max_parts: usize,
    /// Levels of multipart taken apart (1: the body's parts only; a part that is itself
    /// `multipart/*` beyond this is scanned as one field). `max_parts` counts all levels
    /// together.
    pub max_multipart_depth: usize,
    /// Name of the header of a part that declares its transfer encoding (lower case).
    pub part_encoding: String,
    /// Values of that header meaning base64 (lower case).
    pub part_base64: Vec<String>,
    /// Values of that header meaning quoted-printable (lower case).
    pub part_quoted_printable: Vec<String>,
}

impl Default for BodyMarkers {
    fn default() -> Self {
        Self {
            enabled: true,
            content_encoding: "content-encoding".into(),
            gzip: vec!["gzip".into(), "x-gzip".into()],
            deflate: vec!["deflate".into()],
            brotli: vec!["br".into()],
            zstd: vec!["zstd".into()],
            zstd_max_window: 8 * 1024 * 1024,
            sniff_gzip: true,
            max_output: 256 * 1024,
            max_chunks: 4096,
            max_codings: 2,
            split_multipart: true,
            max_parts: 64,
            max_multipart_depth: 3,
            part_encoding: "content-transfer-encoding".into(),
            part_base64: vec!["base64".into()],
            part_quoted_printable: vec!["quoted-printable".into()],
        }
    }
}

/// Work caps for one observation. They bound time and memory on hostile input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanLimits {
    /// Bytes of each field that are scanned (the rest is ignored and noted).
    pub max_field_scan: usize,
    /// Bytes scanned over all fields of one observation.
    pub max_total_scan: usize,
    /// Percent-decoding rounds per field.
    pub max_decode_layers: usize,
    /// Nested base64/hex wrappings followed.
    pub max_wrap_depth: usize,
    /// Base64/hex runs tried per field and depth.
    pub max_blob_runs: usize,
    /// Bytes decoded per run.
    pub max_blob_decode: usize,
    /// Total bytes decoded from base64/hex per observation.
    pub max_blob_budget: usize,
    /// Minimum length of a base64 run worth decoding.
    pub min_b64_run: usize,
    /// Minimum length of a hex run worth decoding.
    pub min_hex_run: usize,
    /// Evidence items kept per feature.
    pub max_evidence: usize,
    /// Fields (query pairs, headers, form pairs…) analysed per observation.
    pub max_fields: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_field_scan: 64 * 1024,
            max_total_scan: 1024 * 1024,
            max_decode_layers: 4,
            max_wrap_depth: 3,
            // Set so that these do not cut anything off before the scan limits above do.
            max_blob_runs: 1024,
            max_blob_decode: 64 * 1024,
            max_blob_budget: 2 * 1024 * 1024,
            min_b64_run: 16,
            min_hex_run: 16,
            max_evidence: 8,
            max_fields: 512,
        }
    }
}

/// A regular expression with a label. Matched on decoded bytes, ASCII case-insensitive.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelledPattern {
    /// Stable identifier.
    pub id: String,
    /// Text shown in explanations.
    pub label: String,
    /// Byte regex (ASCII classes, case-insensitive).
    pub regex: String,
}

/// Path traversal shapes and how strongly each aggravating trait counts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraversalMarkers {
    /// One match = one traversal step (matches ending at the same byte count once).
    pub patterns: Vec<LabelledPattern>,
    /// How matches turn into a strength.
    #[serde(default)]
    pub strength: TraversalStrength,
}

/// Strength composition of the traversal feature (each term in 0..1, sum capped at 1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TraversalStrength {
    /// Strength of one step.
    pub base: f64,
    /// Added per further step.
    pub per_step: f64,
    /// Steps counted at most.
    pub step_cap: u32,
    /// Bonus when found only after percent-decoding.
    pub encoded: f64,
    /// Bonus when found only after two decoding layers.
    pub double_encoded: f64,
    /// Bonus for overlong UTF-8 dots or separators.
    pub overlong: f64,
    /// Bonus for `%u` escapes or Unicode look-alikes.
    pub unicode: f64,
    /// Bonus for mixing `/` and `\`.
    pub mixed_separators: f64,
    /// Bonus for a NUL byte in the field.
    pub nul_byte: f64,
}

impl Default for TraversalStrength {
    fn default() -> Self {
        Self {
            base: 0.35,
            per_step: 0.08,
            step_cap: 4,
            encoded: 0.1,
            double_encoded: 0.2,
            overlong: 0.25,
            unicode: 0.2,
            mixed_separators: 0.1,
            nul_byte: 0.15,
        }
    }
}

/// A serialisation format: magic bytes at the start of a (decoded) blob, and textual markers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialMarker {
    /// Stable identifier.
    pub id: String,
    /// Text shown in explanations.
    pub label: String,
    /// Hex strings; a blob starting with one of them matches.
    #[serde(default)]
    pub magic_hex: Vec<String>,
    /// Regexes searched anywhere in the field and in decoded blobs.
    #[serde(default)]
    pub text: Vec<String>,
    /// Feature strength of a match, 0..1.
    pub strength: f64,
}

/// Family of an injection shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionFamily {
    /// Command chaining, substitution and redirection.
    Shell,
    /// Server-side template syntax.
    Template,
    /// Expression-language and lookup syntax.
    Expression,
    /// SQL injection shapes.
    Sql,
    /// XML external entities and internal subsets.
    Xxe,
    /// Unusual URL schemes and internal addresses.
    Ssrf,
    /// Script markup and event handlers.
    Script,
    /// Well-known sensitive file paths.
    FileTarget,
    /// Header injection through line breaks.
    Crlf,
    /// Anything else.
    Other,
}

/// One injection shape.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternMarker {
    /// Stable identifier.
    pub id: String,
    /// Text shown in explanations.
    pub label: String,
    /// Injection family.
    pub family: InjectionFamily,
    /// Byte regex (ASCII classes, case-insensitive).
    pub regex: String,
    /// Feature strength of a match, 0..1.
    pub strength: f64,
}

/// Thresholds of the encoding feature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EncodingMarkers {
    /// Percent-escapes of unreserved characters needed to count as needless encoding.
    pub unreserved_min: u32,
    /// HTML numeric entities needed to count.
    pub html_entity_min: u32,
    /// `\xNN` / `\uNNNN` escapes needed to count.
    pub escape_min: u32,
    /// Additional regex shapes counted as unusual encodings (UTF-7 and the like).
    pub patterns: Vec<LabelledPattern>,
    /// Strength of each trait (summed, capped at 1).
    pub strength: BTreeMap<String, f64>,
}

impl Default for EncodingMarkers {
    fn default() -> Self {
        let strength = [
            ("double_encoded", 0.45),
            ("deep_encoded", 0.25),
            ("overlong_utf8", 0.5),
            ("u_escape", 0.35),
            ("unicode_lookalike", 0.35),
            ("needless_percent", 0.25),
            ("invalid_percent", 0.15),
            ("html_entities", 0.2),
            ("escape_sequences", 0.2),
            ("wrapped_blob", 0.2),
            ("pattern", 0.3),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        Self {
            unreserved_min: 3,
            html_entity_min: 3,
            escape_min: 4,
            patterns: Vec::new(),
            strength,
        }
    }
}

/// Header tables.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMarkers {
    /// Standard hop-by-hop headers; anything else named in `Connection` is unusual.
    pub hop_by_hop: Vec<String>,
    /// End-to-end headers whose listing in `Connection` strips them at a proxy.
    pub sensitive_end_to_end: Vec<String>,
    /// Headers that must not be repeated.
    pub singleton: Vec<String>,
    /// Header names involved in request-smuggling shapes: `[content-length, transfer-encoding]`.
    pub content_length: String,
    /// Name of the Transfer-Encoding header (lower case).
    pub transfer_encoding: String,
    /// Accepted transfer-coding value (exact, lower case).
    pub chunked: String,
    /// More header lines than this is an anomaly.
    pub max_count: usize,
    /// Strength of each anomaly kind (snake case names), 0..1.
    pub strength: BTreeMap<String, f64>,
}

/// Absolute length thresholds and learned-baseline parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LengthMarkers {
    /// Request line ceiling (bytes).
    pub request_line: usize,
    /// Path ceiling.
    pub path: usize,
    /// Path segment ceiling.
    pub path_segment: usize,
    /// Query value ceiling.
    pub query_value: usize,
    /// Header value ceiling.
    pub header_value: usize,
    /// Body ceiling.
    pub body: usize,
    /// Non-HTTP protocol unit.
    pub raw: usize,
    /// Standard deviations of log-length above the route mean that count as an outlier.
    pub z_threshold: f64,
    /// Samples a route field needs before its baseline is trusted.
    pub min_samples: u64,
    /// Smallest length that can count as a baseline outlier.
    pub min_outlier_len: usize,
}

impl Default for LengthMarkers {
    fn default() -> Self {
        Self {
            request_line: 8192,
            path: 2048,
            path_segment: 255,
            query_value: 2048,
            header_value: 4096,
            body: 1024 * 1024,
            raw: 65536,
            z_threshold: 4.0,
            min_samples: 30,
            min_outlier_len: 64,
        }
    }
}

/// Binary-where-text-is-expected thresholds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BinaryMarkers {
    /// Fields shorter than this are not judged.
    pub min_len: usize,
    /// Share of control bytes (other than tab, CR, LF) that counts as binary.
    pub control_share: f64,
    /// Share of bytes >= 0x80 in invalid UTF-8 that counts as binary.
    pub high_share: f64,
    /// Entropy in bits per byte that counts as binary (fields of at least 256 bytes).
    pub entropy_bits: f64,
    /// The two shares are also judged over every run of this many bytes, so that filler in
    /// the same field cannot dilute a binary run (0: over the whole field only).
    pub window_bytes: usize,
    /// Bytes of a kind a run must hold before its share counts (and, for high bytes,
    /// bytes that are not valid UTF-8).
    pub window_min_hits: usize,
    /// Entropy is also judged over every run of this many bytes (at least 256; 0: over the
    /// whole field only).
    pub entropy_window_bytes: usize,
    /// Non-HTTP protocols whose units are text.
    pub text_protocols: Vec<String>,
}

impl Default for BinaryMarkers {
    fn default() -> Self {
        Self {
            min_len: 16,
            control_share: 0.05,
            high_share: 0.3,
            entropy_bits: 7.0,
            window_bytes: 64,
            window_min_hits: 4,
            entropy_window_bytes: 256,
            text_protocols: Vec::new(),
        }
    }
}

/// Protocol-violation tables.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtocolMarkers {
    /// HTTP methods considered ordinary.
    pub known_methods: Vec<String>,
    /// Strength of each parser anomaly (snake-case [`AnomalyKind`] names), 0..1.
    pub anomaly_strength: BTreeMap<String, f64>,
    /// Strength of an unknown method.
    pub unknown_method: f64,
    /// Strength of data after the declared body (a second request riding along).
    pub trailing_request: f64,
    /// Longest acceptable line of a text protocol.
    pub max_text_line: usize,
    /// Strength of an over-long text-protocol line.
    pub long_text_line: f64,
    /// Strength of NUL bytes in a text protocol.
    pub nul_in_text: f64,
}

impl Default for ProtocolMarkers {
    fn default() -> Self {
        Self {
            known_methods: Vec::new(),
            anomaly_strength: BTreeMap::new(),
            unknown_method: 0.3,
            trailing_request: 0.6,
            max_text_line: 4096,
            long_text_line: 0.4,
            nul_in_text: 0.5,
        }
    }
}

/// Tables of the follow-up correlation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowUpMarkers {
    /// File extensions that make a payload token a dropped-file name (lower case).
    pub file_extensions: Vec<String>,
    /// Parameter names whose values are account names (lower case).
    pub account_params: Vec<String>,
    /// Regexes whose first capture group is an account name created by a command.
    #[serde(default)]
    pub account_commands: Vec<String>,
    /// Tokens too common to prove anything (lower case).
    pub common_tokens: Vec<String>,
    /// Shortest token considered.
    pub min_token_len: usize,
    /// Tokens kept per request.
    pub max_tokens_per_request: usize,
}

impl MarkerDescriptor {
    /// The embedded starter descriptor.
    pub fn starter() -> Result<Self, NoveltyError> {
        Self::from_json(STARTER_DESCRIPTOR_JSON)
    }

    /// Parses and validates a descriptor.
    pub fn from_json(s: &str) -> Result<Self, NoveltyError> {
        let d: MarkerDescriptor = serde_json::from_str(s)?;
        d.validate()?;
        Ok(d)
    }

    /// Checks format, ranges, and that every pattern compiles.
    pub fn validate(&self) -> Result<(), NoveltyError> {
        if self.format != DESCRIPTOR_FORMAT {
            return Err(NoveltyError::Descriptor(format!(
                "format must be {DESCRIPTOR_FORMAT:?}, got {:?}",
                self.format
            )));
        }
        let l = &self.limits;
        if l.max_decode_layers > 16 || l.max_wrap_depth > 8 || l.max_field_scan == 0 {
            return Err(NoveltyError::Descriptor(
                "limits out of range (max_decode_layers <= 16, max_wrap_depth <= 8, max_field_scan > 0)".into(),
            ));
        }
        let bin = &self.binary;
        if bin.window_bytes > 4096
            || bin.entropy_window_bytes > 4096
            || (bin.entropy_window_bytes > 0 && bin.entropy_window_bytes < 256)
        {
            return Err(NoveltyError::Descriptor(
                "binary windows out of range (window_bytes <= 4096; entropy_window_bytes 0 or \
                 256..=4096)"
                    .into(),
            ));
        }
        let b = &self.body;
        if b.max_output > 64 * 1024 * 1024
            || b.max_codings > 8
            || b.max_chunks > 1 << 20
            || b.max_multipart_depth > 8
        {
            return Err(NoveltyError::Descriptor(
                "body limits out of range (max_output <= 64 MiB, max_codings <= 8, max_chunks <= \
                 2^20, max_multipart_depth <= 8)"
                    .into(),
            ));
        }
        self.compile().map(|_| ())
    }

    /// Compiles the patterns.
    pub fn compile(&self) -> Result<CompiledMarkers, NoveltyError> {
        CompiledMarkers::new(self.clone())
    }
}

/// A compiled serialisation marker.
#[derive(Clone, Debug)]
pub struct CompiledSerial {
    /// Marker id.
    pub id: String,
    /// Marker label.
    pub label: String,
    /// Magic byte prefixes.
    pub magic: Vec<Vec<u8>>,
    /// Textual markers.
    pub text: Vec<Regex>,
    /// Strength of a match.
    pub strength: f64,
}

/// A compiled injection marker.
#[derive(Clone, Debug)]
pub struct CompiledPattern {
    /// Pattern id.
    pub id: String,
    /// Pattern label.
    pub label: String,
    /// Injection family.
    pub family: InjectionFamily,
    /// Compiled regex.
    pub regex: Regex,
    /// Strength of a match.
    pub strength: f64,
}

/// A compiled labelled pattern.
#[derive(Clone, Debug)]
pub struct CompiledLabelled {
    /// Pattern id.
    pub id: String,
    /// Pattern label.
    pub label: String,
    /// Compiled regex.
    pub regex: Regex,
}

/// The descriptor with every pattern compiled and every list turned into a set.
#[derive(Clone, Debug)]
pub struct CompiledMarkers {
    /// The source descriptor.
    pub desc: MarkerDescriptor,
    /// Traversal patterns.
    pub traversal: Vec<CompiledLabelled>,
    /// Serialisation markers.
    pub serial: Vec<CompiledSerial>,
    /// Injection patterns.
    pub injection: Vec<CompiledPattern>,
    /// Extra encoding patterns.
    pub encoding_patterns: Vec<CompiledLabelled>,
    /// Account-creation commands (capture group 1: the account).
    pub account_commands: Vec<Regex>,
    /// Hop-by-hop header names.
    pub hop_by_hop: BTreeSet<String>,
    /// End-to-end headers that must not be listed in Connection.
    pub sensitive_end_to_end: BTreeSet<String>,
    /// Headers that must appear once.
    pub singleton: BTreeSet<String>,
    /// Known request methods (upper case).
    pub known_methods: BTreeSet<String>,
    /// Protocols whose units are text.
    pub text_protocols: BTreeSet<String>,
    /// File extensions worth tracking as dropped files.
    pub file_extensions: BTreeSet<String>,
    /// Parameter names that carry an account.
    pub account_params: BTreeSet<String>,
    /// Tokens too common to echo-match.
    pub common_tokens: BTreeSet<String>,
}

/// Compiles one descriptor regex: bytes, ASCII-only classes, case-insensitive, size-limited.
pub fn compile_regex(p: &str) -> Result<Regex, NoveltyError> {
    RegexBuilder::new(p)
        .case_insensitive(true)
        .unicode(false)
        .size_limit(1 << 20)
        .dfa_size_limit(4 << 20)
        .build()
        .map_err(|e| NoveltyError::Descriptor(format!("pattern {p:?}: {e}")))
}

fn strength_ok(id: &str, s: f64) -> Result<(), NoveltyError> {
    if (0.0..=1.0).contains(&s) {
        Ok(())
    } else {
        Err(NoveltyError::Descriptor(format!(
            "{id}: strength {s} outside 0..1"
        )))
    }
}

fn set(v: &[String]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_ascii_lowercase()).collect()
}

fn labelled(v: &[LabelledPattern]) -> Result<Vec<CompiledLabelled>, NoveltyError> {
    v.iter()
        .map(|p| {
            Ok(CompiledLabelled {
                id: p.id.clone(),
                label: p.label.clone(),
                regex: compile_regex(&p.regex)?,
            })
        })
        .collect()
}

fn parse_hex(id: &str, h: &str) -> Result<Vec<u8>, NoveltyError> {
    let b = h.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return Err(NoveltyError::Descriptor(format!("{id}: bad magic {h:?}")));
    }
    crate::decode::hex_decode_prefix(b, b.len() / 2)
        .filter(|v| v.len() == b.len() / 2)
        .ok_or_else(|| NoveltyError::Descriptor(format!("{id}: bad magic {h:?}")))
}

impl CompiledMarkers {
    fn new(desc: MarkerDescriptor) -> Result<Self, NoveltyError> {
        let traversal = labelled(&desc.traversal.patterns)?;
        let mut serial = Vec::new();
        for m in &desc.serialisation {
            strength_ok(&m.id, m.strength)?;
            let magic = m
                .magic_hex
                .iter()
                .map(|h| parse_hex(&m.id, h))
                .collect::<Result<Vec<_>, _>>()?;
            let text = m
                .text
                .iter()
                .map(|p| compile_regex(p))
                .collect::<Result<Vec<_>, _>>()?;
            serial.push(CompiledSerial {
                id: m.id.clone(),
                label: m.label.clone(),
                magic,
                text,
                strength: m.strength,
            });
        }
        let mut injection = Vec::new();
        for m in &desc.injection {
            strength_ok(&m.id, m.strength)?;
            injection.push(CompiledPattern {
                id: m.id.clone(),
                label: m.label.clone(),
                family: m.family,
                regex: compile_regex(&m.regex)?,
                strength: m.strength,
            });
        }
        for (k, v) in desc
            .encoding
            .strength
            .iter()
            .chain(desc.headers.strength.iter())
            .chain(desc.protocol.anomaly_strength.iter())
        {
            strength_ok(k, *v)?;
        }
        for k in desc.protocol.anomaly_strength.keys() {
            if anomaly_kind_from_name(k).is_none() {
                return Err(NoveltyError::Descriptor(format!(
                    "unknown parser anomaly {k:?}"
                )));
            }
        }
        let encoding_patterns = labelled(&desc.encoding.patterns)?;
        let account_commands = desc
            .follow_up
            .account_commands
            .iter()
            .map(|p| compile_regex(p))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            traversal,
            serial,
            injection,
            encoding_patterns,
            account_commands,
            hop_by_hop: set(&desc.headers.hop_by_hop),
            sensitive_end_to_end: set(&desc.headers.sensitive_end_to_end),
            singleton: set(&desc.headers.singleton),
            known_methods: desc.protocol.known_methods.iter().cloned().collect(),
            text_protocols: set(&desc.binary.text_protocols),
            file_extensions: set(&desc.follow_up.file_extensions),
            account_params: set(&desc.follow_up.account_params),
            common_tokens: set(&desc.follow_up.common_tokens),
            desc,
        })
    }

    /// Scan limits.
    pub fn limits(&self) -> &ScanLimits {
        &self.desc.limits
    }

    /// True when `protocol` carries text units.
    pub fn is_text_protocol(&self, protocol: &str) -> bool {
        self.text_protocols.contains(&protocol.to_ascii_lowercase())
    }

    /// Strength configured for a parser anomaly (0 when absent).
    pub fn anomaly_strength(&self, kind: AnomalyKind) -> f64 {
        self.desc
            .protocol
            .anomaly_strength
            .get(anomaly_kind_name(kind))
            .copied()
            .unwrap_or(0.0)
    }

    /// Strength of a header anomaly (0 when absent).
    pub fn header_strength(&self, name: &str) -> f64 {
        self.desc.headers.strength.get(name).copied().unwrap_or(0.0)
    }

    /// Strength of an encoding trait (0 when absent).
    pub fn encoding_strength(&self, name: &str) -> f64 {
        self.desc
            .encoding
            .strength
            .get(name)
            .copied()
            .unwrap_or(0.0)
    }
}

/// Snake-case name of a parser anomaly (as in the descriptor).
pub fn anomaly_kind_name(k: AnomalyKind) -> &'static str {
    match k {
        AnomalyKind::LeadingEmptyLines => "leading_empty_lines",
        AnomalyKind::BareLf => "bare_lf",
        AnomalyKind::BareCr => "bare_cr",
        AnomalyKind::NoLineTerminator => "no_line_terminator",
        AnomalyKind::UnterminatedHeaders => "unterminated_headers",
        AnomalyKind::ExtraRequestLineTokens => "extra_request_line_tokens",
        AnomalyKind::TabInRequestLine => "tab_in_request_line",
        AnomalyKind::MissingVersion => "missing_version",
        AnomalyKind::UnusualVersion => "unusual_version",
        AnomalyKind::UnusualMethod => "unusual_method",
        AnomalyKind::EmptyTarget => "empty_target",
        AnomalyKind::RelativeTarget => "relative_target",
        AnomalyKind::AbsoluteFormTarget => "absolute_form_target",
        AnomalyKind::FragmentInTarget => "fragment_in_target",
        AnomalyKind::ObsFold => "obs_fold",
        AnomalyKind::MalformedHeaderLine => "malformed_header_line",
        AnomalyKind::WhitespaceBeforeColon => "whitespace_before_colon",
        AnomalyKind::EmptyHeaderName => "empty_header_name",
        AnomalyKind::IllegalHeaderNameChar => "illegal_header_name_char",
        AnomalyKind::ControlCharInHeaderValue => "control_char_in_header_value",
        AnomalyKind::NulByte => "nul_byte",
        AnomalyKind::HeadersTruncated => "headers_truncated",
        AnomalyKind::QueryTruncated => "query_truncated",
    }
}

/// Inverse of [`anomaly_kind_name`].
pub fn anomaly_kind_from_name(s: &str) -> Option<AnomalyKind> {
    use AnomalyKind::*;
    [
        LeadingEmptyLines,
        BareLf,
        BareCr,
        NoLineTerminator,
        UnterminatedHeaders,
        ExtraRequestLineTokens,
        TabInRequestLine,
        MissingVersion,
        UnusualVersion,
        UnusualMethod,
        EmptyTarget,
        RelativeTarget,
        AbsoluteFormTarget,
        FragmentInTarget,
        ObsFold,
        MalformedHeaderLine,
        WhitespaceBeforeColon,
        EmptyHeaderName,
        IllegalHeaderNameChar,
        ControlCharInHeaderValue,
        NulByte,
        HeadersTruncated,
        QueryTruncated,
    ]
    .into_iter()
    .find(|k| anomaly_kind_name(*k) == s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_descriptor_loads_and_round_trips() {
        let d = MarkerDescriptor::starter().unwrap();
        assert_eq!(d.format, DESCRIPTOR_FORMAT);
        assert!(d.provenance.to_lowercase().contains("heuristic"));
        let json = serde_json::to_string(&d).unwrap();
        let back = MarkerDescriptor::from_json(&json).unwrap();
        assert_eq!(back, d);
        let c = d.compile().unwrap();
        assert!(!c.injection.is_empty());
        assert!(!c.serial.is_empty());
        assert!(!c.traversal.is_empty());
    }

    #[test]
    fn rejects_bad_descriptors() {
        let mut d = MarkerDescriptor::starter().unwrap();
        d.format = "other".into();
        assert!(d.validate().is_err());
        let mut d = MarkerDescriptor::starter().unwrap();
        d.injection[0].regex = "(".into();
        assert!(d.validate().is_err());
        let mut d = MarkerDescriptor::starter().unwrap();
        d.serialisation[0].magic_hex = vec!["abc".into()];
        assert!(d.validate().is_err());
        let mut d = MarkerDescriptor::starter().unwrap();
        d.injection[0].strength = 2.0;
        assert!(d.validate().is_err());
        let mut d = MarkerDescriptor::starter().unwrap();
        d.protocol.anomaly_strength.insert("nope".into(), 0.1);
        assert!(d.validate().is_err());
    }

    #[test]
    fn anomaly_names_round_trip() {
        for s in [
            "bare_lf",
            "nul_byte",
            "query_truncated",
            "control_char_in_header_value",
        ] {
            let k = anomaly_kind_from_name(s).unwrap();
            assert_eq!(anomaly_kind_name(k), s);
        }
    }
}
