//! The evidence model: observations, typed evidence items, canonical values.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::{EventRef, SourceId, Timestamp, ValueDigest};

/// The five classes of link evidence, in decreasing strength (docs/06 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// A secret handed to one source and used by another.
    Honeytoken,
    /// Same payload, webshell secret, callback, dropped file.
    Artifact,
    /// Rare client fingerprints, in combination.
    Fingerprint,
    /// Same request or command sequence and timing.
    Behaviour,
    /// Same small network, autonomous system, hosting pattern. Never sufficient alone.
    Infrastructure,
}

impl EvidenceClass {
    /// All classes, strongest first.
    pub const ALL: [EvidenceClass; 5] = [
        EvidenceClass::Honeytoken,
        EvidenceClass::Artifact,
        EvidenceClass::Fingerprint,
        EvidenceClass::Behaviour,
        EvidenceClass::Infrastructure,
    ];

    /// Position in [`EvidenceClass::ALL`].
    pub const fn rank(self) -> usize {
        match self {
            EvidenceClass::Honeytoken => 0,
            EvidenceClass::Artifact => 1,
            EvidenceClass::Fingerprint => 2,
            EvidenceClass::Behaviour => 3,
            EvidenceClass::Infrastructure => 4,
        }
    }

    /// Human-readable name.
    pub const fn label(self) -> &'static str {
        match self {
            EvidenceClass::Honeytoken => "honeytoken",
            EvidenceClass::Artifact => "artifact",
            EvidenceClass::Fingerprint => "fingerprint",
            EvidenceClass::Behaviour => "behaviour",
            EvidenceClass::Infrastructure => "infrastructure",
        }
    }
}

/// The fine-grained kind of an evidence item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A honeytoken was handed to this source. Value: the token (or its identifier).
    HoneytokenIssued,
    /// This source used a honeytoken. Value: the same token value as when issued.
    HoneytokenUsed,
    /// Hash of a payload (request body, dropped file, fetched stage). Hex, any algorithm.
    PayloadHash,
    /// A webshell password, as a **keyed hash** computed by the pipeline (never clear text).
    WebshellSecret,
    /// A callback or command-and-control address (`ip` or `ip:port`).
    CallbackAddress,
    /// A callback or command-and-control domain.
    CallbackDomain,
    /// Name of a dropped file (the base name is kept).
    DroppedFileName,
    /// TLS client hello fingerprint (JA3, JA4).
    TlsClient,
    /// SSH client fingerprint (HASSH, version string).
    SshClient,
    /// HTTP/2 client fingerprint (settings, window, priority, pseudo-header order).
    Http2Client,
    /// HTTP/1 header order and casing.
    HttpHeaderOrder,
    /// TCP client fingerprint (initial options and window).
    TcpClient,
    /// Identified tool (scanner, exploit framework, custom implant family).
    ToolIdentity,
    /// An ordered request or command sequence with inter-arrival timing.
    Behaviour,
    /// Derived: one locality-sensitive band of a behaviour sketch. Not accepted as input.
    BehaviourBand,
    /// Derived: one position of a behaviour sketch; its population estimates how common
    /// that part of the behaviour is. Not accepted as input.
    BehaviourHash,
    /// A source address.
    Address,
    /// A network prefix (`198.51.100.0/24`).
    Network,
    /// An autonomous system number.
    AutonomousSystem,
    /// Hosting class: `residential`, `hosting`, `vpn`, `tor`, `mobile`…
    HostingClass,
}

impl EvidenceKind {
    /// The class this kind belongs to.
    pub const fn class(self) -> EvidenceClass {
        use EvidenceKind::*;
        match self {
            HoneytokenIssued | HoneytokenUsed => EvidenceClass::Honeytoken,
            PayloadHash | WebshellSecret | CallbackAddress | CallbackDomain | DroppedFileName => {
                EvidenceClass::Artifact
            }
            TlsClient | SshClient | Http2Client | HttpHeaderOrder | TcpClient | ToolIdentity => {
                EvidenceClass::Fingerprint
            }
            Behaviour | BehaviourBand | BehaviourHash => EvidenceClass::Behaviour,
            Address | Network | AutonomousSystem | HostingClass => EvidenceClass::Infrastructure,
        }
    }

    /// Domain-separation label for digests. Issued and used honeytokens share one, so the
    /// same token has the same digest in both roles.
    pub(crate) const fn domain(self) -> &'static str {
        use EvidenceKind::*;
        match self {
            HoneytokenIssued | HoneytokenUsed => "honeytoken",
            PayloadHash => "payload_hash",
            WebshellSecret => "webshell_secret",
            CallbackAddress => "callback_address",
            CallbackDomain => "callback_domain",
            DroppedFileName => "dropped_file_name",
            TlsClient => "tls_client",
            SshClient => "ssh_client",
            Http2Client => "http2_client",
            HttpHeaderOrder => "http_header_order",
            TcpClient => "tcp_client",
            ToolIdentity => "tool_identity",
            Behaviour => "behaviour",
            BehaviourBand => "behaviour_band",
            BehaviourHash => "behaviour_hash",
            Address => "address",
            Network => "network",
            AutonomousSystem => "autonomous_system",
            HostingClass => "hosting_class",
        }
    }

    /// Human-readable name.
    pub const fn label(self) -> &'static str {
        use EvidenceKind::*;
        match self {
            HoneytokenIssued => "honeytoken issued",
            HoneytokenUsed => "honeytoken used",
            PayloadHash => "payload hash",
            WebshellSecret => "webshell secret",
            CallbackAddress => "callback address",
            CallbackDomain => "callback domain",
            DroppedFileName => "dropped file name",
            TlsClient => "TLS client fingerprint",
            SshClient => "SSH client fingerprint",
            Http2Client => "HTTP/2 client fingerprint",
            HttpHeaderOrder => "HTTP header order",
            TcpClient => "TCP client fingerprint",
            ToolIdentity => "tool identity",
            Behaviour => "behaviour sequence",
            BehaviourBand => "behaviour sketch band",
            BehaviourHash => "behaviour sketch position",
            Address => "address",
            Network => "network",
            AutonomousSystem => "autonomous system",
            HostingClass => "hosting class",
        }
    }

    /// Kinds whose values generate candidate pairs. Infrastructure only amplifies links that
    /// other evidence proposes, so it never generates candidates.
    pub(crate) const fn generates_candidates(self) -> bool {
        !matches!(self.class(), EvidenceClass::Infrastructure)
            && !matches!(self, Self::Behaviour | Self::BehaviourHash)
    }

    /// Evidence classes that are evicted first when a source reaches its evidence cap.
    pub(crate) const fn is_weak(self) -> bool {
        matches!(
            self.class(),
            EvidenceClass::Infrastructure | EvidenceClass::Fingerprint | EvidenceClass::Behaviour
        )
    }
}

/// Raw bytes of an evidence value. Serialised as a JSON string when valid UTF-8, otherwise
/// as `{"hex": "…"}`; both forms are accepted on input.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Value(pub Vec<u8>);

impl Value {
    /// Wraps raw bytes.
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self(b.into())
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self(s.into_bytes())
    }
}

impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Self(b)
    }
}

impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Self(b.to_vec())
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Value({})", display_value(&self.0, 64))
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => s.serialize_str(text),
            Err(_) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("hex", &hex::encode(&self.0))?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Text(String),
            Hex { hex: String },
        }
        match Repr::deserialize(d)? {
            Repr::Text(s) => Ok(Self(s.into_bytes())),
            Repr::Hex { hex } => hex::decode(hex.as_bytes())
                .map(Self)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// Input for a behaviour item: an ordered sequence (request lines, paths, commands) and the
/// gaps between consecutive elements.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviourInput {
    /// Ordered elements, already normalised by the caller (for example method and path).
    pub sequence: Vec<Value>,
    /// Milliseconds between consecutive elements (may be empty).
    #[serde(default)]
    pub inter_arrival_ms: Vec<u64>,
}

/// One item of evidence about a source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// What the value is.
    pub kind: EvidenceKind,
    /// The value as observed; canonicalised by the crate (see [`canonical_value`]).
    #[serde(default)]
    pub value: Value,
    /// For fingerprints: externally estimated share of all traffic showing this fingerprint
    /// (0–1), from a fingerprint database. Common fingerprints contribute nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_frequency: Option<f64>,
    /// For [`EvidenceKind::Behaviour`]: the sequence and timing (`value` is ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behaviour: Option<BehaviourInput>,
    /// When the evidence was observed.
    pub at: Timestamp,
    /// The pipeline event it came from.
    #[serde(default)]
    pub event: EventRef,
}

impl EvidenceItem {
    /// A plain item.
    pub fn new(
        kind: EvidenceKind,
        value: impl Into<Value>,
        at: Timestamp,
        event: EventRef,
    ) -> Self {
        Self {
            kind,
            value: value.into(),
            prior_frequency: None,
            behaviour: None,
            at,
            event,
        }
    }

    /// A fingerprint with an optional external frequency estimate.
    pub fn fingerprint(
        kind: EvidenceKind,
        value: impl Into<Value>,
        prior_frequency: Option<f64>,
        at: Timestamp,
        event: EventRef,
    ) -> Self {
        Self {
            prior_frequency,
            ..Self::new(kind, value, at, event)
        }
    }

    /// A behaviour item.
    pub fn behaviour(
        sequence: Vec<Value>,
        inter_arrival_ms: Vec<u64>,
        at: Timestamp,
        event: EventRef,
    ) -> Self {
        Self {
            behaviour: Some(BehaviourInput {
                sequence,
                inter_arrival_ms,
            }),
            ..Self::new(EvidenceKind::Behaviour, Value::default(), at, event)
        }
    }

    /// Address and network items for `ip`, with the network at the given prefix lengths.
    pub fn infrastructure_from_ip(
        ip: IpAddr,
        v4_prefix: u8,
        v6_prefix: u8,
        at: Timestamp,
        event: EventRef,
    ) -> [Self; 2] {
        let ip = normalise_ip(ip);
        let net = network_of(ip, v4_prefix, v6_prefix);
        [
            Self::new(EvidenceKind::Address, ip.to_string(), at, event.clone()),
            Self::new(EvidenceKind::Network, net, at, event),
        ]
    }
}

/// Exploit stage reached (docs/06 §4.3), in increasing order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Probing whether the target is vulnerable.
    Check,
    /// The exploit was triggered.
    Trigger,
    /// A payload was delivered.
    PayloadDelivery,
    /// The payload executed.
    Execution,
    /// Hands-on interactive use.
    Interactive,
}

/// Source class (docs/06 §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Published research scanner.
    ResearchScanner,
    /// Our own tooling.
    OwnTooling,
    /// High volume, one behaviour, known tool.
    CommodityBot,
    /// One exploit, many targets, automatic follow-up.
    ExploitSprayer,
    /// Irregular timing, adapts to responses, interactive.
    HandsOnOperator,
    /// Only touches branded decoys, organisation-specific names.
    Targeted,
    /// Not classified (also used for unknown values on input).
    #[serde(other)]
    Unknown,
}

/// Behavioural signals the pipeline derived for an observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signals {
    /// The source changed what it sent in reaction to a response.
    #[serde(default)]
    pub reacted_to_response: bool,
    /// The source removed files, logs or history.
    #[serde(default)]
    pub cleanup: bool,
    /// Interactive commands were typed.
    #[serde(default)]
    pub interactive: bool,
}

/// What a source did, as attributed by the pipeline. Feeds campaigns and profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    /// Products targeted (profile names, `fortinet-fortigate`).
    #[serde(default)]
    pub products: Vec<String>,
    /// Vulnerability identifiers (`CVE-2024-21762`).
    #[serde(default)]
    pub vulns: Vec<String>,
    /// Decoy groups touched.
    #[serde(default)]
    pub decoy_groups: Vec<String>,
    /// ATT&CK technique identifiers.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// Tools identified.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Payload or malware families.
    #[serde(default)]
    pub payload_families: Vec<String>,
    /// Furthest stage reached.
    #[serde(default)]
    pub stage: Option<Stage>,
    /// Source class assigned by attribution.
    #[serde(default)]
    pub source_class: Option<SourceClass>,
    /// Keyed hashes of attempted credentials (user name and password pair), for word-list
    /// overlap. Never clear text.
    #[serde(default)]
    pub credentials: Vec<Value>,
    /// Behavioural signals.
    #[serde(default)]
    pub signals: Signals,
}

/// Everything the pipeline learned about one source from one session or batch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    /// The source.
    pub source: SourceId,
    /// When it happened (event time).
    pub at: Timestamp,
    /// The session or event this observation summarises.
    #[serde(default)]
    pub event: EventRef,
    /// Typed evidence items.
    #[serde(default)]
    pub items: Vec<EvidenceItem>,
    /// Attributed activity, if any.
    #[serde(default)]
    pub activity: Option<Activity>,
}

impl Observation {
    /// An observation with no items.
    pub fn new(source: SourceId, at: Timestamp) -> Self {
        Self {
            source,
            at,
            event: EventRef::default(),
            items: Vec::new(),
            activity: None,
        }
    }

    /// Adds an item stamped with the observation time and event.
    pub fn with(mut self, kind: EvidenceKind, value: impl Into<Value>) -> Self {
        let item = EvidenceItem::new(kind, value, self.at, self.event.clone());
        self.items.push(item);
        self
    }

    /// Adds a fingerprint with an external frequency estimate.
    pub fn with_fingerprint(
        mut self,
        kind: EvidenceKind,
        value: impl Into<Value>,
        prior_frequency: Option<f64>,
    ) -> Self {
        let item =
            EvidenceItem::fingerprint(kind, value, prior_frequency, self.at, self.event.clone());
        self.items.push(item);
        self
    }

    /// Adds a behaviour item.
    pub fn with_behaviour<V: Into<Value>>(
        mut self,
        sequence: impl IntoIterator<Item = V>,
        inter_arrival_ms: Vec<u64>,
    ) -> Self {
        let seq = sequence.into_iter().map(Into::into).collect();
        let item = EvidenceItem::behaviour(seq, inter_arrival_ms, self.at, self.event.clone());
        self.items.push(item);
        self
    }

    /// Adds address and network items for `ip` (/24 for IPv4, /48 for IPv6).
    pub fn with_ip(mut self, ip: IpAddr) -> Self {
        let items = EvidenceItem::infrastructure_from_ip(ip, 24, 48, self.at, self.event.clone());
        self.items.extend(items);
        self
    }

    /// Sets the activity.
    pub fn with_activity(mut self, activity: Activity) -> Self {
        self.activity = Some(activity);
        self
    }
}

/// IPv4-mapped IPv6 addresses become IPv4.
fn normalise_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn mask_ip(ip: IpAddr, prefix: u8) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(v4) => {
            let p = prefix.min(32);
            let bits = u32::from(v4);
            let mask = if p == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(p))
            };
            (IpAddr::V4((bits & mask).into()), p)
        }
        IpAddr::V6(v6) => {
            let p = prefix.min(128);
            let bits = u128::from(v6);
            let mask = if p == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(p))
            };
            (IpAddr::V6((bits & mask).into()), p)
        }
    }
}

fn network_of(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> String {
    let prefix = if ip.is_ipv4() { v4_prefix } else { v6_prefix };
    let (net, p) = mask_ip(ip, prefix);
    format!("{net}/{p}")
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    b.trim_ascii()
}

/// Canonical form of a value for matching: trims, lower-cases where case carries no
/// meaning, normalises addresses and networks, keeps base names of files. `None` when the
/// canonical value is empty (an empty value would link everybody).
pub fn canonical_value(kind: EvidenceKind, raw: &[u8]) -> Option<Vec<u8>> {
    use EvidenceKind::*;
    let out: Vec<u8> = match kind {
        HoneytokenIssued | HoneytokenUsed | WebshellSecret | Behaviour | BehaviourBand
        | BehaviourHash => raw.to_vec(),
        PayloadHash | TlsClient | ToolIdentity | HostingClass => {
            trim_ascii(raw).to_ascii_lowercase()
        }
        CallbackDomain => {
            let t = trim_ascii(raw).to_ascii_lowercase();
            let mut t: &[u8] = &t;
            while let [rest @ .., b'.'] = t {
                t = rest;
            }
            t.to_vec()
        }
        CallbackAddress => {
            let t = trim_ascii(raw);
            match std::str::from_utf8(t) {
                Ok(s) => {
                    if let Ok(sa) = s.parse::<SocketAddr>() {
                        SocketAddr::new(normalise_ip(sa.ip()), sa.port())
                            .to_string()
                            .into_bytes()
                    } else if let Ok(ip) = s.parse::<IpAddr>() {
                        normalise_ip(ip).to_string().into_bytes()
                    } else {
                        s.to_ascii_lowercase().into_bytes()
                    }
                }
                Err(_) => t.to_vec(),
            }
        }
        DroppedFileName => {
            let t = trim_ascii(raw);
            let base = t.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(t);
            base.to_vec()
        }
        SshClient | Http2Client | HttpHeaderOrder | TcpClient => trim_ascii(raw).to_vec(),
        Address => {
            let t = trim_ascii(raw);
            match std::str::from_utf8(t)
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                Some(ip) => normalise_ip(ip).to_string().into_bytes(),
                None => t.to_vec(),
            }
        }
        Network => {
            let t = trim_ascii(raw);
            let parsed = std::str::from_utf8(t).ok().and_then(|s| {
                let (ip, len) = s.split_once('/')?;
                let ip = normalise_ip(ip.parse::<IpAddr>().ok()?);
                let len = len.parse::<u8>().ok()?;
                let (net, p) = mask_ip(ip, len);
                Some(format!("{net}/{p}"))
            });
            match parsed {
                Some(s) => s.into_bytes(),
                None => t.to_vec(),
            }
        }
        AutonomousSystem => {
            let t = trim_ascii(raw);
            let digits = t
                .strip_prefix(b"AS")
                .or_else(|| t.strip_prefix(b"as"))
                .unwrap_or(t);
            match std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
            {
                Some(n) => n.to_string().into_bytes(),
                None => t.to_vec(),
            }
        }
    };
    if out.is_empty() { None } else { Some(out) }
}

/// Digest of a canonical value.
pub(crate) fn value_digest(kind: EvidenceKind, canonical: &[u8]) -> ValueDigest {
    ValueDigest::of(kind.domain(), &[canonical])
}

/// A short, printable rendering of attacker-controlled bytes: text with control characters
/// escaped, or hex when the bytes are not UTF-8. At most `max` characters plus an ellipsis.
pub fn display_value(raw: &[u8], max: usize) -> String {
    let mut out = String::new();
    match std::str::from_utf8(raw) {
        Ok(s) => {
            let mut count = 0usize;
            for ch in s.chars() {
                if count >= max {
                    out.push('…');
                    return out;
                }
                if ch.is_control() {
                    for e in ch.escape_default() {
                        out.push(e);
                    }
                } else {
                    out.push(ch);
                }
                count = count.saturating_add(1);
            }
        }
        Err(_) => {
            out.push_str("0x");
            let take = (max / 2).max(1);
            let shown = raw.get(..take.min(raw.len())).unwrap_or(raw);
            out.push_str(&hex::encode(shown));
            if shown.len() < raw.len() {
                out.push('…');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(kind: EvidenceKind, s: &str) -> String {
        String::from_utf8(canonical_value(kind, s.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn canonicalisation() {
        use EvidenceKind::*;
        assert_eq!(c(PayloadHash, "  ABCDEF \n"), "abcdef");
        assert_eq!(c(CallbackDomain, "Evil.Example.."), "evil.example");
        assert_eq!(
            c(CallbackAddress, "[::ffff:192.0.2.1]:443"),
            "192.0.2.1:443"
        );
        assert_eq!(c(Address, "::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(c(Network, "192.0.2.77/24"), "192.0.2.0/24");
        assert_eq!(c(Network, "2001:db8::1/32"), "2001:db8::/32");
        assert_eq!(c(AutonomousSystem, "AS64500"), "64500");
        assert_eq!(c(DroppedFileName, "/tmp/x/kworker.sh"), "kworker.sh");
        assert_eq!(c(DroppedFileName, "C:\\Temp\\a.exe"), "a.exe");
        assert_eq!(c(SshClient, "SSH-2.0-Go"), "SSH-2.0-Go");
        assert!(canonical_value(PayloadHash, b"   ").is_none());
        assert!(canonical_value(CallbackDomain, b"...").is_none());
        assert!(canonical_value(HoneytokenUsed, b"").is_none());
        // Invalid UTF-8 survives untouched where it can.
        assert_eq!(
            canonical_value(Address, &[0xff, 0xfe]).unwrap(),
            vec![0xff, 0xfe]
        );
    }

    #[test]
    fn display_escapes_and_truncates() {
        assert_eq!(display_value(b"a\nb", 10), "a\\nb");
        assert_eq!(display_value(b"abcdef", 3), "abc…");
        assert_eq!(display_value(&[0xff, 0x00, 0x01], 2), "0xff…");
    }

    #[test]
    fn value_serde_round_trips_bytes() {
        let v = Value(vec![0xff, 0x00]);
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(json, r#"{"hex":"ff00"}"#);
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), v);
        let t: Value = serde_json::from_str("\"abc\"").unwrap();
        assert_eq!(t.as_bytes(), b"abc");
    }

    #[test]
    fn infrastructure_helper() {
        let ip: IpAddr = "203.0.113.57".parse().unwrap();
        let [a, n] =
            EvidenceItem::infrastructure_from_ip(ip, 24, 48, Timestamp(0), EventRef::default());
        assert_eq!(a.value.as_bytes(), b"203.0.113.57");
        assert_eq!(n.value.as_bytes(), b"203.0.113.0/24");
    }

    #[test]
    fn unknown_source_class_is_accepted() {
        let c: SourceClass = serde_json::from_str("\"martian\"").unwrap();
        assert_eq!(c, SourceClass::Unknown);
    }
}
