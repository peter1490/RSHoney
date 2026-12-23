//! Input model: one request observed on a decoy, with the context the caller supplies.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::http::{HttpLimits, HttpView, parse_http};

/// Milliseconds since the Unix epoch. The engine never reads a clock: time arrives with each
/// observation and with [`crate::Engine::tick`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Millis(pub u64);

impl Millis {
    /// Current wall-clock time of `env`.
    pub fn from_env(env: &dyn Env) -> Self {
        Self::from_system_time(env.now())
    }

    /// Converts a [`SystemTime`] (0 before the epoch, saturating far in the future).
    pub fn from_system_time(t: SystemTime) -> Self {
        let ms = t
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self(ms)
    }

    /// Milliseconds from `earlier` to `self` (0 if `earlier` is later).
    pub fn since(self, earlier: Millis) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// `self` plus `ms`, saturating.
    pub fn plus(self, ms: u64) -> Millis {
        Millis(self.0.saturating_add(ms))
    }
}

/// How the decoy's profile answered the request (docs/03 §9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteMatch {
    /// An exact route answered.
    Exact,
    /// A parametric route answered.
    Parametric,
    /// A class rule answered; `validated` when the rule passed the fidelity gate.
    ClassRule {
        /// The rule passed the fidelity gate.
        validated: bool,
    },
    /// No route and no validated class rule: a miss.
    Miss,
    /// The caller does not know (non-HTTP protocols, replays).
    #[default]
    Unknown,
}

/// Source classes of docs/06 §4.4, as decided by earlier pipeline stages.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Known research or census scanner.
    ResearchScanner,
    /// The team's own tooling.
    OwnTooling,
    /// Commodity botnet or mass scanner.
    CommodityBot,
    /// Sprays published exploits widely.
    ExploitSprayer,
    /// A human operating interactively.
    HandsOnOperator,
    /// Activity aimed at this organisation.
    Targeted,
    /// Not classified.
    #[default]
    Unknown,
}

impl SourceClass {
    /// All classes, in declaration order.
    pub const ALL: [SourceClass; 7] = [
        SourceClass::ResearchScanner,
        SourceClass::OwnTooling,
        SourceClass::CommodityBot,
        SourceClass::ExploitSprayer,
        SourceClass::HandsOnOperator,
        SourceClass::Targeted,
        SourceClass::Unknown,
    ];

    /// Index into [`SourceClass::ALL`].
    pub fn index(self) -> usize {
        match self {
            SourceClass::ResearchScanner => 0,
            SourceClass::OwnTooling => 1,
            SourceClass::CommodityBot => 2,
            SourceClass::ExploitSprayer => 3,
            SourceClass::HandsOnOperator => 4,
            SourceClass::Targeted => 5,
            SourceClass::Unknown => 6,
        }
    }

    /// Snake-case name.
    pub fn name(self) -> &'static str {
        match self {
            SourceClass::ResearchScanner => "research_scanner",
            SourceClass::OwnTooling => "own_tooling",
            SourceClass::CommodityBot => "commodity_bot",
            SourceClass::ExploitSprayer => "exploit_sprayer",
            SourceClass::HandsOnOperator => "hands_on_operator",
            SourceClass::Targeted => "targeted",
            SourceClass::Unknown => "unknown",
        }
    }
}

/// Context supplied by the caller (farm and earlier pipeline stages).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationContext {
    /// Decoy identifier.
    pub decoy: String,
    /// Product of the profile, for example `vendor-vpn`.
    pub product: String,
    /// Version of the profile's reference build.
    #[serde(default)]
    pub version: Option<String>,
    /// The surface answers without authentication.
    #[serde(default)]
    pub pre_auth: bool,
    /// The profile is an edge device (VPN, firewall, gateway).
    #[serde(default)]
    pub edge_device: bool,
    /// How the profile answered.
    #[serde(default)]
    pub route: RouteMatch,
    /// Identifiers of signatures other stages matched (vuln packs, IDS rules, scanner templates).
    #[serde(default)]
    pub signatures: Vec<String>,
    /// Source address.
    pub source: IpAddr,
    /// Class decided by earlier stages.
    #[serde(default)]
    pub source_class: SourceClass,
    /// Session identifier.
    pub session: String,
    /// Protocol operation for non-HTTP protocols (`smb2.create`, `ssh.kexinit`…).
    #[serde(default)]
    pub operation: Option<String>,
    /// User name of an authentication attempt carried by this request, if any.
    #[serde(default)]
    pub credential_user: Option<String>,
}

impl Default for ObservationContext {
    fn default() -> Self {
        Self {
            decoy: String::new(),
            product: String::new(),
            version: None,
            pre_auth: false,
            edge_device: false,
            route: RouteMatch::Unknown,
            signatures: Vec::new(),
            source: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            source_class: SourceClass::Unknown,
            session: String::new(),
            operation: None,
            credential_user: None,
        }
    }
}

/// One request (or protocol unit) observed on a decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Caller's event identifier.
    pub id: String,
    /// When it was observed.
    pub at: Millis,
    /// Lower-case protocol name: `http`, `smtp`, `smb`…
    pub protocol: String,
    /// The request bytes exactly as received (base64 in JSON).
    #[serde(with = "crate::b64serde::bytes")]
    pub raw: Bytes,
    /// Caller context.
    pub context: ObservationContext,
    /// The caller left part of the request out of `raw` (its own size cap). The request
    /// counts as not analysed in full.
    #[serde(default)]
    pub cut: bool,
}

impl Observation {
    /// An observation with default context.
    pub fn new(
        id: impl Into<String>,
        at: Millis,
        protocol: impl Into<String>,
        raw: impl Into<Bytes>,
        context: ObservationContext,
    ) -> Self {
        Self {
            id: id.into(),
            at,
            protocol: protocol.into(),
            raw: raw.into(),
            context,
            cut: false,
        }
    }

    /// True when the protocol is HTTP/1.x (the parsed view is available).
    pub fn is_http(&self) -> bool {
        is_http_protocol(&self.protocol)
    }

    /// The tolerant HTTP view of the raw bytes, when the protocol is HTTP.
    pub fn http_view(&self, limits: &HttpLimits) -> Option<HttpView> {
        self.is_http().then(|| parse_http(&self.raw, limits))
    }
}

/// True for protocol names this crate parses as HTTP/1.x.
pub fn is_http_protocol(p: &str) -> bool {
    ["http", "https", "http/1.0", "http/1.1"]
        .iter()
        .any(|n| p.eq_ignore_ascii_case(n))
}
