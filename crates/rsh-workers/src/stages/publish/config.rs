//! `stages.publish` configuration: destinations, the publication policy, the own estate,
//! state limits and delivery settings. Validated at registration (`rsh-workers --check`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;
use rsh_base::Env;
use rsh_core::ExposureClass;
use rsh_publish::delivery::LanePolicy;
use rsh_publish::net::Cidr;
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::sink::chat::{ChatConfig, ChatSink};
use rsh_publish::sink::file::{FileConfig, FileSink};
use rsh_publish::sink::intake::{IntakeConfig, IntakeSink};
use rsh_publish::sink::paging::{PagingConfig, PagingSink};
use rsh_publish::sink::syslog::{SyslogConfig, SyslogSink};
use rsh_publish::sink::webhook::{WebhookConfig, WebhookSink};
use rsh_publish::{
    AllowEntry, FeedCompiler, FeedPolicy, PublicSuffixList, PublicSuffixPolicy, SecretResolver,
    Sink,
};
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;

use super::NAME;

/// Traffic Light Protocol level, most permissive first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tlp {
    /// TLP:CLEAR.
    Clear,
    /// TLP:GREEN.
    Green,
    /// TLP:AMBER.
    Amber,
    /// TLP:AMBER+STRICT.
    AmberStrict,
    /// TLP:RED.
    Red,
}

impl Tlp {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Tlp::Clear => "clear",
            Tlp::Green => "green",
            Tlp::Amber => "amber",
            Tlp::AmberStrict => "amber_strict",
            Tlp::Red => "red",
        }
    }
}

/// What a destination receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemClass {
    /// Indicators, compiled under the destination's feed policy.
    Indicators,
    /// Alerts.
    Alerts,
}

/// The transport of a destination (rsh-publish sink configurations).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkConfig {
    /// HTTPS webhook, HMAC signed.
    Webhook(WebhookConfig),
    /// SIEM HTTP intake.
    Intake(IntakeConfig),
    /// Syslog over TCP or TLS.
    Syslog(SyslogConfig),
    /// Files for air-gapped export.
    File(FileConfig),
    /// Chat webhook.
    Chat(ChatConfig),
    /// Paging events API.
    Paging(PagingConfig),
}

impl SinkConfig {
    /// Destination name (the sink's own `name`).
    pub fn name(&self) -> &str {
        match self {
            SinkConfig::Webhook(c) => &c.name,
            SinkConfig::Intake(c) => &c.name,
            SinkConfig::Syslog(c) => &c.name,
            SinkConfig::File(c) => &c.name,
            SinkConfig::Chat(c) => &c.name,
            SinkConfig::Paging(c) => &c.name,
        }
    }

    /// The kind of channel, for sinks that can notify of an alert (files export, they do not
    /// notify).
    pub fn channel(&self) -> Option<&'static str> {
        match self {
            SinkConfig::Webhook(_) => Some("webhook"),
            SinkConfig::Intake(_) => Some("intake"),
            SinkConfig::Syslog(_) => Some("syslog"),
            SinkConfig::File(_) => None,
            SinkConfig::Chat(_) => Some("chat"),
            SinkConfig::Paging(_) => Some("paging"),
        }
    }

    /// Builds the sink (validates URLs, templates, directories; opens no connection).
    pub(super) fn build(
        &self,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Arc<dyn Sink>, String> {
        let e = |e: rsh_publish::sink::SinkConfigError| e.to_string();
        Ok(match self.clone() {
            SinkConfig::Webhook(c) => Arc::new(WebhookSink::new(c, resolver, env).map_err(e)?),
            SinkConfig::Intake(c) => Arc::new(IntakeSink::new(c, resolver, env).map_err(e)?),
            SinkConfig::Syslog(c) => Arc::new(SyslogSink::new(c, env).map_err(e)?),
            SinkConfig::File(c) => Arc::new(FileSink::new(c).map_err(e)?),
            SinkConfig::Chat(c) => Arc::new(ChatSink::new(c, resolver, env).map_err(e)?),
            SinkConfig::Paging(c) => Arc::new(PagingSink::new(c, resolver, env).map_err(e)?),
        })
    }
}

/// Publication rate cap per destination, in lane (event) time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RateCap {
    /// Most publications accepted per window.
    pub max_items: u64,
    /// Window length, seconds.
    pub window_secs: u64,
}

impl Default for RateCap {
    fn default() -> Self {
        Self {
            max_items: 1000,
            window_secs: 3600,
        }
    }
}

/// One destination. It exists only here: nothing in an event or a sample can name one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationConfig {
    /// Transport and address.
    pub sink: SinkConfig,
    /// What it receives.
    pub items: BTreeSet<ItemClass>,
    /// Most restrictive TLP it may receive.
    pub max_tlp: Tlp,
    /// Feed policy (rsh-publish guard rails); required with `indicators`.
    #[serde(default)]
    pub feed: Option<FeedPolicy>,
    /// Opsec filter applied to every item before it is queued.
    #[serde(default)]
    pub opsec: OpsecPolicy,
    /// Queue, batching, retry, breaker and rate limit of the delivery lane.
    #[serde(default)]
    pub lane: LanePolicy,
    /// Alerts below this severity are not sent here.
    #[serde(default)]
    pub min_severity: Option<rsh_publish::Severity>,
    /// Publication rate cap.
    #[serde(default)]
    pub rate: RateCap,
    /// Also write a signed evidence package of every export file (`file` sinks only; needs
    /// `stages.publish.packages`).
    #[serde(default)]
    pub package: bool,
}

/// TLP of an item by the exposure class of its decoys (the most restrictive wins).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlpPolicy {
    /// Lab decoys.
    pub lab: Tlp,
    /// Internal decoys.
    pub internal: Tlp,
    /// Branded internet-facing decoys.
    pub external_branded: Tlp,
    /// Unattributed internet-facing decoys.
    pub external_unattributed: Tlp,
    /// Exposure not known.
    pub unknown: Tlp,
}

impl Default for TlpPolicy {
    fn default() -> Self {
        Self {
            lab: Tlp::Red,
            internal: Tlp::Red,
            external_branded: Tlp::Amber,
            external_unattributed: Tlp::Green,
            unknown: Tlp::Red,
        }
    }
}

impl TlpPolicy {
    /// TLP for an exposure class.
    pub fn of(&self, e: Option<ExposureClass>) -> Tlp {
        match e {
            Some(ExposureClass::Lab) => self.lab,
            Some(ExposureClass::Internal) => self.internal,
            Some(ExposureClass::ExternalBranded) => self.external_branded,
            Some(ExposureClass::ExternalUnattributed) => self.external_unattributed,
            None => self.unknown,
        }
    }
}

/// Values refused wherever they appear.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DenyList {
    /// Addresses and networks (also URL hosts).
    pub networks: Vec<IpNet>,
    /// Domains and their subdomains (also URL hosts).
    pub domains: Vec<String>,
    /// Exact values, compared case-insensitively.
    pub values: Vec<String>,
    /// Substrings, compared case-insensitively (at least 4 characters).
    pub substrings: Vec<String>,
}

/// Minimum malware verdict before a sample's digests (and the URLs that served it) are
/// published.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MinVerdict {
    /// Suspicious or malicious.
    Suspicious,
    /// Malicious only.
    Malicious,
}

/// The publication policy applied before any destination.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    /// Exposure classes whose sessions may justify an indicator. `internal` and `lab` are
    /// refused: their sources are the organisation's own hosts.
    pub indicator_exposures: BTreeSet<ExposureClass>,
    /// TLP by exposure class.
    pub tlp: TlpPolicy,
    /// Lowest indicator confidence considered, in [0, 1].
    pub min_confidence: f64,
    /// An indicator last seen longer ago than this (lane time) is not published, seconds.
    pub max_age_secs: u64,
    /// Lifetime from the last sighting when a record has no expiry, seconds.
    pub default_ttl_secs: u64,
    /// Verdict a sample needs before its digests (and the URLs and domains that served it) are
    /// published. Default `malicious`: a `suspicious` verdict can rest on weak structure alone
    /// (a name that does not match the content).
    pub hash_min_verdict: MinVerdict,
    /// Transports whose source addresses can be forged: an address seen only over them is
    /// not an observation.
    pub spoofable_transports: BTreeSet<String>,
    /// Refused values.
    pub deny: DenyList,
    /// Allow-list entries added to every feed policy (rsh-publish `AllowEntry`).
    pub allow: Vec<AllowEntry>,
    /// Propose the source address of every closed session (the feed's guard rails then
    /// require an exploit stage or a honey credential on blocking feeds).
    pub session_addresses: bool,
    /// Confidence of a closed-session address, in [0, 1].
    pub session_address_confidence: f64,
    /// Record refused decisions too (accepted ones are always recorded).
    pub record_refusals: bool,
    /// Attach the triggering event to an alert (through the destination's opsec filter).
    pub alert_events: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            indicator_exposures: [
                ExposureClass::ExternalUnattributed,
                ExposureClass::ExternalBranded,
            ]
            .into_iter()
            .collect(),
            tlp: TlpPolicy::default(),
            min_confidence: 0.0,
            max_age_secs: 7 * 24 * 3600,
            default_ttl_secs: 7 * 24 * 3600,
            hash_min_verdict: MinVerdict::Malicious,
            spoofable_transports: std::iter::once("udp".to_owned()).collect(),
            deny: DenyList::default(),
            allow: Vec::new(),
            session_addresses: true,
            session_address_confidence: 0.7,
            record_refusals: true,
            alert_events: false,
        }
    }
}

/// The organisation's own estate: never published, and scrubbed from alerts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OwnEstateConfig {
    /// Sensor and decoy networks, corporate egress, partners.
    pub networks: Vec<IpNet>,
    /// Own domains (canary zones included) and their subdomains.
    pub domains: Vec<String>,
    /// Internal names never published: persona host names, project names (at least 4
    /// characters).
    pub identifiers: Vec<String>,
    /// Decoy-side addresses seen in events join the own estate.
    pub learn_decoy_addresses: bool,
    /// Decoy, sensor, persona and profile names seen in events join the identifiers.
    pub learn_identifiers: bool,
}

impl Default for OwnEstateConfig {
    fn default() -> Self {
        Self {
            networks: Vec::new(),
            domains: Vec::new(),
            identifiers: Vec::new(),
            learn_decoy_addresses: true,
            learn_identifiers: true,
        }
    }
}

/// Bounds of the stage's state (all kept in snapshots).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StateLimits {
    /// Sessions remembered (address, exposure, stage…).
    pub max_sessions: usize,
    /// Learned own addresses and identifiers, each.
    pub max_learned: usize,
    /// Malware verdicts and received digests remembered.
    pub max_verdicts: usize,
    /// Candidates waiting for a malware verdict.
    pub max_awaiting: usize,
    /// Publications remembered per destination and value (the cursor).
    pub max_published: usize,
    /// Publications accepted but not yet delivered.
    pub max_outbox: usize,
    /// Delivered publication ids remembered.
    pub max_delivered: usize,
}

impl Default for StateLimits {
    fn default() -> Self {
        Self {
            max_sessions: 2048,
            max_learned: 1024,
            max_verdicts: 4096,
            max_awaiting: 512,
            max_published: 16_384,
            max_outbox: 4096,
            max_delivered: 8192,
        }
    }
}

/// Delivery settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DeliveryConfig {
    /// Time given to queues to drain at shutdown, milliseconds.
    pub drain_grace_ms: u64,
    /// A dead-lettered publication is submitted again after this long, milliseconds.
    pub resubmit_after_ms: u64,
    /// Resubmissions before a publication is abandoned (and recorded so).
    pub max_resubmits: u32,
    /// Dead letters kept in memory.
    pub dead_letter_capacity: usize,
    /// Delivery-log records kept in memory.
    pub log_capacity: usize,
    /// Directory where the delivery log (`delivery.jsonl`, rotated) and the dead letters
    /// (`dead-letters` journal) are kept across restarts (rsh-publish `FileDeliveryLog` and
    /// `FileDeadLetters`). None: both in memory.
    pub state_dir: Option<PathBuf>,
    /// Sync each delivery-log record and dead-letter operation to disk (with `state_dir`).
    pub sync: bool,
    /// Size at which the delivery log is rotated, bytes (with `state_dir`).
    pub log_file_bytes: u64,
    /// Rotated delivery-log files kept (with `state_dir`).
    pub log_files: usize,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            drain_grace_ms: 5000,
            resubmit_after_ms: 60_000,
            max_resubmits: 3,
            dead_letter_capacity: 1024,
            log_capacity: 4096,
            state_dir: None,
            sync: false,
            log_file_bytes: 64 * 1024 * 1024,
            log_files: 8,
        }
    }
}

/// Honeytoken material for the value scanner (when no scanner is provided as a service).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HoneytokenFiles {
    /// YAML list of `rsh_honeytoken::KeyEntry` (secret keys: protect the file).
    pub keyring_file: Option<PathBuf>,
    /// YAML list of `rsh_honeytoken::KindSpec`.
    pub kinds_file: Option<PathBuf>,
}

/// `stages.publish`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PublishStageConfig {
    /// Destinations. None: nothing is published and the stage passes items through.
    pub destinations: Vec<DestinationConfig>,
    /// Policy applied before any destination.
    pub policy: PolicyConfig,
    /// Own estate.
    pub own: OwnEstateConfig,
    /// State bounds.
    pub limits: StateLimits,
    /// Delivery.
    pub delivery: DeliveryConfig,
    /// Honeytoken scanner material.
    pub honeytokens: HoneytokenFiles,
    /// Secrets named by sinks are read from environment variables with this prefix (when no
    /// `SecretResolver` is provided as a service). Absent: no secret resolves.
    pub secret_env_prefix: Option<String>,
    /// Public-suffix list (operator-supplied file), loaded once and used by every feed whose
    /// own policy names none: a domain that is itself a public suffix is never published.
    pub public_suffix: Option<PublicSuffixPolicy>,
    /// Signing key of the evidence packages of `file` destinations with `package: true`.
    pub packages: Option<super::package::PackageConfig>,
}

fn err(msg: impl Into<String>) -> WorkerError {
    WorkerError::setup(NAME, msg)
}

fn unit(name: &str, v: f64) -> Result<(), WorkerError> {
    if (0.0..=1.0).contains(&v) {
        Ok(())
    } else {
        Err(err(format!("{name} must be within [0, 1]")))
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A destination ready to use.
pub(super) struct Prepared {
    pub(super) name: String,
    pub(super) cfg: DestinationConfig,
    /// The feed compiler, for indicator destinations.
    pub(super) compiler: Option<Arc<FeedCompiler>>,
}

impl PublishStageConfig {
    /// Validates the whole configuration and prepares the feed compilers.
    pub(super) fn validate(&self) -> Result<Vec<Prepared>, WorkerError> {
        let p = &self.policy;
        unit("policy.min_confidence", p.min_confidence)?;
        unit(
            "policy.session_address_confidence",
            p.session_address_confidence,
        )?;
        if p.indicator_exposures
            .iter()
            .any(|e| matches!(e, ExposureClass::Internal | ExposureClass::Lab))
        {
            return Err(err(
                "policy.indicator_exposures: internal and lab decoys never justify a published indicator",
            ));
        }
        if p.max_age_secs == 0 || p.default_ttl_secs == 0 {
            return Err(err("policy.max_age_secs and default_ttl_secs must be > 0"));
        }
        for s in p.deny.substrings.iter().chain(&self.own.identifiers) {
            if s.chars().count() < 4 {
                return Err(err(
                    "deny substrings and own identifiers need at least 4 characters",
                ));
            }
        }
        for d in p.deny.domains.iter().chain(&self.own.domains) {
            rsh_publish::indicator::canonical_domain(d, 1)
                .map_err(|_| err("invalid domain in deny list or own estate"))?;
        }
        let l = &self.limits;
        if [
            l.max_sessions,
            l.max_learned,
            l.max_verdicts,
            l.max_awaiting,
            l.max_published,
            l.max_outbox,
            l.max_delivered,
        ]
        .contains(&0)
        {
            return Err(err("every limits.* value must be > 0"));
        }
        if self.delivery.dead_letter_capacity == 0 || self.delivery.log_capacity == 0 {
            return Err(err("delivery capacities must be > 0"));
        }
        if self.delivery.state_dir.is_some()
            && (self.delivery.log_file_bytes < 4096 || self.delivery.log_files == 0)
        {
            return Err(err(
                "delivery.log_file_bytes must be at least 4096 and delivery.log_files > 0",
            ));
        }
        if let Some(pk) = &self.packages {
            pk.validate().map_err(err)?;
        }
        let public_suffixes = match &self.public_suffix {
            Some(p) => Some(Arc::new(
                PublicSuffixList::load(p).map_err(|e| err(format!("public_suffix: {e}")))?,
            )),
            None => None,
        };
        if let Some(prefix) = &self.secret_env_prefix
            && (prefix.len() < 4
                || !prefix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
        {
            return Err(err(
                "secret_env_prefix must be at least 4 characters of [A-Z0-9_]",
            ));
        }
        let mut names = BTreeMap::new();
        let mut out = Vec::new();
        for d in &self.destinations {
            let name = d.sink.name().to_owned();
            if !valid_name(&name) {
                return Err(err(format!(
                    "destination name must match [a-z0-9_-]{{1,64}}: {}",
                    crate::item::sanitize_detail(&name)
                )));
            }
            if names.insert(name.clone(), ()).is_some() {
                return Err(err(format!("duplicate destination {name}")));
            }
            if d.items.is_empty() {
                return Err(err(format!("{name}: items is empty")));
            }
            if d.rate.max_items == 0 || d.rate.window_secs == 0 {
                return Err(err(format!("{name}: rate values must be > 0")));
            }
            if d.package {
                if !matches!(d.sink, SinkConfig::File(_)) {
                    return Err(err(format!("{name}: package needs a file sink")));
                }
                if self.packages.is_none() {
                    return Err(err(format!(
                        "{name}: package needs stages.publish.packages (the signing key)"
                    )));
                }
            }
            let compiler = if d.items.contains(&ItemClass::Indicators) {
                let Some(feed) = &d.feed else {
                    return Err(err(format!("{name}: indicators need a feed policy")));
                };
                let mut feed = feed.clone();
                feed.own_ranges
                    .extend(self.own.networks.iter().map(|n| Cidr::new(*n)));
                feed.own_domains.extend(self.own.domains.iter().cloned());
                feed.allow_list.extend(p.allow.iter().cloned());
                let own_list = feed.public_suffix.is_some();
                let mut c =
                    FeedCompiler::new(feed).map_err(|e| err(format!("{name}: feed: {e}")))?;
                if let (false, Some(list)) = (own_list, &public_suffixes) {
                    c = c.with_public_suffix_list(list.clone());
                }
                Some(Arc::new(c))
            } else {
                None
            };
            out.push(Prepared {
                name,
                cfg: d.clone(),
                compiler,
            });
        }
        Ok(out)
    }
}
