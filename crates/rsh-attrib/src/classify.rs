//! Source classification (docs/06 §4.4): a rule-and-feature classifier over session-level
//! features supplied by the caller.
//!
//! 1. **Own tooling**: source in the declared own-tooling list (CIDR, ASN, or forward-confirmed
//!    reverse DNS). Decides alone.
//! 2. **Research scanner**: source in the research list by CIDR, ASN or forward-confirmed
//!    reverse DNS decides, *unless* the behaviour contradicts it (payload delivery or
//!    further, interactive commands, organisation-specific names): then the membership is
//!    noted and scoring continues. A research user agent alone (trivially spoofed) only adds
//!    a score while the session stayed at the check stage.
//! 3. Otherwise each remaining class is scored from weighted features (weights and
//!    thresholds in [`ClassifierConfig`]); the highest score wins if it reaches `min_score`,
//!    ties going to the more severe class (targeted > hands-on > sprayer > bot).
//!
//! Confidence of a scored decision: `min(score, 1) × (1 − p × min(runner_up / score, 1))`
//! with `p = runner_up_penalty` (default 0.5), so a close second halves it. No class reaching
//! `min_score` gives `unknown` with confidence 0. The features that decided are returned with
//! their weights. Every weight and threshold is a field of [`ClassifierConfig`] /
//! [`ClassifierWeights`]; their defaults are named in [`crate::defaults`].
//!
//! The features themselves can be computed by the caller or extracted from the session's
//! observations by a [`crate::FeatureExtractor`] ([`ClassifierConfig::features`]).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::defaults as d;
use crate::features::{FeatureConfig, FeatureExtractor};
use crate::stage::Stage;

/// Source classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Published research scanners. Informational, collapsed.
    ResearchScanner,
    /// Our own scanners. Tagged, suppressed.
    OwnTooling,
    /// High volume, one behaviour, many targets, known tool fingerprint.
    CommodityBot,
    /// One exploit, many targets, automatic follow-up.
    ExploitSprayer,
    /// Irregular timing, adaptation to responses, interactive commands.
    HandsOnOperator,
    /// Organisation-specific names or credentials, branded decoys only.
    Targeted,
    /// Nothing decided.
    Unknown,
}

/// Session-level features, computed by the caller.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionFeatures {
    /// Source address.
    pub source_ip: Option<IpAddr>,
    /// Source autonomous system.
    pub asn: Option<u32>,
    /// Reverse DNS name of the source.
    pub reverse_dns: Option<String>,
    /// Whether the reverse name resolves back to the source (forward-confirmed). Unconfirmed
    /// names are attacker-controlled and never used for list membership.
    pub reverse_dns_confirmed: bool,
    /// User agents seen.
    pub user_agents: Vec<String>,
    /// Requests or transactions in the period.
    pub request_count: u64,
    /// Distinct decoys (targets) touched.
    pub distinct_targets: u64,
    /// Distinct behaviours (request shapes, signatures matched).
    pub distinct_behaviours: u64,
    /// Distinct vulnerabilities attempted.
    pub distinct_exploits: u64,
    /// Coefficient of variation of inter-request intervals.
    pub timing_cv: Option<f64>,
    /// Requests that reused information from earlier responses (adaptation).
    pub adaptation_events: u64,
    /// Interactive commands typed.
    pub interactive_commands: u64,
    /// Organisation-specific names or credentials used.
    pub org_specific_names: u64,
    /// Share of touched decoys that are branded, in [0, 1].
    pub branded_decoy_share: Option<f64>,
    /// Tool identified, if any.
    pub known_tool: Option<String>,
    /// An exploit was followed automatically (payload fetch, callback) within seconds.
    pub automatic_follow_up: bool,
    /// Furthest exploit stage reached.
    pub furthest_stage: Option<Stage>,
}

/// A membership list, supplied by configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourceList {
    /// Networks (`192.0.2.0/24`, `2001:db8::/32`, or a bare address).
    pub cidrs: Vec<String>,
    /// Autonomous systems.
    pub asns: Vec<u32>,
    /// Reverse DNS suffixes (`scanner.example.net` matches that name and its subdomains).
    pub rdns_suffixes: Vec<String>,
    /// User-agent substrings, case-insensitive. Spoofable: in `research_scanners` they only
    /// add to the record of a source already recognised by network, system or verified
    /// name.
    pub user_agents: Vec<String>,
}

/// Thresholds, weights and lists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassifierConfig {
    /// Declared own scanners.
    pub own_tooling: SourceList,
    /// Published research scanners.
    pub research_scanners: SourceList,
    /// Confidence of an own-tooling decision.
    pub own_list_confidence: f64,
    /// Confidence of a research decision from CIDR, ASN or confirmed reverse DNS.
    pub research_list_confidence: f64,
    /// Weight recorded for a listed research user agent among the deciding features of a
    /// research decision. It decides nothing.
    pub research_user_agent_score: f64,
    /// Requests counting as high volume.
    pub high_volume_requests: u64,
    /// Targets counting as many.
    pub many_targets: u64,
    /// Targets counting as few.
    pub few_targets: u64,
    /// Coefficient of variation at or below which timing is regular.
    pub regular_timing_max_cv: f64,
    /// Coefficient of variation at or above which timing is irregular.
    pub irregular_timing_min_cv: f64,
    /// Interactive commands counting as a hands-on session.
    pub interactive_min_commands: u64,
    /// Smallest winning score.
    pub min_score: f64,
    /// How much a close runner-up lowers the confidence (see the module documentation).
    pub runner_up_penalty: f64,
    /// Share of branded decoys from which the branded-share feature counts for `targeted`.
    pub targeted_min_branded_share: f64,
    /// At most this many distinct exploits count as "one exploit" for `exploit_sprayer`.
    pub sprayer_max_exploits: u64,
    /// At most this many distinct behaviours count as "one behaviour" for `commodity_bot`.
    pub bot_max_behaviours: u64,
    /// Weight of each feature in each class score.
    pub weights: ClassifierWeights,
    /// How features are extracted from observations ([`Classifier::feature_extractor`]).
    pub features: FeatureConfig,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            own_tooling: SourceList::default(),
            research_scanners: SourceList::default(),
            own_list_confidence: d::OWN_LIST_CONFIDENCE,
            research_list_confidence: d::RESEARCH_LIST_CONFIDENCE,
            research_user_agent_score: d::RESEARCH_USER_AGENT_SCORE,
            high_volume_requests: d::HIGH_VOLUME_REQUESTS,
            many_targets: d::MANY_TARGETS,
            few_targets: d::FEW_TARGETS,
            regular_timing_max_cv: d::REGULAR_TIMING_MAX_CV,
            irregular_timing_min_cv: d::IRREGULAR_TIMING_MIN_CV,
            interactive_min_commands: d::INTERACTIVE_MIN_COMMANDS,
            min_score: d::CLASSIFIER_MIN_SCORE,
            runner_up_penalty: d::RUNNER_UP_PENALTY,
            targeted_min_branded_share: d::TARGETED_MIN_BRANDED_SHARE,
            sprayer_max_exploits: d::SPRAYER_MAX_EXPLOITS,
            bot_max_behaviours: d::BOT_MAX_BEHAVIOURS,
            weights: ClassifierWeights::default(),
            features: FeatureConfig::default(),
        }
    }
}

/// Weight each feature adds to its class score (defaults in [`crate::defaults`], `W_*`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassifierWeights {
    /// `targeted`: organisation-specific names or credentials used.
    pub targeted_org_names: f64,
    /// `targeted`: only branded decoys touched (share ≥ `targeted_min_branded_share`).
    pub targeted_branded_share: f64,
    /// `targeted`: few targets, with another targeted feature present.
    pub targeted_few_targets: f64,
    /// `hands_on_operator`: at least `interactive_min_commands` interactive commands.
    pub hands_on_interactive: f64,
    /// `hands_on_operator`: some interactive commands, fewer than the minimum.
    pub hands_on_some_interactive: f64,
    /// `hands_on_operator`: irregular timing.
    pub hands_on_irregular_timing: f64,
    /// `hands_on_operator`: requests reused information from earlier responses.
    pub hands_on_adaptation: f64,
    /// `hands_on_operator`: the session reached the interactive stage.
    pub hands_on_interactive_stage: f64,
    /// `exploit_sprayer`: one or a few exploits.
    pub sprayer_few_exploits: f64,
    /// `exploit_sprayer`: many targets.
    pub sprayer_many_targets: f64,
    /// `exploit_sprayer`: the trigger stage or further.
    pub sprayer_trigger_stage: f64,
    /// `exploit_sprayer`: automatic follow-up after the exploit.
    pub sprayer_follow_up: f64,
    /// `exploit_sprayer`: regular timing, with another sprayer feature present.
    pub sprayer_regular_timing: f64,
    /// `commodity_bot`: high request volume.
    pub bot_high_volume: f64,
    /// `commodity_bot`: many targets.
    pub bot_many_targets: f64,
    /// `commodity_bot`: regular timing.
    pub bot_regular_timing: f64,
    /// `commodity_bot`: a known tool identified.
    pub bot_known_tool: f64,
    /// `commodity_bot`: one or a few behaviours, with another bot feature present.
    pub bot_few_behaviours: f64,
    /// `commodity_bot`: the check stage at most, with another bot feature present.
    pub bot_check_stage: f64,
}

impl Default for ClassifierWeights {
    fn default() -> Self {
        Self {
            targeted_org_names: d::W_TARGETED_ORG_NAMES,
            targeted_branded_share: d::W_TARGETED_BRANDED_SHARE,
            targeted_few_targets: d::W_TARGETED_FEW_TARGETS,
            hands_on_interactive: d::W_HANDS_ON_INTERACTIVE,
            hands_on_some_interactive: d::W_HANDS_ON_SOME_INTERACTIVE,
            hands_on_irregular_timing: d::W_HANDS_ON_IRREGULAR_TIMING,
            hands_on_adaptation: d::W_HANDS_ON_ADAPTATION,
            hands_on_interactive_stage: d::W_HANDS_ON_INTERACTIVE_STAGE,
            sprayer_few_exploits: d::W_SPRAYER_FEW_EXPLOITS,
            sprayer_many_targets: d::W_SPRAYER_MANY_TARGETS,
            sprayer_trigger_stage: d::W_SPRAYER_TRIGGER_STAGE,
            sprayer_follow_up: d::W_SPRAYER_FOLLOW_UP,
            sprayer_regular_timing: d::W_SPRAYER_REGULAR_TIMING,
            bot_high_volume: d::W_BOT_HIGH_VOLUME,
            bot_many_targets: d::W_BOT_MANY_TARGETS,
            bot_regular_timing: d::W_BOT_REGULAR_TIMING,
            bot_known_tool: d::W_BOT_KNOWN_TOOL,
            bot_few_behaviours: d::W_BOT_FEW_BEHAVIOURS,
            bot_check_stage: d::W_BOT_CHECK_STAGE,
        }
    }
}

/// A feature that contributed to the decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecidingFeature {
    /// Feature name.
    pub feature: String,
    /// Its value, as text.
    pub value: String,
    /// Weight it added to the winning class (1.0 for list decisions).
    pub weight: f64,
}

/// Score of one class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassScore {
    /// Class.
    pub class: SourceClass,
    /// Raw score.
    pub score: f64,
}

/// The decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Classification {
    /// Winning class.
    pub class: SourceClass,
    /// Confidence in [0, 1].
    pub confidence: f64,
    /// Features that decided, strongest first.
    pub deciding: Vec<DecidingFeature>,
    /// Scores of the scored classes, highest first.
    pub scores: Vec<ClassScore>,
    /// Remarks (contradicted list membership, unconfirmed reverse DNS…).
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(s: &str) -> Result<Cidr, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (
                a,
                Some(
                    p.parse::<u8>()
                        .map_err(|_| format!("invalid prefix length in `{s}`"))?,
                ),
            ),
            None => (s, None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid address in `{s}`"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("prefix length {prefix} too long in `{s}`"));
        }
        // An IPv4-mapped IPv6 network (`::ffff:192.0.2.0/120`) is the IPv4 network.
        if let (IpAddr::V6(_), IpAddr::V4(v4)) = (ip, ip.to_canonical())
            && prefix >= 96
        {
            return Ok(Cidr {
                net: IpAddr::V4(v4),
                prefix: prefix - 96,
            });
        }
        Ok(Cidr { net: ip, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let bits = |a: IpAddr| -> (u128, u8) {
            match a {
                IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
                IpAddr::V6(v) => (u128::from(v), 128),
            }
        };
        let (n, nw) = bits(self.net.to_canonical());
        let (x, xw) = bits(ip);
        if nw != xw {
            return false;
        }
        let shift = u32::from(nw.saturating_sub(self.prefix));
        if shift >= 128 {
            return true;
        }
        (n >> shift) == (x >> shift)
    }
}

#[derive(Clone, Debug, Default)]
struct CompiledList {
    cidrs: Vec<(Cidr, String)>,
    asns: Vec<u32>,
    suffixes: Vec<String>,
    user_agents: Vec<String>,
}

impl CompiledList {
    fn new(l: &SourceList, label: &str) -> Result<Self, String> {
        let mut cidrs = Vec::with_capacity(l.cidrs.len());
        for (i, c) in l.cidrs.iter().enumerate() {
            cidrs.push((
                Cidr::parse(c).map_err(|e| format!("{label}.cidrs[{i}]: {e}"))?,
                c.trim().to_owned(),
            ));
        }
        Ok(Self {
            cidrs,
            asns: l.asns.clone(),
            suffixes: l
                .rdns_suffixes
                .iter()
                .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            user_agents: l
                .user_agents
                .iter()
                .map(|s| s.to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }

    /// Strong membership (network, ASN, confirmed reverse DNS).
    fn strong(&self, f: &SessionFeatures) -> Option<DecidingFeature> {
        if let Some(ip) = f.source_ip
            && let Some((_, label)) = self.cidrs.iter().find(|(c, _)| c.contains(ip))
        {
            return Some(DecidingFeature {
                feature: "source_ip".into(),
                value: format!("{ip} in {label}"),
                weight: 1.0,
            });
        }
        if let Some(asn) = f.asn
            && self.asns.contains(&asn)
        {
            return Some(DecidingFeature {
                feature: "asn".into(),
                value: format!("AS{asn}"),
                weight: 1.0,
            });
        }
        if f.reverse_dns_confirmed
            && let Some(name) = &f.reverse_dns
            && let Some(sfx) = self.rdns_match(name)
        {
            return Some(DecidingFeature {
                feature: "reverse_dns".into(),
                value: format!("{name} (confirmed) under {sfx}"),
                weight: 1.0,
            });
        }
        None
    }

    fn rdns_match(&self, name: &str) -> Option<&str> {
        let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        self.suffixes
            .iter()
            .find(|s| n == **s || n.ends_with(&format!(".{s}")))
            .map(String::as_str)
    }

    fn user_agent(&self, f: &SessionFeatures) -> Option<String> {
        f.user_agents.iter().find_map(|ua| {
            let l = ua.to_lowercase();
            self.user_agents
                .iter()
                .any(|p| l.contains(p.as_str()))
                .then(|| ua.clone())
        })
    }
}

/// The classifier.
#[derive(Clone, Debug)]
pub struct Classifier {
    cfg: ClassifierConfig,
    own: CompiledList,
    research: CompiledList,
    extractor: FeatureExtractor,
}

const SEVERITY_ORDER: [SourceClass; 5] = [
    SourceClass::Targeted,
    SourceClass::HandsOnOperator,
    SourceClass::ExploitSprayer,
    SourceClass::CommodityBot,
    SourceClass::ResearchScanner,
];

impl Classifier {
    /// Builds a classifier; fails on malformed list entries.
    pub fn new(cfg: ClassifierConfig) -> Result<Self, String> {
        let own = CompiledList::new(&cfg.own_tooling, "own_tooling")?;
        let research = CompiledList::new(&cfg.research_scanners, "research_scanners")?;
        let extractor =
            FeatureExtractor::new(cfg.features.clone()).map_err(|e| format!("features: {e}"))?;
        Ok(Self {
            cfg,
            own,
            research,
            extractor,
        })
    }

    /// The feature extractor built from [`ClassifierConfig::features`].
    pub fn feature_extractor(&self) -> &FeatureExtractor {
        &self.extractor
    }

    /// Extracts the features tracked in `tracker` and classifies them.
    pub fn classify_tracked(&self, tracker: &crate::FeatureTracker) -> Classification {
        self.classify(&self.extractor.features(tracker))
    }

    /// Classifies one session (or one source over a period).
    pub fn classify(&self, f: &SessionFeatures) -> Classification {
        let c = &self.cfg;
        let mut notes = Vec::new();
        if f.reverse_dns.is_some() && !f.reverse_dns_confirmed {
            let name = f.reverse_dns.as_deref().unwrap_or("");
            if self.own.rdns_match(name).is_some() || self.research.rdns_match(name).is_some() {
                notes.push(format!(
                    "reverse DNS `{name}` matches a list but is not forward-confirmed; ignored"
                ));
            }
        }
        if let Some(d) = self.own.strong(f) {
            return Classification {
                class: SourceClass::OwnTooling,
                confidence: c.own_list_confidence.clamp(0.0, 1.0),
                deciding: vec![d],
                scores: Vec::new(),
                notes,
            };
        }
        let stage = f.furthest_stage;
        let contradicts_research = stage.is_some_and(|s| s >= Stage::PayloadDelivery)
            || f.interactive_commands > 0
            || f.org_specific_names > 0;
        if let Some(d) = self.research.strong(f) {
            if !contradicts_research {
                let mut deciding = vec![d];
                if let Some(ua) = self.research.user_agent(f) {
                    deciding.push(DecidingFeature {
                        feature: "user_agent".into(),
                        value: ua,
                        weight: c.research_user_agent_score,
                    });
                }
                return Classification {
                    class: SourceClass::ResearchScanner,
                    confidence: c.research_list_confidence.clamp(0.0, 1.0),
                    deciding,
                    scores: Vec::new(),
                    notes,
                };
            }
            notes.push(format!(
                "listed as a research scanner ({}) but behaviour contradicts it",
                d.value
            ));
        }

        let mut scored: Vec<(SourceClass, Vec<DecidingFeature>)> = Vec::new();
        let feat = |name: &str, value: String, weight: f64| DecidingFeature {
            feature: name.to_owned(),
            value,
            weight,
        };
        let regular = f.timing_cv.is_some_and(|cv| cv <= c.regular_timing_max_cv);
        let irregular = f
            .timing_cv
            .is_some_and(|cv| cv >= c.irregular_timing_min_cv);
        let cv_text = || f.timing_cv.map(|v| format!("{v:.2}")).unwrap_or_default();

        // A user agent anyone can send. It never makes a research scanner by itself: that
        // takes the scanner's address range, system or verified name, decided above.
        if let Some(ua) = self.research.user_agent(f)
            && self.research.strong(f).is_none()
        {
            notes.push(format!(
                "user agent `{ua}` names a research scanner, without its address or a verified \
                 name; not counted"
            ));
        }
        scored.push((SourceClass::ResearchScanner, Vec::new()));

        // Targeted.
        let w = &c.weights;
        let mut t = Vec::new();
        if f.org_specific_names > 0 {
            t.push(feat(
                "org_specific_names",
                f.org_specific_names.to_string(),
                w.targeted_org_names,
            ));
        }
        if let Some(share) = f.branded_decoy_share
            && share >= c.targeted_min_branded_share
            && f.distinct_targets >= 1
        {
            t.push(feat(
                "branded_decoy_share",
                format!("{share:.2}"),
                w.targeted_branded_share,
            ));
        }
        if f.distinct_targets >= 1 && f.distinct_targets <= c.few_targets && !t.is_empty() {
            t.push(feat(
                "distinct_targets",
                f.distinct_targets.to_string(),
                w.targeted_few_targets,
            ));
        }
        scored.push((SourceClass::Targeted, t));

        // Hands-on operator.
        let mut h = Vec::new();
        if f.interactive_commands >= c.interactive_min_commands {
            h.push(feat(
                "interactive_commands",
                f.interactive_commands.to_string(),
                w.hands_on_interactive,
            ));
        } else if f.interactive_commands > 0 {
            h.push(feat(
                "interactive_commands",
                f.interactive_commands.to_string(),
                w.hands_on_some_interactive,
            ));
        }
        if irregular {
            h.push(feat("timing_cv", cv_text(), w.hands_on_irregular_timing));
        }
        if f.adaptation_events > 0 {
            h.push(feat(
                "adaptation_events",
                f.adaptation_events.to_string(),
                w.hands_on_adaptation,
            ));
        }
        if stage == Some(Stage::Interactive) {
            h.push(feat(
                "furthest_stage",
                "interactive".into(),
                w.hands_on_interactive_stage,
            ));
        }
        scored.push((SourceClass::HandsOnOperator, h));

        // Exploit sprayer.
        let mut sp = Vec::new();
        if (1..=c.sprayer_max_exploits).contains(&f.distinct_exploits) {
            sp.push(feat(
                "distinct_exploits",
                f.distinct_exploits.to_string(),
                w.sprayer_few_exploits,
            ));
        }
        if f.distinct_targets >= c.many_targets {
            sp.push(feat(
                "distinct_targets",
                f.distinct_targets.to_string(),
                w.sprayer_many_targets,
            ));
        }
        if stage.is_some_and(|s| s >= Stage::Trigger) {
            sp.push(feat(
                "furthest_stage",
                stage.map(Stage::as_str).unwrap_or_default().into(),
                w.sprayer_trigger_stage,
            ));
        }
        if f.automatic_follow_up {
            sp.push(feat(
                "automatic_follow_up",
                "true".into(),
                w.sprayer_follow_up,
            ));
        }
        if regular && !sp.is_empty() {
            sp.push(feat("timing_cv", cv_text(), w.sprayer_regular_timing));
        }
        scored.push((SourceClass::ExploitSprayer, sp));

        // Commodity bot.
        let mut b = Vec::new();
        if f.request_count >= c.high_volume_requests {
            b.push(feat(
                "request_count",
                f.request_count.to_string(),
                w.bot_high_volume,
            ));
        }
        if f.distinct_targets >= c.many_targets {
            b.push(feat(
                "distinct_targets",
                f.distinct_targets.to_string(),
                w.bot_many_targets,
            ));
        }
        if regular {
            b.push(feat("timing_cv", cv_text(), w.bot_regular_timing));
        }
        if let Some(tool) = &f.known_tool {
            b.push(feat("known_tool", tool.clone(), w.bot_known_tool));
        }
        if (1..=c.bot_max_behaviours).contains(&f.distinct_behaviours) && !b.is_empty() {
            b.push(feat(
                "distinct_behaviours",
                f.distinct_behaviours.to_string(),
                w.bot_few_behaviours,
            ));
        }
        if stage.is_none_or(|s| s <= Stage::Check) && !b.is_empty() {
            b.push(feat(
                "furthest_stage",
                stage.map_or("none", Stage::as_str).into(),
                w.bot_check_stage,
            ));
        }
        scored.push((SourceClass::CommodityBot, b));

        let mut scores: Vec<ClassScore> = scored
            .iter()
            .map(|(class, feats)| ClassScore {
                class: *class,
                score: feats.iter().map(|x| x.weight).sum(),
            })
            .collect();
        let rank = |cl: SourceClass| {
            SEVERITY_ORDER
                .iter()
                .position(|x| *x == cl)
                .unwrap_or(SEVERITY_ORDER.len())
        };
        scores.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| rank(a.class).cmp(&rank(b.class)))
        });
        let top = scores.first().cloned();
        let runner = scores.get(1).map_or(0.0, |s| s.score);
        match top {
            Some(top) if top.score >= c.min_score => {
                let ratio = if top.score > 0.0 {
                    (runner / top.score).min(1.0)
                } else {
                    1.0
                };
                let penalty = if c.runner_up_penalty.is_finite() {
                    c.runner_up_penalty.clamp(0.0, 1.0)
                } else {
                    d::RUNNER_UP_PENALTY
                };
                let confidence = (top.score.min(1.0) * (1.0 - penalty * ratio)).clamp(0.0, 1.0);
                let mut deciding = scored
                    .into_iter()
                    .find(|(cl, _)| *cl == top.class)
                    .map(|(_, f)| f)
                    .unwrap_or_default();
                deciding.sort_by(|a, b| b.weight.total_cmp(&a.weight));
                Classification {
                    class: top.class,
                    confidence,
                    deciding,
                    scores,
                    notes,
                }
            }
            _ => {
                notes.push(format!(
                    "no class reached the minimum score {:.2}",
                    c.min_score
                ));
                Classification {
                    class: SourceClass::Unknown,
                    confidence: 0.0,
                    deciding: Vec::new(),
                    scores,
                    notes,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_and_membership() {
        let c = Cidr::parse("192.0.2.0/24").unwrap();
        assert!(c.contains("192.0.2.77".parse().unwrap()));
        assert!(!c.contains("192.0.3.1".parse().unwrap()));
        assert!(c.contains("::ffff:192.0.2.9".parse().unwrap()));
        let c6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!c6.contains("192.0.2.1".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("203.0.113.1".parse().unwrap())
        );
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope/8").is_err());
        assert_eq!(Cidr::parse("198.51.100.7").unwrap().prefix, 32);
        let mapped = Cidr::parse("::ffff:192.0.2.0/120").unwrap();
        assert!(mapped.contains("192.0.2.200".parse().unwrap()));
        assert!(!mapped.contains("192.0.3.1".parse().unwrap()));
    }
}
