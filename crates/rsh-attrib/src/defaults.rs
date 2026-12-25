//! Every default confidence, weight and threshold of the crate, by name.
//!
//! Each constant is the default of one configuration field (named in its documentation), so
//! a deployment can override any of them and a reader can find them all in one place.
//!
//! The template and IDS constants were set from labelled lab traffic (docs/06 §4.5): requests
//! of nuclei 3.11.1 labelled with the template that sent them, and the alerts Suricata raised
//! on them (`README.md`, "Measured"). The tool threshold was checked against the captured
//! tool runs. The classifier weights and the other constants were not measured: they are
//! starting points.

// ---------------------------------------------------------------------------------------------
// Attributor (`AttributorConfig`)
// ---------------------------------------------------------------------------------------------

/// `AttributorConfig::tool_min_confidence`: smallest combined confidence for a tool to be
/// reported (a tool's own `min_confidence` overrides it). With `rules/tools.yaml`, every
/// value from 0.2 to 0.5 gave the same result on the recorded runs; 0.6 lost tools whose
/// user agent was changed.
pub const TOOL_MIN_CONFIDENCE: f64 = 0.5;
/// `AttributorConfig::stage_min_confidence`: smallest finding confidence that may advance a
/// session's furthest stage.
pub const STAGE_MIN_CONFIDENCE: f64 = 0.4;

// ---------------------------------------------------------------------------------------------
// Combination (`CombineConfig`)
// ---------------------------------------------------------------------------------------------

/// `CombineConfig::certain_confidence`: confidence of a certain finding (a vuln-pack
/// signature matched on a route the decoy annotated with that pack).
pub const CERTAIN_CONFIDENCE: f64 = 1.0;
/// `CombineConfig::max_uncertain_confidence`: ceiling of every finding that is not certain.
pub const MAX_UNCERTAIN_CONFIDENCE: f64 = 0.99;
/// `CombineConfig::min_report_confidence`: findings below it stay in `findings` but are left
/// out of `vulns` and `techniques`.
pub const MIN_REPORT_CONFIDENCE: f64 = 0.2;
/// `CombineConfig::pack_route_confidence`: confidence of a `pack_route` contribution (the
/// decoy says a pack answered but none of its signatures matched).
pub const PACK_ROUTE_CONFIDENCE: f64 = 0.3;

// ---------------------------------------------------------------------------------------------
// IDS alerts (`IdsMapping`)
// ---------------------------------------------------------------------------------------------

/// `IdsMapping::structured_confidence`: an IDS alert whose vulnerability comes from metadata
/// or references. Measured: 1605 of 1938 such alerts (82.8 %) named the CVE the request was
/// sent for.
pub const IDS_STRUCTURED_CONFIDENCE: f64 = 0.8;
/// `IdsMapping::message_confidence`: an IDS alert whose vulnerability comes only from the
/// message text. Measured: 12 of 14 (85.7 %), too few alerts to trust, so set below the
/// structured value.
pub const IDS_MESSAGE_CONFIDENCE: f64 = 0.6;
/// `IdsMapping::unlabelled_confidence`: an IDS alert naming no vulnerability.
pub const IDS_UNLABELLED_CONFIDENCE: f64 = 0.3;

// ---------------------------------------------------------------------------------------------
// Scanner templates (`TemplateConfig`)
// ---------------------------------------------------------------------------------------------

/// `TemplateConfig::base_confidence`: a match of the template's request shape with a header or
/// body of its own, or with the one fetch a check consists of. Measured on every nuclei HTTP
/// template and on the recorded runs of other clients and login sprays (README, "Measured"):
/// with equal numbers of requests of both kinds such a label is right 95 % of the time; 70 % is
/// what remains at about eight requests of other clients for each of nuclei's, which is nearer
/// to what a honeypot sees.
pub const TEMPLATE_BASE_CONFIDENCE: f64 = 0.7;
/// `TemplateConfig::marker_bonus`: added when a header or body value of the template's own
/// also matched. One of the 15,344 recorded requests of other clients got such a label (a
/// default log-in whose user and password are both on the template's lists), and on nuclei's
/// own requests it names a sender 99 % of the time.
pub const TEMPLATE_MARKER_BONUS: f64 = 0.2;
/// `TemplateConfig::max_confidence`: ceiling of template matches. Below the 99 % measured,
/// since only the recorded clients were.
pub const TEMPLATE_MAX_CONFIDENCE: f64 = 0.9;
/// `TemplateConfig::url_confidence`: confidence of a label matched on the URL alone. Such
/// labels are right 74 % of the time in equal numbers of requests of both kinds, and 51 % of
/// the time on a run of the vulnerability templates alone, against 95 % with a header or a
/// body (README, "Measured").
pub const TEMPLATE_URL_CONFIDENCE: f64 = 0.5;
/// `TemplateConfig::probe_confidence`: confidence of a label that names no vulnerability
/// although its template has one (the request carries nothing of the check itself). The same as
/// an IDS alert that names none; below what stores a finding or advances a stage by default.
pub const TEMPLATE_PROBE_CONFIDENCE: f64 = 0.3;
/// `TemplateConfig::long_path_literal`: letters and digits (percent-decoded) from which a
/// path names its template even when every word of it is common. Chosen on set B and the runs
/// of other clients, before the count was of decoded letters (README, "Measured").
pub const TEMPLATE_LONG_PATH_LITERAL: usize = 16;
/// `TemplateConfig::min_identifying_value`: fewest letters and digits of a body or header
/// value that can identify a template.
pub const TEMPLATE_MIN_IDENTIFYING_VALUE: usize = 5;
/// `TemplateConfig::min_specificity`: share of the most specific match a match needs.
pub const TEMPLATE_MIN_SPECIFICITY: f64 = 0.9;
/// `TemplateConfig::max_labels`: more matching templates than this name none of them.
pub const TEMPLATE_MAX_LABELS: usize = 5;

// ---------------------------------------------------------------------------------------------
// Source classifier (`ClassifierConfig`)
// ---------------------------------------------------------------------------------------------

/// `ClassifierConfig::own_list_confidence`: an own-tooling list decision.
pub const OWN_LIST_CONFIDENCE: f64 = 1.0;
/// `ClassifierConfig::research_list_confidence`: a research-scanner decision from CIDR, ASN
/// or confirmed reverse DNS.
pub const RESEARCH_LIST_CONFIDENCE: f64 = 0.95;
/// `ClassifierConfig::research_user_agent_score`: score a research user agent adds while the
/// session stayed at the check stage.
pub const RESEARCH_USER_AGENT_SCORE: f64 = 0.45;
/// `ClassifierConfig::min_score`: smallest winning score.
pub const CLASSIFIER_MIN_SCORE: f64 = 0.4;
/// `ClassifierConfig::runner_up_penalty`: confidence is
/// `min(score, 1) × (1 − penalty × min(runner_up / score, 1))`.
pub const RUNNER_UP_PENALTY: f64 = 0.5;
/// `ClassifierConfig::high_volume_requests`: requests counting as high volume.
pub const HIGH_VOLUME_REQUESTS: u64 = 100;
/// `ClassifierConfig::many_targets`: targets counting as many.
pub const MANY_TARGETS: u64 = 10;
/// `ClassifierConfig::few_targets`: targets counting as few.
pub const FEW_TARGETS: u64 = 3;
/// `ClassifierConfig::regular_timing_max_cv`: coefficient of variation at or below which
/// timing is regular.
pub const REGULAR_TIMING_MAX_CV: f64 = 0.3;
/// `ClassifierConfig::irregular_timing_min_cv`: coefficient of variation at or above which
/// timing is irregular.
pub const IRREGULAR_TIMING_MIN_CV: f64 = 1.0;
/// `ClassifierConfig::interactive_min_commands`: interactive commands counting as a hands-on
/// session.
pub const INTERACTIVE_MIN_COMMANDS: u64 = 3;
/// `ClassifierConfig::targeted_min_branded_share`: share of branded decoys from which the
/// branded-share feature counts for `targeted`.
pub const TARGETED_MIN_BRANDED_SHARE: f64 = 1.0;
/// `ClassifierConfig::sprayer_max_exploits`: at most this many distinct exploits count as
/// "one exploit" for `exploit_sprayer`.
pub const SPRAYER_MAX_EXPLOITS: u64 = 2;
/// `ClassifierConfig::bot_max_behaviours`: at most this many distinct behaviours count as
/// "one behaviour" for `commodity_bot`.
pub const BOT_MAX_BEHAVIOURS: u64 = 2;

/// `ClassifierWeights::targeted_org_names`.
pub const W_TARGETED_ORG_NAMES: f64 = 0.6;
/// `ClassifierWeights::targeted_branded_share`.
pub const W_TARGETED_BRANDED_SHARE: f64 = 0.25;
/// `ClassifierWeights::targeted_few_targets`.
pub const W_TARGETED_FEW_TARGETS: f64 = 0.1;
/// `ClassifierWeights::hands_on_interactive`.
pub const W_HANDS_ON_INTERACTIVE: f64 = 0.5;
/// `ClassifierWeights::hands_on_some_interactive`.
pub const W_HANDS_ON_SOME_INTERACTIVE: f64 = 0.3;
/// `ClassifierWeights::hands_on_irregular_timing`.
pub const W_HANDS_ON_IRREGULAR_TIMING: f64 = 0.2;
/// `ClassifierWeights::hands_on_adaptation`.
pub const W_HANDS_ON_ADAPTATION: f64 = 0.25;
/// `ClassifierWeights::hands_on_interactive_stage`.
pub const W_HANDS_ON_INTERACTIVE_STAGE: f64 = 0.15;
/// `ClassifierWeights::sprayer_few_exploits`.
pub const W_SPRAYER_FEW_EXPLOITS: f64 = 0.25;
/// `ClassifierWeights::sprayer_many_targets`.
pub const W_SPRAYER_MANY_TARGETS: f64 = 0.25;
/// `ClassifierWeights::sprayer_trigger_stage`.
pub const W_SPRAYER_TRIGGER_STAGE: f64 = 0.25;
/// `ClassifierWeights::sprayer_follow_up`.
pub const W_SPRAYER_FOLLOW_UP: f64 = 0.2;
/// `ClassifierWeights::sprayer_regular_timing`.
pub const W_SPRAYER_REGULAR_TIMING: f64 = 0.1;
/// `ClassifierWeights::bot_high_volume`.
pub const W_BOT_HIGH_VOLUME: f64 = 0.2;
/// `ClassifierWeights::bot_many_targets`.
pub const W_BOT_MANY_TARGETS: f64 = 0.2;
/// `ClassifierWeights::bot_regular_timing`.
pub const W_BOT_REGULAR_TIMING: f64 = 0.2;
/// `ClassifierWeights::bot_known_tool`.
pub const W_BOT_KNOWN_TOOL: f64 = 0.2;
/// `ClassifierWeights::bot_few_behaviours`.
pub const W_BOT_FEW_BEHAVIOURS: f64 = 0.15;
/// `ClassifierWeights::bot_check_stage`.
pub const W_BOT_CHECK_STAGE: f64 = 0.15;

// ---------------------------------------------------------------------------------------------
// Feature extraction (`FeatureConfig`)
// ---------------------------------------------------------------------------------------------

/// `FeatureConfig::min_disclosed_token`: shortest token from a response that can count as
/// reused information (adaptation).
pub const MIN_DISCLOSED_TOKEN: usize = 6;
/// `FeatureConfig::follow_up_window_ms`: a payload or execution stage this soon after a
/// trigger counts as an automatic follow-up.
pub const FOLLOW_UP_WINDOW_MS: u64 = 10_000;
