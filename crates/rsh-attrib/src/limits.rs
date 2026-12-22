//! Explicit bounds on memory and time.
//!
//! Observations are attacker-controlled; rule and template files are operator-supplied but
//! still parsed defensively. Every loop over input-derived data is bounded by one of these.

use serde::{Deserialize, Serialize};

/// Configurable limits. The defaults suit an internet-facing decoy farm; every field can be
/// overridden from configuration (`#[serde(default)]`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    // ---- rule files -------------------------------------------------------------------------
    /// Largest rule (signature or tool library) file accepted, in bytes.
    pub max_rule_file_bytes: usize,
    /// Most signatures plus tool indicators across a library.
    pub max_rules: usize,
    /// Deepest nesting of `all` / `any` / `not` / `at_least` in one condition.
    pub max_condition_depth: usize,
    /// Most nodes (combinators and leaves) in one condition.
    pub max_condition_nodes: usize,
    /// Longest literal (equals, prefix, contains…) in bytes.
    pub max_literal_len: usize,
    /// Longest regular expression source, in bytes.
    pub max_regex_len: usize,
    /// Compiled-program size limit per regular expression (`regex` crate `size_limit`).
    pub regex_size_limit: usize,
    /// Lazy-DFA cache limit per regular expression (`regex` crate `dfa_size_limit`).
    pub regex_dfa_size_limit: usize,
    /// Most steps in one multi-step signature.
    pub max_sequence_steps: usize,

    // ---- matching ---------------------------------------------------------------------------
    /// Each field value is truncated to this many bytes before transforms, and every
    /// transform output is capped at it.
    pub max_value_len: usize,
    /// Most values one field yields (repeated headers, commands, credentials…).
    pub max_values_per_field: usize,
    /// Most rounds of `url_decode_all`.
    pub max_decode_rounds: usize,
    /// Most decoded fragments one value yields under `base64_decode` / `hex_decode`.
    pub max_transform_outputs: usize,
    /// Shortest embedded base64 run decoded by `base64_decode` when the whole value is not
    /// base64.
    pub min_base64_run: usize,
    /// Most query and body parameters parsed from one request.
    pub max_params: usize,
    /// Bytes of one request body read for parameters and template markers. The `http.body`
    /// field itself is bounded by `max_value_len`.
    pub max_body_bytes: usize,
    /// Most prior observations considered by the stateless [`crate::Attributor::attribute`]
    /// (the most recent are kept).
    pub max_prior_observations: usize,
    /// Most intrusion-detection alerts considered per observation.
    pub max_ids_alerts_per_observation: usize,

    // ---- session state ----------------------------------------------------------------------
    /// Most multi-step rules with progress tracked in one session (oldest evicted).
    pub max_session_sequence_rules: usize,
    /// Most remembered hits per step of a multi-step rule (oldest dropped).
    pub max_hits_per_step: usize,
    /// Most timestamps kept per session for timing features.
    pub max_session_timestamps: usize,
    /// Most stage transitions kept per session.
    pub max_stage_transitions: usize,
    /// Most vulnerabilities with a per-vulnerability furthest stage kept per session.
    pub max_tracked_vulns: usize,
    /// Most tool indicator hits remembered per session.
    pub max_session_tool_hits: usize,

    // ---- scanner templates ------------------------------------------------------------------
    /// Largest scanner template file read, in bytes.
    pub max_template_file_bytes: usize,
    /// Most template files read from a directory tree.
    pub max_template_files: usize,
    /// Deepest directory recursion when loading templates.
    pub max_template_dir_depth: usize,
    /// Most request shapes extracted from one template (after payload expansion).
    pub max_shapes_per_template: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rule_file_bytes: 8 * 1024 * 1024,
            max_rules: 200_000,
            max_condition_depth: 24,
            max_condition_nodes: 512,
            max_literal_len: 4096,
            max_regex_len: 4096,
            regex_size_limit: 1024 * 1024,
            regex_dfa_size_limit: 1024 * 1024,
            max_sequence_steps: 16,
            max_value_len: 64 * 1024,
            max_values_per_field: 64,
            max_decode_rounds: 8,
            max_transform_outputs: 16,
            min_base64_run: 16,
            max_params: 256,
            max_body_bytes: 1024 * 1024,
            max_prior_observations: 64,
            max_ids_alerts_per_observation: 64,
            max_session_sequence_rules: 1024,
            max_hits_per_step: 8,
            max_session_timestamps: 64,
            max_stage_transitions: 64,
            max_tracked_vulns: 256,
            max_session_tool_hits: 512,
            max_template_file_bytes: 1024 * 1024,
            max_template_files: 50_000,
            max_template_dir_depth: 16,
            max_shapes_per_template: 64,
        }
    }
}
