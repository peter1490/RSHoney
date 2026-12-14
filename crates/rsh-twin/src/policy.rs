//! Qualification policy: which sessions get a twin (docs/02 §2.6).
//!
//! Twins are scarce; the policy keeps scanners from exhausting the pool. It is an ordered list
//! of rules evaluated on facts the caller supplies. The first rule whose conditions all hold
//! decides; when none does the answer is **deny**. Unknown facts never satisfy a condition.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::TwinError;
use crate::id::{TwinKind, is_label};

/// How far a session has progressed through an exploit, as judged by the Replica's vuln packs.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ExploitStage {
    /// No exploit activity recognised.
    #[default]
    None,
    /// A scanner's detection check.
    Detect,
    /// The exploit request itself.
    Trigger,
    /// Activity after the exploit succeeded (command execution, webshell).
    PostExploitation,
}

/// What the caller knows about the session asking for a twin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFacts {
    /// Session identifier (for the decision record).
    pub session_id: String,
    /// Furthest exploit stage reached.
    #[serde(default)]
    pub exploit_stage: ExploitStage,
    /// The session authenticated with a seeded honey credential.
    #[serde(default)]
    pub honey_credential_used: bool,
    /// The actor is on a watch list.
    #[serde(default)]
    pub actor_watchlisted: bool,
    /// Class of the source address (`hosting`, `residential`, `tor`, `research-scanner`…),
    /// if known. Compared case-insensitively.
    #[serde(default)]
    pub source_class: Option<String>,
    /// Exposure class of the decoy (`external-unattributed`, `internal`, `branded`…), if
    /// known. Compared case-insensitively.
    #[serde(default)]
    pub exposure_class: Option<String>,
}

/// Grant or deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Grant,
    Deny,
}

/// The outcome of a qualification, with the rule that decided and a human-readable reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Qualification {
    pub decision: Decision,
    /// Name of the deciding rule; `None` when the default (deny) applied.
    pub rule: Option<String>,
    pub reason: String,
}

impl Qualification {
    /// Whether a twin may be granted.
    pub fn granted(&self) -> bool {
        self.decision == Decision::Grant
    }
}

/// Conditions of a rule. All present conditions must hold (logical AND). A rule with no
/// condition matches every session; only deny rules may be unconditional.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// The session reached at least this stage.
    #[serde(default)]
    pub min_exploit_stage: Option<ExploitStage>,
    /// The session did (or did not) use a honey credential.
    #[serde(default)]
    pub honey_credential_used: Option<bool>,
    /// The actor is (or is not) on a watch list.
    #[serde(default)]
    pub actor_watchlisted: Option<bool>,
    /// The source class is known and one of these.
    #[serde(default)]
    pub source_class_in: Vec<String>,
    /// The source class is known and none of these.
    #[serde(default)]
    pub source_class_not_in: Vec<String>,
    /// The exposure class is known and one of these.
    #[serde(default)]
    pub exposure_class_in: Vec<String>,
    /// The exposure class is known and none of these.
    #[serde(default)]
    pub exposure_class_not_in: Vec<String>,
    /// The requested twin kind is one of these.
    #[serde(default)]
    pub kinds: Vec<TwinKind>,
}

impl Condition {
    fn is_empty(&self) -> bool {
        self.min_exploit_stage.is_none()
            && self.honey_credential_used.is_none()
            && self.actor_watchlisted.is_none()
            && self.source_class_in.is_empty()
            && self.source_class_not_in.is_empty()
            && self.exposure_class_in.is_empty()
            && self.exposure_class_not_in.is_empty()
            && self.kinds.is_empty()
    }

    /// `Some(description of what matched)` when every condition holds.
    fn matches(&self, facts: &SessionFacts, kind: Option<&TwinKind>) -> Option<Vec<String>> {
        let mut why = Vec::new();
        if let Some(min) = self.min_exploit_stage {
            if facts.exploit_stage < min {
                return None;
            }
            why.push(format!(
                "exploit_stage {:?} >= {:?}",
                facts.exploit_stage, min
            ));
        }
        if let Some(want) = self.honey_credential_used {
            if facts.honey_credential_used != want {
                return None;
            }
            why.push(format!("honey_credential_used = {want}"));
        }
        if let Some(want) = self.actor_watchlisted {
            if facts.actor_watchlisted != want {
                return None;
            }
            why.push(format!("actor_watchlisted = {want}"));
        }
        let source = facts.source_class.as_deref().map(str::to_ascii_lowercase);
        let exposure = facts.exposure_class.as_deref().map(str::to_ascii_lowercase);
        for (what, value, list, want_in) in [
            ("source_class", &source, &self.source_class_in, true),
            ("source_class", &source, &self.source_class_not_in, false),
            ("exposure_class", &exposure, &self.exposure_class_in, true),
            (
                "exposure_class",
                &exposure,
                &self.exposure_class_not_in,
                false,
            ),
        ] {
            if list.is_empty() {
                continue;
            }
            // Unknown facts satisfy neither `in` nor `not_in` (fail closed).
            let value = value.as_deref()?;
            let found = list.iter().any(|c| c.eq_ignore_ascii_case(value));
            if found != want_in {
                return None;
            }
            why.push(format!(
                "{what} {value} {} list",
                if want_in { "in" } else { "not in" }
            ));
        }
        if !self.kinds.is_empty() {
            let kind = kind?;
            if !self.kinds.contains(kind) {
                return None;
            }
            why.push(format!("kind {kind}"));
        }
        Some(why)
    }
}

/// One rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique name, recorded with each decision.
    pub name: String,
    /// What the rule decides when it matches.
    pub effect: Decision,
    /// Conditions; all must hold.
    #[serde(default)]
    pub when: Condition,
}

/// Ordered rule set; first match wins; default deny.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationPolicy {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

const MAX_RULES: usize = 256;
const MAX_LIST: usize = 64;

impl QualificationPolicy {
    /// The plan's recommended starting point (docs/02 §2.6): deny known research scanners,
    /// then grant sessions that reached an exploit's trigger stage, used a honey credential,
    /// or come from a watched actor. Everything else is denied.
    pub fn recommended() -> Self {
        let grant = |name: &str, when: Condition| Rule {
            name: name.to_owned(),
            effect: Decision::Grant,
            when,
        };
        Self {
            rules: vec![
                Rule {
                    name: "deny-research-scanners".to_owned(),
                    effect: Decision::Deny,
                    when: Condition {
                        source_class_in: vec!["research-scanner".to_owned()],
                        ..Default::default()
                    },
                },
                grant(
                    "exploit-trigger",
                    Condition {
                        min_exploit_stage: Some(ExploitStage::Trigger),
                        ..Default::default()
                    },
                ),
                grant(
                    "honey-credential",
                    Condition {
                        honey_credential_used: Some(true),
                        ..Default::default()
                    },
                ),
                grant(
                    "watched-actor",
                    Condition {
                        actor_watchlisted: Some(true),
                        ..Default::default()
                    },
                ),
            ],
        }
    }

    /// Checks names, sizes, and that no grant rule is unconditional.
    pub fn validate(&self) -> Result<(), TwinError> {
        if self.rules.len() > MAX_RULES {
            return Err(TwinError::config(format!("more than {MAX_RULES} rules")));
        }
        let mut names = BTreeSet::new();
        for rule in &self.rules {
            if !is_label(&rule.name, 64) {
                return Err(TwinError::config(format!(
                    "invalid rule name {:?}",
                    rule.name
                )));
            }
            if !names.insert(rule.name.as_str()) {
                return Err(TwinError::config(format!("duplicate rule {}", rule.name)));
            }
            if rule.effect == Decision::Grant && rule.when.is_empty() {
                return Err(TwinError::config(format!(
                    "grant rule {} has no condition: grant-all is not allowed",
                    rule.name
                )));
            }
            let w = &rule.when;
            for list in [
                &w.source_class_in,
                &w.source_class_not_in,
                &w.exposure_class_in,
                &w.exposure_class_not_in,
            ] {
                if list.len() > MAX_LIST || list.iter().any(|c| c.is_empty() || c.len() > 64) {
                    return Err(TwinError::config(format!(
                        "rule {}: class lists hold at most {MAX_LIST} non-empty names of 64 bytes",
                        rule.name
                    )));
                }
            }
            if w.kinds.len() > MAX_LIST {
                return Err(TwinError::config(format!(
                    "rule {}: too many kinds",
                    rule.name
                )));
            }
        }
        Ok(())
    }

    /// Decides for `facts`, for a twin of `kind` if the caller already knows which.
    pub fn evaluate(&self, facts: &SessionFacts, kind: Option<&TwinKind>) -> Qualification {
        for rule in &self.rules {
            if let Some(why) = rule.when.matches(facts, kind) {
                let detail = if why.is_empty() {
                    "unconditional".to_owned()
                } else {
                    why.join(", ")
                };
                return Qualification {
                    decision: rule.effect,
                    rule: Some(rule.name.clone()),
                    reason: format!("rule {}: {detail}", rule.name),
                };
            }
        }
        Qualification {
            decision: Decision::Deny,
            rule: None,
            reason: "no rule matched: default deny".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> SessionFacts {
        SessionFacts {
            session_id: "ses_1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn empty_policy_denies_everything() {
        let p = QualificationPolicy::default();
        let mut f = facts();
        f.exploit_stage = ExploitStage::PostExploitation;
        f.honey_credential_used = true;
        let q = p.evaluate(&f, None);
        assert_eq!(q.decision, Decision::Deny);
        assert_eq!(q.rule, None);
    }

    #[test]
    fn recommended_policy() {
        let p = QualificationPolicy::recommended();
        p.validate().expect("valid");
        assert!(!p.evaluate(&facts(), None).granted());

        let mut f = facts();
        f.exploit_stage = ExploitStage::Detect;
        assert!(!p.evaluate(&f, None).granted());
        f.exploit_stage = ExploitStage::Trigger;
        let q = p.evaluate(&f, None);
        assert!(q.granted());
        assert_eq!(q.rule.as_deref(), Some("exploit-trigger"));

        let mut f = facts();
        f.honey_credential_used = true;
        assert_eq!(
            p.evaluate(&f, None).rule.as_deref(),
            Some("honey-credential")
        );

        let mut f = facts();
        f.actor_watchlisted = true;
        assert!(p.evaluate(&f, None).granted());

        // A research scanner is denied even at trigger stage: first match wins.
        f.source_class = Some("Research-Scanner".into());
        f.exploit_stage = ExploitStage::Trigger;
        let q = p.evaluate(&f, None);
        assert_eq!(q.decision, Decision::Deny);
        assert_eq!(q.rule.as_deref(), Some("deny-research-scanners"));
    }

    #[test]
    fn unknown_facts_never_match() {
        let p = QualificationPolicy {
            rules: vec![Rule {
                name: "not-tor".into(),
                effect: Decision::Grant,
                when: Condition {
                    source_class_not_in: vec!["tor".into()],
                    ..Default::default()
                },
            }],
        };
        p.validate().expect("valid");
        assert!(!p.evaluate(&facts(), None).granted());
        let mut f = facts();
        f.source_class = Some("hosting".into());
        assert!(p.evaluate(&f, None).granted());
        f.source_class = Some("TOR".into());
        assert!(!p.evaluate(&f, None).granted());
    }

    #[test]
    fn kind_scoped_rules() {
        let wp = TwinKind::new("wordpress").expect("kind");
        let iis = TwinKind::new("iis").expect("kind");
        let p = QualificationPolicy {
            rules: vec![Rule {
                name: "wp-creds".into(),
                effect: Decision::Grant,
                when: Condition {
                    honey_credential_used: Some(true),
                    kinds: vec![wp.clone()],
                    ..Default::default()
                },
            }],
        };
        let mut f = facts();
        f.honey_credential_used = true;
        assert!(p.evaluate(&f, Some(&wp)).granted());
        assert!(!p.evaluate(&f, Some(&iis)).granted());
        assert!(!p.evaluate(&f, None).granted());
    }

    #[test]
    fn validation_rejects_grant_all_and_duplicates() {
        let grant_all = QualificationPolicy {
            rules: vec![Rule {
                name: "all".into(),
                effect: Decision::Grant,
                when: Condition::default(),
            }],
        };
        assert!(grant_all.validate().is_err());
        let deny_all = QualificationPolicy {
            rules: vec![Rule {
                name: "all".into(),
                effect: Decision::Deny,
                when: Condition::default(),
            }],
        };
        assert!(deny_all.validate().is_ok());
        let dup = QualificationPolicy {
            rules: vec![deny_all.rules[0].clone(), deny_all.rules[0].clone()],
        };
        assert!(dup.validate().is_err());
    }

    #[test]
    fn parses_from_yaml_and_rejects_unknown_fields() {
        let yaml = r#"
rules:
  - name: exploit
    effect: grant
    when: { min_exploit_stage: trigger, exposure_class_in: [external-unattributed] }
"#;
        let p: QualificationPolicy = serde_yaml_ng::from_str(yaml).expect("parse");
        p.validate().expect("valid");
        let mut f = facts();
        f.exploit_stage = ExploitStage::PostExploitation;
        assert!(!p.evaluate(&f, None).granted());
        f.exposure_class = Some("external-unattributed".into());
        assert!(p.evaluate(&f, None).granted());

        let typo =
            "rules:\n  - name: x\n    effect: grant\n    when: { min_exploit_stag: trigger }\n";
        assert!(serde_yaml_ng::from_str::<QualificationPolicy>(typo).is_err());
    }
}
