//! RSHoney's own vocabularies: severity (docs/05 §6), source classes (docs/06 §4.4), response
//! source and fidelity (docs/03 §9), attack stage (docs/06 §4.3) and exposure class (docs/02 §4).
//!
//! These are closed sets: an unknown value fails deserialisation, so an event that carries one is
//! quarantined by the pipeline instead of being silently misread.

use crate::macros::closed_enum;

closed_enum! {
    /// Alert severity (docs/05 §6). Ordered: `Informational < Low < Medium < High < Critical`.
    pub enum Severity {
        /// Commodity scanning, known research scanners.
        Informational => "informational",
        /// Known exploits against products we do not run; brute force with generic word lists.
        Low => "low",
        /// Known exploit attempts against products we run; credential attacks using real user
        /// names; a new novel candidate awaiting triage.
        Medium => "medium",
        /// Targeted activity on a branded decoy; an exploit that reached code execution followed
        /// by manual activity; a previously unseen malware family; exploitation of a flaw for
        /// which we have exposed assets.
        High => "high",
        /// Any interaction with an internal decoy that is not a declared scanner; a honeytoken
        /// used on a production system; an attempted credential confirmed valid; a confirmed
        /// novel exploit; a containment breach.
        Critical => "critical",
    }
}

impl Severity {
    /// Whether alerts of this severity go to the SIEM by default (medium and above, docs/05 §6).
    pub fn forwarded_to_siem_by_default(self) -> bool {
        self >= Severity::Medium
    }
}

closed_enum! {
    /// Class of the source behind a session (docs/06 §4.4).
    pub enum SourceClass {
        /// Published ranges, identifying reverse DNS or user agent. Default: informational,
        /// collapsed.
        ResearchScanner => "research_scanner",
        /// Declared source addresses of our own tooling. Default: tagged, suppressed.
        OwnTooling => "own_tooling",
        /// High volume, one behaviour, many targets, known tool fingerprint. Default: low.
        CommodityBot => "commodity_bot",
        /// One exploit, many targets, automatic follow-up. Default: by exposure.
        ExploitSprayer => "exploit_sprayer",
        /// Irregular timing, adaptation to responses, interactive commands. Default: high.
        HandsOnOperator => "hands_on_operator",
        /// Only touches branded decoys, uses organisation-specific names or credentials.
        /// Default: high or critical.
        Targeted => "targeted",
    }
}

closed_enum! {
    /// Default handling of a source class (docs/06 §4.4).
    pub enum DefaultHandling {
        /// Informational and collapsed in views.
        CollapsedInformational => "collapsed_informational",
        /// Tagged and suppressed.
        Suppressed => "suppressed",
        /// Low severity.
        Low => "low",
        /// Severity follows the decoy's exposure and our own exposure to the flaw.
        ByExposure => "by_exposure",
        /// High severity.
        High => "high",
        /// High, or critical with organisation-specific material.
        HighOrCritical => "high_or_critical",
    }
}

impl SourceClass {
    /// Default handling of this class (docs/06 §4.4).
    pub fn default_handling(self) -> DefaultHandling {
        match self {
            SourceClass::ResearchScanner => DefaultHandling::CollapsedInformational,
            SourceClass::OwnTooling => DefaultHandling::Suppressed,
            SourceClass::CommodityBot => DefaultHandling::Low,
            SourceClass::ExploitSprayer => DefaultHandling::ByExposure,
            SourceClass::HandsOnOperator => DefaultHandling::High,
            SourceClass::Targeted => DefaultHandling::HighOrCritical,
        }
    }
}

closed_enum! {
    /// Which component produced a response (docs/03 §3, §9).
    pub enum ResponseSource {
        /// The Replica: compiled captures of the real product.
        Replica => "replica",
        /// A Twin: the real software in a disposable VM.
        Twin => "twin",
        /// A dressed twin: a contained VM dressed as a closed appliance.
        DressedTwin => "dressed_twin",
        /// The nearest class rule, after a miss with no twin available.
        Degraded => "degraded",
        /// Generated content with no reference (for example a rare shell command's output).
        Synthetic => "synthetic",
    }
}

closed_enum! {
    /// How exact a response is (docs/03 §9). A session that received anything but `exact` or
    /// `real` is marked, because the attacker may have noticed.
    pub enum Fidelity {
        /// Byte-exact against the reference corpus.
        Exact => "exact",
        /// Produced by the real software.
        Real => "real",
        /// Approximated by a class rule after a miss.
        Degraded => "degraded",
        /// Generated without a reference.
        Synthetic => "synthetic",
    }
}

closed_enum! {
    /// Furthest exploit stage reached (docs/06 §4.3). Ordered from `Check` to `Interactive`.
    pub enum AttackStage {
        /// A scanner's check for the flaw.
        Check => "check",
        /// The exploit request itself.
        Trigger => "trigger",
        /// A payload was delivered.
        PayloadDelivery => "payload_delivery",
        /// The payload ran.
        Execution => "execution",
        /// A human is operating the foothold.
        Interactive => "interactive",
    }
}

closed_enum! {
    /// Where a decoy is exposed (docs/02 §4, decision D3).
    pub enum ExposureClass {
        /// Lab only; never reachable from outside.
        Lab => "lab",
        /// Inside the organisation's networks (tripwire).
        Internal => "internal",
        /// Internet-facing, with no link to the organisation.
        ExternalUnattributed => "external_unattributed",
        /// Internet-facing on the organisation's addresses or names.
        ExternalBranded => "external_branded",
    }
}

impl ExposureClass {
    /// True for the classes reachable from the internet (exposure changes need two approvers).
    pub fn is_internet_facing(self) -> bool {
        matches!(
            self,
            ExposureClass::ExternalUnattributed | ExposureClass::ExternalBranded
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_siem_default() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Informational < Severity::Low);
        let forwarded: Vec<_> = Severity::ALL
            .iter()
            .filter(|s| s.forwarded_to_siem_by_default())
            .collect();
        assert_eq!(
            forwarded,
            [&Severity::Medium, &Severity::High, &Severity::Critical]
        );
    }

    #[test]
    fn serde_matches_as_str_and_rejects_unknown() {
        for s in SourceClass::ALL {
            let json = serde_json::to_string(s).unwrap();
            assert_eq!(json, format!("\"{}\"", s.as_str()));
            assert_eq!(serde_json::from_str::<SourceClass>(&json).unwrap(), *s);
        }
        assert!(serde_json::from_str::<Fidelity>("\"approximate\"").is_err());
        assert_eq!(
            "dressed_twin".parse::<ResponseSource>().unwrap(),
            ResponseSource::DressedTwin
        );
    }

    #[test]
    fn source_class_handling_follows_the_plan() {
        assert_eq!(
            SourceClass::Targeted.default_handling(),
            DefaultHandling::HighOrCritical
        );
        assert_eq!(
            SourceClass::OwnTooling.default_handling(),
            DefaultHandling::Suppressed
        );
    }
}
