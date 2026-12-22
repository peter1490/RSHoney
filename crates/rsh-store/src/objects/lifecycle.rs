//! S3 lifecycle rules derived from the [`RetentionPolicy`].
//!
//! The rules are a backstop for what has no exception: abandoned uploads, staging objects,
//! old versions of deleted objects, optional storage-class transitions and, in the captures
//! bucket, captures that a writer or the retention job tagged as expirable
//! (`rsh-retention=expire`). Captures that may become evidence are never expired by a rule
//! alone: the retention job ([`crate::jobs`]) decides, because only the state store knows
//! about flags, cases and legal holds.

use serde::Serialize;

use crate::retention::RetentionPolicy;
use crate::state::model::ObjectKind;

/// Tag key marking an object's retention class.
pub const RETENTION_TAG: &str = "rsh-retention";
/// Tag value for objects the lifecycle rule may expire.
pub const EXPIRE_VALUE: &str = "expire";

/// Identifier of the one rule that expires objects holding data (tagged captures).
pub const CAPTURES_EXPIRY_RULE: &str = "rsh-captures-expirable";

/// What a rule does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RuleAction {
    /// Delete current objects this many days after creation.
    Expire {
        /// Days.
        days: u32,
    },
    /// Abort multipart uploads not completed within this many days.
    AbortIncompleteMultipart {
        /// Days.
        days: u32,
    },
    /// Delete non-current versions (versioned buckets) this many days after they became
    /// non-current. Object-lock retention and legal holds still apply.
    ExpireNoncurrent {
        /// Days.
        days: u32,
    },
    /// Move objects to another storage class.
    Transition {
        /// Days after creation.
        days: u32,
        /// Target class.
        storage_class: String,
    },
    /// Something found in a bucket that this module does not write: an expiry at a date, a
    /// transition of old versions, a filter on the object size. Reported as drift, never
    /// applied.
    Unread {
        /// The element that was not read.
        element: String,
    },
}

/// One lifecycle rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LifecycleRule {
    /// Rule identifier (stable, so re-applying replaces rather than duplicates).
    pub id: String,
    /// Key prefix the rule applies to.
    pub prefix: String,
    /// Tag the object must carry, if any.
    pub tag: Option<(String, String)>,
    /// Action.
    pub action: RuleAction,
}

/// The rules for the bucket of `kind`, with every key under `key_prefix`.
pub fn lifecycle_rules(
    policy: &RetentionPolicy,
    kind: ObjectKind,
    key_prefix: &str,
) -> Vec<LifecycleRule> {
    let objects = format!("{key_prefix}{}", super::OBJECTS_DIR);
    let mut rules = vec![
        LifecycleRule {
            id: "rsh-abort-multipart".into(),
            prefix: key_prefix.to_owned(),
            tag: None,
            action: RuleAction::AbortIncompleteMultipart {
                days: policy.staging_days,
            },
        },
        LifecycleRule {
            id: "rsh-staging".into(),
            prefix: format!("{key_prefix}{}", super::STAGING_DIR),
            tag: None,
            action: RuleAction::Expire {
                days: policy.staging_days,
            },
        },
        LifecycleRule {
            id: "rsh-noncurrent".into(),
            prefix: key_prefix.to_owned(),
            tag: None,
            action: RuleAction::ExpireNoncurrent {
                days: policy.staging_days,
            },
        },
    ];
    if kind == ObjectKind::Capture {
        rules.push(LifecycleRule {
            id: CAPTURES_EXPIRY_RULE.into(),
            prefix: objects.clone(),
            tag: Some((RETENTION_TAG.into(), EXPIRE_VALUE.into())),
            action: RuleAction::Expire {
                days: policy.captures_days,
            },
        });
    }
    if let Some(t) = &policy.objects_transition {
        rules.push(LifecycleRule {
            id: "rsh-transition".into(),
            prefix: objects,
            tag: None,
            action: RuleAction::Transition {
                days: t.days,
                storage_class: t.storage_class.clone(),
            },
        });
    }
    rules
}

/// The `PutBucketLifecycleConfiguration` document for `rules`.
pub fn render_lifecycle_xml(rules: &[LifecycleRule]) -> String {
    let mut x = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <LifecycleConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for r in rules {
        x.push_str("<Rule><ID>");
        x.push_str(&xml_escape(&r.id));
        x.push_str("</ID><Filter>");
        match &r.tag {
            None => {
                x.push_str("<Prefix>");
                x.push_str(&xml_escape(&r.prefix));
                x.push_str("</Prefix>");
            }
            Some((k, v)) => {
                x.push_str("<And><Prefix>");
                x.push_str(&xml_escape(&r.prefix));
                x.push_str("</Prefix><Tag><Key>");
                x.push_str(&xml_escape(k));
                x.push_str("</Key><Value>");
                x.push_str(&xml_escape(v));
                x.push_str("</Value></Tag></And>");
            }
        }
        x.push_str("</Filter><Status>Enabled</Status>");
        match &r.action {
            RuleAction::Expire { days } => {
                x.push_str(&format!("<Expiration><Days>{days}</Days></Expiration>"));
            }
            RuleAction::AbortIncompleteMultipart { days } => x.push_str(&format!(
                "<AbortIncompleteMultipartUpload><DaysAfterInitiation>{days}\
                 </DaysAfterInitiation></AbortIncompleteMultipartUpload>"
            )),
            RuleAction::ExpireNoncurrent { days } => x.push_str(&format!(
                "<NoncurrentVersionExpiration><NoncurrentDays>{days}</NoncurrentDays>\
                 </NoncurrentVersionExpiration>"
            )),
            RuleAction::Transition {
                days,
                storage_class,
            } => x.push_str(&format!(
                "<Transition><Days>{days}</Days><StorageClass>{}</StorageClass></Transition>",
                xml_escape(storage_class)
            )),
            RuleAction::Unread { .. } => {}
        }
        x.push_str("</Rule>");
    }
    x.push_str("</LifecycleConfiguration>");
    x
}

/// The text of an XML element's content, with the five predefined entities read back.
fn xml_text(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The content of the first `<name>` element of `xml`; empty for `<name/>`.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    if let Some((_, rest)) = xml.split_once(&open) {
        return rest
            .split_once(&format!("</{name}>"))
            .map(|(inner, _)| inner);
    }
    [format!("<{name}/>"), format!("<{name} />")]
        .iter()
        .any(|e| xml.contains(e.as_str()))
        .then_some("")
}

fn number(xml: &str, outer: &str, inner: &str) -> Option<u32> {
    element(element(xml, outer)?, inner)?.trim().parse().ok()
}

/// The elements a rule this module writes is made of.
const WRITTEN: [&str; 16] = [
    "ID",
    "Status",
    "Filter",
    "And",
    "Prefix",
    "Tag",
    "Key",
    "Value",
    "Expiration",
    "Days",
    "AbortIncompleteMultipartUpload",
    "DaysAfterInitiation",
    "NoncurrentVersionExpiration",
    "NoncurrentDays",
    "Transition",
    "StorageClass",
];

/// The elements a rule of this module holds at most once.
const ONCE: [&str; 5] = [
    "Tag",
    "Expiration",
    "AbortIncompleteMultipartUpload",
    "NoncurrentVersionExpiration",
    "Transition",
];

/// The longest element name quoted in a report.
const NAMED: usize = 64;

/// The first thing in `rule` that reading its actions and its filter would pass over.
fn unread_element(rule: &str) -> Option<String> {
    let mut seen = [false; ONCE.len()];
    for tag in rule.split('<').skip(1) {
        if tag.starts_with(['/', '!', '?']) {
            continue;
        }
        let name = tag
            .split(|c: char| c == '>' || c == '/' || c.is_whitespace())
            .next()
            .unwrap_or_default();
        // A server may spell out this default.
        if name == "ExpiredObjectDeleteMarker"
            && element(rule, name).map(str::trim) == Some("false")
        {
            continue;
        }
        let repeated = ONCE
            .iter()
            .position(|o| *o == name)
            .and_then(|i| seen.get_mut(i))
            .is_some_and(|s| std::mem::replace(s, true));
        if repeated || !WRITTEN.contains(&name) {
            return Some(name.chars().take(NAMED).collect());
        }
    }
    None
}

/// The actions of one rule that this module reads.
fn actions(rule: &str) -> Vec<RuleAction> {
    let mut out = Vec::new();
    if let Some(days) = number(rule, "Expiration", "Days") {
        out.push(RuleAction::Expire { days });
    }
    if let Some(days) = number(
        rule,
        "AbortIncompleteMultipartUpload",
        "DaysAfterInitiation",
    ) {
        out.push(RuleAction::AbortIncompleteMultipart { days });
    }
    if let Some(days) = number(rule, "NoncurrentVersionExpiration", "NoncurrentDays") {
        out.push(RuleAction::ExpireNoncurrent { days });
    }
    if let (Some(days), Some(class)) = (
        number(rule, "Transition", "Days"),
        element(rule, "Transition").and_then(|t| element(t, "StorageClass")),
    ) {
        out.push(RuleAction::Transition {
            days,
            storage_class: xml_text(class.trim()),
        });
    }
    out
}

/// The enabled rules of a `GetBucketLifecycleConfiguration` document, for comparison with what
/// was applied. A rule with several actions is returned once for each, and whatever this module
/// does not write is returned as [`RuleAction::Unread`], so that no rule passes unnoticed.
pub fn parse_lifecycle_xml(xml: &str) -> Vec<LifecycleRule> {
    let mut rules = Vec::new();
    for rule in xml.split("<Rule>").skip(1) {
        let rule = rule.split_once("</Rule>").map_or(rule, |(inner, _)| inner);
        if element(rule, "Status").map(str::trim) != Some("Enabled") {
            continue;
        }
        let mut found = actions(rule);
        match unread_element(rule) {
            Some(element) => found.push(RuleAction::Unread { element }),
            None if found.is_empty() => found.push(RuleAction::Unread {
                element: "Rule".to_owned(),
            }),
            None => {}
        }
        let filter = element(rule, "Filter").unwrap_or(rule);
        let tag = element(filter, "Tag")
            .and_then(|t| Some((xml_text(element(t, "Key")?), xml_text(element(t, "Value")?))));
        let id = element(rule, "ID").map(xml_text).unwrap_or_default();
        let prefix = element(filter, "Prefix").map(xml_text).unwrap_or_default();
        rules.extend(found.into_iter().map(|action| LifecycleRule {
            id: id.clone(),
            prefix: prefix.clone(),
            tag: tag.clone(),
            action,
        }));
    }
    rules
}

/// How `found` differs from `expected`, as sentences about `bucket`.
pub(crate) fn lifecycle_differences(
    bucket: &str,
    expected: &[LifecycleRule],
    found: &[LifecycleRule],
) -> Vec<String> {
    let mut out = Vec::new();
    for r in expected.iter().filter(|r| !found.contains(r)) {
        out.push(format!(
            "{bucket}: the lifecycle rule {} is not in place",
            r.id
        ));
    }
    for r in found.iter().filter(|r| !expected.contains(r)) {
        let mut ours = expected.iter().filter(|e| e.id == r.id).peekable();
        if ours.peek().is_none() {
            out.push(format!(
                "{bucket}: the bucket has a lifecycle rule {} the settings do not say",
                r.id
            ));
        } else if ours.any(|e| found.contains(e)) {
            out.push(format!(
                "{bucket}: the lifecycle rule {} also does something the settings do not say",
                r.id
            ));
        }
    }
    // A foreign rule with several actions is one rule.
    out.dedup();
    out
}

/// Escapes text for an XML element.
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::Transition;

    #[test]
    fn captures_get_the_tagged_expiry() {
        let p = RetentionPolicy::default();
        let rules = lifecycle_rules(&p, ObjectKind::Capture, "rsh/");
        let exp = rules
            .iter()
            .find(|r| r.id == "rsh-captures-expirable")
            .unwrap();
        assert_eq!(exp.prefix, "rsh/sha256/");
        assert_eq!(exp.action, RuleAction::Expire { days: 30 });
        assert_eq!(
            exp.tag,
            Some(("rsh-retention".to_owned(), "expire".to_owned()))
        );
        let samples = lifecycle_rules(&p, ObjectKind::Sample, "");
        assert!(samples.iter().all(|r| r.id != "rsh-captures-expirable"));
        assert!(samples.iter().any(|r| r.prefix == "staging/"));
    }

    #[test]
    fn rendered_rules_read_back_as_they_were_written() {
        let p = RetentionPolicy {
            objects_transition: Some(Transition {
                days: 60,
                storage_class: "STANDARD_IA".into(),
            }),
            ..RetentionPolicy::default()
        };
        for prefix in ["", "rsh/", "a&b<'\"/"] {
            let rules = lifecycle_rules(&p, ObjectKind::Capture, prefix);
            let read = parse_lifecycle_xml(&render_lifecycle_xml(&rules));
            assert_eq!(read, rules, "{prefix}");
            assert!(lifecycle_differences("captures", &rules, &read).is_empty());
        }
        let rules = lifecycle_rules(&p, ObjectKind::Capture, "");
        // A changed period, a disabled rule and a foreign rule are all differences.
        let xml = render_lifecycle_xml(&rules);
        let changed = xml.replace("<Days>30</Days>", "<Days>31</Days>");
        assert_eq!(
            lifecycle_differences("c", &rules, &parse_lifecycle_xml(&changed)).len(),
            1
        );
        let disabled = xml.replacen("Enabled", "Disabled", 1);
        assert_eq!(
            lifecycle_differences("c", &rules, &parse_lifecycle_xml(&disabled)).len(),
            1
        );
        let mut foreign = rules.clone();
        foreign.push(LifecycleRule {
            id: "hand-made".into(),
            prefix: String::new(),
            tag: None,
            action: RuleAction::Expire { days: 1 },
        });
        assert_eq!(lifecycle_differences("c", &rules, &foreign).len(), 1);
        // Nothing hostile makes the reader fail.
        for text in [
            "<Rule>",
            "<Rule><ID>x</ID>",
            "<Rule><Status>Enabled</Status></Rule>",
            "\u{0}<Rule/>",
        ] {
            let _ = parse_lifecycle_xml(text);
        }
    }

    #[test]
    fn a_rule_this_module_does_not_write_is_reported_as_drift() {
        let rules = lifecycle_rules(&RetentionPolicy::default(), ObjectKind::Capture, "");
        let xml = render_lifecycle_xml(&rules);
        let differences = |xml: &str| lifecycle_differences("c", &rules, &parse_lifecycle_xml(xml));
        let added = |rule: &str| {
            differences(&xml.replace(
                "</LifecycleConfiguration>",
                &format!("{rule}</LifecycleConfiguration>"),
            ))
        };
        // A foreign rule that would delete everything on a date.
        for action in [
            "<Expiration><Date>2020-01-01T00:00:00Z</Date></Expiration>",
            "<NoncurrentVersionTransition><NoncurrentDays>1</NoncurrentDays>\
             <StorageClass>GLACIER</StorageClass></NoncurrentVersionTransition>",
            "<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>",
            "<Expiration><Days>1</Days></Expiration><Transition><Days>1</Days>\
             <StorageClass>GLACIER</StorageClass></Transition>",
        ] {
            let found = added(&format!(
                "<Rule><ID>hand-made</ID><Filter><Prefix></Prefix></Filter>\
                 <Status>Enabled</Status>{action}</Rule>"
            ));
            assert_eq!(found.len(), 1, "{action}: {found:?}");
            assert!(found[0].contains("hand-made"), "{found:?}");
        }
        // The same things added to one of our own rules, which still does what it should.
        let staging = "<Expiration><Days>1</Days></Expiration>";
        for more in [
            "<Transition><Date>2020-01-01T00:00:00Z</Date><StorageClass>GLACIER</StorageClass>\
             </Transition>",
            "<Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition>",
            "<Expiration><Days>2</Days></Expiration>",
        ] {
            let found = differences(&xml.replacen(staging, &format!("{staging}{more}"), 1));
            assert_eq!(found.len(), 1, "{more}: {found:?}");
            assert!(found[0].contains("rsh-staging also"), "{found:?}");
        }
        let sized = xml.replacen(
            "<Filter>",
            "<Filter><ObjectSizeGreaterThan>5</ObjectSizeGreaterThan>",
            1,
        );
        assert_eq!(differences(&sized).len(), 1);
        // Our rule turned into an expiry on a date is not in place.
        let dated = xml.replacen(
            staging,
            "<Expiration><Date>2020-01-01T00:00:00Z</Date></Expiration>",
            1,
        );
        assert_eq!(
            differences(&dated),
            ["c: the lifecycle rule rsh-staging is not in place"]
        );
        // A default the server spells out changes nothing.
        let spelled = xml.replacen(
            staging,
            "<Expiration><Days>1</Days>\
             <ExpiredObjectDeleteMarker>false</ExpiredObjectDeleteMarker></Expiration>",
            1,
        );
        assert!(differences(&spelled).is_empty());
    }

    #[test]
    fn renders_xml_with_escaping_and_transition() {
        let p = RetentionPolicy {
            objects_transition: Some(Transition {
                days: 60,
                storage_class: "STANDARD_IA".into(),
            }),
            ..RetentionPolicy::default()
        };
        let xml = render_lifecycle_xml(&lifecycle_rules(&p, ObjectKind::Capture, "a&b<"));
        assert!(xml.contains("<Prefix>a&amp;b&lt;</Prefix>"));
        assert!(xml.contains("<Transition><Days>60</Days><StorageClass>STANDARD_IA"));
        assert!(xml.contains("<DaysAfterInitiation>1</DaysAfterInitiation>"));
        assert!(xml.contains("<Tag><Key>rsh-retention</Key><Value>expire</Value></Tag>"));
        assert!(!xml.contains("a&b"));
    }
}
