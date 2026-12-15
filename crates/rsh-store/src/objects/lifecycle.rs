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
            id: "rsh-captures-expirable".into(),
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
        }
        x.push_str("</Rule>");
    }
    x.push_str("</LifecycleConfiguration>");
    x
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
