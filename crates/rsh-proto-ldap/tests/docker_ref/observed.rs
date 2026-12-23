//! What slapd 2.6.15 was observed to do where the engine's defaults differ: the settings
//! the comparison turns on. The texts are slapd's, as it sent them to these requests.

use std::collections::BTreeMap;

use rsh_proto_ldap::eval::{AttributeOptions, UnknownEval};
use rsh_proto_ldap::persona::{Diagnostic, OperationalWrites, Situation, WriteAccess};
use rsh_proto_ldap::{LdapPersona, Outcome};

const DIAGNOSTICS: &str = r#"
value_exists: { code: 20, message: "modify/{change}: {attribute}: value #{index} already exists" }
value_repeated: { code: 20, message: "{attribute}: value #{index} provided more than once" }
value_missing: { code: 16, message: "modify/{change}: {attribute}: no such value" }
attribute_missing: { code: 16, message: "modify/{change}: {attribute}: no such attribute" }
attribute_undefined: { code: 17, message: "{attribute}: attribute type undefined" }
attribute_required: { code: 65, message: "object class '{class}' requires attribute '{attribute}'" }
attribute_not_allowed: { code: 65, message: "attribute '{attribute}' not allowed" }
change_needs_values: { code: 2, message: "modify/{change} operation requires values" }
increment_inapplicable: { code: 19, message: "{attribute}: attribute syntax inappropriate for increment" }
modify_operation_unknown: { code: 2, message: "unrecognized modify operation" }
value_invalid: { code: 21, message: "{attribute}: value #{index} invalid per syntax" }
single_valued: { code: 19, message: "{attribute}: multiple values provided" }
no_user_modification: { code: 19, message: "{attribute}: no user modification allowed" }
object_class_unknown: { code: 21, message: "objectClass: value #{index} invalid per syntax" }
object_class_missing: { code: 65, message: "no objectClass attribute" }
structural_class_missing: { code: 65, message: "no structural object class provided" }
structural_class_conflict: { code: 65, message: "invalid structural object class chain ({class}/{other})" }
structural_class_change: { code: 69, message: "structural object class modification from '{class}' to '{other}' not allowed" }
naming_attribute_removed: { code: 64, message: "naming attribute '{attribute}' is not present in entry" }
add_without_attributes: { code: 2, message: "no attributes provided" }
add_attribute_without_values: { code: 2, message: "no values for attribute type" }
attribute_repeated: { code: 20, message: "attribute '{attribute}' provided more than once" }
add_root_dse: { code: 68, message: "root DSE already exists" }
delete_root_dse: { code: 53, message: "cannot delete the root DSE" }
modify_root_dse: { code: 53, message: "modify upon the root DSE not supported" }
delete_subschema: { code: 53, message: "cannot delete the root DSE" }
modify_subschema: { code: 53, message: "modification of subschema subentry not supported" }
outside_contexts_write: { code: 53, message: "no global superior knowledge" }
not_leaf: { code: 66, message: "subordinate objects must be deleted first" }
dn_invalid: { code: 34, message: "invalid DN" }
new_rdn_invalid: { code: 34, message: "invalid new RDN" }
new_superior_missing: { code: 32, message: "new superior not found", no_matched_dn: true }
rename_across_servers: { code: 71, message: "cannot rename between DSAs" }
rename_below_itself: { code: 53, message: "cannot place an entry below itself" }
add_denied: { code: 50, message: "no write access to parent" }
delete_denied: { code: 50, message: "no write access to parent" }
modify_denied: { code: 50 }
rename_denied: { code: 50, message: "no write access to parent's children" }
password_new_empty: { code: 53, message: "new password value is empty" }
password_user_missing: { code: 32 }
password_user_invalid: { code: 21, message: "Invalid DN" }
compare_dn_attribute: { code: 53, message: "entryDN compare not supported" }
compare_value_invalid: { code: 21, message: "value does not conform to assertion syntax" }
sort_attribute_unknown: { code: 16, message: "serverSort control: Unrecognized attribute type in sort key" }
sort_no_ordering: { code: 18, message: "serverSort control: No ordering rule" }
sort_undecodable: { code: 2, message: "serverSort control: decoding error" }
paged_repeated: { code: 2, message: "paged results control specified multiple times" }
paged_size_invalid: { code: 2, message: "paged results control size invalid" }
paged_value_absent: { code: 2, message: "paged results control value is absent" }
manage_dsa_it_repeated: { code: 2, message: "manageDSAit control specified multiple times" }
manage_dsa_it_value: { code: 2, message: "manageDSAit control value not absent" }
control_not_applicable: { code: 12, message: "critical extension is unavailable" }
cancel_value_invalid: { code: 2, message: "message ID parse failed" }
pre_read_invalid: { code: 2, message: "preread control: decoding error" }
post_read_invalid: { code: 2, message: "postread control: decoding error" }
filter_attribute_invalid: { message: "AttributeDescription contains inappropriate characters" }
filter_attribute_empty: { message: "empty AttributeDescription" }
"#;

/// An ordinary user of this slapd writes nothing.
const ACCESS: &str = r#"
denied: insufficient_access
rules:
  - { who: [administrators] }
"#;

const OPERATIONAL: &str = r#"
on_add:
  - { name: structuralObjectClass, source: structural_class }
  - { name: entryUUID, source: uuid }
  - { name: creatorsName, source: writer }
  - { name: createTimestamp, source: value, value: { rule: time, format: "%Y%m%d%H%M%SZ" } }
  - { name: entryCSN, source: value, value: { rule: time, format: "%Y%m%d%H%M%S.%6Z#000000#000#000000" } }
  - { name: modifiersName, source: writer }
  - { name: modifyTimestamp, source: value, value: { rule: time, format: "%Y%m%d%H%M%SZ" } }
on_modify:
  - { name: entryCSN, source: value, value: { rule: time, format: "%Y%m%d%H%M%S.%6Z#000000#000#000000" } }
  - { name: modifiersName, source: writer }
  - { name: modifyTimestamp, source: value, value: { rule: time, format: "%Y%m%d%H%M%SZ" } }
"#;

/// Result texts of outcomes (rather than of situations) that slapd explains.
const TEXTS: &[(Outcome, i64, &str)] = &[
    (Outcome::SearchBadTimeLimit, 2, "invalid time limit"),
    (Outcome::CancelNoSuchOperation, 119, "message ID not found"),
];

pub fn apply(p: &mut LdapPersona) {
    p.diagnostics = serde_yaml_ng::from_str::<BTreeMap<Situation, Diagnostic>>(DIAGNOSTICS)
        .expect("diagnostics");
    for (outcome, code, message) in TEXTS {
        let spec = p.results.get(outcome).cloned();
        let mut spec = spec.unwrap_or_else(|| rsh_proto_ldap::persona::ResultSpec {
            code: *code,
            message: String::new(),
            matched_dn: Default::default(),
            referral: None,
        });
        spec.code = *code;
        spec.message = (*message).to_owned();
        p.results.insert(*outcome, spec);
    }
    p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
    p.writes.operational =
        Some(serde_yaml_ng::from_str::<OperationalWrites>(OPERATIONAL).expect("operational"));
    p.writes.canonical_forms = true;
    p.writes.replaced_attribute_last = true;
    p.start_tls.resets_identity = true;
    p.connection.cancels_waiting = true;
    p.matching.unknown_object_class = UnknownEval::Undefined;
    p.matching.attribute_options = AttributeOptions::Distinct;
    p.tolerance.empty_substrings = true;
    p.search.selectors.object_class_prefix = Some("@".into());
    if let Some(paging) = p.paging.as_mut() {
        paging.signed_entry_cookie = true;
    }
}
