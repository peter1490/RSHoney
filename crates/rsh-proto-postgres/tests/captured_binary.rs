//! Binary result formats against pairs captured from a PostgreSQL reference server.

use proptest::prelude::*;
use rsh_proto_postgres::types::text_to_binary;

#[test]
fn every_captured_value_converts_to_what_the_reference_sent() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/captured-postgres-18.7/binary-types.json"
    ))
    .unwrap();
    let values = fixture["values"].as_array().unwrap();
    assert!(values.len() >= 105);
    let mut wrong = Vec::new();
    for v in values {
        let oid = u32::try_from(v["oid"].as_u64().unwrap()).unwrap();
        let text = v["text"].as_str().unwrap();
        let expected = v["binary"].as_str().unwrap();
        let got = text_to_binary(oid, text.as_bytes()).map(hex::encode);
        if got.as_deref() != Some(expected) {
            wrong.push(format!("{} {text:?}: {got:?} != {expected}", v["type"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// Recorded values come from personas and descriptors, but no text may panic a converter.
    #[test]
    fn no_text_panics_a_converter(
        oid in prop_oneof![
            prop::sample::select(vec![
                27u32, 271, 600, 601, 602, 603, 604, 628, 650, 718, 774, 790, 829, 869,
                2205, 2949, 3614, 3615, 3643, 3645, 5038,
                1020, 1041, 1082, 1114, 1184, 1560, 1562, 3220, 3904, 3906, 3908, 3910,
                3912, 3926, 4072, 4451, 4532, 4535, 5069, 6150,
            ]),
            any::<u32>(),
        ],
        text in prop_oneof![
            "[0-9a-fA-F,;:.+$/ \\\\\"(){}\\[\\]<>-]{0,48}",
            "(empty|infinity|-infinity|\\{|\\[|\\()?.{0,24}",
            "(!|\\(|\\)| |&|\\||<->|<9>|'a'|'b\\\\|:[0-9ABC*,]{0,4}){0,24}",
        ],
    ) {
        let _ = text_to_binary(oid, text.as_bytes());
    }
}
