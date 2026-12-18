//! RESP codec: known-answer vectors, partial input, every malformation, round trips.

use bytes::Bytes;
use proptest::prelude::*;
use rsh_proto_redis::resp::{Limits, ProtoError, Value, parse_request, parse_value};

fn lim() -> Limits {
    Limits {
        max_bulk_len: 1 << 16,
        max_multibulk_len: 1024,
        max_inline_len: 4096,
        max_depth: 8,
    }
}

fn b(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

#[test]
fn encoding_known_answers_resp3() {
    let cases: Vec<(Value, &[u8])> = vec![
        (Value::simple("OK"), b"+OK\r\n"),
        (Value::error("ERR x"), b"-ERR x\r\n"),
        (Value::Integer(-42), b":-42\r\n"),
        (Value::Integer(i64::MIN), b":-9223372036854775808\r\n"),
        (Value::bulk(b("")), b"$0\r\n\r\n"),
        (
            Value::Bulk(Bytes::from_static(b"a\r\nb\x00")),
            b"$5\r\na\r\nb\x00\r\n",
        ),
        (Value::NullBulk, b"_\r\n"),
        (Value::NullArray, b"_\r\n"),
        (Value::Null, b"_\r\n"),
        (Value::Boolean(true), b"#t\r\n"),
        (Value::Boolean(false), b"#f\r\n"),
        (Value::Double("3.14".into()), b",3.14\r\n"),
        (Value::Double("inf".into()), b",inf\r\n"),
        (
            Value::BigNumber("3492890328409238509324850943850943825024385".into()),
            b"(3492890328409238509324850943850943825024385\r\n",
        ),
        (Value::BulkError(b("SYNTAX x")), b"!8\r\nSYNTAX x\r\n"),
        (
            Value::Verbatim {
                format: *b"txt",
                text: b("Some"),
            },
            b"=8\r\ntxt:Some\r\n",
        ),
        (Value::Array(vec![]), b"*0\r\n"),
        (
            Value::Array(vec![Value::Integer(1), Value::Null]),
            b"*2\r\n:1\r\n_\r\n",
        ),
        (Value::Set(vec![Value::simple("a")]), b"~1\r\n+a\r\n"),
        (
            Value::Map(vec![(Value::simple("k"), Value::Integer(1))]),
            b"%1\r\n+k\r\n:1\r\n",
        ),
        (
            Value::Attribute(vec![(Value::simple("k"), Value::Integer(1))]),
            b"|1\r\n+k\r\n:1\r\n",
        ),
        (
            Value::Push(vec![Value::text("message")]),
            b">1\r\n$7\r\nmessage\r\n",
        ),
    ];
    for (v, want) in cases {
        assert_eq!(v.clone().for_protocol(3).to_bytes(), want, "{v:?}");
    }
}

#[test]
fn resp2_downgrade_known_answers() {
    let cases: Vec<(Value, &[u8])> = vec![
        (Value::Null, b"$-1\r\n"),
        (Value::NullArray, b"*-1\r\n"),
        (Value::NullBulk, b"$-1\r\n"),
        (Value::Boolean(true), b":1\r\n"),
        (Value::Double("1.5".into()), b"$3\r\n1.5\r\n"),
        (Value::BigNumber("12".into()), b"$2\r\n12\r\n"),
        (Value::BulkError(b("E x")), b"-E x\r\n"),
        (
            Value::Verbatim {
                format: *b"txt",
                text: b("hi"),
            },
            b"$2\r\nhi\r\n",
        ),
        (Value::Set(vec![Value::Null]), b"*1\r\n$-1\r\n"),
        (Value::Push(vec![Value::Boolean(false)]), b"*1\r\n:0\r\n"),
        (
            Value::Map(vec![(Value::text("a"), Value::Null)]),
            b"*2\r\n$1\r\na\r\n$-1\r\n",
        ),
    ];
    for (v, want) in cases {
        assert_eq!(v.clone().for_protocol(2).to_bytes(), want, "{v:?}");
    }
}

#[test]
fn simple_strings_cannot_carry_line_breaks() {
    assert_eq!(Value::simple("a\r\nb").to_bytes(), b"+a  b\r\n");
    assert_eq!(Value::error("E\nx").to_bytes(), b"-E x\r\n");
}

#[test]
fn parsing_known_answers() {
    let cases: Vec<(&[u8], Value)> = vec![
        (b"+OK\r\n", Value::simple("OK")),
        (b"-ERR\r\n", Value::error("ERR")),
        (b":9223372036854775807\r\n", Value::Integer(i64::MAX)),
        (b":-9223372036854775808\r\n", Value::Integer(i64::MIN)),
        (b"$-1\r\n", Value::NullBulk),
        (b"*-1\r\n", Value::NullArray),
        (b"_\r\n", Value::Null),
        (b"$3\r\na\nb\r\n", Value::Bulk(Bytes::from_static(b"a\nb"))),
        (b"#t\r\n", Value::Boolean(true)),
        (b",-1.5e3\r\n", Value::Double("-1.5e3".into())),
        (b"(-1\r\n", Value::BigNumber("-1".into())),
        (b"!3\r\nE x\r\n", Value::BulkError(b("E x"))),
        (
            b"=7\r\nmkd:a b\r\n",
            Value::Verbatim {
                format: *b"mkd",
                text: b("a b"),
            },
        ),
        (
            b"%1\r\n$1\r\nk\r\n~1\r\n#f\r\n",
            Value::Map(vec![(
                Value::text("k"),
                Value::Set(vec![Value::Boolean(false)]),
            )]),
        ),
        (
            b">2\r\n+a\r\n:1\r\n",
            Value::Push(vec![Value::simple("a"), Value::Integer(1)]),
        ),
        (
            b"|1\r\n+k\r\n+v\r\n",
            Value::Attribute(vec![(Value::simple("k"), Value::simple("v"))]),
        ),
    ];
    for (raw, want) in cases {
        assert_eq!(
            parse_value(raw, &lim()),
            Ok(Some((want, raw.len()))),
            "{}",
            String::from_utf8_lossy(raw)
        );
        for cut in 0..raw.len() {
            assert_eq!(parse_value(&raw[..cut], &lim()), Ok(None), "partial {cut}");
        }
    }
}

#[test]
fn value_malformations() {
    let deep = "*1\r\n".repeat(20) + ":1\r\n";
    let cases: Vec<(&[u8], ProtoError)> = vec![
        (b"?x\r\n", ProtoError::UnknownType { byte: b'?' }),
        (b"+OK\n", ProtoError::Malformed),
        (b":12a\r\n", ProtoError::Malformed),
        (b":99999999999999999999\r\n", ProtoError::Malformed),
        (b"#x\r\n", ProtoError::Malformed),
        (b"$2\r\nabc\r\n", ProtoError::BadTerminator),
        (b"$99999999\r\n", ProtoError::InvalidBulkLength),
        (b"$-2\r\n", ProtoError::InvalidBulkLength),
        (b"*2000\r\n", ProtoError::InvalidMultibulkLength),
        (b"%600\r\n", ProtoError::InvalidMultibulkLength),
        (b"~-1\r\n", ProtoError::Malformed),
        (b"=3\r\ntxt\r\n", ProtoError::Malformed),
        (deep.as_bytes(), ProtoError::TooDeep),
    ];
    for (raw, want) in cases {
        assert_eq!(
            parse_value(raw, &lim()),
            Err(want),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn request_known_answers() {
    let r = parse_request(
        b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$4\r\n\r\n\x00\xff\r\nGET",
        &lim(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        r.args,
        vec![b("SET"), b("k"), Bytes::from_static(b"\r\n\x00\xff")]
    );
    assert_eq!(r.raw_len, 30);
    assert!(!r.inline);
    let r = parse_request(b"  set  a   'b c'  \n", &lim())
        .unwrap()
        .unwrap();
    assert_eq!(r.args, vec![b("set"), b("a"), b("b c")]);
    assert!(r.inline);
    let r = parse_request(b"get \"\\x00\\x41\\t\\\"\"\r\n", &lim())
        .unwrap()
        .unwrap();
    assert_eq!(r.args, vec![b("get"), Bytes::from_static(b"\x00A\t\"")]);
    // Zero or negative array lengths are empty requests, consumed and skipped.
    for empty in [&b"*0\r\n"[..], b"*-1\r\n", b"*-2\r\n", b"\r\n", b"   \n"] {
        let r = parse_request(empty, &lim()).unwrap().unwrap();
        assert!(r.args.is_empty());
        assert_eq!(r.raw_len, empty.len());
    }
}

#[test]
fn request_malformations() {
    let long = vec![b'a'; 5000];
    let cases: Vec<(&[u8], ProtoError)> = vec![
        (b"*x\r\n", ProtoError::InvalidMultibulkLength),
        (b"*1025\r\n", ProtoError::InvalidMultibulkLength),
        (b"*1\r\n+x\r\n", ProtoError::ExpectedDollar { got: b'+' }),
        (b"*1\r\n$x\r\n", ProtoError::InvalidBulkLength),
        (b"*1\r\n$-1\r\n", ProtoError::InvalidBulkLength),
        (b"*1\r\n$70000\r\n", ProtoError::InvalidBulkLength),
        (
            b"*1\r\n$999999999999999999\r\n",
            ProtoError::InvalidBulkLength,
        ),
        (b"*1\r\n$1\r\nabc", ProtoError::BadTerminator),
        (b"get 'a\r\n", ProtoError::UnbalancedQuotes),
        (b"get \"a\"b\r\n", ProtoError::UnbalancedQuotes),
        (&long, ProtoError::InlineTooBig),
    ];
    for (raw, want) in cases {
        assert_eq!(
            parse_request(raw, &lim()),
            Err(want),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

fn arb_text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 _.:-]{0,12}"
}

fn arb_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        arb_text().prop_map(Value::simple),
        arb_text().prop_map(Value::error),
        any::<i64>().prop_map(Value::Integer),
        proptest::collection::vec(any::<u8>(), 0..32).prop_map(|v| Value::Bulk(Bytes::from(v))),
        Just(Value::NullBulk),
        Just(Value::NullArray),
        Just(Value::Null),
        any::<bool>().prop_map(Value::Boolean),
        "-?[0-9]{1,8}(\\.[0-9]{1,4})?".prop_map(Value::Double),
        "-?[0-9]{1,40}".prop_map(Value::BigNumber),
        proptest::collection::vec(any::<u8>(), 0..16)
            .prop_map(|v| Value::BulkError(Bytes::from(v))),
        proptest::collection::vec(any::<u8>(), 0..16).prop_map(|v| Value::Verbatim {
            format: *b"txt",
            text: Bytes::from(v)
        }),
    ];
    leaf.prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Set),
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Push),
            proptest::collection::vec((inner.clone(), inner.clone()), 0..4).prop_map(Value::Map),
            proptest::collection::vec((inner.clone(), inner), 0..3).prop_map(Value::Attribute),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn values_round_trip(v in arb_value()) {
        let enc = v.to_bytes();
        prop_assert_eq!(parse_value(&enc, &lim()), Ok(Some((v.clone(), enc.len()))));
        for cut in [0, enc.len() / 3, enc.len().saturating_sub(1)] {
            if cut < enc.len() {
                prop_assert_eq!(parse_value(&enc[..cut], &lim()), Ok(None));
            }
        }
        let v2 = v.for_protocol(2).to_bytes();
        let back = parse_value(&v2, &lim()).unwrap().unwrap();
        prop_assert_eq!(back.1, v2.len());
    }

    #[test]
    fn requests_round_trip(args in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 1..16)) {
        let mut enc = format!("*{}\r\n", args.len()).into_bytes();
        for a in &args {
            enc.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            enc.extend_from_slice(a);
            enc.extend_from_slice(b"\r\n");
        }
        let r = parse_request(&enc, &lim()).unwrap().unwrap();
        prop_assert_eq!(r.raw_len, enc.len());
        let got: Vec<Vec<u8>> = r.args.iter().map(|x| x.to_vec()).collect();
        prop_assert_eq!(got, args);
        for cut in 0..enc.len() {
            prop_assert_eq!(parse_request(&enc[..cut], &lim()), Ok(None));
        }
    }

    #[test]
    fn inline_round_trip(words in proptest::collection::vec("[!#-&(-)+-~]{1,12}", 1..8)) {
        let line = format!("{}\r\n", words.join(" "));
        let r = parse_request(line.as_bytes(), &lim()).unwrap().unwrap();
        let got: Vec<String> = r.args.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect();
        prop_assert_eq!(got, words);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(Some(r)) = parse_request(&bytes, &lim()) {
            prop_assert!(r.raw_len <= bytes.len());
        }
        if let Ok(Some((_, n))) = parse_value(&bytes, &lim()) {
            prop_assert!(n <= bytes.len());
        }
    }
}
