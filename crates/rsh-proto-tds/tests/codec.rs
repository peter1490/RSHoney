//! Codec known-answer vectors, round trips, and arbitrary-input properties (LOGIN7 fuzzed
//! field by field).

use proptest::prelude::*;
use rsh_proto_tds::codec::login7::{
    self, FIXED_LEN_72, Feature, Login7Builder, LoginLimits, deobfuscate, obfuscate,
};
use rsh_proto_tds::codec::packet::{Assembler, FramingError, PacketHeader, frame, ptype, status};
use rsh_proto_tds::codec::prelogin;
use rsh_proto_tds::codec::request::{
    AllHeaders, ProcRef, RpcLimits, RpcParam, encode_rpc_call, encode_sql_batch,
    parse_fed_auth_token, parse_rpc, parse_sql_batch, parse_transaction_manager,
};
use rsh_proto_tds::codec::token::{MessageToken, Token, TokenWriter, decode_stream, tok};
use rsh_proto_tds::codec::types::{ColumnDef, RawValue, TypeInfo, code};
use rsh_proto_tds::codec::{CodecError, ucs2};
use rsh_proto_tds::sql::classify::{ClassifierRules, Input, classify};
use rsh_proto_tds::sql::lexer::{lex, normalize};

const V74: u32 = 0x7400_0004;

// --- known answers (from the protocol definition) ---------------------------------------------

#[test]
fn password_obfuscation_known_answer() {
    // 'a' = 0x61 0x00 → nibble swap 0x16 ^ 0xA5 = 0xB3; 0x00 → 0xA5.
    assert_eq!(obfuscate(&ucs2::encode("a")), vec![0xB3, 0xA5]);
    assert_eq!(deobfuscate(&[0xB3, 0xA5]), ucs2::encode("a"));
}

#[test]
fn packet_header_known_answer() {
    let h = PacketHeader::parse(&[0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00]).unwrap();
    assert_eq!(
        (h.ptype, h.status, h.length, h.spid, h.packet_id),
        (0x12, 1, 47, 0, 1)
    );
    assert!(h.is_eom());
    assert_eq!(h.payload_len(), Some(39));
    assert_eq!(PacketHeader::parse(&[0x12, 0x01, 0x00]), None);
}

#[test]
fn prelogin_known_answer() {
    let payload = [
        0x00, 0x00, 0x10, 0x00, 0x06, // version at 16, 6 bytes
        0x01, 0x00, 0x16, 0x00, 0x01, // encryption at 22
        0x03, 0x00, 0x17, 0x00, 0x04, // thread id at 23
        0xFF, //
        0x0F, 0x00, 0x07, 0xD0, 0x00, 0x00, // version 15.0.2000.0
        0x02, //
        0x00, 0x00, 0x04, 0xD2, // 1234
    ];
    let p = prelogin::parse(&payload, 16).unwrap();
    let v = p.version().unwrap();
    assert_eq!((v.major, v.minor, v.build, v.sub_build), (15, 0, 2000, 0));
    assert_eq!(p.encryption(), Some(2));
    assert_eq!(p.thread_id(), Some(1234));
    assert!(p.issues.is_empty());
    // Re-encoding the parsed options gives the same bytes.
    let opts: Vec<(u8, Vec<u8>)> = p
        .options
        .iter()
        .map(|o| (o.token, o.value.clone()))
        .collect();
    assert_eq!(prelogin::encode(&opts).unwrap(), payload.to_vec());
}

#[test]
fn prelogin_malformations() {
    // Unterminated table.
    assert!(prelogin::parse(&[0x00, 0x00, 0x05, 0x00, 0x01], 8).is_err());
    // Value beyond the payload.
    assert!(prelogin::parse(&[0x00, 0x00, 0x06, 0x00, 0x09, 0xFF], 8).is_err());
    // Too many options.
    let mut many = Vec::new();
    for i in 0..10u8 {
        many.extend([i, 0x00, 0x33, 0x00, 0x00]);
    }
    many.push(0xFF);
    assert!(prelogin::parse(&many, 4).is_err());
    // Duplicates and trailing bytes are kept and reported.
    let dup = [
        0x01, 0x00, 0x0B, 0x00, 0x01, 0x01, 0x00, 0x0B, 0x00, 0x01, 0xFF, 0x02, 0xAA,
    ];
    let p = prelogin::parse(&dup, 8).unwrap();
    assert_eq!(p.options.len(), 2);
    assert!(!p.issues.is_empty());
}

#[test]
fn login7_known_layout() {
    let b = Login7Builder {
        username: "u".into(),
        password: "p".into(),
        ..Login7Builder::default()
    };
    let raw = b.encode();
    assert_eq!(
        u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize,
        raw.len()
    );
    assert_eq!(&raw[4..8], &0x7400_0004u32.to_le_bytes());
    let user_off = usize::from(u16::from_le_bytes([raw[40], raw[41]]));
    assert_eq!(u16::from_le_bytes([raw[42], raw[43]]), 1);
    assert_eq!(&raw[user_off..user_off + 2], &[b'u', 0]);
    let pw_off = usize::from(u16::from_le_bytes([raw[44], raw[45]]));
    assert_eq!(
        &raw[pw_off..pw_off + 2],
        obfuscate(&ucs2::encode("p")).as_slice()
    );
    let l = login7::parse(&raw, LoginLimits::default()).unwrap();
    assert_eq!(l.fixed_len, FIXED_LEN_72);
    assert_eq!(l.password_text(), Ok("p".into()));
}

#[test]
fn token_stream_known_answer() {
    let mut w = TokenWriter::new(V74);
    w.done(tok::DONE, 0x10, 0xC1, 3);
    assert_eq!(
        w.into_bytes(),
        vec![0xFD, 0x10, 0x00, 0xC1, 0x00, 3, 0, 0, 0, 0, 0, 0, 0]
    );
    let mut w = TokenWriter::new(V74);
    w.login_ack(1, V74, "X", [1, 2, 3, 4]).unwrap();
    assert_eq!(
        w.into_bytes(),
        vec![
            0xAD, 0x0C, 0x00, 0x01, 0x74, 0x00, 0x00, 0x04, 0x01, b'X', 0x00, 1, 2, 3, 4
        ]
    );
}

// --- round trips -------------------------------------------------------------------------------

fn text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 _.\\-éß漢]{0,40}"
}

proptest! {
    #[test]
    fn login7_round_trip(
        user in text(), pw in text(), host in text(), app in text(), db in text(),
        lang in text(), newpw in text(), sspi in prop::collection::vec(any::<u8>(), 0..64),
        feat in prop::collection::vec(any::<u8>(), 0..32), packet_size in any::<u32>(),
    ) {
        let b = Login7Builder {
            username: user.clone(), password: pw.clone(), hostname: host.clone(),
            app_name: app.clone(), database: db.clone(), language: lang.clone(),
            change_password: newpw.clone(), sspi: sspi.clone(), packet_size,
            features: vec![Feature { id: 0x0A, data: feat.clone() }],
            ..Login7Builder::default()
        };
        let l = login7::parse(&b.encode(), LoginLimits::default()).unwrap();
        prop_assert_eq!(&l.username, &user);
        prop_assert_eq!(l.password_text(), Ok(pw));
        prop_assert_eq!(&l.hostname, &host);
        prop_assert_eq!(&l.app_name, &app);
        prop_assert_eq!(&l.database, &db);
        prop_assert_eq!(&l.language, &lang);
        prop_assert_eq!(&l.sspi, &sspi);
        prop_assert_eq!(l.packet_size, packet_size);
        prop_assert_eq!(&l.features, &vec![Feature { id: 0x0A, data: feat }]);
        if !newpw.is_empty() {
            prop_assert_eq!(l.change_password_text(), Some(Ok(newpw)));
        }
    }

    #[test]
    fn prelogin_round_trip(opts in prop::collection::vec((0u8..0xFE, prop::collection::vec(any::<u8>(), 0..40)), 0..12)) {
        let enc = prelogin::encode(&opts).unwrap();
        let p = prelogin::parse(&enc, 64).unwrap();
        let back: Vec<(u8, Vec<u8>)> = p.options.iter().map(|o| (o.token, o.value.clone())).collect();
        prop_assert_eq!(back, opts);
    }

    #[test]
    fn framing_round_trip(payload in prop::collection::vec(any::<u8>(), 0..20_000), size in 9usize..9000, ty in any::<u8>()) {
        let (bytes, _) = frame(ty, 0, &payload, size, 7, 1);
        let mut asm = Assembler::new(1 << 20);
        let mut rest = bytes.as_slice();
        let mut out = None;
        while !rest.is_empty() {
            let h = PacketHeader::parse(rest).unwrap();
            prop_assert!(usize::from(h.length) <= size.max(9));
            let (pkt, tail) = rest.split_at(usize::from(h.length));
            rest = tail;
            if let Some(m) = asm.push(h, &pkt[8..]).unwrap() {
                out = Some(m);
            }
        }
        prop_assert_eq!(out.unwrap().payload, payload);
    }

    #[test]
    fn messages_round_trip(number in any::<i32>(), state in any::<u8>(), class in any::<u8>(), msg in text(), server in text(), line in any::<i32>()) {
        let m = MessageToken { number, state, class, message: msg, server, procedure: String::new(), line };
        let mut w = TokenWriter::new(V74);
        w.message(true, &m).unwrap();
        w.message(false, &m).unwrap();
        let d = decode_stream(&w.into_bytes(), V74, 8);
        prop_assert_eq!(d.error, None);
        prop_assert_eq!(d.tokens, vec![Token::Error(m.clone()), Token::Info(m)]);
    }

    #[test]
    fn rows_round_trip(texts in prop::collection::vec(prop::option::of(text()), 1..6), ints in prop::collection::vec(any::<i32>(), 1..6)) {
        let cols = vec![
            ColumnDef { user_type: 0, flags: 1, type_info: TypeInfo::ShortLen { ty: code::NVARCHAR, len: 400, collation: Some([9, 4, 0xD0, 0, 0x34]) }, table_name: None, name: "t".into() },
            ColumnDef { user_type: 0, flags: 1, type_info: TypeInfo::ByteLen { ty: code::INTN, len: 4 }, table_name: None, name: "i".into() },
        ];
        let mut w = TokenWriter::new(V74);
        w.col_metadata(&cols).unwrap();
        let mut rows = Vec::new();
        for (t, i) in texts.iter().zip(&ints) {
            let values = vec![
                t.as_ref().map_or(RawValue { null: true, data: vec![], text_ptr: vec![] }, |s| RawValue::new(ucs2::encode(s))),
                RawValue::new(i.to_le_bytes().to_vec()),
            ];
            w.row(&cols, &values).unwrap();
            rows.push(values);
        }
        let d = decode_stream(&w.into_bytes(), V74, 100);
        prop_assert_eq!(d.error, None);
        let got: Vec<Vec<RawValue>> = d.tokens.into_iter().filter_map(|t| match t { Token::Row { values, .. } => Some(values), _ => None }).collect();
        prop_assert_eq!(got, rows);
    }

    #[test]
    fn rpc_round_trip(name in "[a-z_]{1,20}", s in text(), n in any::<i32>(), id in 1u16..16) {
        let params = vec![
            RpcParam { name: "@s".into(), status: 0, type_info: TypeInfo::ShortLen { ty: code::NVARCHAR, len: 8000, collation: Some([9, 4, 0xD0, 0, 0x34]) }, value: RawValue::new(ucs2::encode(&s)) },
            RpcParam { name: "@n".into(), status: 1, type_info: TypeInfo::ByteLen { ty: code::INTN, len: 4 }, value: RawValue::new(n.to_le_bytes().to_vec()) },
        ];
        let mut payload = AllHeaders::encode(&[AllHeaders::transaction_header(9, 1)]);
        payload.extend(encode_rpc_call(&ProcRef::Name { name: name.clone() }, 0, &params).unwrap());
        payload.push(0xFF);
        payload.extend(encode_rpc_call(&ProcRef::Id { id }, 2, &params).unwrap());
        let r = parse_rpc(&payload, true, RpcLimits { max_calls: 4, max_params: 8, max_value: 1 << 16, max_headers: 4 }).unwrap();
        prop_assert_eq!(r.headers.unwrap().transaction(), Some((9, 1)));
        prop_assert_eq!(r.calls.len(), 2);
        prop_assert_eq!(&r.calls[0].proc, &ProcRef::Name { name });
        prop_assert_eq!(&r.calls[0].params, &params);
        prop_assert_eq!(&r.calls[1].proc, &ProcRef::Id { id });
        prop_assert!(r.unparsed.is_empty());
    }

    #[test]
    fn table_named_columns_round_trip(parts in prop::collection::vec("[a-z]{1,12}", 0..5), version in prop::sample::select(vec![V74, 0x7100_0001, 0x7000_0000])) {
        let col = ColumnDef { user_type: 0, flags: 9, type_info: TypeInfo::LongLen { ty: code::NTEXT, len: 64, collation: Some([9, 4, 0xD0, 0, 0x34]) }, table_name: Some(parts.clone()), name: "c".into() };
        let mut w = TokenWriter::new(version);
        w.col_metadata(std::slice::from_ref(&col)).unwrap();
        let d = decode_stream(&w.into_bytes(), version, 4);
        prop_assert_eq!(d.error, None);
        // Before 7.2 there is one string only.
        let expected = if version >= 0x7200_0000 || parts.is_empty() { parts } else { vec![parts.join(".")] };
        match &d.tokens[..] {
            [Token::ColMetadata { columns: Some(cols) }] => prop_assert_eq!(cols[0].table_name.as_ref(), Some(&expected)),
            other => prop_assert!(false, "{other:?}"),
        }
    }

    #[test]
    fn table_name_bytes_are_bounded_by_the_input(tail in prop::collection::vec(any::<u8>(), 0..64), version in prop::sample::select(vec![V74, 0x7100_0001])) {
        // One image column whose table name and column name are arbitrary.
        let mut raw = vec![0x81, 1, 0];
        raw.extend_from_slice(if version == V74 { &[0; 4] } else { &[0; 2] });
        raw.extend_from_slice(&[9, 0, 0x22, 16, 0, 0, 0]);
        raw.extend_from_slice(&tail);
        let d = decode_stream(&raw, version, 8);
        for t in &d.tokens {
            if let Token::ColMetadata { columns: Some(cols) } = t {
                let chars: usize = cols.iter().filter_map(|c| c.table_name.as_ref()).flatten().map(|p| p.len()).sum();
                prop_assert!(chars <= raw.len() * 2);
            }
        }
    }

    #[test]
    fn batch_round_trip(s in text()) {
        let b = parse_sql_batch(&encode_sql_batch(Some(&[]), &s), true, 4).unwrap();
        prop_assert_eq!(b.text, s);
    }
}

// --- arbitrary input ---------------------------------------------------------------------------

/// Offsets of the (offset, length) pairs in the LOGIN7 fixed part.
const REF_FIELDS: [usize; 12] = [36, 40, 44, 48, 52, 56, 60, 64, 68, 78, 82, 86];

fn base_login() -> Vec<u8> {
    Login7Builder {
        username: "user".into(),
        password: "secret".into(),
        database: "db".into(),
        sspi: vec![1, 2, 3],
        change_password: "next".into(),
        features: vec![Feature {
            id: 0x02,
            data: vec![2, 0, 0, 0, 0],
        }],
        ..Login7Builder::default()
    }
    .encode()
}

fn check_login(raw: &[u8]) {
    if let Ok(l) = login7::parse(raw, LoginLimits { max_features: 8 }) {
        // Everything parsed lies inside the record.
        assert!(l.password.len() <= raw.len());
        assert!(l.sspi.len() <= raw.len());
        assert!(l.username.len() <= raw.len() * 2);
        assert!(l.features.len() <= 8);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn login7_fuzzed_field_by_field(field in 0usize..REF_FIELDS.len(), off in any::<u16>(), len in any::<u16>()) {
        let mut raw = base_login();
        let at = REF_FIELDS[field];
        raw[at..at + 2].copy_from_slice(&off.to_le_bytes());
        raw[at + 2..at + 4].copy_from_slice(&len.to_le_bytes());
        check_login(&raw);
    }

    #[test]
    fn login7_fuzzed_scalars(declared in any::<u32>(), version in any::<u32>(), sspi_long in any::<u32>(), flags3 in any::<u8>(), cut in 0usize..400) {
        let mut raw = base_login();
        raw[0..4].copy_from_slice(&declared.to_le_bytes());
        raw[4..8].copy_from_slice(&version.to_le_bytes());
        raw[27] = flags3;
        raw[90..94].copy_from_slice(&sspi_long.to_le_bytes());
        check_login(&raw);
        let cut = cut.min(raw.len());
        check_login(&raw[..cut]);
    }

    #[test]
    fn login7_fuzzed_bytes(pos in 0usize..400, val in any::<u8>(), extra in prop::collection::vec(any::<u8>(), 0..64)) {
        let mut raw = base_login();
        let n = raw.len();
        raw[pos % n] = val;
        raw.extend(extra);
        check_login(&raw);
    }

    #[test]
    fn login7_arbitrary(raw in prop::collection::vec(any::<u8>(), 0..600)) {
        check_login(&raw);
    }

    #[test]
    fn parsers_never_panic_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..800), wide in any::<bool>()) {
        let _ = prelogin::parse(&raw, 16);
        let d = decode_stream(&raw, if wide { V74 } else { 0x7100_0001 }, 64);
        prop_assert!(d.tokens.len() <= 64);
        let _ = parse_sql_batch(&raw, wide, 4);
        let r = parse_rpc(&raw, wide, RpcLimits { max_calls: 4, max_params: 8, max_value: 4096, max_headers: 4 });
        if let Ok(r) = r {
            prop_assert!(r.calls.len() <= 4);
            prop_assert!(r.calls.iter().all(|c| c.params.len() <= 8));
        }
        let _ = parse_transaction_manager(&raw, wide, 4);
        let _ = parse_fed_auth_token(&raw);
        let _ = PacketHeader::parse(&raw);
    }

    #[test]
    fn assembler_is_bounded(pkts in prop::collection::vec((any::<u8>(), any::<u8>(), prop::collection::vec(any::<u8>(), 0..600)), 0..64)) {
        let mut asm = Assembler::new(2000);
        for (ty, st, payload) in pkts {
            let h = PacketHeader { ptype: ty, status: st, length: u16::try_from(payload.len() + 8).unwrap(), spid: 0, packet_id: 0, window: 0 };
            match asm.push(h, &payload) {
                Ok(Some(m)) => prop_assert!(m.payload.len() <= 2000),
                Ok(None) => prop_assert!(asm.buffered() <= 2000),
                Err(FramingError::MessageTooLarge { .. } | FramingError::TypeChanged { .. }) => {}
                Err(e) => prop_assert!(false, "unexpected {e:?}"),
            }
        }
    }

    #[test]
    fn sql_tooling_never_panics(sql in "\\PC{0,300}", noise in prop::collection::vec(any::<char>(), 0..80)) {
        let rules = ClassifierRules::shipped().unwrap();
        let mut s = sql;
        s.extend(noise);
        let l = lex(&s, 500);
        prop_assert!(l.tokens.len() <= 500);
        let _ = normalize(&l.tokens);
        let _ = classify(&rules, &Input { text: Some(&s), calls: Vec::new() });
    }
}

#[test]
fn ignore_and_reset_bits_are_carried() {
    let (bytes, _) = frame(
        ptype::SQL_BATCH,
        status::RESET_CONNECTION,
        b"abc",
        4096,
        0,
        1,
    );
    let h = PacketHeader::parse(&bytes).unwrap();
    assert_eq!(h.status, status::EOM | status::RESET_CONNECTION);
}

#[test]
fn codec_errors_are_values() {
    let e = login7::parse(&[0u8; 10], LoginLimits::default()).unwrap_err();
    assert!(matches!(
        e,
        CodecError::Truncated { .. } | CodecError::Invalid { .. }
    ));
}
