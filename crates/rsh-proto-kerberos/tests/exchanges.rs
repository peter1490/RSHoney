//! AS and TGS exchanges end to end over the datagram engine.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_kerberos::crackable;
use rsh_proto_kerberos::crypto::{self, Etype};
use rsh_proto_kerberos::der::{DecodeLimits, Decoder, Tolerances};
use rsh_proto_kerberos::events::{
    AnomalyKind, CredentialVerdict, HoneytokenUsage, IssuedKind, KdcEventKind, TicketRejection,
};
use rsh_proto_kerberos::msg::error::decode_method_data;
use rsh_proto_kerberos::msg::flags;
use rsh_proto_kerberos::msg::padata::{self, PaEncTsEnc, decode_etype_info2};
use rsh_proto_kerberos::msg::types::flag;

fn credentials(d: &Decoy) -> Vec<rsh_proto_kerberos::events::CredentialRecord> {
    d.kinds()
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Credential(c) => Some(*c),
            _ => None,
        })
        .collect()
}

fn honeytokens(d: &Decoy) -> Vec<(String, HoneytokenUsage)> {
    d.kinds()
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Honeytoken(h) => Some((h.token_id, h.usage)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn honey_account_logs_in_and_captured_material_recomputes() {
    for etype in [Etype::Aes256Sha1, Etype::Aes128Sha1, Etype::Rc4Hmac] {
        let d = Decoy::new(persona_a());
        let key = user_key(etype, HONEY_PW, &salt_of(HONEY_USER));
        let ts_time = d.now();
        let mut req = Req::as_req(HONEY_USER, &[etype.id()], ts_time);
        req.padata.push(enc_ts(&key, ts_time, d.env.as_ref()));
        let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
        assert_eq!(rep.enc_part.etype, etype.id());
        let part = decrypt_part(&rep, &key, 3)
            .unwrap_or_else(|| panic!("enc-part must open with the planted password"));
        assert_eq!(part.nonce, req.nonce);
        assert_eq!(part.app_tag, 26, "persona A writes EncTGSRepPart in AS-REP");
        assert!(part.flags.has(flags::PRE_AUTHENT) && part.flags.has(flags::INITIAL));
        // A wrong password does not open it.
        assert!(
            decrypt_part(
                &rep,
                &user_key(etype, "not-the-password", &salt_of(HONEY_USER)),
                3
            )
            .is_none()
        );

        // The captured credential is verified and carries material that recomputes offline.
        let creds = credentials(&d);
        let c = creds
            .iter()
            .find(|c| c.verdict == CredentialVerdict::Verified)
            .unwrap_or_else(|| panic!("no verified credential"));
        assert_eq!(c.honeytoken_id.as_deref(), Some("ht-krb-honey-01"));
        let CapturedSecret::ChallengeResponse {
            challenge,
            response,
            crackable: Some(line),
            ..
        } = &c.credential.secret
        else {
            panic!("expected challenge-response with a crackable line");
        };
        assert_eq!(challenge, &salt_of(HONEY_USER));
        let (e, fields, cipher) =
            crackable::parse_pa_enc_timestamp(line).unwrap_or_else(|| panic!("{line}"));
        assert_eq!(e, etype.id());
        assert_eq!(&cipher, response);
        assert_eq!(crackable::unescape_field(&fields[0]), HONEY_USER.as_bytes());
        let salt = crackable::unescape_field(&fields[2]);
        let k2 = user_key(
            etype,
            HONEY_PW,
            if etype == Etype::Rc4Hmac { b"" } else { &salt },
        );
        let pt = crypto::decrypt(&k2, 1, &cipher).unwrap_or_else(|e| panic!("{e}"));
        let limits = DecodeLimits::generous();
        let tol = Tolerances::strict();
        let ts = PaEncTsEnc::decode(&mut Decoder::new(&limits, &tol), &pt)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ts.patimestamp.unix, ts_time);
        assert!(crypto::decrypt(&user_key(etype, "guess", &salt), 1, &cipher).is_err());
        assert!(
            honeytokens(&d)
                .contains(&("ht-krb-honey-01".to_owned(), HoneytokenUsage::PasswordUsed))
        );
        assert!(
            d.kinds()
                .iter()
                .any(|k| matches!(k, KdcEventKind::TicketIssued(t) if t.kind == IssuedKind::Tgt))
        );
    }
}

#[tokio::test]
async fn wrong_password_is_refused_and_captured() {
    let d = Decoy::new(persona_a());
    let guess = "Summer2026!";
    let key = user_key(Etype::Aes256Sha1, guess, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18, 23], d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let err = parse(&d.udp(&req.encode()).await.unwrap_or_default()).err();
    assert_eq!(err.error_code, 24);
    let c = credentials(&d)
        .into_iter()
        .find(|c| c.credential.mechanism == "kerberos-pa-enc-timestamp");
    let c = c.unwrap_or_else(|| panic!("no credential"));
    assert_eq!(c.verdict, CredentialVerdict::Wrong);
    let CapturedSecret::ChallengeResponse {
        crackable: Some(line),
        ..
    } = &c.credential.secret
    else {
        panic!("no crackable line");
    };
    // The attacker's guess (and only it) opens the captured material.
    let (_, fields, cipher) =
        crackable::parse_pa_enc_timestamp(line).unwrap_or_else(|| panic!("{line}"));
    let salt = crackable::unescape_field(&fields[2]);
    assert!(crypto::decrypt(&user_key(Etype::Aes256Sha1, guess, &salt), 1, &cipher).is_ok());
    assert!(crypto::decrypt(&user_key(Etype::Aes256Sha1, HONEY_PW, &salt), 1, &cipher).is_err());
}

#[tokio::test]
async fn preauth_required_hints_follow_the_persona() {
    let d = Decoy::new(persona_a());
    let req = Req::as_req(HONEY_USER, &[23, 17, 18], d.now());
    let err = parse(&d.udp(&req.encode()).await.unwrap_or_default()).err();
    assert_eq!(err.error_code, 25);
    assert_eq!(
        err.e_text.as_ref().map(|t| t.bytes.clone()),
        Some(b"A: preauthentication needed".to_vec())
    );
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    let md = decode_method_data(&mut dec, err.e_data.as_deref().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}"));
    let types: Vec<i32> = md.iter().map(|p| p.padata_type).collect();
    assert_eq!(types, vec![19, 2, 16, 15]);
    let info = decode_etype_info2(&mut dec, &md[0].value).unwrap_or_else(|e| panic!("{e}"));
    // Server order (18, 17, 23) restricted to what the client offered.
    assert_eq!(
        info.iter().map(|i| i.etype).collect::<Vec<_>>(),
        vec![18, 17, 23]
    );
    assert_eq!(
        info[0].salt.as_ref().map(|s| s.bytes.clone()),
        Some(salt_of(HONEY_USER))
    );
    assert!(
        info[0].s2kparams.is_none(),
        "default iteration count is not advertised by persona A"
    );
    assert!(info[2].salt.is_none(), "rc4-hmac has no salt");
}

#[tokio::test]
async fn as_rep_roasting_bait_opens_only_with_planted_password() {
    let d = Decoy::new(persona_a());
    let req = Req::as_req(ROAST_USER, &[23], d.now());
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert_eq!(rep.enc_part.etype, 23);
    let good = user_key(Etype::Rc4Hmac, ROAST_PW, b"");
    let part = decrypt_part(&rep, &good, 3)
        .unwrap_or_else(|| panic!("planted password must open the AS-REP"));
    assert!(!part.flags.has(flags::PRE_AUTHENT));
    for wrong in [
        "",
        "Illustrative-Roast-Pw",
        "illustrative-roast-pw2",
        HONEY_PW,
    ] {
        assert!(decrypt_part(&rep, &user_key(Etype::Rc4Hmac, wrong, b""), 3).is_none());
    }
    // The hashcat-style line splits back into the same ciphertext.
    let line = crackable::as_rep(
        23,
        ROAST_USER.as_bytes(),
        REALM.as_bytes(),
        &rep.enc_part.cipher,
    )
    .unwrap_or_default();
    assert!(line.starts_with("$krb5asrep$23$legacy.scanner@CORP.EXAMPLE.ORG:"));
    assert!(
        honeytokens(&d).contains(&("ht-krb-asrep-01".to_owned(), HoneytokenUsage::AsRepIssued))
    );

    // AES variant: opens with the AES key from the planted password and directory salt.
    let req = Req::as_req(ROAST_USER, &[18], d.now());
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    let k = user_key(Etype::Aes256Sha1, ROAST_PW, &salt_of(ROAST_USER));
    assert!(decrypt_part(&rep, &k, 3).is_some());
    assert!(
        decrypt_part(
            &rep,
            &user_key(Etype::Aes256Sha1, "x", &salt_of(ROAST_USER)),
            3
        )
        .is_none()
    );
}

#[tokio::test]
async fn kerberoasting_bait_ticket_opens_only_with_planted_password() {
    let d = Decoy::new(persona_a());
    let tgt = honey_tgt(&d, &[18]).await;
    let req = tgs_req(
        &tgt,
        spn(),
        &[23],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert_eq!(
        rep.ticket.enc_part.etype, 23,
        "persona A honours the client's etype preference"
    );
    assert_eq!(rep.ticket.enc_part.kvno, Some(5));
    let etp = decrypt_ticket(&rep.ticket, &user_key(Etype::Rc4Hmac, SPN_PW, b""))
        .unwrap_or_else(|| panic!("planted SPN password must open"));
    assert_eq!(etp.cname.display(), HONEY_USER);
    assert!(
        etp.authorization_data.is_none(),
        "no privilege certificate is ever forged"
    );
    assert!(decrypt_ticket(&rep.ticket, &user_key(Etype::Rc4Hmac, HONEY_PW, b"")).is_none());
    // The client side opens the TGS-REP with the TGT session key (usage 8).
    let part = decrypt_part(&rep, &tgt.session, 8).unwrap_or_else(|| panic!("TGS-REP enc-part"));
    assert_eq!(part.app_tag, 26);
    assert!(honeytokens(&d).contains(&(
        "ht-krb-spn-01".to_owned(),
        HoneytokenUsage::ServiceTicketIssued
    )));
    let line = crackable::tgs_rep(
        23,
        b"svc_sql",
        REALM.as_bytes(),
        b"MSSQLSvc/db01.corp.example.org:1433",
        &rep.ticket.enc_part.cipher,
    )
    .unwrap_or_default();
    assert!(line.starts_with(
        "$krb5tgs$23$*svc_sql$CORP.EXAMPLE.ORG$MSSQLSvc/db01.corp.example.org\\x3a1433*$"
    ));

    // Persona B picks the strongest key the service has, whatever the client asked first.
    let d = Decoy::new(persona_b());
    let tgt = honey_tgt(&d, &[18, 17]).await;
    let req = tgs_req(
        &tgt,
        spn(),
        &[23, 18, 17],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert_eq!(rep.ticket.enc_part.etype, 18);
    let k = user_key(Etype::Aes256Sha1, SPN_PW, &salt_of("svc_sql"));
    let etp = decrypt_ticket(&rep.ticket, &k)
        .unwrap_or_else(|| panic!("AES ticket opens with planted password"));
    assert_eq!(
        etp.authorization_data
            .as_ref()
            .map(|a| (a[0].ad_type, a[0].ad_data.clone())),
        Some((1, vec![0x30, 0x00])),
        "persona B copies its authorization data verbatim"
    );
    let part = decrypt_part(&rep, &tgt.session, 8).unwrap_or_else(|| panic!("TGS-REP enc-part"));
    assert_eq!(
        part.key.keytype, 18,
        "session key type is the service's best shared type"
    );
}

#[tokio::test]
async fn tgs_subkey_and_service_ticket_chain() {
    let d = Decoy::new(persona_a());
    let tgt = honey_tgt(&d, &[18]).await;
    let sub = crypto::Key::random(Etype::Aes128Sha1, d.env.as_ref());
    let opts = TgsOpts {
        subkey: Some(sub.clone()),
        ..TgsOpts::default()
    };
    let req = tgs_req(&tgt, spn(), &[18, 17], d.now(), d.env.as_ref(), opts);
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert!(
        decrypt_part(&rep, &sub, 9).is_some(),
        "reply encrypted under the authenticator subkey"
    );
    assert!(decrypt_part(&rep, &tgt.session, 8).is_none());
    // A TGT renewal-free second TGT (krbtgt/REALM) through the TGS.
    let req = tgs_req(
        &tgt,
        name(2, &["krbtgt", REALM]),
        &[18],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    let part = decrypt_part(&rep, &tgt.session, 8).unwrap_or_else(|| panic!("enc-part"));
    let tgt2 = Creds::from_rep(&rep, &part);
    let req = tgs_req(
        &tgt2,
        spn(),
        &[18],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    assert!(matches!(
        parse(&d.udp(&req.encode()).await.unwrap_or_default()),
        Reply::Rep(_)
    ));
}

#[tokio::test]
async fn ticket_from_one_decoy_is_refused_by_another() {
    let a = Decoy::with_seed(persona_a(), 1);
    let b = Decoy::with_seed(persona_a(), 2);
    let tgt = honey_tgt(&a, &[18]).await;
    let req = tgs_req(
        &tgt,
        spn(),
        &[23],
        b.now(),
        b.env.as_ref(),
        TgsOpts::default(),
    );
    let err = parse(&b.udp(&req.encode()).await.unwrap_or_default()).err();
    assert_eq!(err.error_code, 31);
    let rejected = b.kinds().into_iter().any(|k| {
        matches!(k, KdcEventKind::TicketPresented(p) if !p.verified && p.rejection == Some(TicketRejection::ForeignOrForged))
    });
    assert!(rejected);
    // The issuing decoy still accepts it.
    let req = tgs_req(
        &tgt,
        spn(),
        &[23],
        a.now(),
        a.env.as_ref(),
        TgsOpts::default(),
    );
    assert!(matches!(
        parse(&a.udp(&req.encode()).await.unwrap_or_default()),
        Reply::Rep(_)
    ));
}

#[tokio::test]
async fn auth_policy_planted_password_is_derived_once_and_works() {
    let policy = TestPolicy {
        accept: Vec::new(),
        passwords: [("helpdesk.temp".to_owned(), "Policy-Planted-Pw4".to_owned())]
            .into_iter()
            .collect(),
    };
    let d = Decoy::build(persona_a(), Arc::new(policy), 7);
    let key = user_key(
        Etype::Aes256Sha1,
        "Policy-Planted-Pw4",
        &salt_of("helpdesk.temp"),
    );
    for _ in 0..2 {
        let mut req = Req::as_req("helpdesk.temp", &[18], d.now());
        req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
        let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
        assert!(decrypt_part(&rep, &key, 3).is_some());
    }
    assert!(
        honeytokens(&d).contains(&("ht-krb-policy-01".to_owned(), HoneytokenUsage::PasswordUsed))
    );
}

#[tokio::test]
async fn keyless_principal_accepted_by_policy_gets_nothing() {
    let policy = TestPolicy {
        accept: vec!["j.smith".to_owned()],
        passwords: Default::default(),
    };
    let d = Decoy::build(persona_a(), Arc::new(policy), 3);
    let key = user_key(Etype::Aes256Sha1, "whatever", &salt_of("j.smith"));
    let mut req = Req::as_req("j.smith", &[18], d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let err = parse(&d.udp(&req.encode()).await.unwrap_or_default()).err();
    assert_eq!(err.error_code, 14, "client_without_key");
    let c = credentials(&d)
        .into_iter()
        .find(|c| c.etype == Some(18))
        .unwrap_or_else(|| panic!("credential"));
    assert_eq!(c.verdict, CredentialVerdict::PolicyAcceptedWithoutKey);
    assert!(d.kinds().iter().any(|k| matches!(k, KdcEventKind::Anomaly(a) if a.kind == rsh_proto_kerberos::events::AnomalyKind::AcceptedWithoutKey)));
    assert!(
        !d.kinds()
            .iter()
            .any(|k| matches!(k, KdcEventKind::TicketIssued(_)))
    );
}

#[tokio::test]
async fn unknown_names_distinguishable_and_indistinguishable() {
    // Persona A: unknown names are told apart.
    let a = Decoy::new(persona_a());
    let e = parse(
        &a.udp(&Req::as_req("nobody.here", &[18], a.now()).encode())
            .await
            .unwrap_or_default(),
    )
    .err();
    assert_eq!(e.error_code, 6);
    // Persona B: an unknown name looks like an existing one requiring pre-authentication.
    let b = Decoy::new(persona_b());
    let known = parse(
        &b.udp(&Req::as_req("j.smith", &[18, 17], b.now()).encode())
            .await
            .unwrap_or_default(),
    )
    .err();
    let unknown = parse(
        &b.udp(&Req::as_req("x.smith", &[18, 17], b.now()).encode())
            .await
            .unwrap_or_default(),
    )
    .err();
    assert_eq!(known.error_code, 25);
    assert_eq!(unknown.error_code, 25);
    let shape = |e: &rsh_proto_kerberos::msg::KrbError| {
        let limits = DecodeLimits::generous();
        let tol = Tolerances::strict();
        let mut dec = Decoder::new(&limits, &tol);
        let md = decode_method_data(&mut dec, e.e_data.as_deref().unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        md.iter()
            .map(|p| {
                if p.padata_type == 19 {
                    let info =
                        decode_etype_info2(&mut dec, &p.value).unwrap_or_else(|e| panic!("{e}"));
                    format!(
                        "19:{:?}",
                        info.iter()
                            .map(|i| (
                                i.etype,
                                i.salt.as_ref().map(|s| s.bytes.len()),
                                i.s2kparams.clone()
                            ))
                            .collect::<Vec<_>>()
                    )
                } else {
                    format!("{}:{}", p.padata_type, p.value.len())
                }
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&known), shape(&unknown));
    assert_eq!(known.encode().len(), unknown.encode().len());
    // Wrong pre-authentication: the same answer for both.
    for user in ["j.smith", "x.smith"] {
        let key = user_key(Etype::Aes256Sha1, "Spring2026", &salt_of(user));
        let mut req = Req::as_req(user, &[18], b.now());
        req.padata.push(enc_ts(&key, b.now(), b.env.as_ref()));
        assert_eq!(
            parse(&b.udp(&req.encode()).await.unwrap_or_default()).error_code(),
            Some(24)
        );
    }
}

#[tokio::test]
async fn enterprise_names_and_canonicalisation() {
    let d = Decoy::new(persona_a());
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.cname = Some(name(10, &["backup.operator@corp.example.org"]));
    req.options |= flag(flags::CANONICALIZE);
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert_eq!(
        rep.cname.display(),
        HONEY_USER,
        "canonical name returned when asked"
    );
    assert_eq!(rep.cname.name_type, 1);
    let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
    assert!(
        part.flags.has(15),
        "persona A sets flag 15 on canonicalised TGTs"
    );
    // Persona B does not resolve enterprise names: they are unknown (indistinguishable).
    let d = Decoy::new(persona_b());
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.cname = Some(name(10, &["backup.operator@CORP.EXAMPLE.ORG"]));
    assert_eq!(
        parse(&d.udp(&req.encode()).await.unwrap_or_default()).error_code(),
        Some(25)
    );
}

#[tokio::test]
async fn lockout_policy_locks_after_threshold() {
    let d = Decoy::new(persona_a());
    for i in 0..5 {
        let key = user_key(
            Etype::Aes256Sha1,
            &format!("guess{i}"),
            &salt_of(HONEY_USER),
        );
        let mut req = Req::as_req(HONEY_USER, &[18], d.now());
        req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
        assert_eq!(
            parse(&d.udp(&req.encode()).await.unwrap_or_default()).error_code(),
            Some(24)
        );
    }
    // Even the right password is now refused with the lock outcome.
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    assert_eq!(
        parse(&d.udp(&req.encode()).await.unwrap_or_default()).error_code(),
        Some(18)
    );
    // After the lock duration it works again.
    d.env.advance(Duration::from_secs(901));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    assert!(matches!(
        parse(&d.udp(&req.encode()).await.unwrap_or_default()),
        Reply::Rep(_)
    ));
}

#[tokio::test]
async fn facts_fire_for_enumeration_and_bulk_tgs() {
    let d = Decoy::new(persona_a());
    let mut first = Vec::new();
    for u in ["a1", "a2", "a3", "a4"] {
        let raw = Req::as_req(u, &[23], d.now()).encode();
        if first.is_empty() {
            first = raw.clone();
        }
        d.udp(&raw).await;
    }
    let facts: Vec<String> = d
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Fact(f) => Some(f.rule),
            _ => None,
        })
        .collect();
    assert!(facts.contains(&"user_enumeration".to_owned()), "{facts:?}");
    assert!(
        facts.iter().any(|f| f.starts_with("weak_etype")),
        "{facts:?}"
    );
    let raw = first;
    let rec = d.kinds().into_iter().find_map(|k| match k {
        KdcEventKind::Request(r) => Some(r),
        _ => None,
    });
    let rec = rec.unwrap_or_else(|| panic!("request event"));
    assert_eq!(rec.raw, raw);
    assert_eq!(rec.etypes, vec![23]);
    assert!(
        rec.shape
            .starts_with("as;pvno=5;opts=50000000;etypes=23;pa=;"),
        "{}",
        rec.shape
    );
    let _ = padata::PA_ENC_TIMESTAMP;
}

#[tokio::test]
async fn the_changepw_ticket_follows_its_persona_rules() {
    use rsh_proto_kerberos::Outcome;
    let changepw = || name(2, &["kadmin", "changepw"]);
    for rules in [false, true] {
        let mut persona = persona_b();
        persona.served.kpasswd = true;
        if rules {
            persona.kpasswd.ticket =
                yaml("{ tgs: policy, expired_password: true, lifetime_secs: 300 }");
        }
        let mut directory = directory_descriptor();
        directory.principals.push(yaml(
            "{ name: [stale.honey], name_type: 1, kind: user, state: password_expired, \
               preauth_required: true, etypes: [18, 17], kvno: 1, \
               bait: { role: honey_account, honeytoken_id: ht-stale, password: Stale-Pw-1 } }",
        ));
        let d = Decoy::over(
            store_of(&directory),
            persona,
            Arc::new(TestPolicy::default()),
            5,
        );
        let ask = |user: &str, password: &str| {
            let key = user_key(Etype::Aes256Sha1, password, &salt_of(user));
            let mut req = Req::as_req(user, &[18, 17], d.now());
            req.sname = Some(changepw());
            req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
            (key, req.encode())
        };
        let life =
            |part: &rsh_proto_kerberos::msg::EncKdcRepPart| part.endtime.unix - part.authtime.unix;

        let (key, req) = ask(HONEY_USER, HONEY_PW);
        let rep = parse(&d.udp(&req).await.unwrap()).rep();
        let part = decrypt_part(&rep, &key, 3).unwrap();
        let configured = i64::from(d.persona.tickets.service_lifetime_secs).min(36_000);
        assert_eq!(life(&part), if rules { 300 } else { configured });

        let (key, req) = ask("stale.honey", "Stale-Pw-1");
        let reply = parse(&d.udp(&req).await.unwrap());
        if rules {
            let rep = reply.rep();
            assert_eq!(life(&decrypt_part(&rep, &key, 3).unwrap()), 300);
        } else {
            assert_eq!(reply.error_code(), Some(23));
        }
        // Only the password-change ticket is exempt.
        let key = user_key(Etype::Aes256Sha1, "Stale-Pw-1", &salt_of("stale.honey"));
        let mut req = Req::as_req("stale.honey", &[18, 17], d.now());
        req.padata.push(enc_ts(&key, d.now() + 1, d.env.as_ref()));
        let reply = parse(&d.udp(&req.encode()).await.unwrap());
        assert_eq!(reply.error_code(), Some(23));
        // And it still takes the password.
        let (_, req) = ask("stale.honey", "not-the-password");
        let reply = parse(&d.udp(&req).await.unwrap());
        assert_eq!(reply.error_code(), Some(24));

        let tgt = honey_tgt(&d, &[18, 17]).await;
        let req = tgs_req(
            &tgt,
            changepw(),
            &[18, 17],
            d.now() + 2,
            d.env.as_ref(),
            TgsOpts::default(),
        );
        let reply = parse(&d.udp(&req.encode()).await.unwrap());
        assert_eq!(reply.error_code(), rules.then_some(12));
        // Other services keep their own lifetime.
        let req = tgs_req(
            &tgt,
            spn(),
            &[18, 17],
            d.now() + 3,
            d.env.as_ref(),
            TgsOpts::default(),
        );
        let rep = parse(&d.udp(&req.encode()).await.unwrap()).rep();
        let part = decrypt_part(&rep, &tgt.session, 8).unwrap();
        assert!(life(&part) > 3_000);
        assert!(
            d.kinds().iter().any(|k| matches!(
                k,
                KdcEventKind::Reply(r) if r.outcome == Some(Outcome::Policy)
            )) == rules
        );
    }
}

/// A persona may accept very long lists: the request is still answered, and telemetry text
/// does not grow with them.
#[tokio::test]
async fn long_lists_are_answered_and_summarised_in_telemetry() {
    let mut persona = persona_a();
    persona.decoding.limits.max_elements = 65_536;
    persona.transport.datagram.max_request_bytes = 65_507;
    let d = Decoy::new(persona);
    let etypes: Vec<i32> = std::iter::once(18).chain(1000..6000).collect();
    let reply = d
        .udp(&Req::as_req("nobody", &etypes, d.now()).encode())
        .await
        .expect("a reply");
    assert!(parse(&reply).error_code().is_some());
    let mut seen = false;
    for kind in d.kinds() {
        if let KdcEventKind::Request(r) = kind {
            seen = true;
            assert_eq!(r.etypes.len(), 1024);
            assert!(r.shape.len() < 1024, "shape of {} octets", r.shape.len());
            assert!(r.shape.contains(",+4937;"), "{}", r.shape);
        }
    }
    assert!(seen, "no request event");
}

/// Every timestamp of a request is tried up to the persona's limit; only the first few and
/// the one that verifies are reported, and the rest are counted.
#[tokio::test]
async fn timestamps_beyond_the_reporting_limit_are_tried_and_counted() {
    let mut persona = persona_a();
    persona.as_exchange.preauth_attempts = Some(100);
    persona.as_exchange.max_reported_preauth = Some(4);
    let d = Decoy::new(persona);
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let wrong = user_key(Etype::Aes256Sha1, "not-the-password", &salt_of(HONEY_USER));
    let now = d.now();
    let mut req = Req::as_req(HONEY_USER, &[18], now);
    for _ in 0..30 {
        req.padata.push(enc_ts(&wrong, now, d.env.as_ref()));
    }
    req.padata.push(enc_ts(&key, now, d.env.as_ref()));
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    assert!(decrypt_part(&rep, &key, 3).is_some());
    let verdicts: Vec<_> = credentials(&d).iter().map(|c| c.verdict).collect();
    let mut want = vec![CredentialVerdict::Wrong; 4];
    want.push(CredentialVerdict::Verified);
    assert_eq!(verdicts, want);
    let counted: Vec<String> = d
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Anomaly(a) if a.kind == AnomalyKind::PreauthUnreported => Some(a.detail),
            _ => None,
        })
        .collect();
    assert_eq!(counted, ["26 timestamps of one request not reported"]);
    assert_eq!(honeytokens(&d).len(), 1);
}
