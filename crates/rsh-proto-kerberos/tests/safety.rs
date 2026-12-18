//! Safety properties. Kept in one test function: the key-derivation counter is global to
//! the process, so nothing else may run concurrently in this binary.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_kerberos::crypto::{self, Etype};
use rsh_proto_kerberos::events::KdcEventKind;
use rsh_proto_kerberos::msg::PaData;
use rsh_proto_kerberos::msg::types::flag;

#[tokio::test]
async fn safety_properties() {
    // Everything that derives keys legitimately happens before the snapshot: the decoys'
    // planted keys (at directory load) and the test client's own keys.
    let policy = TestPolicy {
        accept: vec!["j.smith".into(), "nopreauth.nokey".into(), "DC01$".into()],
        passwords: Default::default(),
    };
    let d = Decoy::build(persona_a(), Arc::new(policy), 21);
    let b = Decoy::new(persona_b());
    let honey = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let guesses: Vec<_> = [Etype::Aes256Sha1, Etype::Aes128Sha1, Etype::Rc4Hmac]
        .iter()
        .map(|e| user_key(*e, "Winter2026!", &salt_of("j.smith")))
        .collect();
    let tgt = honey_tgt(&d, &[18]).await;

    // 1. No key is ever derived from request data.
    let before = crypto::derivation_count();
    for decoy in [&d, &b] {
        for user in [
            HONEY_USER,
            ROAST_USER,
            "j.smith",
            "nobody",
            "helpdesk.temp",
            "nopreauth.nokey",
            "svc_sql",
            "DC01$",
            "krbtgt",
        ] {
            for k in &guesses {
                let mut req = Req::as_req(user, &[k.etype().id(), 23, 17], decoy.now());
                req.padata.push(enc_ts(k, decoy.now(), decoy.env.as_ref()));
                decoy.udp(&req.encode()).await;
            }
            decoy
                .udp(&Req::as_req(user, &[18, 23], decoy.now()).encode())
                .await;
            // Pre-authentication claiming odd string-to-key parameters or types.
            let mut req = Req::as_req(user, &[18], decoy.now());
            req.padata.push(PaData::new(
                2,
                hex::decode("3010a003020112a2090407000010000000ff").unwrap_or_default(),
            ));
            req.padata.push(PaData::new(
                19,
                hex::decode("300d300ba003020112a20404020000").unwrap_or_default(),
            ));
            decoy.udp(&req.encode()).await;
        }
        for sname in [
            spn(),
            name(2, &["HTTP", "intranet.corp.example.org"]),
            name(1, &["svc_sql"]),
            name(2, &["krbtgt", REALM]),
        ] {
            let req = tgs_req(
                &tgt,
                sname,
                &[23, 18],
                decoy.now(),
                decoy.env.as_ref(),
                TgsOpts::default(),
            );
            decoy.udp(&req.encode()).await;
        }
        decoy.udp(&[0x6a, 0x80, 0x00, 0x00]).await;
    }
    // A password the policy supplies is the only other derivation source; with this policy
    // there is none, so the count must not move.
    assert_eq!(
        crypto::derivation_count(),
        before,
        "a key was derived while serving requests"
    );

    // 2. Nothing is issued for principals without planted keys, whatever the policy says.
    d.log.clear();
    for user in ["j.smith", "nopreauth.nokey", "DC01$"] {
        for k in &guesses {
            let mut req = Req::as_req(user, &[k.etype().id()], d.now());
            req.padata.push(enc_ts(k, d.now(), d.env.as_ref()));
            let r = d.udp(&req.encode()).await.unwrap_or_default();
            assert!(matches!(parse(&r), Reply::Err(_)), "{user}");
        }
        let r = d
            .udp(&Req::as_req(user, &[18], d.now()).encode())
            .await
            .unwrap_or_default();
        assert!(matches!(parse(&r), Reply::Err(_)), "{user}");
    }
    for sname in [
        name(2, &["HTTP", "intranet.corp.example.org"]),
        name(2, &["host", "dc01.corp.example.org"]),
        name(1, &["j.smith"]),
    ] {
        let req = tgs_req(
            &tgt,
            sname,
            &[18, 23],
            d.now(),
            d.env.as_ref(),
            TgsOpts::default(),
        );
        let r = d.udp(&req.encode()).await.unwrap_or_default();
        assert!(matches!(parse(&r), Reply::Err(_)));
    }
    assert!(
        !d.kinds()
            .iter()
            .any(|k| matches!(k, KdcEventKind::TicketIssued(_)))
    );

    // 3. Every ticket issued is under a planted key or this decoy's own generated key; the
    //    TGT never opens with any key derivable from the directory's passwords.
    for pw in [HONEY_PW, ROAST_PW, SPN_PW, ""] {
        for e in [Etype::Aes256Sha1, Etype::Aes128Sha1, Etype::Rc4Hmac] {
            let k = user_key(e, pw, &format!("{REALM}krbtgt").into_bytes());
            assert!(decrypt_ticket(&tgt.ticket, &k).is_none());
        }
    }
    let _ = honey;

    // 4. Requests with delegation options never yield a ticket.
    for opt in [14u32, 28, 31] {
        let req = tgs_req(
            &tgt,
            spn(),
            &[18],
            d.now(),
            d.env.as_ref(),
            TgsOpts {
                options: flag(opt),
                ..TgsOpts::default()
            },
        );
        assert!(matches!(
            parse(&d.udp(&req.encode()).await.unwrap_or_default()),
            Reply::Err(_)
        ));
    }
}
