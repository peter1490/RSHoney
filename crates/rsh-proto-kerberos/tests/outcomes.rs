//! Every outcome of the error table, on both illustrative personas, and byte-exact error
//! replies built independently from each persona.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, Env, Transport};
use rsh_proto_kerberos::crypto::{Etype, Key};
use rsh_proto_kerberos::events::KdcEventKind;
use rsh_proto_kerberos::msg::types::flag;
use rsh_proto_kerberos::msg::{KString, KrbError, PaData, PrincipalName, flags};
use rsh_proto_kerberos::persona::{ErrorAction, KdcPersona, Outcome};
use rsh_proto_kerberos::time::{KerberosTime, TimePrecision};
use rsh_proto_kerberos::{KdcDatagram, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An undecodable request of plausible size (an AS-REQ tag around zeros).
fn garbage() -> Vec<u8> {
    let mut g = vec![0x6a, 0x81, 0x60];
    g.extend_from_slice(&[0u8; 0x60]);
    g
}

/// Outcomes seen, across all tests of this file.
static SEEN: Mutex<BTreeSet<(char, Outcome)>> = Mutex::new(BTreeSet::new());

fn last_outcome(d: &Decoy) -> Option<Outcome> {
    d.kinds().into_iter().rev().find_map(|k| match k {
        KdcEventKind::Reply(r) => Some(r.outcome),
        _ => None,
    })?
}

/// Checks that `reply` is the persona's answer for `o`.
fn check(tag: char, d: &Decoy, reply: Option<Vec<u8>>, o: Outcome) {
    let spec = d
        .persona
        .error(o)
        .unwrap_or_else(|| panic!("{o:?} missing"));
    match spec.action {
        ErrorAction::Silence | ErrorAction::Close => {
            assert!(reply.is_none(), "{tag} {o:?}: expected silence")
        }
        ErrorAction::Reply | ErrorAction::ReplyClose => {
            let bytes = reply.unwrap_or_else(|| panic!("{tag} {o:?}: no reply"));
            let err = parse(&bytes).err();
            assert_eq!(err.error_code, spec.code, "{tag} {o:?}");
            assert_eq!(
                err.e_text.as_ref().map(|t| t.bytes.clone()),
                spec.text.as_ref().map(|t| t.as_bytes().to_vec()),
                "{tag} {o:?}"
            );
        }
    }
    if !matches!(
        o,
        Outcome::RateLimited | Outcome::RequestTooLarge | Outcome::LengthHighBit
    ) {
        assert_eq!(last_outcome(d), Some(o), "{tag} {o:?}: reply event");
    }
    SEEN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((tag, o));
}

fn decoy(tag: char) -> Decoy {
    let policy = TestPolicy {
        accept: ["old.admin", "temp.contractor", "intern.2019", "pw.expired"]
            .map(str::to_owned)
            .to_vec(),
        passwords: Default::default(),
    };
    let p = if tag == 'a' { persona_a() } else { persona_b() };
    Decoy::build(p, Arc::new(policy), 11)
}

async fn as_with(
    d: &Decoy,
    user: &str,
    password: Option<&str>,
    f: impl FnOnce(&mut Req),
) -> Option<Vec<u8>> {
    let mut req = Req::as_req(user, &[18, 17], d.now());
    if let Some(pw) = password {
        let key = user_key(Etype::Aes256Sha1, pw, &salt_of(user));
        req.padata.push(enc_ts(&key, d.now() + 1, d.env.as_ref()));
    }
    f(&mut req);
    d.udp(&req.encode()).await
}

async fn tgs_with(d: &Decoy, sname: PrincipalName, o: TgsOpts) -> Option<Vec<u8>> {
    let tgt = honey_tgt(d, &[18, 17]).await;
    let req = tgs_req(&tgt, sname, &[18, 17], d.now() + 1, d.env.as_ref(), o);
    d.udp(&req.encode()).await
}

async fn as_outcomes() {
    for tag in ['a', 'b'] {
        let d = decoy(tag);
        if tag == 'a' {
            check(
                tag,
                &d,
                as_with(&d, "nobody", None, |_| {}).await,
                Outcome::ClientUnknown,
            );
            check(
                tag,
                &d,
                as_with(&d, HONEY_USER, None, |r| {
                    r.realm = "PARTNER.EXAMPLE.NET".into()
                })
                .await,
                Outcome::WrongRealmReferral,
            );
            check(
                tag,
                &d,
                as_with(&d, HONEY_USER, None, |r| r.sname = Some(spn())).await,
                Outcome::Policy,
            );
            check(
                tag,
                &d,
                as_with(&d, HONEY_USER, None, |r| {
                    r.padata.push(PaData::new(16, vec![0x30, 0x00]))
                })
                .await,
                Outcome::PadataUnsupported,
            );
        }
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |r| {
                r.sname = Some(name(2, &["HTTP", "nothing.corp.example.org"]))
            })
            .await,
            if tag == 'a' {
                Outcome::Policy
            } else {
                Outcome::ServerUnknown
            },
        );
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |_| {}).await,
            Outcome::PreauthRequired,
        );
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, Some("bad"), |_| {}).await,
            Outcome::PreauthFailed,
        );
        // Account states: persona A reveals them before pre-authentication, persona B only
        // after accepted pre-authentication (here: the policy accepts these keyless names).
        for (user, o) in [
            ("old.admin", Outcome::ClientDisabled),
            ("temp.contractor", Outcome::ClientLocked),
            ("intern.2019", Outcome::ClientExpired),
            ("pw.expired", Outcome::PasswordExpired),
        ] {
            let pw = if tag == 'a' {
                None
            } else {
                Some("accepted-by-policy")
            };
            check(tag, &d, as_with(&d, user, pw, |_| {}).await, o);
        }
        if tag == 'b' {
            // Without pre-authentication persona B does not reveal the state.
            check(
                tag,
                &d,
                as_with(&d, "old.admin", None, |_| {}).await,
                Outcome::PreauthRequired,
            );
        }
        let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
        let mut req = Req::as_req(HONEY_USER, &[18], d.now());
        req.padata
            .push(enc_ts(&key, d.now() - 3600, d.env.as_ref()));
        check(tag, &d, d.udp(&req.encode()).await, Outcome::ClockSkew);
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, Some(HONEY_PW), |r| r.till -= 40_000).await,
            Outcome::NeverValid,
        );
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |r| {
                r.realm = "OTHER.EXAMPLE.COM".into()
            })
            .await,
            Outcome::WrongRealm,
        );
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |r| {
                r.options |= flag(flags::POSTDATED)
            })
            .await,
            Outcome::BadOption,
        );
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |r| r.etypes = vec![1, 3]).await,
            Outcome::EtypeUnsupported,
        );
        check(tag, &d, d.udp(&garbage()).await, Outcome::Malformed);
        check(
            tag,
            &d,
            as_with(&d, HONEY_USER, None, |r| r.pvno = 4).await,
            Outcome::BadPvno,
        );
        let krb_err = KrbError {
            pvno: 5,
            msg_type: 30,
            ctime: None,
            cusec: None,
            stime: ktime(d.now()),
            susec: 0,
            error_code: 6,
            crealm: None,
            cname: None,
            realm: KString::general(REALM),
            sname: name(2, &["krbtgt", REALM]),
            e_text: None,
            e_data: None,
            extra: Vec::new(),
        };
        check(
            tag,
            &d,
            d.udp(&krb_err.encode()).await,
            Outcome::MsgTypeUnsupported,
        );
        check(
            tag,
            &d,
            as_with(&d, "nopreauth.nokey", None, |_| {}).await,
            Outcome::ClientWithoutKey,
        );
    }
}

async fn tgs_outcomes() {
    for tag in ['a', 'b'] {
        let d = decoy(tag);
        check(
            tag,
            &d,
            tgs_with(
                &d,
                name(2, &["HTTP", "nothing.corp.example.org"]),
                TgsOpts::default(),
            )
            .await,
            Outcome::ServerUnknown,
        );
        check(
            tag,
            &d,
            tgs_with(
                &d,
                name(2, &["HTTP", "intranet.corp.example.org"]),
                TgsOpts::default(),
            )
            .await,
            Outcome::ServiceWithoutKey,
        );
        check(
            tag,
            &d,
            tgs_with(
                &d,
                name(2, &["HTTP", "old.corp.example.org"]),
                TgsOpts::default(),
            )
            .await,
            Outcome::ServiceDisabled,
        );
        check(
            tag,
            &d,
            tgs_with(
                &d,
                name(2, &["krbtgt", "OTHER.EXAMPLE.COM"]),
                TgsOpts::default(),
            )
            .await,
            Outcome::CrossRealmRefused,
        );

        // Foreign ticket.
        let other = Decoy::with_seed(if tag == 'a' { persona_a() } else { persona_b() }, 99);
        let foreign = honey_tgt(&other, &[18, 17]).await;
        let req = tgs_req(
            &foreign,
            spn(),
            &[18],
            d.now(),
            d.env.as_ref(),
            TgsOpts::default(),
        );
        check(tag, &d, d.udp(&req.encode()).await, Outcome::TicketInvalid);

        // Expired ticket.
        let tgt = honey_tgt(&d, &[18, 17]).await;
        d.env.advance(Duration::from_secs(200_000));
        let req = tgs_req(
            &tgt,
            spn(),
            &[18],
            d.now() + 1,
            d.env.as_ref(),
            TgsOpts::default(),
        );
        check(tag, &d, d.udp(&req.encode()).await, Outcome::TicketExpired);

        // A service ticket presented as a TGT.
        let tgt = honey_tgt(&d, &[18, 17]).await;
        let req = tgs_req(
            &tgt,
            spn(),
            &[18],
            d.now() + 1,
            d.env.as_ref(),
            TgsOpts::default(),
        );
        let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
        let part = decrypt_part(&rep, &tgt.session, 8).unwrap_or_else(|| panic!("enc-part"));
        let st = Creds::from_rep(&rep, &part);
        let req = tgs_req(
            &st,
            spn(),
            &[18],
            d.now() + 1,
            d.env.as_ref(),
            TgsOpts::default(),
        );
        check(tag, &d, d.udp(&req.encode()).await, Outcome::TicketNotTgt);

        let wrong = Key::random(tgt.session.etype(), d.env.as_ref());
        let o = TgsOpts {
            authenticator_key: Some(wrong),
            ..TgsOpts::default()
        };
        check(
            tag,
            &d,
            tgs_with(&d, spn(), o).await,
            Outcome::AuthenticatorInvalid,
        );
        let o = TgsOpts {
            cname_override: Some(name(1, &["someone.else"])),
            ..TgsOpts::default()
        };
        check(
            tag,
            &d,
            tgs_with(&d, spn(), o).await,
            Outcome::ClientMismatch,
        );
        let o = TgsOpts {
            ctime_offset: -4000,
            ..TgsOpts::default()
        };
        check(tag, &d, tgs_with(&d, spn(), o).await, Outcome::ClockSkew);
        let o = TgsOpts {
            corrupt_checksum: true,
            ..TgsOpts::default()
        };
        check(
            tag,
            &d,
            tgs_with(&d, spn(), o).await,
            Outcome::ChecksumInvalid,
        );
        let o = TgsOpts {
            checksum: Some(1),
            ..TgsOpts::default()
        };
        let r = tgs_with(&d, spn(), o).await;
        if tag == 'a' {
            check(tag, &d, r, Outcome::ChecksumUnsupported);
        } else {
            assert!(
                matches!(parse(&r.unwrap_or_default()), Reply::Rep(_)),
                "persona B accepts unverifiable checksums"
            );
        }
        for (opt, o) in [
            (flags::RENEW, Outcome::RenewRefused),
            (flags::VALIDATE, Outcome::ValidateRefused),
            (flags::CNAME_IN_ADDL_TKT, Outcome::DelegationRefused),
            (flags::ENC_TKT_IN_SKEY, Outcome::UserToUserRefused),
            (flags::POSTDATED, Outcome::BadOption),
        ] {
            let tgo = TgsOpts {
                options: flag(opt),
                ..TgsOpts::default()
            };
            check(
                tag,
                &d,
                tgs_with(&d, name(2, &["krbtgt", REALM]), tgo).await,
                o,
            );
        }
        let tgo = TgsOpts {
            extra_padata: vec![PaData::new(129, vec![0x30, 0x00])],
            ..TgsOpts::default()
        };
        check(tag, &d, tgs_with(&d, spn(), tgo).await, Outcome::S4uRefused);

        // Forwarding: persona B refuses; persona A refuses only a non-forwardable ticket.
        let tgo = TgsOpts {
            options: flag(flags::FORWARDED),
            ..TgsOpts::default()
        };
        let r = tgs_with(&d, name(2, &["krbtgt", REALM]), tgo).await;
        if tag == 'b' {
            check(tag, &d, r, Outcome::ForwardRefused);
        } else {
            let rep = parse(&r.unwrap_or_default()).rep();
            let tgt = honey_tgt(&d, &[18]).await;
            assert!(decrypt_part(&rep, &tgt.session, 8).is_none());
            // Non-forwardable TGT.
            let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
            let mut req = Req::as_req(HONEY_USER, &[18], d.now());
            req.options = 0;
            req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
            let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
            let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
            assert!(!part.flags.has(flags::FORWARDABLE));
            let creds = Creds::from_rep(&rep, &part);
            let req = tgs_req(
                &creds,
                name(2, &["krbtgt", REALM]),
                &[18],
                d.now(),
                d.env.as_ref(),
                TgsOpts {
                    options: flag(flags::FORWARDED),
                    ..TgsOpts::default()
                },
            );
            check(tag, &d, d.udp(&req.encode()).await, Outcome::ForwardRefused);
        }
    }
}

#[tokio::test]
async fn persona_a_renewal_is_honoured_for_renewable_tickets() {
    let d = decoy('a');
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.options |= flag(flags::RENEWABLE);
    req.rtime = Some(d.now() + 86_400);
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
    assert!(part.flags.has(flags::RENEWABLE) && part.renew_till.is_some());
    let creds = Creds::from_rep(&rep, &part);
    let renewal = || {
        tgs_req(
            &creds,
            name(2, &["krbtgt", REALM]),
            &[18],
            d.now() + 1,
            d.env.as_ref(),
            TgsOpts {
                options: flag(flags::RENEW),
                ..TgsOpts::default()
            },
        )
    };
    let life = u64::try_from(part.endtime.unix - d.now()).unwrap_or(0);
    d.env.advance(Duration::from_secs(life - 60)); // shortly before the end time
    let req = renewal();
    let rep = parse(&d.udp(&req.encode()).await.unwrap_or_default()).rep();
    let renewed = decrypt_part(&rep, &creds.session, 8).unwrap_or_else(|| panic!("enc-part"));
    assert!(renewed.endtime.unix > part.endtime.unix);
    assert!(d.kinds().iter().any(|k| matches!(k, KdcEventKind::TicketIssued(t) if t.kind == rsh_proto_kerberos::events::IssuedKind::Renewed)));

    // Past the end time and the clock skew the same ticket is refused, though its renew-till
    // is still ahead.
    d.env.advance(Duration::from_secs(4_000));
    assert!(d.now() > part.endtime.unix + 300);
    assert!(part.renew_till.as_ref().is_some_and(|r| r.unix > d.now()));
    let req = renewal();
    let reply = parse(&d.udp(&req.encode()).await.unwrap_or_default());
    assert_eq!(reply.error_code(), Some(32));
}

async fn transport_outcomes() {
    for tag in ['a', 'b'] {
        let d = decoy(tag);
        // Persona B's amplification bound turns a full AS-REP into the too-big answer.
        if tag == 'b' {
            let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
            let mut req = Req::as_req(HONEY_USER, &[18], d.now());
            req.padata.push(enc_ts(&key, d.now() + 1, d.env.as_ref()));
            let raw = req.encode();
            let full = d.udp(&raw).await.unwrap_or_default();
            assert!(
                full.len() * 100 <= raw.len() * 300,
                "every reply within persona B's bound"
            );
            // A tighter bound than the full reply: the too-big answer replaces it.
            let mut tight = persona_b();
            let pct = u32::try_from(full.len() * 100 / raw.len()).unwrap_or(300) - 10;
            tight.transport.datagram.max_amplification_percent = Some(pct);
            let d3 = Decoy::new(tight);
            let mut req = Req::as_req(HONEY_USER, &[18], d3.now());
            req.padata.push(enc_ts(&key, d3.now() + 1, d3.env.as_ref()));
            let raw = req.encode();
            let reply = d3.udp(&raw).await;
            assert!(
                reply
                    .as_ref()
                    .is_some_and(|r| r.len() * 100 <= raw.len() * pct as usize)
            );
            check(tag, &d3, reply, Outcome::ResponseTooBig);
            assert!(
                d3.kinds()
                    .iter()
                    .any(|k| matches!(k, KdcEventKind::Reply(r) if r.too_big))
            );
            assert!(
                !d3.kinds()
                    .iter()
                    .any(|k| matches!(k, KdcEventKind::TicketIssued(_))),
                "an undelivered ticket is not reported issued"
            );
            // Rate budget: persona B answers over-budget datagrams with an error.
            let mut answered = 0;
            for _ in 0..10 {
                let acts = d
                    .udp
                    .handle_datagram(d.env.monotonic(), peer(), local(), &raw)
                    .await;
                answered += acts.len();
            }
            assert!(answered >= 1);
            let rl = d
                .kinds()
                .into_iter()
                .filter(|k| matches!(k, KdcEventKind::RateLimited { answered: true, .. }))
                .count();
            assert!(rl >= 4, "{rl}");
            SEEN.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((tag, Outcome::RateLimited));
            // Persona B does not serve the password-change service: silence.
            let env: Arc<dyn Env> = d.env.clone();
            let kp = KdcDatagram::kpasswd(d.persona.clone(), d.handler.clone(), env, "dcy")
                .unwrap_or_else(|e| panic!("{e}"));
            let acts = kp
                .handle_datagram(
                    d.env.monotonic() + Duration::from_secs(100),
                    peer(),
                    local(),
                    &[0, 6, 0, 1, 0, 0],
                )
                .await;
            assert!(acts.is_empty());
            check(tag, &d, None, Outcome::ServiceNotServed);
        } else {
            let mut p: KdcPersona = persona_a();
            p.served.tgs_req = false;
            let d2 = Decoy::new(p);
            check(
                tag,
                &d2,
                tgs_with(&d2, spn(), TgsOpts::default()).await,
                Outcome::ServiceNotServed,
            );
        }
        // Stream: oversize record and the reserved high bit.
        for (len, o) in [
            (0x0100_0000u32, Outcome::RequestTooLarge),
            (0x8000_0010u32, Outcome::LengthHighBit),
        ] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let mut conn = ConnInfo::for_test();
            conn.transport = Transport::Tcp;
            let env: Arc<dyn Env> = d.env.clone();
            let task = tokio::spawn(serve_connection(
                server,
                conn,
                d.persona.clone(),
                d.handler.clone(),
                env,
            ));
            client
                .write_all(&len.to_be_bytes())
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let mut out = Vec::new();
            let _ = client.read_to_end(&mut out).await;
            let summary = task
                .await
                .unwrap_or_else(|e| panic!("{e}"))
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                summary.reason,
                rsh_proto_kerberos::events::EndReason::ClosedByPolicy
            );
            let reply = if out.is_empty() {
                None
            } else {
                out.get(4..).map(<[u8]>::to_vec)
            };
            check(tag, &d, reply, o);
        }
    }
}

#[tokio::test]
async fn every_outcome_on_both_personas() {
    as_outcomes().await;
    tgs_outcomes().await;
    transport_outcomes().await;
    let seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    for o in Outcome::ALL {
        assert!(seen.iter().any(|(_, s)| *s == o), "{o:?} not exercised");
    }
}

/// Expected KRB-ERROR for `o`, built from the persona alone.
fn expected_error(
    p: &KdcPersona,
    o: Outcome,
    now: i64,
    susec: u32,
    req_cname: Option<&PrincipalName>,
    req_realm: &str,
    req_sname: Option<&PrincipalName>,
) -> Vec<u8> {
    let spec = p.error(o).unwrap_or_else(|| panic!("{o:?}"));
    let layout = spec.layout.as_ref().unwrap_or(&p.errors.layout);
    let tag = p.encoding.string_tag;
    let canonical = KString::with_tag(tag, p.realm.name.as_bytes());
    let realm = match layout.realm {
        rsh_proto_kerberos::persona::RealmSource::Canonical => canonical.clone(),
        rsh_proto_kerberos::persona::RealmSource::Request => {
            KString::with_tag(tag, req_realm.as_bytes())
        }
    };
    let krbtgt = PrincipalName::with_tag(p.names.krbtgt_name_type, &["krbtgt", &p.realm.name], tag);
    let sname = match layout.sname {
        rsh_proto_kerberos::persona::SnameSource::Request => req_sname.cloned().unwrap_or(krbtgt),
        rsh_proto_kerberos::persona::SnameSource::Krbtgt => krbtgt,
    };
    KrbError {
        pvno: 5,
        msg_type: 30,
        ctime: None,
        cusec: None,
        stime: KerberosTime::format(now, 0, TimePrecision::Seconds),
        susec,
        error_code: spec.code,
        crealm: (layout.crealm && req_cname.is_some()).then(|| realm.clone()),
        cname: if layout.cname {
            req_cname.cloned()
        } else {
            None
        },
        realm,
        sname,
        e_text: spec
            .text
            .as_ref()
            .map(|t| KString::with_tag(tag, t.as_bytes())),
        e_data: match &spec.e_data {
            rsh_proto_kerberos::persona::EData::Raw { hex } => {
                Some(hex::decode(hex).unwrap_or_default())
            }
            rsh_proto_kerberos::persona::EData::None => None,
            other => panic!("not used here: {other:?}"),
        },
        extra: Vec::new(),
    }
    .encode()
}

#[tokio::test]
async fn byte_exact_errors_differ_between_personas() {
    // The same three requests to both personas.
    let mut replies = Vec::new();
    for tag in ['a', 'b'] {
        let d = decoy(tag);
        let p = d.persona.clone();
        let mut out = Vec::new();
        // 1. wrong realm
        let mut req = Req::as_req(HONEY_USER, &[18, 17], 1_767_225_600);
        req.realm = "OTHER.EXAMPLE.COM".into();
        let raw = req.encode();
        let got = d.udp(&raw).await.unwrap_or_default();
        let susec = parse(&got).err().susec;
        if tag == 'b' {
            assert_eq!(susec, 0, "persona B writes susec 0");
        }
        let want = expected_error(
            &p,
            Outcome::WrongRealm,
            d.now(),
            susec,
            req.cname.as_ref(),
            "OTHER.EXAMPLE.COM",
            req.sname.as_ref(),
        );
        assert_eq!(hex::encode(&got), hex::encode(&want), "{tag}: wrong_realm");
        out.push(got);
        // 2. ClientWithoutKey for a no-preauth keyless account
        let req = Req::as_req("nopreauth.nokey", &[18, 17], 1_767_225_600);
        let got = d.udp(&req.encode()).await.unwrap_or_default();
        let susec = parse(&got).err().susec;
        let want = expected_error(
            &p,
            Outcome::ClientWithoutKey,
            d.now(),
            susec,
            req.cname.as_ref(),
            REALM,
            req.sname.as_ref(),
        );
        assert_eq!(
            hex::encode(&got),
            hex::encode(&want),
            "{tag}: client_without_key"
        );
        out.push(got);
        // 3. Malformed bytes
        let got = d.udp(&garbage()).await.unwrap_or_default();
        let susec = parse(&got).err().susec;
        let want = expected_error(&p, Outcome::Malformed, d.now(), susec, None, REALM, None);
        assert_eq!(hex::encode(&got), hex::encode(&want), "{tag}: malformed");
        out.push(got);
        replies.push(out);
    }
    for (a, b) in replies[0].iter().zip(&replies[1]) {
        assert_ne!(a, b, "the two personas must answer differently");
    }
}

#[tokio::test]
async fn same_seed_same_bytes() {
    let mut runs = Vec::new();
    for _ in 0..2 {
        let d = Decoy::with_seed(persona_b(), 5);
        let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
        let mut req = Req::as_req(HONEY_USER, &[18], 1_767_225_601);
        req.padata.push(enc_ts(&key, 1_767_225_601, d.env.as_ref()));
        // Over the stream (no amplification bound).
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let env: Arc<dyn Env> = d.env.clone();
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            d.persona.clone(),
            d.handler.clone(),
            env,
        ));
        let raw = req.encode();
        let mut framed = (raw.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&raw);
        client
            .write_all(&framed)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut len = [0u8; 4];
        client
            .read_exact(&mut len)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        client
            .read_exact(&mut body)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        drop(client);
        let _ = task.await;
        let rep = parse(&body).rep();
        assert_eq!(
            rep.ticket.enc_part.etype, 20,
            "persona B's TGT uses its strongest type"
        );
        assert!(decrypt_part(&rep, &key, 3).is_some_and(|p| p.app_tag == 25));
        runs.push(body);
    }
    assert_eq!(runs[0], runs[1]);
}
