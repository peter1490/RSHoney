//! What the MIT clients of `docker_ref.rs` cannot send or cannot observe: refused FAST armor,
//! altered PAC signatures, the PAC across a restart, password-change requests that must not
//! verify, and the report of the last window of a datagram flood. No Docker needed.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{Env, TestEnv};
use rsh_proto_kerberos::crypto::{self, Etype, Key};
use rsh_proto_kerberos::der::{self, DecodeLimits, Decoder, Tag, Tolerances};
use rsh_proto_kerberos::events::{AnomalyKind, CredentialVerdict, KdcEventKind};
use rsh_proto_kerberos::msg::error::decode_method_data;
use rsh_proto_kerberos::msg::fast::{
    FastArmor, FastArmoredReq, FastReq, FastResponse, MAX_CERTIFICATES, decode_fast_reply,
};
use rsh_proto_kerberos::msg::kpasswd;
use rsh_proto_kerberos::msg::{
    ApReq, Authenticator, Checksum, EncKrbPrivPart, EncryptedData, EncryptionKey, KString,
    KerberosFlags, KrbPriv, PaData, PrincipalName, app, flags, padata,
};
use rsh_proto_kerberos::pac::{
    PacError, PacSubject, buffer_type, build_pac, find_pac, parse_pac, verify_pac,
};
use rsh_proto_kerberos::persona::PacBuffer;
use rsh_proto_kerberos::{
    DecoyState, EventLog, HeuristicTable, KdcDatagram, KdcHandler, KdcPersona, KdcServices,
    MemoryTicketStore, SealedSecrets, TicketStore,
};

fn with_decoder<T>(f: impl FnOnce(&mut Decoder<'_>) -> T) -> T {
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    f(&mut Decoder::new(&limits, &tol))
}

fn random_key(d: &Decoy, e: Etype) -> Key {
    Key::random(e, d.env.as_ref())
}

// ---------------------------------------------------------------------------------------------
// FAST
// ---------------------------------------------------------------------------------------------

fn fast_persona() -> KdcPersona {
    let mut p = persona_a();
    p.fast = Some(yaml(
        r#"
error_padata:
  - { kind: fx_error, pa_type: 137 }
preauth_padata:
  - { kind: empty, pa_type: 138 }
reply_padata: []
strengthen_key: true
tgs: true
invalid_armor: ticket_invalid
unsupported_option: bad_option
"#,
    ));
    p
}

/// What a client keeps for one armored request.
struct Armor {
    ticket: Creds,
    subkey: Option<Key>,
    /// The armor key the KDC should derive.
    key: Key,
}

impl Armor {
    fn new(d: &Decoy, ticket: Creds) -> Self {
        let subkey = random_key(d, ticket.session.etype());
        let key = crypto::fx_cf2(&subkey, &ticket.session, b"subkeyarmor", b"ticketarmor")
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            ticket,
            subkey: Some(subkey),
            key,
        }
    }

    fn ap_req(&self, d: &Decoy) -> Vec<u8> {
        let auth = Authenticator {
            vno: 5,
            crealm: KString::general(&self.ticket.crealm),
            cname: self.ticket.cname.clone(),
            cksum: None,
            cusec: 0,
            ctime: ktime(d.now()),
            subkey: self.subkey.as_ref().map(EncryptionKey::from_key),
            seq_number: None,
            authorization_data: None,
            extra: Vec::new(),
        };
        let cipher =
            crypto::encrypt_with_env(&self.ticket.session, 11, &auth.encode(), d.env.as_ref())
                .unwrap_or_else(|e| panic!("{e}"));
        ApReq {
            pvno: 5,
            msg_type: 14,
            ap_options: KerberosFlags::from_u32(0),
            ticket: self.ticket.ticket.clone(),
            authenticator: EncryptedData {
                etype: self.ticket.session.etype().id(),
                kvno: None,
                cipher,
                extra: Vec::new(),
            },
            extra: Vec::new(),
        }
        .encode()
    }

    /// The outer AS-REQ armoring `inner`, with the FAST options given.
    fn request(&self, d: &Decoy, inner: &Req, options: u32, corrupt: bool) -> Vec<u8> {
        let mut body = inner.body();
        body.nonce = 0x5151_5151;
        let fast_req = FastReq {
            options: KerberosFlags::from_u32(options),
            padata: inner.padata.clone(),
            body,
        }
        .encode();
        let outer_body = inner.body().encode();
        let mut checksum =
            crypto::checksum(self.key.etype().checksum_type(), &self.key, 50, &outer_body)
                .unwrap_or_else(|e| panic!("{e}"));
        if corrupt {
            checksum[0] ^= 1;
        }
        let cipher = crypto::encrypt_with_env(&self.key, 51, &fast_req, d.env.as_ref())
            .unwrap_or_else(|e| panic!("{e}"));
        let armored = FastArmoredReq {
            armor: Some(FastArmor {
                armor_type: 1,
                armor_value: self.ap_req(d),
            }),
            req_checksum: Checksum {
                cksumtype: self.key.etype().checksum_type(),
                checksum,
                extra: Vec::new(),
            },
            enc_fast_req: EncryptedData {
                etype: self.key.etype().id(),
                kvno: None,
                cipher,
                extra: Vec::new(),
            },
        };
        let mut outer = Req::as_req(HONEY_USER, &inner.etypes, d.now());
        outer.till = inner.till;
        outer.padata = vec![PaData::new(padata::PA_FX_FAST, armored.encode())];
        outer.encode()
    }

    /// The armored response inside a PA-FX-FAST-REPLY value.
    fn open(&self, value: &[u8]) -> FastResponse {
        let enc =
            with_decoder(|dec| decode_fast_reply(dec, value)).unwrap_or_else(|e| panic!("{e}"));
        let plain = crypto::decrypt(&self.key, 52, &enc.cipher).unwrap_or_else(|e| panic!("{e}"));
        with_decoder(|dec| FastResponse::decode(dec, &plain)).unwrap_or_else(|e| panic!("{e}"))
    }
}

async fn send(d: &Decoy, bytes: &[u8]) -> Reply {
    parse(&d.udp(bytes).await.unwrap_or_else(|| panic!("no reply")))
}

fn fast_events(d: &Decoy) -> Vec<bool> {
    d.kinds()
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Extension(e) if e.kind == "fast" => Some(e.honoured),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn armored_errors_and_replies_are_inside_the_armor() {
    let d = Decoy::new(fast_persona());
    let armor = Armor::new(&d, honey_tgt(&d, &[18]).await);

    // Without pre-authentication: the error e-data is PA-FX-FAST and nothing else.
    let inner = Req::as_req(HONEY_USER, &[18], d.now());
    let err = send(&d, &armor.request(&d, &inner, 0, false)).await.err();
    assert_eq!(err.error_code, 25);
    let outer =
        with_decoder(|dec| decode_method_data(dec, err.e_data.as_deref().unwrap_or_default()))
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        outer.iter().map(|p| p.padata_type).collect::<Vec<_>>(),
        [136]
    );
    let response = armor.open(&outer[0].value);
    assert_eq!(response.nonce, 0x5151_5151, "the nonce of the armored body");
    assert!(response.finished.is_none() && response.strengthen_key.is_none());
    let types: Vec<i32> = response.padata.iter().map(|p| p.padata_type).collect();
    assert_eq!(types, [137, 138], "the persona's order");
    let inner_error = parse(&response.padata[0].value).err();
    assert_eq!(inner_error.error_code, 25);
    assert!(inner_error.e_data.is_none());

    // With the encrypted challenge: the reply key is strengthened and the ticket bound.
    let user = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let challenge_key = crypto::fx_cf2(
        &armor.key,
        &user,
        b"clientchallengearmor",
        b"challengelongterm",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut challenge = enc_ts(&challenge_key, d.now(), d.env.as_ref());
    // Same plaintext as PA-ENC-TIMESTAMP, under key usage 54.
    let ts = crypto::decrypt(
        &challenge_key,
        1,
        &with_decoder(|dec| padata::decode_encrypted(dec, &challenge.value))
            .unwrap_or_else(|e| panic!("{e}"))
            .cipher,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    challenge = PaData::new(
        padata::PA_ENCRYPTED_CHALLENGE,
        EncryptedData {
            etype: challenge_key.etype().id(),
            kvno: None,
            cipher: crypto::encrypt_with_env(&challenge_key, 54, &ts, d.env.as_ref())
                .unwrap_or_else(|e| panic!("{e}")),
            extra: Vec::new(),
        }
        .encode(),
    );
    let mut inner = Req::as_req(HONEY_USER, &[18], d.now());
    inner.padata.push(challenge);
    // A non-critical option (bit 16 and above) is ignored.
    let rep = send(&d, &armor.request(&d, &inner, 0x0000_4000, false))
        .await
        .rep();
    let types: Vec<i32> = rep
        .padata
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|p| p.padata_type)
        .collect();
    assert_eq!(types, [136]);
    let response = armor.open(&rep.padata.as_deref().unwrap_or_default()[0].value);
    let finished = response.finished.unwrap_or_else(|| panic!("no finished"));
    assert!(
        matches!(
            crypto::verify_checksum(
                finished.ticket_checksum.cksumtype,
                &armor.key,
                53,
                &rep.ticket.encode(),
                &finished.ticket_checksum.checksum,
            ),
            Ok(true)
        ),
        "the finished checksum covers the ticket as sent"
    );
    let strengthen = response
        .strengthen_key
        .and_then(|k| k.to_key())
        .unwrap_or_else(|| panic!("no strengthen key"));
    assert!(
        decrypt_part(&rep, &user, 3).is_none(),
        "the long-term key alone no longer opens it"
    );
    let reply_key = crypto::fx_cf2(&strengthen, &user, b"strengthenkey", b"replykey")
        .unwrap_or_else(|e| panic!("{e}"));
    let part = decrypt_part(&rep, &reply_key, 3).unwrap_or_else(|| panic!("enc-part"));
    assert_eq!(part.nonce, 0x5151_5151);
    assert_eq!(fast_events(&d), [true, true]);
}

#[tokio::test]
async fn unusable_armor_is_refused() {
    let persona = fast_persona();
    let code = |o: rsh_proto_kerberos::Outcome| persona.errors.outcomes[&o].code;
    let invalid = code(rsh_proto_kerberos::Outcome::TicketInvalid);
    let option = code(rsh_proto_kerberos::Outcome::BadOption);

    let d = Decoy::new(fast_persona());
    let tgt = honey_tgt(&d, &[18]).await;
    let inner = Req::as_req(HONEY_USER, &[18], d.now());
    let expect = |reply: Reply, want: i32, what: &str| {
        let e = reply.err();
        assert_eq!(e.error_code, want, "{what}");
        assert!(
            !e.e_data
                .unwrap_or_default()
                .windows(2)
                .any(|w| w == [0, 0x88]),
            "{what}: the refusal cannot be armored"
        );
    };

    // Once the armor key is made, the refusal goes inside the armor (captured from MIT).
    let expect_armored = |armor: &Armor, reply: Reply, want: i32, what: &str| {
        let e = reply.err();
        assert_eq!(e.error_code, want, "{what}");
        let outer =
            with_decoder(|dec| decode_method_data(dec, e.e_data.as_deref().unwrap_or_default()))
                .unwrap_or_else(|x| panic!("{what}: {x}"));
        assert_eq!(
            outer.iter().map(|p| p.padata_type).collect::<Vec<_>>(),
            [136],
            "{what}"
        );
        let response = armor.open(&outer[0].value);
        assert_eq!(response.padata[0].padata_type, 137, "{what}");
        assert_eq!(parse(&response.padata[0].value).err().error_code, want);
    };

    let good = Armor::new(&d, tgt.clone());
    let r = send(&d, &good.request(&d, &inner, 0, true)).await;
    expect_armored(&good, r, invalid, "request checksum altered");

    let r = send(&d, &good.request(&d, &inner, 0x4000_0000, false)).await;
    expect_armored(&good, r, option, "critical option");

    let mut no_subkey = Armor::new(&d, tgt.clone());
    no_subkey.subkey = None;
    let r = send(&d, &no_subkey.request(&d, &inner, 0, false)).await;
    expect(r, invalid, "armor without subkey");

    // A ticket-granting ticket of another decoy of the same persona.
    let other = Decoy::with_seed(fast_persona(), 2);
    let foreign = Armor::new(&d, honey_tgt(&other, &[18]).await);
    let r = send(&d, &foreign.request(&d, &inner, 0, false)).await;
    expect(r, invalid, "foreign armor ticket");

    // A service ticket of this decoy is not armor.
    let req = tgs_req(
        &tgt,
        spn(),
        &[18],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    let rep = send(&d, &req.encode()).await.rep();
    let part = decrypt_part(&rep, &tgt.session, 8).unwrap_or_else(|| panic!("TGS part"));
    let service = Armor::new(&d, Creds::from_rep(&rep, &part));
    let r = send(&d, &service.request(&d, &inner, 0, false)).await;
    expect(r, invalid, "service ticket as armor");

    d.env.advance(Duration::from_secs(36_000 + 400));
    let inner = Req::as_req(HONEY_USER, &[18], d.now());
    let r = send(&d, &good.request(&d, &inner, 0, false)).await;
    expect(r, invalid, "expired armor ticket");

    assert!(fast_events(&d).iter().all(|opened| !opened));
}

/// A ticket flagged INVALID waits for a validation: neither armor nor a ticket-granting
/// ticket meanwhile (RFC 4120 §3.3.3).
#[tokio::test]
async fn an_invalid_flagged_ticket_is_neither_armor_nor_a_tgt() {
    let mut persona = fast_persona();
    persona.tickets.tgt_flags.always.push(flags::INVALID);
    let invalid = persona.errors.outcomes[&rsh_proto_kerberos::Outcome::TicketInvalid].code;
    let d = Decoy::new(persona);
    let tgt = honey_tgt(&d, &[18]).await;
    let inner = Req::as_req(HONEY_USER, &[18], d.now());
    let armor = Armor::new(&d, tgt.clone());
    let r = send(&d, &armor.request(&d, &inner, 0, false)).await;
    assert_eq!(r.err().error_code, invalid);
    assert!(fast_events(&d).iter().all(|opened| !opened));
    let req = tgs_req(
        &tgt,
        spn(),
        &[18],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    assert_eq!(send(&d, &req.encode()).await.err().error_code, invalid);
}

/// A PA-ENCRYPTED-CHALLENGE as the client of `user` builds it inside `armor`, saying `unix`.
fn challenge(d: &Decoy, armor: &Key, user: &Key, unix: i64) -> PaData {
    let key = crypto::fx_cf2(armor, user, b"clientchallengearmor", b"challengelongterm")
        .unwrap_or_else(|e| panic!("{e}"));
    // The plaintext of PA-ENC-TIMESTAMP, under key usage 54.
    let sealed = enc_ts(&key, unix, d.env.as_ref());
    let inside = with_decoder(|dec| padata::decode_encrypted(dec, &sealed.value))
        .unwrap_or_else(|e| panic!("{e}"));
    let plain = crypto::decrypt(&key, 1, &inside.cipher).unwrap_or_else(|e| panic!("{e}"));
    let cipher = crypto::encrypt_with_env(&key, 54, &plain, d.env.as_ref())
        .unwrap_or_else(|e| panic!("{e}"));
    PaData::new(
        padata::PA_ENCRYPTED_CHALLENGE,
        EncryptedData {
            etype: key.etype().id(),
            kvno: None,
            cipher,
            extra: Vec::new(),
        }
        .encode(),
    )
}

/// The sender chooses both the list of encryption types and the number of challenges: the work
/// of a request must not grow with their product. One challenge key for each of the account's
/// keys serves every challenge. A key made for every pair, as here 4,000 x 500, takes far
/// longer than the bound.
#[tokio::test]
async fn many_types_times_many_challenges_are_answered_in_linear_time() {
    let mut persona = fast_persona();
    persona.as_exchange.preauth_attempts = Some(u16::MAX);
    persona.transport.datagram.max_request_bytes = 65_507;
    persona.decoding.limits.max_elements = 65_536;
    let d = Decoy::new(persona);
    let armor = Armor::new(&d, honey_tgt(&d, &[18]).await);
    let user = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let other = user_key(Etype::Aes256Sha1, "not the password", &salt_of(HONEY_USER));
    // The type whose key opens the right challenge comes last.
    let mut etypes = vec![23; 2000];
    etypes.extend(vec![17; 2000]);
    etypes.push(18);
    let mut inner = Req::as_req(HONEY_USER, &etypes, d.now());
    let wrong = challenge(&d, &armor.key, &other, d.now());
    inner.padata = vec![wrong; 500];
    // As a real server does, the right one after all the wrong ones is still found.
    inner.padata.push(challenge(&d, &armor.key, &user, d.now()));
    let request = armor.request(&d, &inner, 0, false);
    assert!(request.len() < 65_507, "{} octets", request.len());

    let start = std::time::Instant::now();
    let reply = send(&d, &request).await;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(15), "one request took {took:?}");
    let rep = reply.rep();
    let response = armor.open(&rep.padata.as_deref().unwrap_or_default()[0].value);
    assert!(response.finished.is_some(), "the right challenge verified");
}

/// A PA-PK-AS-REQ whose SignedData repeats its `[0]` certificates element `elements` times,
/// with `per` minimal certificates in each.
fn pkinit_with_certificates(elements: usize, per: usize) -> PaData {
    let seq = |parts: &[Vec<u8>]| der::sequence_of(parts.iter().cloned());
    let explicit = |inner: &[u8]| der::tlv(Tag::context(0), inner);
    let oid = |v: &[u8]| der::tlv(Tag::universal(6, false), v);
    let set = |v: &[u8]| der::tlv(Tag::universal(17, true), v);
    // Serial number, signature, issuer, validity, subject, public key: as small as they get.
    let tbs = seq(&[
        der::integer(1),
        seq(&[]),
        seq(&[]),
        seq(&[]),
        seq(&[]),
        seq(&[]),
    ]);
    let certificates = explicit(&seq(&[tbs]).repeat(per));
    let mut signed_data = vec![der::integer(3), set(&[]), seq(&[oid(&[0x2a])])];
    signed_data.extend(std::iter::repeat_n(certificates, elements));
    signed_data.push(set(&[]));
    let content_info = seq(&[oid(&[0x2a]), explicit(&seq(&signed_data))]);
    let implicit = Tag {
        class: 2,
        constructed: false,
        number: 0,
    };
    PaData::new(
        padata::PA_PK_AS_REQ,
        seq(&[der::tlv(implicit, &content_info)]),
    )
}

/// The sender chooses the number of certificate elements and the length of the client name:
/// what one request puts into events must not grow with their product. The limit on
/// certificates is one for the request, and a name repeated in events is cut.
#[tokio::test]
async fn many_certificates_times_a_long_name_make_events_of_the_size_of_the_request() {
    let mut persona = persona_a();
    persona.transport.datagram.max_request_bytes = 65_507;
    persona.decoding.limits.max_elements = 65_536;
    let d = Decoy::new(persona);
    let mut req = Req::as_req("x", &[18], d.now());
    let part = KString::general("n".repeat(100));
    req.cname = Some(PrincipalName {
        name_type: 1,
        components: vec![part; 200],
        extra: Vec::new(),
    });
    req.padata.push(pkinit_with_certificates(40, 8));
    let request = req.encode();
    assert!(request.len() < 65_507, "{} octets", request.len());
    d.udp(&request).await;

    let events = d.events();
    let size: usize = events
        .iter()
        .map(|e| serde_json::to_vec(e).map_or(usize::MAX, |v| v.len()))
        .sum();
    assert!(
        size < 16 * request.len(),
        "{size} octets of events for a request of {}",
        request.len()
    );
    let mut certificates = 0;
    let mut named = 0;
    for e in &events {
        match &e.kind {
            KdcEventKind::Credential(c) => {
                let user = c.credential.username.as_deref().unwrap_or_default();
                assert!(user.starts_with("nnn"), "{user}");
                assert!(user.len() <= 2_100, "{} octets of name", user.len());
                if c.verdict == CredentialVerdict::CertificateOffered {
                    certificates += 1;
                }
            }
            KdcEventKind::Extension(x) if x.kind == "pkinit" => named += 1,
            // The request itself keeps every component.
            KdcEventKind::Request(r) => {
                assert_eq!(r.client.as_ref().map(|c| c.components.len()), Some(200));
                assert_eq!(r.raw, request);
            }
            _ => {}
        }
    }
    assert_eq!((certificates, named), (MAX_CERTIFICATES, MAX_CERTIFICATES));
}

// ---------------------------------------------------------------------------------------------
// PAC
// ---------------------------------------------------------------------------------------------

fn signed_pac(server: &Key, kdc: &Key, ticket: Option<&[u8]>) -> Vec<u8> {
    let identity = yaml("{ user_rid: 1105, primary_group_rid: 513, group_rids: [1110] }");
    build_pac(
        &pac_config(),
        &PacSubject {
            identity: &identity,
            client_name: "backup.operator",
            authtime: 1_767_225_600,
            requested: Some(true),
        },
        server,
        kdc,
        ticket,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn every_altered_bit_of_a_pac_is_noticed() {
    let env = TestEnv::new(1_767_225_600, 3);
    let server = Key::random(Etype::Aes256Sha1, &env);
    let kdc = Key::random(Etype::Aes256Sha384, &env);
    let ticket = b"the ticket with a one-octet PAC";
    let pac = signed_pac(&server, &kdc, Some(ticket));
    let verifies =
        |p: &[u8], s: &Key, k: &Key, t: Option<&[u8]>| matches!(verify_pac(p, s, k, t), Ok(true));
    assert!(verifies(&pac, &server, &kdc, Some(ticket)));
    for i in 0..pac.len() {
        let mut altered = pac.clone();
        altered[i] ^= 0x04;
        assert!(
            !verifies(&altered, &server, &kdc, Some(ticket)),
            "octet {i}"
        );
    }
    assert!(
        !verifies(&pac, &kdc, &kdc, Some(ticket)),
        "wrong server key"
    );
    assert!(
        !verifies(&pac, &server, &server, Some(ticket)),
        "wrong KDC key"
    );
    assert!(!verifies(&pac, &server, &kdc, Some(b"another ticket")));
    assert!(
        !verifies(&pac, &server, &kdc, None),
        "a ticket signature needs the ticket"
    );
    // Without the ticket the signature buffers of types 16 and 19 are not written.
    let tgt = signed_pac(&server, &kdc, None);
    let types: Vec<u32> = parse_pac(&tgt)
        .unwrap_or_else(|e| panic!("{e}"))
        .buffers
        .iter()
        .map(|b| b.ul_type)
        .collect();
    assert_eq!(types, [1, 10, 12, 17, 18, 6, 7]);
    assert!(verifies(&tgt, &server, &kdc, None));
}

/// Recomputes the server signature (type 6) and the KDC signature over it (type 7), as
/// whoever holds those two keys can after changing a PAC.
fn resign_outer(pac: &mut [u8], server: &Key, kdc: &Key) {
    let places: Vec<(u32, std::ops::Range<usize>)> = parse_pac(pac)
        .unwrap_or_else(|e| panic!("{e}"))
        .buffers
        .iter()
        .map(|b| (b.ul_type, b.offset + 4..b.offset + b.data.len()))
        .collect();
    let at = |t: u32| places.iter().find(|p| p.0 == t).unwrap().1.clone();
    let sum = |key: &Key, data: &[u8]| {
        crypto::checksum(key.etype().checksum_type(), key, 17, data).unwrap()
    };
    let (server_at, kdc_at) = (at(6), at(7));
    pac[server_at.clone()].fill(0);
    pac[kdc_at.clone()].fill(0);
    let outer = sum(server, pac);
    pac[server_at].copy_from_slice(&outer);
    let over = sum(kdc, &outer);
    pac[kdc_at].copy_from_slice(&over);
}

/// The full signature is what remains when the two outer signatures have been remade, which
/// a service can do with its own key for one of them: it alone must still notice.
#[test]
fn the_full_signature_of_a_pac_is_checked_by_itself() {
    let env = TestEnv::new(1_767_225_600, 3);
    let server = Key::random(Etype::Aes256Sha1, &env);
    let kdc = Key::random(Etype::Aes256Sha384, &env);
    let ticket = b"the ticket with a one-octet PAC";
    let verifies = |p: &[u8]| matches!(verify_pac(p, &server, &kdc, Some(ticket)), Ok(true));
    let pac = signed_pac(&server, &kdc, Some(ticket));
    let mut same = pac.clone();
    resign_outer(&mut same, &server, &kdc);
    assert_eq!(same, pac, "the test signs like the engine");

    let offset = |t: u32| {
        let parsed = parse_pac(&pac).unwrap_or_else(|e| panic!("{e}"));
        let b = parsed.buffers.iter().find(|b| b.ul_type == t).unwrap();
        b.offset + b.data.len() - 1
    };
    // The account's logon information, then the full signature itself.
    for buffer in [buffer_type::LOGON_INFO, buffer_type::FULL_CHECKSUM] {
        let mut altered = pac.clone();
        altered[offset(buffer)] ^= 0x04;
        resign_outer(&mut altered, &server, &kdc);
        assert!(!verifies(&altered), "buffer {buffer}");
    }
}

#[test]
fn hostile_pacs_are_refused_without_allocating_for_their_claims() {
    let malformed = |b: &[u8]| matches!(parse_pac(b), Err(PacError::Malformed(_)));
    assert!(malformed(&[]));
    // A count of 2^32-1 buffers.
    assert!(malformed(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]));
    let mut one = vec![1, 0, 0, 0, 0, 0, 0, 0];
    one.extend_from_slice(&1u32.to_le_bytes()); // type
    one.extend_from_slice(&u32::MAX.to_le_bytes()); // size
    one.extend_from_slice(&24u64.to_le_bytes()); // offset
    assert!(malformed(&one));
    one[12..16].copy_from_slice(&0u32.to_le_bytes());
    one[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(malformed(&one));
    one[16..24].copy_from_slice(&0u64.to_le_bytes());
    assert!(malformed(&one), "data inside the header");
    one[16..24].copy_from_slice(&24u64.to_le_bytes());
    assert_eq!(parse_pac(&one).map(|p| p.buffers.len()).ok(), Some(1));
}

/// `PAC_CLIENT_INFO`: FILETIME, name length, UTF-16LE name.
fn client_info_name(pac: &[u8]) -> String {
    let parsed = parse_pac(pac).unwrap_or_else(|e| panic!("{e}"));
    let info = parsed
        .buffer(buffer_type::CLIENT_INFO)
        .unwrap_or_else(|| panic!("no client info"));
    let len = usize::from(u16::from_le_bytes([info[8], info[9]]));
    let units: Vec<u16> = info[10..10 + len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decoy_on(
    persona: KdcPersona,
    store: Arc<dyn TicketStore>,
    decoy_id: &str,
    seed: u64,
    group_rid: u32,
) -> Decoy {
    let mut directory = directory_descriptor();
    for p in &mut directory.principals {
        if let Some(pac) = &mut p.pac {
            pac.group_rids = vec![group_rid];
        }
    }
    let mut persona = persona;
    // A reply carrying a PAC does not fit the fixtures' datagram bound.
    persona.transport.datagram.max_reply_bytes = 8_192;
    let env = Arc::new(TestEnv::new(1_767_225_600, seed));
    let persona = Arc::new(persona);
    let state = Arc::new(DecoyState::with_store(
        env.as_ref(),
        &persona,
        HeuristicTable::shipped(),
        store,
        decoy_id,
    ));
    let log = EventLog::new(10_000);
    let services =
        KdcServices::new(store_of(&directory), state).with_observer(Arc::new(log.clone()));
    let handler: Arc<dyn KdcHandler> = Arc::new(services.clone());
    let env_dyn: Arc<dyn Env> = env.clone();
    let udp = KdcDatagram::new(persona.clone(), handler.clone(), env_dyn, decoy_id)
        .unwrap_or_else(|e| panic!("{e}"));
    Decoy {
        persona,
        env,
        log,
        services,
        handler,
        udp,
    }
}

/// The PAC and client name of a service ticket for the bait SPN.
fn ticket_pac(rep: &rsh_proto_kerberos::msg::KdcRep) -> (Vec<u8>, String) {
    let key = user_key(
        Etype::from_id(rep.ticket.enc_part.etype).unwrap_or(Etype::Rc4Hmac),
        SPN_PW,
        &salt_of("svc_sql"),
    );
    let etp = decrypt_ticket(&rep.ticket, &key).unwrap_or_else(|| panic!("ticket"));
    let entries = etp.authorization_data.unwrap_or_default();
    let pac = with_decoder(|dec| find_pac(dec, &entries)).unwrap_or_else(|| panic!("no PAC"));
    (pac, etp.cname.display())
}

#[derive(Default)]
struct OneBlob(std::sync::Mutex<Option<SealedSecrets>>);

impl TicketStore for OneBlob {
    fn load_secrets(&self, _decoy_id: &str) -> Option<SealedSecrets> {
        self.0.lock().unwrap_or_else(|e| panic!("{e}")).clone()
    }

    fn save_secrets(&self, _decoy_id: &str, sealed: &SealedSecrets) {
        *self.0.lock().unwrap_or_else(|e| panic!("{e}")) = Some(sealed.clone());
    }
}

#[tokio::test]
async fn a_restarted_decoy_takes_its_tickets_and_copies_the_pac() {
    let mut persona = persona_a();
    persona.tickets.pac = Some(pac_config());
    let store = Arc::new(MemoryTicketStore::default());
    let first = decoy_on(persona.clone(), store.clone(), "dcy_a", 1, 1110);
    // The name as typed, not as the directory spells it.
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req("Backup.Operator", &[18], first.now());
    req.padata
        .push(enc_ts(&key, first.now(), first.env.as_ref()));
    let rep = send(&first, &req.encode()).await.rep();
    let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
    let tgt = Creds::from_rep(&rep, &part);

    // The restarted process reads another directory: the groups differ now.
    let second = decoy_on(persona.clone(), store.clone(), "dcy_a", 2, 2222);
    second.env.advance(Duration::from_secs(60));
    let req = tgs_req(
        &tgt,
        spn(),
        &[18],
        second.now(),
        second.env.as_ref(),
        TgsOpts::default(),
    );
    let rep = send(&second, &req.encode()).await.rep();
    let (pac, cname) = ticket_pac(&rep);
    let logon = parse_pac(&pac)
        .ok()
        .and_then(|p| p.buffer(buffer_type::LOGON_INFO).map(<[u8]>::to_vec))
        .unwrap_or_default();
    let has = |rid: u32| logon.windows(4).any(|w| w == rid.to_le_bytes());
    assert!(has(1110) && !has(2222), "the PAC of the TGT, not a new one");
    assert_eq!(cname, "Backup.Operator");
    assert_eq!(
        client_info_name(&pac),
        cname,
        "PAC_CLIENT_INFO names the client as the ticket does"
    );
    let presented = second.kinds().into_iter().find_map(|k| match k {
        KdcEventKind::TicketPresented(p) => Some(p),
        _ => None,
    });
    let presented = presented.unwrap_or_else(|| panic!("no presented event"));
    let issued = presented
        .issued
        .unwrap_or_else(|| panic!("no issuance record"));
    assert!(
        issued.client.starts_with("Backup.Operator@"),
        "{}",
        issued.client
    );
    assert!(issued.session_id.starts_with("dcy_a-udp-"));

    // Another decoy, or an altered blob, has other keys.
    let other = decoy_on(
        persona.clone(),
        Arc::new(MemoryTicketStore::default()),
        "dcy_b",
        3,
        1,
    );
    let req = tgs_req(
        &tgt,
        spn(),
        &[18],
        other.now(),
        other.env.as_ref(),
        TgsOpts::default(),
    );
    assert_eq!(send(&other, &req.encode()).await.err().error_code, 31);

    let blob = Arc::new(OneBlob::default());
    decoy_on(persona.clone(), blob.clone(), "dcy_c", 4, 1);
    let sealed = blob
        .load_secrets("dcy_c")
        .unwrap_or_else(|| panic!("saved"));
    let mut altered = sealed.as_bytes().to_vec();
    altered[20] ^= 1;
    blob.save_secrets("dcy_c", &SealedSecrets::from_bytes(altered.clone()));
    decoy_on(persona, blob.clone(), "dcy_c", 5, 1);
    let replaced = blob
        .load_secrets("dcy_c")
        .unwrap_or_else(|| panic!("saved"));
    assert_ne!(
        replaced.as_bytes(),
        altered.as_slice(),
        "new keys replace a refused blob"
    );
    assert_ne!(replaced, sealed);
}

#[tokio::test]
async fn a_persona_without_a_signature_buffer_writes_none() {
    let mut persona = persona_a();
    let mut cfg = pac_config();
    cfg.buffers
        .retain(|b| !matches!(b, PacBuffer::TicketChecksum | PacBuffer::FullChecksum));
    persona.tickets.pac = Some(cfg);
    let d = decoy_on(
        persona,
        Arc::new(MemoryTicketStore::default()),
        "dcy_d",
        1,
        7,
    );
    let tgt = honey_tgt(&d, &[18]).await;
    let req = tgs_req(
        &tgt,
        spn(),
        &[18],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    let (pac, _) = ticket_pac(&send(&d, &req.encode()).await.rep());
    let types: Vec<u32> = parse_pac(&pac)
        .unwrap_or_else(|e| panic!("{e}"))
        .buffers
        .iter()
        .map(|b| b.ul_type)
        .collect();
    assert_eq!(types, [1, 10, 12, 17, 18, 6, 7]);
}

// ---------------------------------------------------------------------------------------------
// Password change
// ---------------------------------------------------------------------------------------------

/// An RFC 3244 request presenting `creds`; `priv_key` seals the new password.
fn change_request(d: &Decoy, creds: &Creds, priv_key: &Key, new_password: &[u8]) -> Vec<u8> {
    let subkey = random_key(d, creds.session.etype());
    let auth = Authenticator {
        vno: 5,
        crealm: KString::general(&creds.crealm),
        cname: creds.cname.clone(),
        cksum: None,
        cusec: 0,
        ctime: ktime(d.now()),
        subkey: Some(EncryptionKey::from_key(&subkey)),
        seq_number: Some(9),
        authorization_data: None,
        extra: Vec::new(),
    };
    let seal = |key: &Key, usage: u32, plain: &[u8]| EncryptedData {
        etype: key.etype().id(),
        kvno: None,
        cipher: crypto::encrypt_with_env(key, usage, plain, d.env.as_ref())
            .unwrap_or_else(|e| panic!("{e}")),
        extra: Vec::new(),
    };
    let ap = ApReq {
        pvno: 5,
        msg_type: i64::from(app::AP_REQ),
        ap_options: KerberosFlags::from_u32(0),
        ticket: creds.ticket.clone(),
        authenticator: seal(&creds.session, 11, &auth.encode()),
        extra: Vec::new(),
    };
    let part = EncKrbPrivPart {
        user_data: new_password.to_vec(),
        timestamp: None,
        usec: None,
        seq_number: Some(9),
        s_address: None,
        r_address: None,
    };
    // A client that passes the wrong key here sends something the KDC cannot read.
    let key = if priv_key == &creds.session {
        &subkey
    } else {
        priv_key
    };
    let message = KrbPriv {
        pvno: 5,
        msg_type: i64::from(app::KRB_PRIV),
        enc_part: seal(key, 13, &part.encode()),
        extra: Vec::new(),
    };
    kpasswd::frame_request(1, &ap.encode(), &message.encode()).unwrap_or_default()
}

#[tokio::test]
async fn only_a_current_changepw_ticket_changes_a_password() {
    let mut persona = persona_b();
    persona.served.kpasswd = true;
    persona.kpasswd.change = Some(yaml(
        "{ result: { code: 0, text: ok }, reply: priv, \
           undecryptable: { code: 7, text: unreadable } }",
    ));
    let d = decoy_on(
        persona,
        Arc::new(MemoryTicketStore::default()),
        "dcy_e",
        1,
        1,
    );
    let kp = KdcDatagram::kpasswd(
        d.persona.clone(),
        d.handler.clone(),
        d.env.clone() as Arc<dyn Env>,
        "dcy_e",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let records = || -> Vec<(bool, bool, u16)> {
        d.kinds()
            .into_iter()
            .filter_map(|k| match k {
                KdcEventKind::Kpasswd(r) => Some((r.verified, r.password_captured, r.result_code)),
                _ => None,
            })
            .collect()
    };
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let ticket_for = async |service: &[&str]| {
        let mut req = Req::as_req(HONEY_USER, &[18], d.now());
        req.sname = Some(name(2, service));
        req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
        let rep = send(&d, &req.encode()).await.rep();
        let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
        Creds::from_rep(&rep, &part)
    };
    let change = async |creds: &Creds, priv_key: &Key| {
        d.env.advance(Duration::from_secs(1));
        let request = change_request(&d, creds, priv_key, b"Illustrative-New-Pw");
        kp.handle_datagram(d.env.monotonic(), peer(), local(), &request)
            .await;
    };

    let changepw = ticket_for(&["kadmin", "changepw"]).await;
    change(&changepw, &changepw.session).await;
    // The ticket-granting ticket is not a password-change ticket.
    let tgt = ticket_for(&["krbtgt", REALM]).await;
    change(&tgt, &tgt.session).await;
    // A KRB-PRIV under some other key.
    change(&changepw, &random_key(&d, Etype::Aes256Sha1)).await;
    // An authenticator older than the clock skew: the password is read for the record and
    // nothing is changed.
    let late = change_request(&d, &changepw, &changepw.session, b"Illustrative-New-Pw");
    d.env.advance(Duration::from_secs(1_000));
    kp.handle_datagram(d.env.monotonic(), peer(), local(), &late)
        .await;
    d.env.advance(Duration::from_secs(90_000));
    change(&changepw, &changepw.session).await;

    let auth_error = d.persona.kpasswd.auth_error.code;
    assert_eq!(
        records(),
        [
            (true, true, 0),
            // It verifies, and changes nothing.
            (true, false, auth_error),
            (true, false, 7),
            (true, true, auth_error),
            (true, false, auth_error),
        ]
    );
    assert!(d.kinds().iter().any(|k| matches!(
        k,
        KdcEventKind::Anomaly(a) if a.detail.contains("kpasswd AP-REQ with a ticket for")
    )));
}

// ---------------------------------------------------------------------------------------------
// Datagram flood windows
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_last_window_of_a_flood_is_reported_without_more_traffic() {
    let mut persona = persona_a();
    persona.transport.datagram.rate.per_source.burst = 1;
    persona.transport.datagram.rate.per_source.per_second = 1;
    persona.transport.datagram.rate.event_window_ms = 10_000;
    let d = Decoy::new(persona);
    let request = Req::as_req("nobody", &[18], d.now()).encode();
    let at = |ms: u64| Duration::from_millis(ms);
    assert_eq!(d.udp.next_timeout(), None);
    for i in 0..6 {
        d.udp
            .handle_datagram(at(1_000 + i), peer(), local(), &request)
            .await;
    }
    let own_events = |d: &Decoy| {
        d.kinds()
            .iter()
            .filter(|k| matches!(k, KdcEventKind::RateLimited { .. }))
            .count()
    };
    let summaries = |d: &Decoy| {
        d.log
            .entries()
            .into_iter()
            .filter_map(|(conn, e)| match e.kind {
                KdcEventKind::Anomaly(a) if a.kind == AnomalyKind::RateLimitedSummary => {
                    Some((conn.peer, a.detail))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(own_events(&d), 1, "one event for the window");
    // The window opened with the second datagram.
    assert_eq!(d.udp.next_timeout(), Some(at(11_001)));
    d.udp.handle_timeout(at(11_000));
    assert!(summaries(&d).is_empty(), "too early");
    d.udp.handle_timeout(at(11_001));
    let got = summaries(&d);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, peer());
    assert!(
        got[0]
            .1
            .starts_with("4 further source over-budget datagrams"),
        "{}",
        got[0].1
    );
    assert_eq!(d.udp.next_timeout(), None);
    d.udp.handle_timeout(at(60_000));
    assert_eq!(summaries(&d).len(), 1, "reported once");
}

/// Persona A tolerates odd string types and unknown fields in a request. Its replies are
/// still strict DER: a name is written again, not replayed.
#[tokio::test]
async fn an_irregular_name_is_not_echoed_as_it_came() {
    let d = Decoy::new(persona_a());
    let odd = |mut n: rsh_proto_kerberos::msg::PrincipalName| {
        for c in &mut n.components {
            c.tag = 0x0c;
        }
        n.extra.push(rsh_proto_kerberos::der::RawField {
            tag: rsh_proto_kerberos::der::Tag::context(9),
            raw: vec![0xa9, 0x03, 0x02, 0x01, 0x01],
        });
        n
    };
    for user in ["nobody", HONEY_USER] {
        let mut req = Req::as_req(user, &[18], d.now());
        req.cname = req.cname.map(odd);
        req.sname = req.sname.map(odd);
        if user == HONEY_USER {
            let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
            req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
        }
        // `send` decodes strictly: a replayed tag or field would fail here.
        send(&d, &req.encode()).await;
    }
}
