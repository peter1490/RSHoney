//! Known-answer tests from the worked examples of the public protocol specification
//! ([MS-NLMP] §4.2: NTLMv1, NTLMv1 with extended session security, NTLMv2).
//!
//! Common values (§4.2.1): user `User`, domain `Domain`, password `Password`, server
//! `Server`, workstation `COMPUTER`, random session key 0x55×16, time 0, client challenge
//! 0xaa×8, server challenge 0123456789abcdef.

mod common;

use std::time::UNIX_EPOCH;

use common::h;
use rsh_base::SecurityContext;
use rsh_proto_ntlm::Protection;
use rsh_proto_ntlm::crypto::{desl, lm_hash, md4, nt_hash, ntowf_v2, rc4k};
use rsh_proto_ntlm::persona::*;
use rsh_proto_ntlm::session::{Role, SessionSecurity, seal_key, sign_key};
use rsh_proto_ntlm::wire::{HexBytes, hex, to_utf16le};
use rsh_proto_ntlm::{
    MicStatus, NegotiateFlags, ResponseScheme, build_challenge, parse_authenticate,
    parse_challenge, verify_response,
};

const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const RANDOM_SESSION_KEY: [u8; 16] = [0x55; 16];

const V1_CHALLENGE: &str = "4e544c4d53535000020000000c000c003800000033820 2e20123456789abcdef00000000000000000000000000000000060070170000000f530065007200760065007200";
const V1_AUTHENTICATE: &str = "4e544c4d5353500003000000180018006c00000018001800840000000c000c00480000000800080054000000100010005c000000100010009c000000358280e20501280a0000000f44006f006d00610069006e00550073006500720043004f004d005000550054004500520098def7b87f88aa5dafe2df779688a172def11c7d5ccdef1367c43011f30298a2ad35ece64f16331c44bdbed927841f94518822b1b3f350c8958682ecbb3e3cb7";

const ESS_CHALLENGE: &str = "4e544c4d53535000020000000c000c003800000033820a820123456789abcdef00000000000000000000000000000000060070170000000f530065007200760065007200";
const ESS_AUTHENTICATE: &str = "4e544c4d5353500003000000180018006c00000018001800840000000c000c00480000000800080054000000100010005c000000000000009c000000358208820501280a0000000f44006f006d00610069006e00550073006500720043004f004d0050005500540045005200aaaaaaaaaaaaaaaa000000000000000000000000000000007537f803ae367128ca458204bde7caf81e97ed2683267232";

const V2_CHALLENGE: &str = "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef00000000000000002400240044000000060070170000000f53006500720076006500720002000c0044006f006d00610069006e0001000c0053006500720076006500720000000000";
const V2_AUTHENTICATE: &str = "4e544c4d5353500003000000180018006c00000054005400840000000c000c00480000000800080054000000100010005c00000010001000d8000000358288e20501280a0000000f44006f006d00610069006e00550073006500720043004f004d00500055005400450052008 6c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa68cd0ab851e51c96aabc927bebef6a1c01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000c5dad2544fc9799094ce1ce90bc9d03e";

fn plaintext() -> Vec<u8> {
    to_utf16le("Plaintext")
}

/// A persona reproducing the CHALLENGE layout of the specification examples.
fn spec_persona(flags: u32, target_info: Vec<AvTemplate>) -> NtlmPersona {
    NtlmPersona {
        identity: NtlmIdentity {
            nb_computer_name: Some("Server".into()),
            nb_domain_name: Some("Domain".into()),
            os_version: Some(rsh_proto_ntlm::NtlmVersion {
                major: 6,
                minor: 0,
                build: 6000,
                reserved: [0; 3],
                revision: 15,
            }),
            ..NtlmIdentity::default()
        },
        flags: FlagPolicy {
            echo: NegotiateFlags::EMPTY,
            always: NegotiateFlags(flags),
            rules: vec![],
        },
        target_name: TargetNamePolicy {
            source: TargetNameSource::NbComputerName,
            when: EmitWhen::Always,
            target_type: None,
        },
        target_info,
        layout: ChallengeLayout {
            version_field: VersionField::Always,
            payload_order: vec![PayloadItem::TargetName, PayloadItem::TargetInfo],
            alignment: 1,
            empty_field_offset: EmptyOffset::Zero,
            reserved: HexBytes::default(),
            trailing_padding: 0,
            header: Default::default(),
            max_len: Default::default(),
        },
        spnego: SpnegoPersona {
            hint_mechs: vec![],
            hint_name: None,
            hint_address: None,
            supported_mech_in_first_response: true,
            non_preferred_state: rsh_proto_ntlm::NegState::AcceptIncomplete,
            preferred_without_token_state: None,
            repeat_supported_mech: false,
            mech_list_mic: MechListMicPolicy::IfClientSent,
            reject_token: false,
            raw_ntlm_passthrough: true,
        },
        limits: Limits::default(),
        oem_code_page: Default::default(),
        checks: Default::default(),
        strictness: Default::default(),
        connectionless: None,
    }
}

#[test]
fn ntowf_and_lmowf() {
    assert_eq!(
        hex(&lm_hash("Password")),
        "e52cac67419a9a224a3b108f3fa6cb6d"
    );
    assert_eq!(
        hex(&nt_hash("Password")),
        "a4f49c406510bdcab6824ee7c30fd852"
    );
    assert_eq!(
        hex(&md4(&nt_hash("Password"))),
        "d87262b0cde4b1cb7499becccdf10784"
    );
    assert_eq!(
        hex(&ntowf_v2(&nt_hash("Password"), "User", "Domain")),
        "0c868a403bfd7a93a3001ef22ef02e3f"
    );
}

#[test]
fn ntlmv1_responses_and_keys() {
    let nt = nt_hash("Password");
    let lm = lm_hash("Password");
    assert_eq!(
        hex(&desl(&lm, &SERVER_CHALLENGE)),
        "98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13"
    );
    assert_eq!(
        hex(&desl(&nt, &SERVER_CHALLENGE)),
        "67c43011f30298a2ad35ece64f16331c44bdbed927841f94"
    );
    // KeyExchangeKey = SessionBaseKey; EncryptedRandomSessionKey = RC4(KXKEY, 0x55×16).
    let base = md4(&nt);
    assert_eq!(
        hex(&rc4k(&base, &RANDOM_SESSION_KEY)),
        "518822b1b3f350c8958682ecbb3e3cb7"
    );
}

#[test]
fn ntlmv1_challenge_is_reproduced_from_a_persona() {
    let p = spec_persona(0xe202_8233, vec![]);
    let built = build_challenge(&p, NegotiateFlags::EMPTY, SERVER_CHALLENGE, UNIX_EPOCH).unwrap();
    assert_eq!(hex(&built.bytes), V1_CHALLENGE.replace(' ', ""));
}

#[test]
fn ntlmv1_authenticate_verifies() {
    let auth = h(V1_AUTHENTICATE);
    let msg = parse_authenticate(&auth, NegotiateFlags(0xe202_8233), &Limits::default()).unwrap();
    assert_eq!(msg.user.text, "User");
    assert_eq!(msg.domain.text, "Domain");
    assert_eq!(msg.workstation.text, "COMPUTER");
    assert_eq!(msg.header_len, 72);
    assert_eq!(msg.version.map(|v| v.build), Some(2600));
    assert!(msg.mic.is_none());
    assert!(msg.anomalies.is_empty(), "{:?}", msg.anomalies);
    let (keys, mic) = verify_response("Password", &msg, &SERVER_CHALLENGE, None).unwrap();
    assert_eq!(keys.scheme, ResponseScheme::NtlmV1);
    assert_eq!(
        hex(&keys.session_base_key),
        "d87262b0cde4b1cb7499becccdf10784"
    );
    assert_eq!(
        hex(&keys.key_exchange_key),
        "d87262b0cde4b1cb7499becccdf10784"
    );
    assert_eq!(keys.exported_session_key, RANDOM_SESSION_KEY);
    assert_eq!(mic, MicStatus::NotPresent);
    assert!(verify_response("password", &msg, &SERVER_CHALLENGE, None).is_err());
}

#[test]
fn ntlmv1_sealing() {
    // §4.2.2.4: SealKey = ExportedSessionKey (no ESS, no LM_KEY); NTLMv1 signature.
    let flags = NegotiateFlags(0xe202_8233);
    assert_eq!(
        seal_key(&RANDOM_SESSION_KEY, flags, true),
        RANDOM_SESSION_KEY.to_vec()
    );
    let mut sec = SessionSecurity::new(&RANDOM_SESSION_KEY, flags, Role::Client);
    let (sealed, sig) = sec.seal(&plaintext());
    assert_eq!(hex(&sealed), "56fe04d861f9319af0d7238a2e3b4d457fb8");
    assert_eq!(hex(&sig), "010000000000000009dcd1df2e459d36");
}

#[test]
fn ntlmv1_ess_responses_keys_and_sealing() {
    let p = spec_persona(0x820a_8233, vec![]);
    let built = build_challenge(&p, NegotiateFlags::EMPTY, SERVER_CHALLENGE, UNIX_EPOCH).unwrap();
    assert_eq!(hex(&built.bytes), ESS_CHALLENGE);

    let auth = h(ESS_AUTHENTICATE);
    let msg = parse_authenticate(&auth, built.flags, &Limits::default()).unwrap();
    assert!(msg.anomalies.is_empty(), "{:?}", msg.anomalies);
    let (keys, _) = verify_response("Password", &msg, &SERVER_CHALLENGE, None).unwrap();
    assert_eq!(keys.scheme, ResponseScheme::NtlmV1Ess);
    assert_eq!(
        hex(&keys.session_base_key),
        "d87262b0cde4b1cb7499becccdf10784"
    );
    assert_eq!(
        hex(&keys.key_exchange_key),
        "eb93429a8bd952f8b89c55b87f475edc"
    );
    // No key exchange in this example: ExportedSessionKey = KeyExchangeKey.
    assert_eq!(keys.exported_session_key, keys.key_exchange_key);

    let flags = NegotiateFlags(0x820a_8233);
    let ek = keys.exported_session_key;
    assert_eq!(
        hex(&seal_key(&ek, flags, true)),
        "04dd7f014d8504d265a25cc86a3a7c06"
    );
    assert_eq!(
        hex(&sign_key(&ek, true)),
        "60e799be5c72fc92922ae8ebe961fb8d"
    );
    let mut sec = SessionSecurity::new(&ek, flags, Role::Client);
    let (sealed, sig) = sec.seal(&plaintext());
    assert_eq!(hex(&sealed), "a02372f6530273f3aa1eb90190ce5200c99d");
    assert_eq!(hex(&sig), "01000000ff2aeb52f681793a00000000");
    // The server side unseals it.
    let mut srv = SessionSecurity::new(&ek, flags, Role::Server);
    let mut cli = SessionSecurity::new(&ek, flags, Role::Client);
    let (s2, g2) = cli.seal(b"hello");
    assert_eq!(srv.unseal(&s2, &g2).unwrap(), b"hello");
}

#[test]
fn ntlmv2_responses_keys_challenge_and_sealing() {
    let p = spec_persona(
        0xe28a_8233,
        vec![AvTemplate::NbDomainName, AvTemplate::NbComputerName],
    );
    let built = build_challenge(&p, NegotiateFlags::EMPTY, SERVER_CHALLENGE, UNIX_EPOCH).unwrap();
    assert_eq!(hex(&built.bytes), V2_CHALLENGE);
    let parsed = parse_challenge(&built.bytes, &Limits::default()).unwrap();
    assert_eq!(parsed.target_name.text, "Server");
    assert_eq!(parsed.target_info.pairs.len(), 2);

    let auth = h(&V2_AUTHENTICATE.replace(' ', ""));
    let msg = parse_authenticate(&auth, built.flags, &Limits::default()).unwrap();
    assert!(msg.anomalies.is_empty(), "{:?}", msg.anomalies);
    let v2 = msg.ntlmv2.as_ref().unwrap();
    assert_eq!(hex(&v2.nt_proof_str), "68cd0ab851e51c96aabc927bebef6a1c");
    assert_eq!(v2.client_challenge, [0xaa; 8]);
    assert_eq!(v2.timestamp, 0);
    assert!(v2.av_pairs.terminated);
    assert_eq!(v2.av_pairs.get_string(2).as_deref(), Some("Domain"));
    assert_eq!(
        hex(&msg.lm_response),
        "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
    );
    let (keys, mic) = verify_response("Password", &msg, &SERVER_CHALLENGE, None).unwrap();
    assert_eq!(keys.scheme, ResponseScheme::NtlmV2);
    assert_eq!(
        hex(&keys.session_base_key),
        "8de40ccadbc14a82f15cb0ad0de95ca3"
    );
    assert_eq!(keys.exported_session_key, RANDOM_SESSION_KEY);
    assert_eq!(mic, MicStatus::NotPresent);
    assert_eq!(
        hex(&rc4k(&keys.key_exchange_key, &RANDOM_SESSION_KEY)),
        "c5dad2544fc9799094ce1ce90bc9d03e"
    );

    let flags = NegotiateFlags(0xe28a_8233);
    assert_eq!(
        hex(&seal_key(&RANDOM_SESSION_KEY, flags, true)),
        "59f600973cc4960a25480a7c196e4c58"
    );
    assert_eq!(
        hex(&sign_key(&RANDOM_SESSION_KEY, true)),
        "4788dc861b4782f35d43fd98fe1a2d39"
    );
    let mut sec = SessionSecurity::new(&RANDOM_SESSION_KEY, flags, Role::Client);
    let (sealed, sig) = sec.seal(&plaintext());
    assert_eq!(hex(&sealed), "54e50165bf1936dc996020c1811b0f06fb5f");
    assert_eq!(hex(&sig), "010000007fb38ec5c55d497600000000");

    // Wrong password and wrong domain casing rules.
    assert!(verify_response("Passw0rd", &msg, &SERVER_CHALLENGE, None).is_err());
}

#[test]
fn crackable_lines_for_spec_examples() {
    use rsh_base::CapturedSecret;
    let v2 = parse_authenticate(
        &h(&V2_AUTHENTICATE.replace(' ', "")),
        NegotiateFlags(0xe28a_8233),
        &Limits::default(),
    )
    .unwrap();
    let cred = rsh_proto_ntlm::captured_credential(&v2, ResponseScheme::NtlmV2, &SERVER_CHALLENGE);
    assert_eq!(cred.mechanism, "ntlm");
    assert_eq!(cred.username.as_deref(), Some("User"));
    assert_eq!(cred.workstation.as_deref(), Some("COMPUTER"));
    let CapturedSecret::ChallengeResponse {
        scheme, crackable, ..
    } = cred.secret
    else {
        panic!("challenge response expected");
    };
    assert_eq!(scheme, "ntlmv2");
    assert_eq!(
        crackable.unwrap(),
        "User::Domain:0123456789abcdef:68cd0ab851e51c96aabc927bebef6a1c:\
         01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e000100\
         0c005300650072007600650072000000000000000000"
    );

    let v1 = parse_authenticate(
        &h(V1_AUTHENTICATE),
        NegotiateFlags::EMPTY,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        rsh_proto_ntlm::crackable_line(ResponseScheme::NtlmV1, &v1, &SERVER_CHALLENGE).unwrap(),
        "User::Domain:98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13:\
         67c43011f30298a2ad35ece64f16331c44bdbed927841f94:0123456789abcdef"
    );
    let ess = parse_authenticate(
        &h(ESS_AUTHENTICATE),
        NegotiateFlags::EMPTY,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        rsh_proto_ntlm::crackable_line(ResponseScheme::NtlmV1Ess, &ess, &SERVER_CHALLENGE).unwrap(),
        "User::Domain:aaaaaaaaaaaaaaaa00000000000000000000000000000000:\
         7537f803ae367128ca458204bde7caf81e97ed2683267232:0123456789abcdef"
    );
}

/// Three messages (client, server, client) after one signature each way, sealed or signed
/// with every key size, against a second implementation of [MS-NLMP] §3.4 (Python, itself
/// checked with the examples of §4.2.2.4, §4.2.3.4 and §4.2.4.4).
#[test]
fn sessions_of_every_key_size_match_a_second_implementation() {
    const VECTORS: [(u32, [&str; 3]); 6] = [
        // Without extended session security: one RC4 state, one sequence number.
        (
            0x0000_0030,
            [
                "01000000000000006b18bb2d884b3b3569900d",
                "010000000000000012d2b15d2d459d36317cd7",
                "0100000000000000cdeb7c61b9eb17ebd98940a7b0",
            ],
        ),
        // The LAN Manager key, 56 and 40 bits.
        (
            0x8000_00b0,
            [
                "0100000000000000c92485c1f2e89bfe21c796",
                "01000000000000009f330bebe8493907596ec8",
                "0100000000000000900c921491edb1fa9b4f04da52",
            ],
        ),
        (
            0x0000_00b0,
            [
                "010000000000000019b66771fcd91f6aa41b97",
                "0100000000000000c31ebbe57225d90815ebae",
                "01000000000000006428e21087a21387d2fcd67e37",
            ],
        ),
        // Extended session security: 40 bits, 56 with key exchange, 128 signing only.
        (
            0x0008_0030,
            [
                "01000000126b674ab6796de90100000073d215",
                "010000003130f322399ab77201000000fee17e",
                "01000000fdc6e8335a484dff02000000c568dba688",
            ],
        ),
        (
            0xc008_0030,
            [
                "010000003fe766cad52ad0190100000001b650",
                "010000003aead353b7396c7c01000000a2af9d",
                "010000000715bb3b0bb73f0e02000000b554d346cc",
            ],
        ),
        (
            0x6008_0010,
            [
                "01000000168e0a2f68603235010000006f6e65",
                "010000007738ee956820aa9b0100000074776f",
                "010000000aa6bcf2be533af9020000007468726565",
            ],
        ),
    ];
    for (flags, tokens) in VECTORS {
        let side = |role| {
            let s = SessionSecurity::new(&RANDOM_SESSION_KEY, NegotiateFlags(flags), role);
            Protection::negotiated(s.after(1, 1)).expect("protection")
        };
        let (mut client, mut server) = (side(Role::Client), side(Role::Server));
        for (i, (message, token)) in ["one", "two", "three"].iter().zip(tokens).enumerate() {
            let (from, to) = match i {
                1 => (&mut server, &mut client),
                _ => (&mut client, &mut server),
            };
            let made = from.wrap(message.as_bytes()).expect("wrap");
            assert_eq!(hex(&made), token, "{flags:#x} {message}");
            assert_eq!(to.unwrap(&made).as_deref(), Some(message.as_bytes()));
        }
    }
}
