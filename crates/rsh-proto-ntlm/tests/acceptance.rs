//! What the acceptor does beyond checking a response: the persona's timestamp, channel
//! binding and single-host checks, connectionless mode, the legacy header layouts, OEM code
//! pages and MaxLen rules. The client is `common::peer`, written from MS-NLMP and checked
//! first against the worked example of §4.2.4.

mod common;

use std::sync::Arc;

use common::peer::{self, Authenticate};
use common::{FixedEnv, HoneyPolicy, h, persona};
use rsh_base::{ConnInfo, Mechanism, TokenExchange, TokenExchangeFactory, TokenStep};
use rsh_proto_ntlm::wire::{HexBytes, hex};
use rsh_proto_ntlm::{
    AnomalyKind, AuthOutcome, AuthenticateChecks, ChallengeHeader, ChannelBindingEnforcement,
    ChannelBindingPolicy, ChannelBindingStatus, ChannelBindings, CheckAction, ConnectionlessPolicy,
    EmptyOffset, FieldMaxLen, Limits, MaxLenPolicy, MaxLenRule, MicStatus, NegotiateFlags,
    NtlmEvent, NtlmFactory, NtlmPersona, NtlmServer, OemCodePage, ResponseScheme, ServerStep,
    SingleHostPolicy, TimestampCheck, Verification, VerifyFailure, VersionField, build_challenge,
    parse_authenticate, parse_challenge,
};

const NOW: u64 = 1_767_225_600;
const USER: &str = "svc.backup";
const PASSWORD: &str = "Winter2026!";
const DOMAIN: &str = "CORP";
const RANDOM: [u8; 8] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];
const EXPORTED: [u8; 16] = [0x55; 16];
const CLIENT_CHALLENGE: [u8; 8] = [0xaa; 8];

const CLIENT_FLAGS: u32 = peer::UNICODE
    | peer::REQUEST_TARGET
    | peer::SIGN
    | peer::NTLM
    | peer::ALWAYS_SIGN
    | peer::ESS
    | peer::VERSION
    | peer::KEY_128
    | peer::KEY_EXCH;

fn base_persona() -> NtlmPersona {
    persona("illustrative-domain-member.yaml")
}

fn env() -> Arc<FixedEnv> {
    Arc::new(FixedEnv::new(&RANDOM, NOW))
}

fn policy() -> Arc<HoneyPolicy> {
    Arc::new(HoneyPolicy::new(&[(USER, PASSWORD)], true))
}

fn negotiate(flags: u32) -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&1u32.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&[0; 16]);
    m
}

/// How the test client answers a CHALLENGE.
struct Client {
    user: &'static str,
    /// FILETIME put in the NTLMv2 blob.
    timestamp: u64,
    /// AV pairs added after the domain name.
    pairs: Vec<u8>,
    mic: bool,
    header: usize,
    flags: u32,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            user: USER,
            timestamp: peer::filetime(NOW),
            pairs: Vec::new(),
            mic: false,
            header: 88,
            flags: CLIENT_FLAGS,
        }
    }
}

impl Client {
    /// The AUTHENTICATE answering `challenge`; with `mic`, over `negotiate` ‖ challenge.
    fn answer(&self, negotiate: &[u8], challenge: &[u8]) -> Vec<u8> {
        let server = peer::read_challenge(challenge);
        let key = peer::ntowfv2(PASSWORD, self.user, DOMAIN);
        let mut pairs = peer::av(peer::AV_NB_DOMAIN, &peer::utf16(DOMAIN));
        pairs.extend_from_slice(&self.pairs);
        if self.mic {
            pairs.extend(peer::av(peer::AV_FLAGS, &2u32.to_le_bytes()));
        }
        let v2 = peer::v2_response(
            &key,
            &server.server_challenge,
            self.timestamp,
            &CLIENT_CHALLENGE,
            &pairs,
        );
        // Without a flags field the server goes by what it selected in the CHALLENGE.
        let flags = if self.header >= 64 {
            self.flags & server.flags
        } else {
            server.flags
        };
        let key_exchange = flags & peer::KEY_EXCH != 0 && self.header >= 60;
        let mut out = Authenticate {
            header: self.header,
            lm: v2.lm_response,
            nt: v2.nt_response,
            domain: peer::utf16(DOMAIN),
            user: peer::utf16(self.user),
            workstation: peer::utf16("KALI"),
            session_key: if key_exchange {
                peer::rc4(&v2.session_base_key, &EXPORTED)
            } else {
                Vec::new()
            },
            flags,
        }
        .build();
        if self.mic && self.header >= 88 {
            let exported = if key_exchange {
                EXPORTED
            } else {
                v2.session_base_key
            };
            peer::set_mic(&mut out, &exported, &[negotiate, challenge]);
        }
        out
    }
}

struct Run {
    outcome: Box<AuthOutcome>,
    events: Vec<NtlmEvent>,
}

impl Run {
    fn anomalies(&self) -> Vec<AnomalyKind> {
        self.events
            .iter()
            .filter_map(|e| match e {
                NtlmEvent::Anomaly { anomaly } => Some(anomaly.kind),
                _ => None,
            })
            .collect()
    }

    fn accepted(&self) -> bool {
        matches!(self.outcome.verification, Verification::Verified { .. })
    }
}

fn run(persona: NtlmPersona, bindings: Option<ChannelBindings>, client: &Client) -> Run {
    persona.validate().expect("test persona is valid");
    let policy = policy();
    let mut server = NtlmServer::new(Arc::new(persona), env()).with_channel_bindings(bindings);
    let neg = negotiate(client.flags);
    let ServerStep::Challenge(chal) = server.step(&neg, &*policy, "smb") else {
        panic!("no challenge");
    };
    let auth = client.answer(&neg, &chal);
    let ServerStep::Authenticated(outcome) = server.step(&auth, &*policy, "smb") else {
        panic!("not authenticated");
    };
    Run {
        outcome,
        events: server.take_events(),
    }
}

#[test]
fn the_test_client_reproduces_the_specification_example() {
    let challenge: [u8; 8] = h("0123456789abcdef").try_into().unwrap();
    let key = peer::ntowfv2("Password", "User", "Domain");
    assert_eq!(hex(&key), "0c868a403bfd7a93a3001ef22ef02e3f");
    let mut pairs = peer::av(peer::AV_NB_DOMAIN, &peer::utf16("Domain"));
    pairs.extend(peer::av(peer::AV_NB_COMPUTER, &peer::utf16("Server")));
    let v2 = peer::v2_response(&key, &challenge, 0, &CLIENT_CHALLENGE, &pairs);
    assert_eq!(hex(&v2.nt_proof), "68cd0ab851e51c96aabc927bebef6a1c");
    assert_eq!(
        hex(&v2.lm_response),
        "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        hex(&v2.session_base_key),
        "8de40ccadbc14a82f15cb0ad0de95ca3"
    );
    assert_eq!(
        hex(&peer::rc4(&v2.session_base_key, &EXPORTED)),
        "c5dad2544fc9799094ce1ce90bc9d03e"
    );
}

#[test]
fn a_correct_response_is_accepted_with_and_without_a_mic() {
    for mic in [false, true] {
        let r = run(
            base_persona(),
            None,
            &Client {
                mic,
                ..Client::default()
            },
        );
        let expected = if mic {
            MicStatus::Valid
        } else {
            MicStatus::NotPresent
        };
        assert_eq!(
            r.outcome.verification,
            Verification::Verified { mic: expected }
        );
        assert_eq!(r.outcome.keys.unwrap().exported_session_key, EXPORTED);
    }
}

#[test]
fn the_timestamp_window_has_both_edges_and_the_persona_decides() {
    let with = |check: TimestampCheck| {
        let mut p = base_persona();
        p.checks = AuthenticateChecks {
            timestamp: check,
            ..AuthenticateChecks::default()
        };
        p
    };
    let window = TimestampCheck {
        max_past_secs: Some(300),
        max_future_secs: Some(60),
        on_violation: CheckAction::Reject,
    };
    for (skew, inside) in [
        (0i64, true),
        (-300, true),
        (-301, false),
        (60, true),
        (61, false),
    ] {
        let client = Client {
            timestamp: peer::filetime(NOW.checked_add_signed(skew).unwrap()),
            ..Client::default()
        };
        let r = run(with(window), None, &client);
        let report = r.outcome.checks.timestamp.unwrap();
        assert_eq!((report.skew_secs, report.within_window), (skew, inside));
        assert_eq!(r.accepted(), inside, "skew {skew}");
        assert_eq!(r.outcome.keys.is_some(), inside);
        assert_eq!(r.anomalies().contains(&AnomalyKind::TimestampSkew), !inside);
        if !inside {
            assert_eq!(
                r.outcome.verification,
                Verification::Failed {
                    reason: VerifyFailure::TimestampSkew
                }
            );
        }
        // Reported but accepted when the persona only reports.
        let r = run(
            with(TimestampCheck {
                on_violation: CheckAction::Report,
                ..window
            }),
            None,
            &client,
        );
        assert!(r.accepted());
        assert_eq!(r.anomalies().contains(&AnomalyKind::TimestampSkew), !inside);
    }
    // The extremes of the field do not overflow.
    for timestamp in [0, u64::MAX] {
        let client = Client {
            timestamp,
            ..Client::default()
        };
        assert!(!run(with(window), None, &client).accepted());
        // No limits: any time is inside.
        let r = run(with(TimestampCheck::default()), None, &client);
        assert!(r.accepted());
        assert!(r.outcome.checks.timestamp.unwrap().within_window);
    }
}

#[test]
fn an_echoed_server_timestamp_is_recognised() {
    let client = Client {
        pairs: peer::av(peer::AV_TIMESTAMP, &peer::filetime(NOW).to_le_bytes()),
        ..Client::default()
    };
    let r = run(base_persona(), None, &client);
    assert!(r.outcome.checks.timestamp.unwrap().echoes_server_timestamp);
}

/// `gss_channel_bindings_struct` flattened as RFC 4121 §4.1.1.2 says, with only application
/// data, hashed with MD5.
fn cbt_hash(application_data: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut flat = vec![0u8; 16];
    flat.extend_from_slice(&u32::try_from(application_data.len()).unwrap().to_le_bytes());
    flat.extend_from_slice(application_data);
    Md5::digest(&flat).into()
}

#[test]
fn channel_bindings_by_enforcement_and_by_what_the_client_sent() {
    let certificate_hash = [0x5a; 32];
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(&certificate_hash);
    let expected = ChannelBindings::tls_server_end_point(&certificate_hash);
    assert_eq!(expected.hash(), cbt_hash(&data));

    use ChannelBindingEnforcement::{None as Off, Required, WhenSupported};
    use ChannelBindingStatus::{Absent, Match, Mismatch, NotChecked, Unbound};
    let sent = |status| match status {
        Absent => Vec::new(),
        Unbound => peer::av(peer::AV_CHANNEL_BINDINGS, &[0; 16]),
        Mismatch => peer::av(peer::AV_CHANNEL_BINDINGS, &[7; 16]),
        Match | NotChecked => peer::av(peer::AV_CHANNEL_BINDINGS, &cbt_hash(&data)),
    };
    let missing = Some(VerifyFailure::ChannelBindingMissing);
    let mismatch = Some(VerifyFailure::ChannelBindingMismatch);
    for (enforcement, status, failure) in [
        (Off, NotChecked, None),
        (Off, Absent, None),
        (Off, Unbound, None),
        (Off, Match, None),
        (Off, Mismatch, None),
        (WhenSupported, NotChecked, None),
        (WhenSupported, Absent, None),
        (WhenSupported, Unbound, None),
        (WhenSupported, Match, None),
        (WhenSupported, Mismatch, mismatch),
        (Required, NotChecked, None),
        (Required, Absent, missing),
        (Required, Unbound, missing),
        (Required, Match, None),
        (Required, Mismatch, mismatch),
    ] {
        let mut p = base_persona();
        p.checks.channel_bindings = ChannelBindingPolicy { enforcement };
        let client = Client {
            pairs: sent(status),
            ..Client::default()
        };
        let bindings = (status != NotChecked).then(|| expected.clone());
        let r = run(p, bindings, &client);
        let report = r.outcome.checks.channel_binding.clone().unwrap();
        assert_eq!(report.status, status, "{enforcement:?}");
        assert_eq!(
            r.outcome.checks.failure, failure,
            "{enforcement:?} {status:?}"
        );
        assert_eq!(
            r.accepted(),
            failure.is_none(),
            "{enforcement:?} {status:?}"
        );
        // A mismatch is reported even when nothing is enforced.
        assert_eq!(
            r.anomalies().contains(&AnomalyKind::ChannelBindingMismatch),
            failure.is_some() || status == Mismatch,
            "{enforcement:?} {status:?}"
        );
        assert!(
            r.events
                .iter()
                .any(|e| matches!(e, NtlmEvent::ChannelBinding { report: x } if *x == report))
        );
    }
}

#[test]
fn the_factory_asks_the_binding_source_for_each_connection() {
    struct OnlySmtp(ChannelBindings);
    impl rsh_proto_ntlm::ChannelBindingSource for OnlySmtp {
        fn channel_bindings(&self, _conn: &ConnInfo, service: &str) -> Option<ChannelBindings> {
            (service == "smtp").then(|| self.0.clone())
        }
    }
    let mut p = base_persona();
    p.checks.channel_bindings.enforcement = ChannelBindingEnforcement::Required;
    let factory = NtlmFactory::new(Arc::new(p), policy(), env())
        .unwrap()
        .with_channel_bindings(Arc::new(OnlySmtp(ChannelBindings::tls_unique(&[1; 12]))));
    // The client binds to nothing: refused where the channel is known, accepted elsewhere.
    for (service, accepted) in [("smtp", false), ("http", true)] {
        let mut ex = factory.start(Mechanism::Ntlm, service, &ConnInfo::for_test());
        let neg = negotiate(CLIENT_FLAGS);
        let TokenStep::Continue(chal) = ex.step(&neg) else {
            panic!("no challenge");
        };
        let TokenStep::Complete { session_key, .. } =
            ex.step(&Client::default().answer(&neg, &chal))
        else {
            panic!("not complete");
        };
        assert_eq!(session_key.is_some(), accepted, "{service}");
    }
}

fn single_host(size: u32, z4: u32, machine_id: [u8; 32], extra: usize) -> Vec<u8> {
    let mut v = size.to_le_bytes().to_vec();
    v.extend_from_slice(&z4.to_le_bytes());
    v.extend_from_slice(&[1, 0, 0, 0, 0, 0x30, 0, 0]);
    v.extend_from_slice(&machine_id);
    v.extend(std::iter::repeat_n(0xee, extra));
    v
}

#[test]
fn single_host_data_is_reported_and_the_own_machine_id_can_be_refused() {
    let own = [0x42; 32];
    let mut p = base_persona();
    p.checks.single_host = SingleHostPolicy {
        machine_id: Some(HexBytes(own.to_vec())),
        on_local_machine: CheckAction::Reject,
    };
    let run_with = |p: &NtlmPersona, value: &[u8]| {
        run(
            p.clone(),
            None,
            &Client {
                pairs: peer::av(peer::AV_SINGLE_HOST, value),
                ..Client::default()
            },
        )
    };

    let other = run_with(&p, &single_host(48, 0, [9; 32], 0));
    assert!(other.accepted());
    let report = other.outcome.checks.single_host.clone().unwrap();
    assert!(!report.local_machine);
    let data = report.data.unwrap();
    assert_eq!(data.machine_id, [9; 32]);
    assert_eq!(data.custom_data, [1, 0, 0, 0, 0, 0x30, 0, 0]);
    assert!(other.anomalies().is_empty(), "{:?}", other.anomalies());

    let looped = run_with(&p, &single_host(48, 0, own, 0));
    assert_eq!(
        looped.outcome.verification,
        Verification::Failed {
            reason: VerifyFailure::SingleHostLocalMachine
        }
    );
    assert!(
        looped
            .anomalies()
            .contains(&AnomalyKind::SingleHostLocalMachine)
    );
    let mut reporting = p.clone();
    reporting.checks.single_host.on_local_machine = CheckAction::Report;
    assert!(run_with(&reporting, &single_host(48, 0, own, 0)).accepted());

    // Short, a wrong size field, a non-zero reserved field, bytes left over: reported, and
    // never a reason to reject.
    for value in [
        vec![1; 47],
        single_host(47, 0, [9; 32], 0),
        single_host(48, 1, [9; 32], 0),
        single_host(56, 0, [9; 32], 8),
    ] {
        let r = run_with(&p, &value);
        assert!(r.accepted());
        assert!(r.anomalies().contains(&AnomalyKind::MalformedSingleHost));
        assert_eq!(r.outcome.checks.single_host.unwrap().raw.0, value);
    }
}

#[test]
fn the_first_failure_is_timestamp_then_bindings_then_single_host() {
    let own = [0x42; 32];
    let mut p = base_persona();
    p.checks = AuthenticateChecks {
        timestamp: TimestampCheck {
            max_past_secs: Some(1),
            max_future_secs: Some(1),
            on_violation: CheckAction::Reject,
        },
        channel_bindings: ChannelBindingPolicy {
            enforcement: ChannelBindingEnforcement::Required,
        },
        single_host: SingleHostPolicy {
            machine_id: Some(HexBytes(own.to_vec())),
            on_local_machine: CheckAction::Reject,
        },
    };
    let bindings = ChannelBindings::tls_unique(&[2; 12]);
    let looped = peer::av(peer::AV_SINGLE_HOST, &single_host(48, 0, own, 0));
    let failure = |timestamp, pairs: Vec<u8>| {
        run(
            p.clone(),
            Some(bindings.clone()),
            &Client {
                timestamp,
                pairs,
                ..Client::default()
            },
        )
        .outcome
        .checks
        .failure
    };
    assert_eq!(
        failure(0, looped.clone()),
        Some(VerifyFailure::TimestampSkew)
    );
    assert_eq!(
        failure(peer::filetime(NOW), looped.clone()),
        Some(VerifyFailure::ChannelBindingMissing)
    );
    let mut bound = peer::av(peer::AV_CHANNEL_BINDINGS, &bindings.hash());
    bound.extend(looped);
    assert_eq!(
        failure(peer::filetime(NOW), bound),
        Some(VerifyFailure::SingleHostLocalMachine)
    );
}

#[test]
fn a_response_without_an_ntlmv2_blob_has_no_bindings_and_an_anonymous_one_is_not_checked() {
    let mut p = base_persona();
    p.checks.channel_bindings.enforcement = ChannelBindingEnforcement::Required;
    let bindings = ChannelBindings::tls_unique(&[3; 12]);
    let policy = policy();
    for (user, lm, nt) in [(USER, vec![0; 24], vec![1; 24]), ("", vec![0], Vec::new())] {
        let mut server = NtlmServer::new(Arc::new(p.clone()), env())
            .with_channel_bindings(Some(bindings.clone()));
        let neg = negotiate(CLIENT_FLAGS);
        assert!(matches!(
            server.step(&neg, &*policy, "smb"),
            ServerStep::Challenge(_)
        ));
        let auth = Authenticate {
            header: 64,
            lm,
            nt,
            user: peer::utf16(user),
            flags: CLIENT_FLAGS & !peer::KEY_EXCH,
            ..Authenticate::default()
        }
        .build();
        let ServerStep::Authenticated(o) = server.step(&auth, &*policy, "smb") else {
            panic!("not authenticated");
        };
        if user.is_empty() {
            assert_eq!(o.scheme, ResponseScheme::Anonymous);
            assert_eq!(o.verification, Verification::Anonymous);
            assert_eq!(o.checks.channel_binding, None);
            assert_eq!(o.checks.failure, None);
        } else {
            assert_eq!(o.checks.timestamp, None);
            assert_eq!(o.checks.failure, Some(VerifyFailure::ChannelBindingMissing));
        }
    }
}

#[test]
fn every_authenticate_header_length_is_read_and_verified() {
    for header in [52, 60, 64, 72, 88] {
        let r = run(
            base_persona(),
            None,
            &Client {
                header,
                // Without a session key field there is no key exchange to do.
                flags: if header >= 60 {
                    CLIENT_FLAGS
                } else {
                    CLIENT_FLAGS & !peer::KEY_EXCH
                },
                ..Client::default()
            },
        );
        let m = &r.outcome.message;
        assert_eq!(m.header_len, header);
        assert_eq!(m.user.text, USER);
        assert_eq!(m.domain.text, DOMAIN);
        assert_eq!(m.workstation.text, "KALI");
        assert_eq!(m.flags.is_some(), header >= 64, "{header}");
        assert_eq!(m.version.is_some(), header >= 72, "{header}");
        assert_eq!(m.mic.is_some(), header >= 88, "{header}");
        assert!(r.accepted(), "{header}: {:?}", r.outcome.verification);
    }
}

#[test]
fn a_mic_announced_without_a_mic_field_is_refused() {
    let r = run(
        base_persona(),
        None,
        &Client {
            header: 72,
            mic: true,
            ..Client::default()
        },
    );
    assert_eq!(
        r.outcome.verification,
        Verification::Failed {
            reason: VerifyFailure::MicMissing
        }
    );
    assert!(r.anomalies().contains(&AnomalyKind::MicFieldMissing));
}

fn connectionless_persona() -> NtlmPersona {
    let mut p = base_persona();
    p.connectionless = Some(ConnectionlessPolicy {
        flags: NegotiateFlags(
            peer::DATAGRAM
                | peer::UNICODE
                | peer::REQUEST_TARGET
                | peer::SIGN
                | peer::NTLM
                | peer::ALWAYS_SIGN
                | peer::ESS
                | peer::TARGET_INFO
                | peer::VERSION
                | peer::KEY_128
                | peer::KEY_EXCH,
        ),
    });
    p
}

#[test]
fn connectionless_exchanges_start_with_the_challenge_and_mic_it_with_the_answer() {
    let factory = NtlmFactory::new(Arc::new(connectionless_persona()), policy(), env()).unwrap();
    let mut ex = factory.start_connectionless("http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&[]) else {
        panic!("no server-initiated challenge");
    };
    let flags = peer::read_challenge(&chal).flags;
    assert_ne!(flags & peer::DATAGRAM, 0);
    let client = Client {
        mic: true,
        flags,
        ..Client::default()
    };
    // The MIC covers CHALLENGE ‖ AUTHENTICATE: there was no NEGOTIATE.
    let TokenStep::Complete { session_key, .. } = ex.step(&client.answer(&[], &chal)) else {
        panic!("not complete");
    };
    assert_eq!(session_key.as_deref(), Some(&EXPORTED[..]));

    // A MIC over a NEGOTIATE that was never sent does not verify.
    let mut ex = factory.start_connectionless("http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&[]) else {
        panic!("no challenge");
    };
    let TokenStep::Complete { session_key, .. } = ex.step(&client.answer(&negotiate(flags), &chal))
    else {
        panic!("not complete");
    };
    assert_eq!(session_key, None);
}

#[test]
fn a_negotiate_on_a_connectionless_exchange_is_reported_and_answered_in_order() {
    let policy = policy();
    let mut server = NtlmServer::new_connectionless(Arc::new(connectionless_persona()), env());
    let client = Client {
        mic: true,
        ..Client::default()
    };
    let neg = negotiate(client.flags);
    let ServerStep::Challenge(chal) = server.step(&neg, &*policy, "sip") else {
        panic!("no challenge");
    };
    // The ordinary challenge for these client flags, and a MIC over all three messages.
    assert_eq!(peer::read_challenge(&chal).flags & peer::DATAGRAM, 0);
    let ServerStep::Authenticated(o) = server.step(&client.answer(&neg, &chal), &*policy, "sip")
    else {
        panic!("not authenticated");
    };
    assert_eq!(
        o.verification,
        Verification::Verified {
            mic: MicStatus::Valid
        }
    );
    assert!(server.take_events().iter().any(|e| matches!(
        e,
        NtlmEvent::Anomaly { anomaly } if anomaly.kind == AnomalyKind::UnexpectedMessage
    )));
}

#[test]
fn connectionless_is_off_unless_the_persona_declares_it() {
    let policy = policy();
    let mut server = NtlmServer::new_connectionless(Arc::new(base_persona()), env());
    assert!(matches!(
        server.step(&[], &*policy, "http"),
        ServerStep::Failed(_)
    ));
    assert!(server.is_done());
    // And an ordinary exchange does not accept an empty token as a request for one.
    let mut server = NtlmServer::new(Arc::new(connectionless_persona()), env());
    assert!(matches!(
        server.step(&[], &*policy, "http"),
        ServerStep::Failed(_)
    ));
}

#[test]
fn legacy_challenge_headers_stop_before_the_fields_they_lack() {
    let challenge = [1, 2, 3, 4, 5, 6, 7, 8];
    let now = std::time::UNIX_EPOCH;
    for (header, len) in [
        (ChallengeHeader::Context, 40),
        (ChallengeHeader::Minimal, 32),
    ] {
        let mut p = base_persona();
        p.layout.header = header;
        assert!(p.validate().is_err(), "a VERSION field needs a full header");
        p.layout.version_field = VersionField::Omit;
        p.validate().unwrap();
        let built = build_challenge(&p, NegotiateFlags(CLIENT_FLAGS), challenge, now).unwrap();
        let c = &built.bytes;
        let name = peer::utf16("CORP");
        assert_eq!(c.len(), len + name.len());
        assert_eq!(&c[..12], b"NTLMSSP\0\x02\0\0\0");
        // TargetNameFields: length, maximum length, offset right after the header.
        assert_eq!(&c[12..16], [8, 0, 8, 0]);
        assert_eq!(c[16..20], u32::try_from(len).unwrap().to_le_bytes());
        assert_eq!(c[24..32], challenge);
        assert!(!built.flags.contains(NegotiateFlags::NEGOTIATE_TARGET_INFO));
        if len == 40 {
            assert_eq!(c[32..40], [0; 8]);
        }
        assert_eq!(&c[len..], name);

        let parsed = parse_challenge(c, &Limits::default()).unwrap();
        assert_eq!(parsed.header_len, len);
        assert_eq!(parsed.target_name.text, "CORP");
        assert_eq!(parsed.server_challenge, challenge);
        assert_eq!(parsed.reserved, [0; 8], "{header:?}");
        assert!(parsed.target_info.pairs.is_empty());
        assert!(parsed.anomalies.is_empty(), "{:?}", parsed.anomalies);

        // A client without target information still authenticates.
        let r = run(p, None, &Client::default());
        assert!(r.accepted(), "{:?}", r.outcome.verification);
    }
}

#[test]
fn max_len_follows_the_persona_rule_for_each_field() {
    let cases = [
        (MaxLenRule::EqualLen, 0u16, (8u16, 8u16)),
        (MaxLenRule::Add { extra: 2 }, 6, (8, 10)),
        (MaxLenRule::Fixed { value: 512 }, 9, (8, 512)),
        (MaxLenRule::Add { extra: u16::MAX }, 0, (8, u16::MAX)),
    ];
    for (rule, empty, (len, max_len)) in cases {
        let mut p = base_persona();
        p.layout.max_len = MaxLenPolicy {
            target_name: FieldMaxLen {
                filled: rule,
                empty,
            },
            target_info: FieldMaxLen {
                filled: rule,
                empty,
            },
        };
        p.layout.empty_field_offset = EmptyOffset::Zero;
        let build = |p: &NtlmPersona| {
            build_challenge(
                p,
                NegotiateFlags(CLIENT_FLAGS),
                [0; 8],
                std::time::UNIX_EPOCH,
            )
            .unwrap()
            .bytes
        };
        let pair = |b: &[u8], at: usize| {
            (
                u16::from_le_bytes([b[at], b[at + 1]]),
                u16::from_le_bytes([b[at + 2], b[at + 3]]),
            )
        };
        let full = build(&p);
        assert_eq!(pair(&full, 12), (len, max_len), "{rule:?}");
        let (info_len, info_max) = pair(&full, 40);
        let expected = match rule {
            MaxLenRule::EqualLen => info_len,
            MaxLenRule::Add { extra } => info_len.saturating_add(extra),
            MaxLenRule::Fixed { value } => value,
        };
        assert_eq!(info_max, expected, "{rule:?}");
        // An empty target name takes the persona's maximum for an empty field.
        p.target_name.source = rsh_proto_ntlm::TargetNameSource::None;
        assert_eq!(pair(&build(&p), 12), (0, empty), "{rule:?}");
    }
}

/// Bytes 0x80–0xFF of a table persona: here U+0400 onwards, so the table is recognisable.
fn cyrillic_table() -> OemCodePage {
    OemCodePage::Table {
        name: "test".into(),
        high: (0x400..0x480).filter_map(char::from_u32).collect(),
        replacement: b'_',
    }
}

#[test]
fn oem_clients_are_read_and_answered_with_the_persona_code_page() {
    // U+0430 U+0431 are bytes 0xB0 0xB1 in the table above.
    let user = "\u{430}\u{431}";
    let user_oem = vec![0xb0, 0xb1];
    let flags = CLIENT_FLAGS & !peer::UNICODE | peer::OEM;
    for (page, readable) in [(cyrillic_table(), true), (OemCodePage::AsciiLatin1, false)] {
        let mut p = base_persona();
        p.oem_code_page = page;
        p.target_name.source = rsh_proto_ntlm::TargetNameSource::Literal {
            value: "A\u{410}\u{4e2d}".into(),
        };
        p.validate().unwrap();
        let policy = Arc::new(HoneyPolicy::new(&[(user, PASSWORD)], true));
        let mut server = NtlmServer::new(Arc::new(p), env());
        let neg = negotiate(flags);
        let ServerStep::Challenge(chal) = server.step(&neg, &*policy, "smb") else {
            panic!("no challenge");
        };
        let c = parse_challenge(&chal, &Limits::default()).unwrap();
        assert!(!c.flags.contains(NegotiateFlags::NEGOTIATE_UNICODE));
        // Characters the page cannot encode become its replacement byte.
        let name: &[u8] = if readable { b"A\x90_" } else { b"A??" };
        assert_eq!(c.target_name.raw, name);

        let server_challenge = peer::read_challenge(&chal).server_challenge;
        let key = peer::ntowfv2(PASSWORD, user, DOMAIN);
        let v2 = peer::v2_response(&key, &server_challenge, 0, &CLIENT_CHALLENGE, &[]);
        let auth = Authenticate {
            header: 64,
            lm: v2.lm_response,
            nt: v2.nt_response,
            domain: DOMAIN.into(),
            user: user_oem.clone(),
            workstation: b"KALI".to_vec(),
            session_key: Vec::new(),
            flags: flags & !peer::KEY_EXCH,
        }
        .build();
        let ServerStep::Authenticated(o) = server.step(&auth, &*policy, "smb") else {
            panic!("not authenticated");
        };
        // Raw bytes are kept whatever the code page makes of them.
        assert_eq!(o.message.user.raw, user_oem);
        assert_eq!(o.message.user.text == user, readable);
        assert_eq!(
            matches!(o.verification, Verification::Verified { .. }),
            readable
        );
        assert_eq!(
            o.credential.username.as_deref(),
            Some(o.message.user.text.as_str())
        );
    }
}

#[test]
fn a_code_page_table_must_hold_128_characters() {
    let mut p = base_persona();
    p.oem_code_page = OemCodePage::Table {
        name: "test".into(),
        high: "abc".into(),
        replacement: b'?',
    };
    assert!(p.validate().is_err());
    p.oem_code_page = OemCodePage::Table {
        name: "test".into(),
        high: "a".repeat(128),
        replacement: 0x80,
    };
    assert!(p.validate().is_err());
}

#[test]
fn parse_authenticate_without_an_exchange_uses_the_negotiated_flags() {
    let auth = Authenticate {
        header: 52,
        user: peer::utf16("root"),
        ..Authenticate::default()
    }
    .build();
    let limits = Limits::default();
    let unicode = parse_authenticate(&auth, NegotiateFlags(peer::UNICODE), &limits).unwrap();
    assert_eq!(unicode.user.text, "root");
    let oem = parse_authenticate(&auth, NegotiateFlags(peer::OEM), &limits).unwrap();
    assert_eq!(oem.user.text.len(), 8);
}
