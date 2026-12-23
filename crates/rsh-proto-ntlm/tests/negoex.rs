//! NegoEx: decoded and reported wherever a client puts it, and never accepted.

mod common;

use std::sync::{Arc, Mutex};

use common::negoex::{self, CONVERSATION, OTHER_SCHEME, SCHEME};
use common::{FixedEnv, HoneyPolicy, persona};
use proptest::prelude::*;
use rsh_base::{ConnInfo, Mechanism, TokenExchange, TokenExchangeFactory, TokenStep};
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rsh_proto_ntlm::spnego::{encode_neg_token_init, encode_neg_token_resp, oids, parse_token};
use rsh_proto_ntlm::{
    AnomalyKind, Limits, NegState, NegTokenResp, NegoExBody, NegoExExtension, NegoExKind,
    NegoExToken, NegotiateFlags, NegotiationToken, NtlmEvent, NtlmFactory, NtlmObserver, Oid,
    parse_negoex,
};

#[test]
fn every_message_type_is_decoded() {
    let mut token = negoex::opening();
    token.extend(negoex::verify(2));
    token.extend(negoex::alert(3));
    let n = parse_negoex(&token, &Limits::default()).unwrap();
    assert!(n.complete);
    assert_eq!(
        n.messages.iter().map(|m| m.kind).collect::<Vec<_>>(),
        [
            NegoExKind::InitiatorNego,
            NegoExKind::InitiatorMetaData,
            NegoExKind::Verify,
            NegoExKind::Alert
        ]
    );
    for (i, m) in n.messages.iter().enumerate() {
        assert_eq!(m.sequence, u32::try_from(i).unwrap());
        assert_eq!(m.conversation_id, CONVERSATION);
    }
    assert_eq!(n.auth_schemes().collect::<Vec<_>>(), [SCHEME, OTHER_SCHEME]);
    let NegoExBody::Nego { ref extensions, .. } = n.messages[0].body else {
        panic!("{:?}", n.messages[0].body);
    };
    assert_eq!(
        extensions,
        &[NegoExExtension {
            extension_type: 7,
            len: 3
        }]
    );
    assert_eq!(
        n.messages[1].body,
        NegoExBody::Exchange {
            auth_scheme: SCHEME.into(),
            len: 5
        }
    );
    assert_eq!(
        n.messages[2].body,
        NegoExBody::Verify {
            auth_scheme: SCHEME.into(),
            checksum_scheme: 1,
            checksum_type: 16,
            len: 12
        }
    );
    assert_eq!(
        n.messages[3].body,
        NegoExBody::Alert {
            auth_scheme: SCHEME.into(),
            error_code: 0xc000_006d,
            alerts: vec![1]
        }
    );
}

#[test]
fn decoding_stops_at_what_does_not_hold_together() {
    let limits = Limits::default();
    assert_eq!(parse_negoex(b"NTLMSSP\0", &limits), None);
    // Trailing bytes, a truncated second message, a message shorter than its header.
    let mut trailing = negoex::nego(0);
    trailing.push(0);
    let mut cut = negoex::opening();
    cut.pop();
    let mut short = negoex::nego(0);
    short.extend(negoex::meta_data(1));
    let at = negoex::nego(0).len() + 20;
    short[at..at + 4].copy_from_slice(&39u32.to_le_bytes());
    for token in [trailing, cut, short] {
        let n = parse_negoex(&token, &limits).unwrap();
        assert_eq!((n.messages.len(), n.complete), (1, false));
    }
    // A vector reaching outside its message: the header is still reported.
    let mut wild = negoex::nego(0);
    wild[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
    let n = parse_negoex(&wild, &limits).unwrap();
    assert_eq!(n.messages[0].body, NegoExBody::Unparsed);
    assert!(n.complete);
    // An unknown message type.
    let mut unknown = negoex::nego(0);
    unknown[8] = 99;
    let n = parse_negoex(&unknown, &limits).unwrap();
    assert_eq!(n.messages[0].kind, NegoExKind::Other);
    assert_eq!(n.messages[0].message_type, 99);
    // The limit bounds messages and list entries.
    let one = Limits {
        max_negoex_items: 1,
        ..Limits::default()
    };
    let n = parse_negoex(&negoex::opening(), &one).unwrap();
    assert_eq!((n.messages.len(), n.complete), (1, false));
    // A longer list keeps what fits and says that it was cut.
    assert!(n.messages[0].truncated);
    assert_eq!(n.auth_schemes().collect::<Vec<_>>(), [SCHEME]);
    let whole = parse_negoex(&negoex::opening(), &limits).unwrap();
    assert!(whole.messages.iter().all(|m| !m.truncated));
    // A count the message cannot hold, on top of the limit: nothing of the list is invented.
    let mut many = negoex::nego(0);
    many[84..86].copy_from_slice(&u16::MAX.to_le_bytes());
    let n = parse_negoex(&many, &limits).unwrap();
    assert_eq!(n.messages[0].body, NegoExBody::Unparsed);
    assert!(!n.messages[0].truncated);
}

#[derive(Default)]
struct Recorder(Mutex<Vec<NtlmEvent>>);

impl NtlmObserver for Recorder {
    fn on_event(&self, _: &ConnInfo, _: &str, event: &NtlmEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Recorder {
    fn negoex(&self) -> (NegoExToken, Vec<u8>) {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find_map(|e| match e {
                NtlmEvent::NegoEx { token, raw } => Some((token.clone(), raw.clone())),
                _ => None,
            })
            .expect("a NegoEx event")
    }

    fn has(&self, kind: AnomalyKind) -> bool {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, NtlmEvent::Anomaly { anomaly } if anomaly.kind == kind))
    }
}

fn factory() -> (NtlmFactory, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let factory = NtlmFactory::new(
        Arc::new(persona("illustrative-domain-member.yaml")),
        Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true)),
        Arc::new(FixedEnv::new(&[3, 1, 4, 1, 5], 1_767_225_600)),
    )
    .unwrap()
    .with_observer(recorder.clone());
    (factory, recorder)
}

fn oid(dotted: &str) -> Oid {
    Oid::from_dotted(dotted).unwrap()
}

fn declined(ex: &mut dyn TokenExchange, token: &[u8]) -> Option<Vec<u8>> {
    match ex.step(token) {
        TokenStep::Failed { output, .. } => output,
        other => panic!("NegoEx must not be accepted: {other:?}"),
    }
}

#[test]
fn a_negoex_only_client_is_declined_and_reported() {
    let init = encode_neg_token_init(&[oid(oids::NEGOEX)], Some(&negoex::opening()), None);
    for (mechanism, token) in [
        (Mechanism::Spnego, init),
        (Mechanism::Spnego, negoex::opening()),
        (Mechanism::Other("negoex".into()), negoex::opening()),
    ] {
        let (f, events) = factory();
        let mut ex = f.start(mechanism, "http", &ConnInfo::for_test());
        declined(&mut *ex, &token);
        let (n, raw) = events.negoex();
        assert_eq!(n.auth_schemes().next(), Some(SCHEME));
        assert_eq!(raw, negoex::opening());
    }
}

#[test]
fn a_client_preferring_negoex_is_steered_to_ntlm() {
    let (f, events) = factory();
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let init = encode_neg_token_init(
        &[oid(oids::NEGOEX), oid(oids::NTLMSSP)],
        Some(&negoex::opening()),
        None,
    );
    let TokenStep::Continue(answer) = ex.step(&init) else {
        panic!("expected the NTLMSSP selection");
    };
    let NegotiationToken::Resp(resp) = parse_token(&answer, 8, &mut Vec::new()).unwrap() else {
        panic!("not a NegTokenResp");
    };
    assert_eq!(resp.neg_state, Some(NegState::AcceptIncomplete.value()));
    assert_eq!(resp.supported_mech, Some(oid(oids::NTLMSSP)));
    events.negoex();
    assert!(events.has(AnomalyKind::NegoExOffered));
    assert!(events.has(AnomalyKind::OptimisticTokenIgnored));

    // It goes on with NTLM and is accepted as any client.
    let mut client = NtlmClient::new(
        "alice",
        "CORP",
        "S3cret!",
        ClientMode::NtlmV2,
        NegotiateFlags(0xe208_8297),
    );
    let wrap = |token: Vec<u8>| {
        encode_neg_token_resp(&NegTokenResp {
            response_token: Some(token),
            ..NegTokenResp::default()
        })
    };
    let TokenStep::Continue(answer) = ex.step(&wrap(client.negotiate())) else {
        panic!("expected a challenge");
    };
    let NegotiationToken::Resp(resp) = parse_token(&answer, 8, &mut Vec::new()).unwrap() else {
        panic!("not a NegTokenResp");
    };
    let auth = client.authenticate(&resp.response_token.unwrap()).unwrap();
    assert!(matches!(
        ex.step(&wrap(auth)),
        TokenStep::Complete {
            session_key: Some(_),
            ..
        }
    ));
}

#[test]
fn negoex_in_a_later_leg_is_declined() {
    let (f, events) = factory();
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let init = encode_neg_token_init(&[oid(oids::NEGOEX), oid(oids::NTLMSSP)], None, None);
    assert!(matches!(ex.step(&init), TokenStep::Continue(_)));
    let resp = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(negoex::opening()),
        ..NegTokenResp::default()
    });
    declined(&mut *ex, &resp);
    events.negoex();
}

fn mutations() -> impl Strategy<Value = Vec<(usize, u8)>> {
    proptest::collection::vec((any::<usize>(), any::<u8>()), 0..12)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_and_damaged_tokens_stay_bounded(
        tail in proptest::collection::vec(any::<u8>(), 0..300),
        changes in mutations(),
        cut in any::<usize>(),
    ) {
        let limits = Limits::default();
        let mut arbitrary = b"NEGOEXTS".to_vec();
        arbitrary.extend_from_slice(&tail);
        let mut damaged = negoex::opening();
        damaged.extend(negoex::alert(2));
        for (at, byte) in changes {
            let n = damaged.len();
            damaged[at % n] = byte;
        }
        damaged.truncate(cut % (damaged.len() + 1));
        for token in [arbitrary, tail.clone(), damaged] {
            if let Some(n) = parse_negoex(&token, &limits) {
                prop_assert!(n.messages.len() <= limits.max_negoex_items);
                prop_assert!(n.auth_schemes().count() <= 16 * 16);
                let total: usize = n.messages.iter().map(|m| m.message_len as usize).sum();
                prop_assert!(total <= token.len());
            }
            let (f, _) = factory();
            let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
            let init = encode_neg_token_init(&[oid(oids::NEGOEX)], Some(&token), None);
            let _ = ex.step(&init);
        }
    }
}
