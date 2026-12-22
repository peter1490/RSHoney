//! RDSTLS and the activation sequence, byte by byte: known answers from the annotated examples
//! of [MS-RDPBCGR] section 4.1, and engine runs over an in-memory stream.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_rdp::codec::activation::{
    self, ClientDataDetail, ClientSharePdu, DemandActive, parse_client_share_pdu,
};
use rsh_proto_rdp::codec::rdp::{ShareDataHeader, UncompressedLength, encode_share_data};
use rsh_proto_rdp::persona::{ActivationPersona, ViolationKind};
use rsh_proto_rdp::reconnect::security_verifier;
use rsh_proto_rdp::{
    DisconnectReason, MemoryReconnectStore, RdpEvent, RdpExtensionEvent, RdpHandler,
    ReconnectOutcome, ReconnectStore, Stage,
};

const TLS: &str = "illustrative-windows-server-tls";

const SPEC_DEMAND_ACTIVE: &str = "\
    67011100ea03ea03010004005101524450000d00000009000800ea03dce201001800010003000002000000001d\
    0400000000000001011400080002000000160028000000000070f613f30100000001000000180000009cf613f3\
    61a6828000000000005091bf0e00040002001c0018000100010001000005000400000100010000000100000003\
    0058000000000000000000000000000000000040420f0001001400000001000000220001010101010000010101\
    01010000000101010101010101000101010100000000a106000040420f0040420f0001000000000000000a0008\
    0006000000120008000100000008000a000100190019000d00580035000000a106000040420f000cf613f3935a\
    37f3009030e1341c38f340f613f3040000004c54dce20850dce2010000000850dce20000000038f613f32e0538\
    f30850dce22cf613f30000000008000a0001001900170008000000000018000b000000000000000000000000";
const SPEC_CONFIRM_ACTIVE: &str = "\
    ec011300ef03ea030100ea030600d6014d53545343001200000001001800010003000002000000001d04000000\
    000000000002001c00180001000100010000050004000001000100000001000000030058000000000000000000\
    000000000000000000000000010014000000010000002a00010101010100000101010001000000010101010101\
    0101000101010000000000a1060000000000000084030000000000e40400001300280003000003780000007800\
    0000fb09008000000000000000000000000000000000000000000a0008000600000007000c0000000000000000\
    0005000c00000000000200020008000a0001001400150009000800000000000d00580015002000090400000400\
    0000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000c000800010000000e00080001000000\
    10003400fe000400fe000400fe000800fe000800fe001000fe002000fe004000fe008000fe0000014000000800\
    010001030000000f0008000100000011000c0001000000001e6400140008000100000015000c0002000000000a\
    000116002800000000000000000000000000000000000000000000000000000000000000000000000000";
const SPEC_CLIENT_SYNCHRONIZE: &str = "\
    16001700ef03ea030100000108001f0000000100ea03";
const SPEC_CLIENT_COOPERATE: &str = "\
    1a001700ef03ea03010000010c00140000000400000000000000";
const SPEC_CLIENT_REQUEST_CONTROL: &str = "\
    1a001700ef03ea03010000010c00140000000100000000000000";
const SPEC_CLIENT_FONT_LIST: &str = "\
    1a001700ef03ea03010000013bda270000000000000003003200";
const SPEC_SERVER_SYNCHRONIZE: &str = "\
    16001700ea03ea030100140016001f00000001006344";
const SPEC_SERVER_COOPERATE: &str = "\
    1a001700ea03ea030100b5021a00140000000400000000000000";
const SPEC_SERVER_GRANTED: &str = "\
    1a001700ea03ea03010012021a00140000000200ef03ea030000";
const SPEC_SERVER_FONT_MAP: &str = "\
    1a001700ea03ea03010045021a00280000000000000003000400";

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

/// The activation of the standard-security fixture: the capability sets of 4.1.13.
fn spec_activation() -> ActivationPersona {
    persona("illustrative-windows-server-standard")
        .activation
        .unwrap()
}

#[test]
fn demand_active_of_4_1_13_is_encoded_byte_for_byte() {
    let a = spec_activation();
    let pdu = activation::encode_demand_active(&DemandActive {
        pdu_source: a.pdu_source,
        share_id: a.share_id,
        source_descriptor: &a.source_descriptor,
        pad2_octets: a.pad2_octets,
        capability_sets: a
            .capability_sets
            .iter()
            .map(|c| (c.capability_type, c.data.as_slice()))
            .collect(),
        session_id: a.session_id,
    })
    .unwrap();
    assert_eq!(hex::encode(pdu), SPEC_DEMAND_ACTIVE);
}

#[test]
fn confirm_active_of_4_1_14_is_decoded() {
    let pdu = parse_client_share_pdu(&bytes(SPEC_CONFIRM_ACTIVE)).unwrap();
    let ClientSharePdu::ConfirmActive(c) = pdu else {
        panic!("not a Confirm Active: {pdu:?}");
    };
    assert_eq!(c.pdu_source, 0x03ef);
    assert_eq!(c.share_id, 0x0001_03ea);
    assert_eq!(c.originator_id, 0x03ea);
    assert_eq!(c.source_descriptor.trim_end_matches('\0'), "MSTSC");
    assert_eq!(c.number_capabilities, 18);
    assert_eq!(c.capability_sets.len(), 18);
    assert!(c.oddities.is_empty(), "{:?}", c.oddities);
    let general = c.general.unwrap();
    assert_eq!(
        (
            general.os_major_type,
            general.os_minor_type,
            general.protocol_version,
            general.extra_flags
        ),
        (1, 3, 0x0200, Some(0x041d))
    );
    let types: Vec<u16> = c
        .capability_sets
        .iter()
        .map(|s| s.capability_type)
        .collect();
    assert_eq!(
        types,
        [
            1, 2, 3, 19, 10, 7, 5, 8, 9, 13, 12, 14, 16, 15, 17, 20, 21, 22
        ]
    );
}

#[test]
fn client_finalisation_pdus_of_4_1_15_to_18_are_decoded() {
    let detail = |h: &str| match parse_client_share_pdu(&bytes(h)).unwrap() {
        ClientSharePdu::Data(d) => {
            assert_eq!(d.share_id, 0x0001_03ea);
            d.detail
        }
        other => panic!("not a data PDU: {other:?}"),
    };
    assert_eq!(
        detail(SPEC_CLIENT_SYNCHRONIZE),
        ClientDataDetail::Synchronize {
            message_type: 1,
            target_user: 0x03ea
        }
    );
    assert_eq!(
        detail(SPEC_CLIENT_COOPERATE),
        ClientDataDetail::Control {
            action: 4,
            grant_id: 0,
            control_id: 0
        }
    );
    assert_eq!(
        detail(SPEC_CLIENT_REQUEST_CONTROL),
        ClientDataDetail::Control {
            action: 1,
            grant_id: 0,
            control_id: 0
        }
    );
    assert_eq!(
        detail(SPEC_CLIENT_FONT_LIST),
        ClientDataDetail::FontList {
            number_fonts: 0,
            total_num_fonts: 0,
            list_flags: 3,
            entry_size: 0x32
        }
    );
}

#[test]
fn server_finalisation_pdus_of_4_1_19_to_22_are_encoded_byte_for_byte() {
    // pad1 and streamId differ from PDU to PDU in the capture.
    let header = |pad1: u8, stream_id: u8| ShareDataHeader {
        share_id: 0x0001_03ea,
        pdu_source: 1002,
        pad1,
        stream_id,
        uncompressed_length: UncompressedLength::TotalLength,
    };
    let cases = [
        (
            header(0x14, 0),
            activation::PDUTYPE2_SYNCHRONIZE,
            activation::synchronize_payload(1, 0x4463),
            SPEC_SERVER_SYNCHRONIZE,
        ),
        (
            header(0xb5, 2),
            activation::PDUTYPE2_CONTROL,
            activation::control_payload(4, 0, 0),
            SPEC_SERVER_COOPERATE,
        ),
        (
            header(0x12, 2),
            activation::PDUTYPE2_CONTROL,
            activation::control_payload(2, 0x03ef, 0x03ea),
            SPEC_SERVER_GRANTED,
        ),
        (
            header(0x45, 2),
            activation::PDUTYPE2_FONTMAP,
            activation::font_map_payload(0, 0, 3, 4),
            SPEC_SERVER_FONT_MAP,
        ),
    ];
    for (h, pdu_type2, payload, expected) in cases {
        let pdu = encode_share_data(&h, pdu_type2, &payload).unwrap();
        assert_eq!(hex::encode(pdu), expected);
    }
}

// ---------------------------------------------------------------------------------------------
// Engine runs.

/// TLS without NLA up to and including the licence PDU. The user channel is 1007.
async fn through_licence(c: &mut Client, user: &str, password: &str) {
    c.send(&connection_request(None, Some(0x01))).await;
    c.read_tpkt().await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    c.send(&erect_domain()).await;
    c.send(&attach_user()).await;
    c.read_tpkt().await;
    for ch in [1007u16, 1003, 1004, 1005, 1006] {
        c.send(&channel_join(1007, ch)).await;
        c.read_tpkt().await;
    }
    c.send(&send_data_request(
        1007,
        1003,
        &client_info_pdu("CORP", user, password),
    ))
    .await;
    let (_, _, licence) = read_sdi(c).await;
    assert_eq!(licence[0], 0x80, "SEC_LICENSE_PKT");
}

async fn client_pdu(c: &mut Client, channel: u16, pdu: &[u8]) {
    c.send(&send_data_request(1007, channel, pdu)).await;
}

fn with_activation() -> rsh_proto_rdp::RdpPersona {
    let mut p = persona(TLS);
    p.activation = Some(spec_activation());
    p
}

/// `(pduType2, payload)` of a server Share Data PDU.
fn share_data(pdu: &[u8]) -> (u8, Vec<u8>) {
    assert_eq!(&pdu[2..4], [0x17, 0x00], "a data PDU: {pdu:02x?}");
    (pdu[14], pdu[18..].to_vec())
}

#[tokio::test(start_paused = true)]
async fn the_activation_follows_the_persona() {
    let rec = Recorder::new();
    let (mut c, server) = start(with_activation(), rec.clone());
    through_licence(&mut c, HONEY_USER, HONEY_PASSWORD).await;

    let (initiator, channel, demand) = read_sdi(&mut c).await;
    assert_eq!((initiator, channel), (1002, 1003));
    assert_eq!(hex::encode(&demand), SPEC_DEMAND_ACTIVE);
    client_pdu(&mut c, 1003, &bytes(SPEC_CONFIRM_ACTIVE)).await;
    // Synchronize (to the user channel) and Control Cooperate.
    let (kind, payload) = share_data(&read_sdi(&mut c).await.2);
    assert_eq!(kind, activation::PDUTYPE2_SYNCHRONIZE);
    assert_eq!(payload, [1, 0, 0xef, 0x03]);
    let (kind, payload) = share_data(&read_sdi(&mut c).await.2);
    assert_eq!(kind, activation::PDUTYPE2_CONTROL);
    assert_eq!(payload, [4, 0, 0, 0, 0, 0, 0, 0]);

    client_pdu(&mut c, 1003, &bytes(SPEC_CLIENT_SYNCHRONIZE)).await;
    client_pdu(&mut c, 1003, &bytes(SPEC_CLIENT_COOPERATE)).await;
    // Traffic on a virtual channel is not part of the activation.
    client_pdu(&mut c, 1004, b"channel data").await;
    client_pdu(&mut c, 1003, &bytes(SPEC_CLIENT_REQUEST_CONTROL)).await;
    let (kind, payload) = share_data(&read_sdi(&mut c).await.2);
    assert_eq!(kind, activation::PDUTYPE2_CONTROL);
    // Granted control: grantId the user channel, controlId the server's.
    assert_eq!(payload, [2, 0, 0xef, 0x03, 0xea, 0x03, 0, 0]);
    client_pdu(&mut c, 1003, &bytes(SPEC_CLIENT_FONT_LIST)).await;
    let (kind, payload) = share_data(&read_sdi(&mut c).await.2);
    assert_eq!(kind, activation::PDUTYPE2_FONTMAP);
    assert_eq!(payload, [0, 0, 0, 0, 3, 0, 4, 0]);
    // The persona's ending.
    assert_eq!(share_data(&read_sdi(&mut c).await.2).0, 0x2f);
    c.read_tpkt().await;
    drop(c);

    let s = server.await.unwrap().unwrap();
    assert!(s.activated);
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
    assert_eq!(s.anomalies, 0, "{:?}", rec.events());
    let ext = rec.extensions();
    assert!(ext.iter().any(|e| matches!(
        e,
        RdpExtensionEvent::DemandActiveSent {
            capability_sets: 13,
            ..
        }
    )));
    assert!(ext.iter().any(
        |e| matches!(e, RdpExtensionEvent::ConfirmActive { confirm } if confirm.capability_sets.len() == 18)
    ));
    assert!(
        ext.iter()
            .any(|e| matches!(e, RdpExtensionEvent::ActivationComplete { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn the_activation_is_skipped_for_a_refused_credential() {
    let mut p = with_activation();
    p.activation.as_mut().unwrap().only_when_accepted = true;
    let rec = Recorder::new();
    let (mut c, server) = start(p, rec.clone());
    through_licence(&mut c, "mallory", "guess").await;
    // Straight to the ending: Set Error Info, not Demand Active.
    assert_eq!(share_data(&read_sdi(&mut c).await.2).0, 0x2f);
    c.read_tpkt().await;
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert!(!s.activated);
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_request_ends_the_activation() {
    let rec = Recorder::new();
    let (mut c, server) = start(with_activation(), rec.clone());
    through_licence(&mut c, HONEY_USER, HONEY_PASSWORD).await;
    read_sdi(&mut c).await;
    let header = ShareDataHeader {
        share_id: 0x0001_03ea,
        pdu_source: 1007,
        pad1: 0,
        stream_id: 1,
        uncompressed_length: UncompressedLength::Payload,
    };
    let shutdown = encode_share_data(&header, activation::PDUTYPE2_SHUTDOWN_REQUEST, &[]).unwrap();
    client_pdu(&mut c, 1003, &shutdown).await;
    assert_eq!(share_data(&read_sdi(&mut c).await.2).0, 0x2f);
    c.read_tpkt().await;
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert!(!s.activated);
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
}

#[tokio::test(start_paused = true)]
async fn the_activation_is_bounded() {
    let mut p = with_activation();
    p.activation.as_mut().unwrap().max_client_pdus = 3;
    let rec = Recorder::new();
    let (mut c, server) = start(p, rec.clone());
    through_licence(&mut c, HONEY_USER, HONEY_PASSWORD).await;
    read_sdi(&mut c).await;
    for _ in 0..4 {
        client_pdu(&mut c, 1004, b"noise").await;
    }
    let s = server.await.unwrap().unwrap();
    assert_eq!(
        s.disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::LimitExceeded
        }
    );
    assert_eq!(s.stage, Stage::Activation);
}

#[tokio::test(start_paused = true)]
async fn activation_violations() {
    for (channel, pdu, expected) in [
        (
            1009,
            bytes(SPEC_CLIENT_SYNCHRONIZE),
            ViolationKind::UnexpectedMcsPdu,
        ),
        (
            1003,
            vec![0x01, 0x02, 0x03],
            ViolationKind::BadActivationPdu,
        ),
    ] {
        let rec = Recorder::new();
        let (mut c, server) = start(with_activation(), rec.clone());
        through_licence(&mut c, HONEY_USER, HONEY_PASSWORD).await;
        read_sdi(&mut c).await;
        client_pdu(&mut c, channel, &pdu).await;
        let s = server.await.unwrap().unwrap();
        assert_eq!(
            s.disconnect,
            DisconnectReason::ProtocolViolation {
                violation: expected
            }
        );
    }
}

// ---------------------------------------------------------------------------------------------
// RDSTLS.

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn field(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    out.extend_from_slice(data);
}

/// An Authentication Request with password credentials (2.2.17.2).
fn password_request(user: &str) -> Vec<u8> {
    let mut r = vec![0x01, 0x00, 0x02, 0x00, 0x01, 0x00];
    for f in [
        utf16z("Z3VpZA=="),
        utf16z(user),
        utf16z("CORP"),
        vec![0xAA; 16],
    ] {
        field(&mut r, &f);
    }
    r
}

/// Negotiates RDSTLS and reads the Capabilities PDU.
async fn rdstls_capabilities(c: &mut Client) {
    c.send(&connection_request(None, Some(0x05))).await;
    let cc = c.read_tpkt().await;
    assert_eq!(&cc[15..19], 4u32.to_le_bytes(), "PROTOCOL_RDSTLS selected");
    assert_eq!(
        c.read_exact(8).await,
        [0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00]
    );
}

#[tokio::test(start_paused = true)]
async fn rdstls_password_request() {
    let rec = Recorder::new();
    let (mut c, server) = start(rdstls_persona(), rec.clone());
    rdstls_capabilities(&mut c).await;
    c.send(&password_request(HONEY_USER)).await;
    // The shared AuthPolicy double accepts clear-text passwords only: this one is refused.
    assert_eq!(
        c.read_exact(10).await,
        [0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x2e, 0x05, 0x00, 0x00]
    );
    assert!(c.read_to_end().await.is_empty());
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::AuthenticationFailed);
    let (_, credential, _) = rec.credentials().pop().unwrap();
    assert_eq!(credential.username.as_deref(), Some(HONEY_USER));
    assert_eq!(credential.domain.as_deref(), Some("CORP"));
}

#[tokio::test(start_paused = true)]
async fn rdstls_refusal_can_go_on_to_mcs() {
    let mut p = rdstls_persona();
    p.rdstls.as_mut().unwrap().close_after_rejection = false;
    let rec = Recorder::new();
    let (mut c, server) = start(p, rec.clone());
    rdstls_capabilities(&mut c).await;
    c.send(&password_request("mallory")).await;
    c.read_exact(10).await;
    c.send(&connect_initial(4)).await;
    let response = c.read_tpkt().await;
    assert_eq!(&response[7..9], [0x7f, 0x66], "Connect Response");
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.authenticated_principal, None);
    assert_eq!(s.stage, Stage::McsDomain);
}

/// The auto-reconnect form of the request (2.2.17.3), which no client here can send: this
/// handler keeps no cookies, so it is refused, and the cookie is recorded.
#[tokio::test(start_paused = true)]
async fn rdstls_auto_reconnect_cookie_is_recorded_and_refused() {
    let rec = Recorder::new();
    let (mut c, server) = start(rdstls_persona(), rec.clone());
    rdstls_capabilities(&mut c).await;
    let mut request = vec![0x01, 0x00, 0x02, 0x00, 0x02, 0x00];
    request.extend_from_slice(&7u32.to_le_bytes());
    // ARC_CS_PRIVATE_PACKET: length, version, logon id, security verifier.
    let mut cookie = Vec::new();
    cookie.extend_from_slice(&28u32.to_le_bytes());
    cookie.extend_from_slice(&1u32.to_le_bytes());
    cookie.extend_from_slice(&7u32.to_le_bytes());
    cookie.extend_from_slice(&[0x5A; 16]);
    field(&mut request, &cookie);
    c.send(&request).await;
    assert_eq!(
        c.read_exact(10).await,
        [0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x2e, 0x05, 0x00, 0x00]
    );
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::AuthenticationFailed);
    assert_eq!(s.authenticated_principal, None);
    let seen = rec
        .extensions()
        .into_iter()
        .find_map(|e| match e {
            RdpExtensionEvent::RdstlsAuthRequest { request } => Some(request),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no request event"));
    let cookie = seen
        .auto_reconnect_cookie
        .as_ref()
        .unwrap_or_else(|| panic!("no cookie in {seen:?}"));
    assert_eq!(cookie.logon_id, Some(7));
}

#[tokio::test(start_paused = true)]
async fn rdstls_violations() {
    let oversized = {
        let mut r = vec![0x01, 0x00, 0x02, 0x00, 0x01, 0x00];
        r.extend_from_slice(&5000u16.to_le_bytes());
        r
    };
    for (request, expected) in [
        // A field longer than `max_rdstls_field_len`: refused before its bytes arrive.
        (oversized, ViolationKind::LimitExceeded),
        // Capabilities from a client.
        (
            vec![0x01, 0x00, 0x01, 0x00, 0x01, 0x00],
            ViolationKind::BadRdstlsMessage,
        ),
        // An authentication request of an unknown kind.
        (
            vec![0x01, 0x00, 0x02, 0x00, 0x03, 0x00],
            ViolationKind::BadRdstlsMessage,
        ),
    ] {
        let rec = Recorder::new();
        let (mut c, server) = start(rdstls_persona(), Arc::clone(&rec) as Arc<_>);
        rdstls_capabilities(&mut c).await;
        c.send(&request).await;
        let s = server.await.unwrap().unwrap();
        assert_eq!(
            s.disconnect,
            DisconnectReason::ProtocolViolation {
                violation: expected
            },
            "{request:02x?}"
        );
    }
}

/// The recorder, keeping auto-reconnect cookies too.
struct WithStore(Arc<Recorder>, Arc<MemoryReconnectStore>);

impl RdpHandler for WithStore {
    fn on_event(&self, conn: &ConnInfo, event: RdpEvent) {
        self.0.on_event(conn, event);
    }
    fn on_extension_event(&self, conn: &ConnInfo, event: RdpExtensionEvent) {
        self.0.on_extension_event(conn, event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        self.0.tls_upgrader()
    }
    fn auth_policy(&self) -> Arc<dyn rsh_base::AuthPolicy> {
        self.0.auth_policy()
    }
    fn reconnect_store(&self) -> Option<Arc<dyn ReconnectStore>> {
        Some(self.1.clone())
    }
}

#[tokio::test(start_paused = true)]
async fn rdstls_auto_reconnect_needs_the_issued_cookie() {
    let store = Arc::new(MemoryReconnectStore::new(4));
    let source = ConnInfo::for_test().peer.ip();
    assert_eq!(store.issue(HONEY_USER, source, [3; 16], 7), 7);
    // Under enhanced security the verifier covers 32 zero bytes (5.5).
    let good = security_verifier(&[3; 16], &[0; 32]);
    for (verifier, result, outcome) in [
        (good, 0u32, ReconnectOutcome::Valid),
        ([0x5A; 16], 0x52e, ReconnectOutcome::BadVerifier),
    ] {
        let rec = Recorder::new();
        let handler = Arc::new(WithStore(rec.clone(), store.clone()));
        let (mut c, server) = start(rdstls_persona(), handler);
        rdstls_capabilities(&mut c).await;
        let mut request = vec![0x01, 0x00, 0x02, 0x00, 0x02, 0x00];
        request.extend_from_slice(&7u32.to_le_bytes());
        let mut cookie = Vec::new();
        for v in [28u32, 1, 7] {
            cookie.extend_from_slice(&v.to_le_bytes());
        }
        cookie.extend_from_slice(&verifier);
        field(&mut request, &cookie);
        c.send(&request).await;
        let mut expected = vec![0x01, 0x00, 0x04, 0x00, 0x01, 0x00];
        expected.extend_from_slice(&result.to_le_bytes());
        assert_eq!(c.read_exact(10).await, expected, "{outcome:?}");
        drop(c);
        let s = server.await.unwrap().unwrap();
        let owner = (outcome == ReconnectOutcome::Valid).then(|| HONEY_USER.to_owned());
        assert_eq!(s.authenticated_principal, owner);
        assert!(
            rec.extensions()
                .contains(&RdpExtensionEvent::AutoReconnectChecked {
                    logon_id: Some(7),
                    outcome,
                    principal: owner,
                }),
            "{:?}",
            rec.extensions()
        );
    }
}

/// MS-RDPBCGR 1.3.1.5: a client connecting to the session ends its cookie; one that is turned
/// away does not.
#[tokio::test(start_paused = true)]
async fn a_logon_ends_the_earlier_cookie() {
    let source = ConnInfo::for_test().peer.ip();
    for (password, ended) in [("wrong", false), (HONEY_PASSWORD, true)] {
        let store = Arc::new(MemoryReconnectStore::new(4));
        let id = store.issue(HONEY_USER, source, [3; 16], 7);
        let handler = Arc::new(WithStore(Recorder::new(), store.clone()));
        let (mut c, server) = start(persona(TLS), handler);
        through_licence(&mut c, HONEY_USER, password).await;
        drop(c);
        server.await.unwrap().unwrap();
        assert_eq!(store.lookup(id).is_none(), ended, "{password}");
    }
}
