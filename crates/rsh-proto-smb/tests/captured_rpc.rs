//! Replays `behaviour/rpc.json` and `behaviour/rpc_admin.json`, the `lsarpc`, `samr`,
//! `srvsvc`, `wkssvc`, `spoolss` and `winreg` calls recorded against the lab reference
//! (`behaviour/rpc_probe.py`, see PROVENANCE.md), against the engine serving the captured
//! persona, and compares every answer stub and fault byte for byte.
//!
//! The persona was captured from another installation of the same image, so the values a
//! server draws when it is installed (domain SID, modification count, times a password was
//! set) are taken from this capture first; the modification count, the server's clock in the
//! persona, is fixed to the one of the capture. Context handles are random on both sides.

mod common;

#[path = "../examples/support/captured.rs"]
mod captured;

use std::sync::Arc;

use common::{Client, cmd, le32};
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism, TestEnv,
    TokenExchange, TokenExchangeFactory, TokenStep,
};
use rsh_proto_smb::{SmbPersona, serve_connection};
use serde::Deserialize;

const FIXTURES: [&str; 2] = ["behaviour/rpc.json", "behaviour/rpc_admin.json"];

/// Steps that do not replay byte for byte, with the reason.
const KNOWN_DIFFERENCES: &[(&str, &str, &str)] = &[];

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    case: String,
    pipe: String,
    user: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    label: String,
    opnum: u16,
    req: String,
    /// Where context handles sit in the request: offset and handle number.
    #[serde(default)]
    subs: Vec<(usize, usize)>,
    #[serde(default)]
    resp: Option<String>,
    #[serde(default)]
    fault: Option<u32>,
    /// The number of the handle this answer opened.
    #[serde(default)]
    new: Option<usize>,
}

/// `user:NAME:PASSWORD` logs NAME on; `anon` is an anonymous logon.
struct AnyAuth;

struct AnyExchange {
    legs: u32,
}

impl TokenExchange for AnyExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.legs += 1;
        let t = String::from_utf8_lossy(token).into_owned();
        if t == "hello" && self.legs == 1 {
            return TokenStep::Continue(b"challenge".to_vec());
        }
        let user = t
            .strip_prefix("user:")
            .and_then(|r| r.split(':').next())
            .map(str::to_owned);
        TokenStep::Complete {
            output: Some(b"done".to_vec()),
            decision: match &user {
                Some(u) => AuthDecision::Accept {
                    principal: u.clone(),
                },
                None => AuthDecision::Reject,
            },
            credential: CapturedCredential {
                mechanism: "test".into(),
                username: user,
                domain: Some("NORTHWIND".into()),
                workstation: None,
                secret: CapturedSecret::None,
            },
            session_key: None,
        }
    }
}

impl TokenExchangeFactory for AnyAuth {
    fn start(&self, _m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(AnyExchange { legs: 0 })
    }
}

/// The captured persona with the capture's instance values.
fn persona() -> SmbPersona {
    let mut p = captured::smb_persona().unwrap_or_else(|e| panic!("{e}"));
    let d = p.rpc.directory.as_mut().expect("a directory");
    d.account_domain.sid =
        serde_yaml_ng::from_str("\"S-1-5-21-2133102761-2049879460-2298885778\"").ok();
    d.domain_info.modified_count = 0x6B2C_6AC7;
    d.domain_info.modified_count_is_time = false;
    for (name, set) in [
        ("jsmith", 0x01DD_9332_5D10_9A80_u64),
        ("mlopez", 0x01DD_9332_5DA9_3100),
    ] {
        let a = d.accounts.iter_mut().find(|a| a.name == name).expect(name);
        a.times.password_last_set = set;
        a.times.password_can_change = set;
    }
    p
}

fn cases() -> Vec<Case> {
    FIXTURES
        .iter()
        .flat_map(|name| {
            let path = captured::fixture_dir().join(name);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let fixture: Fixture =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            fixture.cases
        })
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex: {e}"))
}

/// The bind of `pipe`'s interface with the NDR transfer syntax.
fn bind(pipe: &str) -> Vec<u8> {
    if pipe == "srvsvc" {
        return common::srvsvc_bind();
    }
    if pipe == "wkssvc" {
        // 6bffd098-a112-3610-9833-46c3f87e345a v1.0 (MS-WKST), bound with NDR.
        let mut b = Vec::new();
        b.extend_from_slice(&4280u16.to_le_bytes());
        b.extend_from_slice(&4280u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&[1, 0, 0, 0, 0, 0, 1, 0]);
        b.extend_from_slice(
            uuid::uuid!("6bffd098-a112-3610-9833-46c3f87e345a")
                .to_bytes_le()
                .as_slice(),
        );
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&common::NDR);
        b.extend_from_slice(&2u32.to_le_bytes());
        return common::rpc_header(11, 1, &b);
    }
    if pipe == "winreg" {
        // 338cd001-2244-31f1-aaaa-900038001003 v1.0 (MS-RRP).
        let mut b = Vec::new();
        b.extend_from_slice(&4280u16.to_le_bytes());
        b.extend_from_slice(&4280u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&[1, 0, 0, 0, 0, 0, 1, 0]);
        b.extend_from_slice(
            uuid::uuid!("338cd001-2244-31f1-aaaa-900038001003")
                .to_bytes_le()
                .as_slice(),
        );
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&common::NDR);
        b.extend_from_slice(&2u32.to_le_bytes());
        return common::rpc_header(11, 1, &b);
    }
    let (last, version) = if pipe == "spoolss" {
        // 12345678-1234-abcd-ef00-0123456789ab v1.0 (MS-RPRN).
        (0xAB, 1u16)
    } else if pipe == "samr" {
        (0xAC, 1u16)
    } else {
        (0xAB, 0)
    };
    let mut b = Vec::new();
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&[1, 0, 0, 0, 0, 0, 1, 0]);
    // The first field of the two UUID families, little-endian.
    let first: u32 = if pipe == "spoolss" {
        0x1234_5678
    } else {
        0x1234_5778
    };
    b.extend_from_slice(&first.to_le_bytes());
    b.extend_from_slice(&[
        0x34, 0x12, 0xCD, 0xAB, 0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, last,
    ]);
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&common::NDR);
    b.extend_from_slice(&2u32.to_le_bytes());
    common::rpc_header(11, 1, &b)
}

/// One PDU written to the pipe and the answer read back, `None` for an SMB error.
async fn transceive(client: &mut Client, fid: [u8; 16], pdu: &[u8]) -> Option<Vec<u8>> {
    let body = Client::ioctl_body(fid, 0x0011_C017, pdu, 4280);
    let mut r = client.call(cmd::IOCTL, &body).await;
    // The captured server answers a pipe call with an interim response first.
    while r.status() == 0x103 {
        r = client.recv().await.remove(0);
    }
    (r.status() == 0).then(|| r.ioctl_output())
}

/// Runs one case; returns the answers that differ as `(label, expected, got)`. With
/// `damage`, bytes of the request stubs are overwritten first (step, offset, value) and
/// only the server's survival is checked.
async fn run(
    case: &Case,
    persona: Arc<SmbPersona>,
    damage: &[(usize, usize, u8)],
) -> Vec<(String, String, String)> {
    // `NetrRemoteTOD` tells the clock: the replay's is set to the second the reference answered.
    let clock = case
        .steps
        .iter()
        .find(|s| s.label == "remote_tod")
        .and_then(|s| s.resp.as_deref())
        .map(|r| u64::from(le32(&unhex(r), 4)));
    let env: Arc<dyn Env> = Arc::new(clock.map_or_else(TestEnv::default, |at| TestEnv::new(at, 0)));
    let handler = captured::handler_with(Arc::new(AnyAuth), None).unwrap_or_else(|e| panic!("{e}"));
    let (near, far) = tokio::io::duplex(1 << 20);
    let conn = ConnInfo {
        peer: ([192, 0, 2, 10], 50_000).into(),
        local: ([192, 0, 2, 1], 445).into(),
        transport: rsh_base::Transport::Tcp,
        decoy_id: "replay".into(),
        session_id: case.case.clone(),
        tls: None,
    };
    let server = tokio::spawn(serve_connection(far, conn, persona, handler, env));
    let mut client = Client::new(near);
    client.negotiate(&[0x0202, 0x0210]).await;
    let logon = if case.user.is_empty() {
        client.anonymous().await
    } else {
        client.login(&case.user, "x", None).await
    };
    assert_eq!(logon.status(), 0, "{}: logon", case.case);
    client.sign = None;
    assert_eq!(client.tree_connect("IPC$").await.status(), 0);
    let opened = client.open(&case.pipe, 0x0012_019F, 0).await;
    assert_eq!(opened.status(), 0, "{}: open the pipe", case.case);
    let fid = opened.file_id();
    let ack = transceive(&mut client, fid, &bind(&case.pipe)).await;
    assert_eq!(
        ack.and_then(|a| a.get(2).copied()),
        Some(12),
        "{}: bind",
        case.case
    );

    let mut handles: Vec<Vec<u8>> = Vec::new();
    let mut differences = Vec::new();
    for (call, step) in case.steps.iter().enumerate() {
        let mut stub = unhex(&step.req);
        for (at, handle) in &step.subs {
            if let (Some(h), Some(part)) = (handles.get(*handle), stub.get_mut(*at..*at + 20)) {
                part.copy_from_slice(h);
            }
        }
        for (_, at, value) in damage
            .iter()
            .filter(|(c, _, _)| *c % case.steps.len() == call)
        {
            let len = stub.len();
            if let Some(b) = stub.get_mut(at.checked_rem(len).unwrap_or(0)) {
                *b = *value;
            }
        }
        let mut body = u32::try_from(stub.len()).unwrap().to_le_bytes().to_vec();
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&step.opnum.to_le_bytes());
        body.extend_from_slice(&stub);
        let call_id = u32::try_from(call).unwrap() + 2;
        let pdu = transceive(&mut client, fid, &common::rpc_header(0, call_id, &body)).await;
        let Some(pdu) = pdu else {
            assert!(
                !damage.is_empty(),
                "{}: {}: SMB error",
                case.case,
                step.label
            );
            break;
        };
        if !damage.is_empty() {
            if let (Some(_), Some(at)) = (step.new, pdu.len().checked_sub(24)) {
                handles.push(pdu[at..at + 20].to_vec());
            }
            continue;
        }
        assert_eq!(le32(&pdu, 12), call_id, "{}: {}", case.case, step.label);
        let answer = match pdu[2] {
            2 => Ok(pdu[24..].to_vec()),
            3 => Err(le32(&pdu, 24)),
            other => panic!("{}: {}: PDU type {other}", case.case, step.label),
        };
        let expected = match (&step.resp, step.fault) {
            (Some(r), _) => Ok(unhex(r)),
            (None, Some(f)) => Err(f),
            (None, None) => panic!("{}: {}: nothing recorded", case.case, step.label),
        };
        // A handle is the 20 bytes before the status of the call that opened it.
        let mask = |a: &Result<Vec<u8>, u32>| {
            let mut a = a.clone();
            if let (Some(_), Ok(stub)) = (step.new, &mut a) {
                let end = stub.len().saturating_sub(4);
                stub[end.saturating_sub(20)..end].fill(0);
            }
            a
        };
        if mask(&answer) != mask(&expected) {
            let text = |a: &Result<Vec<u8>, u32>| match a {
                Ok(s) => hex::encode(s),
                Err(f) => format!("fault {f:#010x}"),
            };
            differences.push((step.label.clone(), text(&expected), text(&answer)));
        }
        if let (Some(n), Ok(stub)) = (step.new, &answer) {
            assert_eq!(n, handles.len(), "{}: handle numbering", case.case);
            handles.push(stub[stub.len() - 24..stub.len() - 4].to_vec());
        }
    }
    assert!(
        !server.is_finished() || damage.is_empty(),
        "the server ended"
    );
    server.abort();
    differences
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engine_answers_rpc_calls_as_smbd_did() {
    let recorded = cases();
    let persona = Arc::new(persona());
    let (mut failures, mut answers) = (Vec::new(), 0);
    let mut met = vec![false; KNOWN_DIFFERENCES.len()];
    for case in &recorded {
        answers += case.steps.len();
        let differences = run(case, persona.clone(), &[]).await;
        for (label, expected, got) in differences {
            let known = KNOWN_DIFFERENCES
                .iter()
                .position(|(c, l, _)| *c == case.case && *l == label);
            match known {
                Some(i) => met[i] = true,
                None => failures.push(format!(
                    "{} {label}\n    smbd   {expected}\n    engine {got}",
                    case.case
                )),
            }
        }
    }
    for (i, (case, label, _)) in KNOWN_DIFFERENCES.iter().enumerate() {
        if !met[i] {
            failures.push(format!(
                "{case} {label}: matches now, remove it from KNOWN_DIFFERENCES"
            ));
        }
    }
    eprintln!("replay: {} cases, {answers} answers", recorded.len());
    assert!(
        failures.is_empty(),
        "{} difference(s):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 64,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    })]

    /// The recorded calls with bytes overwritten: whatever the directory's parsers are
    /// given, the server answers or faults.
    #[test]
    fn damaged_calls_never_panic(
        which in 0usize..20,
        damage in proptest::collection::vec(
            (0usize..64, 0usize..512, proptest::prelude::any::<u8>()),
            1..24,
        ),
    ) {
        let recorded = cases();
        let case = &recorded[which % recorded.len()];
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(case, Arc::new(persona()), &damage));
    }
}
