//! Replays the SMB1 conversations recorded against the lab reference started with
//! `server min protocol = NT1` (`behaviour/smb1.json`, `smb1_2.json` and `smb1_sec.json`,
//! PROVENANCE.md) and compares the engine's answers, serving the captured persona with the
//! `persona-smb1.yaml` overlay.
//!
//! What a server draws for itself (times, ids, free space, the NTLM exchange) is masked;
//! steps that are known to differ are listed, and the test fails when one of them starts to
//! match, so that the list stays true.

mod common;

#[path = "../examples/support/captured.rs"]
mod captured;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use common::Client;
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism, TestEnv,
    TokenExchange, TokenExchangeFactory, TokenStep,
};
use rsh_proto_smb::{SmbError, SmbPersona, SmbSummary, serve_connection};
use serde::Deserialize;
use tokio::task::JoinHandle;

/// How long "nothing arrives" is waited for.
const SILENCE: Duration = Duration::from_millis(150);
const PATIENCE: Duration = Duration::from_secs(5);

/// (case, step label, why). A listed step that matches, or names no step, fails the test.
const KNOWN_DIFFERENCES: &[(&str, &str, &str)] = &[
    (
        "errors",
        "query_disk",
        "SMB_COM_QUERY_INFORMATION_DISK is not served",
    ),
    (
        "errors",
        "old_read",
        "SMB_COM_READ (core protocol) is not served",
    ),
    (
        "errors",
        "search",
        "SMB_COM_SEARCH (core protocol) is not served",
    ),
    (
        "errors",
        "trans2_mkdir",
        "TRANS2_CREATE_DIRECTORY is not served",
    ),
];

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    case: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    label: String,
    /// The connection of the case the step was made on.
    #[serde(default)]
    conn: usize,
    cmd: u8,
    req: String,
    resp: Vec<String>,
    #[serde(default)]
    subs: Vec<(usize, usize)>,
    #[serde(default)]
    new: Vec<(usize, usize)>,
}

/// `hello` then `user:NAME` accepts NAME; `reject:NAME` is a logon that fails for NAME.
struct Tokens {
    legs: u32,
}

impl TokenExchange for Tokens {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.legs += 1;
        let t = String::from_utf8_lossy(token).into_owned();
        if t == "hello" && self.legs == 1 {
            return TokenStep::Continue(b"challenge".to_vec());
        }
        let (user, decision) = match t.split_once(':') {
            Some(("user", u)) => (
                u.to_owned(),
                AuthDecision::Accept {
                    principal: u.to_owned(),
                },
            ),
            Some((_, u)) => (u.to_owned(), AuthDecision::Reject),
            None => (String::new(), AuthDecision::Reject),
        };
        TokenStep::Complete {
            output: Some(b"done".to_vec()),
            credential: CapturedCredential {
                mechanism: "test".into(),
                username: Some(user),
                domain: Some("NORTHWIND".into()),
                workstation: None,
                secret: CapturedSecret::None,
            },
            decision,
            session_key: None,
        }
    }
}

struct Factory;

impl TokenExchangeFactory for Factory {
    fn start(&self, _m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(Tokens { legs: 0 })
    }
}

fn persona() -> SmbPersona {
    let read = |name: &str| {
        std::fs::read_to_string(captured::fixture_dir().join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    common::merged_on(&read("persona.yaml"), &read("persona-smb1.yaml"))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex: {e}"))
}

/// The second instance's domain SID (that of the SMB1 reference's image) written as the one
/// the persona's descriptors hold.
fn same_domain(mut b: Vec<u8>) -> Vec<u8> {
    let bytes = |subs: [u32; 3]| {
        subs.iter()
            .flat_map(|s| s.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let theirs = bytes([2_133_102_761, 2_049_879_460, 2_298_885_778]);
    let ours = bytes([2_414_724_833, 879_807_123, 4_113_273_901]);
    let mut at = 0;
    while at + theirs.len() <= b.len() {
        if b[at..].starts_with(&theirs) {
            b[at..at + ours.len()].copy_from_slice(&ours);
            at += ours.len();
        } else {
            at += 1;
        }
    }
    b
}

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |v| u16::from_le_bytes([v[0], v[1]]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

fn zero(b: &mut [u8], from: usize, to: usize) {
    let end = to.min(b.len());
    if let Some(part) = b.get_mut(from.min(end)..end) {
        part.fill(0);
    }
}

/// The NTLM blob of a session setup, which each server makes anew, taken out.
fn without_blob(r: &[u8]) -> Vec<u8> {
    if r.get(32) != Some(&4) {
        return r.to_vec();
    }
    let len = usize::from(le16(r, 33 + 6));
    let at = 33 + 8 + 2;
    let mut out = r.get(..33).unwrap_or_default().to_vec();
    // The AndX words and the action; the blob length follows from the blob.
    out.extend(r.get(33..39).unwrap_or_default());
    // The strings after the blob; their padding follows the blob's length.
    let rest = r.get(at + len..).unwrap_or_default();
    let skip = usize::from((at + len) % 2 == 1);
    out.extend(rest.get(skip..).unwrap_or_default());
    out
}

/// Where the data of a `TRANSACTION2` answer lies: (parameters, data).
fn trans_blocks(r: &[u8]) -> ((usize, usize), (usize, usize)) {
    let w = 33;
    let params = (usize::from(le16(r, w + 8)), usize::from(le16(r, w + 6)));
    let data = (usize::from(le16(r, w + 14)), usize::from(le16(r, w + 12)));
    ((params.0, params.0 + params.1), (data.0, data.0 + data.1))
}

/// The times, sizes on disk and file indexes of one information level, at `at`.
fn mask_info(b: &mut [u8], at: usize, level: u16) {
    let fields: &[(usize, usize)] = match level {
        0x0101 | 0x03EC => &[(0, 32)],
        0x0102 | 0x03ED => &[(0, 8)],
        0x0107 | 0x03FA => &[(0, 32), (40, 48)],
        0x03EE => &[(0, 8)],
        0x010B => &[(0, 8)],
        0x03FE => &[(0, 32), (32, 40)],
        0x0109 => &[(16, 24)],
        _ => &[],
    };
    for (from, to) in fields {
        zero(b, at + from, at + to);
    }
}

/// The entries of a find answer.
fn mask_find(b: &mut [u8], (from, to): (usize, usize), level: u16) {
    let mut at = from;
    while at + 4 <= to.min(b.len()) {
        if level < 0x0101 {
            // ResumeKey, three date and time pairs, size, size on disk.
            zero(b, at + 4, at + 16);
            zero(b, at + 20, at + 24);
            let fixed = 4 + 12 + 8 + 2 + if level == 2 { 4 } else { 0 };
            let name = usize::from(*b.get(at + fixed).unwrap_or(&0));
            // Level 1 aligns the name and ends it with two zeros; level 2 does neither.
            let mut after = at + fixed + 1;
            if level == 1 {
                after += (after - from) % 2;
                at = after + name + 2;
            } else {
                at = after + name + 1;
            }
            continue;
        }
        if level != 0x0103 {
            zero(b, at + 8, at + 40);
            zero(b, at + 48, at + 56);
        }
        if level == 0x0106 {
            zero(b, at + 96, at + 104);
        }
        if level == 0x0105 {
            zero(b, at + 72, at + 80);
        }
        match le32(b, at) as usize {
            0 => break,
            next => at += next,
        }
    }
}

/// The blocks of an answer: the command of each and where its `WordCount` is.
fn blocks(command: u8, r: &[u8]) -> Vec<(u8, usize)> {
    let mut out = vec![(command, 32)];
    let (mut command, mut at) = (command, 32);
    while matches!(command, 0x24 | 0x2E | 0x2F | 0x73 | 0x74 | 0x75 | 0xA2)
        && r.get(at).is_some_and(|words| *words >= 2)
    {
        let next = r.get(at + 1).copied().unwrap_or(0xFF);
        let offset = usize::from(le16(r, at + 3));
        if next == 0xFF || offset <= at {
            break;
        }
        (command, at) = (next, offset);
        out.push((command, at));
    }
    out
}

/// A listing with its entries in name order: the reference lists what the case itself made in
/// the order of its disk.
fn sorted_entries(mut b: Vec<u8>) -> Vec<u8> {
    if b.get(4) != Some(&0x32) || le32(&b, 5) != 0 || b.get(32) != Some(&10) {
        return b;
    }
    let ((params, _), (from, to)) = trans_blocks(&b);
    let mut entries = Vec::new();
    let mut at = from;
    while at + 94 <= to.min(b.len()) {
        let next = le32(&b, at) as usize;
        let end = if next == 0 { to } else { at + next };
        entries.push(b.get(at..end.min(b.len())).unwrap_or_default().to_vec());
        if next == 0 {
            break;
        }
        at = end;
    }
    entries.sort_by_key(|e| e.get(94..).unwrap_or_default().to_vec());
    let count = entries.len();
    let mut data = Vec::new();
    for (i, mut e) in entries.into_iter().enumerate() {
        let next = if i + 1 == count { 0 } else { e.len() as u32 };
        e[..4].copy_from_slice(&next.to_le_bytes());
        data.extend(e);
    }
    if let Some(part) = b.get_mut(from..from + data.len()) {
        part.copy_from_slice(&data);
    }
    // LastNameOffset follows from the order.
    zero(&mut b, params + 8, params + 10);
    b
}

/// The answer to `request` with what a server draws for itself zeroed.
fn masked(request: &[u8], resp: &[u8]) -> Vec<u8> {
    let command = request.get(4).copied().unwrap_or(0);
    let status = le32(resp, 5);
    let mut b = if command == 0x73 {
        without_blob(resp)
    } else {
        resp.to_vec()
    };
    // Security signature and the high part of the process id, the tree and user ids (each
    // server draws its own).
    zero(&mut b, 12, 22);
    zero(&mut b, 24, 26);
    zero(&mut b, 28, 30);
    if status != 0 && status != 0x8000_0005 {
        return b;
    }
    let w = 33;
    // The open of a file in each block of the answer: FID, and for a disk file its times and
    // size on disk. Those of a pipe are the persona's.
    for (of, words) in blocks(command, &b) {
        if of == 0xA2 && b.get(words) == Some(&34) {
            let w = words + 1;
            zero(&mut b, w + 5, w + 7);
            if le16(&b, w + 63) == 0 {
                zero(&mut b, w + 11, w + 43);
                zero(&mut b, w + 47, w + 55);
            }
        }
    }
    match command {
        // Session key and server time.
        0x72 => {
            zero(&mut b, w + 15, w + 19);
            zero(&mut b, w + 23, w + 31);
        }
        0x32 => {
            let ((pf, _), (df, dt)) = trans_blocks(&b);
            let sub = le16(request, 33 + 28);
            let param_at = usize::from(le16(request, 33 + 20));
            match sub {
                1 => {
                    zero(&mut b, pf, pf + 2);
                    let level = le16(request, param_at + 6);
                    mask_find(&mut b, (df, dt), level);
                }
                2 => mask_find(&mut b, (df, dt), le16(request, param_at + 4)),
                3 => {
                    let level = le16(request, param_at);
                    let fields: &[(usize, usize)] = match level {
                        // idFileSystem is a device number; then total and free units.
                        1 => &[(0, 4), (8, 16)],
                        0x0102 | 0x03E9 => &[(0, 12)],
                        0x0103 | 0x03EB => &[(0, 16)],
                        0x03EF => &[(0, 24)],
                        _ => &[],
                    };
                    for (from, to) in fields {
                        zero(&mut b, df + from, df + to);
                    }
                }
                5 => mask_info(&mut b, df, le16(request, param_at)),
                7 => mask_info(&mut b, df, le16(request, param_at + 2)),
                _ => {}
            }
        }
        // A bind acknowledgement: the association group.
        0x25 => {
            let ((_, _), (df, _)) = trans_blocks(&b);
            zero(&mut b, df + 20, df + 24);
        }
        _ => {}
    }
    b
}

/// The recorded request with the server's ids written where it held the reference's.
#[derive(Default)]
struct Ids {
    uid: HashMap<u16, u16>,
    tid: HashMap<u16, u16>,
}

fn request(ids: &Ids, handles: &HashMap<usize, u16>, step: &Step, user: &str) -> Vec<u8> {
    let mut b = same_domain(unhex(&step.req));
    if step.cmd == 0x73 && step.label.ends_with("_1") {
        b = session_setup(&b, b"hello");
    } else if step.cmd == 0x73 && step.label.ends_with("_2") {
        b = session_setup(&b, user.as_bytes());
    }
    let uid = le16(&b, 28);
    if let Some(mine) = ids.uid.get(&uid) {
        b[28..30].copy_from_slice(&mine.to_le_bytes());
    }
    let tid = le16(&b, 24);
    if let Some(mine) = ids.tid.get(&tid) {
        b[24..26].copy_from_slice(&mine.to_le_bytes());
    }
    for (at, handle) in &step.subs {
        if let Some(mine) = handles.get(handle)
            && let Some(part) = b.get_mut(*at..at + 2)
        {
            part.copy_from_slice(&mine.to_le_bytes());
        }
    }
    b
}

/// The request with `token` as its security blob.
fn session_setup(old: &[u8], token: &[u8]) -> Vec<u8> {
    let mut b = old.get(..33 + 24).unwrap_or_default().to_vec();
    b[33 + 14..33 + 16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    let mut data = token.to_vec();
    if (33 + 24 + 2 + data.len()) % 2 == 1 {
        data.push(0);
    }
    for s in ["Unix", "Samba"] {
        data.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }
    b.extend((data.len() as u16).to_le_bytes());
    b.extend(data);
    b
}

/// Cases whose directory holds what they made themselves, listed in the reference's disk
/// order.
const OWN_LISTINGS: &[&str] = &[
    "wildcard_delete",
    "find_attributes",
    "open_file_delete",
    "read_only_delete",
    "delete_pending",
    "rename_into_itself",
];

struct Peer {
    client: Client,
    task: JoinHandle<Result<SmbSummary, SmbError>>,
    ids: Ids,
}

async fn run(case: &Case, persona: Arc<SmbPersona>, met: &mut Vec<usize>) -> Vec<String> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    let handler = captured::handler_with(Arc::new(Factory), None).unwrap_or_else(|e| panic!("{e}"));
    let user = match case.case.as_str() {
        "session_denied" => "reject:jsmith",
        "session_guest" => "reject:nobody-here",
        "session_mlopez" => "user:mlopez",
        _ => "user:jsmith",
    };
    let mut peers: BTreeMap<usize, Peer> = BTreeMap::new();
    let mut handles = HashMap::new();
    let own_listing = OWN_LISTINGS.contains(&case.case.as_str());
    let mut failures = Vec::new();
    for step in &case.steps {
        let peer = peers.entry(step.conn).or_insert_with(|| {
            let (near, far) = tokio::io::duplex(1 << 21);
            let task = tokio::spawn(serve_connection(
                far,
                ConnInfo::for_test(),
                persona.clone(),
                handler.clone(),
                env.clone(),
            ));
            Peer {
                client: Client::new(near),
                task,
                ids: Ids::default(),
            }
        });
        let Peer { client, ids, .. } = peer;
        let sent = request(ids, &handles, step, user);
        client.send_frame(&sent).await;
        let mut got = Vec::new();
        for _ in 0..step.resp.len() {
            match tokio::time::timeout(PATIENCE, client.recv_frame()).await {
                Ok(Some((_, p))) => got.push(p),
                _ => break,
            }
        }
        if step.resp.is_empty()
            && let Ok(Some((_, p))) = tokio::time::timeout(SILENCE, client.recv_frame()).await
        {
            got.push(p);
        }
        // Learn the ids the engine drew.
        if let (Some(theirs), Some(mine)) = (step.resp.first().map(|h| unhex(h)), got.first()) {
            if step.cmd == 0x73 && le16(&theirs, 28) != 0 {
                ids.uid.insert(le16(&theirs, 28), le16(mine, 28));
            }
            if step.cmd == 0x75 && le32(&theirs, 5) == 0 {
                ids.tid.insert(le16(&theirs, 24), le16(mine, 24));
            }
            for (at, handle) in &step.new {
                if le32(mine, 5) == 0 {
                    handles.insert(*handle, le16(mine, *at));
                }
            }
        }
        let normal = |answer: &[u8]| {
            let answer = masked(&sent, answer);
            if own_listing {
                sorted_entries(answer)
            } else {
                answer
            }
        };
        let want: Vec<Vec<u8>> = step
            .resp
            .iter()
            .map(|h| normal(&same_domain(unhex(h))))
            .collect();
        let have: Vec<Vec<u8>> = got.iter().map(|r| normal(r)).collect();
        let known = KNOWN_DIFFERENCES
            .iter()
            .position(|(c, l, _)| *c == case.case && *l == step.label);
        if let Some(k) = known {
            met.push(k);
        }
        let same = want == have;
        match (same, known) {
            (false, None) => failures.push(format!(
                "{} {}:\n    smbd   {}\n    engine {}",
                case.case,
                step.label,
                want.iter().map(hex::encode).collect::<Vec<_>>().join(" "),
                have.iter().map(hex::encode).collect::<Vec<_>>().join(" "),
            )),
            (true, Some(_)) => failures.push(format!(
                "{} {}: matches now, remove it from KNOWN_DIFFERENCES",
                case.case, step.label
            )),
            _ => {}
        }
    }
    for (_, peer) in peers {
        drop(peer.client);
        let _ = tokio::time::timeout(PATIENCE, peer.task).await;
    }
    failures
}

#[tokio::test]
async fn the_engine_answers_smb1_as_smbd_did() {
    let mut fixture = Fixture { cases: Vec::new() };
    for name in [
        "behaviour/smb1.json",
        "behaviour/smb1_2.json",
        "behaviour/smb1_sec.json",
    ] {
        let path = captured::fixture_dir().join(name);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let one: Fixture = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
        fixture.cases.extend(one.cases);
    }
    let persona = Arc::new(persona());
    let mut failures = Vec::new();
    let mut met = Vec::new();
    let mut answers = 0;
    for case in &fixture.cases {
        answers += case.steps.iter().map(|s| s.resp.len()).sum::<usize>();
        failures.extend(run(case, persona.clone(), &mut met).await);
    }
    println!("replay: {} cases, {answers} answers", fixture.cases.len());
    for (i, (case, label, _)) in KNOWN_DIFFERENCES.iter().enumerate() {
        if !met.contains(&i) {
            failures.push(format!("{case} {label}: KNOWN_DIFFERENCES names no step"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} difference(s):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}
