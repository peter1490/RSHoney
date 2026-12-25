//! Replays the behaviour probes of the lab reference `samba-4.22.11` against the engine.
//!
//! `tests/fixtures/captured-samba-4.22.11/behaviour/reference.json`, `session2.json`,
//! `session3.json`, `session4.json` and `homes.json` hold, for every case of
//! `behaviour/cases.py` to `cases5.py`, the request bytes the probe sent and what `smbd` answered (see
//! `PROVENANCE.md`). Each case runs here against the captured persona and share content, with
//! its own filesystem and caching scope: the same bytes go in, with this engine's FileIds put
//! where the reference's were, and the status of every answer, and its body outside the times
//! and identifiers, must be the reference's. Only the logon differs (a test mechanism instead
//! of NTLM).

mod common;

#[path = "../examples/support/captured.rs"]
mod captured;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use common::{Client, cmd, le64};
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism, TestEnv,
    TokenExchange, TokenExchangeFactory, TokenStep,
};
use rsh_proto_smb::{SmbPersona, serve_connection};
use serde::Deserialize;

/// How long "nothing arrives" is waited for.
const SILENCE: Duration = Duration::from_millis(150);
/// How long an expected answer is waited for.
const PATIENCE: Duration = Duration::from_secs(5);
/// `MessageId` of a notification nobody asked for.
const UNSOLICITED: u64 = u64::MAX;

/// The probe's pauses are not recorded: where an answer depends on a timer, they are put back
/// before the step, as (case, step label, milliseconds).
const PAUSES: &[(&str, &str, u64)] = &[
    // The write time told again two seconds after the first write of a handle.
    ("notify_write_steps", "write_empty", 2100),
    // The second round of watches began about two seconds after the write (the probe waits
    // out each silent watch), when its write time was told.
    ("bits_write", "v0", 2100),
];

/// Steps whose answer differs from the reference, with why: (case, step label or number). The
/// test fails when one of them starts to match, or names no step, so the list stays true.
const KNOWN_DIFFERENCES: &[(&str, &str, &str)] = &[
    // smbd maps inheritable entries of a directory's list to POSIX default ACLs that its
    // children inherit; the engine gives children the persona's lists.
    ("sd_directory", "inherit_after", "default ACLs"),
    ("sd_directory", "inherit_child_file", "default ACLs"),
    ("sd_directory", "inherit_child_dir", "default ACLs"),
    ("sd_directory", "inherit_only_after", "default ACLs"),
    ("sd_directory", "inherit_only_child_file", "default ACLs"),
    ("sd_directory", "inherit_only_child_dir", "default ACLs"),
    // `[printers]` is a print share; only disk shares and IPC$ are served.
    (
        "trees5_paths",
        "tc_\\\\fs01\\printers",
        "print share not served",
    ),
    // The home directory of the reference holds the three skeleton files of its `bash`
    // package, which the persona's filesystem does not copy.
    ("homes5_section", "list_homes", "skeleton files"),
    ("homes5_section", "list_jsmith", "skeleton files"),
];

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    case: String,
    conns: Vec<ConnSpec>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct ConnSpec {
    share: Option<String>,
    dialects: Vec<u16>,
    user: String,
    /// `ClientGuid` of the probe's NEGOTIATE, when not the usual one.
    #[serde(default)]
    guid: Option<String>,
}

#[derive(Deserialize)]
struct Step {
    conn: usize,
    op: String,
    #[serde(default)]
    cmd: Option<u16>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    fids: Vec<Vec<usize>>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    resp: Option<String>,
    #[serde(default)]
    new_handle: Option<usize>,
    #[serde(default)]
    of: Option<usize>,
    #[serde(default)]
    tid: Option<u32>,
    /// The requests of a `compound` step.
    #[serde(default)]
    parts: Vec<Part>,
    /// The frames a `compound` step was answered with.
    #[serde(default)]
    frames: Vec<String>,
}

#[derive(Deserialize)]
struct Part {
    cmd: u16,
    body: String,
    related: bool,
    #[serde(default)]
    fids: Vec<Vec<usize>>,
}

/// Puts the engine's identifiers where a captured request names an open: `[offset, handle]`,
/// or `[offset, handle, 8]` where it names only the persistent half of the identifier.
fn patch(body: &mut [u8], fids: &[Vec<usize>], handles: &HashMap<usize, [u8; 16]>) {
    for entry in fids {
        let [at, handle, ref rest @ ..] = entry[..] else {
            continue;
        };
        let len = rest.first().copied().unwrap_or(16);
        let to = at.checked_add(len).and_then(|end| body.get_mut(at..end));
        if let (Some(fid), Some(to)) = (handles.get(&handle).and_then(|f| f.get(..len)), to) {
            to.copy_from_slice(fid);
        }
    }
}

/// Accepts any `user:NAME:PASSWORD` token as NAME.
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
            .unwrap_or_default()
            .to_owned();
        TokenStep::Complete {
            output: Some(b"done".to_vec()),
            credential: CapturedCredential {
                mechanism: "test".into(),
                username: Some(user.clone()),
                domain: Some("NORTHWIND".into()),
                workstation: None,
                secret: CapturedSecret::None,
            },
            decision: AuthDecision::Accept { principal: user },
            session_key: None,
        }
    }
}

impl TokenExchangeFactory for AnyAuth {
    fn start(&self, _m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(AnyExchange { legs: 0 })
    }
}

/// One answer of the engine.
#[derive(Clone, Debug)]
struct Answer {
    status: u32,
    async_id: Option<u64>,
    body: Vec<u8>,
}

struct Connection {
    client: Client,
    /// Messages read while another was wanted, by `MessageId`.
    queue: Vec<(u64, Answer)>,
    closed: bool,
}

impl Connection {
    async fn read_one(&mut self, wait: Duration) -> Option<()> {
        if self.closed {
            return None;
        }
        let frame = tokio::time::timeout(wait, self.client.recv_frame())
            .await
            .ok()?;
        let Some((_, payload)) = frame else {
            self.closed = true;
            return None;
        };
        for r in common::split_compound(&payload) {
            let flags = r.flags();
            let answer = Answer {
                status: r.status(),
                async_id: (flags & 2 != 0).then(|| le64(&r.raw, 32)),
                body: r.body().to_vec(),
            };
            self.queue.push((r.message_id(), answer));
        }
        Some(())
    }

    /// The next message for `mid`, waiting at most `wait` for more to arrive.
    async fn take(&mut self, mid: u64, wait: Duration) -> Option<Answer> {
        loop {
            if let Some(i) = self.queue.iter().position(|(m, _)| *m == mid) {
                return Some(self.queue.remove(i).1);
            }
            self.read_one(wait).await?;
        }
    }

    /// As [`Self::take`], skipping interim answers.
    async fn take_final(&mut self, mid: u64, wait: Duration) -> Option<Answer> {
        loop {
            let a = self.take(mid, wait).await?;
            if a.status != 0x0103 {
                return Some(a);
            }
        }
    }
}

/// A request sent without waiting for its final answer.
#[derive(Clone, Copy)]
struct Ticket {
    mid: u64,
    async_id: Option<u64>,
    conn: usize,
}

/// A Samba server draws its domain SID when it is installed. The persona's descriptors and
/// `reference.json` come from one instance, `session2.json` from another: the second's SID is
/// written as the first's in what it sent and was answered.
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

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex: {e}"))
}

/// A `CHANGE_NOTIFY` answer as `(action, name)` records, with the two numbers of a temporary
/// name (the server process's) replaced: their lengths move the offsets too.
fn without_temporary_numbers(body: &[u8]) -> Vec<u8> {
    let word = |b: &[u8], at: usize| {
        b.get(at..at + 4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize)
    };
    let mut records = body.get(8..).unwrap_or_default();
    let mut out = Vec::new();
    while let (Some(next), Some(action), Some(len)) =
        (word(records, 0), word(records, 4), word(records, 8))
    {
        let units: Vec<u16> = records
            .get(12..12 + len)
            .unwrap_or_default()
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let mut name = String::from_utf16_lossy(&units);
        if let Some(at) = name.find(".::TMPNAME:D:")
            && let Some((numbers, own)) = name[at + 13..].split_once(':')
            && numbers
                .split_once('%')
                .is_some_and(|(p, u)| p.parse::<u32>().is_ok() && u.parse::<u64>().is_ok())
        {
            name = format!("{}.::TMPNAME:D:0%0:{own}", &name[..at]);
        }
        out.extend_from_slice(format!("{action} {name};").as_bytes());
        if next == 0 {
            break;
        }
        records = records.get(next..).unwrap_or_default();
    }
    out
}

/// The answer with the parts the reference varies from run to run zeroed.
fn masked(command: u16, request: &[u8], status: u32, body: &[u8]) -> Vec<u8> {
    if command == cmd::CHANGE_NOTIFY
        && status == 0
        && body.windows(14).any(|w| w == b"T\0M\0P\0N\0A\0M\0E\0")
    {
        return without_temporary_numbers(body);
    }
    let mut b = body.to_vec();
    let mut zero = |from: usize, to: usize| {
        let end = to.min(b.len());
        if let Some(part) = b.get_mut(from.min(end)..end) {
            part.fill(0);
        }
    };
    let ok = status == 0;
    match command {
        // Times, allocation size (block size of the server's disk) and FileId.
        c if c == cmd::CREATE && ok => {
            zero(8, 48);
            zero(64, 80);
            // QFid: the file's index and the device of the server's disk.
            if let Some(at) = body.windows(4).position(|w| w == b"QFid") {
                zero(at + 8, at + 24);
            }
        }
        c if c == cmd::CLOSE && ok => zero(8, 48),
        // An oplock break and the answer to its acknowledgement name the FileId.
        c if c == cmd::OPLOCK_BREAK && body.first() == Some(&24) => zero(8, 24),
        // IOCTL: the FileId, and what names a file or an open in the output, which starts
        // at byte 48 of the answer.
        c if c == cmd::IOCTL && body.len() >= 48 && request.len() >= 8 => {
            zero(8, 24);
            let code = request
                .get(4..8)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            match code {
                // Object id: the device (a container's mount) and the file's index, twice.
                Some(0x0009_00C0) => {
                    zero(48, 48 + 16);
                    zero(48 + 32, 48 + 48);
                }
                // Resume key: the FileId.
                Some(0x0014_0078) => zero(48, 64),
                // Network interfaces: the interface's index (a container's network) and the
                // server's address.
                Some(0x0014_01FC) => {
                    zero(48 + 4, 48 + 8);
                    zero(48 + 28, 48 + 32);
                }
                // A bind acknowledgement: the association group.
                Some(0x0011_C017) if body.get(48 + 2) == Some(&12) => zero(48 + 20, 48 + 24),
                _ => {}
            }
        }
        // QUERY_INFO: the data starts at byte 8 of the answer.
        c if c == cmd::QUERY_INFO && body.len() > 8 && request.len() > 3 => {
            let fields: &[(usize, usize)] = match (request[2], request[3]) {
                // FileBasicInformation and FileNetworkOpenInformation: the times.
                (1, 4) | (1, 34) => &[(0, 32)],
                // FileStandardInformation: the allocation size.
                (1, 5) => &[(0, 8)],
                // FileInternalInformation: the file's index.
                (1, 6) => &[(0, 8)],
                // FileAllInformation: the times and the index.
                (1, 18) => &[(0, 32), (64, 72)],
                // FileStreamInformation: the allocation size of the first stream.
                (1, 22) => &[(16, 24)],
                // FileFsVolumeInformation: the creation time.
                (2, 1) => &[(0, 8)],
                // FileFsSizeInformation and FileFsFullSizeInformation: free space.
                (2, 3) => &[(8, 16)],
                (2, 7) => &[(8, 24)],
                _ => &[],
            };
            for (from, to) in fields {
                zero(8 + from, 8 + to);
            }
        }
        _ => {}
    }
    if command == cmd::QUERY_DIRECTORY && ok {
        match request.get(2) {
            Some(&12) => return sorted_names(&b),
            Some(&class @ (1 | 2 | 3 | 37 | 38)) => mask_entries(class, &mut b),
            _ => {}
        }
    }
    b
}

/// The times, the allocation size and the file's index of every entry of a listing.
fn mask_entries(class: u8, body: &mut [u8]) {
    let mut at = 8;
    while at < body.len() {
        let index = match class {
            37 => 96..104,
            38 => 72..80,
            _ => 0..0,
        };
        for field in [8..40, 48..56, index] {
            if let Some(part) = body.get_mut(at + field.start..at + field.end) {
                part.fill(0);
            }
        }
        match body
            .get(at..at + 4)
            .map(|n| u32::from_le_bytes([n[0], n[1], n[2], n[3]]))
        {
            Some(0) | None => break,
            Some(next) => at = at.saturating_add(next as usize),
        }
    }
}

/// A `FileNamesInformation` answer with its names in order: a server lists a directory as its
/// disk holds it.
fn sorted_names(body: &[u8]) -> Vec<u8> {
    let le = |at: usize| {
        body.get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes) as usize
    };
    let mut at = 8;
    let mut names = Vec::new();
    while at + 12 <= body.len() {
        let (next, len) = (le(at), le(at + 8));
        names.push(
            body.get(at + 12..at + 12 + len)
                .unwrap_or_default()
                .to_vec(),
        );
        if next == 0 {
            break;
        }
        at += next;
    }
    names.sort();
    // The lengths are left out: padding, so the size, follows the order.
    let mut out = body.get(..4).unwrap_or_default().to_vec();
    for n in names {
        out.extend((n.len() as u16).to_le_bytes());
        out.extend(n);
    }
    out
}

/// What is compared of one response of a compound: its command, status, the direction and
/// related flags, its length with padding, whether it names the tree and the session of the
/// first response of its frame, and its masked body.
type Compounded = (u16, u32, u32, usize, bool, bool, Vec<u8>);

/// The responses of `frames`, each frame apart, for the requests `parts`.
fn compounded(frames: &[Vec<u8>], parts: &[Part]) -> Vec<Vec<Compounded>> {
    let mut at = 0;
    frames
        .iter()
        .map(|frame| {
            let responses = common::split_compound(frame);
            let first = responses
                .first()
                .map_or((0, 0), |r| (r.tree_id(), r.session_id()));
            responses
                .iter()
                .map(|r| {
                    let asked = parts.get(at).map_or_else(Vec::new, |p| unhex(&p.body));
                    at += 1;
                    let body = same_domain(r.body().to_vec());
                    (
                        r.command(),
                        r.status(),
                        r.flags() & 0x5,
                        r.raw.len(),
                        r.tree_id() == first.0,
                        r.session_id() == first.1,
                        masked(r.command(), &asked, r.status(), &body),
                    )
                })
                .collect()
        })
        .collect()
}

/// Sends the requests of a `compound` step in one frame, and collects the frames that answer
/// them all.
async fn compound(
    conn: &mut Connection,
    step: &Step,
    handles: &HashMap<usize, [u8; 16]>,
) -> Vec<Vec<u8>> {
    let mut chain = Vec::new();
    let mut waiting = HashSet::new();
    for (i, part) in step.parts.iter().enumerate() {
        let mut body = unhex(&part.body);
        patch(&mut body, &part.fids, handles);
        waiting.insert(conn.client.message_id);
        let mut m = conn.client.message(part.cmd, &body, part.related);
        if i + 1 < step.parts.len() {
            m.resize(m.len().next_multiple_of(8), 0);
            let next = u32::try_from(m.len()).unwrap_or(0);
            m[20..24].copy_from_slice(&next.to_le_bytes());
        }
        chain.extend(m);
    }
    conn.client.send_frame(&chain).await;
    let mut frames = Vec::new();
    while !waiting.is_empty() {
        let got = tokio::time::timeout(PATIENCE, conn.client.recv_frame()).await;
        let Ok(Some((_, payload))) = got else {
            break;
        };
        for r in common::split_compound(&payload) {
            if r.status() != 0x0103 {
                waiting.remove(&r.message_id());
            }
        }
        frames.push(payload);
    }
    frames
}

/// The status as the probe writes it, or what came instead of one.
fn status_text(a: Option<&Answer>, closed: bool) -> String {
    match a {
        Some(a) => format!("0x{:08x}", a.status),
        None if closed => "closed".into(),
        None => "silent".into(),
    }
}

struct Outcome {
    failures: Vec<String>,
    matched_known: Vec<String>,
    /// Entries of `KNOWN_DIFFERENCES` that name a step of the case.
    met: Vec<usize>,
    checked: usize,
}

async fn run_case(case: &Case, persona: Arc<SmbPersona>) -> Outcome {
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    let handler = captured::handler_with(Arc::new(AnyAuth), None).unwrap_or_else(|e| panic!("{e}"));
    let mut conns = Vec::new();
    let mut tasks = Vec::new();
    for spec in &case.conns {
        let (near, far) = tokio::io::duplex(1 << 21);
        let conn = ConnInfo {
            peer: ([192, 0, 2, 10], 50_000).into(),
            local: ([192, 0, 2, 1], 445).into(),
            transport: rsh_base::Transport::Tcp,
            decoy_id: "replay".into(),
            session_id: case.case.clone(),
            tls: None,
        };
        tasks.push(Some(tokio::spawn(serve_connection(
            far,
            conn,
            persona.clone(),
            handler.clone(),
            env.clone(),
        ))));
        let mut client = Client::new(near);
        let guid: [u8; 16] = spec.guid.as_deref().map_or([0x11; 16], |g| {
            unhex(g).try_into().expect("a ClientGuid of 16 bytes")
        });
        client.negotiate_as(&spec.dialects, guid).await;
        let r = client.login(&spec.user, "x", None).await;
        assert_eq!(r.status(), 0, "{}: logon", case.case);
        client.sign = None;
        if let Some(share) = &spec.share {
            let r = client.tree_connect(share).await;
            assert_eq!(r.status(), 0, "{}: tree connect {share}", case.case);
        }
        conns.push(Some(Connection {
            client,
            queue: Vec::new(),
            closed: false,
        }));
    }

    let mut handles: HashMap<usize, [u8; 16]> = HashMap::new();
    let mut tickets: HashMap<usize, Ticket> = HashMap::new();
    let mut out = Outcome {
        failures: Vec::new(),
        matched_known: Vec::new(),
        met: Vec::new(),
        checked: 0,
    };
    for (index, step) in case.steps.iter().enumerate() {
        let name = step.label.clone().unwrap_or_else(|| index.to_string());
        for (_, _, ms) in PAUSES
            .iter()
            .filter(|(c, s, _)| *c == case.case && *s == name)
        {
            tokio::time::sleep(Duration::from_millis(*ms)).await;
        }
        let body = step.body.as_deref().map(|h| {
            let mut b = same_domain(unhex(h));
            patch(&mut b, &step.fids, &handles);
            b
        });
        if step.op == "compound" {
            let conn = live(&mut conns, step.conn);
            let frames = compound(conn, step, &handles).await;
            let theirs: Vec<Vec<u8>> = step.frames.iter().map(|f| unhex(f)).collect();
            let want = compounded(&theirs, &step.parts);
            let have = compounded(&frames, &step.parts);
            out.checked += 1;
            let entry = KNOWN_DIFFERENCES
                .iter()
                .position(|(c, s, _)| *c == case.case && *s == name);
            out.met.extend(entry);
            match (want != have, entry.is_some()) {
                (true, false) => out.failures.push(format!(
                    "{} {name}: compound:\n      smbd   {want:?}\n      engine {have:?}",
                    case.case
                )),
                (false, true) => out.matched_known.push(format!("{} {name}", case.case)),
                _ => {}
            }
            continue;
        }
        let (command, answer, closed) = match step.op.as_str() {
            "call" | "send" => {
                let command = step.cmd.expect("cmd");
                let conn = live(&mut conns, step.conn);
                let mid = conn.client.message_id;
                let tree = conn.client.tree_id;
                if let Some(t) = step.tid {
                    conn.client.tree_id = t;
                }
                let m = conn
                    .client
                    .message(command, &body.unwrap_or_default(), false);
                conn.client.tree_id = tree;
                // What the probe sent after the server had hung up got nothing.
                if !conn.closed {
                    conn.client.send_frame(&m).await;
                }
                let wait = if step.status.as_deref() == Some("silent") {
                    SILENCE
                } else {
                    PATIENCE
                };
                let answer = if step.op == "send" {
                    let a = conn.take(mid, wait).await;
                    tickets.insert(
                        index,
                        Ticket {
                            mid,
                            async_id: a.as_ref().and_then(|a| a.async_id),
                            conn: step.conn,
                        },
                    );
                    a
                } else {
                    conn.take_final(mid, wait).await
                };
                (command, answer, conn.closed)
            }
            "cancel" => {
                let t = tickets[&step.of.expect("of")];
                let conn = live(&mut conns, t.conn);
                let next = conn.client.message_id;
                conn.client.message_id = t.mid;
                let mut m = conn.client.message(cmd::CANCEL, &[4, 0, 0, 0], false);
                conn.client.message_id = next;
                if let Some(a) = t.async_id {
                    m[16..20].copy_from_slice(&2u32.to_le_bytes());
                    m[32..40].copy_from_slice(&a.to_le_bytes());
                }
                conn.client.send_frame(&m).await;
                continue;
            }
            "final" => {
                let t = tickets[&step.of.expect("of")];
                let command = case.steps[step.of.expect("of")].cmd.expect("cmd");
                let conn = live(&mut conns, t.conn);
                let wait = if step.status.as_deref() == Some("silent") {
                    SILENCE
                } else {
                    PATIENCE
                };
                (command, conn.take(t.mid, wait).await, conn.closed)
            }
            "drop" => {
                // The client goes away without a LOGOFF: its server has seen it end before
                // the next step, as the probe waited for that.
                drop(conns.get_mut(step.conn).and_then(Option::take));
                if let Some(t) = tasks.get_mut(step.conn).and_then(Option::take) {
                    let _ = tokio::time::timeout(PATIENCE, t).await;
                }
                continue;
            }
            "notification" => {
                let conn = live(&mut conns, step.conn);
                let wait = if step.status.as_deref() == Some("silent") {
                    SILENCE
                } else {
                    PATIENCE
                };
                (18, conn.take(UNSOLICITED, wait).await, conn.closed)
            }
            other => panic!("{}: unknown step {other}", case.case),
        };
        if let (Some(h), Some(a)) = (step.new_handle, &answer)
            && a.status == 0
            && let Some(fid) = a.body.get(64..80)
        {
            handles.insert(h, fid.try_into().expect("16 bytes"));
        }
        let expected = step.status.clone().unwrap_or_default();
        let got = status_text(answer.as_ref(), closed);
        let mut difference = None;
        if expected != got {
            difference = Some(format!("status: smbd {expected}, engine {got}"));
        } else if let (Some(reference), Some(a)) = (&step.resp, &answer) {
            // A `final` step answers the request of the step it names.
            let asked = step.of.map_or(step, |i| &case.steps[i]);
            let asked = unhex(asked.body.as_deref().unwrap_or(""));
            let want = masked(command, &asked, a.status, &same_domain(unhex(reference)));
            let have = masked(command, &asked, a.status, &a.body);
            if want != have {
                difference = Some(format!(
                    "body:\n      smbd   {}\n      engine {}",
                    hex::encode(want),
                    hex::encode(have)
                ));
            }
        }
        out.checked += 1;
        let entry = KNOWN_DIFFERENCES
            .iter()
            .position(|(c, s, _)| *c == case.case && *s == name);
        out.met.extend(entry);
        let known = entry.is_some();
        match (difference, known) {
            (Some(d), false) => out.failures.push(format!("{} {name}: {d}", case.case)),
            (None, true) => out.matched_known.push(format!("{} {name}", case.case)),
            _ => {}
        }
    }
    drop(conns);
    for t in tasks.into_iter().flatten() {
        let _ = tokio::time::timeout(PATIENCE, t).await;
    }
    out
}

fn live(conns: &mut [Option<Connection>], index: usize) -> &mut Connection {
    conns
        .get_mut(index)
        .and_then(Option::as_mut)
        .expect("a connection that was not dropped")
}

/// The cases of all probe sessions.
fn fixture() -> Fixture {
    let mut all = Fixture { cases: Vec::new() };
    for name in [
        "behaviour/reference.json",
        "behaviour/session2.json",
        "behaviour/session3.json",
        "behaviour/session4.json",
        "behaviour/homes.json",
    ] {
        let p = captured::fixture_dir().join(name);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let one: Fixture =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        all.cases.extend(one.cases);
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engine_answers_the_probes_as_smbd_did() {
    let persona = Arc::new(captured::smb_persona().unwrap_or_else(|e| panic!("{e}")));
    let oplocks = persona.files.oplocks.expect("an oplock section");
    assert_eq!(oplocks.ack_timeout_ms, 35_000, "the captured break timeout");
    // The cases that let a break time out do not wait that long for it.
    let impatient = {
        let mut p = (*persona).clone();
        if let Some(o) = p.files.oplocks.as_mut() {
            o.ack_timeout_ms = 1_000;
        }
        Arc::new(p)
    };
    // `homes5_section` was taken on a host whose disk, which the volume queries report, is
    // of another size: that one value is the instance's, not the persona's.
    let other_disk = {
        let mut p = (*persona).clone();
        if let Some(h) = p.homes.as_mut() {
            h.volume.total_allocation_units = 264_212_084;
        }
        Arc::new(p)
    };
    let filter = std::env::var("RSH_SMB_CASE").unwrap_or_default();
    let mut tasks = Vec::new();
    // Cases that hang on what happens within two seconds of a write run one at a time, once
    // the others are done: beside hundreds of them a loaded machine can take longer.
    let mut timed = Vec::new();
    for case in fixture().cases {
        if !case.case.starts_with(&filter) {
            continue;
        }
        let persona = if case.case.ends_with("_timeout") {
            impatient.clone()
        } else if case.case == "homes5_section" {
            other_disk.clone()
        } else {
            persona.clone()
        };
        if case.case.starts_with("notify_write_time") {
            timed.push((case, persona));
        } else {
            tasks.push(tokio::spawn(async move { run_case(&case, persona).await }));
        }
    }
    let cases = tasks.len() + timed.len();
    let mut outcomes = Vec::new();
    for t in tasks {
        outcomes.push(t.await.unwrap_or_else(|e| panic!("{e}")));
    }
    for (case, persona) in timed {
        outcomes.push(run_case(&case, persona).await);
    }
    let mut failures = Vec::new();
    let mut checked = 0;
    let mut met = HashSet::new();
    for o in outcomes {
        checked += o.checked;
        met.extend(o.met);
        failures.extend(o.failures);
        failures.extend(
            o.matched_known
                .into_iter()
                .map(|m| format!("{m}: matches now, remove it from KNOWN_DIFFERENCES")),
        );
    }
    for (i, (case, step, _)) in KNOWN_DIFFERENCES.iter().enumerate() {
        if case.starts_with(&filter) && !met.contains(&i) {
            failures.push(format!(
                "{case} {step}: no such step, remove it from KNOWN_DIFFERENCES"
            ));
        }
    }
    eprintln!("replay: {cases} cases, {checked} answers checked");
    assert!(
        failures.is_empty(),
        "{} difference(s):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}
