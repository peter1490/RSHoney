//! What the Golden Lab reference `openssh-10.0p1` answered over SFTP and legacy SCP, replayed
//! against the engine serving the persona captured from it, and compared byte for byte.
//!
//! The captures and the script that made them are in
//! `tests/fixtures/captured-openssh-10.0p1/` (see PROVENANCE.md there). The file system here
//! mirrors the files that script set up on the reference. Two things are not compared exactly:
//! times taken during the session (within [`CLOCK_SLACK`] seconds) and the order of the
//! entries of a directory, which the reference's file system decides.

mod common;
#[path = "common/memfs.rs"]
mod memfs;
#[path = "common/reference_fs.rs"]
mod reference;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use memfs::{Entry, MemFs, Node};
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_ssh::files::{FsError, name_to_wire};
use rsh_proto_ssh::probe::{AccountPolicy, ScriptedBackend};
use rsh_proto_ssh::{SshPersona, SshServices, serve_connection};
use russh::client::{self, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg};
use serde::Deserialize;

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const SFTP: &str = include_str!("fixtures/captured-openssh-10.0p1/sftp-exchanges.json");
const SCP: &str = include_str!("fixtures/captured-openssh-10.0p1/scp-transcripts.json");
const LINKS: &str = include_str!("fixtures/captured-openssh-10.0p1/sftp-links.json");
const CLASSES: &str = include_str!("fixtures/captured-openssh-10.0p1/scp-classes.json");

use reference::{PASSWORD, USER, add_probe_files, reference_fs};

/// Seconds a time taken during the capture may differ from the replay's.
const CLOCK_SLACK: u64 = 5;

#[derive(Deserialize)]
struct SftpCapture {
    captured_at: u32,
    session: SftpSession,
    older_client: SftpSession,
    /// The files of `probes` and `endings` were set up at this time.
    probed_at: u32,
    probes: SftpSession,
    endings: Vec<Ending>,
}

/// A session sent at once, and everything that came back.
#[derive(Deserialize)]
struct Ending {
    label: String,
    send: String,
    recv: String,
    exit: u32,
}

#[derive(Deserialize)]
struct SftpSession {
    exchanges: Vec<Exchange>,
    exit: u32,
}

/// Packet bodies, without their length word.
#[derive(Deserialize)]
struct Exchange {
    label: String,
    request: String,
    reply: String,
}

#[derive(Deserialize)]
struct ScpCapture {
    captured_at: u32,
    cases: Vec<ScpCase>,
}

#[derive(Deserialize)]
struct ScpCase {
    label: String,
    command: String,
    steps: Vec<ScpStep>,
    exit: u32,
    stderr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScpStep {
    Send(String),
    Recv(String),
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn near(a: u32, b: u32) -> bool {
    u64::from(a.abs_diff(b)) <= CLOCK_SLACK
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

struct AnyHostKey;

impl client::Handler for AnyHostKey {
    type Error = russh::Error;
    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// One session channel on its own connection to the engine.
struct Session {
    channel: Channel<Msg>,
    _connection: client::Handle<AnyHostKey>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit: Option<u32>,
    closed: bool,
}

impl Session {
    async fn open(fs: Arc<MemFs>) -> Session {
        let persona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
        Session::open_as(fs, persona).await
    }

    async fn open_as(fs: Arc<MemFs>, persona: SshPersona) -> Session {
        let persona = Arc::new(persona);
        let accounts = vec![(USER.to_owned(), PASSWORD.to_owned())];
        let env = Arc::new(TestEnv::new(u64::from(fs.host.now), 7));
        let handler = Arc::new(
            SshServices::new(
                common::host_keys(),
                Arc::new(AccountPolicy::new(accounts)),
                Arc::new(ScriptedBackend),
            )
            .with_file_system(fs.clone())
            .with_file_sink(fs),
        );
        let (near_end, far_end) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = serve_connection(far_end, ConnInfo::for_test(), persona, handler, env).await;
        });
        let config = Arc::new(client::Config::default());
        let mut connection = client::connect_stream(config, near_end, AnyHostKey)
            .await
            .expect("key exchange");
        let auth = connection
            .authenticate_password(USER, PASSWORD)
            .await
            .expect("authentication");
        assert!(auth.success(), "{auth:?}");
        let channel = connection.channel_open_session().await.expect("channel");
        Session {
            channel,
            _connection: connection,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit: None,
            closed: false,
        }
    }

    async fn send(&mut self, data: &[u8]) {
        // A channel the server has closed takes nothing more, as a finished `ssh` would.
        let _ = self.channel.data(data).await;
    }

    async fn receive(&mut self, what: &str) {
        let message = tokio::time::timeout(Duration::from_secs(10), self.channel.wait())
            .await
            .unwrap_or_else(|_| panic!("{what}: nothing from the server, {:?}", self.stdout));
        match message {
            Some(ChannelMsg::Data { data }) => self.stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                self.stderr.extend_from_slice(&data);
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => self.exit = Some(exit_status),
            Some(ChannelMsg::Close) | None => self.closed = true,
            Some(_) => {}
        }
    }

    /// The next `n` bytes of standard output.
    async fn take(&mut self, n: usize, what: &str) -> Vec<u8> {
        while self.stdout.len() < n {
            assert!(
                !self.closed,
                "{what}: closed with only {:?}",
                String::from_utf8_lossy(&self.stdout)
            );
            self.receive(what).await;
        }
        self.stdout.drain(..n).collect()
    }

    async fn finish(&mut self, what: &str) {
        let _ = self.channel.eof().await;
        while !self.closed {
            self.receive(what).await;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SFTP
// ---------------------------------------------------------------------------------------------

/// `ATTRS` as sent: the flag word and the fields it announces.
#[derive(Debug, Clone)]
struct Attrs {
    flags: u32,
    size: Option<u64>,
    ids: Option<(u32, u32)>,
    mode: Option<u32>,
    times: Option<(u32, u32)>,
}

impl Attrs {
    fn matches(&self, other: &Attrs) -> bool {
        let times = match (self.times, other.times) {
            (Some(a), Some(b)) => near(a.0, b.0) && near(a.1, b.1),
            (a, b) => a == b,
        };
        times
            && (self.flags, self.size, self.ids, self.mode)
                == (other.flags, other.size, other.ids, other.mode)
    }
}

struct Body<'a>(&'a [u8]);

impl Body<'_> {
    fn bytes(&mut self, n: usize) -> &[u8] {
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.bytes(4).try_into().expect("4 bytes"))
    }

    fn string(&mut self) -> String {
        let n = self.u32() as usize;
        String::from_utf8_lossy(self.bytes(n)).into_owned()
    }

    fn attrs(&mut self) -> Attrs {
        let flags = self.u32();
        assert_eq!(
            flags & !0xf,
            0,
            "attribute flags the reference does not use"
        );
        let size = (flags & 1 != 0)
            .then(|| u64::from_be_bytes(self.bytes(8).try_into().expect("8 bytes")));
        let ids = (flags & 2 != 0).then(|| (self.u32(), self.u32()));
        let mode = (flags & 4 != 0).then(|| self.u32());
        let times = (flags & 8 != 0).then(|| (self.u32(), self.u32()));
        Attrs {
            flags,
            size,
            ids,
            mode,
            times,
        }
    }
}

/// The request id and entries of a `NAME` reply, sorted by name.
fn names(reply: &[u8]) -> (u32, Vec<(String, String, Attrs)>) {
    let mut body = Body(&reply[1..]);
    let id = body.u32();
    let count = body.u32();
    let mut entries: Vec<_> = (0..count)
        .map(|_| (body.string(), body.string(), body.attrs()))
        .collect();
    assert!(body.0.is_empty(), "bytes after the last entry");
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    (id, entries)
}

fn assert_entries(label: &str, got: &[(String, String, Attrs)], want: &[(String, String, Attrs)]) {
    let listed = |e: &[(String, String, Attrs)]| -> Vec<String> {
        e.iter().map(|(n, l, _)| format!("{n} | {l}")).collect()
    };
    assert_eq!(listed(got), listed(want), "{label}");
    for ((name, _, a), (_, _, b)) in got.iter().zip(want) {
        assert!(a.matches(b), "{label}: {name}: {a:?}, reference {b:?}");
    }
}

fn assert_reply(label: &str, got: &[u8], want: &[u8]) {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match (got.first(), want.first()) {
        (Some(104), Some(104)) => {
            let ((id, got), (want_id, want)) = (names(got), names(want));
            assert_eq!(id, want_id, "{label}");
            assert_entries(label, &got, &want);
        }
        (Some(105), Some(105)) => {
            let (mut got, mut want) = (Body(&got[1..]), Body(&want[1..]));
            assert_eq!(got.u32(), want.u32(), "{label}");
            let (got, want) = (got.attrs(), want.attrs());
            assert!(got.matches(&want), "{label}: {got:?}, reference {want:?}");
        }
        _ => assert_eq!(hex(got), hex(want), "{label}"),
    }
}

async fn packet(session: &mut Session, label: &str) -> Vec<u8> {
    let head = session.take(4, label).await;
    let n = u32::from_be_bytes(head.try_into().expect("4 bytes")) as usize;
    session.take(n, label).await
}

async fn replay_sftp(fs: Arc<MemFs>, capture: &SftpSession) {
    let mut session = Session::open(fs).await;
    session
        .channel
        .request_subsystem(true, "sftp")
        .await
        .expect("subsystem");

    // The hundred-and-twenty-file listing comes in two batches whose split depends on the
    // order of the files: the batches' sizes are compared as they come, their entries as one.
    let mut listed = (Vec::new(), Vec::new());
    for exchange in &capture.exchanges {
        let label = exchange.label.as_str();
        let request = unhex(&exchange.request);
        let mut framed = u32::try_from(request.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&request);
        session.send(&framed).await;
        let want = unhex(&exchange.reply);
        if want.is_empty() {
            continue;
        }
        let got = packet(&mut session, label).await;
        if label == "readdir many" || label == "readdir many second" {
            let ((id, got), (want_id, want)) = (names(&got), names(&want));
            assert_eq!((id, got.len()), (want_id, want.len()), "{label}");
            listed.0.extend(got);
            listed.1.extend(want);
            if label == "readdir many second" {
                listed.0.sort_by(|a, b| a.0.cmp(&b.0));
                listed.1.sort_by(|a, b| a.0.cmp(&b.0));
                assert_entries(label, &listed.0, &listed.1);
            }
        } else {
            assert_reply(label, &got, &want);
        }
    }
    session.finish("end of the sftp session").await;
    assert!(session.stdout.is_empty(), "{:?}", session.stdout);
    assert_eq!(session.exit, Some(capture.exit));
}

#[tokio::test]
async fn sftp_probes_match_the_reference() {
    let capture: SftpCapture = serde_json::from_str(SFTP).expect("capture");
    assert!(capture.probes.exchanges.len() > 90);
    replay_sftp(probe_fs(capture.probed_at), &capture.probes).await;
}

#[tokio::test]
async fn sftp_sessions_end_as_on_the_reference() {
    let capture: SftpCapture = serde_json::from_str(SFTP).expect("capture");
    assert_eq!(capture.endings.len(), 4);
    for ending in &capture.endings {
        let label = ending.label.as_str();
        let mut session = Session::open(probe_fs(capture.probed_at)).await;
        session
            .channel
            .request_subsystem(true, "sftp")
            .await
            .expect("subsystem");
        session.send(&unhex(&ending.send)).await;
        let want = unhex(&ending.recv);
        let got = session.take(want.len(), label).await;
        assert_eq!(got, want, "{label}");
        session.finish(label).await;
        assert!(session.stdout.is_empty(), "{label}: {:?}", session.stdout);
        assert_eq!(session.exit, Some(ending.exit), "{label}");
    }
}

#[tokio::test]
async fn sftp_replies_match_the_reference() {
    let capture: SftpCapture = serde_json::from_str(SFTP).expect("capture");
    assert!(capture.session.exchanges.len() > 100);
    replay_sftp(reference_fs(capture.captured_at), &capture.session).await;
    replay_sftp(reference_fs(capture.captured_at), &capture.older_client).await;
}

// ---------------------------------------------------------------------------------------------
// Hard links
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LinkCapture {
    captured_at: u32,
    /// The reference's `fs.protected_hardlinks`.
    protected_hardlinks: u32,
    session: SftpSession,
}

/// What capture_more.py set up for the hard links, at the time `now`.
fn link_fs(now: u32) -> Arc<MemFs> {
    let fs = reference_fs(now);
    let entry = |path: &str, node: Node, mode: u32, uid: u32| {
        let mut e = Entry::new(node, mode);
        (e.atime, e.mtime, e.uid, e.gid) = (now, now, uid, uid);
        if uid == 1000 {
            e.owner = USER;
        }
        fs.insert(path, e);
    };
    let file = |data: &str| Node::File(data.as_bytes().to_vec());
    let link = |target: &str| Node::Link(target.to_owned());
    let links = "/home/jsmith/links";
    entry(links, Node::Dir, 0o755, 1000);
    entry(&format!("{links}/dir"), Node::Dir, 0o755, 1000);
    entry(&format!("{links}/own"), file("own"), 0o644, 1000);
    entry(&format!("{links}/to-own"), link("own"), 0o777, 1000);
    entry(
        &format!("{links}/to-passwd"),
        link("/etc/passwd"),
        0o777,
        1000,
    );
    for dir in ["/usr", "/usr/bin", "/srv", "/proc"] {
        entry(dir, Node::Dir, 0o755, 0);
    }
    entry(
        "/etc/passwd",
        file("root:x:0:0:root:/root:/bin/bash\n"),
        0o644,
        0,
    );
    entry("/usr/bin/passwd", file("elf"), 0o4755, 0);
    entry("/bin", link("usr/bin"), 0o777, 0);
    entry("/srv/rsh-shared", file("x"), 0o666, 0);
    entry("/proc/version", file("Linux\n"), 0o444, 0);
    fs
}

#[tokio::test]
async fn sftp_hard_links_match_the_reference() {
    let capture: LinkCapture = serde_json::from_str(LINKS).expect("capture");
    assert_eq!(capture.protected_hardlinks, 1);
    assert!(capture.session.exchanges.len() > 35);
    let persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    assert!(persona.sftp.as_ref().is_some_and(|s| s.protected_hardlinks));
    replay_sftp(link_fs(capture.captured_at), &capture.session).await;
}

// ---------------------------------------------------------------------------------------------
// SCP
// ---------------------------------------------------------------------------------------------

/// A `T` line matches when its two times do, within the clock's slack.
fn assert_scp(label: &str, got: &[u8], want: &[u8]) {
    let times = |line: &[u8]| -> Option<(u32, u32)> {
        let text = std::str::from_utf8(line).ok()?.strip_prefix('T')?;
        let fields: Vec<&str> = text.trim_end().split(' ').collect();
        Some((fields.first()?.parse().ok()?, fields.get(2)?.parse().ok()?))
    };
    match (times(got), times(want)) {
        (Some(a), Some(b)) => assert!(near(a.0, b.0) && near(a.1, b.1), "{label}: {a:?} {b:?}"),
        _ => assert_eq!(
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want),
            "{label}"
        ),
    }
}

async fn replay_scp(fs: Arc<MemFs>, case: &ScpCase) {
    let label = case.label.as_str();
    let mut session = Session::open(fs).await;
    session
        .channel
        .exec(true, case.command.as_bytes())
        .await
        .expect("exec");
    for step in &case.steps {
        match step {
            ScpStep::Send(data) => session.send(&unhex(data)).await,
            ScpStep::Recv(data) => {
                let want = unhex(data);
                let got = session.take(want.len(), label).await;
                assert_scp(label, &got, &want);
            }
        }
    }
    session.finish(label).await;
    assert_eq!(String::from_utf8_lossy(&session.stdout), "", "{label}");
    assert_eq!(session.exit, Some(case.exit), "{label}");
    let stderr = String::from_utf8_lossy(&session.stderr).replace("\r\n", "\n");
    assert_eq!(stderr, case.stderr, "{label}");
}

#[tokio::test]
async fn scp_transcripts_match_the_reference() {
    let capture: ScpCapture = serde_json::from_str(SCP).expect("capture");
    assert!(capture.cases.len() > 40);
    // One file system for all cases, as on the reference: reading a file in one case shows
    // in the access time a later one reports.
    let fs = reference_fs(capture.captured_at);
    for case in &capture.cases {
        replay_scp(fs.clone(), case).await;
        for made in ["put", "tree", "timed", "nope", "x"] {
            fs.forget(&format!("/home/jsmith/cap/{made}"));
        }
    }
}

#[derive(Deserialize)]
struct ClassCapture {
    captured_at: u32,
    /// The files of the directory the patterns name.
    names: Vec<String>,
    cases: Vec<ScpCase>,
}

/// Bracket expressions, as the reference's shell expands them for `scp -f`.
#[tokio::test]
async fn scp_bracket_patterns_match_the_reference() {
    let capture: ClassCapture = serde_json::from_str(CLASSES).expect("capture");
    assert!(capture.cases.len() >= 39);
    let fs = reference_fs(capture.captured_at);
    let now = capture.captured_at;
    let entry = |path: String, node: Node, mode: u32| {
        let mut e = Entry::new(node, mode);
        (e.atime, e.mtime, e.uid, e.gid, e.owner) = (now, now, 1000, 1000, USER);
        fs.insert(&path, e);
    };
    entry("/home/jsmith/cls".to_owned(), Node::Dir, 0o755);
    for name in &capture.names {
        let content = Node::File(b"n".to_vec());
        entry(format!("/home/jsmith/cls/{name}"), content, 0o644);
    }
    for case in &capture.cases {
        replay_scp(fs.clone(), case).await;
    }
}

/// A command's wildcards are bounded as a whole, not word by word, and the runtime's other
/// tasks run while they are expanded. Counted in work done, not in time.
#[tokio::test]
async fn the_wildcards_of_one_command_share_one_budget() {
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/wide", Node::Dir);
    for dir in 0..40 {
        fs.put(&format!("/tmp/wide/d{dir:02}"), Node::Dir);
        for file in 0..50 {
            fs.put(
                &format!("/tmp/wide/d{dir:02}/f{file:02}"),
                Node::File(Vec::new()),
            );
        }
    }
    let ticking = fs.clone();
    let ticker = tokio::spawn(async move {
        loop {
            ticking.ticks.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    // Enough for one word (41 directories, 2040 names), not for two. The answer at the
    // limit is the persona's.
    let persona = with_expansion_steps(3000);
    let mut session = Session::open_as(fs.clone(), persona).await;
    let command = "scp -f /tmp/wide/*/*zz /tmp/wide/*/*yy /tmp/wide/*/*xx /tmp/wide/d00/f00";
    session
        .channel
        .exec(true, command.as_bytes())
        .await
        .expect("exec");
    session.send(&[0]).await;
    // The first word is expanded and matches nothing; the others are past the budget; a
    // word without a wildcard needs none.
    let lines = "\x01scp: /tmp/wide/*/*zz: No such file or directory\n\
                 \x01scp: /tmp/wide/*/*yy: Permission denied\n\
                 \x01scp: /tmp/wide/*/*xx: Permission denied\n\
                 C0644 0 f00\n";
    let got = session.take(lines.len(), "the errors").await;
    assert_eq!(String::from_utf8_lossy(&got), lines);
    session.finish("wildcards").await;
    ticker.abort();
    let listings = fs.listings.lock().unwrap().clone();
    let names: usize = listings.iter().map(|(names, _)| names).sum();
    // The budget, and no more than the listing that went past it.
    assert!(names <= 3000 + 50, "{names} names listed");
    assert!(listings.len() <= 62, "{} listings", listings.len());
    let mut ticks: Vec<usize> = listings.iter().map(|(_, ticks)| *ticks).collect();
    ticks.dedup();
    // Without yielding, every listing would see the same count.
    assert!(ticks.len() >= 4, "other tasks ran {} times", ticks.len());
}

/// The captured persona with a budget of `steps` for the wildcards of one command. What it
/// answers at the limit is set apart from what a word that matches nothing gets.
fn with_expansion_steps(steps: u64) -> SshPersona {
    let mut persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    let scp = persona.scp.as_mut().expect("scp");
    scp.limits.max_expansion_steps = steps;
    scp.expansion_limit_error = FsError::PermissionDenied;
    persona
}

/// Everything `scp -f <words>` sends when every answer it waits for is given at once.
async fn downloaded(fs: Arc<MemFs>, persona: SshPersona, words: &str) -> String {
    let mut session = Session::open_as(fs, persona).await;
    session
        .channel
        .exec(true, format!("scp -f {words}"))
        .await
        .expect("exec");
    session.send(&[0; 64]).await;
    session.finish("download").await;
    String::from_utf8_lossy(&session.stdout).into_owned()
}

/// A name costs what matching it takes, not one step: a pattern that is walked again from
/// every place in a name uses the budget up, though each name alone is within it.
#[tokio::test]
async fn matching_a_name_costs_what_it_takes() {
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/long", Node::Dir);
    for i in 0..10 {
        let name = format!("{}{i}", "a".repeat(60));
        fs.put(&format!("/tmp/long/{name}"), Node::File(Vec::new()));
    }
    // Some 1 000 comparisons for each name: about 30 steps of 32.
    let word = format!("/tmp/long/*{}b", "a".repeat(30));
    for (steps, reason) in [
        (100, "Permission denied"),
        (1000, "No such file or directory"),
    ] {
        let got = downloaded(fs.clone(), with_expansion_steps(steps), &word).await;
        assert_eq!(got, format!("\x01scp: {word}: {reason}\n"), "{steps}");
    }
}

/// A name that a pattern cannot fit is cheap, however long the pattern.
#[tokio::test]
async fn a_long_pattern_is_not_paid_for_again_with_every_name() {
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/few", Node::Dir);
    for i in 0..10 {
        fs.put(&format!("/tmp/few/f{i}"), Node::File(Vec::new()));
    }
    let word = format!("/tmp/few/{}x", "[".repeat(1000));
    // Reading the pattern is some 30 steps, once; each of the ten names one more.
    for (steps, reason) in [
        (100, "No such file or directory"),
        (20, "Permission denied"),
    ] {
        let got = downloaded(fs.clone(), with_expansion_steps(steps), &word).await;
        assert_eq!(got, format!("\x01scp: {word}: {reason}\n"), "{steps}");
    }
}

/// Looking up what follows the last wildcard costs what it reads.
#[tokio::test]
async fn a_lookup_costs_what_the_word_is_long() {
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/many", Node::Dir);
    for dir in 0..10 {
        fs.put(&format!("/tmp/many/d{dir}"), Node::Dir);
        fs.put(&format!("/tmp/many/d{dir}/x"), Node::File(Vec::new()));
    }
    let short = downloaded(fs.clone(), with_expansion_steps(400), "/tmp/many/*/x").await;
    assert_eq!(short, "C0644 0 x\n\0".repeat(10));
    // The same ten files through a tail of 3 000 characters: some 95 steps each.
    let word = format!("/tmp/many/*/{}x", "./".repeat(1500));
    let long = downloaded(fs, with_expansion_steps(400), &word).await;
    assert_eq!(long, format!("\x01scp: {word}: Permission denied\n"));
}

/// Braces that would make too much are left as written: one word, not hundreds of long ones.
#[tokio::test]
async fn braces_are_expanded_only_as_far_as_the_work_allowed() {
    let fs = Arc::new(MemFs::new());
    let word = format!("{}{}", "{a,b}".repeat(8), "{".repeat(2000));
    let persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    let got = downloaded(fs, persona, &word).await;
    assert_eq!(got.matches("\x01scp: ").count(), 1, "{} bytes", got.len());
    assert!(got.starts_with(&format!("\x01scp: {word}: ")), "{got}");
}

/// A path of very many names is looked up one name at a time, and lets other tasks run.
#[tokio::test]
async fn walking_a_long_path_lets_other_tasks_run() {
    let fs = Arc::new(MemFs::new());
    let mut dir = "/tmp".to_owned();
    for _ in 0..300 {
        dir.push_str("/d");
        fs.put(&dir, Node::Dir);
    }
    let ticking = fs.clone();
    let ticker = tokio::spawn(async move {
        loop {
            ticking.ticks.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    let mut c = Client::open(fs.clone()).await;
    fs.stats.lock().unwrap().clear();
    let got = c.path(REALPATH, &format!("{dir}/..")).await;
    ticker.abort();
    let parent = dir.strip_suffix("/d").expect("a parent");
    assert_eq!(got, Reply::Name(vec![parent.as_bytes().to_vec()]));
    let mut seen = fs.stats.lock().unwrap().clone();
    assert!(seen.len() >= 300, "{} lookups", seen.len());
    // Without yielding, every lookup would see the same count.
    seen.dedup();
    assert!(seen.len() >= 2, "no other task ran during the walk");
}

/// A wildcard makes no more words than a command may send files.
#[tokio::test]
async fn a_wildcard_makes_no_more_words_than_files_may_be_sent() {
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/many", Node::Dir);
    for dir in 0..10 {
        fs.put(&format!("/tmp/many/d{dir}"), Node::Dir);
        fs.put(&format!("/tmp/many/d{dir}/x"), Node::File(Vec::new()));
    }
    let mut persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    persona.scp.as_mut().expect("scp").limits.max_files = 3;
    let mut session = Session::open_as(fs, persona).await;
    session
        .channel
        .exec(true, "scp -f /tmp/many/*/x")
        .await
        .expect("exec");
    // Every answer at once: the server reads them as it goes.
    session.send(&[0; 16]).await;
    session.finish("wildcard").await;
    // Three files, and nothing about a fourth.
    let sent = String::from_utf8_lossy(&session.stdout).into_owned();
    assert_eq!(sent, "C0644 0 x\n\0".repeat(3));
    assert_eq!(session.exit, Some(0));
}

// ---------------------------------------------------------------------------------------------
// SFTP beyond the capture: answers seen on the same reference in raw probes (PROVENANCE.md)
// ---------------------------------------------------------------------------------------------

const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const FSTAT: u8 = 8;
const SETSTAT: u8 = 9;
const FSETSTAT: u8 = 10;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const READLINK: u8 = 19;
const SYMLINK: u8 = 20;
const EXTENDED: u8 = 200;

fn word(n: u32) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

fn long(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

fn string(s: impl AsRef<[u8]>) -> Vec<u8> {
    let mut out = word(u32::try_from(s.as_ref().len()).expect("short"));
    out.extend_from_slice(s.as_ref());
    out
}

/// What a reply says.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Status(u32, String),
    Handle(Vec<u8>),
    Data(Vec<u8>),
    Name(Vec<Vec<u8>>),
    /// Size and permissions.
    Attrs(Option<u64>, Option<u32>),
}

fn status(code: u32) -> Reply {
    let text = [
        "Success",
        "End of file",
        "No such file",
        "Permission denied",
        "Failure",
        "Bad message",
    ];
    Reply::Status(code, text[code as usize].to_owned())
}

fn reply(packet: &[u8]) -> Reply {
    let mut r = Body(&packet[5..]);
    match packet[0] {
        101 => Reply::Status(r.u32(), r.string()),
        102 => {
            let n = r.u32() as usize;
            Reply::Handle(r.bytes(n).to_vec())
        }
        103 => {
            let n = r.u32() as usize;
            Reply::Data(r.bytes(n).to_vec())
        }
        104 => Reply::Name(
            (0..r.u32())
                .map(|_| {
                    let n = r.u32() as usize;
                    let name = r.bytes(n).to_vec();
                    let n = r.u32() as usize;
                    r.bytes(n);
                    r.attrs();
                    name
                })
                .collect(),
        ),
        105 => {
            let a = r.attrs();
            Reply::Attrs(a.size, a.mode)
        }
        other => panic!("reply type {other}"),
    }
}

struct Client {
    session: Session,
    next: u32,
}

impl Client {
    async fn open(fs: Arc<MemFs>) -> Client {
        let persona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
        Client::open_as(fs, persona).await
    }

    async fn open_as(fs: Arc<MemFs>, persona: SshPersona) -> Client {
        let session = Session::open_as(fs, persona).await;
        session
            .channel
            .request_subsystem(true, "sftp")
            .await
            .expect("subsystem");
        let mut client = Client { session, next: 0 };
        client.frame(&[&[1], &word(3)[..]].concat()).await;
        assert_eq!(packet(&mut client.session, "VERSION").await[0], 2);
        client
    }

    async fn frame(&mut self, body: &[u8]) {
        self.session.send(&string(body)).await;
    }

    async fn ask(&mut self, kind: u8, fields: &[Vec<u8>]) -> Reply {
        self.next += 1;
        let body = [vec![kind], word(self.next), fields.concat()].concat();
        self.frame(&body).await;
        reply(&packet(&mut self.session, "reply").await)
    }

    async fn path(&mut self, kind: u8, path: &str) -> Reply {
        self.ask(kind, &[string(path)]).await
    }

    async fn file(&mut self, path: &str, flags: u32) -> Vec<u8> {
        match self.ask(OPEN, &[string(path), word(flags), word(0)]).await {
            Reply::Handle(h) => h,
            other => panic!("open {path}: {other:?}"),
        }
    }

    async fn read(&mut self, handle: &[u8], offset: u64, len: u32) -> Reply {
        self.ask(READ, &[string(handle), long(offset), word(len)])
            .await
    }

    async fn write(&mut self, handle: &[u8], offset: u64, data: &str) -> Reply {
        self.ask(WRITE, &[string(handle), long(offset), string(data)])
            .await
    }

    async fn close(&mut self, handle: &[u8]) -> Reply {
        self.ask(CLOSE, &[string(handle)]).await
    }

    async fn extension(&mut self, name: &str, fields: &[Vec<u8>]) -> Reply {
        let mut all = vec![string(name)];
        all.extend_from_slice(fields);
        self.ask(EXTENDED, &all).await
    }
}

/// The files of the probe session, as capture_files.py set them up at `now`.
fn probe_fs(now: u32) -> Arc<MemFs> {
    let fs = reference_fs(now);
    add_probe_files(&fs, now);
    fs
}

/// The same for the tests that look at what the file system and the sink got.
const PROBED: u32 = 1_767_225_600;

fn data(text: &str) -> Reply {
    Reply::Data(text.as_bytes().to_vec())
}

/// What the open directory handles have still to send is bounded for the connection.
#[tokio::test]
async fn pending_listings_share_one_budget() {
    const OPENDIR: u8 = 11;
    const READDIR: u8 = 12;
    let fs = Arc::new(MemFs::new());
    fs.put("/tmp/long", Node::Dir);
    for n in 0..100 {
        let name = format!("{n:03}{}", "x".repeat(200));
        fs.put(&format!("/tmp/long/{name}"), Node::File(Vec::new()));
    }
    let mut persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    // One listing of this directory fits, two do not.
    persona.limits.max_buffered_listings = 60_000;
    persona.sftp.as_mut().expect("sftp").readdir_batch = 40;
    let mut client = Client::open_as(fs, persona).await;
    let mut handles = Vec::new();
    for _ in 0..3 {
        match client.path(OPENDIR, "/tmp/long").await {
            Reply::Handle(h) => handles.push(string(h)),
            other => panic!("{other:?}"),
        }
    }
    let listed = |r: &Reply| matches!(r, Reply::Name(names) if !names.is_empty());
    let [first, second, third] = [&handles[0], &handles[1], &handles[2]];
    let reply = client.ask(READDIR, std::slice::from_ref(first)).await;
    assert!(listed(&reply), "{reply:?}");
    let reply = client.ask(READDIR, std::slice::from_ref(second)).await;
    assert_eq!(reply, status(4));
    // Sent to the last entry, the first gives its share back, open as it still is.
    loop {
        let reply = client.ask(READDIR, std::slice::from_ref(first)).await;
        if reply == status(1) {
            break;
        }
        assert!(listed(&reply), "{reply:?}");
    }
    let reply = client.ask(READDIR, std::slice::from_ref(second)).await;
    assert!(listed(&reply), "{reply:?}");
    let reply = client.ask(READDIR, std::slice::from_ref(third)).await;
    assert_eq!(reply, status(4));
    // So does closing a handle with entries left.
    assert_eq!(
        client.ask(CLOSE, std::slice::from_ref(second)).await,
        status(0)
    );
    let reply = client.ask(READDIR, std::slice::from_ref(third)).await;
    assert!(listed(&reply), "{reply:?}");
}

#[tokio::test]
async fn an_open_handle_stays_with_its_file() {
    let fs = probe_fs(PROBED);
    let mut c = Client::open(fs.clone()).await;
    let h = c.file("ten", 1).await;
    let moved = c.ask(RENAME, &[string("ten"), string("ten2")]).await;
    assert_eq!(moved, status(0));
    assert_eq!(c.read(&h, 0, 20).await, data("0123456789"));
    assert_eq!(c.path(REMOVE, "ten2").await, status(0));
    assert_eq!(c.read(&h, 4, 3).await, data("456"));
    let held = c.ask(FSTAT, &[string(&h)]).await;
    assert!(matches!(held, Reply::Attrs(Some(10), _)), "{held:?}");
    // Its old name is another file's by now: the handle's requests do not reach it.
    fs.put("/home/jsmith/ten2", Node::File(b"new".to_vec()));
    let mode = [word(4), word(0o600)].concat();
    assert_eq!(c.ask(FSETSTAT, &[string(&h), mode]).await, status(0));
    assert_eq!(fs.get("/home/jsmith/ten2").expect("new").mode, 0o644);
    assert_eq!(c.close(&h).await, status(0));

    // What is written to a removed file is recorded and puts nothing back. The handle is
    // open for reading too: one open for writing only is refused, as the capture shows.
    let h = c.file("gone", 0x1b).await;
    assert_eq!(c.write(&h, 0, "a").await, status(0));
    assert_eq!(c.path(REMOVE, "gone").await, status(0));
    assert_eq!(c.write(&h, 1, "b").await, status(0));
    assert_eq!(c.read(&h, 0, 5).await, data("ab"));
    let held = c.ask(FSTAT, &[string(&h)]).await;
    assert!(matches!(held, Reply::Attrs(Some(2), _)), "{held:?}");
    assert_eq!(c.close(&h).await, status(0));
    assert_eq!(c.path(STAT, "gone").await, status(2));
    let last = fs.uploads.lock().unwrap().last().cloned().expect("upload");
    assert!(last.unlinked, "{last:?}");
    assert_eq!(&last.data[..], b"ab");
}

#[tokio::test]
async fn what_is_being_uploaded_shows_at_once() {
    let fs = probe_fs(PROBED);
    let mut c = Client::open(fs.clone()).await;
    let w = c.file("ten", 0x1a).await;
    let now = c.path(STAT, "ten").await;
    assert!(matches!(now, Reply::Attrs(Some(0), _)), "{now:?}");
    let r = c.file("ten", 1).await;
    assert_eq!(c.read(&r, 0, 20).await, status(1));
    assert_eq!(c.write(&w, 0, "abc").await, status(0));
    let now = c.path(LSTAT, "ten").await;
    assert!(matches!(now, Reply::Attrs(Some(3), _)), "{now:?}");
    assert_eq!(c.read(&r, 0, 20).await, data("abc"));
    let mode = [word(4), word(0o640)].concat();
    assert_eq!(c.ask(FSETSTAT, &[string(&w), mode]).await, status(0));
    let now = c.ask(FSTAT, &[string(&w)]).await;
    assert_eq!(now, Reply::Attrs(Some(3), Some(0o100_640)));
}

#[tokio::test]
async fn an_open_for_reading_creates_and_empties() {
    let fs = probe_fs(PROBED);
    let mut c = Client::open(fs.clone()).await;
    // CREAT alone, then TRUNC alone.
    let h = c.file("made", 0x8).await;
    assert_eq!(c.write(&h, 0, "x").await, status(2));
    assert_eq!(c.close(&h).await, status(0));
    assert_eq!(fs.data("/home/jsmith/made"), Some(Vec::new()));
    let h = c.file("ten", 0x10).await;
    assert_eq!(c.read(&h, 0, 5).await, status(1));
    assert_eq!(fs.data("/home/jsmith/ten"), Some(Vec::new()));
    let exclusive = c.ask(OPEN, &[string("ten"), word(0x28), word(0)]).await;
    assert_eq!(exclusive, status(4));
}

#[tokio::test]
async fn copy_data_keeps_quiet_about_the_last_piece() {
    let fs = probe_fs(PROBED);
    let mut c = Client::open(fs.clone()).await;
    let ten = c.file("ten", 1).await;
    let other = c.file("notes", 0x1a).await;
    let writer = c.file("copy", 0x1a).await;
    let reader = c.file("cap/notes.txt", 1).await;
    let copy = |from: &[u8], at: u64, len: u64, to: &[u8]| {
        [string(from), long(at), long(len), string(to), long(0)]
    };
    // Past the end, from a handle not open for reading, into one not open for writing: not a
    // word while 64 KiB or less is to be moved.
    for (from, at, to) in [
        (&ten, 100, &writer),
        (&other, 0, &writer),
        (&ten, 0, &reader),
    ] {
        let short = c.extension("copy-data", &copy(from, at, 65_536, to)).await;
        assert_eq!(short, status(0));
    }
    let past = c
        .extension("copy-data", &copy(&ten, 10, 65_537, &writer))
        .await;
    assert_eq!(past, status(1));
    let unreadable = c.extension("copy-data", &copy(&other, 0, 0, &writer)).await;
    assert_eq!(unreadable, status(2));
    let unwritable = c
        .extension("copy-data", &copy(&ten, 0, 65_537, &reader))
        .await;
    assert_eq!(unwritable, status(2));
    let onto_itself = c.extension("copy-data", &copy(&ten, 0, 5, &ten)).await;
    assert_eq!(onto_itself, status(4));
    let whole = c.extension("copy-data", &copy(&ten, 2, 0, &writer)).await;
    assert_eq!(whole, status(0));
    assert_eq!(c.close(&writer).await, status(0));
    assert_eq!(fs.data("/home/jsmith/copy"), Some(b"23456789".to_vec()));
}

#[tokio::test]
async fn paths_are_followed_as_the_reference_follows_them() {
    let mut c = Client::open(probe_fs(PROBED)).await;
    let name = |p: &str| Reply::Name(vec![p.as_bytes().to_vec()]);
    // The server's own realpath: `.` means nothing, `..` drops a name of any kind.
    for (path, real) in [
        ("ten/.", "/home/jsmith/ten"),
        ("ten/..", "/home/jsmith"),
        ("ten/", "/home/jsmith/ten"),
        ("dlink/..", "/home/jsmith/d"),
        ("flink/..", "/home/jsmith"),
    ] {
        assert_eq!(c.path(REALPATH, path).await, name(real), "{path}");
    }
    for path in ["nope/.", "nope/..", "nope/", "ten/x"] {
        assert_eq!(c.path(REALPATH, path).await, status(2), "{path}");
    }
    // The system's: `.` and `..` take a directory.
    for path in ["ten/.", "ten/..", "flink/..", "nope/../ten", "ten/"] {
        assert_eq!(c.path(STAT, path).await, status(2), "{path}");
    }
    let through = c.path(LSTAT, "dlink/.").await;
    assert_eq!(through, Reply::Attrs(Some(4096), Some(0o040_755)));
    assert_eq!(c.path(REMOVE, "ten/").await, status(2));
    assert_eq!(c.path(RMDIR, "d/sub/.").await, status(5));
    let made = c.ask(MKDIR, &[string("new/."), word(0)]).await;
    assert_eq!(made, status(2));
    let nowhere = c.ask(SYMLINK, &[string(""), string("s")]).await;
    assert_eq!(nowhere, status(2));
    assert_eq!(c.path(READLINK, "dlink/").await, status(5));
    // Nothing to set on nothing is no failure.
    let none = c.ask(SETSTAT, &[string("nope"), word(0)]).await;
    assert_eq!(none, status(0));
    let mode = [word(4), word(0o600)].concat();
    let link = c
        .extension("lsetstat@openssh.com", &[string("flink"), mode])
        .await;
    assert_eq!(link, status(4));
    let kept = c.path(STAT, "ten").await;
    assert_eq!(kept, Reply::Attrs(Some(10), Some(0o100_644)));
}

#[tokio::test]
async fn names_that_are_not_utf8_come_back_as_sent() {
    let fs = probe_fs(PROBED);
    let mut c = Client::open(fs.clone()).await;
    // Two bytes that are not UTF-8, and a character that stands for a byte inside the engine.
    let raw: &[u8] = b"n\xff\xfe\xf4\x8f\xbf\xbf";
    let h = match c.ask(OPEN, &[string(raw), word(0x1a), word(0)]).await {
        Reply::Handle(h) => h,
        other => panic!("{other:?}"),
    };
    assert_eq!(c.close(&h).await, status(0));
    let real = [&b"/home/jsmith/"[..], raw].concat();
    let back = c.ask(REALPATH, &[string(raw)]).await;
    assert_eq!(back, Reply::Name(vec![real.clone()]));
    let held = fs.uploads.lock().unwrap().last().cloned().expect("upload");
    assert_eq!(&name_to_wire(&held.path)[..], &real[..]);
}

#[tokio::test]
async fn other_users_homes_come_from_the_password_file() {
    let mut c = Client::open(probe_fs(PROBED)).await;
    let expand = "expand-path@openssh.com";
    let root = c.extension(expand, &[string("~root")]).await;
    assert_eq!(root, Reply::Name(vec![b"/root".to_vec()]));
    let nobody = c.extension(expand, &[string("~nosuch")]).await;
    assert_eq!(nobody, Reply::Status(2, "no such user".to_owned()));
    let root = c.extension("home-directory", &[string("root")]).await;
    assert_eq!(root, Reply::Name(vec![b"/root".to_vec()]));
    let nobody = c.extension("home-directory", &[string("nosuch")]).await;
    assert_eq!(nobody, status(4));
}

#[tokio::test]
async fn packet_lengths_and_a_second_init() {
    // A second INIT is answered again; a length of 0 is judged when something follows it.
    let mut c = Client::open(probe_fs(PROBED)).await;
    c.frame(&[&[1], &word(3)[..]].concat()).await;
    assert_eq!(packet(&mut c.session, "second VERSION").await[0], 2);
    c.session.send(&word(0)).await;
    c.session.send(b"x").await;
    c.session.finish("after a length of 0").await;
    assert_eq!(c.session.exit, Some(255));

    let mut c = Client::open(probe_fs(PROBED)).await;
    c.session.send(&word(262_145)).await;
    c.session.send(b"x").await;
    c.session.finish("after too long a packet").await;
    assert_eq!(c.session.exit, Some(11));

    // A length alone, then the end: an ordinary end.
    let mut c = Client::open(probe_fs(PROBED)).await;
    c.session.send(&word(u32::MAX)).await;
    c.session.finish("after a bare length").await;
    assert_eq!(c.session.exit, Some(0));
}
