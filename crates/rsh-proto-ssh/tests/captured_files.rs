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

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use memfs::{Entry, Host, MemFs, Node};
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_ssh::files::name_to_wire;
use rsh_proto_ssh::probe::{AccountPolicy, ScriptedBackend};
use rsh_proto_ssh::{SshPersona, SshServices, serve_connection};
use russh::client::{self, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg};
use serde::Deserialize;

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const SFTP: &str = include_str!("fixtures/captured-openssh-10.0p1/sftp-exchanges.json");
const SCP: &str = include_str!("fixtures/captured-openssh-10.0p1/scp-transcripts.json");

/// The lab's account (lab/refs/openssh-10.0p1).
const USER: &str = "jsmith";
const PASSWORD: &str = "Northwind2026!";
/// Seconds a time taken during the capture may differ from the replay's.
const CLOCK_SLACK: u64 = 5;

#[derive(Deserialize)]
struct SftpCapture {
    captured_at: u32,
    session: SftpSession,
    older_client: SftpSession,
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
// The reference's files
// ---------------------------------------------------------------------------------------------

/// What capture_files.py set up, at the time `now`.
fn reference_fs(now: u32) -> Arc<MemFs> {
    const FIXED: u32 = 1_767_225_600; // 2026-01-01 00:00 UTC
    let mut entries = BTreeMap::new();
    let mut put = |path: &str, node: Node, mode: u32, atime: u32, mtime: u32| {
        let mut e = Entry::new(node, mode);
        (e.atime, e.mtime) = (atime, mtime);
        if path.starts_with("/home/jsmith") {
            (e.owner, e.uid, e.gid) = (USER, 1000, 1000);
        }
        entries.insert(path.to_owned(), e);
    };
    let file = |data: &str| Node::File(data.as_bytes().to_vec());
    let link = |target: &str| Node::Link(target.to_owned());

    for path in ["/", "/home", "/etc", "/dev"] {
        put(path, Node::Dir, 0o755, FIXED, FIXED);
    }
    put("/etc/shadow", file("x\n"), 0o640, FIXED, FIXED);
    put("/etc/hostname", file("decoy\n"), 0o644, FIXED, FIXED);
    put("/dev/null", Node::Device, 0o666, FIXED, FIXED);

    let home = "/home/jsmith";
    let at = |p: &str| format!("{home}/{p}");
    for p in ["cap", "cap/docs"] {
        put(&at(p), Node::Dir, 0o755, FIXED, FIXED);
    }
    put(
        &at("cap/notes.txt"),
        file("first line\nsecond line\n"),
        0o644,
        FIXED,
        FIXED,
    );
    put(&at("cap/docs/a.txt"), file("A"), 0o644, FIXED, FIXED);
    put(&at("cap/link"), link("notes.txt"), 0o777, FIXED, FIXED);

    for p in ["cap2", "many", "age"] {
        put(&at(p), Node::Dir, 0o755, now, now);
    }
    let timed = [
        ("cap2/old", 1_580_702_706),
        ("cap2/recent", now - 3600),
        ("cap2/future", now + 2 * 86_400),
        ("age/d182", now - 182 * 86_400),
        ("age/d183", now - 183 * 86_400),
        ("age/inside", now - 15_767_400),
        ("age/outside", now - 15_768_600),
    ];
    for (p, time) in timed {
        put(&at(p), file(""), 0o644, time, time);
    }
    put(&at("cap2/dangling"), link("/nonexistent"), 0o777, now, now);
    for i in 1..=120 {
        put(&at(&format!("many/f{i:03}")), file(""), 0o644, now, now);
    }

    // The home directory as the listings of its sub-directories show it.
    let mut e = Entry::new(Node::Dir, 0o700);
    (e.owner, e.uid, e.gid) = (USER, 1000, 1000);
    (e.atime, e.mtime, e.nlink) = (now - 641, now, Some(1));
    entries.insert(home.to_owned(), e);

    Arc::new(MemFs::with(
        entries,
        Host {
            home: home.to_owned(),
            now,
            user: (USER, 1000),
            read_only: vec!["/etc".to_owned()],
            unreadable: vec!["/etc/shadow".to_owned()],
            posix: true,
        },
    ))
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
        let persona: Arc<SshPersona> =
            Arc::new(serde_yaml_ng::from_str(PERSONA).expect("captured persona"));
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
async fn sftp_replies_match_the_reference() {
    let capture: SftpCapture = serde_json::from_str(SFTP).expect("capture");
    assert!(capture.session.exchanges.len() > 100);
    replay_sftp(reference_fs(capture.captured_at), &capture.session).await;
    replay_sftp(reference_fs(capture.captured_at), &capture.older_client).await;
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

#[tokio::test]
async fn scp_transcripts_match_the_reference() {
    let capture: ScpCapture = serde_json::from_str(SCP).expect("capture");
    assert!(capture.cases.len() > 40);
    // One file system for all cases, as on the reference: reading a file in one case shows
    // in the access time a later one reports.
    let fs = reference_fs(capture.captured_at);
    for case in &capture.cases {
        let label = case.label.as_str();
        let mut session = Session::open(fs.clone()).await;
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
        for made in ["put", "tree", "timed", "nope", "x"] {
            fs.forget(&format!("/home/jsmith/cap/{made}"));
        }
    }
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
    let mut r = Cursor(&packet[5..]);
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
        let mut session = Session::open(fs).await;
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

/// The files of [`reference_fs`] and a ten-byte one, a directory, and links to them.
fn probe_fs() -> Arc<MemFs> {
    let fs = reference_fs(1_767_225_600);
    let home = "/home/jsmith";
    fs.put(&format!("{home}/ten"), Node::File(b"0123456789".to_vec()));
    fs.put(&format!("{home}/d"), Node::Dir);
    fs.put(&format!("{home}/d/sub"), Node::Dir);
    fs.put(&format!("{home}/dlink"), Node::Link("d/sub".to_owned()));
    fs.put(&format!("{home}/flink"), Node::Link("ten".to_owned()));
    fs.put(
        "/etc/passwd",
        Node::File(b"root:x:0:0:root:/root:/bin/bash\n".to_vec()),
    );
    fs
}

fn data(text: &str) -> Reply {
    Reply::Data(text.as_bytes().to_vec())
}

#[tokio::test]
async fn an_open_handle_stays_with_its_file() {
    let fs = probe_fs();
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

    // What is written to a removed file is recorded and puts nothing back.
    let h = c.file("gone", 0x1a).await;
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
    let fs = probe_fs();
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
    let fs = probe_fs();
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
    let fs = probe_fs();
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
    let mut c = Client::open(probe_fs()).await;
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
    assert_eq!(through, Reply::Attrs(Some(4096), Some(0o040_644)));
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
    let fs = probe_fs();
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
    let mut c = Client::open(probe_fs()).await;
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
    let mut c = Client::open(probe_fs()).await;
    c.frame(&[&[1], &word(3)[..]].concat()).await;
    assert_eq!(packet(&mut c.session, "second VERSION").await[0], 2);
    c.session.send(&word(0)).await;
    c.session.send(b"x").await;
    c.session.finish("after a length of 0").await;
    assert_eq!(c.session.exit, Some(255));

    let mut c = Client::open(probe_fs()).await;
    c.session.send(&word(262_145)).await;
    c.session.send(b"x").await;
    c.session.finish("after too long a packet").await;
    assert_eq!(c.session.exit, Some(11));

    // A length alone, then the end: an ordinary end.
    let mut c = Client::open(probe_fs()).await;
    c.session.send(&word(u32::MAX)).await;
    c.session.finish("after a bare length").await;
    assert_eq!(c.session.exit, Some(0));
}
