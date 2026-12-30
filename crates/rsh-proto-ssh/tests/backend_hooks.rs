//! What a backend that hands its sessions to another machine needs of the engine:
//! `SessionBackend::admit`, `ChannelWriter::eof` and `::exit`, and `SshFileSystem::write`.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, HoneyPolicy, TestServer, host_keys};
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo};
use rsh_proto_ssh::{
    BackendRefusal, ExitStatus, FileAttributes, FileContext, FsError, HostKeySet, OpenFlags,
    SessionBackend, SessionIo, SessionKind, SessionRequest, SshEvent, SshFileSystem, SshHandler,
};
use russh::client;
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, ChannelReadHalf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(20);

/// What the backend was asked and told.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn push(&self, line: impl Into<String>) {
        self.0.lock().unwrap().push(line.into());
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// Admits after a while, or refuses the command `no`. `close` closes its output and goes on
/// until its input ends.
struct Admitting(Arc<Log>);

impl SessionBackend for Admitting {
    fn admit(&self, request: &SessionRequest) -> Option<BoxFuture<'static, bool>> {
        let SessionKind::Exec { command } = &request.kind else {
            self.0.push(format!("admit {:?}", request.kind));
            return None;
        };
        let command = String::from_utf8_lossy(command).into_owned();
        self.0.push(format!(
            "admit {command} by {} pty {}",
            request.username,
            request.pty.is_some()
        ));
        let log = Arc::clone(&self.0);
        Some(Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            log.push(format!("admitted {command}"));
            command != "no"
        }))
    }

    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let SessionKind::Exec { command } = request.kind else {
            return Err(BackendRefusal("exec only".into()));
        };
        self.0.push("start");
        let SessionIo {
            mut stdin,
            mut stdout,
            ..
        } = io;
        Ok(Box::pin(async move {
            let _ = stdout.write_all(b"out\n").await;
            let pause = Duration::from_millis(50);
            if command == b"exit, eof" || command == b"eof, exit" {
                // A program carried from elsewhere, whose end is heard in two parts.
                let status = ExitStatus::Code { code: 3 };
                if command == b"exit, eof" {
                    stdout.exit(status.clone()).await;
                    tokio::time::sleep(pause).await;
                    stdout.eof().await;
                } else {
                    stdout.eof().await;
                    tokio::time::sleep(pause).await;
                    stdout.exit(status.clone()).await;
                }
                tokio::time::sleep(pause).await;
                status
            } else if command == b"close" {
                stdout.eof().await;
                // Dropped: the channel has said it has no more.
                let _ = stdout.write_all(b"after\n").await;
                let mut rest = Vec::new();
                let _ = stdin.read_to_end(&mut rest).await;
                ExitStatus::Code { code: 7 }
            } else {
                ExitStatus::Code { code: 0 }
            }
        }))
    }
}

/// Refuses every write at or beyond `room` bytes, and keeps what it was given.
struct Small {
    room: u64,
    log: Arc<Log>,
}

impl SshFileSystem for Small {
    fn home<'a>(&'a self, _: &'a FileContext) -> BoxFuture<'a, String> {
        Box::pin(async { "/".to_owned() })
    }

    fn stat<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        _: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        Box::pin(async move {
            if path == "/" {
                Ok(FileAttributes {
                    permissions: Some(0o040_755),
                    ..FileAttributes::default()
                })
            } else {
                Err(FsError::NotFound)
            }
        })
    }

    fn read_dir<'a>(
        &'a self,
        _: &'a FileContext,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Vec<rsh_proto_ssh::DirEntry>, FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn read<'a>(
        &'a self,
        _: &'a FileContext,
        _: &'a str,
        _: u64,
        _: u32,
    ) -> BoxFuture<'a, Result<bytes::Bytes, FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn create<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        _: OpenFlags,
        _: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        self.log.push(format!("create {path}"));
        Box::pin(async { Ok(()) })
    }

    fn write<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let end = offset + data.len() as u64;
        self.log.push(format!("write {path} {offset}..{end}"));
        let room = self.room;
        Box::pin(async move {
            if end > room {
                Err(FsError::PermissionDenied)
            } else {
                Ok(())
            }
        })
    }
}

struct Hooks {
    keys: HostKeySet,
    policy: HoneyPolicy,
    backend: Admitting,
    files: Arc<Small>,
    events: Mutex<Vec<SshEvent>>,
}

impl SshHandler for Hooks {
    fn host_keys(&self) -> &HostKeySet {
        &self.keys
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        &self.policy
    }
    fn backend(&self) -> &dyn SessionBackend {
        &self.backend
    }
    fn event(&self, _: &ConnInfo, event: SshEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        Some(self.files.clone())
    }
}

struct Trusting;

impl client::Handler for Trusting {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn start() -> (TestServer, Arc<Log>, client::Handle<Trusting>) {
    let log = Arc::new(Log::default());
    let handler = Arc::new(Hooks {
        keys: host_keys(),
        policy: HoneyPolicy::default(),
        backend: Admitting(Arc::clone(&log)),
        files: Arc::new(Small {
            room: 8,
            log: Arc::clone(&log),
        }),
        events: Mutex::new(Vec::new()),
    });
    let server = TestServer::start(
        common::fixture("captured-openssh-10.0p1/persona.yaml"),
        handler,
    )
    .await;
    let mut session = tokio::time::timeout(
        WAIT,
        client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", server.port),
            Trusting,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        session
            .authenticate_password(HONEY_USER, HONEY_PASSWORD)
            .await
            .unwrap()
            .success()
    );
    (server, log, session)
}

async fn next(read: &mut ChannelReadHalf) -> Option<ChannelMsg> {
    tokio::time::timeout(WAIT, read.wait()).await.unwrap()
}

/// The messages of a channel, up to its close, in short.
async fn drain(read: &mut ChannelReadHalf) -> Vec<String> {
    let mut seen = Vec::new();
    while let Some(message) = next(read).await {
        seen.push(match message {
            ChannelMsg::Success => "success".to_owned(),
            ChannelMsg::Failure => "failure".to_owned(),
            ChannelMsg::Data { data } => format!("data {}", String::from_utf8_lossy(&data)),
            ChannelMsg::Eof => "eof".to_owned(),
            ChannelMsg::ExitStatus { exit_status } => format!("exit {exit_status}"),
            ChannelMsg::Close => {
                seen.push("close".to_owned());
                break;
            }
            _ => continue,
        });
        if seen.last().is_some_and(|s| s == "failure") {
            break;
        }
    }
    seen
}

#[tokio::test]
async fn a_backend_is_waited_for_before_the_request_is_answered() {
    let (_server, log, session) = start().await;
    let (mut read, write) = session.channel_open_session().await.unwrap().split();
    write.exec(true, "hello").await.unwrap();
    let seen = drain(&mut read).await;
    assert_eq!(seen[0], "success", "{seen:?}");
    assert_eq!(
        log.lines(),
        [
            "admit hello by ".to_owned() + HONEY_USER + " pty false",
            "admitted hello".into(),
            "start".into()
        ]
    );

    let (mut read, write) = session.channel_open_session().await.unwrap().split();
    write.exec(true, "no").await.unwrap();
    assert_eq!(drain(&mut read).await, ["failure"]);
    assert!(
        log.lines().ends_with(&["admitted no".to_owned()]),
        "{:?}",
        log.lines()
    );

    // The connection goes on after a refusal.
    let (mut read, write) = session.channel_open_session().await.unwrap().split();
    write.exec(true, "again").await.unwrap();
    assert_eq!(drain(&mut read).await[0], "success");
}

#[tokio::test]
async fn a_program_can_say_it_has_no_more_output_and_go_on() {
    let (_server, _log, session) = start().await;
    let (mut read, write) = session.channel_open_session().await.unwrap().split();
    write.exec(true, "close").await.unwrap();
    let mut seen = Vec::new();
    loop {
        match next(&mut read).await {
            Some(ChannelMsg::Data { data }) => seen.push(data.to_vec()),
            Some(ChannelMsg::Eof) => break,
            Some(ChannelMsg::ExitStatus { .. } | ChannelMsg::Close) | None => {
                panic!("ended before its end of output: {seen:?}")
            }
            Some(_) => {}
        }
    }
    assert_eq!(seen.concat(), b"out\n");
    // It still reads; its status follows when it ends, and no second EOF.
    write.eof().await.unwrap();
    assert_eq!(drain(&mut read).await, ["exit 7", "close"]);
}

#[tokio::test]
async fn a_program_carried_from_elsewhere_ends_in_the_order_it_said() {
    let (_server, _log, session) = start().await;
    for (command, order) in [
        ("exit, eof", ["data", "exit 3", "eof", "close"]),
        ("eof, exit", ["data", "eof", "exit 3", "close"]),
    ] {
        let (mut read, write) = session.channel_open_session().await.unwrap().split();
        write.exec(true, command).await.unwrap();
        let mut seen = Vec::new();
        loop {
            match next(&mut read).await {
                Some(ChannelMsg::Data { .. }) => seen.push("data".to_owned()),
                Some(ChannelMsg::Eof) => seen.push("eof".to_owned()),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    seen.push(format!("exit {exit_status}"));
                }
                Some(ChannelMsg::Close) => {
                    seen.push("close".to_owned());
                    break;
                }
                None => break,
                Some(_) => {}
            }
        }
        assert_eq!(seen, order, "{command}");
    }
}

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32 + 1).to_be_bytes().to_vec();
    out.push(kind);
    out.extend_from_slice(body);
    out
}

/// The next SFTP packet: its type and what follows.
async fn answer(read: &mut ChannelReadHalf, held: &mut Vec<u8>) -> (u8, Vec<u8>) {
    loop {
        if let Some(len) = held.get(..4) {
            let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
            if held.len() >= 4 + len {
                let packet: Vec<u8> = held.drain(..4 + len).collect();
                return (packet[4], packet[5..].to_vec());
            }
        }
        match next(read).await {
            Some(ChannelMsg::Data { data }) => held.extend_from_slice(&data),
            Some(_) => {}
            None => panic!("closed"),
        }
    }
}

#[tokio::test]
async fn every_write_is_given_to_the_file_system_and_its_error_answers_it() {
    let (_server, log, session) = start().await;
    let (mut read, write) = session.channel_open_session().await.unwrap().split();
    write.request_subsystem(true, "sftp").await.unwrap();
    let mut held = Vec::new();
    write
        .data_bytes(packet(1, &3u32.to_be_bytes()))
        .await
        .unwrap();
    assert_eq!(answer(&mut read, &mut held).await.0, 2);

    let mut open = 1u32.to_be_bytes().to_vec();
    string(&mut open, b"/f");
    // Write, create, truncate; no attributes.
    open.extend_from_slice(&0x1au32.to_be_bytes());
    open.extend_from_slice(&0u32.to_be_bytes());
    write.data_bytes(packet(3, &open)).await.unwrap();
    let (kind, body) = answer(&mut read, &mut held).await;
    assert_eq!(kind, 102);
    let handle = body[8..].to_vec();

    for (id, offset, status) in [(2u32, 0u64, 0u32), (3, 6, 3)] {
        let mut body = id.to_be_bytes().to_vec();
        string(&mut body, &handle);
        body.extend_from_slice(&offset.to_be_bytes());
        string(&mut body, b"abcd");
        write.data_bytes(packet(6, &body)).await.unwrap();
        let (kind, body) = answer(&mut read, &mut held).await;
        assert_eq!(kind, 101);
        assert_eq!(u32::from_be_bytes(body[4..8].try_into().unwrap()), status);
    }
    assert!(
        log.lines().ends_with(&[
            "create /f".to_owned(),
            "write /f 0..4".to_owned(),
            "write /f 6..10".to_owned()
        ]),
        "{:?}",
        log.lines()
    );
}
