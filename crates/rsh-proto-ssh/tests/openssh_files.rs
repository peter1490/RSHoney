//! SFTP and SCP served by the engine, driven by the OpenSSH `sftp` and `scp` clients over an
//! in-memory file system. Skips cleanly when the clients are missing.

mod common;
#[path = "common/memfs.rs"]
mod memfs;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;

use common::{HONEY_USER, TestHandler, TestServer};
use memfs::{MemFs, Node};
use rsh_base::{AuthPolicy, ConnInfo};
use rsh_proto_ssh::files::{FileEvent, FileProtocol, FileSink, FsError, SshFileSystem};
use rsh_proto_ssh::persona::{ScpPersona, SftpPersona};
use rsh_proto_ssh::{SessionBackend, SshEvent, SshHandler, SshPersona};

const SFTP: &str = "/usr/bin/sftp";
const SCP: &str = "/usr/bin/scp";

fn have_clients() -> bool {
    let ok = [SFTP, SCP, "/usr/bin/ssh-keygen"]
        .iter()
        .all(|p| Path::new(p).exists());
    if !ok {
        eprintln!("skipping: sftp, scp or ssh-keygen not found");
    }
    ok
}

/// [`TestHandler`] plus the file system, its sink and the file events.
struct FilesHandler {
    inner: Arc<TestHandler>,
    fs: Arc<MemFs>,
    events: Mutex<Vec<FileEvent>>,
}

impl SshHandler for FilesHandler {
    fn host_keys(&self) -> &rsh_proto_ssh::HostKeySet {
        self.inner.host_keys()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.inner.auth_policy()
    }
    fn backend(&self) -> &dyn SessionBackend {
        self.inner.backend()
    }
    fn event(&self, conn: &ConnInfo, event: SshEvent) {
        self.inner.event(conn, event);
    }
    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        Some(self.fs.clone())
    }
    fn file_sink(&self) -> Option<Arc<dyn FileSink>> {
        Some(self.fs.clone())
    }
    fn file_event(&self, _: &ConnInfo, event: FileEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// The illustrative persona with SFTP and SCP served by the engine.
fn persona() -> SshPersona {
    let mut p = common::fixture("illustrative-modern.yaml");
    let sftp: SftpPersona = serde_yaml_ng::from_str(
        r#"
version: 3
# OpenSSH reverses the arguments of SSH_FXP_SYMLINK (its PROTOCOL document) and ends the
# subsystem with status 0: without the latter `scp` calls every transfer failed.
symlink_target_first: true
exit_status: 0
extensions:
  - { name: posix-rename@openssh.com, value: "1" }
  - { name: statvfs@openssh.com, value: "2" }
  - { name: fstatvfs@openssh.com, value: "2" }
  - { name: hardlink@openssh.com, value: "1" }
  - { name: fsync@openssh.com, value: "1" }
  - { name: lsetstat@openssh.com, value: "1" }
  - { name: limits@openssh.com, value: "1" }
  - { name: expand-path@openssh.com, value: "1" }
  - { name: home-directory, value: "1" }
  - { name: copy-data, value: "1" }
status_messages:
  2: "Illustrative: no such file"
  3: "Illustrative: permission denied"
  4: "Illustrative: failure"
"#,
    )
    .expect("sftp persona");
    let scp: ScpPersona = serde_yaml_ng::from_str(
        r#"
reasons:
  not_found: "Illustrative: no such file"
  permission_denied: "Illustrative: permission denied"
"#,
    )
    .expect("scp persona");
    p.sftp = Some(sftp);
    p.scp = Some(scp);
    p
}

struct Client {
    server: TestServer,
    handler: Arc<FilesHandler>,
    key: PathBuf,
    /// The client's local directory.
    dir: tempfile::TempDir,
}

struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Client {
    async fn start(persona: SshPersona) -> Option<Client> {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = common::ssh_keygen(dir.path(), "ed25519", None)?;
        let public = std::fs::read_to_string(key.with_extension("pub")).expect("pub");
        let blob = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(public.split_whitespace().nth(1).expect("base64 field"))
                .expect("base64")
        };
        let inner = TestHandler::new(common::host_keys());
        inner
            .policy
            .keys
            .lock()
            .unwrap()
            .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&blob));
        let handler = Arc::new(FilesHandler {
            inner,
            fs: Arc::new(MemFs::new()),
            events: Mutex::new(Vec::new()),
        });
        let server = TestServer::start(persona, handler.clone()).await;
        Some(Client {
            server,
            handler,
            key,
            dir,
        })
    }

    fn options(&self) -> Vec<String> {
        let mut args: Vec<String> = ["-F", "/dev/null", "-i"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        args.push(self.key.display().to_string());
        for option in [
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "GlobalKnownHostsFile=/dev/null",
            "LogLevel=ERROR",
            "ConnectTimeout=10",
            "IdentityAgent=none",
            "IdentitiesOnly=yes",
            "UpdateHostKeys=no",
            "PreferredAuthentications=publickey",
        ] {
            args.push("-o".to_owned());
            args.push(option.to_owned());
        }
        args
    }

    async fn run(&self, program: &str, args: Vec<String>) -> Run {
        let out = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::process::Command::new(program)
                .args(args)
                .current_dir(self.dir.path())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("the client finished in time")
        .expect("client output");
        Run {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// `sftp -b`: the commands of one batch; a command prefixed with `-` may fail.
    async fn sftp(&self, batch: &str) -> Run {
        let file = self.dir.path().join("batch");
        std::fs::write(&file, batch).expect("batch file");
        let mut args = self.options();
        args.extend([
            "-P".to_owned(),
            self.server.port.to_string(),
            "-b".to_owned(),
            file.display().to_string(),
            format!("{HONEY_USER}@127.0.0.1"),
        ]);
        self.run(SFTP, args).await
    }

    async fn scp(&self, extra: &[&str], from: &str, to: &str) -> Run {
        let mut args = self.options();
        args.extend(["-P".to_owned(), self.server.port.to_string()]);
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args.extend([from.to_owned(), to.to_owned()]);
        self.run(SCP, args).await
    }

    /// Sends hand-written SFTP packets through `ssh -s` and returns what came back.
    async fn subsystem(&self, requests: Vec<u8>) -> std::process::Output {
        let mut args = self.options();
        args.extend(["-p".to_owned(), self.server.port.to_string()]);
        args.extend([
            "-s".to_owned(),
            format!("{HONEY_USER}@127.0.0.1"),
            "sftp".to_owned(),
        ]);
        let mut child = tokio::process::Command::new("/usr/bin/ssh")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("ssh");
        let mut stdin = child.stdin.take().expect("stdin");
        tokio::spawn(async move {
            stdin.write_all(&requests).await.expect("requests");
        });
        tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .expect("ssh finished in time")
            .expect("ssh output")
    }

    fn remote(&self, path: &str) -> String {
        format!("{HONEY_USER}@127.0.0.1:{path}")
    }

    fn local(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn file_events(&self) -> Vec<FileEvent> {
        self.handler.events.lock().unwrap().clone()
    }

    fn operations(&self) -> Vec<(String, String, Option<FsError>)> {
        self.file_events()
            .into_iter()
            .filter_map(|e| match e {
                FileEvent::Operation {
                    operation,
                    path,
                    error,
                    ..
                } => Some((operation, path, error)),
                _ => None,
            })
            .collect()
    }
}

/// Bytes that no line or block boundary explains: a corrupted transfer shows.
fn pattern(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_navigates_reads_and_changes_the_virtual_file_system() {
    if !have_clients() {
        return;
    }
    let Some(mut c) = Client::start(persona()).await else {
        return;
    };
    std::fs::write(c.local("up.bin"), pattern(5000)).unwrap();
    let run = c
        .sftp(
            "pwd\n\
             ls -l\n\
             cd docs\n\
             ls\n\
             get a.txt got-a.txt\n\
             cd ..\n\
             put up.bin\n\
             ls -l up.bin\n\
             chmod 700 up.bin\n\
             rename up.bin moved.bin\n\
             mkdir newdir\n\
             cp moved.bin newdir/copy.bin\n\
             ln -s notes.txt link\n\
             ls -l link\n\
             ln notes.txt hard\n\
             get link via-link.txt\n\
             rm hard\n\
             rm newdir/copy.bin\n\
             rmdir newdir\n\
             chown 1000 moved.bin\n\
             chgrp 1000 moved.bin\n\
             df\n\
             df -h /root\n",
        )
        .await;
    assert_eq!(run.status, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(run.stderr.is_empty(), "{}", run.stderr);
    assert!(
        run.stdout.contains("Remote working directory: /root"),
        "{}",
        run.stdout
    );
    for name in ["notes.txt", "docs", "a.txt", "b.log"] {
        assert!(run.stdout.contains(name), "{name}: {}", run.stdout);
    }
    assert_eq!(std::fs::read(c.local("got-a.txt")).unwrap(), b"A");
    assert_eq!(
        std::fs::read(c.local("via-link.txt")).unwrap(),
        b"first line\nsecond line\n"
    );
    let fs = &c.handler.fs;
    assert_eq!(fs.data("/root/moved.bin").unwrap(), pattern(5000));
    let moved = fs.get("/root/moved.bin").unwrap();
    assert_eq!((moved.mode, moved.uid, moved.gid), (0o700, 1000, 1000));
    assert!(fs.get("/root/up.bin").is_none());
    assert!(fs.get("/root/newdir").is_none());
    assert!(fs.get("/root/hard").is_none());
    assert_eq!(
        fs.get("/root/link").unwrap().node,
        Node::Link("notes.txt".into())
    );
    // The upload went to the sink whole.
    let upload = fs.uploads.lock().unwrap()[0].clone();
    assert_eq!(upload.path, "/root/up.bin");
    assert_eq!(
        (upload.size, upload.complete, upload.truncated),
        (5000, true, false)
    );
    let ops = c.operations();
    for (op, path) in [
        ("mkdir", "/root/newdir"),
        ("rmdir", "/root/newdir"),
        ("remove", "/root/hard"),
    ] {
        assert!(
            ops.iter()
                .any(|(o, p, e)| o.ends_with(op) && p == path && e.is_none()),
            "{op} {path}: {ops:?}"
        );
    }
    let events = c.file_events();
    assert!(events.iter().any(|e| matches!(
        e,
        FileEvent::SftpStarted {
            client_version: 3,
            server_version: 3,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(e,
        FileEvent::Download { path, bytes: 1, .. } if path == "/root/docs/a.txt")));
    let _ = c.server.next_summary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_failures_reach_the_client_and_are_recorded() {
    if !have_clients() {
        return;
    }
    let Some(mut c) = Client::start(persona()).await else {
        return;
    };
    std::fs::write(c.local("x"), b"x").unwrap();
    let run = c
        .sftp(
            "-get missing.txt\n\
             -put x /locked/x\n\
             -mkdir /locked/d\n\
             -rm /etc\n\
             -rmdir docs\n\
             -ls nothing-here\n\
             -cd notes.txt\n\
             pwd\n",
        )
        .await;
    assert_eq!(run.status, Some(0), "{}\n{}", run.stdout, run.stderr);
    // The client words these from the status code; the persona's texts are checked below.
    for text in [
        "File \"/root/missing.txt\" not found",
        "dest open \"/locked/x\": Permission denied",
        "remote mkdir \"/locked/d\": Permission denied",
        "remote delete /etc: Failure",
        "remote rmdir \"/root/docs\": Failure",
        "\"/root/nothing-here\" not found",
        "\"/root/notes.txt\" is not a directory",
    ] {
        assert!(run.stderr.contains(text), "{text}: {}", run.stderr);
    }
    let fs = &c.handler.fs;
    assert!(fs.get("/locked/x").is_none());
    assert!(fs.get("/locked/d").is_none());
    assert!(fs.get("/etc").is_some() && fs.get("/root/docs").is_some());
    let ops = c.operations();
    assert!(
        ops.iter()
            .any(|(_, p, e)| p == "/locked/x" && *e == Some(FsError::PermissionDenied)),
        "{ops:?}"
    );
    assert!(
        ops.iter()
            .any(|(_, p, e)| p == "/root/missing.txt" && *e == Some(FsError::NotFound)),
        "{ops:?}"
    );
    let _ = c.server.next_summary().await;
}

/// One SFTP packet: length, type, body.
fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn string_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(s.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(s);
    out
}

fn string(s: &str) -> Vec<u8> {
    string_bytes(s.as_bytes())
}

/// The `sftp` client words errors itself, so the persona's status texts are read off the
/// subsystem stream: `ssh -s` carries packets written by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_status_replies_carry_the_persona_texts_on_the_wire() {
    if !have_clients() || !Path::new("/usr/bin/ssh").exists() {
        return;
    }
    let Some(mut c) = Client::start(persona()).await else {
        return;
    };
    let mut requests = packet(1, &3u32.to_be_bytes());
    let id = |n: u32| n.to_be_bytes().to_vec();
    // REMOVE /etc, LSTAT /nowhere, MKDIR /locked/d, then an unknown request type.
    requests.extend(packet(13, &[id(1), string("/etc")].concat()));
    requests.extend(packet(7, &[id(2), string("/nowhere")].concat()));
    requests.extend(packet(14, &[id(3), string("/locked/d"), id(0)].concat()));
    requests.extend(packet(99, &id(4)));
    let out = c.subsystem(requests).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut rest = out.stdout.as_slice();
    let mut statuses = Vec::new();
    while rest.len() >= 5 {
        let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let (kind, body) = (rest[4], &rest[5..4 + n]);
        rest = &rest[4 + n..];
        if kind == 101 {
            let word = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().unwrap());
            let text = &body[12..12 + word(8) as usize];
            statuses.push((word(0), word(4), String::from_utf8_lossy(text).into_owned()));
        }
    }
    assert!(rest.is_empty());
    assert_eq!(
        statuses,
        [
            (1, 4, "Illustrative: failure".to_owned()),
            (2, 2, "Illustrative: no such file".to_owned()),
            (3, 3, "Illustrative: permission denied".to_owned()),
            // No text is configured for "operation unsupported".
            (4, 8, String::new()),
        ]
    );
    let _ = c.server.next_summary().await;
}

/// Each open upload is bounded, and so are all of them together: a few bytes written at a
/// high offset on many handles must not reserve the memory of as many full captures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_uploads_share_one_memory_budget() {
    if !have_clients() || !Path::new("/usr/bin/ssh").exists() {
        return;
    }
    let mut p = persona();
    let limits = &mut p.sftp.as_mut().unwrap().limits;
    limits.max_upload_capture = 100_000;
    limits.max_buffered_capture = 150_000;
    let Some(mut c) = Client::start(p).await else {
        return;
    };
    let id = |n: u32| n.to_be_bytes().to_vec();
    let mut requests = packet(1, &3u32.to_be_bytes());
    for n in 0..4u32 {
        // OPEN for writing, then one byte at the last offset a capture reaches.
        let name = format!("/tmp/f{n}");
        requests.extend(packet(
            3,
            &[id(n), string(&name), id(2 | 8), id(0)].concat(),
        ));
        let write = [
            id(n),
            string_bytes(&n.to_be_bytes()),
            99_999u64.to_be_bytes().to_vec(),
            string("x"),
        ];
        requests.extend(packet(6, &write.concat()));
    }
    // The client closes one; what it held is free again for the next.
    requests.extend(packet(
        4,
        &[id(9), string_bytes(&0u32.to_be_bytes())].concat(),
    ));
    requests.extend(packet(
        3,
        &[id(10), string("/tmp/f4"), id(2 | 8), id(0)].concat(),
    ));
    requests.extend(packet(
        6,
        &[
            id(11),
            string_bytes(&4u32.to_be_bytes()),
            99_999u64.to_be_bytes().to_vec(),
            string("x"),
        ]
        .concat(),
    ));
    let out = c.subsystem(requests).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = c.server.next_summary().await;
    let mut uploads = c.handler.fs.uploads.lock().unwrap().clone();
    uploads.sort_by(|a, b| a.path.cmp(&b.path));
    let held: Vec<(usize, bool, u64)> = uploads
        .iter()
        .map(|u| (u.data.len(), u.truncated, u.size))
        .collect();
    assert_eq!(
        held,
        [
            (100_000, false, 100_000),
            // Only 50 000 bytes were left, short of the offset written.
            (0, true, 100_000),
            (0, true, 100_000),
            (0, true, 100_000),
            (100_000, false, 100_000),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_transfers_large_files_and_resumes() {
    if !have_clients() {
        return;
    }
    let Some(mut c) = Client::start(persona()).await else {
        return;
    };
    let big = pattern(3 * 1024 * 1024 + 17);
    let half = 1024 * 1024 + 5;
    std::fs::write(c.local("big.bin"), &big).unwrap();
    std::fs::write(c.local("part.bin"), &big[..half]).unwrap();
    let run = c
        .sftp(
            "put part.bin big.bin\nreput big.bin\nget big.bin back.bin\nput -p big.bin timed.bin\n",
        )
        .await;
    assert_eq!(run.status, Some(0), "{}\n{}", run.stdout, run.stderr);
    // The sink is handed what the resumed transfer sent, no more.
    let resumed = c.handler.fs.uploads.lock().unwrap()[1].clone();
    assert!(
        resumed.data[..] == big[half..],
        "{} bytes",
        resumed.data.len()
    );
    assert!(std::fs::read(c.local("back.bin")).unwrap() == big);
    assert!(c.handler.fs.data("/root/big.bin").unwrap() == big);
    assert!(c.handler.fs.data("/root/timed.bin").unwrap() == big);
    // -p carries the modification time.
    let local = std::fs::metadata(c.local("big.bin")).unwrap();
    let mtime = local
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        u64::from(c.handler.fs.get("/root/timed.bin").unwrap().mtime),
        mtime
    );
    let _ = c.server.next_summary().await;
}

/// The scp that speaks SFTP (the default since OpenSSH 9) and the legacy protocol (`-O`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scp_copies_files_and_trees_both_ways_in_both_protocols() {
    if !have_clients() {
        return;
    }
    for legacy in [false, true] {
        let Some(mut c) = Client::start(persona()).await else {
            return;
        };
        let flags: &[&str] = if legacy {
            &["-O", "-p", "-r"]
        } else {
            &["-p", "-r"]
        };
        let tree = c.local("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("one.txt"), "one\n").unwrap();
        std::fs::write(tree.join("sub/two.bin"), pattern(70_000)).unwrap();
        std::fs::write(tree.join("sub/empty"), "").unwrap();

        // Upload the tree.
        let run = c.scp(flags, "tree", &c.remote("/tmp/")).await;
        assert_eq!(run.status, Some(0), "{legacy}: {}", run.stderr);
        let fs = c.handler.fs.clone();
        assert_eq!(fs.data("/tmp/tree/one.txt").unwrap(), b"one\n", "{legacy}");
        assert_eq!(fs.data("/tmp/tree/sub/two.bin").unwrap(), pattern(70_000));
        assert_eq!(fs.data("/tmp/tree/sub/empty").unwrap(), b"");

        // Download it again.
        let run = c.scp(flags, &c.remote("/tmp/tree"), "copy").await;
        assert_eq!(run.status, Some(0), "{legacy}: {}", run.stderr);
        assert_eq!(std::fs::read(c.local("copy/one.txt")).unwrap(), b"one\n");
        assert_eq!(
            std::fs::read(c.local("copy/sub/two.bin")).unwrap(),
            pattern(70_000)
        );
        assert_eq!(std::fs::read(c.local("copy/sub/empty")).unwrap(), b"");

        // A single file, and one that does not exist.
        let run = c
            .scp(&flags[..flags.len() - 1], &c.remote("/etc/hostname"), "h")
            .await;
        assert_eq!(run.status, Some(0), "{legacy}: {}", run.stderr);
        assert_eq!(std::fs::read(c.local("h")).unwrap(), b"decoy\n");
        let run = c
            .scp(&flags[..flags.len() - 1], &c.remote("/etc/none"), "n")
            .await;
        assert_eq!(run.status, Some(1), "{legacy}: {}", run.stderr);
        assert!(
            run.stderr.contains("Illustrative: no such file")
                || (!legacy && run.stderr.contains("No such file")),
            "{legacy}: {}",
            run.stderr
        );

        // Writing where it may not.
        std::fs::write(c.local("x"), "x").unwrap();
        let run = c
            .scp(&flags[..flags.len() - 1], "x", &c.remote("/locked/x"))
            .await;
        assert_eq!(run.status, Some(1), "{legacy}: {}", run.stderr);
        assert!(fs.get("/locked/x").is_none());

        // The legacy protocol is reported as SCP, the other as SFTP.
        let protocol = if legacy {
            FileProtocol::Scp
        } else {
            FileProtocol::Sftp
        };
        let uploads = fs.uploads.lock().unwrap().clone();
        assert_eq!(uploads.len(), 3, "{legacy}: {uploads:?}");
        assert!(uploads.iter().all(|u| u.protocol == protocol && u.complete));
        let _ = c.server.next_summary().await;
    }
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Splits what an SFTP server sent into packets (length removed).
fn packets(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((len, rest)) = bytes.split_first_chunk::<4>() {
        let n = (u32::from_be_bytes(*len) as usize).min(rest.len());
        out.push(rest[..n].to_vec());
        bytes = &rest[n..];
    }
    out
}

const READ_WRITE: u32 = 1 | 2;
const CREAT: u32 = 8;
const EXCL: u32 = 0x20;

/// Requests on one session, answered in order: each as `(type, body after the id)`.
async fn answers(c: &Client, requests: &[(u8, Vec<u8>)]) -> Vec<(u8, Vec<u8>)> {
    let mut wire = packet(1, &3u32.to_be_bytes());
    for (i, (kind, body)) in requests.iter().enumerate() {
        let id = u32::try_from(i).unwrap().to_be_bytes();
        wire.extend(packet(*kind, &[&id[..], body].concat()));
    }
    let out = c.subsystem(wire).await;
    packets(&out.stdout)
        .into_iter()
        .skip(1)
        .map(|p| (p[0], p[5..].to_vec()))
        .collect()
}

fn open(path: &str, flags: u32) -> (u8, Vec<u8>) {
    let body = [string(path), flags.to_be_bytes().to_vec(), vec![0; 4]];
    (3, body.concat())
}
fn handle(n: u32) -> Vec<u8> {
    string_bytes(&n.to_be_bytes())
}
fn write(h: u32, at: u64, data: &str) -> (u8, Vec<u8>) {
    (
        6,
        [handle(h), at.to_be_bytes().to_vec(), string(data)].concat(),
    )
}
fn read(h: u32, at: u64, len: u32) -> (u8, Vec<u8>) {
    let body = [
        handle(h),
        at.to_be_bytes().to_vec(),
        len.to_be_bytes().to_vec(),
    ];
    (5, body.concat())
}
fn close(h: u32) -> (u8, Vec<u8>) {
    (4, handle(h))
}
/// FSETSTAT of a size.
fn resize(h: u32, size: u64) -> (u8, Vec<u8>) {
    let body = [handle(h), vec![0, 0, 0, 1], size.to_be_bytes().to_vec()];
    (10, body.concat())
}
fn data(bytes: &[u8]) -> (u8, Vec<u8>) {
    (103, string_bytes(bytes))
}
fn code(reply: &(u8, Vec<u8>)) -> Option<u32> {
    (reply.0 == 101).then(|| u32::from_be_bytes(reply.1[..4].try_into().unwrap()))
}

/// Writing into the middle of a file leaves the rest of it alone, while it is open and in what
/// the sink is given. The expected bytes are those of OpenSSH 10.0p1 for the same requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_opened_without_truncation_keeps_what_is_not_written_over() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    p.sftp.as_mut().unwrap().handles.reuse_last_closed = true;
    let Some(c) = Client::start(p).await else {
        return;
    };
    let fs = c.handler.fs.clone();
    for name in ["a", "b", "c", "d"] {
        fs.put(&format!("/tmp/{name}"), Node::File(b"0123456789".to_vec()));
    }
    let size = [&[0, 0, 0, 1][..], &3u64.to_be_bytes()].concat();
    let lsetstat = [string("lsetstat@openssh.com"), string("/tmp/d"), size].concat();
    let got = answers(
        &c,
        &[
            open("/tmp/a", READ_WRITE),
            write(0, 4, "__"),
            read(0, 0, 100),
            read(0, 5, 3),
            close(0),
            // Past the end: a gap of zeros.
            open("/tmp/b", READ_WRITE),
            write(0, 12, "x"),
            write(0, 50, ""),
            read(0, 8, 100),
            close(0),
            // Cut, then written again beyond the cut.
            open("/tmp/c", READ_WRITE),
            write(0, 6, "zz"),
            resize(0, 3),
            read(0, 0, 100),
            write(0, 5, "y"),
            read(0, 0, 100),
            close(0),
            // EXCL means nothing without CREAT.
            open("/tmp/d", 2 | EXCL),
            close(0),
            open("/tmp/d", 2 | CREAT | EXCL),
            // A size cannot be set through a handle opened for reading, nor on a link.
            open("/tmp/d", 1),
            resize(0, 3),
            close(0),
            (200, lsetstat),
        ],
    )
    .await;
    assert_eq!(got[2], data(b"0123__6789"));
    assert_eq!(got[3], data(b"_67"));
    assert_eq!(got[8], data(b"89\0\0x"));
    assert_eq!(got[13], data(b"012"));
    assert_eq!(got[15], data(b"012\0\0y"));
    assert_eq!(got[17].0, 102, "a handle");
    for refused in [19, 21, 23] {
        assert_ne!(code(&got[refused]).unwrap_or(0), 0, "{refused}");
    }
    assert_eq!(fs.data("/tmp/a").unwrap(), b"0123__6789");
    assert_eq!(fs.data("/tmp/b").unwrap(), b"0123456789\0\0x");
    assert_eq!(fs.data("/tmp/c").unwrap(), b"012\0\0y");
    assert_eq!(fs.data("/tmp/d").unwrap(), b"0123456789");
    // The sink is told which bytes came from the client.
    let uploads = fs.uploads.lock().unwrap().clone();
    for upload in &uploads {
        assert_eq!(upload.sha256, sha256(&upload.data));
    }
    let told: Vec<_> = uploads
        .iter()
        .map(|u| (u.written.clone(), u.kept, u.size))
        .collect();
    assert_eq!(
        told,
        [
            (vec![(4, 6)], None, 6),
            (vec![(12, 13)], None, 13),
            (vec![(5, 6)], Some(3), 6),
            (vec![], None, 0),
        ]
    );
}

/// The answers are those of OpenSSH 10.0p1 (PROVENANCE.md), each off unless the persona asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn odd_paths_and_offsets_are_answered_as_the_persona_says() {
    if !have_clients() {
        return;
    }
    let stat = |path: &[u8]| (17u8, string_bytes(path));
    let far = 1u64 << 63;
    for posix in [false, true] {
        let mut p = persona();
        let sftp = p.sftp.as_mut().unwrap();
        sftp.posix_paths = posix;
        sftp.offset_overflow_status = posix.then_some(5);
        sftp.close_on_malformed = true;
        let Some(c) = Client::start(p).await else {
            return;
        };
        let got = answers(
            &c,
            &[
                stat(b""),
                // REALPATH of nothing is the home directory either way.
                (16, string("")),
                stat(b"/etc/hostname/"),
                stat(b"/etc/"),
                open("/tmp/new", READ_WRITE | CREAT),
                write(0, far - 1, "x"),
                resize(0, far),
                read(0, far - 1, 1),
                close(0),
                open("/etc/hostname/", 1),
                stat(b"/etc\0/hostname"),
                stat(b"/etc"),
            ],
        )
        .await;
        let codes: Vec<Option<u32>> = got.iter().map(code).collect();
        if posix {
            let (ok, no, bad) = (Some(0), Some(2), Some(5));
            // The last two are not answered: NUL in a path ends the subsystem.
            let failure = Some(4);
            assert_eq!(
                codes,
                [no, None, failure, None, None, bad, bad, bad, ok, failure]
            );
        } else {
            let ok = Some(0);
            assert_eq!(codes[..6], [None, None, None, None, None, ok]);
            assert_eq!(codes[6..], [ok, None, ok, None, Some(2), None]);
        }
        assert_eq!(got[1].0, 104);
        assert!(got[1].1.windows(5).any(|w| w == b"/root"));
    }
}

/// OpenSSH's client asks for the names of the ids it lists, and prints an error when that
/// fails. The reply's layout is the one OpenSSH 10.0p1 sent for the same request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ids_are_translated_to_names() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    p.sftp.as_mut().unwrap().extensions.push(
        serde_yaml_ng::from_str(r#"{ name: users-groups-by-id@openssh.com, value: "1" }"#).unwrap(),
    );
    assert_eq!(p.validate(), Ok(()));
    let Some(c) = Client::start(p).await else {
        return;
    };
    let ask = |users: &[u8], groups: &[u8]| {
        let name = string("users-groups-by-id@openssh.com");
        (
            200,
            [name, string_bytes(users), string_bytes(groups)].concat(),
        )
    };
    let got = answers(
        &c,
        &[
            ask(&[0, 0, 0, 0, 0, 0, 0x10, 0x92], &[0; 4]),
            ask(&[], &[]),
            ask(&[0, 0], &[]),
        ],
    )
    .await;
    let names = [
        string_bytes(&[string("root"), string("")].concat()),
        string_bytes(&string("root")),
    ];
    assert_eq!(got[0], (201, names.concat()));
    assert_eq!(got[1], (201, vec![0; 8]));
    assert_eq!(code(&got[2]), Some(5));
    let run = c.sftp("ls -l /etc\n").await;
    assert_eq!((run.status, run.stderr.as_str()), (Some(0), ""));
    assert!(run.stdout.contains("root     root"), "{}", run.stdout);
    // A file system without names: the extension is not announced and not served, so the
    // client does not ask.
    c.handler
        .fs
        .nameless
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let got = answers(&c, &[ask(&[0; 4], &[])]).await;
    assert_eq!(code(&got[0]), Some(8));
    let run = c.sftp("ls -l /etc\n").await;
    assert_eq!((run.status, run.stderr.as_str()), (Some(0), ""));
}

/// The persona's own schedule starts key exchanges, and the transfer goes on through them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_starts_a_key_exchange_after_the_personas_bytes() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    p.rekey.after_bytes = Some(100_000);
    let Some(c) = Client::start(p).await else {
        return;
    };
    let content = pattern(350_000);
    std::fs::write(c.local("in"), &content).unwrap();
    let up = c.scp(&[], "in", &c.remote("/tmp/x")).await;
    assert_eq!(up.status, Some(0), "{}", up.stderr);
    assert!(c.handler.fs.data("/tmp/x").unwrap() == content);
    let events = c.handler.inner.events();
    let rekeys = events
        .iter()
        .filter(|e| matches!(e, SshEvent::KexComplete { count } if *count > 1))
        .count();
    // How many depends on how much the client has already sent when it hears of the first.
    assert!(rekeys >= 1, "{rekeys}");
}

/// A key exchange in the middle of a compressed transfer: both sides start a new compression
/// context, or the connection breaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compression_survives_a_key_exchange() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    for list in [
        &mut p.kexinit.compression_client_to_server,
        &mut p.kexinit.compression_server_to_client,
    ] {
        *list = vec!["none".into(), "zlib@openssh.com".into()];
    }
    let Some(c) = Client::start(p).await else {
        return;
    };
    let content = pattern(300_000);
    std::fs::write(c.local("in"), &content).unwrap();
    let flags = ["-C", "-o", "RekeyLimit=64K"];
    let up = c.scp(&flags, "in", &c.remote("/tmp/x")).await;
    assert_eq!(up.status, Some(0), "{}", up.stderr);
    let down = c.scp(&flags, &c.remote("/tmp/x"), "out").await;
    assert_eq!(down.status, Some(0), "{}", down.stderr);
    assert!(std::fs::read(c.local("out")).unwrap() == content);
    let rekeys = c.handler.inner.events();
    let rekeys = rekeys
        .iter()
        .filter(|e| matches!(e, SshEvent::KexComplete { count } if *count > 1))
        .count();
    assert!(rekeys > 1, "{rekeys} re-keys");
}

/// The remote shell's part of `scp -O`: which files each argument names was checked against
/// the account's `bash` on OpenSSH 10.0p1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_scp_expands_paths_as_the_remote_shell_does() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    let scp = p.scp.as_mut().unwrap();
    scp.shell_expansion = true;
    scp.posix_paths = true;
    scp.report_paths_as_given = true;
    let Some(c) = Client::start(p).await else {
        return;
    };
    let fs = c.handler.fs.clone();
    for name in ["a1.log", "a2.log", "b1.log", ".a1.log"] {
        fs.put(&format!("/root/docs/{name}"), Node::File(name.into()));
    }
    for (argument, names) in [
        ("docs/[ab]1.log", &["a1.log", "b1.log"][..]),
        ("docs/[!b]*.log", &["a1.log", "a2.log"]),
        ("docs/{b1,a2}.log", &["a2.log", "b1.log"]),
        ("~/docs/a?.log", &["a1.log", "a2.log"]),
        ("docs/.a*", &[".a1.log"]),
    ] {
        let to = c.local("to");
        std::fs::create_dir_all(&to).unwrap();
        let run = c.scp(&["-O", "-T"], &c.remote(argument), "to").await;
        assert_eq!(run.status, Some(0), "{argument}: {}", run.stderr);
        let mut got: Vec<String> = std::fs::read_dir(&to)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        got.sort();
        assert_eq!(got, names, "{argument}");
        std::fs::remove_dir_all(&to).unwrap();
    }
    std::fs::write(c.local("up"), "up").unwrap();
    let run = c.scp(&["-O"], "up", &c.remote("~/docs/")).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(fs.data("/root/docs/up").unwrap(), b"up");
    // A file named as a directory.
    let run = c.scp(&["-O"], "up", &c.remote("docs/a1.log/")).await;
    assert_eq!(run.status, Some(1));
    assert!(run.stderr.contains("docs/a1.log/"), "{}", run.stderr);
    assert_eq!(fs.data("/root/docs/a1.log").unwrap(), b"a1.log");
}

/// The persona's limits hold: open handles, and what one READ may ask for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handles_and_reads_are_limited() {
    if !have_clients() {
        return;
    }
    let mut p = persona();
    let sftp = p.sftp.as_mut().unwrap();
    sftp.limits.max_handles = 2;
    sftp.limits.max_read = 4;
    let Some(c) = Client::start(p).await else {
        return;
    };
    let file = || open("/etc/hostname", 1);
    let got = answers(
        &c,
        &[
            file(),
            file(),
            file(),
            close(0),
            file(),
            read(1, 0, u32::MAX),
            read(1, 4, 100),
        ],
    )
    .await;
    let kinds: Vec<u8> = got.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [102, 102, 101, 101, 102, 103, 103]);
    assert_ne!(code(&got[2]), Some(0));
    assert_eq!(code(&got[3]), Some(0));
    assert_eq!(got[5], data(b"deco"));
    assert_eq!(got[6], data(b"y\n"));
}
