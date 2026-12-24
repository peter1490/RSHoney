//! What one command may cost: a command which asks for a great deal of work ends in bounded
//! time, another session is answered while it runs, and what sessions make the store hold is
//! bounded.
//!
//! The runtime has one thread, so work which gives no turn shows as a gap between the
//! answers to the other session.

mod common;

#[path = "common/lab.rs"]
mod lab;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::RustlsTls;
use rsh_base::{BoxedIo, ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{
    ImapPersona, MailDate, MailStore, MailboxServices, MemoryStore, SearchKey, SearchLimits,
    StoreLimits, StoreSeed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// The longest a command may take, generous for a debug build on a loaded machine.
const TOTAL: Duration = Duration::from_secs(60);
/// The longest the other session may wait between two answers.
const GAP: Duration = Duration::from_secs(2);

struct Server {
    store: Arc<MemoryStore>,
    services: Arc<MailboxServices>,
}

/// An IMAP session over an in-memory connection, logged in.
struct Session {
    io: DuplexStream,
    buf: Vec<u8>,
}

impl Server {
    fn new() -> Self {
        Self::with_seed(&lab::seed())
    }

    fn with_seed(seed: &StoreSeed) -> Self {
        let store = Arc::new(MemoryStore::new(seed, StoreLimits::default()).expect("store builds"));
        let tls: Arc<dyn TlsUpgrader> = Arc::new(RustlsTls::new());
        let services = Arc::new(
            MailboxServices::new(Arc::clone(&store) as Arc<dyn MailStore>)
                .with_auth_policy(Arc::new(lab::LabAccounts))
                .with_tls(tls),
        );
        Self { store, services }
    }

    async fn login(&self, user: &str, password: &str) -> Session {
        self.login_with(lab::imap_persona(), user, password).await
    }

    async fn login_with(&self, persona: Arc<ImapPersona>, user: &str, password: &str) -> Session {
        // Large enough that a session is not made to wait for its reader: the turns it
        // gives are its own.
        let (client, server) = tokio::io::duplex(1 << 26);
        let services = Arc::clone(&self.services);
        tokio::spawn(async move {
            let mut conn = ConnInfo::for_test();
            conn.tls = Some(common::tls_summary());
            rsh_proto_mailbox::imap::serve_connection(
                Box::new(server) as BoxedIo,
                conn,
                persona,
                services,
                lab::LabEnv::shared(),
            )
            .await
        });
        let mut s = Session {
            io: client,
            buf: Vec::new(),
        };
        let reply = s.run("l", &format!("LOGIN {user} {password}")).await;
        assert!(reply.starts_with("l OK"), "{reply}");
        s
    }

    async fn main_user(&self) -> Session {
        self.login("jsmith", "Northwind2026!").await
    }

    async fn other_user(&self) -> Session {
        self.login("mlopez", "Welcome123").await
    }

    /// A mailbox of `name` holding `count` copies of `message`, with `flags`.
    async fn folder(&self, name: &str, message: &[u8], flags: &[String], count: usize) {
        let now = lab::LabEnv::shared().now();
        self.store
            .create("jsmith", name, now)
            .await
            .expect("mailbox made");
        let date = MailDate {
            unix: 1_798_000_000,
            offset_minutes: 0,
        };
        self.store
            .append("jsmith", name, flags, date, Bytes::copy_from_slice(message))
            .await
            .expect("appended");
        let mut have = 1;
        while have < count {
            let uids: Vec<u32> = self
                .store
                .messages("jsmith", name)
                .await
                .expect("listed")
                .iter()
                .take(count - have)
                .map(|m| m.uid)
                .collect();
            self.store
                .copy("jsmith", name, &uids, name)
                .await
                .expect("copied");
            have += uids.len();
        }
    }
}

impl Session {
    async fn send(&mut self, text: &str) {
        self.io.write_all(text.as_bytes()).await.expect("write");
    }

    /// Reads up to the tagged line of `tag`, keeping no more than the last part of what
    /// comes, and returns that line.
    async fn tagged(&mut self, tag: &str) -> String {
        let start = format!("\n{tag} ");
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            let at = self
                .buf
                .windows(start.len())
                .position(|w| w == start.as_bytes())
                .map(|p| p + 1)
                .or_else(|| self.buf.starts_with(&start.as_bytes()[1..]).then_some(0));
            if let Some(at) = at
                && let Some(end) = self.buf[at..].iter().position(|&b| b == b'\n')
            {
                let line = String::from_utf8_lossy(&self.buf[at..at + end]).into_owned();
                self.buf.drain(..=at + end);
                return line.trim_end().to_owned();
            }
            if at.is_none() && self.buf.len() > 4096 {
                let cut = self.buf.len() - 256;
                self.buf.drain(..cut);
            }
            let n = tokio::time::timeout(TOTAL, self.io.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("no reply to {tag} within {TOTAL:?}"))
                .expect("read");
            assert!(n > 0, "the session closed before answering {tag}");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Everything up to the end of the tagged line of `tag`, for a short answer.
    async fn whole(&mut self, tag: &str, command: &str) -> String {
        self.send(&format!("{tag} {command}\r\n")).await;
        let start = format!("\n{tag} ");
        let mut got = std::mem::take(&mut self.buf);
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            let done = got
                .windows(start.len())
                .position(|w| w == start.as_bytes())
                .is_some_and(|at| got[at + 1..].contains(&b'\n'));
            if done {
                return String::from_utf8_lossy(&got).into_owned();
            }
            let n = tokio::time::timeout(TOTAL, self.io.read(&mut chunk))
                .await
                .unwrap_or_else(|_| {
                    let tail =
                        String::from_utf8_lossy(&got[got.len().saturating_sub(600)..]).into_owned();
                    panic!(
                        "no reply to {tag} in time: {} octets, ending {tail:?}",
                        got.len()
                    )
                })
                .expect("read");
            assert!(n > 0, "closed before answering {tag}");
            got.extend_from_slice(&chunk[..n]);
        }
    }

    async fn run(&mut self, tag: &str, command: &str) -> String {
        self.send(&format!("{tag} {command}\r\n")).await;
        self.tagged(tag).await
    }
}

/// Runs `heavy` while `other` sends NOOP after NOOP; returns the tagged line of the last
/// command, the time all took and the longest wait between two answers to the other session.
async fn alongside(
    heavy: &mut Session,
    other: &mut Session,
    tag: &str,
    text: &str,
) -> (String, Duration, Duration) {
    let work = async {
        heavy.send(text).await;
        heavy.tagged(tag).await
    };
    beside(other, work).await
}

/// The same for any work.
async fn beside<T>(
    other: &mut Session,
    work: impl std::future::Future<Output = T>,
) -> (T, Duration, Duration) {
    let start = Instant::now();
    let work = async {
        let done = work.await;
        (done, start.elapsed())
    };
    tokio::pin!(work);
    let mut gap = Duration::ZERO;
    let mut last = Instant::now();
    let mut n = 0u32;
    let done = loop {
        let probe = async {
            n += 1;
            other.run(&format!("n{n}"), "NOOP").await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        tokio::pin!(probe);
        let done = tokio::select! {
            biased;
            () = &mut probe => None,
            done = &mut work => Some(done),
        };
        match done {
            None => {
                gap = gap.max(last.elapsed());
                last = Instant::now();
            }
            Some(done) => {
                // The probe in flight counts too.
                probe.await;
                gap = gap.max(last.elapsed());
                break done;
            }
        }
    };
    (done.0, done.1, gap)
}

/// A message whose subject is `len` octets long.
fn long_subject(len: usize) -> Vec<u8> {
    format!(
        "From: a@example.test\r\nSubject: {}\r\n\r\nbody\r\n",
        "s".repeat(len)
    )
    .into_bytes()
}

/// `levels` multiparts inside each other around a text of `len` octets.
fn nested(levels: usize, len: usize) -> Vec<u8> {
    let mut m = String::from("From: a@example.test\r\nMIME-Version: 1.0\r\n");
    for i in 0..levels {
        m.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=b{i}x\r\n\r\n--b{i}x\r\n"
        ));
    }
    m.push_str("Content-Type: text/plain\r\n\r\n");
    let line = "0123456789012345678901234567890123456789012345678901234567890123\r\n";
    for _ in 0..len / line.len() {
        m.push_str(line);
    }
    for i in (0..levels).rev() {
        m.push_str(&format!("\r\n--b{i}x--\r\n"));
    }
    m.into_bytes()
}

/// A message of `count` header fields.
fn many_fields(count: usize) -> Vec<u8> {
    let mut m = String::new();
    for i in 0..count {
        m.push_str(&format!("X-Field-{i:05}: value\r\n"));
    }
    m.push_str("\r\nbody\r\n");
    m.into_bytes()
}

/// Selects `folder` and runs one command beside another session; asserts both bounds.
async fn bounded(server: &Server, folder: &str, command: &str) -> String {
    bounded_after(server, folder, &[], &format!("h {command}\r\n")).await
}

/// The same after the commands of `before`, with `text` sent as it stands; its last command
/// has the tag `h`.
async fn bounded_after(server: &Server, folder: &str, before: &[String], text: &str) -> String {
    let mut heavy = server.main_user().await;
    let mut other = server.other_user().await;
    let selected = heavy.run("s", &format!("SELECT {folder}")).await;
    assert!(selected.starts_with("s OK"), "{selected}");
    for (i, command) in before.iter().enumerate() {
        let tag = format!("p{i}");
        let done = heavy.run(&tag, command).await;
        assert!(done.contains(" OK"), "{command:.80}: {done}");
    }
    let (line, took, gap) = alongside(&mut heavy, &mut other, "h", text).await;
    let command: String = text.chars().take(72).collect();
    println!(
        "{folder} {:?}: {took:?}, longest wait {gap:?}: {line:.80}",
        command.trim_end()
    );
    assert!(gap < GAP, "{command:.80}: another session waited {gap:?}");
    assert!(took < TOTAL, "{command:.80}: took {took:?}");
    line
}

#[tokio::test]
async fn search_for_header_text_is_bounded() {
    let server = Server::new();
    server
        .folder("Subjects", &long_subject(1 << 20), &[], 32)
        .await;
    let keys: String = (0..40).map(|i| format!(" NOT SUBJECT z{i}")).collect();
    bounded(&server, "Subjects", &format!("SEARCH{keys}")).await;
    let keys: String = (0..40)
        .map(|i| format!(" NOT HEADER Subject z{i}"))
        .collect();
    bounded(&server, "Subjects", &format!("SEARCH{keys}")).await;
}

#[tokio::test]
async fn fetch_of_many_copies_is_bounded() {
    let server = Server::new();
    server.folder("Nested", &nested(32, 1 << 19), &[], 64).await;
    bounded(&server, "Nested", "FETCH 1:* (BODYSTRUCTURE)").await;
}

#[tokio::test]
async fn fetch_of_header_fields_is_bounded() {
    let server = Server::new();
    server.folder("Fields", &many_fields(1000), &[], 128).await;
    let names: Vec<String> = (0..120).map(|i| format!("w{i}")).collect();
    let items: Vec<String> = (0..60)
        .map(|i| format!("BODY.PEEK[HEADER.FIELDS ({} n{i})]", names.join(" ")))
        .collect();
    bounded(
        &server,
        "Fields",
        &format!("FETCH 1:* ({})", items.join(" ")),
    )
    .await;
}

/// A message with what SORT and THREAD read.
fn threaded() -> Vec<u8> {
    let references: String = (0..20).map(|i| format!(" <r{i}@example.test>")).collect();
    format!(
        "From: Ann Example <ann@example.test>\r\nTo: bob@example.test, cy@example.test\r\n\
         Subject: Re: [list] Re: figures\r\nDate: Mon, 7 Dec 2026 10:00:00 +0000\r\n\
         Message-ID: <m@example.test>\r\nReferences:{references}\r\n\r\nbody\r\n"
    )
    .into_bytes()
}

/// A message with one base64 part of `len` octets once decoded.
fn attachment(len: usize) -> Vec<u8> {
    let mut m = String::from(
        "From: a@example.test\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n\
         Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n",
    );
    for _ in 0..len / 57 {
        m.push_str(
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\r\n",
        );
    }
    m.push_str("--z--\r\n");
    m.into_bytes()
}

fn words(n: usize, word: impl Fn(usize) -> String) -> String {
    (0..n).map(word).collect::<Vec<_>>().join(" ")
}

/// A message which is nothing but encoded text.
fn encoded_text(len: usize) -> Vec<u8> {
    let mut m = String::from(
        "From: a@example.test\r\nMIME-Version: 1.0\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n",
    );
    for _ in 0..len / 57 {
        m.push_str(
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\r\n",
        );
    }
    m.into_bytes()
}

/// Every command which goes over messages, items, keys, mailboxes or flags, each asked for
/// as much as the limits of the persona and the store let through: every one is answered
/// within `TOTAL` and keeps no other session waiting `GAP`.
#[tokio::test]
async fn every_command_that_loops_is_bounded() {
    let server = Server::new();
    let labels: Vec<String> = (0..64).map(|i| format!("Label{i:02}")).collect();
    let label_list = labels.join(" ");
    server.folder("Flags", &threaded(), &labels, 4096).await;
    server.folder("Nested", &nested(32, 1 << 19), &[], 64).await;
    server.folder("Fields", &many_fields(1000), &[], 192).await;
    server.folder("Bin", &attachment(1 << 19), &[], 64).await;
    server.folder("Text", &encoded_text(1 << 19), &[], 64).await;
    let now = lab::LabEnv::shared().now();
    for i in 0..200 {
        let name = format!("tree/branch-{i:03}/aaaaaaaaaaaaaaaaaaaaaaaa");
        server
            .store
            .create("jsmith", &name, now)
            .await
            .expect("mailbox made");
    }
    let validity = server
        .store
        .status("jsmith", "Flags")
        .await
        .expect("status")
        .uid_validity;
    let odd: String = (0..900)
        .map(|i| (2 * i + 1).to_string())
        .collect::<Vec<_>>()
        .join(",");
    let patterns = words(128, |i| format!("*a*a*a*a*a*a*{i}"));
    // Sixty names a group and sixteen groups are the most a NOTIFY takes.
    let watched = words(15, |g| {
        let names = words(60, |i| format!("tree/n{g}-{i}"));
        format!("(mailboxes ({names}) (MessageNew MessageExpunge))")
    });
    let pipelined = |command: &str, n: usize| -> String {
        let mut text: String = (0..n).map(|i| format!("q{i} {command}\r\n")).collect();
        text.push_str(&format!("h {command}\r\n"));
        text
    };
    let one = |command: String| format!("h {command}\r\n");
    let mut multiappend = String::from("h APPEND Bin");
    for _ in 0..64 {
        let m = String::from_utf8_lossy(&threaded()).into_owned();
        multiappend.push_str(&format!(" {{{}+}}\r\n{m}", m.len()));
    }
    multiappend.push_str("\r\n");

    // (mailbox selected, commands before, what is sent and measured)
    let rows: Vec<(&str, Vec<String>, String)> = vec![
        // SEARCH: flag keys, keys relative to the session, sets, text and header keys.
        (
            "Flags",
            vec![],
            one(format!(
                "SEARCH {}",
                words(200, |_| "KEYWORD Label63".into())
            )),
        ),
        (
            "Flags",
            vec![],
            one(format!(
                "SEARCH {}",
                words(500, |i| format!("OLDER {}", i + 1))
            )),
        ),
        (
            "Flags",
            vec![],
            one(format!("SEARCH {}", words(14, |_| format!("UID {odd}")))),
        ),
        (
            "Fields",
            vec![],
            one(format!(
                "SEARCH {}{}",
                "OR ".repeat(200),
                words(201, |i| format!("TEXT zz{i}"))
            )),
        ),
        (
            "Nested",
            vec![],
            one(format!(
                "SEARCH {}",
                words(40, |i| format!("NOT TEXT zz{i}"))
            )),
        ),
        // SORT and THREAD.
        (
            "Flags",
            vec![],
            one("SORT (SUBJECT DATE FROM TO CC) UTF-8 ALL".into()),
        ),
        ("Flags", vec![], one("THREAD REFERENCES UTF-8 ALL".into())),
        ("Flags", vec![], one("THREAD REFS UTF-8 ALL".into())),
        (
            "Flags",
            vec![],
            one("UID THREAD ORDEREDSUBJECT UTF-8 ALL".into()),
        ),
        // FETCH.
        (
            "Flags",
            vec![],
            one("FETCH 1:* (FLAGS UID RFC822.SIZE INTERNALDATE)".into()),
        ),
        (
            "Flags",
            vec![],
            one("FETCH 1:* (ENVELOPE BODY.PEEK[HEADER.FIELDS (SUBJECT)] PREVIEW)".into()),
        ),
        ("Nested", vec![], one("FETCH 1:* (BODY ENVELOPE)".into())),
        (
            "Bin",
            vec![],
            one(format!(
                "FETCH 1:* ({})",
                words(100, |i| format!("BINARY.SIZE[{}]", 1 + i % 2))
            )),
        ),
        ("Bin", vec![], one("FETCH 1:* (BINARY.PEEK[1])".into())),
        // The whole message with its encoded parts decoded.
        (
            "Bin",
            vec![],
            one(format!(
                "FETCH 1:* ({})",
                words(60, |_| "BINARY.SIZE[] BINARY.SIZE[TEXT]".into())
            )),
        ),
        ("Bin", vec![], one("FETCH 1:* (BINARY.PEEK[])".into())),
        // A set of as many ranges as a line holds, and as many keys as hold one.
        (
            "Flags",
            vec![],
            one(format!("UID FETCH {}1 (UID)", "1:*,".repeat(15_000))),
        ),
        (
            "Flags",
            vec![],
            one(format!(
                "SEARCH {}ALL",
                format!("UID {}1 ", "2,".repeat(60)).repeat(400)
            )),
        ),
        (
            "Text",
            vec![],
            one(format!(
                "FETCH 1:* ({})",
                words(100, |_| "BINARY.SIZE[TEXT]".into())
            )),
        ),
        ("Nested", vec![], one("FETCH 1:* (BODY.PEEK[])".into())),
        // STATUS, LIST and SELECT.
        (
            "Flags",
            vec![],
            one("STATUS Flags (MESSAGES UNSEEN SIZE)".into()),
        ),
        (
            "Flags",
            vec![],
            one(format!(
                "LIST \"\" ({patterns}) RETURN (STATUS (MESSAGES UNSEEN SIZE))"
            )),
        ),
        (
            "Flags",
            vec![],
            one("LIST \"\" * RETURN (CHILDREN STATUS (MESSAGES SIZE))".into()),
        ),
        (
            "Flags",
            vec!["ENABLE QRESYNC".into()],
            one(format!("SELECT Flags (QRESYNC ({validity} 1))")),
        ),
        // Pipelined commands, alone and with NOTIFY watching many names.
        ("Flags", vec![], pipelined("NOOP", 300)),
        ("Flags", vec![], pipelined("CHECK", 300)),
        (
            "Flags",
            vec![format!(
                "NOTIFY SET (selected (MessageNew MessageExpunge FlagChange)) {watched}"
            )],
            pipelined("NOOP", 100),
        ),
        // APPEND of many messages at once.
        ("Flags", vec![], multiappend),
        // STORE, COPY, MOVE, EXPUNGE, CLOSE.
        (
            "Flags",
            vec![],
            one(format!("STORE 1:* -FLAGS ({label_list})")),
        ),
        (
            "Flags",
            vec![],
            one(format!("STORE 1:* +FLAGS.SILENT ({label_list})")),
        ),
        (
            "Flags",
            vec![],
            one(format!("STORE 1:* FLAGS ({label_list} \\Deleted)")),
        ),
        (
            "Flags",
            vec!["CREATE Other".into()],
            one("COPY 1:* Other".into()),
        ),
        ("Flags", vec![], one("EXPUNGE".into())),
        ("Other", vec![], one("MOVE 1:* Flags".into())),
        (
            "Flags",
            vec!["STORE 1:* +FLAGS.SILENT (\\Deleted)".into()],
            one("CLOSE".into()),
        ),
        // Mailboxes.
        (
            "Nested",
            vec!["CREATE tree".into()],
            one("RENAME tree wood".into()),
        ),
        ("Nested", vec![], one("DELETE Nested".into())),
    ];
    for (folder, before, text) in rows {
        let line = bounded_after(&server, folder, &before, &text).await;
        assert!(
            line.starts_with("h OK") || line.starts_with("h NO"),
            "{:.80}: {line}",
            text
        );
    }
}

/// `limits.command_work_max` set low: what goes over it is refused with what was answered
/// left well formed, and the next command has the whole budget again.
#[tokio::test]
async fn a_command_past_the_work_budget_is_refused_and_the_session_goes_on() {
    let server = Server::new();
    server.folder("Many", &threaded(), &[], 2048).await;
    let now = lab::LabEnv::shared().now();
    for i in 0..100 {
        let name = format!("box-{i:03}");
        server
            .store
            .create("jsmith", &name, now)
            .await
            .expect("mailbox made");
    }
    let mut persona = (*lab::imap_persona()).clone();
    persona.limits.command_work_max = 1 << 16;
    let mut s = server
        .login_with(Arc::new(persona), "jsmith", "Northwind2026!")
        .await;
    assert!(s.run("s", "SELECT Many").await.starts_with("s OK"));
    let out = s.whole("f", "FETCH 1:* (BODYSTRUCTURE)").await;
    let answered = out.lines().filter(|l| l.starts_with("* ")).count();
    assert!(answered > 0 && answered < 2048, "{answered}");
    assert!(
        out.lines()
            .filter(|l| l.starts_with("* "))
            .all(|l| l.contains(" FETCH (BODYSTRUCTURE (") && l.ends_with("))")),
        "{out:.600}"
    );
    assert!(out.contains("\r\nf NO [SERVERBUG]"), "{out:.600}");
    let asked = words(100, |i| format!("OLDER {}", i + 1));
    let refused = s.run("o", &format!("SEARCH {asked}")).await;
    assert!(refused.starts_with("o NO [SERVERBUG]"), "{refused}");
    // A search stopped on the way answers with what it had found.
    let found = s.whole("t", "SEARCH BODY body").await;
    let numbers = found
        .lines()
        .find_map(|l| l.strip_prefix("* SEARCH"))
        .expect("a SEARCH line")
        .split_whitespace()
        .count();
    assert!(numbers < 2048, "{numbers}");
    assert!(found.contains("\r\nt OK"), "{found}");
    let listed = s
        .run(
            "l",
            &format!("LIST \"\" ({})", words(128, |i| format!("*x{i}"))),
        )
        .await;
    assert!(listed.starts_with("l NO [SERVERBUG]"), "{listed}");
    let one = s.whole("g", "FETCH 7 (BODYSTRUCTURE)").await;
    assert!(one.contains("* 7 FETCH ("), "{one}");
    assert!(one.contains("\r\ng OK"), "{one}");
}

/// Messages and flag octets all the mailboxes of the main user hold.
async fn held(server: &Server) -> (usize, usize) {
    let mut messages = 0;
    let mut octets = 0;
    for f in server.store.folders("jsmith").await.expect("folders") {
        for m in server
            .store
            .messages("jsmith", &f.name)
            .await
            .expect("messages")
        {
            messages += 1;
            octets += m.flags.iter().map(|x| x.len()).sum::<usize>();
        }
    }
    (messages, octets)
}

#[tokio::test]
async fn copies_and_flags_are_held_within_a_budget() {
    let server = Server::new();
    server
        .folder("Many", b"Subject: x\r\n\r\nx\r\n", &[], 2048)
        .await;
    let mut s = server.main_user().await;
    assert!(s.run("a", "SELECT Many").await.starts_with("a OK"));
    let keywords: Vec<String> = (0..100).map(|i| format!("Label-number-{i:03}")).collect();
    let mut refused = Vec::new();
    let store = s
        .run("b", &format!("STORE 1:* +FLAGS ({})", keywords.join(" ")))
        .await;
    if !store.starts_with("b OK") {
        refused.push(store);
    }
    for i in 0..12 {
        let made = s.run(&format!("c{i}"), &format!("CREATE f{i}")).await;
        assert!(made.contains(" OK"), "{made}");
        let copied = s.run(&format!("d{i}"), &format!("COPY 1:* f{i}")).await;
        if !copied.contains(" OK") {
            refused.push(copied);
            break;
        }
    }
    let (messages, octets) = held(&server).await;
    println!("held {messages} messages, {octets} octets of flags; refused: {refused:?}");
    assert!(!refused.is_empty(), "nothing was refused");
    assert!(
        refused
            .iter()
            .all(|r| r.contains("[OVERQUOTA]") || r.contains("[LIMIT]")),
        "{refused:?}"
    );
    // Without a budget: 26624 messages and 42 MB of flag text, ten times that in memory.
    assert!(messages < 20_000, "{messages}");
    assert!(octets < 16 << 20, "{octets}");
}

/// One header line of 16 MiB, asked for through HEADER.FIELDS in every copy and every item,
/// one octet at a time: only what is asked is copied. Then the same with the 16 MiB in the
/// name of the field.
#[tokio::test]
async fn header_fields_cost_what_is_asked_of_them_not_what_the_header_holds() {
    let server = Server::new();
    let line = "s".repeat(16 << 20);
    for (folder, message) in [
        ("Line", format!("X: {line}\r\n\r\nbody\r\n")),
        ("Name", format!("{line}: v\r\n\r\nbody\r\n")),
    ] {
        server.folder(folder, message.as_bytes(), &[], 512).await;
        let items = words(4, |i| {
            format!(
                "BODY.PEEK[HEADER.FIELDS (X n{i})]<0.1> \
                 BODY.PEEK[HEADER.FIELDS.NOT (n{i})]<0.1>"
            )
        });
        let line = bounded(&server, folder, &format!("FETCH 1:* ({items})")).await;
        assert!(line.starts_with("h OK"), "{line}");
    }
}

/// A search string outside ASCII is folded once, not for every field and part it is looked
/// for in.
#[tokio::test]
async fn search_for_non_ascii_text_is_bounded() {
    let server = Server::new();
    let fields = format!("{}\r\nx\r\n", "Subject: x\r\n".repeat(1000));
    server.folder("Subjects", fields.as_bytes(), &[], 256).await;
    let parts = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=p\r\n\r\n{}--p--\r\n",
        "--p\r\n\r\nx\r\n".repeat(990)
    );
    server.folder("Parts", parts.as_bytes(), &[], 256).await;
    let needle = "\u{e9}".repeat(30_000);
    for (folder, key) in [("Subjects", "SUBJECT"), ("Parts", "BODY")] {
        let command = format!(
            "SEARCH CHARSET UTF-8 NOT {key} {{{}+}}\r\n{needle}",
            needle.len()
        );
        let line = bounded(&server, folder, &command).await;
        assert!(line.starts_with("h OK"), "{line}");
    }
}

/// Octets of a header which are read again for every copy of a message count against the
/// command: a transfer encoding, the names HEADER.FIELDS compares and those a search key
/// compares. Counted, not timed: the budget is set to hold one such message but not all.
#[tokio::test]
async fn header_octets_read_again_for_each_copy_are_paid_for() {
    let server = Server::new();
    let encoded = format!(
        "Content-Transfer-Encoding: {}\r\n\r\nx\r\n",
        "x".repeat(1 << 20)
    );
    server.folder("Encoded", encoded.as_bytes(), &[], 64).await;
    let long = "n".repeat(32 << 10);
    let names: String = (0..32).map(|i| format!("{long}{i:02}: v\r\n")).collect();
    let names = format!("{names}\r\nbody\r\n");
    server.folder("Names", names.as_bytes(), &[], 64).await;
    server.folder("Few", names.as_bytes(), &[], 8).await;
    let mut persona = (*lab::imap_persona()).clone();
    persona.limits.command_work_max = 1 << 24;
    let mut s = server
        .login_with(Arc::new(persona), "jsmith", "Northwind2026!")
        .await;
    let found = |reply: &str| {
        reply
            .lines()
            .find_map(|l| l.strip_prefix("* SEARCH"))
            .expect("a SEARCH line")
            .split_whitespace()
            .count()
    };
    let asked = format!("{{{}+}}\r\n{long}zz", long.len() + 2);
    assert!(s.run("a", "SELECT Encoded").await.starts_with("a OK"));
    let reply = s.run("b", "FETCH 1:* (BINARY.PEEK[1])").await;
    assert!(reply.starts_with("b NO [SERVERBUG]"), "{reply:.200}");
    let reply = s.whole("c", "SEARCH NOT BODY zz").await;
    assert!(found(&reply) < 64, "{}", found(&reply));
    assert!(s.run("d", "SELECT Names").await.starts_with("d OK"));
    let reply = s
        .run(
            "e",
            &format!("FETCH 1:* (BODY.PEEK[HEADER.FIELDS ({asked})]<0.1>)"),
        )
        .await;
    assert!(reply.starts_with("e NO [SERVERBUG]"), "{reply:.200}");
    assert!(s.run("f", "SELECT Few").await.starts_with("f OK"));
    let keys = words(3, |_| format!("NOT HEADER {asked} zz"));
    let reply = s.whole("g", &format!("SEARCH {keys}")).await;
    assert!(found(&reply) < 8, "{}", found(&reply));
    // The Date field is looked for by every key, behind all the others.
    let dated = format!(
        "{}Date: Mon, 7 Dec 2026 10:00:00 +0000\r\n\r\nbody\r\n",
        "X: v\r\n".repeat(1000)
    );
    server.folder("Dated", dated.as_bytes(), &[], 32).await;
    assert!(s.run("h", "SELECT Dated").await.starts_with("h OK"));
    let keys = words(500, |_| "NOT SENTBEFORE 1-Jan-1990".into());
    let reply = s.whole("i", &format!("SEARCH {keys}")).await;
    assert!(found(&reply) < 32, "{}", found(&reply));
}

/// A charset name of a part is looked up for every key: one a megabyte of blanks long is
/// read once for each message, not once for each key.
#[tokio::test]
async fn search_over_long_part_names_is_bounded() {
    let server = Server::new();
    let message = format!(
        "Content-Type: text/plain; charset=\"{}utf-8\"\r\n\r\nx\r\n",
        " ".repeat(1 << 20)
    );
    server.folder("Charset", message.as_bytes(), &[], 256).await;
    let keys = words(200, |i| format!("NOT BODY zz{i}"));
    let line = bounded(&server, "Charset", &format!("SEARCH {keys}")).await;
    assert!(line.starts_with("h OK"), "{line}");
}

/// TOP reads the whole message to find where its header ends, however little it sends:
/// pipelined, it still gives other sessions their turns. Counted, not timed: how often the
/// other session is answered while the commands run.
#[tokio::test]
async fn pop3_top_pays_for_what_it_reads() {
    // A store which keeps a bare LF as it came.
    let mut seed = lab::seed();
    seed.bare_lf_as_crlf = false;
    seed.cr_as_from_lf_store = false;
    let server = Server::with_seed(&seed);
    // A header which ends at a bare LF: nothing later ends it the other way.
    let message = format!("A: b\n\n{}\n", "x".repeat(1 << 20));
    let date = MailDate {
        unix: 1_798_000_000,
        offset_minutes: 0,
    };
    server
        .store
        .append(
            "jsmith",
            "INBOX",
            &[],
            date,
            Bytes::from(message.into_bytes()),
        )
        .await
        .expect("appended");
    let count = server
        .store
        .messages("jsmith", "INBOX")
        .await
        .expect("listed")
        .len();
    let mut other = server.other_user().await;
    let (mut client, served) = tokio::io::duplex(1 << 20);
    let services = Arc::clone(&server.services);
    tokio::spawn(async move {
        let mut conn = ConnInfo::for_test();
        conn.tls = Some(common::tls_summary());
        rsh_proto_mailbox::pop3::serve_connection(
            Box::new(served) as BoxedIo,
            conn,
            lab::pop3_persona(),
            services,
            lab::LabEnv::shared(),
        )
        .await
    });
    // Signed in first, so that only the time of the TOPs is counted.
    let login = b"USER jsmith\r\nPASS Northwind2026!\r\n";
    client.write_all(login).await.expect("write");
    let mut greeted = Vec::new();
    while greeted.iter().filter(|&&b| b == b'\n').count() < 3 {
        let mut chunk = [0u8; 1024];
        let n = client.read(&mut chunk).await.expect("read");
        assert!(n > 0, "closed while signing in");
        greeted.extend_from_slice(&chunk[..n]);
    }
    let commands = format!("{}QUIT\r\n", format!("TOP {count} 0\r\n").repeat(96));
    let work = async {
        client.write_all(commands.as_bytes()).await.expect("write");
        let mut all = Vec::new();
        client.read_to_end(&mut all).await.expect("read");
        String::from_utf8_lossy(&all).into_owned()
    };
    tokio::pin!(work);
    let mut answered = 0u32;
    let out = loop {
        let tag = format!("n{answered}");
        tokio::select! {
            biased;
            out = &mut work => break out,
            _ = other.run(&tag, "NOOP") => answered += 1,
        }
    };
    println!("TOP: the other session was answered {answered} times");
    assert_eq!(out.matches("A: b").count(), 96, "{out:.600}");
    assert!(answered >= 12, "answered {answered} times in 96 commands");
}

/// A search whose future is dropped ends on the blocking pool too. The runtime waits for
/// that pool when it goes, so a search which went on would hold up the end of the test.
#[test]
fn a_search_nobody_waits_for_ends() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let server = Server::new();
        server
            .folder("Subjects", &long_subject(1 << 16), &[], 2048)
            .await;
        let keys = (0..100)
            .map(|i| SearchKey::Not(Box::new(SearchKey::Subject(format!("z{i}").into_bytes()))));
        let key = SearchKey::And(keys.collect());
        let limits = SearchLimits {
            scan_bytes: u64::MAX,
            work: u64::MAX,
            mime_depth: 8,
            mime_parts: 64,
            dateless_sent_at_epoch: false,
        };
        let search = server.store.search("jsmith", "Subjects", &key, limits);
        let waited = tokio::time::timeout(Duration::from_millis(100), search).await;
        assert!(waited.is_err(), "the search was over too soon to tell");
    });
    let dropped = Instant::now();
    drop(runtime);
    // One message is 6 MB of subjects to search; all of them are 2048 times that.
    let took = dropped.elapsed();
    assert!(took < Duration::from_secs(20), "it went on for {took:?}");
}

/// An address field of megabytes is read once for the whole ENVELOPE, away from the other
/// sessions, on its own and inside the BODYSTRUCTURE of an encapsulated message.
#[tokio::test]
async fn envelope_of_a_long_address_field_keeps_no_other_session_waiting() {
    const LEN: usize = 30 << 20;
    for (kind, from) in [
        ("words", "a ".repeat(LEN / 2)),
        ("word", "a".repeat(LEN)),
        ("quoted", format!("\"{}\"", " ".repeat(LEN))),
        ("comment", format!("({}) a@example.test", "a".repeat(LEN))),
    ] {
        let message = format!("From: {from}\r\n\r\nbody\r\n");
        let outer = format!("MIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n{message}");
        for (folder, message, item) in [
            ("Envelope", message, "ENVELOPE"),
            ("Within", outer, "BODYSTRUCTURE"),
        ] {
            println!("{kind} {item}");
            let server = Server::new();
            server.folder(folder, message.as_bytes(), &[], 2).await;
            let line = bounded(&server, folder, &format!("FETCH 1:* ({item})")).await;
            assert!(line.starts_with("h OK"), "{line}");
        }
    }
}
