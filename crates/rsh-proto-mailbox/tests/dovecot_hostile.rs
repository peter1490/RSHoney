//! Property tests of the engines serving the captured Dovecot persona, whose options
//! (PREVIEW, `SORT RETURN`, NOTIFY, refused commands, keyword announcements) no hand-written
//! fixture turns on: arbitrary bytes and command sequences must end a session without a panic
//! and with bounded buffering.

mod common;

#[path = "common/lab.rs"]
mod lab;

use std::sync::Arc;
use std::time::Duration;

use common::{PassThroughTls, tls_summary};
use lab::{LabAccounts, LabEnv, imap_persona, pop3_persona};
use proptest::prelude::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{MailboxServices, MailboxSummary, MemoryStore, StoreLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BUFFER_BOUND: usize = 131_072 + 65_536;

fn run(pop3: bool, tls_on: bool, input: Vec<u8>, chunk: usize) -> (MailboxSummary, usize) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let store =
            Arc::new(MemoryStore::new(&lab::seed(), StoreLimits::default()).expect("store"));
        let tls: Arc<dyn TlsUpgrader> = Arc::new(PassThroughTls);
        let services = Arc::new(
            MailboxServices::new(store)
                .with_auth_policy(Arc::new(LabAccounts))
                .with_tls(tls),
        );
        let env = LabEnv::shared();
        let mut conn = ConnInfo::for_test();
        if tls_on {
            conn.tls = Some(tls_summary());
        }
        let (client, server) = tokio::io::duplex(1 << 20);
        let done = tokio::spawn(async move {
            if pop3 {
                rsh_proto_mailbox::pop3::serve_connection(
                    server,
                    conn,
                    pop3_persona(),
                    services,
                    env,
                )
                .await
            } else {
                rsh_proto_mailbox::imap::serve_connection(
                    server,
                    conn,
                    imap_persona(),
                    services,
                    env,
                )
                .await
            }
            .expect("persona accepted")
        });
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut n = 0usize;
            let mut buf = [0u8; 16_384];
            while let Ok(k) = rd.read(&mut buf).await {
                if k == 0 {
                    break;
                }
                n = n.saturating_add(k);
            }
            n
        });
        for c in input.chunks(chunk.max(1)) {
            if wr.write_all(c).await.is_err() {
                break;
            }
            // The engine sees the input in pieces, lines cut anywhere.
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        let _ = wr.shutdown().await;
        let summary = tokio::time::timeout(Duration::from_secs(14_400), done)
            .await
            .expect("the session ends once the client stops")
            .expect("the engine did not panic");
        drop(wr);
        (summary, reader.await.expect("reader"))
    })
}

/// SEARCH, SORT and THREAD keys nested as deep as the persona takes are served on the stack
/// of an ordinary thread; each step over them walks the whole key.
#[tokio::test]
async fn keys_nested_as_deep_as_the_persona_takes_are_served() {
    let persona = imap_persona();
    let deepest = persona.limits.nesting_max - 1;
    let store = Arc::new(MemoryStore::new(&lab::seed(), StoreLimits::default()).expect("store"));
    let tls: Arc<dyn TlsUpgrader> = Arc::new(PassThroughTls);
    let services = Arc::new(
        MailboxServices::new(store)
            .with_auth_policy(Arc::new(LabAccounts))
            .with_tls(tls),
    );
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(tls_summary());
    let (client, server) = tokio::io::duplex(1 << 20);
    let env = LabEnv::shared();
    let task = tokio::spawn(rsh_proto_mailbox::imap::serve_connection(
        server, conn, persona, services, env,
    ));
    let mut c = common::Client::new(client);
    c.line().await;
    c.send("a LOGIN jsmith Northwind2026!\r\n").await;
    assert!(c.until_tag("a").await.contains("a OK"));
    c.send("b SELECT INBOX\r\n").await;
    assert!(c.until_tag("b").await.contains("b OK"));
    let keys = [
        format!("{}ALL{}", "(".repeat(deepest), ")".repeat(deepest)),
        format!("{}BODY x", "NOT ".repeat(deepest)),
        format!("{}KEYWORD x", "OR SEEN ".repeat(deepest)),
    ];
    let mut n = 0;
    for key in &keys {
        for verb in [
            "SEARCH",
            "UID SEARCH CHARSET UTF-8",
            "SORT (ARRIVAL) UTF-8",
            "THREAD REFERENCES UTF-8",
        ] {
            n += 1;
            c.send(format!("t{n} {verb} {key}\r\n")).await;
            let reply = c.until_tag(&format!("t{n}")).await;
            assert!(reply.contains(&format!("t{n} OK")), "{verb}: {reply:.200}");
        }
    }
    task.abort();
}

/// Arguments that reach the options of the captured persona.
fn token() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("1".to_owned()),
        Just("1:*".to_owned()),
        Just("INBOX".to_owned()),
        Just("Work.2026".to_owned()),
        Just("RETURN (ALL MIN MAX COUNT)".to_owned()),
        Just("(REVERSE DATE SIZE) UTF-8 ALL".to_owned()),
        Just("(PREVIEW)".to_owned()),
        Just("PREVIEW (LAZY)".to_owned()),
        Just("(PREVIEW (FOO) BINARY.PEEK[1])".to_owned()),
        Just("BINARY[1.1]<0.4294967295>".to_owned()),
        Just("SET STATUS (PERSONAL (MessageNew MessageExpunge FlagChange))".to_owned()),
        Just("SET (PERSONAL (AnnotationChange NoSuchEvent))".to_owned()),
        Just("SET".to_owned()),
        Just("NONE".to_owned()),
        Just("(SUBSCRIBED RECURSIVEMATCH)".to_owned()),
        Just("\"\" %".to_owned()),
        Just("+FLAGS ($NewKeyword \\Deleted)".to_owned()),
        Just("{3+}\r\nabc".to_owned()),
        Just("{200000000}\r\n".to_owned()),
        Just("(MESSAGES DELETED DELETED-STORAGE HIGHESTMODSEQ)".to_owned()),
        Just("(".to_owned()),
        Just("\"".to_owned()),
        Just("99 INBOX {3+}\r\nabc".to_owned()),
        Just("3 Archive (\\Seen) {3}\r\nabc".to_owned()),
        Just("OLDER 0 YOUNGER 99999999999999999999".to_owned()),
        Just("SAVEDBEFORE 1-Jan-2027 FUZZY OR NOT".to_owned()),
        Just("(SNIPPET (LAZY=FUZZY) SAVEDATE BODY.PEEK[0.MIME])".to_owned()),
        Just("(BODY.PEEK[HEADER.FIELDS (\"a b\" Subject)]) (CHANGEDSINCE 0)".to_owned()),
        Just("(DISPLAYFROM REVERSE RELEVANCY) UTF-8 ALL".to_owned()),
        Just("REFS UTF-8 ALL".to_owned()),
        Just("\"a\\qb\" x".to_owned()),
        Just("BODY[]<4294967295.4294967295>".to_owned()),
        "[ -~]{0,12}",
    ]
}

fn command() -> impl Strategy<Value = String> {
    let verb = prop::sample::select(vec![
        "CAPABILITY",
        "NOOP",
        "LOGIN",
        "XLIST",
        "LIST",
        "LSUB",
        "STATUS",
        "SELECT",
        "EXAMINE",
        "CREATE",
        "DELETE",
        "RENAME",
        "SUBSCRIBE",
        "APPEND",
        "CHECK",
        "CLOSE",
        "EXPUNGE",
        "SEARCH",
        "SORT",
        "THREAD",
        "FETCH",
        "STORE",
        "COPY",
        "MOVE",
        "UID",
        "UID FETCH",
        "UID SORT",
        "UID FOO",
        "REPLACE",
        "UID REPLACE",
        "ID",
        "AUTHENTICATE",
        "IDLE",
        "DONE",
        "NOTIFY",
        "GETMETADATA",
        "ENABLE",
        "COMPRESS",
        "",
    ]);
    (
        "[a-z0-9]{0,4}",
        verb,
        prop::collection::vec(token(), 0..5),
        prop::bool::ANY,
    )
        .prop_map(|(tag, verb, args, lf)| {
            let mut s = format!("{tag} {verb}");
            for a in args {
                s.push(' ');
                s.push_str(&a);
            }
            s.push_str(if lf { "\n" } else { "\r\n" });
            s
        })
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(96)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(
        pop3 in prop::bool::ANY,
        tls in prop::bool::ANY,
        input in prop::collection::vec(any::<u8>(), 0..4096),
        chunk in 1usize..512,
    ) {
        let len = input.len();
        let (s, _) = run(pop3, tls, input, chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(s.bytes_in <= len as u64);
    }

    /// Lines made of the bytes the streaming checks look at, before and after login.
    #[test]
    fn imap_lines_in_pieces(
        login in prop::bool::ANY,
        lines in "([ a1NOPSELCT(){}\"\\\\+~\\[\\]<>\r\n\u{0}\u{1}\u{7f}\u{80}0-9*%]{0,30}\r?\n){0,8}",
        chunk in 1usize..24,
    ) {
        let mut input = Vec::new();
        if login {
            input.extend_from_slice(b"l LOGIN jsmith Northwind2026!\r\n");
        }
        // One byte per character, so that 0x80 stays a single byte.
        input.extend(lines.chars().map(|c| c as u8));
        let (s, _) = run(false, true, input, chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
    }

    #[test]
    fn imap_sequences_after_login(
        cmds in prop::collection::vec(command(), 0..24),
        chunk in 1usize..4096,
    ) {
        let mut input = String::from("l LOGIN jsmith Northwind2026!\r\ns SELECT INBOX\r\n");
        for c in &cmds {
            input.push_str(c);
        }
        let (s, out) = run(false, true, input.into_bytes(), chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(out > 0);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("jsmith"));
    }

    #[test]
    fn pop3_sequences_after_login(
        cmds in prop::collection::vec(
            (
                prop::sample::select(vec![
                    "CAPA", "STAT", "LIST", "UIDL", "RETR", "TOP", "DELE", "NOOP", "RSET", "QUIT",
                    "APOP", "AUTH", "XTND", "",
                ]),
                "[ 0-9a-zA-Z*=-]{0,16}",
            ),
            0..24,
        ),
        chunk in 1usize..4096,
    ) {
        let mut input = String::from("USER jsmith\r\nPASS Northwind2026!\r\n");
        for (verb, arg) in &cmds {
            input.push_str(&format!("{verb} {arg}\r\n"));
        }
        let (s, out) = run(true, true, input.into_bytes(), chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(out > 0);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("jsmith"));
    }
}
