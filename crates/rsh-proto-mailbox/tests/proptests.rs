//! Property tests: arbitrary bytes into both engines, and arbitrary command sequences after
//! login. Every session must end without a panic, with bounded buffering, once the client
//! stops sending.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{MailboxSummary, StartTlsPipelined};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Debug)]
enum Engine {
    ImapA,
    ImapB,
    Pop3A,
    Pop3B,
    /// Persona B, processing bytes pipelined after STARTTLS so a scripted login goes through.
    ImapBPipelined,
    /// Persona B, processing bytes pipelined after STLS.
    Pop3BPipelined,
    /// Persona A with every extension.
    ImapExt,
}

/// Largest input buffering any fixture allows: IMAP A's `command_max` plus one line.
const BUFFER_BOUND: usize = 65_536 + 8_192 + 8_192;

/// Runs one session on a paused-time runtime: sends `input` in `chunks`, closes the write
/// side, drains the output, and returns the summary and the output size.
fn run(engine: Engine, input: Vec<u8>, chunk: usize) -> (MailboxSummary, usize) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let rig = Rig::new();
        let tls: Option<Arc<dyn TlsUpgrader>> = Some(Arc::new(PassThroughTls));
        let (client, done) = match engine {
            Engine::ImapA => start_imap(imap_a(), &rig, tls, ConnInfo::for_test()),
            Engine::ImapB => start_imap(imap_b(), &rig, tls, ConnInfo::for_test()),
            Engine::Pop3A => start_pop3(pop3_a(), &rig, tls, ConnInfo::for_test()),
            Engine::Pop3B => start_pop3(pop3_b(), &rig, tls, ConnInfo::for_test()),
            Engine::ImapExt => start_imap(imap_ext(), &rig, tls, ConnInfo::for_test()),
            Engine::ImapBPipelined => {
                let mut p = imap_b();
                p.starttls.pipelined_input = StartTlsPipelined::Process;
                start_imap(p, &rig, tls, ConnInfo::for_test())
            }
            Engine::Pop3BPipelined => {
                let mut p = pop3_b();
                p.stls.pipelined_input = StartTlsPipelined::Process;
                start_pop3(p, &rig, tls, ConnInfo::for_test())
            }
        };
        let (mut rd, mut wr) = tokio::io::split(client.into_inner());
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
        }
        let _ = wr.shutdown().await;
        let summary = tokio::time::timeout(Duration::from_secs(7_200), done)
            .await
            .expect("the session ends once the client stops")
            .expect("the engine did not panic");
        drop(wr);
        let out = reader.await.expect("reader");
        (summary, out)
    })
}

fn engine() -> impl Strategy<Value = Engine> {
    prop_oneof![
        Just(Engine::ImapA),
        Just(Engine::ImapB),
        Just(Engine::Pop3A),
        Just(Engine::Pop3B),
        Just(Engine::ImapBPipelined),
        Just(Engine::Pop3BPipelined),
        Just(Engine::ImapExt)
    ]
}

/// IMAP-looking fragments that reach deep into the parser.
fn imap_token() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("1".to_owned()),
        Just("*".to_owned()),
        Just("1:*".to_owned()),
        Just("4294967295".to_owned()),
        Just("0".to_owned()),
        Just("1,3:2,*".to_owned()),
        Just("INBOX".to_owned()),
        Just("\"Archive/2025\"".to_owned()),
        Just("&AMk-quipe".to_owned()),
        Just("&Jjo!".to_owned()),
        Just("\"\"".to_owned()),
        Just("SET STATUS (selected (MessageNew (UID BODY[HEADER]) MessageExpunge))".to_owned()),
        Just("(subtree (INBOX Drafts) (MessageNew MessageExpunge FlagChange))".to_owned()),
        Just("(personal NONE)".to_owned()),
        Just("NONE".to_owned()),
        Just("SET".to_owned()),
        Just("NIL".to_owned()),
        Just("(".to_owned()),
        Just(")".to_owned()),
        Just("((((((((((((((((((((".to_owned()),
        Just("(\\Seen \\Deleted $X)".to_owned()),
        Just("BODY[1.2.HEADER.FIELDS (FROM TO)]<0.10>".to_owned()),
        Just("BODY.PEEK[]".to_owned()),
        Just("BODYSTRUCTURE".to_owned()),
        Just("(FLAGS UID ENVELOPE RFC822.SIZE)".to_owned()),
        Just("+FLAGS.SILENT".to_owned()),
        Just("-FLAGS".to_owned()),
        Just("OR NOT SEEN (LARGER 10 SMALLER 5)".to_owned()),
        Just("CHARSET UTF-8".to_owned()),
        Just("SINCE 1-Jan-2026".to_owned()),
        Just("{3}\r\nabc".to_owned()),
        Just("{3+}\r\nabc".to_owned()),
        Just("{99999999}\r\n".to_owned()),
        Just("{5-}".to_owned()),
        Just("\"quoted \\\" string\"".to_owned()),
        Just("(CONDSTORE)".to_owned()),
        Just("(QRESYNC (1714000001 1 1:* (1,2 1,4)))".to_owned()),
        Just("(QRESYNC (1714000001 18446744073709551615))".to_owned()),
        Just("(CHANGEDSINCE 1 VANISHED)".to_owned()),
        Just("(UNCHANGEDSINCE 0)".to_owned()),
        Just("MODSEQ \"/flags/\\\\draft\" all 1".to_owned()),
        Just("RETURN (MIN MAX COUNT)".to_owned()),
        Just("BINARY.PEEK[2]<4294967295.4294967295>".to_owned()),
        Just("BINARY.SIZE[1.1.1.1]".to_owned()),
        Just("~{3+}\r\na\u{0}c".to_owned()),
        Just("UTF8 (~{3+}\r\nabc)".to_owned()),
        Just("{0+}\r\n".to_owned()),
        Just("(MESSAGES SIZE DELETED DELETED-STORAGE HIGHESTMODSEQ)".to_owned()),
        Just("(STORAGE 18446744073709551615)".to_owned()),
        Just("CONDSTORE QRESYNC UTF8=ACCEPT IMAP4rev2".to_owned()),
        Just("DEFLATE".to_owned()),
        Just("INBOX".to_owned()),
        Just("alice".to_owned()),
        Just("-anyone".to_owned()),
        Just("+cda".to_owned()),
        Just("(MAXSIZE 18446744073709551615 DEPTH infinity)".to_owned()),
        Just("(/shared/comment /private/comment)".to_owned()),
        Just("(/private/comment NIL /shared/x {3+}\r\nabc)".to_owned()),
        Just("\"\"".to_owned()),
        Just("-lrswipkxtea".to_owned()),
        Just("$".to_owned()),
        Just("RETURN (SAVE MIN)".to_owned()),
        Just("(REVERSE DATE SUBJECT) UTF-8 ALL".to_owned()),
        Just("REFERENCES UTF-8 ALL".to_owned()),
        Just("ORDEREDSUBJECT US-ASCII $".to_owned()),
        "[ -~]{0,12}",
    ]
}

fn imap_verb() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "CAPABILITY",
        "NOOP",
        "LOGOUT",
        "STARTTLS",
        "LOGIN",
        "AUTHENTICATE",
        "ID",
        "ENABLE",
        "NAMESPACE",
        "LIST",
        "LSUB",
        "STATUS",
        "SELECT",
        "EXAMINE",
        "CHECK",
        "CLOSE",
        "UNSELECT",
        "EXPUNGE",
        "SEARCH",
        "FETCH",
        "STORE",
        "COPY",
        "MOVE",
        "APPEND",
        "CREATE",
        "DELETE",
        "RENAME",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "IDLE",
        "UID FETCH",
        "UID SEARCH",
        "UID STORE",
        "UID COPY",
        "UID MOVE",
        "UID EXPUNGE",
        "SORT",
        "THREAD",
        "UID SORT",
        "UID THREAD",
        "DONE",
        "GETQUOTA",
        "GETQUOTAROOT",
        "SETQUOTA",
        "GETACL",
        "SETACL",
        "DELETEACL",
        "LISTRIGHTS",
        "MYRIGHTS",
        "GETMETADATA",
        "SETMETADATA",
        "NOTIFY",
        "XYZZY",
    ])
}

fn imap_command() -> impl Strategy<Value = String> {
    (
        "[a-z0-9]{0,4}",
        imap_verb(),
        prop::collection::vec(imap_token(), 0..6),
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

fn pop3_command() -> impl Strategy<Value = String> {
    let verb = prop::sample::select(vec![
        "USER", "PASS", "APOP", "AUTH", "CAPA", "STLS", "STAT", "LIST", "UIDL", "RETR", "TOP",
        "DELE", "NOOP", "RSET", "QUIT", "XTND",
    ]);
    let arg = prop_oneof![
        Just("1".to_owned()),
        Just("0".to_owned()),
        Just("-1".to_owned()),
        Just("99999999999999999999".to_owned()),
        Just("PLAIN".to_owned()),
        Just("*".to_owned()),
        Just("AGFsaWNlAHMzY3JldA==".to_owned()),
        "[ -~]{0,10}",
    ];
    (verb, prop::collection::vec(arg, 0..3), prop::bool::ANY).prop_map(|(v, args, lf)| {
        let mut s = v.to_owned();
        for a in args {
            s.push(' ');
            s.push_str(&a);
        }
        s.push_str(if lf { "\n" } else { "\r\n" });
        s
    })
}

/// 96 cases by default; `PROPTEST_CASES` raises it for longer runs.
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
        e in engine(),
        input in prop::collection::vec(any::<u8>(), 0..4096),
        chunk in 1usize..512,
    ) {
        let len = input.len();
        let (s, _) = run(e, input, chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(s.bytes_in <= len as u64);
    }

    #[test]
    fn imap_command_sequences_after_login(
        b in prop::bool::ANY,
        cmds in prop::collection::vec(imap_command(), 0..24),
        chunk in 1usize..4096,
    ) {
        let mut input = String::new();
        if b {
            input.push_str("a STARTTLS\r\n");
        }
        input.push_str("l LOGIN alice s3cret\r\ns SELECT INBOX\r\n");
        for c in &cmds {
            input.push_str(c);
        }
        let (s, out) = run(if b { Engine::ImapBPipelined } else { Engine::ImapA }, input.into_bytes(), chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(out > 0);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    }

    #[test]
    fn pop3_command_sequences_after_login(
        b in prop::bool::ANY,
        cmds in prop::collection::vec(pop3_command(), 0..24),
        chunk in 1usize..4096,
    ) {
        let mut input = String::new();
        if b {
            input.push_str("STLS\r\n");
        }
        input.push_str("USER alice\r\nPASS s3cret\r\n");
        for c in &cmds {
            input.push_str(c);
        }
        let (s, out) = run(if b { Engine::Pop3BPipelined } else { Engine::Pop3A }, input.into_bytes(), chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(out > 0);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    }

    #[test]
    fn extension_command_sequences(
        cmds in prop::collection::vec(imap_command(), 0..24),
        chunk in 1usize..4096,
    ) {
        let mut input = String::from(
            "l LOGIN alice s3cret\r\ne ENABLE QRESYNC CONDSTORE\r\ns SELECT INBOX\r\n",
        );
        for c in &cmds {
            input.push_str(c);
        }
        let (s, out) = run(Engine::ImapExt, input.into_bytes(), chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
        prop_assert!(out > 0);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    }

    #[test]
    fn arbitrary_bytes_as_a_deflate_stream(
        tail in prop::collection::vec(any::<u8>(), 0..2048),
        chunk in 1usize..512,
    ) {
        let mut input = b"l LOGIN alice s3cret\r\nz COMPRESS DEFLATE\r\n".to_vec();
        input.extend_from_slice(&tail);
        let (s, _) = run(Engine::ImapExt, input, chunk);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND, "peak {}", s.peak_buffered);
    }

    #[test]
    fn arbitrary_bytes_after_imap_login(
        tail in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut input = b"l LOGIN alice s3cret\r\ns SELECT INBOX\r\n".to_vec();
        input.extend_from_slice(&tail);
        let (s, _) = run(Engine::ImapA, input, 64);
        prop_assert!(s.peak_buffered <= BUFFER_BOUND);
        prop_assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    }
}
