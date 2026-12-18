//! IMAP mailbox semantics against the illustrative mailbox: SEARCH known answers, FETCH and
//! BODYSTRUCTURE, STORE, COPY/MOVE, APPEND, EXPUNGE, the per-principal overlay and IDLE.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{EndReason, MailboxEventKind};
use tokio::io::DuplexStream;

fn tls() -> Option<Arc<dyn TlsUpgrader>> {
    Some(Arc::new(PassThroughTls))
}

/// Logs in and selects INBOX on persona A; returns the client.
async fn alice_inbox(rig: &Rig) -> Client<DuplexStream> {
    login(rig, "alice", "s3cret", Some("INBOX")).await
}

async fn login(rig: &Rig, user: &str, pw: &str, select: Option<&str>) -> Client<DuplexStream> {
    let (mut c, _done) = start_imap(imap_a(), rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send(format!("L LOGIN {user} {pw}\r\n")).await;
    let l = c.until_tag("L").await;
    assert!(l.starts_with("L OK"), "{l}");
    if let Some(m) = select {
        c.send(format!("S SELECT {m}\r\n")).await;
        let l = c.until_tag("S").await;
        assert!(l.contains("S OK"), "{l}");
    }
    c
}

async fn cmd(c: &mut Client<DuplexStream>, tag: &str, line: &str) -> String {
    c.send(format!("{tag} {line}\r\n")).await;
    c.until_tag(tag).await
}

#[tokio::test(start_paused = true)]
async fn search_known_answers() {
    let rig = Rig::new();
    let mut c = alice_inbox(&rig).await;
    let cases: &[(&str, &str)] = &[
        ("SEARCH ALL", "1 2 3 4"),
        ("SEARCH SEEN", "1 2"),
        ("SEARCH UNSEEN", "3 4"),
        ("SEARCH NEW", "3 4"),
        ("SEARCH OLD", "1 2"),
        ("SEARCH RECENT", "3 4"),
        ("SEARCH ANSWERED", "2"),
        ("SEARCH UNANSWERED", "1 3 4"),
        ("SEARCH KEYWORD $Forwarded", "4"),
        ("SEARCH UNKEYWORD $forwarded", "1 2 3"),
        ("SEARCH SINCE 4-Mar-2026", "3 4"),
        ("SEARCH BEFORE 3-Mar-2026", "1"),
        ("SEARCH ON 3-Mar-2026", "2"),
        ("SEARCH SENTSINCE 4-Mar-2026", "3 4"),
        ("SEARCH SENTBEFORE 3-Mar-2026", "1"),
        ("SEARCH FROM paul", "2 3"),
        ("SEARCH TO alice", "1 2 3"),
        ("SEARCH CC finance", "2"),
        ("SEARCH SUBJECT q1", "3"),
        ("SEARCH LARGER 600", "2 3"),
        ("SEARCH SMALLER 500", "1"),
        ("SEARCH HEADER Message-ID q1-figures", "3"),
        ("SEARCH HEADER In-Reply-To \"\"", "3"),
        ("SEARCH BODY password", "3 4"),
        ("SEARCH TEXT VPN", "1 3"),
        ("SEARCH OR ANSWERED KEYWORD $Forwarded", "2 4"),
        ("SEARCH NOT SEEN", "3 4"),
        ("SEARCH (SEEN ANSWERED)", "2"),
        ("SEARCH 2:3", "2 3"),
        ("SEARCH *", "4"),
        ("SEARCH UID 4:*", "3 4"),
        ("SEARCH UID 3", ""),
        ("SEARCH DELETED", ""),
        ("UID SEARCH ALL", "1 2 4 5"),
        ("UID SEARCH UID 4:*", "4 5"),
        ("UID SEARCH 1,3", "1 4"),
    ];
    for (i, (q, want)) in cases.iter().enumerate() {
        let tag = format!("s{i}");
        let got = cmd(&mut c, &tag, q).await;
        let line = if want.is_empty() {
            "* SEARCH\r\n".to_owned()
        } else {
            format!("* SEARCH {want}\r\n")
        };
        assert_eq!(got, format!("{line}{tag} OK Search completed.\r\n"), "{q}");
    }
    // An 8-bit search string in a literal, against an encoded-word subject.
    c.send("u1 SEARCH CHARSET UTF-8 SUBJECT {10+}\r\nRésultats\r\n")
        .await;
    assert_eq!(
        c.until_tag("u1").await,
        "* SEARCH 2\r\nu1 OK Search completed.\r\n"
    );
    c.send("u2 SEARCH CHARSET utf-8 BODY {7+}\r\nrésult\r\n")
        .await;
    assert_eq!(
        c.until_tag("u2").await,
        "* SEARCH 2\r\nu2 OK Search completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "u3", "SEARCH CHARSET KOI8-R ALL").await,
        "u3 NO [BADCHARSET (US-ASCII UTF-8)] Unsupported charset.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "u4", "SEARCH FOO").await,
        "u4 BAD Malformed SEARCH arguments.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "u5", "SEARCH SINCE 31-Foo-2026").await,
        "u5 BAD Malformed SEARCH arguments.\r\n"
    );
    // Search events record the criteria and the result size.
    assert!(
        rig.kinds()
            .iter()
            .any(|k| matches!(k, MailboxEventKind::Search { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn fetch_bodystructure_envelope_and_sections() {
    let rig = Rig::new();
    let mut c = alice_inbox(&rig).await;
    assert_eq!(
        cmd(&mut c, "f1", "FETCH 3 (BODYSTRUCTURE ENVELOPE)").await,
        "* 3 FETCH (BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 71 1 NIL NIL NIL NIL)\
         (\"APPLICATION\" \"PDF\" (\"NAME\" \"q1-figures.pdf\") NIL NIL \"BASE64\" 106 NIL (\"ATTACHMENT\" (\"FILENAME\" \"q1-figures.pdf\")) NIL NIL) \
         \"MIXED\" (\"BOUNDARY\" \"mix-7\") NIL NIL NIL) \
         ENVELOPE (\"Wed, 4 Mar 2026 09:11:52 +0100\" \"Q1 figures (confidential)\" \
         ((\"Paul Durand\" NIL \"paul.durand\" \"example.test\")) ((\"Paul Durand\" NIL \"paul.durand\" \"example.test\")) \
         ((\"Paul Durand\" NIL \"paul.durand\" \"example.test\")) ((\"Alice Martin\" NIL \"alice\" \"example.test\")) \
         NIL NIL \"<q1-results@example.test>\" \"<q1-figures@example.test>\"))\r\n\
         f1 OK Fetch completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "f2", "FETCH 3 BODY").await,
        "* 3 FETCH (BODY ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 71 1)\
         (\"APPLICATION\" \"PDF\" (\"NAME\" \"q1-figures.pdf\") NIL NIL \"BASE64\" 106) \"MIXED\"))\r\n\
         f2 OK Fetch completed.\r\n"
    );
    // Group syntax and an encoded-word subject are returned raw.
    let env = cmd(&mut c, "f3", "FETCH 2,4 ENVELOPE").await;
    assert!(env.contains("\"=?utf-8?Q?R=C3=A9sultats_trimestriels?=\" ((\"Durand, Paul\" NIL \"paul.durand\" \"example.test\"))"), "{env}");
    assert!(
        env.contains("((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL))"),
        "{env}"
    );
    // Nested message/rfc822: envelope, body and line count.
    let bs = cmd(&mut c, "f4", "FETCH 4 BODYSTRUCTURE").await;
    assert!(
        bs.contains("(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 190 (\"Thu, 5 Mar 2026 17:02:00 +0100\" \"Password reset request\""),
        "{bs}"
    );
    assert!(
        bs.contains("NIL NIL \"7BIT\" 42 1 NIL NIL NIL NIL) 6 NIL NIL NIL NIL)"),
        "{bs}"
    );
    // Sections: nested part, partial, MIME header, missing part, HEADER.FIELDS.NOT.
    assert_eq!(
        cmd(
            &mut c,
            "f5",
            "FETCH 4 (BODY.PEEK[2.1] BODY.PEEK[2.HEADER.FIELDS (FROM)])"
        )
        .await,
        "* 4 FETCH (BODY[2.1] {42}\r\nPlease reset my password, I am locked out. \
         BODY[2.HEADER.FIELDS (FROM)] {36}\r\nFrom: Bob Lee <bob@example.test>\r\n\r\n)\r\n\
         f5 OK Fetch completed.\r\n"
    );
    assert_eq!(
        cmd(
            &mut c,
            "f6",
            "FETCH 3 (BODY.PEEK[2.MIME] BODY.PEEK[9] BODY.PEEK[1]<64.100>)"
        )
        .await,
        "* 3 FETCH (BODY[2.MIME] {151}\r\nContent-Type: application/pdf; name=\"q1-figures.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"q1-figures.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n \
         BODY[9] NIL BODY[1]<64> {7}\r\nhe PDF.)\r\n\
         f6 OK Fetch completed.\r\n"
    );
    let hdr = cmd(&mut c, "f7", "FETCH 1 BODY.PEEK[HEADER.FIELDS.NOT (Return-Path Received Message-ID MIME-Version Content-Type)]").await;
    assert_eq!(
        hdr,
        "* 1 FETCH (BODY[HEADER.FIELDS.NOT (RETURN-PATH RECEIVED MESSAGE-ID MIME-VERSION CONTENT-TYPE)] {147}\r\n\
         Date: Mon, 2 Mar 2026 10:00:00 +0100\r\nFrom: Ops Team <ops@example.test>\r\n\
         To: Alice Martin <alice@example.test>\r\nSubject: VPN maintenance window\r\n\r\n)\r\n\
         f7 OK Fetch completed.\r\n"
    );
    // RFC822.HEADER / RFC822.TEXT of message 1 add up to RFC822.SIZE.
    let h = cmd(&mut c, "f8", "FETCH 1 (RFC822.SIZE RFC822.HEADER)").await;
    assert!(
        h.starts_with("* 1 FETCH (RFC822.SIZE 418 RFC822.HEADER {288}\r\n"),
        "{h}"
    );
    // A non-peek fetch of an unseen message reports the implicit \Seen.
    let t = cmd(&mut c, "f9", "FETCH 4 RFC822.TEXT").await;
    assert!(t.starts_with("* 4 FETCH (RFC822.TEXT {"), "{t}");
    assert!(
        t.ends_with(" FLAGS ($Forwarded \\Seen \\Recent))\r\nf9 OK Fetch completed.\r\n"),
        "{t}"
    );
    assert_eq!(
        cmd(&mut c, "f10", "SEARCH UNSEEN").await,
        "* SEARCH 3\r\nf10 OK Search completed.\r\n"
    );
    // Errors.
    assert_eq!(
        cmd(&mut c, "e1", "FETCH 9 FLAGS").await,
        "e1 BAD Invalid message number.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "e2", "FETCH 1 (FLAGS").await,
        "e2 BAD Malformed FETCH arguments.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "e3", "UID FETCH 99 FLAGS").await,
        "e3 OK Fetch completed.\r\n"
    );
    let read: Vec<_> = rig
        .kinds()
        .into_iter()
        .filter(|k| matches!(k, MailboxEventKind::MessagesRead { .. }))
        .collect();
    assert!(!read.is_empty());
}

#[tokio::test(start_paused = true)]
async fn examine_is_read_only() {
    let rig = Rig::new();
    let mut c = login(&rig, "alice", "s3cret", None).await;
    let ex = cmd(&mut c, "x1", "EXAMINE INBOX").await;
    assert!(
        ex.contains("* OK [PERMANENTFLAGS ()] Read-only mailbox.\r\n"),
        "{ex}"
    );
    assert!(ex.contains("* 2 RECENT\r\n"), "{ex}");
    assert!(
        ex.ends_with("x1 OK [READ-ONLY] Examine completed.\r\n"),
        "{ex}"
    );
    assert_eq!(
        cmd(&mut c, "x2", "STORE 1 +FLAGS (\\Flagged)").await,
        "x2 NO Mailbox is read-only.\r\n"
    );
    let f = cmd(&mut c, "x3", "FETCH 3 BODY[TEXT]").await;
    assert!(
        !f.contains("FLAGS"),
        "no implicit \\Seen in a read-only mailbox: {f}"
    );
    assert_eq!(
        cmd(&mut c, "x4", "SEARCH UNSEEN").await,
        "* SEARCH 3 4\r\nx4 OK Search completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "x5", "EXPUNGE").await,
        "x5 NO Mailbox is read-only.\r\n"
    );
    // EXAMINE does not claim \Recent: a later SELECT still sees it.
    let sel = cmd(&mut c, "x6", "SELECT INBOX").await;
    assert!(sel.contains("* 2 RECENT\r\n"), "{sel}");
    let sel = cmd(&mut c, "x7", "SELECT INBOX").await;
    assert!(sel.contains("* 0 RECENT\r\n"), "{sel}");
}

#[tokio::test(start_paused = true)]
async fn store_copy_move_and_expunge_order() {
    let rig = Rig::new();
    let mut c = alice_inbox(&rig).await;
    assert_eq!(
        cmd(&mut c, "t1", "STORE 2 FLAGS.SILENT (\\Seen $Important)").await,
        "t1 OK Store completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "t2", "UID STORE 4 +FLAGS (\\Flagged \\Recent)").await,
        "* 3 FETCH (UID 4 FLAGS (\\Flagged \\Recent))\r\nt2 OK Store completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "t3", "STORE 2 -FLAGS ($Important)").await,
        "* 2 FETCH (FLAGS (\\Seen))\r\nt3 OK Store completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "c1", "COPY 1:2 Archive/2025").await,
        "c1 OK [COPYUID 1714000005 1:2 2:3] Copy completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "c2", "COPY 1 Nowhere").await,
        "c2 NO [TRYCREATE] Mailbox does not exist.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m1", "MOVE 3 Trash").await,
        "* OK [COPYUID 1714000004 4 1] Moved UIDs.\r\n* 3 EXPUNGE\r\nm1 OK Move completed.\r\n"
    );
    // Three messages left: UID 1, 2, 5. Delete 1 and 3 and expunge in ascending order.
    cmd(&mut c, "d1", "STORE 1,3 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(
        cmd(&mut c, "d2", "EXPUNGE").await,
        "* 1 EXPUNGE\r\n* 2 EXPUNGE\r\nd2 OK Expunge completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "d3", "UID SEARCH ALL").await,
        "* SEARCH 2\r\nd3 OK Search completed.\r\n"
    );
    let st = cmd(
        &mut c,
        "d4",
        "STATUS Archive/2025 (MESSAGES UIDNEXT UNSEEN)",
    )
    .await;
    assert_eq!(
        st,
        "* STATUS Archive/2025 (MESSAGES 3 UIDNEXT 4 UNSEEN 0)\r\nd4 OK Status completed.\r\n"
    );
    let st = cmd(&mut c, "d5", "STATUS Trash (MESSAGES RECENT UIDVALIDITY)").await;
    assert_eq!(
        st,
        "* STATUS Trash (MESSAGES 1 RECENT 1 UIDVALIDITY 1714000004)\r\nd5 OK Status completed.\r\n"
    );
    // UID EXPUNGE (UIDPLUS) only removes the named UIDs.
    cmd(&mut c, "d6", "SELECT Archive/2025").await;
    cmd(&mut c, "d7", "STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(
        cmd(&mut c, "d8", "UID EXPUNGE 3").await,
        "* 3 EXPUNGE\r\nd8 OK Expunge completed.\r\n"
    );
    // CLOSE expunges silently.
    assert_eq!(
        cmd(&mut c, "d9", "CLOSE").await,
        "d9 OK Close completed.\r\n"
    );
    let st = cmd(&mut c, "d10", "STATUS Archive/2025 (MESSAGES)").await;
    assert_eq!(
        st,
        "* STATUS Archive/2025 (MESSAGES 0)\r\nd10 OK Status completed.\r\n"
    );
    let kinds = rig.kinds();
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, MailboxEventKind::Copied { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, MailboxEventKind::Expunged { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, MailboxEventKind::FlagsChanged { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn append_variants() {
    let rig = Rig::new();
    let mut c = alice_inbox(&rig).await;
    let msg = "From: x@example.test\r\nSubject: dropped\r\n\r\nhello\r\n";
    let n = msg.len();
    c.send(format!(
        "p1 APPEND Drafts (\\Draft) \"05-Mar-2026 10:00:00 +0100\" {{{n}}}\r\n"
    ))
    .await;
    c.expect("+ OK\r\n").await;
    c.send(format!("{msg}\r\n")).await;
    assert_eq!(
        c.until_tag("p1").await,
        "p1 OK [APPENDUID 1714000003 1] Append completed.\r\n"
    );
    // Persona A checks the target before the literal: no continuation is sent.
    c.send("p2 APPEND Nowhere {10}\r\n").await;
    assert_eq!(
        c.until_tag("p2").await,
        "p2 NO [TRYCREATE] Mailbox does not exist.\r\n"
    );
    c.send("p3 APPEND Drafts {2000000}\r\n").await;
    assert_eq!(
        c.until_tag("p3").await,
        "p3 NO [TOOBIG] Message larger than 1048576 bytes.\r\n"
    );
    // Appending to the selected mailbox announces the new message.
    c.send(format!("p4 APPEND INBOX {{{n}+}}\r\n{msg}\r\n"))
        .await;
    let r = c.until_tag("p4").await;
    assert!(r.starts_with("* 5 EXISTS\r\n"), "{r}");
    assert!(
        r.ends_with("p4 OK [APPENDUID 1714000001 6] Append completed.\r\n"),
        "{r}"
    );
    let f = cmd(&mut c, "p5", "UID FETCH 6 (FLAGS INTERNALDATE BODY.PEEK[])").await;
    assert!(f.contains(&format!("BODY[] {{{n}}}\r\n{msg}")), "{f}");
    // Extra arguments after the literal (MULTIAPPEND) are refused.
    c.send(format!(
        "p6 APPEND Drafts {{{n}+}}\r\n{msg} {{{n}+}}\r\n{msg}\r\n"
    ))
    .await;
    assert_eq!(
        c.until_tag("p6").await,
        "p6 BAD Malformed APPEND arguments.\r\n"
    );

    let kept = rig.sink.messages();
    assert!(kept.len() >= 2);
    assert_eq!(kept[0].data, msg.as_bytes());
    assert!(kept[0].outcome.as_ref().is_some_and(|o| o.complete));
    let appended: Vec<_> = rig
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Appended {
                received,
                sha256,
                stored,
                accepted,
                ..
            } => Some((received, sha256, stored, accepted)),
            _ => None,
        })
        .collect();
    use sha2::Digest as _;
    let want = hex::encode(sha2::Sha256::digest(msg.as_bytes()));
    assert_eq!(appended[0], (n as u64, want, true, true));

    // Persona B consumes the literal first and then refuses.
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("b0 STARTTLS\r\n").await;
    c.line().await;
    cmd(&mut c, "b1", "LOGIN alice s3cret").await;
    c.send("b2 APPEND Nowhere {5}\r\n").await;
    c.expect("+ Ready for additional command text.\r\n").await;
    c.send("hello\r\n").await;
    let r = c.until_tag("b2").await;
    assert!(r.starts_with("b2 NO"), "{r}");
}

#[tokio::test(start_paused = true)]
async fn mailbox_management() {
    let rig = Rig::new();
    let mut c = login(&rig, "alice", "s3cret", None).await;
    assert_eq!(
        cmd(&mut c, "m1", "CREATE Projects/").await,
        "m1 OK Create completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m2", "CREATE Projects").await,
        "m2 NO [ALREADYEXISTS] Mailbox already exists.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m3", "CREATE Projects/Q2").await,
        "m3 OK Create completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m4", "DELETE Projects").await,
        "m4 NO [INUSE] Mailbox has children.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m5", "RENAME Projects/Q2 Projects/Q3").await,
        "m5 OK Rename completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m6", "DELETE INBOX").await,
        "m6 NO INBOX cannot be changed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m7", "SUBSCRIBE Archive/2025").await,
        "m7 OK Subscribe completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m8", "LIST \"\" Projects/*").await,
        "* LIST (\\HasNoChildren) \"/\" Projects/Q3\r\nm8 OK List completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m9", "LSUB \"\" Archive*").await,
        "* LSUB () \"/\" Archive/2025\r\nm9 OK Lsub completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m10", "CREATE &AOk-t&AOk-").await,
        "m10 OK Create completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m11", "LIST \"\" \"&AOk-*\"").await,
        "* LIST (\\HasNoChildren) \"/\" &AOk-t&AOk-\r\nm11 OK List completed.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m12", "CREATE &Jjo!").await,
        "m12 NO Invalid mailbox name.\r\n"
    );
    assert_eq!(
        cmd(&mut c, "m13", "SELECT Nope").await,
        "m13 NO [NONEXISTENT] Mailbox does not exist: Nope\r\n"
    );
    assert!(
        rig.kinds()
            .iter()
            .any(|k| matches!(k, MailboxEventKind::FolderChanged { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn overlay_persists_per_principal_and_isolates_principals() {
    let rig = Rig::new();
    {
        let mut c = alice_inbox(&rig).await;
        cmd(&mut c, "o1", "STORE 1 +FLAGS.SILENT (\\Flagged)").await;
        cmd(&mut c, "o2", "STORE 2 +FLAGS.SILENT (\\Deleted)").await;
        cmd(&mut c, "o3", "EXPUNGE").await;
        cmd(&mut c, "o4", "CREATE Loot").await;
        cmd(&mut c, "o5", "COPY 1 Loot").await;
        cmd(&mut c, "o6", "LOGOUT").await;
    }
    // A second session of alice sees her changes.
    let mut c = alice_inbox(&rig).await;
    assert_eq!(
        cmd(&mut c, "q1", "UID FETCH 1:* FLAGS").await,
        "* 1 FETCH (UID 1 FLAGS (\\Seen \\Flagged))\r\n\
         * 2 FETCH (UID 4 FLAGS ())\r\n\
         * 3 FETCH (UID 5 FLAGS ($Forwarded))\r\n\
         q1 OK Fetch completed.\r\n"
    );
    let st = cmd(&mut c, "q2", "STATUS Loot (MESSAGES)").await;
    assert_eq!(
        st,
        "* STATUS Loot (MESSAGES 1)\r\nq2 OK Status completed.\r\n"
    );
    // Bob sees his own mailbox only.
    let mut b = login(&rig, "bob", "hunter2", Some("INBOX")).await;
    assert_eq!(
        cmd(&mut b, "r1", "SEARCH ALL").await,
        "* SEARCH 1\r\nr1 OK Search completed.\r\n"
    );
    assert_eq!(
        cmd(&mut b, "r2", "LIST \"\" *").await,
        "* LIST (\\HasNoChildren) \"/\" INBOX\r\nr2 OK List completed.\r\n"
    );
    assert_eq!(
        cmd(&mut b, "r3", "STATUS Loot (MESSAGES)").await,
        "r3 NO [NONEXISTENT] Mailbox does not exist: Loot\r\n"
    );
    // A fresh store from the same seed is untouched: the seed itself never changes.
    let fresh = Rig::new();
    let mut c = alice_inbox(&fresh).await;
    assert_eq!(
        cmd(&mut c, "z1", "SEARCH ALL").await,
        "* SEARCH 1 2 3 4\r\nz1 OK Search completed.\r\n"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_reports_other_sessions_and_keepalives() {
    let rig = Rig::new();
    let mut a = alice_inbox(&rig).await;
    let mut b = alice_inbox(&rig).await;
    a.wait = Duration::from_secs(600);
    a.send("i1 IDLE\r\n").await;
    a.expect("+ idling\r\n").await;
    let start = tokio::time::Instant::now();
    let msg = "Subject: new\r\n\r\nnew\r\n";
    b.send(format!("w1 APPEND INBOX {{{}+}}\r\n{msg}\r\n", msg.len()))
        .await;
    b.until_tag("w1").await;
    cmd(&mut b, "w2", "STORE 1 +FLAGS.SILENT (\\Flagged)").await;
    // The next poll (30 s) reports both changes.
    let mut got = String::new();
    while !got.contains("EXISTS") || !got.contains("FETCH") {
        got.push_str(&a.line().await);
    }
    assert!(got.contains("* 5 EXISTS\r\n"), "{got}");
    assert!(
        got.contains("* 1 FETCH (FLAGS (\\Seen \\Flagged))\r\n"),
        "{got}"
    );
    assert!(
        start.elapsed() >= Duration::from_secs(30) && start.elapsed() < Duration::from_secs(61)
    );
    // Keepalive after 120 s.
    a.expect("* OK Still here\r\n").await;
    assert!(start.elapsed() >= Duration::from_secs(120));
    a.send("DONE\r\n").await;
    assert_eq!(a.until_tag("i1").await, "i1 OK Idle completed.\r\n");
    // Anything else than DONE ends IDLE with the persona's reply.
    a.send("i2 IDLE\r\n").await;
    a.expect("+ idling\r\n").await;
    a.send("i3 NOOP\r\n").await;
    assert_eq!(a.until_tag("i2").await, "i2 BAD Expected DONE.\r\n");
    let idles: Vec<_> = rig
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Idle { ended_by, .. } => Some(ended_by),
            _ => None,
        })
        .collect();
    assert_eq!(idles.len(), 2, "{idles:?}");
    drop(a);
    drop(b);
    let _ = EndReason::Logout;
}
