//! IMAP extensions and POP3 maildrop locking, checked against the rules and examples of
//! RFC 7162 (CONDSTORE, QRESYNC), RFC 4731 (ESEARCH with MODSEQ), RFC 3516 (BINARY), RFC 3502
//! (MULTIAPPEND), RFC 9208 (QUOTA), RFC 4978 (COMPRESS), RFC 6855 (UTF8=ACCEPT), RFC 9051
//! (IMAP4rev2), RFC 1939 and RFC 2449 (POP3 locking).
//!
//! The reply texts are invented for these tests (rule R1): only the mechanisms are checked.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{
    AnomalyKind, ImapPersona, MailboxEventKind, MemoryStore, Pop3Persona, StoreLimits,
};
use tokio::io::DuplexStream;

// ---------------------------------------------------------------------------------------------
// Personas and sessions
// ---------------------------------------------------------------------------------------------

fn ext() -> ImapPersona {
    imap_ext()
}

/// A store with a quota for alice and a message holding the awkward encodings in Drafts.
fn ext_store(limits: StoreLimits) -> Arc<MemoryStore> {
    let mut s = seed();
    let alice = s.accounts.get_mut("alice").expect("alice");
    alice.quota_bytes = Some(1_048_576);
    Arc::new(MemoryStore::new(&s, limits).expect("store"))
}

fn rig() -> Rig {
    Rig::with_store(ext_store(StoreLimits::default()))
}

type C = Client<DuplexStream>;

async fn cmd(c: &mut C, tag: &str, command: &str) -> String {
    c.send(format!("{tag} {command}\r\n")).await;
    c.until_tag(tag).await
}

async fn open(rig: &Rig, persona: ImapPersona) -> (C, Done) {
    let tls: Option<Arc<dyn TlsUpgrader>> = Some(Arc::new(PassThroughTls));
    let (mut c, done) = start_imap(persona, rig, tls, ConnInfo::for_test());
    c.line().await;
    let r = cmd(&mut c, "l", "LOGIN alice s3cret").await;
    assert!(r.contains("l OK"), "{r}");
    (c, done)
}

fn anomalies(rig: &Rig) -> Vec<AnomalyKind> {
    rig.kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Anomaly { kind, .. } => Some(kind),
            _ => None,
        })
        .collect()
}

/// The last line (the tagged response).
fn tagged(r: &str) -> &str {
    r.lines().last().unwrap_or_default()
}

/// The number after `key` in a response.
fn number_after(r: &str, key: &str) -> u64 {
    let at = r.find(key).unwrap_or_else(|| panic!("no {key} in {r}")) + key.len();
    r[at..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .expect("number")
}

// ---------------------------------------------------------------------------------------------
// CONDSTORE (RFC 7162 §3.1) and ESEARCH (RFC 4731 §3.2)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn condstore_enabling_commands_report_the_highest_modseq() {
    // §3.1.2.1 and §3.1.8: by ENABLE, SELECT (CONDSTORE) and STATUS.
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "SELECT INBOX").await;
    assert!(!r.contains("HIGHESTMODSEQ"), "{r}");
    // §3.1: the first enabling command with a mailbox selected announces HIGHESTMODSEQ.
    let r = cmd(&mut c, "b", "FETCH 1:3 (MODSEQ)").await;
    assert_eq!(
        r,
        "* OK [HIGHESTMODSEQ 1] Highest.\r\n\
         * 1 FETCH (MODSEQ (1))\r\n* 2 FETCH (MODSEQ (1))\r\n* 3 FETCH (MODSEQ (1))\r\n\
         b OK Fetch completed.\r\n"
    );
    // Only once.
    let r = cmd(&mut c, "c", "FETCH 1 (MODSEQ)").await;
    assert!(!r.contains("HIGHESTMODSEQ"), "{r}");
    // §3.1.7.
    let r = cmd(&mut c, "d", "STATUS INBOX (MESSAGES HIGHESTMODSEQ)").await;
    assert_eq!(
        r,
        "* STATUS INBOX (MESSAGES 4 HIGHESTMODSEQ 1)\r\nd OK Status completed.\r\n"
    );
    // A later SELECT reports it again (§3.1.2).
    let r = cmd(&mut c, "e", "SELECT Sent").await;
    assert!(r.contains("* OK [HIGHESTMODSEQ 1] Highest.\r\n"), "{r}");

    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "ENABLE CONDSTORE").await;
    assert_eq!(r, "* ENABLED CONDSTORE\r\na OK Enabled.\r\n");
    let r = cmd(&mut c, "b", "SELECT INBOX").await;
    assert!(r.contains("HIGHESTMODSEQ"), "{r}");

    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "SELECT INBOX (CONDSTORE)").await;
    assert!(r.contains("HIGHESTMODSEQ"), "{r}");
    assert_eq!(r.matches("HIGHESTMODSEQ").count(), 1, "{r}");
}

#[tokio::test]
async fn conditional_store_follows_rfc_7162_examples() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX (CONDSTORE)").await;
    // Example 3: all pass; .SILENT still reports MODSEQ. Sequence 2 is message UID 2.
    let r = cmd(
        &mut c,
        "b",
        "UID STORE 2,4 (UNCHANGEDSINCE 100) +FLAGS.SILENT (\\Deleted)",
    )
    .await;
    assert!(r.contains("* 2 FETCH (UID 2 MODSEQ (2))\r\n"), "{r}");
    assert!(r.contains("* 3 FETCH (UID 4 MODSEQ (2))\r\n"), "{r}");
    assert_eq!(tagged(&r), "b OK Store completed.");
    // §3.1.3: an untagged FETCH is sent even when the flag was already there.
    let r = cmd(
        &mut c,
        "c",
        "STORE 2 (UNCHANGEDSINCE 100) +FLAGS.SILENT (\\Deleted)",
    )
    .await;
    assert_eq!(
        r,
        "* 2 FETCH (UID 2 MODSEQ (2))\r\nc OK Store completed.\r\n"
    );
    // Examples 5 and 6: the others are stored, the failed ones listed by number.
    let r = cmd(
        &mut c,
        "d",
        "STORE 3,1,2 (UNCHANGEDSINCE 1) +FLAGS.SILENT (\\Flagged)",
    )
    .await;
    assert!(r.contains("* 1 FETCH (UID 1 MODSEQ (3))\r\n"), "{r}");
    assert_eq!(tagged(&r), "d OK [MODIFIED 2:3] Conditional store failed.");
    // UID STORE lists UIDs.
    let r = cmd(
        &mut c,
        "e",
        "UID STORE 4 (UNCHANGEDSINCE 1) +FLAGS (\\Flagged)",
    )
    .await;
    assert_eq!(tagged(&r), "e OK [MODIFIED 4] Conditional store failed.");
    // Example 8: UNCHANGEDSINCE 0 always fails for a flag.
    let r = cmd(
        &mut c,
        "f",
        "STORE 4 (UNCHANGEDSINCE 0) +FLAGS.SILENT ($MDNSent)",
    )
    .await;
    assert_eq!(tagged(&r), "f OK [MODIFIED 4] Conditional store failed.");
    let r = cmd(&mut c, "g", "FETCH 4 (FLAGS)").await;
    assert!(!r.contains("$MDNSent"), "{r}");
    // §3.1.11: setting a flag already set does not change the mod-sequence, in any order.
    let before = cmd(&mut c, "h", "FETCH 2 (MODSEQ FLAGS)").await;
    let r = cmd(&mut c, "i", "STORE 2 FLAGS (\\Deleted \\Answered \\Seen)").await;
    assert!(r.contains("MODSEQ (2)"), "{before} / {r}");
    // §3.1.3: a successful STORE without the modifier still reports the new MODSEQ.
    let r = cmd(&mut c, "j", "STORE 1 -FLAGS (\\Seen)").await;
    assert!(
        r.contains("* 1 FETCH (FLAGS (\\Flagged) MODSEQ (4))") || r.contains("MODSEQ (4)"),
        "{r}"
    );
}

#[tokio::test]
async fn changedsince_and_modseq_search() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    cmd(&mut c, "b", "STORE 2 +FLAGS (\\Draft)").await;
    cmd(&mut c, "c", "STORE 4 +FLAGS (\\Draft)").await;
    // §3.1.4.1 Example 12: CHANGEDSINCE adds MODSEQ and keeps only newer messages.
    let r = cmd(&mut c, "d", "UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1)").await;
    assert!(r.contains("* 2 FETCH (UID 2 "), "{r}");
    assert!(r.contains("* 4 FETCH (UID 5 "), "{r}");
    assert!(r.contains("MODSEQ (2)") && r.contains("MODSEQ (3)"), "{r}");
    assert!(!r.contains("* 1 FETCH") && !r.contains("* 3 FETCH"), "{r}");
    // §3.1.5 Example 15: entry name and type, highest mod-sequence appended.
    let r = cmd(&mut c, "e", "SEARCH MODSEQ \"/flags/\\\\draft\" all 2").await;
    assert_eq!(r, "* SEARCH 2 4 (MODSEQ 3)\r\ne OK Search completed.\r\n");
    // Example 16: nothing found, no mod-sequence.
    let r = cmd(&mut c, "f", "SEARCH OR NOT MODSEQ 1 LARGER 50000").await;
    assert_eq!(r, "* SEARCH\r\nf OK Search completed.\r\n");
    // RFC 4731 §3.2: the MODSEQ of ESEARCH depends on the result options.
    for (i, (ret, want)) in [
        ("MIN", "MIN 2 MODSEQ 2"),
        ("MAX", "MAX 4 MODSEQ 3"),
        ("MIN MAX", "MIN 2 MAX 4 MODSEQ 3"),
        ("MIN COUNT", "MIN 2 COUNT 2 MODSEQ 3"),
        ("ALL", "ALL 2,4 MODSEQ 3"),
    ]
    .iter()
    .enumerate()
    {
        let tag = format!("g{i}");
        let r = cmd(&mut c, &tag, &format!("SEARCH RETURN ({ret}) MODSEQ 2")).await;
        assert_eq!(
            r.lines().next().unwrap(),
            format!("* ESEARCH (TAG \"{tag}\") {want}")
        );
    }
    // Where only MIN is asked and the lowest match has the higher mod-sequence.
    cmd(&mut c, "h", "STORE 2 +FLAGS (\\Flagged)").await;
    let r = cmd(&mut c, "i", "SEARCH RETURN (MAX) MODSEQ 2").await;
    assert!(
        r.starts_with("* ESEARCH (TAG \"i\") MAX 4 MODSEQ 3\r\n"),
        "{r}"
    );
    let r = cmd(&mut c, "j", "SEARCH RETURN (MIN) MODSEQ 2").await;
    assert!(
        r.starts_with("* ESEARCH (TAG \"j\") MIN 2 MODSEQ 4\r\n"),
        "{r}"
    );
}

#[tokio::test]
async fn condstore_commands_are_refused_when_not_advertised() {
    let rig = rig();
    let (mut c, _d) = open(&rig, imap_a()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    for (i, command) in [
        "FETCH 1 (MODSEQ)",
        "FETCH 1 (FLAGS) (CHANGEDSINCE 1)",
        "STORE 1 (UNCHANGEDSINCE 1) +FLAGS (\\Seen)",
        "SEARCH MODSEQ 1",
        "STATUS INBOX (HIGHESTMODSEQ)",
        "SELECT INBOX (CONDSTORE)",
        "FETCH 1 (BINARY[1])",
        "SEARCH RETURN (ALL) ALL",
    ]
    .iter()
    .enumerate()
    {
        let tag = format!("x{i}");
        let r = cmd(&mut c, &tag, command).await;
        assert!(
            tagged(&r).starts_with(&format!("{tag} BAD")),
            "{command}: {r}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// QRESYNC (RFC 7162 §3.2)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn qresync_needs_enable_and_reports_what_changed() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    // §3.2.5: BAD without ENABLE QRESYNC.
    let r = cmd(&mut c, "a", "SELECT INBOX (QRESYNC (1714000001 1))").await;
    assert!(tagged(&r).starts_with("a BAD"), "{r}");
    let r = cmd(&mut c, "b", "ENABLE QRESYNC CONDSTORE").await;
    assert_eq!(r, "* ENABLED QRESYNC CONDSTORE\r\nb OK Enabled.\r\n");
    cmd(&mut c, "c", "SELECT INBOX").await;
    cmd(&mut c, "d", "STORE 1 +FLAGS (\\Flagged)").await;
    let r = cmd(&mut c, "e", "UID STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    assert!(r.contains("UID 2"), "{r}");
    // §3.2.7: VANISHED with UIDs, and HIGHESTMODSEQ in the tagged response.
    let r = cmd(&mut c, "f", "EXPUNGE").await;
    assert!(r.starts_with("* VANISHED 2\r\n"), "{r}");
    assert_eq!(tagged(&r), "f OK [HIGHESTMODSEQ 4] Expunged.");
    // Nothing to remove: the plain reply.
    let r = cmd(&mut c, "g", "EXPUNGE").await;
    assert_eq!(r, "g OK Expunge completed.\r\n");
    // §3.2.5.1 and §3.2.11: CLOSED, then what happened since mod-sequence 1.
    let r = cmd(&mut c, "h", "SELECT INBOX (QRESYNC (1714000001 1))").await;
    assert!(
        r.starts_with("* OK [CLOSED] Previous mailbox closed.\r\n"),
        "{r}"
    );
    let vanished = r.find("* VANISHED (EARLIER) 2\r\n").expect("vanished");
    let fetch = r
        .find("* 1 FETCH (UID 1 FLAGS (\\Flagged \\Seen) MODSEQ (2))\r\n")
        .or_else(|| r.find("* 1 FETCH (UID 1 FLAGS (\\Seen \\Flagged) MODSEQ (2))\r\n"))
        .unwrap_or_else(|| panic!("no fetch: {r}"));
    assert!(vanished < fetch, "{r}");
    assert!(!r.contains("* 2 FETCH") && !r.contains("* 3 FETCH"), "{r}");
    // A known-UID set limits the report.
    let r = cmd(&mut c, "i", "SELECT INBOX (QRESYNC (1714000001 1 4:5))").await;
    assert!(!r.contains("VANISHED") && !r.contains("FETCH"), "{r}");
    // With sequence match data (checked, not used).
    let r = cmd(
        &mut c,
        "j",
        "SELECT INBOX (QRESYNC (1714000001 1 1:5 (1,2 1,4)))",
    )
    .await;
    assert!(r.contains("* VANISHED (EARLIER) 2\r\n"), "{r}");
    // A stale UIDVALIDITY is ignored.
    let r = cmd(&mut c, "k", "SELECT INBOX (QRESYNC (7 1))").await;
    assert!(!r.contains("VANISHED") && !r.contains("FETCH"), "{r}");
    // §3.2.8: CLOSE says nothing and has no HIGHESTMODSEQ.
    cmd(&mut c, "m", "STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let r = cmd(&mut c, "n", "CLOSE").await;
    assert_eq!(r, "n OK Close completed.\r\n");
}

#[tokio::test]
async fn qresync_uid_fetch_vanished_and_errors() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // §3.2.6: BAD before ENABLE QRESYNC.
    let r = cmd(
        &mut c,
        "b",
        "UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)",
    )
    .await;
    assert!(tagged(&r).starts_with("b BAD"), "{r}");
    cmd(&mut c, "c", "ENABLE QRESYNC").await;
    cmd(&mut c, "d", "SELECT INBOX").await;
    // Not with FETCH, not without CHANGEDSINCE.
    let r = cmd(&mut c, "e", "FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)").await;
    assert!(tagged(&r).starts_with("e BAD"), "{r}");
    let r = cmd(&mut c, "f", "UID FETCH 1:* (FLAGS) (VANISHED)").await;
    assert!(tagged(&r).starts_with("f BAD"), "{r}");
    cmd(&mut c, "g", "UID STORE 2,4 +FLAGS.SILENT (\\Deleted)").await;
    let r = cmd(&mut c, "h", "UID EXPUNGE 4").await;
    assert!(r.starts_with("* VANISHED 4\r\n"), "{r}");
    assert!(tagged(&r).starts_with("h OK [HIGHESTMODSEQ"), "{r}");
    // Example of §3.2.6: VANISHED (EARLIER) first, then the FETCH responses.
    let r = cmd(
        &mut c,
        "i",
        "UID FETCH 1:5 (FLAGS) (CHANGEDSINCE 1 VANISHED)",
    )
    .await;
    assert!(
        r.starts_with("* VANISHED (EARLIER) 3:4\r\n")
            || r.starts_with("* VANISHED (EARLIER) 4\r\n"),
        "{r}"
    );
    assert!(r.contains("(UID 2 "), "{r}");
    // §3.2.10: MOVE reports the removal with VANISHED too.
    let r = cmd(&mut c, "j", "UID MOVE 1 Trash").await;
    assert!(r.contains("* VANISHED 1\r\n"), "{r}");
    assert!(!r.contains(" EXPUNGE\r\n"), "{r}");
}

#[tokio::test]
async fn another_session_sees_changes_with_uid_and_modseq() {
    let rig = rig();
    let (mut watcher, _d) = open(&rig, ext()).await;
    cmd(&mut watcher, "a", "ENABLE QRESYNC").await;
    cmd(&mut watcher, "b", "SELECT INBOX").await;
    let (mut actor, _d2) = open(&rig, ext()).await;
    cmd(&mut actor, "a", "SELECT INBOX").await;
    cmd(&mut actor, "b", "STORE 1 +FLAGS (\\Flagged)").await;
    cmd(&mut actor, "c", "STORE 2 +FLAGS (\\Deleted)").await;
    cmd(&mut actor, "d", "EXPUNGE").await;
    // §3.2.4: UID and MODSEQ in every unsolicited FETCH; §3.2.10: VANISHED.
    let r = cmd(&mut watcher, "c", "NOOP").await;
    assert!(r.contains("* VANISHED 2\r\n"), "{r}");
    assert!(
        r.contains("* 1 FETCH (UID 1 FLAGS (") && r.contains("MODSEQ ("),
        "{r}"
    );
    // A STORE of this session, numbered, also carries the UID.
    let r = cmd(&mut watcher, "d", "STORE 1 -FLAGS (\\Flagged)").await;
    assert!(r.contains("UID 1") && r.contains("MODSEQ ("), "{r}");
}

#[tokio::test]
async fn closed_is_announced_whenever_condstore_is_advertised() {
    // §3.2.11: whether or not an enabling command was issued.
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "SELECT INBOX").await;
    assert!(!r.contains("CLOSED"), "{r}");
    let r = cmd(&mut c, "b", "SELECT Sent").await;
    assert!(r.starts_with("* OK [CLOSED]"), "{r}");
    let (mut c, _d) = open(&rig, imap_a()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    let r = cmd(&mut c, "b", "SELECT Sent").await;
    assert!(!r.contains("CLOSED"), "{r}");
}

// ---------------------------------------------------------------------------------------------
// BINARY (RFC 3516)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn binary_fetch_decodes_and_sizes_parts() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // UID 4 part 2 is a base64 PDF.
    let pdf = unb64(
        "JVBERi0xLjQKJcfsj6IKMSAwIG9iago8PC9UeXBlL0NhdGFsb2c+PgplbmRvYmoKdHJhaWxlcgo8\
         PC9Sb290IDEgMCBSPj4KJSVFT0YK",
    );
    let r = cmd(&mut c, "b", "UID FETCH 4 (BINARY.SIZE[2] FLAGS)").await;
    assert_eq!(number_after(&r, "BINARY.SIZE[2]"), pdf.len() as u64);
    assert!(!r.contains("\\Seen"), "{r}");
    // §4.2: partial ranges apply to the decoded data.
    c.send("c UID FETCH 4 (BINARY.PEEK[2]<0.8>)\r\n").await;
    let line = c.line().await;
    assert_eq!(line, "* 3 FETCH (UID 4 BINARY[2]<0> {8}\r\n");
    assert_eq!(c.bytes(8).await, &pdf[..8]);
    c.until_tag("c").await;
    // Past the end: empty.
    let r = cmd(&mut c, "d", "UID FETCH 4 (BINARY.PEEK[2]<100000.8>)").await;
    assert!(r.contains("BINARY[2]<100000> {0}\r\n"), "{r}");
    // BINARY (without PEEK) sets \Seen.
    let r = cmd(&mut c, "e", "UID FETCH 4 (BINARY[1])").await;
    assert!(r.contains("Figures attached."), "{r}");
    assert!(r.contains("\\Seen"), "{r}");
    // A part that does not exist.
    let r = cmd(&mut c, "f", "UID FETCH 4 (BINARY.PEEK[9])").await;
    assert!(r.contains("BINARY[9] NIL"), "{r}");
    // Quoted-printable is decoded.
    let r = cmd(&mut c, "g", "UID FETCH 2 (BINARY.PEEK[1])").await;
    assert!(r.contains("Les r\u{e9}sultats du trimestre"), "{r}");
}

#[tokio::test]
async fn binary_append_keeps_nul_and_unknown_cte_is_refused() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let body = b"Subject: nul\r\nContent-Transfer-Encoding: binary\r\n\r\nA\0B\0C";
    // §4.4 literal8; LITERAL+ applies to it.
    c.send(format!("a APPEND Drafts ~{{{}+}}\r\n", body.len()))
        .await;
    c.send(body).await;
    c.send("\r\n").await;
    let r = c.until_tag("a").await;
    assert!(r.contains("a OK [APPENDUID 1714000003 1]"), "{r}");
    cmd(&mut c, "b", "SELECT Drafts").await;
    c.send("c FETCH 1 (BINARY.PEEK[1])\r\n").await;
    // §4.3: literal8 only for data holding NUL.
    assert_eq!(c.line().await, "* 1 FETCH (BINARY[1] ~{5}\r\n");
    assert_eq!(c.bytes(5).await, b"A\0B\0C");
    c.until_tag("c").await;
    let m = "Subject: x\r\nContent-Transfer-Encoding: x-unknown\r\n\r\nabc";
    c.send(format!("d APPEND Drafts {{{}}}\r\n", m.len())).await;
    c.line().await;
    c.send(format!("{m}\r\n")).await;
    let r = c.until_tag("d").await;
    assert!(r.contains("d OK"), "{r}");
    let r = cmd(&mut c, "e", "FETCH 2 (BINARY.PEEK[1])").await;
    assert_eq!(tagged(&r), "e NO [UNKNOWN-CTE] Cannot decode.");
    let r = cmd(&mut c, "f", "FETCH 2 (BINARY.SIZE[1])").await;
    assert_eq!(tagged(&r), "f NO [UNKNOWN-CTE] Cannot decode.");
}

#[tokio::test]
async fn literal8_needs_binary() {
    let rig = rig();
    let (mut c, _d) = open(&rig, imap_a()).await;
    let r = cmd(&mut c, "a", "APPEND Drafts ~{5+}\r\nabcde").await;
    assert!(tagged(&r).starts_with("a BAD"), "{r}");
}

// ---------------------------------------------------------------------------------------------
// MULTIAPPEND (RFC 3502)
// ---------------------------------------------------------------------------------------------

fn message(subject: &str) -> String {
    format!("Subject: {subject}\r\n\r\nHello Joe, do you think we can meet at 3:30 tomorrow?\r\n")
}

async fn drafts_count(c: &mut C, tag: &str) -> u64 {
    let r = cmd(c, tag, "STATUS Drafts (MESSAGES)").await;
    number_after(&r, "(MESSAGES")
}

#[tokio::test]
async fn multiappend_stores_all_messages_and_lists_their_uids() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let (a, b) = (
        message("afternoon meeting"),
        message("Re: afternoon meeting"),
    );
    // The RFC 3502 §6.3.11 example, with synchronising literals.
    c.send(format!("A003 APPEND Drafts (\\Seen) {{{}}}\r\n", a.len()))
        .await;
    assert!(c.line().await.starts_with('+'));
    c.send(format!(
        "{a} (\\Seen) \" 7-Feb-1994 22:43:04 -0800\" {{{}}}\r\n",
        b.len()
    ))
    .await;
    assert!(c.line().await.starts_with('+'));
    c.send(format!("{b}\r\n")).await;
    let r = c.until_tag("A003").await;
    assert_eq!(
        r,
        "A003 OK [APPENDUID 1714000003 1:2] Append completed.\r\n"
    );
    cmd(&mut c, "a", "SELECT Drafts").await;
    let r = cmd(&mut c, "b", "FETCH 2 (FLAGS INTERNALDATE)").await;
    assert!(
        r.contains("\\Seen") && r.contains("07-Feb-1994 22:43:04 -0800"),
        "{r}"
    );
}

#[tokio::test]
async fn multiappend_is_all_or_nothing() {
    let limits = StoreLimits {
        append_bytes_per_principal: 100,
        ..StoreLimits::default()
    };
    let rig = Rig::with_store(ext_store(limits));
    let (mut c, _d) = open(&rig, ext()).await;
    let m = message("one");
    // The second message does not fit the budget: neither is stored.
    c.send(format!("a APPEND Drafts {{{}+}}\r\n{m}", m.len()))
        .await;
    c.send(format!(" {{{}+}}\r\n{m}", m.len())).await;
    c.send("\r\n").await;
    let r = c.until_tag("a").await;
    assert_eq!(tagged(&r), "a NO [OVERQUOTA] Quota exceeded.");
    assert_eq!(drafts_count(&mut c, "b").await, 0);

    // A zero-length literal cancels the whole append (RFC 3502 §6.3.11).
    let rig = self::rig();
    let (mut c, _d) = open(&rig, ext()).await;
    c.send(format!(
        "a APPEND Drafts {{{}+}}\r\n{m} {{0+}}\r\n\r\n",
        m.len()
    ))
    .await;
    let r = c.until_tag("a").await;
    assert_eq!(tagged(&r), "a NO Empty message, append cancelled.");
    assert_eq!(drafts_count(&mut c, "b").await, 0);
    let r = cmd(&mut c, "d", "APPEND Drafts {0+}\r\n").await;
    assert_eq!(tagged(&r), "d NO Empty message, append cancelled.");
    assert_eq!(drafts_count(&mut c, "e").await, 0);

    // Missing destination: TRYCREATE, no continuation (§6.3.11 example A004).
    let r = cmd(&mut c, "f", "APPEND bogusname (\\Flagged) {1023}").await;
    assert_eq!(r, "f NO [TRYCREATE] Mailbox does not exist.\r\n");
}

#[tokio::test]
async fn multiappend_rolls_back_when_the_mailbox_is_full() {
    let limits = StoreLimits {
        messages_per_folder: 1,
        ..StoreLimits::default()
    };
    let rig = Rig::with_store(ext_store(limits));
    let (mut c, _d) = open(&rig, ext()).await;
    let m = message("one");
    c.send(format!("a APPEND Drafts {{{}+}}\r\n{m}", m.len()))
        .await;
    c.send(format!(" {{{}+}}\r\n{m}\r\n", m.len())).await;
    let r = c.until_tag("a").await;
    assert!(tagged(&r).starts_with("a NO"), "{r}");
    assert_eq!(drafts_count(&mut c, "b").await, 0);
    // One message still fits.
    c.send(format!("c APPEND Drafts {{{}+}}\r\n{m}\r\n", m.len()))
        .await;
    let r = c.until_tag("c").await;
    assert!(tagged(&r).starts_with("c OK"), "{r}");
    assert_eq!(drafts_count(&mut c, "d").await, 1);
}

// ---------------------------------------------------------------------------------------------
// QUOTA (RFC 9208)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn quota_commands_report_storage_and_refuse_changes() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "GETQUOTA \"\"").await;
    let mut lines = r.lines();
    let q = lines.next().unwrap().to_owned();
    assert!(
        q.starts_with("* QUOTA \"\" (STORAGE ") && q.ends_with(" 1024)"),
        "{r}"
    );
    assert_eq!(lines.next(), Some("a OK Quota completed."));
    let used = number_after(&q, "STORAGE");
    assert!(used > 0 && used < 1024, "{used}");
    // §4.1.2: QUOTAROOT then QUOTA.
    let r = cmd(&mut c, "b", "GETQUOTAROOT INBOX").await;
    assert_eq!(
        r,
        format!("* QUOTAROOT INBOX \"\"\r\n{q}\r\nb OK Quota completed.\r\n")
    );
    let r = cmd(&mut c, "c", "GETQUOTA \"!partition/sda4\"").await;
    assert_eq!(
        r,
        "c NO [NONEXISTENT] No such quota root: !partition/sda4\r\n"
    );
    let r = cmd(&mut c, "d", "SETQUOTA \"\" (STORAGE 99999999)").await;
    assert_eq!(r, "d NO [NOPERM] Quota is fixed.\r\n");
    assert!(anomalies(&rig).contains(&AnomalyKind::QuotaChangeAttempt));
    // §4.1.4: the STATUS items that go with QUOTA=RES-STORAGE.
    cmd(&mut c, "e", "SELECT INBOX").await;
    cmd(&mut c, "f", "STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let r = cmd(&mut c, "g", "FETCH 1 (RFC822.SIZE)").await;
    let size = number_after(&r, "RFC822.SIZE");
    let r = cmd(&mut c, "h", "STATUS INBOX (MESSAGES DELETED-STORAGE)").await;
    assert_eq!(
        r,
        format!("* STATUS INBOX (MESSAGES 4 DELETED-STORAGE {size})\r\nh OK Status completed.\r\n")
    );
    // An account without a quota has no root.
    let (mut c, _d) = {
        let (mut c, d) = start_imap(ext(), &rig, None, ConnInfo::for_test());
        c.line().await;
        cmd(&mut c, "l", "LOGIN bob hunter2").await;
        (c, d)
    };
    let r = cmd(&mut c, "a", "GETQUOTAROOT INBOX").await;
    assert_eq!(r, "* QUOTAROOT INBOX\r\na OK Quota completed.\r\n");
}

// ---------------------------------------------------------------------------------------------
// COMPRESS (RFC 4978)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn compress_refusals_are_told_in_the_clear() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "COMPRESS LZ4").await;
    assert_eq!(r, "a BAD Unknown algorithm LZ4\r\n");
    let r = cmd(&mut c, "b", "NOOP").await;
    assert_eq!(r, "b OK NOOP completed.\r\n");
    let (mut c, _d) = open(&rig, imap_a()).await;
    let r = cmd(&mut c, "a", "COMPRESS DEFLATE").await;
    assert!(tagged(&r).starts_with("a BAD"), "{r}");
}

#[tokio::test]
async fn a_compression_bomb_meets_the_session_input_limit() {
    let rig = rig();
    let mut persona = ext();
    persona.limits.session.max_input_bytes = 65_536;
    let (mut c, done) = open(&rig, persona).await;
    let r = cmd(&mut c, "a", "COMPRESS DEFLATE").await;
    assert_eq!(r, "a OK DEFLATE active\r\n");
    // A few kilobytes that inflate to sixteen megabytes of one endless line.
    let bomb = miniz_oxide::deflate::compress_to_vec(&vec![b'a'; 16 << 20], 9);
    assert!(bomb.len() < 32_768, "{}", bomb.len());
    c.send(&bomb).await;
    let summary = done.await.expect("session");
    assert!(summary.bytes_in <= 65_536 + 8_192, "{}", summary.bytes_in);
    assert!(summary.peak_buffered <= 65_536, "{}", summary.peak_buffered);
}

// ---------------------------------------------------------------------------------------------
// UTF8=ACCEPT (RFC 6855) and IMAP4rev2 (RFC 9051)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn utf8_accept_switches_names_and_refuses_charset() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "ENABLE UTF8=ACCEPT").await;
    assert_eq!(r, "* ENABLED UTF8=ACCEPT\r\na OK Enabled.\r\n");
    let r = cmd(&mut c, "b", "LIST \"\" \"*quipe\"").await;
    assert!(
        r.contains("\"/\" \"\u{c9}quipe\"") || r.contains("\"/\" \u{c9}quipe"),
        "{r}"
    );
    let r = cmd(&mut c, "c", "SELECT \"\u{c9}quipe\"").await;
    assert!(tagged(&r).starts_with("c OK"), "{r}");
    // §3: no CHARSET once enabled.
    let r = cmd(&mut c, "d", "SEARCH CHARSET UTF-8 SUBJECT x").await;
    assert!(tagged(&r).starts_with("d BAD"), "{r}");
    // §3: bad UTF-8 in a quoted string is BAD.
    c.send(b"e SELECT \"\xc3\x28\"\r\n").await;
    let r = c.until_tag("e").await;
    assert!(tagged(&r).starts_with("e BAD"), "{r}");
    // §4: the UTF8 APPEND data extension.
    let m = "Subject: \u{e9}t\u{e9}\r\n\r\nbody\r\n";
    c.send(format!(
        "f APPEND Drafts UTF8 (~{{{}+}}\r\n{m})\r\n",
        m.len()
    ))
    .await;
    let r = c.until_tag("f").await;
    assert!(r.contains("f OK [APPENDUID 1714000003 1]"), "{r}");
    cmd(&mut c, "g", "SELECT Drafts").await;
    let r = cmd(&mut c, "h", "SEARCH SUBJECT \"\u{e9}t\u{e9}\"").await;
    assert_eq!(r, "* SEARCH 1\r\nh OK Search completed.\r\n");

    // Without ENABLE, the UTF8 form is refused.
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(
        &mut c,
        "a",
        &format!("APPEND Drafts UTF8 (~{{{}+}}\r\n{m})", m.len()),
    )
    .await;
    assert!(tagged(&r).starts_with("a BAD"), "{r}");
}

#[tokio::test]
async fn imap4rev2_drops_recent_and_answers_esearch() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    let r = cmd(&mut c, "a", "ENABLE IMAP4rev2").await;
    assert_eq!(r, "* ENABLED IMAP4rev2\r\na OK Enabled.\r\n");
    let r = cmd(&mut c, "b", "SELECT INBOX").await;
    assert!(!r.contains("\\Recent"), "{r}");
    // §6.4.4: ESEARCH without RETURN.
    let r = cmd(&mut c, "c", "SEARCH UNSEEN").await;
    assert_eq!(
        r,
        "* ESEARCH (TAG \"c\") ALL 3:4\r\nc OK Search completed.\r\n"
    );
    let r = cmd(&mut c, "d", "UID SEARCH ALL").await;
    assert_eq!(
        r,
        "* ESEARCH (TAG \"d\") UID ALL 1:2,4:5\r\nd OK Search completed.\r\n"
    );
    // Appendix E.9: CLOSED is required.
    let r = cmd(&mut c, "e", "SELECT Sent").await;
    assert!(r.starts_with("* OK [CLOSED]"), "{r}");
    // Appendix E.21: unsolicited FETCH responses include the UID.
    let (mut actor, _d2) = open(&rig, ext()).await;
    cmd(&mut actor, "a", "SELECT Sent").await;
    cmd(&mut actor, "b", "STORE 1 +FLAGS (\\Flagged)").await;
    let r = cmd(&mut c, "f", "NOOP").await;
    assert!(r.contains("* 1 FETCH (UID 1 FLAGS ("), "{r}");
}

// ---------------------------------------------------------------------------------------------
// POP3 maildrop locking (RFC 1939 §8, RFC 2449 §8.1.2)
// ---------------------------------------------------------------------------------------------

fn locking() -> Pop3Persona {
    let mut p = pop3_a();
    p.maildrop.locked = Some(
        serde_yaml_ng::from_str("\"-ERR [IN-USE] Mailbox of {user} is locked.\"").expect("reply"),
    );
    p.validate().expect("persona");
    p
}

async fn pop_open(rig: &Rig) -> (C, Done, String) {
    let (mut c, done) = start_pop3(locking(), rig, None, ConnInfo::for_test());
    c.line().await;
    c.send("USER alice\r\n").await;
    c.line().await;
    c.send("PASS s3cret\r\n").await;
    let r = c.line().await;
    (c, done, r)
}

#[tokio::test]
async fn pop3_lock_is_exclusive_and_released() {
    let rig = rig();
    let (mut a, _da, r) = pop_open(&rig).await;
    assert!(r.starts_with("+OK"), "{r}");
    let (mut b, _db, r) = pop_open(&rig).await;
    assert_eq!(r, "-ERR [IN-USE] Mailbox of alice is locked.\r\n");
    assert!(anomalies(&rig).contains(&AnomalyKind::MaildropLocked));
    // Still in the AUTHORIZATION state.
    b.send("STAT\r\n").await;
    assert!(b.line().await.starts_with("-ERR"));
    // Released by QUIT: a new session opens as soon as the reply is read.
    a.send("QUIT\r\n").await;
    assert!(a.line().await.starts_with("+OK"));
    let (c, dc, r) = pop_open(&rig).await;
    assert!(r.starts_with("+OK"), "{r}");
    // Released when the client just goes away.
    drop(c);
    dc.await.expect("session");
    let (d, dd, r) = pop_open(&rig).await;
    assert!(r.starts_with("+OK"), "{r}");
    // Released when the caller drops the session.
    dd.abort();
    let _ = dd.await;
    drop(d);
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let (_e, _de, r) = pop_open(&rig).await;
    assert!(r.starts_with("+OK"), "{r}");
}

// ---------------------------------------------------------------------------------------------
// SEARCHRES (RFC 5182)
// ---------------------------------------------------------------------------------------------

/// The untagged FETCH lines of `FETCH $ (UID)`, as `seq/uid` pairs.
async fn saved(c: &mut C) -> Vec<String> {
    let r = cmd(c, "s", "FETCH $ (UID)").await;
    assert!(tagged(&r).starts_with("s OK"), "{r}");
    r.lines()
        .filter_map(|l| {
            let (seq, rest) = l.strip_prefix("* ")?.split_once(" FETCH (UID ")?;
            Some(format!("{seq}/{}", rest.strip_suffix(')')?))
        })
        .collect()
}

#[tokio::test]
async fn a_saved_search_result_is_used_as_dollar() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // Empty until a SEARCH saves something, and then not an error (§2.2, example 6).
    assert_eq!(saved(&mut c).await, Vec::<String>::new());
    let r = cmd(&mut c, "b", "COPY $ Sent").await;
    assert!(tagged(&r).starts_with("b OK"), "{r}");
    // Example 1: SAVE alone sends no search response.
    let r = cmd(&mut c, "c", "SEARCH RETURN (SAVE) SEEN").await;
    assert!(!r.contains('*'), "{r}");
    assert_eq!(saved(&mut c).await, ["1/1", "2/2"]);
    // Example 3: the result narrows a later search, by number and by UID.
    let r = cmd(&mut c, "d", "SEARCH $ ANSWERED").await;
    assert!(r.starts_with("* SEARCH 2\r\n"), "{r}");
    let r = cmd(&mut c, "e", "UID SEARCH UID $ NOT ANSWERED").await;
    assert!(r.starts_with("* SEARCH 1\r\n"), "{r}");
    // Example 4: inside OR with numbers.
    let r = cmd(&mut c, "f", "SEARCH OR $ 4").await;
    assert!(r.starts_with("* SEARCH 1 2 4\r\n"), "{r}");
    // UID commands take it too.
    let r = cmd(&mut c, "g", "UID STORE $ +FLAGS (\\Flagged)").await;
    assert!(r.contains("* 2 FETCH"), "{r}");
}

#[tokio::test]
async fn min_and_max_decide_what_is_saved() {
    // §2.4, the table and example 10. Every message matches ALL: UIDs 1, 2, 4, 5.
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    for (options, response, kept) in [
        ("SAVE MIN", " MIN 1", vec!["1/1"]),
        ("SAVE MAX", " MAX 4", vec!["4/5"]),
        // In the order asked: the persona sets no `search.esearch_order`.
        ("MAX SAVE MIN", " MAX 4 MIN 1", vec!["1/1", "4/5"]),
        (
            "MAX SAVE MIN COUNT",
            " MAX 4 MIN 1 COUNT 4",
            vec!["1/1", "2/2", "3/4", "4/5"],
        ),
        (
            "ALL SAVE MIN",
            " ALL 1:4 MIN 1",
            vec!["1/1", "2/2", "3/4", "4/5"],
        ),
    ] {
        let r = cmd(&mut c, "b", &format!("SEARCH RETURN ({options}) ALL")).await;
        let line = r.lines().next().unwrap_or_default();
        assert_eq!(
            line,
            format!("* ESEARCH (TAG \"b\"){response}"),
            "{options}"
        );
        assert_eq!(saved(&mut c).await, kept, "{options}");
    }
}

#[tokio::test]
async fn the_saved_result_follows_refusals_expunges_and_selection() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    cmd(&mut c, "b", "SEARCH RETURN (SAVE) SEEN").await;
    // Neither a BAD command nor a refused search without SAVE changes it (§2.1).
    let r = cmd(&mut c, "c", "SEARCH RETURN (SAVE) NONSENSE").await;
    assert!(tagged(&r).starts_with("c BAD"), "{r}");
    let r = cmd(&mut c, "d", "SEARCH CHARSET KOI8-R ALL").await;
    assert!(tagged(&r).starts_with("d NO"), "{r}");
    assert_eq!(saved(&mut c).await, ["1/1", "2/2"]);
    // Example 5: a refused SEARCH with SAVE empties it.
    let r = cmd(&mut c, "e", "SEARCH RETURN (SAVE) CHARSET KOI8-R ALL").await;
    assert!(tagged(&r).starts_with("e NO"), "{r}");
    assert_eq!(saved(&mut c).await, Vec::<String>::new());
    // Expunged messages leave the result and the others are renumbered.
    cmd(&mut c, "f", "SEARCH RETURN (SAVE) ALL").await;
    cmd(&mut c, "g", "STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    cmd(&mut c, "h", "EXPUNGE").await;
    assert_eq!(saved(&mut c).await, ["1/2", "2/4", "3/5"]);
    // UID EXPUNGE takes it as a set of UIDs.
    cmd(&mut c, "i", "SEARCH RETURN (SAVE) 1").await;
    cmd(&mut c, "j", "STORE $ +FLAGS.SILENT (\\Deleted)").await;
    let r = cmd(&mut c, "k", "UID EXPUNGE $").await;
    assert!(r.contains("* 1 EXPUNGE"), "{r}");
    // Another SELECT starts empty.
    cmd(&mut c, "l", "SEARCH RETURN (SAVE) ALL").await;
    cmd(&mut c, "m", "SELECT INBOX").await;
    assert_eq!(saved(&mut c).await, Vec::<String>::new());
}

#[tokio::test]
async fn without_searchres_dollar_is_a_syntax_error() {
    let rig = rig();
    let (mut c, _d) = open(&rig, imap_a()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    for line in [
        "SEARCH RETURN (SAVE) ALL",
        "SEARCH $",
        "UID SEARCH UID $",
        "FETCH $ (UID)",
        "STORE $ +FLAGS (\\Seen)",
        "COPY $ Sent",
        "UID EXPUNGE $",
    ] {
        let r = cmd(&mut c, "b", line).await;
        assert!(r.starts_with("b BAD"), "{line}: {r}");
    }
    // `$` is only ever a whole set.
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    for line in ["FETCH $,1 (UID)", "FETCH 1,$ (UID)", "FETCH $:2 (UID)"] {
        let r = cmd(&mut c, "b", line).await;
        assert!(r.starts_with("b BAD"), "{line}: {r}");
    }
}

// ---------------------------------------------------------------------------------------------
// SORT and THREAD (RFC 5256)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sort_orders_what_the_criteria_match() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // INBOX: sequence numbers 1 to 4 are UIDs 1, 2, 4 and 5, one day apart.
    for (line, expected) in [
        ("SORT (ARRIVAL) UTF-8 ALL", "* SORT 1 2 3 4"),
        ("SORT (REVERSE DATE) US-ASCII ALL", "* SORT 4 3 2 1"),
        // Base subjects, so `Fwd: Password…` sorts under P.
        ("SORT (SUBJECT) UTF-8 ALL", "* SORT 4 3 2 1"),
        // helpdesk, ops, paul.durand twice.
        ("SORT (FROM) UTF-8 ALL", "* SORT 4 1 2 3"),
        ("SORT (FROM REVERSE DATE) UTF-8 ALL", "* SORT 4 1 3 2"),
        // alice three times, then a group.
        ("SORT (TO) UTF-8 ALL", "* SORT 1 2 3 4"),
        // Only one message has a Cc; the empty string comes first.
        ("SORT (CC) UTF-8 ALL", "* SORT 1 3 4 2"),
        ("SORT (REVERSE ARRIVAL) UTF-8 FROM paul", "* SORT 3 2"),
        ("UID SORT (REVERSE ARRIVAL) UTF-8 ALL", "* SORT 5 4 2 1"),
        ("SORT (SUBJECT) US-ASCII TEXT \"not in mailbox\"", "* SORT"),
    ] {
        let r = cmd(&mut c, "b", line).await;
        assert_eq!(
            r,
            format!("{expected}\r\nb OK Sort completed.\r\n"),
            "{line}"
        );
    }
    // The saved result of a search is a criterion like any other.
    cmd(&mut c, "c", "SEARCH RETURN (SAVE) 2:3").await;
    let r = cmd(&mut c, "d", "SORT (REVERSE ARRIVAL) UTF-8 $").await;
    assert!(r.starts_with("* SORT 3 2\r\n"), "{r}");
    let r = cmd(&mut c, "e", "SORT (SUBJECT) KOI8-R ALL").await;
    assert!(tagged(&r).starts_with("e NO [BADCHARSET"), "{r}");
    for bad in [
        "SORT (COLOUR) UTF-8 ALL",
        "SORT () UTF-8 ALL",
        "SORT (REVERSE) UTF-8 ALL",
        "SORT (SUBJECT) ALL",
    ] {
        let r = cmd(&mut c, "f", bad).await;
        assert!(
            r.starts_with("f BAD") || r.starts_with("f NO"),
            "{bad}: {r}"
        );
    }
}

#[tokio::test]
async fn thread_groups_by_references_and_by_subject() {
    let rig = rig();
    let (mut c, _d) = open(&rig, ext()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // Message 3 answers message 2 (In-Reply-To) under another subject.
    let r = cmd(&mut c, "b", "THREAD REFERENCES UTF-8 ALL").await;
    assert_eq!(r, "* THREAD (1)(2 3)(4)\r\nb OK Thread completed.\r\n");
    let r = cmd(&mut c, "c", "UID THREAD REFERENCES UTF-8 ALL").await;
    assert!(r.starts_with("* THREAD (1)(2 4)(5)\r\n"), "{r}");
    let r = cmd(&mut c, "d", "THREAD ORDEREDSUBJECT UTF-8 ALL").await;
    assert!(r.starts_with("* THREAD (1)(2)(3)(4)\r\n"), "{r}");
    let r = cmd(&mut c, "e", "THREAD ORDEREDSUBJECT US-ASCII TEXT \"gewp\"").await;
    assert_eq!(r, "* THREAD\r\ne OK Thread completed.\r\n");
    let r = cmd(&mut c, "f", "THREAD REFS UTF-8 ALL").await;
    assert!(r.starts_with("f BAD"), "{r}");
}

#[tokio::test]
async fn sort_and_thread_exist_only_where_advertised() {
    let rig = rig();
    let (mut c, _d) = open(&rig, imap_a()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    for line in ["SORT (DATE) UTF-8 ALL", "THREAD REFERENCES UTF-8 ALL"] {
        let r = cmd(&mut c, "b", line).await;
        assert!(r.starts_with("b BAD"), "{line}: {r}");
    }
}

// ---------------------------------------------------------------------------------------------
// ACL (RFC 4314)
// ---------------------------------------------------------------------------------------------

/// The extended persona, with an owner who may lose every right but `a`.
fn losable() -> ImapPersona {
    let mut p = ext();
    p.acl.as_mut().expect("acl").owner_always = "a".into();
    p
}

/// Sends `command` and checks that the whole response is `expected`, CRLF added to each line.
async fn says(c: &mut C, tag: &str, command: &str, expected: &[&str]) {
    let r = cmd(c, tag, command).await;
    let lines: Vec<&str> = r.lines().collect();
    assert_eq!(lines, expected, "{command}");
}

#[tokio::test(start_paused = true)]
async fn acl_commands_follow_rfc_4314() {
    let rig = rig();
    let (mut c, _done) = open(&rig, ext()).await;
    // §3.3: the list of a mailbox nobody changed holds its owner.
    says(
        &mut c,
        "A002",
        "GETACL INBOX",
        &["* ACL INBOX alice lrswipkxtecda", "A002 OK Getacl complete"],
    )
    .await;
    // §3.1: "+cda" adds, "c" and "d" standing for their members.
    says(
        &mut c,
        "b",
        "SETACL INBOX Chris lrswi",
        &["b OK Setacl complete"],
    )
    .await;
    says(
        &mut c,
        "c",
        "SETACL INBOX Chris +cda",
        &["c OK Setacl complete"],
    )
    .await;
    says(
        &mut c,
        "d",
        "GETACL INBOX",
        &[
            "* ACL INBOX alice lrswipkxtecda Chris lrswikxtecda",
            "d OK Getacl complete",
        ],
    )
    .await;
    // §3.1: unknown rights, uppercase included, are BAD and change nothing.
    says(
        &mut c,
        "A035",
        "SETACL INBOX John lrQswicda",
        &["A035 BAD Unknown right in lrQswicda"],
    )
    .await;
    says(
        &mut c,
        "A036",
        "SETACL INBOX John lrqswicda",
        &["A036 BAD Unknown right in lrqswicda"],
    )
    .await;
    // §3.2: DELETEACL removes the entry and no other.
    says(
        &mut c,
        "e",
        "SETACL INBOX -alice wetd",
        &["e OK Setacl complete"],
    )
    .await;
    says(
        &mut c,
        "f",
        "SETACL INBOX $team w",
        &["f OK Setacl complete"],
    )
    .await;
    says(
        &mut c,
        "B002",
        "DeleteAcl INBOX Chris",
        &["B002 OK Deleteacl complete"],
    )
    .await;
    says(
        &mut c,
        "g",
        "GETACL INBOX",
        &[
            "* ACL INBOX alice lrswipkxtecda -alice wted $team w",
            "g OK Getacl complete",
        ],
    )
    .await;
    // §3.4 and §3.7: what is always granted, then what can be, never twice.
    says(
        &mut c,
        "a001",
        "LISTRIGHTS INBOX smith",
        &[
            "* LISTRIGHTS INBOX smith \"\" l r s w i p k x t e c d a",
            "a001 OK Listrights completed",
        ],
    )
    .await;
    says(
        &mut c,
        "h",
        "LISTRIGHTS INBOX alice",
        &[
            "* LISTRIGHTS INBOX alice la r s w i p k x t e c d",
            "h OK Listrights completed",
        ],
    )
    .await;
    // §3.5: the negative entry takes rights away from the owner.
    says(
        &mut c,
        "A003",
        "MYRIGHTS INBOX",
        &["* MYRIGHTS INBOX lrsipkxca", "A003 OK Myrights complete"],
    )
    .await;
    // Identifiers with a space come back as strings; an empty one is refused.
    says(
        &mut c,
        "i",
        "SETACL Drafts \"a b\" r",
        &["i OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "j", "GETACL Drafts").await;
    assert!(r.contains("\"a b\" r\r\n"), "{r}");
    says(
        &mut c,
        "k",
        "SETACL Drafts \"\" r",
        &["k BAD Bad identifier"],
    )
    .await;
    // A mailbox that does not exist.
    let r = cmd(&mut c, "m", "GETACL Nowhere").await;
    assert!(r.starts_with("m NO"), "{r}");
    // Missing arguments.
    let r = cmd(&mut c, "n", "SETACL INBOX fred").await;
    assert!(r.starts_with("n BAD"), "{r}");
    assert!(anomalies(&rig).contains(&AnomalyKind::AclChangeAttempt));
}

#[tokio::test(start_paused = true)]
async fn rights_decide_what_the_other_commands_may_do() {
    let rig = rig();
    let (mut c, _done) = open(&rig, losable()).await;
    // Lookup only: the mailbox is visible, nothing else (§4).
    says(
        &mut c,
        "a",
        "SETACL INBOX alice l",
        &["a OK Setacl complete"],
    )
    .await;
    says(
        &mut c,
        "b",
        "SELECT INBOX",
        &["b NO [NOPERM] Permission denied: INBOX"],
    )
    .await;
    says(
        &mut c,
        "c",
        "STATUS INBOX (MESSAGES)",
        &["c NO [NOPERM] Permission denied: INBOX"],
    )
    .await;
    c.send("d APPEND INBOX {5}\r\n").await;
    let r = c.until_tag("d").await;
    assert_eq!(r, "d NO [NOPERM] Permission denied: INBOX\r\n");
    // Read without any way to change: READ-ONLY, no permanent flag (§5.2).
    says(
        &mut c,
        "e",
        "SETACL INBOX alice lr",
        &["e OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "f", "SELECT INBOX").await;
    assert!(tagged(&r).contains("[READ-ONLY]"), "{r}");
    // Seen only: \Deleted cannot be set, nothing can be expunged.
    says(
        &mut c,
        "g",
        "SETACL INBOX alice lrs",
        &["g OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "h", "SELECT INBOX").await;
    assert!(tagged(&r).contains("[READ-WRITE]"), "{r}");
    assert!(r.contains("[PERMANENTFLAGS (\\Seen)]"), "{r}");
    says(
        &mut c,
        "i",
        "STORE 1 +FLAGS (\\Deleted)",
        &["i NO [NOPERM] Permission denied: INBOX"],
    )
    .await;
    // Replacing the flags keeps those the user may not touch.
    let r = cmd(&mut c, "j", "STORE 2 FLAGS ()").await;
    assert!(r.contains("* 2 FETCH (FLAGS (\\Answered))"), "{r}");
    says(
        &mut c,
        "k",
        "EXPUNGE",
        &["k NO [NOPERM] Permission denied: INBOX"],
    )
    .await;
    let r = cmd(&mut c, "l", "CLOSE").await;
    assert!(tagged(&r).starts_with("l OK"), "{r}");
    // Without `s`, reading a message does not mark it.
    says(
        &mut c,
        "m",
        "SETACL INBOX alice lrt",
        &["m OK Setacl complete"],
    )
    .await;
    cmd(&mut c, "n", "SELECT INBOX").await;
    cmd(&mut c, "o", "FETCH 3 BODY[TEXT]").await;
    let r = cmd(&mut c, "p", "FETCH 3 FLAGS").await;
    assert!(!r.contains("\\Seen"), "{r}");
    // MOVE needs `t` and `e` on the source.
    says(
        &mut c,
        "q",
        "MOVE 1 Drafts",
        &["q NO [NOPERM] Permission denied: INBOX"],
    )
    .await;
    // Without `l` the mailbox does not exist for the client (§6).
    says(
        &mut c,
        "r",
        "SETACL INBOX alice a",
        &["r OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "s", "LIST \"\" *").await;
    assert!(!r.contains("INBOX"), "{r}");
    let denied = cmd(&mut c, "t", "SELECT INBOX").await;
    let missing = cmd(&mut c, "u", "SELECT Nowhere").await;
    assert_eq!(
        tagged(&denied).replace("INBOX", "?")[1..],
        tagged(&missing).replace("Nowhere", "?")[1..],
        "{denied}"
    );
}

#[tokio::test(start_paused = true)]
async fn rights_of_copies_and_of_mailbox_management() {
    let rig = rig();
    let (mut c, _done) = open(&rig, losable()).await;
    cmd(&mut c, "a", "SELECT INBOX").await;
    // §4: flags the user may not set in the destination are lost, the copy succeeds.
    says(
        &mut c,
        "b",
        "SETACL Drafts alice lriw",
        &["b OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "c", "COPY 2 Drafts").await;
    assert!(tagged(&r).starts_with("c OK"), "{r}");
    c.send("d APPEND Drafts (\\Seen \\Deleted \\Flagged) {5}\r\n")
        .await;
    c.line().await;
    c.send("hello\r\n").await;
    c.until_tag("d").await;
    cmd(&mut c, "e", "SELECT Drafts").await;
    let r = cmd(&mut c, "f", "FETCH 1:* FLAGS").await;
    assert!(r.contains("* 1 FETCH (FLAGS (\\Answered"), "{r}");
    assert!(r.contains("* 2 FETCH (FLAGS (\\Flagged"), "{r}");
    assert!(!r.contains("\\Seen") && !r.contains("\\Deleted"), "{r}");
    // Without `i` nothing is copied in.
    says(
        &mut c,
        "g",
        "SETACL Drafts alice lr",
        &["g OK Setacl complete"],
    )
    .await;
    cmd(&mut c, "h", "SELECT INBOX").await;
    says(
        &mut c,
        "i",
        "COPY 1 Drafts",
        &["i NO [NOPERM] Permission denied: Drafts"],
    )
    .await;
    // CREATE needs `k` on the parent, and the child takes the parent's list.
    says(
        &mut c,
        "j",
        "CREATE Drafts/sub",
        &["j NO [NOPERM] Permission denied: Drafts/sub"],
    )
    .await;
    says(
        &mut c,
        "k",
        "SETACL Drafts alice lrk",
        &["k OK Setacl complete"],
    )
    .await;
    let r = cmd(&mut c, "l", "CREATE Drafts/sub").await;
    assert!(tagged(&r).starts_with("l OK"), "{r}");
    let r = cmd(&mut c, "m", "MYRIGHTS Drafts/sub").await;
    assert!(r.contains("* MYRIGHTS Drafts/sub lrkca\r\n"), "{r}");
    // DELETE and RENAME need `x`.
    let r = cmd(&mut c, "n", "DELETE Drafts/sub").await;
    assert!(r.starts_with("n NO [NOPERM]"), "{r}");
    let r = cmd(&mut c, "o", "RENAME Drafts/sub Other").await;
    assert!(r.starts_with("o NO [NOPERM]"), "{r}");
}

#[tokio::test(start_paused = true)]
async fn acl_commands_exist_only_where_advertised_and_lists_are_bounded() {
    let rig = rig();
    let (mut c, _done) = open(&rig, imap_a()).await;
    let r = cmd(&mut c, "a", "GETACL INBOX").await;
    assert!(r.starts_with("a BAD"), "{r}");
    drop(c);

    let mut p = ext();
    p.limits.acl_entries_max = 2;
    let (mut c, _done) = open(&rig, p).await;
    says(&mut c, "b", "SETACL INBOX one r", &["b OK Setacl complete"]).await;
    says(
        &mut c,
        "c",
        "SETACL INBOX two r",
        &["c NO [LIMIT] Cannot store the list"],
    )
    .await;
}

// ---------------------------------------------------------------------------------------------
// METADATA (RFC 5464)
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn metadata_follows_the_examples_of_rfc_5464() {
    let rig = rig();
    let (mut c, _done) = open(&rig, ext()).await;
    // §4.2: a server annotation, asked with the empty mailbox name.
    says(
        &mut c,
        "a",
        "GETMETADATA \"\" /shared/comment",
        &[
            "* METADATA \"\" (/shared/comment \"Shared comment\")",
            "a OK GETMETADATA complete",
        ],
    )
    .await;
    // §4.3: a value given as a literal over two lines, then read back with a second entry.
    c.send("b SETMETADATA INBOX (/private/comment {33}\r\n")
        .await;
    let go = c.line().await;
    assert!(go.starts_with('+'), "{go}");
    c.send("My new comment across\r\ntwo lines.)\r\n").await;
    assert_eq!(c.until_tag("b").await, "b OK SETMETADATA complete\r\n");
    let r = cmd(
        &mut c,
        "c",
        "GETMETADATA INBOX (/Private/Comment /shared/comment)",
    )
    .await;
    assert_eq!(
        r,
        "* METADATA INBOX (/private/comment {33}\r\nMy new comment across\r\ntwo lines. \
         /shared/comment NIL)\r\nc OK GETMETADATA complete\r\n"
    );
    // §4.2.1: MAXSIZE leaves long values out and reports the largest.
    let r = cmd(
        &mut c,
        "d",
        "GETMETADATA INBOX (MAXSIZE 16) (/private/comment)",
    )
    .await;
    assert_eq!(r, "d OK [METADATA LONGENTRIES 33] GETMETADATA complete\r\n");
    // §4.2.2: DEPTH 1 gives the entries immediately below, before or after the mailbox.
    says(
        &mut c,
        "e",
        "SETMETADATA INBOX (/private/filters/values/small \"SMALLER 5000\" \
         /private/filters/values/boss \"FROM \\\"boss@example.com\\\"\" \
         /private/filters/values/boss/deeper \"x\")",
        &["e OK SETMETADATA complete"],
    )
    .await;
    for command in [
        "GETMETADATA INBOX (DEPTH 1) (/private/filters/values)",
        "GETMETADATA (DEPTH 1) INBOX /private/filters/values",
    ] {
        let r = cmd(&mut c, "f", command).await;
        assert!(
            r.contains("/private/filters/values/small \"SMALLER 5000\""),
            "{r}"
        );
        assert!(r.contains("/private/filters/values/boss \"FROM"), "{r}");
        assert!(!r.contains("deeper"), "{r}");
    }
    let r = cmd(
        &mut c,
        "g",
        "GETMETADATA INBOX (DEPTH infinity) (/private/filters)",
    )
    .await;
    assert!(r.contains("deeper"), "{r}");
    // §4.3: NIL removes an entry.
    says(
        &mut c,
        "h",
        "SETMETADATA INBOX (/private/comment NIL)",
        &["h OK SETMETADATA complete"],
    )
    .await;
    says(
        &mut c,
        "i",
        "GETMETADATA INBOX /private/comment",
        &[
            "* METADATA INBOX (/private/comment NIL)",
            "i OK GETMETADATA complete",
        ],
    )
    .await;
    assert!(anomalies(&rig).contains(&AnomalyKind::MetadataChange));
}

#[tokio::test(start_paused = true)]
async fn metadata_refusals_change_nothing_and_follow_the_mailbox() {
    let rig = rig();
    let mut p = ext();
    let m = p.metadata.as_mut().expect("metadata");
    m.max_value = 8;
    m.max_entries = 2;
    m.absent_as_nil = false;
    let (mut c, _done) = open(&rig, p).await;
    // A value too big, and then nothing of the command is stored (§4.3).
    says(
        &mut c,
        "a",
        "SETMETADATA INBOX (/shared/a \"1\" /shared/b \"123456789\")",
        &["a NO [METADATA MAXSIZE 8] SETMETADATA failed"],
    )
    .await;
    says(
        &mut c,
        "b",
        "GETMETADATA INBOX /shared/a",
        &["b OK GETMETADATA complete"],
    )
    .await;
    says(
        &mut c,
        "c",
        "SETMETADATA INBOX (/shared/a \"1\" /shared/b \"2\" /shared/c \"3\")",
        &["c NO [METADATA TOOMANY] SETMETADATA failed"],
    )
    .await;
    // The server is not writable, and invalid names are BAD (§3.2).
    says(
        &mut c,
        "d",
        "SETMETADATA \"\" (/shared/comment \"x\")",
        &["d NO [NOPERM] Cannot change this"],
    )
    .await;
    says(
        &mut c,
        "e",
        "SETMETADATA INBOX (\"/shared/comm%nt\" \"x\")",
        &["e BAD Invalid entry name"],
    )
    .await;
    says(
        &mut c,
        "f",
        "GETMETADATA INBOX /elsewhere/a",
        &["f BAD Invalid entry name"],
    )
    .await;
    let r = cmd(&mut c, "g", "SETMETADATA Nowhere (/shared/a \"x\")").await;
    assert!(r.starts_with("g NO"), "{r}");
    // §4.1: annotations follow a rename and go with a deletion.
    cmd(&mut c, "h", "CREATE Notes").await;
    cmd(&mut c, "i", "SETMETADATA Notes (/shared/a \"kept\")").await;
    cmd(&mut c, "j", "RENAME Notes Kept").await;
    let r = cmd(&mut c, "k", "GETMETADATA Kept /shared/a").await;
    assert!(r.contains("(/shared/a \"kept\")"), "{r}");
    cmd(&mut c, "l", "DELETE Kept").await;
    cmd(&mut c, "m", "CREATE Kept").await;
    says(
        &mut c,
        "n",
        "GETMETADATA Kept /shared/a",
        &["n OK GETMETADATA complete"],
    )
    .await;
    // §3.3: with ACL, the rights `l` and one of `r`, `s`, `w`, `i`, `p`.
    cmd(&mut c, "o", "SETACL Kept alice lk").await;
    says(
        &mut c,
        "q",
        "GETMETADATA Kept /shared/a",
        &["q NO [NOPERM] Permission denied: Kept"],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn metadata_server_alone_has_no_mailbox_annotations() {
    let rig = rig();
    let mut p = ext();
    for c in &mut p.capabilities.authenticated {
        if c == "METADATA" {
            *c = "METADATA-SERVER".into();
        }
    }
    let (mut c, _done) = open(&rig, p).await;
    let r = cmd(&mut c, "a", "GETMETADATA \"\" /shared/admin").await;
    assert!(r.contains("mailto:postmaster@example.test"), "{r}");
    says(
        &mut c,
        "b",
        "GETMETADATA INBOX /shared/comment",
        &["b NO [NOPERM] Cannot change this"],
    )
    .await;
    let (mut c, _done) = open(&rig, imap_a()).await;
    let r = cmd(&mut c, "c", "GETMETADATA \"\" /shared/admin").await;
    assert!(r.starts_with("c BAD"), "{r}");
}

// ---------------------------------------------------------------------------------------------
// NOTIFY (RFC 5465)
// ---------------------------------------------------------------------------------------------

/// The next `n` lines sent without being asked.
async fn pushed(c: &mut C, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(c.line().await.trim_end().to_owned());
    }
    out
}

async fn append(c: &mut C, tag: &str, folder: &str) {
    c.send(format!("{tag} APPEND {folder} {{5+}}\r\nhello\r\n"))
        .await;
    let r = c.until_tag(tag).await;
    assert!(tagged(&r).contains(" OK "), "{r}");
}

#[tokio::test(start_paused = true)]
async fn notify_rules_of_rfc_5465() {
    let rig = rig();
    let (mut c, _done) = open(&rig, ext()).await;
    // An event the server does not offer: NO, listing those it does (§3.1).
    let r = cmd(
        &mut c,
        "a",
        "NOTIFY SET (personal (MessageNew MessageExpunge AnnotationChange))",
    )
    .await;
    assert_eq!(
        r,
        "a NO [BADEVENT (MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange \
         MailboxMetadataChange ServerMetadataChange)] Unsupported event\r\n"
    );
    // §5: MessageNew and MessageExpunge go together, FlagChange needs both; only message
    // events for the selected mailbox; one selected specifier.
    for (tag, command) in [
        ("b", "NOTIFY SET (personal (MessageNew))"),
        ("c", "NOTIFY SET (personal (FlagChange))"),
        ("d", "NOTIFY SET (selected (MailboxName))"),
        ("e", "NOTIFY SET (selected NONE) (selected-delayed NONE)"),
    ] {
        let r = cmd(&mut c, tag, command).await;
        assert_eq!(
            r,
            format!("{tag} BAD Events may not be asked for like this\r\n")
        );
    }
    let r = cmd(&mut c, "f", "NOTIFY SET (nonsense (MessageNew))").await;
    assert!(r.starts_with("f BAD"), "{r}");
    // STATUS first, then the tagged OK (§3.1); a mailbox that does not exist is ignored.
    says(
        &mut c,
        "g",
        "NOTIFY SET STATUS (mailboxes (Drafts Nowhere) (MessageNew MessageExpunge))",
        &[
            "* STATUS Drafts (UIDVALIDITY 1714000003 UIDNEXT 1 MESSAGES 0)",
            "g OK NOTIFY completed",
        ],
    )
    .await;
    says(&mut c, "h", "NOTIFY NONE", &["h OK NOTIFY completed"]).await;
    let (mut c, _done) = open(&rig, imap_a()).await;
    let r = cmd(&mut c, "i", "NOTIFY NONE").await;
    assert!(r.starts_with("i BAD"), "{r}");
}

#[tokio::test(start_paused = true)]
async fn notify_tells_what_other_sessions_do() {
    let rig = rig();
    let (mut a, _da) = open(&rig, ext()).await;
    let (mut b, _db) = open(&rig, ext()).await;
    cmd(&mut a, "a", "SELECT INBOX").await;
    says(
        &mut a,
        "b",
        "NOTIFY SET (selected (MessageNew (UID FLAGS) MessageExpunge)) (personal (MessageNew \
         MessageExpunge MailboxName SubscriptionChange MailboxMetadataChange \
         ServerMetadataChange))",
        &["b OK NOTIFY completed"],
    )
    .await;
    // §5.2: another mailbox gets STATUS, the selected one EXISTS and the FETCH asked for.
    append(&mut b, "c", "Drafts").await;
    assert_eq!(
        pushed(&mut a, 1).await,
        ["* STATUS Drafts (UIDNEXT 2 MESSAGES 1)"]
    );
    append(&mut b, "d", "INBOX").await;
    let lines = pushed(&mut a, 2).await;
    assert_eq!(lines[0], "* 5 EXISTS");
    assert!(
        lines[1].starts_with("* 5 FETCH (UID ") && lines[1].contains("FLAGS ("),
        "{lines:?}"
    );
    // §5.4 and §5.5.
    cmd(&mut b, "e", "CREATE Lists").await;
    assert_eq!(
        pushed(&mut a, 1).await,
        ["* LIST (\\Subscribed) \"/\" Lists"]
    );
    cmd(&mut b, "f", "UNSUBSCRIBE Lists").await;
    assert_eq!(pushed(&mut a, 1).await, ["* LIST () \"/\" Lists"]);
    // §5.6: names only.
    cmd(&mut b, "g", "SETMETADATA Lists (/shared/comment \"x\")").await;
    assert_eq!(
        pushed(&mut a, 1).await,
        ["* METADATA Lists /shared/comment"]
    );
    cmd(&mut b, "h", "DELETE Lists").await;
    assert_eq!(
        pushed(&mut a, 1).await,
        ["* LIST (\\NonExistent) \"/\" Lists"]
    );
    // The client is not told what it did itself (§5).
    cmd(&mut a, "i", "CREATE Mine").await;
    says(&mut a, "j", "NOOP", &["j OK NOOP completed."]).await;
    // §4: the same during IDLE.
    a.send("k IDLE\r\n").await;
    assert!(a.line().await.starts_with('+'));
    append(&mut b, "l", "Drafts").await;
    assert_eq!(
        pushed(&mut a, 1).await,
        ["* STATUS Drafts (UIDNEXT 3 MESSAGES 2)"]
    );
    a.send("DONE\r\n").await;
    a.until_tag("k").await;
}

#[tokio::test(start_paused = true)]
async fn notify_delays_expunges_and_names_mailboxes_it_may_not_read() {
    let rig = rig();
    let (mut a, _da) = open(&rig, ext()).await;
    let (mut b, _db) = open(&rig, ext()).await;
    cmd(&mut a, "a", "SELECT INBOX").await;
    cmd(
        &mut a,
        "b",
        "NOTIFY SET (selected-delayed (MessageNew MessageExpunge))",
    )
    .await;
    cmd(&mut b, "c", "SELECT INBOX").await;
    cmd(&mut b, "d", "STORE 1 +FLAGS (\\Deleted)").await;
    cmd(&mut b, "e", "EXPUNGE").await;
    cmd(&mut b, "e2", "STORE 1 +FLAGS (\\Flagged)").await;
    // §6.1.2: while the client is silent only the flag change arrives, not the expunge.
    let first = pushed(&mut a, 1).await;
    assert!(!first[0].contains("EXPUNGE"), "{first:?}");
    let r = cmd(&mut a, "f", "NOOP").await;
    assert!(r.contains("* 1 EXPUNGE\r\n"), "{r}");
    // §3.1: no right to read is said with \NoAccess.
    cmd(&mut b, "g", "SETACL Drafts alice l").await;
    let r = cmd(
        &mut a,
        "h",
        "NOTIFY SET STATUS (mailboxes Drafts (MessageNew MessageExpunge))",
    )
    .await;
    assert!(r.contains("* LIST (\\NoAccess) \"/\" Drafts\r\n"), "{r}");
    assert!(!r.contains("* STATUS"), "{r}");
}

/// RFC 9051, appendix E: what rev2 folded in needs no capability of its own, LIST
/// (SUBSCRIBED) stands for LSUB, and a server offering rev2 alone speaks it from the start.
#[tokio::test(start_paused = true)]
async fn imap4rev2_brings_the_folded_extensions() {
    let rig = rig();
    let mut p = ext();
    let folded = [
        "UIDPLUS",
        "ESEARCH",
        "SEARCHRES",
        "MOVE",
        "BINARY",
        "UNSELECT",
        "SPECIAL-USE",
        "IMAP4rev1",
    ];
    p.capabilities
        .authenticated
        .retain(|c| !folded.contains(&c.as_str()));
    // The LIST of SELECT (item 10) is a SELECT line of the persona.
    p.select.untagged.push(rsh_proto_mailbox::SelectLine {
        when: rsh_proto_mailbox::SelectCondition::Imap4rev2,
        line: serde_yaml_ng::from_str("'LIST () \"/\" {mailbox}'").expect("template"),
    });
    let (mut c, _done) = open(&rig, p).await;
    let r = cmd(&mut c, "a", "LIST (SUBSCRIBED) \"\" *").await;
    assert!(
        r.contains("\\Subscribed") && tagged(&r).starts_with("a OK"),
        "{r}"
    );
    let r = cmd(&mut c, "b", "SELECT INBOX").await;
    assert!(r.contains("* LIST () \"/\" INBOX\r\n"), "{r}");
    // Nothing is recent (item 12): the fixture line that always sends the count says none.
    assert!(r.contains("* 0 RECENT\r\n"), "{r}");
    let r = cmd(&mut c, "c", "FETCH 1 (BINARY.PEEK[1])").await;
    assert!(tagged(&r).starts_with("c OK"), "{r}");
    let r = cmd(&mut c, "d", "SEARCH RETURN (SAVE) ALL").await;
    assert!(tagged(&r).starts_with("d OK"), "{r}");
    let r = cmd(&mut c, "e", "UID EXPUNGE $").await;
    assert!(tagged(&r).starts_with("e OK"), "{r}");
    let r = cmd(&mut c, "f", "UID MOVE 1 Drafts").await;
    assert!(
        tagged(&r).starts_with("f OK") && r.contains("COPYUID"),
        "{r}"
    );
    let r = cmd(&mut c, "g", "STATUS Drafts (SIZE DELETED)").await;
    assert!(r.contains("SIZE ") && r.contains("DELETED 0"), "{r}");
    let r = cmd(&mut c, "h", "UNSELECT").await;
    assert!(tagged(&r).starts_with("h OK"), "{r}");
}
