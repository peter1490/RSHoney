#![cfg(feature = "svc-mail")]
//! End-to-end tests of the SMTP, IMAP and POP3 services on a farm node: clear text,
//! STARTTLS/STLS and implicit TLS, credentials, stored messages, a mail store that persists
//! per principal across sessions and protocols, cancellation, `--check`, the system `curl`,
//! and arbitrary bytes on every surface.

use crate::common;
use crate::svc_mail_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::SystemEnv;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use serde_json::Value;
use svc_mail_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLIENT: &str = "client.example.net";

fn credentials<'a>(v: &'a [Value], service: &str, result: &str) -> Vec<&'a Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/credential/service") == service
                && str_at(e, "/rshoney/credential/result") == result
        })
        .collect()
}

fn tls_events_on(v: &[Value], port: u64) -> usize {
    of_dataset(v, "rshoney.tls")
        .into_iter()
        .filter(|e| e.pointer("/destination/port").and_then(Value::as_u64) == Some(port))
        .count()
}

/// IMAP `EXISTS` count in the untagged SELECT lines.
fn exists(untagged: &[String]) -> u64 {
    untagged
        .iter()
        .find_map(|l| {
            let rest = l.strip_prefix("* ")?.strip_suffix(" EXISTS")?;
            rest.parse().ok()
        })
        .unwrap_or_else(|| panic!("no EXISTS in {untagged:?}"))
}

/// POP3 `+OK count size` count.
fn stat_count(line: &str) -> u64 {
    line.split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("bad STAT {line:?}"))
}

// ---------------------------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_starttls_auth_and_message_stored_and_reported() {
    let mut farm = mail_farm().await;
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    let clear = c.smtp_hello(CLIENT).await;
    assert!(clear.iter().any(|k| k == "STARTTLS"), "{clear:?}");
    assert!(!clear.iter().any(|k| k.starts_with("AUTH")), "{clear:?}");
    let tls = c.smtp_starttls(CLIENT).await;
    assert!(tls.iter().any(|k| k.starts_with("AUTH ")), "{tls:?}");
    assert_eq!(c.smtp_auth_plain(ALICE.0, ALICE.1).await, 235);
    let message = "From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: quarterly numbers\r\nMessage-ID: <m1@example.test>\r\nX-Mailer: test-client 1.0\r\n\r\nSee attached.\r\n.dot-stuffed line\r\n";
    let (code, reply) = c
        .smtp_send("alice@example.test", &["bob@example.test"], message)
        .await;
    assert_eq!(code, 250, "{reply:?}");
    assert_eq!(c.smtp("QUIT").await.0, 221);

    let v = farm.wait_summaries(1).await;
    // The message: envelope, size, hash, stored object identical to what was sent.
    let msg = lines_in_state(&v, "smtp", "message");
    assert_eq!(msg.len(), 1, "{msg:?}");
    let m = msg[0];
    let sha = str_at(m, "/rshoney/line/message/sha256").to_string();
    assert_eq!(str_at(m, "/rshoney/capture/request_body_sha256"), sha);
    let stored = farm
        .object(&sha)
        .unwrap_or_else(|| panic!("message object {sha} not stored"));
    // The client dot-stuffed the line starting with a dot; the stored message is unstuffed.
    assert_eq!(stored.as_ref(), message.as_bytes());
    assert_eq!(
        m.pointer("/rshoney/line/message/size")
            .and_then(Value::as_u64),
        Some(stored.len() as u64)
    );
    assert_eq!(
        str_at(m, "/rshoney/line/message/envelope/mail_from"),
        "alice@example.test"
    );
    assert_eq!(
        m.pointer("/rshoney/line/message/envelope/rcpt_to"),
        Some(&serde_json::json!(["bob@example.test"]))
    );
    assert_eq!(
        str_at(m, "/rshoney/line/message/envelope/authenticated_as"),
        "alice"
    );
    assert_eq!(str_at(m, "/email/subject"), "quarterly numbers");
    assert_eq!(
        m.pointer("/email/from/address"),
        Some(&serde_json::json!(["alice@example.test"]))
    );
    // The file event for the same object.
    let files = of_dataset(&v, "rshoney.file");
    assert!(
        files.iter().any(|f| str_at(f, "/file/hash/sha256") == sha
            && str_at(f, "/rshoney/artifact/via") == "smtp"),
        "{files:?}"
    );
    // Credential, TLS, fingerprint material and summary.
    let ok = credentials(&v, "smtp", "accepted");
    assert_eq!(ok.len(), 1);
    assert_eq!(str_at(ok[0], "/user/name"), "alice");
    assert_eq!(
        ok[0]
            .pointer("/rshoney/credential/honey_account")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(tls_events_on(&v, 25), 1);
    let profile = lines_in_state(&v, "smtp", "client_profile");
    assert_eq!(profile.len(), 1);
    assert_eq!(
        str_at(profile[0], "/rshoney/line/client_profile/client_name"),
        CLIENT
    );
    assert_eq!(
        profile[0].pointer("/rshoney/line/client_profile/verbs"),
        Some(&serde_json::json!([
            "EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"
        ]))
    );
    let s = summaries(&v);
    assert_eq!(str_at(s[0], "/rshoney/connection/close_reason"), "quit");
    assert_eq!(
        s[0].pointer("/rshoney/connection/tls_upgraded")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(str_at(s[0], "/rshoney/connection/engine"), "smtp");
    assert_events_valid(&v);
    farm.stop().await;
}

/// Honey passwords given to SMTP AUTH, IMAP LOGIN and POP3 PASS, and typed in envelopes,
/// headers, mailbox names and commands, never reach a published event or a log line at
/// TRACE level.
#[tokio::test]
async fn honey_passwords_never_reach_an_event_or_a_log_line() {
    let logs = TraceLogs::start();
    let mut farm = mail_farm().await;
    // SMTP: a wrong password holding the honey one, the honey one, then the password in the
    // envelope and the message head.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    c.smtp_hello(CLIENT).await;
    c.smtp_starttls(CLIENT).await;
    let _ = c.smtp_auth_plain(ALICE.0, &format!("{}0", ALICE.1)).await;
    assert_eq!(c.smtp_auth_plain(ALICE.0, ALICE.1).await, 235);
    let message = format!(
        "From: alice@example.test\r\nSubject: creds {} {}\r\nX-Mailer: {}\r\n\r\npassword: {}\r\n",
        ALICE.1, BOB.1, BOB.1, ALICE.1
    );
    let _ = c
        .smtp_send(
            &format!("{}@example.test", BOB.1),
            &["bob@example.test"],
            &message,
        )
        .await;
    let _ = c.smtp(&format!("VRFY {}", ALICE.1)).await;
    let _ = c.smtp("QUIT").await;
    // IMAP.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    let r = c.imap_login(ALICE.0, ALICE.1).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let _ = c.imap("a1", &format!("CREATE {}", imap_quote(BOB.1))).await;
    let _ = c
        .imap("a2", &format!("SEARCH TEXT {}", imap_quote(ALICE.1)))
        .await;
    let _ = c.imap("a3", "LOGOUT").await;
    // POP3.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    let r = c.pop_login(BOB.0, BOB.1).await;
    assert!(r.starts_with("+OK"), "{r}");
    let _ = c.pop(&format!("XTND {}", ALICE.1)).await;
    let _ = c.pop("QUIT").await;
    let _ = farm.wait_summaries(3).await;
    farm.stop().await;
    assert!(
        published_contains(&farm, "[redacted]"),
        "nothing was redacted"
    );
    assert_secrets_absent(&farm, &logs, &[ALICE.1, BOB.1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_refuses_wrong_password_and_never_relays() {
    let mut farm = mail_farm().await;
    // Submission: STARTTLS, wrong password refused, then right password.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SUBMISSION)).await;
    c.smtp_hello(CLIENT).await;
    c.smtp_starttls(CLIENT).await;
    assert_eq!(c.smtp_auth_plain(ALICE.0, "wrong-password").await, 535);
    // Authenticated relay is accepted by the persona, and the message stays on the node.
    assert_eq!(c.smtp_auth_plain(ALICE.0, ALICE.1).await, 235);
    let (code, _) = c
        .smtp_send(
            "alice@example.test",
            &["victim@external.example"],
            "Subject: relay\r\n\r\nrelay attempt\r\n",
        )
        .await;
    assert_eq!(code, 250);
    assert_eq!(c.smtp("QUIT").await.0, 221);

    // Port 25 without authentication: relaying is denied.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    c.smtp_hello("spammer.example").await;
    assert_eq!(c.smtp("MAIL FROM:<spam@spammer.example>").await.0, 250);
    let (code, text) = c.smtp("RCPT TO:<victim@external.example>").await;
    assert_eq!(code, 454, "{text:?}");
    assert_eq!(c.smtp("QUIT").await.0, 221);

    let v = farm.wait_summaries(2).await;
    let bad = credentials(&v, "smtp", "rejected");
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert_eq!(str_at(bad[0], "/event/outcome"), "failure");
    assert_eq!(credentials(&v, "smtp", "accepted").len(), 1);
    // The relayed message was stored and reported, delivered to no local mailbox, and the
    // node made no outbound connection.
    let msg = lines_in_state(&v, "smtp", "message");
    assert_eq!(msg.len(), 1);
    assert_eq!(
        msg[0].pointer("/rshoney/line/message/delivered_to"),
        Some(&serde_json::json!([]))
    );
    let sha = str_at(msg[0], "/rshoney/line/message/sha256");
    assert!(farm.object(sha).is_some());
    assert!(of_dataset(&v, "rshoney.outbound").is_empty());
    let rcpt = lines_with_verb(&v, "smtp", "RCPT");
    assert!(
        rcpt.iter()
            .any(|e| str_at(e, "/rshoney/line/rcpt_to/decision") != "accept"
                && e.pointer("/rshoney/line/reply_code")
                    .and_then(Value::as_u64)
                    == Some(454)),
        "{rcpt:?}"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtps_implicit_tls_serves_auth_and_reports_tls() {
    let mut farm = mail_farm().await;
    let mut c = Conn::tls(farm.addr(DECOY_IP, SMTPS)).await;
    let kw = c.smtp_hello(CLIENT).await;
    assert!(kw.iter().any(|k| k.starts_with("AUTH ")), "{kw:?}");
    assert!(!kw.iter().any(|k| k == "STARTTLS"), "{kw:?}");
    assert_eq!(c.smtp_auth_plain(BOB.0, BOB.1).await, 235);
    assert_eq!(c.smtp("QUIT").await.0, 221);
    let v = farm.wait_summaries(1).await;
    assert_eq!(tls_events_on(&v, 465), 1);
    let s = summaries(&v);
    assert_eq!(
        s[0].pointer("/rshoney/connection/tls_upgraded")
            .and_then(Value::as_bool),
        Some(true)
    );
    let ok = credentials(&v, "smtp", "accepted");
    assert_eq!(str_at(ok[0], "/user/name"), "bob");
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// IMAP
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imap_changes_persist_per_principal_and_stay_isolated() {
    let mut farm = mail_farm().await;
    // Session 1, clear text: alice creates a folder and appends a message to it.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    let r = c.imap_login(ALICE.0, ALICE.1).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let (_, r) = c.imap("a1", "CREATE Projects").await;
    assert!(r.starts_with("a1 OK"), "{r}");
    let appended = b"From: alice@example.test\r\nSubject: plan\r\n\r\nthe plan\r\n";
    let r = c.imap_append("a2", "Projects", appended).await;
    assert!(r.starts_with("a2 OK"), "{r}");
    let (_, r) = c.imap("a3", "LOGOUT").await;
    assert!(r.starts_with("a3 OK"), "{r}");

    // Session 2, implicit TLS: alice sees both changes.
    let mut c = Conn::tls(farm.addr(DECOY_IP, IMAPS)).await;
    c.imap_greeting().await;
    let r = c.imap_login(ALICE.0, ALICE.1).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let (list, _) = c.imap("b1", "LIST \"\" \"*\"").await;
    assert!(list.iter().any(|l| l.ends_with(" Projects")), "{list:?}");
    let (st, r) = c.imap("b2", "STATUS Projects (MESSAGES)").await;
    assert!(r.starts_with("b2 OK"), "{r}");
    assert!(st.iter().any(|l| l.contains("MESSAGES 1")), "{st:?}");
    let _ = c.imap("b3", "LOGOUT").await;

    // Session 3, STARTTLS: bob does not see alice's folder; a wrong password is refused.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    let (_, r) = c.imap("c0", "STARTTLS").await;
    assert!(r.starts_with("c0 OK"), "{r}");
    c.starttls().await;
    let r = c.imap_login(BOB.0, "not-bobs-password").await;
    assert!(r.starts_with("l1 NO"), "{r}");
    let r = c.imap_login(BOB.0, BOB.1).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let (list, _) = c.imap("c1", "LIST \"\" \"*\"").await;
    assert!(list.iter().any(|l| l.ends_with(" INBOX")), "{list:?}");
    assert!(!list.iter().any(|l| l.contains("Projects")), "{list:?}");
    let _ = c.imap("c2", "LOGOUT").await;

    let v = farm.wait_summaries(3).await;
    assert_eq!(credentials(&v, "imap", "accepted").len(), 3);
    let bad = credentials(&v, "imap", "rejected");
    assert_eq!(bad.len(), 1);
    assert_eq!(str_at(bad[0], "/user/name"), "bob");
    assert_eq!(tls_events_on(&v, 993), 1);
    assert_eq!(tls_events_on(&v, 143), 1);
    // The appended message is stored and reported.
    let files: Vec<_> = of_dataset(&v, "rshoney.file")
        .into_iter()
        .filter(|f| str_at(f, "/rshoney/artifact/via") == "imap")
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let sha = str_at(files[0], "/file/hash/sha256");
    assert_eq!(
        farm.object(sha).as_deref(),
        Some(appended.as_slice()),
        "appended object"
    );
    assert!(!lines_with_verb(&v, "imap", "CREATE").is_empty());
    let summaries_ = summaries(&v);
    let upgraded = summaries_
        .iter()
        .filter(|s| {
            s.pointer("/rshoney/connection/tls_upgraded")
                .and_then(Value::as_bool)
                == Some(true)
        })
        .count();
    assert_eq!(upgraded, 2, "{summaries_:?}");
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// POP3
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pop3_deletions_persist_per_principal_and_reach_imap() {
    let mut farm = mail_farm().await;
    // Bob's maildrop before anything.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    assert!(c.pop_login(BOB.0, BOB.1).await.starts_with("+OK"));
    let bob_before = stat_count(&c.pop("STAT").await);
    let _ = c.pop("QUIT").await;

    // Session 1, clear text: alice deletes her first message.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    let greeting = c.must_line().await;
    assert!(greeting.starts_with("+OK"), "{greeting}");
    let r = c.pop_login(ALICE.0, ALICE.1).await;
    assert!(r.starts_with("+OK"), "{r}");
    let before = stat_count(&c.pop("STAT").await);
    assert!(before >= 2, "{before}");
    let (st, body) = c.pop_multi("RETR 1").await;
    assert!(st.starts_with("+OK"), "{st}");
    assert!(
        body.iter().any(|l| l == "Subject: VPN maintenance window"),
        "{body:?}"
    );
    assert!(c.pop("DELE 1").await.starts_with("+OK"));
    assert!(c.pop("QUIT").await.starts_with("+OK"));

    // Session 2, implicit TLS: the deletion persisted.
    let mut c = Conn::tls(farm.addr(DECOY_IP, POP3S)).await;
    c.must_line().await;
    assert!(c.pop_login(ALICE.0, ALICE.1).await.starts_with("+OK"));
    assert_eq!(stat_count(&c.pop("STAT").await), before - 1);
    let _ = c.pop("QUIT").await;

    // Session 3, STLS: bob is untouched; a wrong password is refused.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    let r = c.pop("STLS").await;
    assert!(r.starts_with("+OK"), "{r}");
    c.starttls().await;
    let r = c.pop_login(BOB.0, "wrong").await;
    assert!(r.starts_with("-ERR"), "{r}");
    assert!(c.pop_login(BOB.0, BOB.1).await.starts_with("+OK"));
    assert_eq!(stat_count(&c.pop("STAT").await), bob_before);
    let _ = c.pop("QUIT").await;

    // The same store backs IMAP: alice's INBOX lost the message there too.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    assert!(c.imap_login(ALICE.0, ALICE.1).await.starts_with("l1 OK"));
    let (sel, _) = c.imap("s1", "EXAMINE INBOX").await;
    assert_eq!(exists(&sel), before - 1);
    let _ = c.imap("s2", "LOGOUT").await;

    let v = farm.wait_summaries(5).await;
    assert_eq!(credentials(&v, "pop3", "accepted").len(), 4);
    assert_eq!(credentials(&v, "pop3", "rejected").len(), 1);
    assert_eq!(tls_events_on(&v, 995), 1);
    assert_eq!(tls_events_on(&v, 110), 1);
    assert!(!lines_with_verb(&v, "pop3", "DELE").is_empty());
    assert!(!lines_with_verb(&v, "pop3", "RETR").is_empty());
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_delivery_reaches_the_recipients_mailbox() {
    let mut farm = mail_farm().await;
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    assert!(c.pop_login(BOB.0, BOB.1).await.starts_with("+OK"));
    let before = stat_count(&c.pop("STAT").await);
    let _ = c.pop("QUIT").await;

    // Unauthenticated, to a local recipient: accepted and delivered.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    c.smtp_hello("sender.example.net").await;
    let (code, _) = c
        .smtp_send(
            "ceo@partner.example",
            &["bob@example.test"],
            "From: ceo@partner.example\r\nSubject: delivery-check\r\n\r\nplease wire\r\n",
        )
        .await;
    assert_eq!(code, 250);
    let _ = c.smtp("QUIT").await;

    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    assert!(c.pop_login(BOB.0, BOB.1).await.starts_with("+OK"));
    let after = stat_count(&c.pop("STAT").await);
    assert_eq!(after, before + 1);
    let (st, body) = c.pop_multi(&format!("RETR {after}")).await;
    assert!(st.starts_with("+OK"), "{st}");
    assert_eq!(
        body.first().map(String::as_str),
        Some("Return-Path: <ceo@partner.example>")
    );
    assert!(
        body.iter().any(|l| l == "Subject: delivery-check"),
        "{body:?}"
    );
    let _ = c.pop("QUIT").await;

    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    assert!(c.imap_login(BOB.0, BOB.1).await.starts_with("l1 OK"));
    let _ = c.imap("s1", "SELECT INBOX").await;
    let (found, r) = c.imap("s2", "SEARCH SUBJECT delivery-check").await;
    assert!(r.starts_with("s2 OK"), "{r}");
    assert!(
        found
            .iter()
            .any(|l| l.starts_with("* SEARCH ") && l.len() > "* SEARCH ".len()),
        "{found:?}"
    );
    let _ = c.imap("s3", "LOGOUT").await;
    // Alice did not receive it.
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    assert!(c.imap_login(ALICE.0, ALICE.1).await.starts_with("l1 OK"));
    let _ = c.imap("s1", "SELECT INBOX").await;
    let (found, _) = c.imap("s2", "SEARCH SUBJECT delivery-check").await;
    assert!(found.iter().any(|l| l == "* SEARCH"), "{found:?}");
    let _ = c.imap("s3", "LOGOUT").await;

    let v = farm.wait_summaries(5).await;
    let msg = lines_in_state(&v, "smtp", "message");
    assert_eq!(
        msg[0].pointer("/rshoney/line/message/delivered_to"),
        Some(&serde_json::json!(["bob"]))
    );
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_every_mail_session() {
    let mut farm = mail_farm().await;
    let mut smtp = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    smtp.smtp_hello(CLIENT).await;
    let mut imap = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    imap.imap_greeting().await;
    assert!(imap.imap_login(ALICE.0, ALICE.1).await.starts_with("l1 OK"));
    let mut pop = Conn::tls(farm.addr(DECOY_IP, POP3S)).await;
    pop.must_line().await;
    // The engines have answered; the sessions are idle in their command loops.
    let decoy = farm.fleet.decoy.to_string();
    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    for (name, c) in [("smtp", &mut smtp), ("imap", &mut imap), ("pop3", &mut pop)] {
        assert!(
            c.closed_within(Duration::from_secs(10)).await,
            "{name} session survived the cancellation"
        );
    }
    let v = farm.wait_summaries(3).await;
    for s in summaries(&v) {
        assert_eq!(
            str_at(s, "/rshoney/connection/close_reason"),
            "cancelled",
            "{s}"
        );
    }
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// --check and build errors
// ---------------------------------------------------------------------------------------------

async fn check_with(edit: impl FnOnce(&mut NodeConfig)) -> rsh_farm::check::CheckReport {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let mut config = base_config(dir.path(), &fleet);
    configure_mail(&mut config);
    edit(&mut config);
    let decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, mail_surfaces());
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![decoy]),
    );
    rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_builds_every_mail_surface_and_reports_warnings() {
    let report = check_with(|_| {}).await;
    assert!(report.ok, "{report:#?}");
    let d = &report.decoys[0];
    assert_eq!(d.status, "ok", "{d:?}");
    assert_eq!(d.endpoints.len(), 7, "{d:?}");
    assert!(d.unsupported.is_empty(), "{d:?}");
    // The test TLS persona offers ALPN for HTTP: flagged on mail surfaces.
    assert!(d.warnings.iter().any(|w| w.contains("ALPN")), "{d:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_documents_fail_the_build_with_a_clear_message() {
    let report = check_with(|c| {
        c.catalog.descriptors.remove("pop3");
    })
    .await;
    assert!(!report.ok);
    let detail = report.decoys[0].detail.clone().unwrap_or_default();
    assert!(
        detail.contains("pop3") && detail.contains("illustrative-gateway"),
        "{detail}"
    );

    let report = check_with(|c| {
        c.catalog.ntlm_personas.clear();
    })
    .await;
    let detail = report.decoys[0].detail.clone().unwrap_or_default();
    assert!(
        !report.ok && detail.contains("illustrative-standalone-server"),
        "{detail}"
    );

    let report = check_with(|c| {
        if let Some(m) = c.catalog.descriptors.get_mut("smtp-persona") {
            m.clear();
        }
    })
    .await;
    let detail = report.decoys[0].detail.clone().unwrap_or_default();
    assert!(
        !report.ok && detail.contains("smtp-persona/illustrative-postfix-like"),
        "{detail}"
    );
}

/// The mail services never open connections, files or processes on the host (their shipped
/// code names no socket, file or process API).
#[test]
fn mail_sources_open_nothing_on_the_host() {
    let forbidden = [
        "TcpStream",
        "TcpSocket",
        "UdpSocket",
        "tokio::net",
        "std::net::Tcp",
        "reqwest",
        "std::process",
        "tokio::process",
        "Command::new",
        "std::fs",
        "tokio::fs",
        "File::open",
        "File::create",
    ];
    let mut scanned = 0;
    // The family's own modules, then the shared helpers it is built from.
    let files = service_sources(
        &["smtp", "imap", "pop3"],
        &[
            "mail.rs",
            "descriptor.rs",
            "pump.rs",
            "tls.rs",
            "credentials.rs",
            "text.rs",
            "auth.rs",
        ],
    );
    for path in files {
        scanned += 1;
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        // Shipped code only: unit tests (after `#[cfg(test)]`) may read fixtures.
        for (n, line) in text
            .lines()
            .take_while(|l| !l.contains("#[cfg(test)]"))
            .enumerate()
        {
            let code = line.split("//").next().unwrap_or("");
            for f in forbidden {
                assert!(
                    !code.contains(f),
                    "{}:{}: {f}",
                    rel(&path),
                    n.saturating_add(1)
                );
            }
        }
    }
    assert!(scanned >= 6, "{scanned}");
}

fn rel(p: &Path) -> String {
    p.strip_prefix(crate_dir())
        .unwrap_or(p)
        .display()
        .to_string()
}

// ---------------------------------------------------------------------------------------------
// curl
// ---------------------------------------------------------------------------------------------

struct CurlCase {
    scheme: &'static str,
    port: u16,
    path: &'static str,
    tls: bool,
    extra: &'static [&'static str],
    user: Option<(&'static str, &'static str)>,
    upload: Option<&'static str>,
    expect_code: i32,
    expect_out: Option<&'static str>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn curl_drives_every_mail_scheme() {
    let Some(protocols) = curl_protocols() else {
        eprintln!("skipped: no curl on PATH");
        return;
    };
    let mut farm = mail_farm().await;
    let mail = "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: from curl\r\n\r\nhello from curl\r\n";
    let cases = [
        CurlCase {
            scheme: "smtp",
            port: SMTP,
            path: "/client.example.net",
            tls: false,
            extra: &[
                "--mail-from",
                "alice@example.test",
                "--mail-rcpt",
                "bob@example.test",
            ],
            user: None,
            upload: Some(mail),
            expect_code: 0,
            expect_out: None,
        },
        CurlCase {
            scheme: "smtp",
            port: SUBMISSION,
            path: "/client.example.net",
            tls: true,
            extra: &[
                "--ssl-reqd",
                "--mail-from",
                "alice@example.test",
                "--mail-rcpt",
                "bob@example.test",
            ],
            user: Some(ALICE),
            upload: Some(mail),
            expect_code: 0,
            expect_out: None,
        },
        CurlCase {
            scheme: "smtps",
            port: SMTPS,
            path: "/client.example.net",
            tls: true,
            extra: &[
                "--mail-from",
                "bob@example.test",
                "--mail-rcpt",
                "alice@example.test",
            ],
            user: Some(BOB),
            upload: Some(mail),
            expect_code: 0,
            expect_out: None,
        },
        CurlCase {
            scheme: "imap",
            port: IMAP,
            path: "/",
            tls: false,
            extra: &[],
            user: Some(ALICE),
            upload: None,
            expect_code: 0,
            expect_out: Some("INBOX"),
        },
        CurlCase {
            scheme: "imap",
            port: IMAP,
            path: "/",
            tls: false,
            extra: &[],
            user: Some(("alice", "wrong-password")),
            upload: None,
            expect_code: 67,
            expect_out: None,
        },
        CurlCase {
            scheme: "imap",
            port: IMAP,
            path: "/INBOX;UID=1",
            tls: true,
            extra: &["--ssl-reqd"],
            user: Some(ALICE),
            upload: None,
            expect_code: 0,
            expect_out: Some("VPN maintenance window"),
        },
        CurlCase {
            scheme: "imaps",
            port: IMAPS,
            path: "/",
            tls: true,
            extra: &[],
            user: Some(BOB),
            upload: None,
            expect_code: 0,
            expect_out: Some("INBOX"),
        },
        CurlCase {
            scheme: "pop3",
            port: POP3,
            path: "/",
            tls: false,
            extra: &[],
            user: Some(BOB),
            upload: None,
            expect_code: 0,
            expect_out: Some("1 "),
        },
        CurlCase {
            scheme: "pop3",
            port: POP3,
            path: "/1",
            tls: true,
            extra: &["--ssl-reqd"],
            user: Some(ALICE),
            upload: None,
            expect_code: 0,
            expect_out: Some("Subject:"),
        },
        CurlCase {
            scheme: "pop3s",
            port: POP3S,
            path: "/",
            tls: true,
            extra: &[],
            user: Some(ALICE),
            upload: None,
            expect_code: 0,
            expect_out: Some("1 "),
        },
    ];
    let mut ran = 0;
    let mut tls_ran = 0;
    for case in &cases {
        if !protocols.iter().any(|p| p == case.scheme) {
            eprintln!("skipped: curl lacks {}", case.scheme);
            continue;
        }
        let addr = farm.addr(DECOY_IP, case.port);
        let mut args: Vec<String> = vec![
            "-sS".into(),
            "-k".into(),
            "--connect-timeout".into(),
            "10".into(),
            "-m".into(),
            "40".into(),
            "--url".into(),
            format!("{}://{}{}", case.scheme, addr, case.path),
        ];
        args.extend(case.extra.iter().map(|s| s.to_string()));
        if let Some((u, p)) = case.user {
            args.push("--user".into());
            args.push(format!("{u}:{p}"));
        }
        if case.upload.is_some() {
            args.push("-T".into());
            args.push("-".into());
        }
        let run = curl(&args, case.upload.map(str::as_bytes)).await;
        let label = format!("{} {}{}", case.scheme, case.port, case.path);
        if case.tls && curl_tls_unsupported(run.code) {
            eprintln!(
                "skipped: curl's TLS library cannot talk to the decoy for {label} ({:?}: {})",
                run.code, run.stderr
            );
            continue;
        }
        assert_eq!(
            run.code,
            Some(case.expect_code),
            "{label}: {}\n{}",
            run.stderr,
            String::from_utf8_lossy(&run.stdout)
        );
        if let Some(want) = case.expect_out {
            let out = String::from_utf8_lossy(&run.stdout);
            assert!(out.contains(want), "{label}: {out}");
        }
        ran += 1;
        if case.tls {
            tls_ran += 1;
        }
    }
    eprintln!("curl ran {ran} cases, {tls_ran} over TLS");
    if ran == 0 {
        farm.stop().await;
        return;
    }
    let v = farm.wait_summaries(ran).await;
    // curl authenticates with the strongest mechanism offered (CRAM-MD5 here): the
    // challenge-response is verified and accepted for honey accounts.
    let accepted: Vec<_> = of_dataset(&v, "rshoney.credential")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/credential/result") == "accepted")
        .collect();
    assert!(!accepted.is_empty(), "no accepted credential");
    let mechanisms: std::collections::BTreeSet<String> = accepted
        .iter()
        .map(|e| {
            format!(
                "{}/{}",
                str_at(e, "/rshoney/credential/service"),
                str_at(e, "/rshoney/credential/mechanism")
            )
        })
        .collect();
    eprintln!("accepted mechanisms: {mechanisms:?}");
    assert!(
        !of_dataset(&v, "rshoney.credential")
            .into_iter()
            .filter(|e| str_at(e, "/rshoney/credential/result") == "rejected")
            .collect::<Vec<_>>()
            .is_empty(),
        "the wrong password was not reported"
    );
    if protocols.iter().any(|p| p == "smtp") {
        assert!(!lines_in_state(&v, "smtp", "message").is_empty());
    }
    if tls_ran > 0 {
        assert!(!of_dataset(&v, "rshoney.tls").is_empty());
    }
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------------------------

/// Over-long lines and command floods: each session answers or closes, its events stay few
/// and every recorded text is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn floods_stay_bounded() {
    let mut farm = mail_farm().await;
    let quit = [(SMTP, "QUIT"), (IMAP, "z LOGOUT"), (POP3, "QUIT")];
    for (port, bye) in quit {
        let mut c = Conn::tcp(farm.addr(DECOY_IP, port)).await;
        c.must_line().await;
        // 1 MiB without a line ending, then many short invalid commands.
        let junk = vec![b'A'; 64 * 1024];
        let mut io_ok = true;
        for _ in 0..16 {
            if tokio::time::timeout(Duration::from_secs(10), c.send_raw(&junk))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                io_ok = false;
                break;
            }
        }
        if io_ok {
            let mut lines = Vec::new();
            for i in 0..200 {
                lines.extend_from_slice(format!("x{i} BOGUS{i}\r\n").as_bytes());
            }
            lines.extend_from_slice(format!("\r\n{bye}\r\n").as_bytes());
            let _ = c.send_raw(&lines).await;
        }
        assert!(
            c.closed_within(Duration::from_secs(40)).await,
            "port {port}: session did not end"
        );
    }
    let v = farm.wait_summaries(3).await;
    for s in summaries(&v) {
        let id = session_of(s);
        let n = v.iter().filter(|e| session_of(e) == id).count();
        assert!(n <= 80, "{n} events for one flooded session");
    }
    for e in of_dataset(&v, "rshoney.line") {
        let raw = str_at(e, "/rshoney/line/raw");
        assert!(raw.len() <= 4096, "raw of {} bytes", raw.len());
    }
    assert!(
        !of_dataset(&v, "rshoney.anomaly").is_empty(),
        "no anomaly reported for the floods"
    );
    assert_events_valid(&v);
    farm.stop().await;
}

fn hostile_input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048),
        (
            prop::sample::select(vec![
                "EHLO x\r\nAUTH PLAIN ",
                "EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\n",
                "HELO x\r\nBDAT 10 LAST\r\n",
                "EHLO x\r\nSTARTTLS\r\n",
                "a1 LOGIN alice \"Spring2026!\"\r\na2 SELECT INBOX\r\na3 FETCH 1:* (",
                "a1 LOGIN alice \"Spring2026!\"\r\na2 APPEND INBOX {40}\r\n",
                "a1 AUTHENTICATE NTLM\r\n",
                "a1 STARTTLS\r\n",
                "USER alice\r\nPASS Spring2026!\r\nRETR 1\r\nTOP 1 ",
                "AUTH CRAM-MD5\r\n",
                "STLS\r\n",
            ]),
            prop::collection::vec(any::<u8>(), 0..512),
        )
            .prop_map(|(head, tail)| {
                let mut v = head.as_bytes().to_vec();
                v.extend(tail);
                v
            }),
        prop::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut v = vec![
                0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
            ];
            v.extend(tail);
            v
        }),
    ]
}

#[test]
fn arbitrary_bytes_on_every_mail_surface_never_panic() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            configure_mail(c);
            c.limits.max_session_ms = 5_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, mail_surfaces())]
        })),
        ..FarmOpts::default()
    }));
    let ports = [SMTP, SUBMISSION, SMTPS, IMAP, IMAPS, POP3, POP3S];
    let clear = [SMTP, SUBMISSION, IMAP, POP3];
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 70,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(hostile_input(), 0..ports.len()), |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a10_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let port = ports[which];
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, port));
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let mut buf = [0u8; 4096];
            if clear.contains(&port) {
                // Wait for the greeting (the SMTP persona rejects early talkers).
                let _ = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await;
            }
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut total = 0usize;
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break total,
                        Ok(k) => total = total.saturating_add(k),
                    }
                }
            })
            .await;
            prop_assert!(
                ended.is_ok(),
                "session on {port} did not end for {:?}",
                bytes
            );
            if let Ok(total) = ended {
                prop_assert!(total < 1 << 20, "{total} bytes of replies on {port}");
            }
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v).iter().any(|e| {
                    e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str())
                        && e.pointer("/source/port").and_then(Value::as_u64)
                            == Some(u64::from(peer.port()))
                }) {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} on {port} after {:?}", bytes);
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let events = farm.event_values();
    assert_events_valid(&events);
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = farm;
    let report = rt.block_on(farm.stop());
    assert!(report.drained, "{report:?}");
}

/// A password line the server finds fault with (here: no CR) is an anomaly: the SMTP engine
/// withholds its bytes, the IMAP and POP3 quotes show neither the password nor what encodes
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anomaly_excerpt_shows_no_password_an_attacker_sent() {
    let mut farm = mail_farm().await;
    let plain = b64(b"\0eve\0Atk-Smtp-1");
    let step = b64(b"Atk-Smtp-2");
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    c.smtp_hello(CLIENT).await;
    c.smtp_starttls(CLIENT).await;
    c.send(format!("AUTH PLAIN {plain}\n").as_bytes()).await;
    let _ = c.smtp_reply().await;
    let _ = c.smtp("AUTH LOGIN").await;
    let _ = c.smtp(&b64(b"eve")).await;
    c.send(format!("{step}\n").as_bytes()).await;
    let _ = c.smtp_reply().await;
    let _ = c.smtp("QUIT").await;
    let mut c = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    c.imap_greeting().await;
    c.send(b"a1 LOGIN eve Atk-Imap-3\n").await;
    let _ = c.imap_until("a1").await;
    let _ = c.imap("a2", "LOGOUT").await;
    let mut c = Conn::tcp(farm.addr(DECOY_IP, POP3)).await;
    c.must_line().await;
    let _ = c.pop("USER eve").await;
    c.send(b"PASS Atk-Pop-4\n").await;
    c.must_line().await;
    let _ = c.pop("QUIT").await;
    let _ = farm.wait_summaries(3).await;
    farm.stop().await;

    let (credentials, outside): (Vec<String>, Vec<String>) = farm
        .publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .partition(|p| p.contains("\"rshoney.credential\""));
    for password in ["Atk-Smtp-1", "Atk-Imap-3", "Atk-Pop-4"] {
        assert!(
            credentials.iter().any(|p| p.contains(password)),
            "no credential for {password}: {credentials:?}"
        );
    }
    let quoted = outside.iter().filter(|p| p.contains("\"excerpt\"")).count();
    assert!(quoted >= 2, "anomalies with an excerpt: {outside:?}");
    assert!(
        outside.iter().any(|p| p.contains("bytes withheld")),
        "no withheld SMTP line: {outside:?}"
    );
    for secret in [
        "Atk-Smtp-1",
        "Atk-Imap-3",
        "Atk-Pop-4",
        plain.as_str(),
        step.as_str(),
    ] {
        for p in &outside {
            assert!(!p.contains(secret), "{secret}: {p}");
        }
    }
}

/// Commands a client sends behind a slow one and leaves are on record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_commands_sent_behind_a_slow_one_are_recorded_when_the_client_leaves() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let source =
        crate_dir().join("../rsh-proto-smtp/tests/fixtures/illustrative-postfix-like.yaml");
    let mut persona: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&std::fs::read_to_string(source).unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
    let slow: serde_yaml_ng::Value =
        serde_yaml_ng::from_str("{ code: 250, text: \"Ok\", delay_ms: 1500 }")
            .unwrap_or_else(|e| panic!("{e}"));
    persona
        .get_mut("custom_commands")
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
        .unwrap_or_else(|| panic!("custom_commands"))
        .insert("SLOW".into(), slow);
    let path = dir.path().join("illustrative-slow.yaml");
    std::fs::write(
        &path,
        serde_yaml_ng::to_string(&persona).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_mail(c);
            c.catalog
                .descriptors
                .entry("smtp-persona".into())
                .or_default()
                .insert("illustrative-postfix-like".into(), path);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, mail_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await;
    let mut c = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    c.smtp_hello(CLIENT).await;
    c.send(b"SLOW\r\nMAIL FROM:<behind@example.test>\r\nRCPT TO:<bob@example.test>\r\n")
        .await;
    // The client is gone while the first command is still waiting.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(c);
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    farm.stop().await;
    for verb in ["SLOW", "MAIL", "RCPT"] {
        assert_eq!(lines_with_verb(&events, "smtp", verb).len(), 1, "{verb}");
    }
}

/// A mail that carries a password of the persona, sent (SMTP) or appended (IMAP), is marked:
/// the stored message's label in the manifest and the file event say who may read it. A mail
/// without one is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mail_that_carries_a_persona_password_is_marked() {
    let mut farm = mail_farm().await;
    let secret = format!(
        "From: alice@example.test\r\nSubject: access\r\n\r\nuse {} to get in\r\n",
        BOB.1
    );
    let plain = "From: alice@example.test\r\nSubject: lunch\r\n\r\nat noon\r\n".to_owned();
    let appended = format!("From: a@example.test\r\n\r\npassword: {}\r\n", ALICE.1);

    let mut smtp = Conn::tcp(farm.addr(DECOY_IP, SMTP)).await;
    smtp.smtp_hello(CLIENT).await;
    for message in [&secret, &plain] {
        let (code, reply) = smtp
            .smtp_send("alice@example.test", &["bob@example.test"], message)
            .await;
        assert_eq!(code, 250, "{reply:?}");
    }
    assert_eq!(smtp.smtp("QUIT").await.0, 221);
    let mut imap = Conn::tcp(farm.addr(DECOY_IP, IMAP)).await;
    imap.imap_greeting().await;
    let r = imap.imap_login(ALICE.0, ALICE.1).await;
    assert!(r.starts_with("l1 OK"), "{r}");
    let r = imap.imap_append("a1", "INBOX", appended.as_bytes()).await;
    assert!(r.starts_with("a1 OK"), "{r}");
    let (_, r) = imap.imap("a2", "LOGOUT").await;
    assert!(r.starts_with("a2 OK"), "{r}");

    let v = farm.wait_summaries(2).await;
    assert_events_valid(&v);
    let labels = artifact_labels(&farm, &v);
    let files = of_dataset(&v, "rshoney.file");
    assert_eq!(files.len(), 3, "{files:?}");
    let mut marked_files = 0;
    for file in files {
        let digest = str_at(file, "/file/hash/sha256");
        let stored = farm.object(digest).expect("the stored message");
        let text = String::from_utf8_lossy(&stored);
        let holds = text.contains(BOB.1) || text.contains(ALICE.1);
        marked_files += usize::from(holds);
        assert_eq!(
            file.pointer("/rshoney/artifact/access").is_some(),
            holds,
            "{file}"
        );
        let of: Vec<&str> = labels
            .iter()
            .filter(|(sha, _)| sha == digest)
            .map(|(_, l)| l.as_str())
            .collect();
        assert!(!of.is_empty(), "{labels:?}");
        assert!(
            of.iter()
                .all(|l| l.ends_with(";access=credential") == holds),
            "{of:?}"
        );
    }
    assert_eq!(marked_files, 2);
    farm.stop().await;
}
