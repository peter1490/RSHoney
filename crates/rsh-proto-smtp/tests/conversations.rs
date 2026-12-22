//! Scripted conversations asserting replies byte for byte against the two illustrative
//! personas, plus DATA/BDAT, limits, errors, timeouts and pipelining behaviour.

mod common;

use std::time::Duration;

use common::*;
use rsh_proto_smtp::{
    AnomalyKind, EndReason, OversizeAction, Reply, SmtpEventKind, Template, Transfer,
    ViolationAction,
};
use sha2::{Digest, Sha256};

#[tokio::test]
async fn exchange_like_conversation_is_byte_exact() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO client.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("HELP\r\n").await;
    c.expect(
        "214-This server supports the following commands:\r\n\
         214 HELO EHLO STARTTLS RCPT DATA RSET MAIL QUIT HELP AUTH BDAT\r\n",
    )
    .await;
    c.send("VRFY jdoe\r\n").await;
    c.expect("252 2.1.5 Cannot VRFY user\r\n").await;
    c.send("XYZZY plugh\r\n").await;
    c.expect("500 5.3.3 Unrecognized command 'XYZZY'\r\n").await;
    c.send("RCPT TO:<jdoe@corp.example>\r\n").await;
    c.expect("503 5.5.2 Need mail command\r\n").await;
    c.send("MAIL FROM:<sender@ext.test>\r\n").await;
    c.expect("250 2.1.0 Sender OK\r\n").await;
    c.send("MAIL FROM:<sender@ext.test>\r\n").await;
    c.expect("503 5.5.2 Sender already specified\r\n").await;
    c.send("RCPT TO:<nobody@corp.example>\r\n").await;
    c.expect(
        "550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient not found by SMTP address lookup\r\n",
    )
    .await;
    c.send("RCPT TO:<JDoe@Corp.Example>\r\n").await;
    c.expect("250 2.1.5 Recipient OK\r\n").await;
    c.send("RCPT TO:<x@elsewhere.test>\r\n").await;
    c.expect("550 5.7.54 SMTP; Unable to relay recipient in non-accepted domain\r\n")
        .await;
    c.send("RCPT TO:jdoe@corp.example\r\n").await;
    c.expect("501 5.1.3 Invalid address\r\n").await;
    c.send("DATA extra\r\n").await;
    c.expect("501 5.5.4 Invalid arguments\r\n").await;
    c.send("RSET\r\n").await;
    c.expect("250 2.0.0 Resetting\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    c.expect_closed().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::Quit);
    assert_eq!(summary.client_name.as_deref(), Some("client.test"));
    assert!(summary.esmtp);
    // Only replies flagged `error: true` count in this persona: XYZZY and the bad RCPT.
    assert_eq!(summary.errors, 2);
    let greet = kinds(&events, |k| {
        matches!(k, SmtpEventKind::ClientGreeting { .. })
    });
    assert_eq!(
        greet,
        vec![SmtpEventKind::ClientGreeting {
            verb: "EHLO".into(),
            name: "client.test".into(),
            raw: b"EHLO client.test".to_vec(),
        }]
    );
    let rcpts = kinds(&events, |k| matches!(k, SmtpEventKind::RcptTo { .. }));
    assert_eq!(rcpts.len(), 3);
    assert!(matches!(
        events.last().map(|e| &e.kind),
        Some(SmtpEventKind::SessionEnd(EndReason::Quit))
    ));
    // Events are numbered in order.
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.seq, i as u64);
    }
}

#[tokio::test]
async fn postfix_like_conversation_is_byte_exact() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    // Lower-case verb and a bare-LF line ending are tolerated by this persona.
    c.send("ehlo client.test\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("VRFY alice\r\n").await;
    c.expect("252 2.0.0 alice\r\n").await;
    c.send("VRFY mallory\r\n").await;
    c.expect("550 5.1.1 <mallory>: Recipient address rejected: User unknown in virtual mailbox table\r\n").await;
    c.send("VRFY x@other.test\r\n").await;
    c.expect("554 5.7.1 <x@other.test>: Relay access denied\r\n")
        .await;
    c.send("VRFY\r\n").await;
    c.expect("501 5.5.4 Syntax: VRFY address\r\n").await;
    c.send("AUTH PLAIN AGFsaWNlAHMzY3JldA==\r\n").await;
    c.expect("538 5.7.11 Encryption required for requested authentication mechanism\r\n")
        .await;
    c.send("\r\n").await;
    c.expect("500 5.5.2 Error: bad syntax\r\n").await;
    c.send("MAIL FROM:bob@ext.test\r\n").await;
    c.expect("250 2.1.0 Ok\r\n").await;
    c.send("RCPT TO:<carol@example.test>\r\n").await;
    c.expect("550 5.1.1 <carol@example.test>: Recipient address rejected: User unknown in virtual mailbox table\r\n").await;
    c.send("RCPT TO:<x@other.test>\r\n").await;
    c.expect("454 4.7.1 <x@other.test>: Relay access denied\r\n")
        .await;
    c.send("RCPT TO:<postmaster>\r\n").await;
    c.expect("250 2.1.5 Ok\r\n").await;
    c.send("STARTTLS now\r\n").await;
    c.expect("501 5.5.4 Syntax: STARTTLS\r\n").await;
    c.send("EXPN staff\r\n").await;
    c.expect("502 5.5.2 Error: command not recognized\r\n")
        .await;
    c.send("GET / HTTP/1.0\r\n").await;
    c.expect("221 2.7.0 Error: I can break rules, too. Goodbye.\r\n")
        .await;
    c.expect_closed().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
    let bare = kinds(&events, |k| {
        matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::BareLfLineEnding,
                ..
            }
        )
    });
    assert_eq!(bare.len(), 1);
    // The AUTH command event does not carry the initial response.
    let auth_cmd = kinds(
        &events,
        |k| matches!(k, SmtpEventKind::Command { verb, .. } if verb == "AUTH"),
    );
    match auth_cmd.as_slice() {
        [
            SmtpEventKind::Command {
                raw,
                redacted,
                replies,
                ..
            },
        ] => {
            assert_eq!(raw, b"AUTH PLAIN");
            assert!(redacted);
            assert_eq!(replies, &vec![538]);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn data_is_dot_unstuffed_streamed_and_hashed() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO client.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("MAIL FROM:<sender@ext.test> SIZE=100 BODY=8BITMIME\r\n")
        .await;
    c.expect("250 2.1.0 Ok\r\n").await;
    c.send("RCPT TO:<alice@example.test>\r\n").await;
    c.expect("250 2.1.5 Ok\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("354 End data with <CR><LF>.<CR><LF>\r\n").await;
    c.send("Subject: hi\r\n\r\n..leading dot\r\n").await;
    c.send("\r").await;
    c.send("\nline2 é\r\n.\r\n").await;
    let reply = c.read_reply().await;
    let qid = reply
        .strip_prefix("250 2.0.0 Ok: queued as ")
        .and_then(|r| r.strip_suffix("\r\n"))
        .expect("accepted reply");
    assert_eq!(qid.len(), 10);
    assert!(
        qid.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
    );
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, events, sink) = h.finish().await;
    assert_eq!(summary.messages, 1);
    let msgs = sink.messages();
    assert_eq!(msgs.len(), 1);
    let expected: &[u8] = b"Subject: hi\r\n\r\n.leading dot\r\n\r\nline2 \xc3\xa9\r\n";
    assert_eq!(msgs[0].data, expected);
    let env = &msgs[0].envelope;
    assert_eq!(env.mail_from, "sender@ext.test");
    assert_eq!(env.rcpt_to, vec!["alice@example.test".to_owned()]);
    assert_eq!(env.body.as_deref(), Some("8BITMIME"));
    assert_eq!(env.declared_size, Some(100));
    assert_eq!(env.client_name.as_deref(), Some("client.test"));
    assert_eq!(env.transfer, Transfer::Data);
    let sha = hex::encode(Sha256::digest(expected));
    assert_eq!(msgs[0].outcome.sha256, sha);
    assert!(msgs[0].outcome.complete && !msgs[0].outcome.truncated);
    let m = kinds(&events, |k| matches!(k, SmtpEventKind::Message { .. }));
    match m.as_slice() {
        [
            SmtpEventKind::Message {
                size,
                sha256,
                accepted,
                queue_id,
                ..
            },
        ] => {
            assert_eq!(*size, expected.len() as u64);
            assert_eq!(sha256, &sha);
            assert!(accepted);
            assert_eq!(queue_id.as_deref(), Some(qid));
        }
        other => panic!("unexpected {other:?}"),
    }
    // 8BITMIME was declared, so no 8-bit anomaly; capability use is recorded.
    assert!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::EightBitWithoutBody,
                ..
            }
        ))
        .is_empty()
    );
    assert!(!kinds(&events, |k| matches!(k, SmtpEventKind::CapabilityUsed { capability, .. } if capability == "SIZE")).is_empty());
}

#[tokio::test]
async fn pipelined_commands_get_batched_replies() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO client.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("MAIL FROM:<a@ext.test>\r\nRCPT TO:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\n").await;
    c.expect(
        "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n354 End data with <CR><LF>.<CR><LF>\r\n",
    )
    .await;
    c.send("x\r\n.\r\nQUIT\r\n").await;
    let r = c.read_reply().await;
    assert!(r.starts_with("250 2.0.0 Ok: queued as "));
    c.expect("221 2.0.0 Bye\r\n").await;
    let (_, events, sink) = h.finish().await;
    assert_eq!(sink.messages()[0].envelope.rcpt_to.len(), 2);
    assert!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::PipeliningViolation,
                ..
            }
        ))
        .is_empty()
    );
    assert!(!kinds(&events, |k| matches!(k, SmtpEventKind::CapabilityUsed { capability, .. } if capability == "PIPELINING")).is_empty());
}

#[tokio::test]
async fn pipelining_before_ehlo_is_flagged_and_tolerated() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("HELO a.test\r\nNOOP\r\n").await;
    c.expect("250 mail.corp.example Hello [203.0.113.57]\r\n250 2.0.0 OK\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let (_, events, _) = h.finish().await;
    assert_eq!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::PipeliningViolation,
                ..
            }
        ))
        .len(),
        1
    );
}

#[tokio::test]
async fn pipelining_violation_can_be_rejected() {
    let mut p = exchange();
    let mut reply =
        Reply::simple(554, Some("5.5.0"), "Error: SMTP protocol synchronization").unwrap();
    reply.close = true;
    p.pipelining.violation = ViolationAction::Reject { reply };
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO a.test\r\nMAIL FROM:<a@b.test>\r\n").await;
    c.expect("554 5.5.0 Error: SMTP protocol synchronization\r\n")
        .await;
    c.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
}

#[tokio::test]
async fn declared_and_actual_size_limits() {
    let mut p = postfix();
    p.limits.max_message_size = Some(10);
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.read_reply().await;
    c.send("MAIL FROM:<a@ext.test> SIZE=11\r\n").await;
    c.expect("552 5.3.4 Message size exceeds fixed limit\r\n")
        .await;
    c.send("MAIL FROM:<a@ext.test> SIZE=abc\r\n").await;
    c.expect("501 5.5.4 Bad parameter syntax\r\n").await;
    c.send("MAIL FROM:<a@ext.test> FOO=1\r\n").await;
    c.expect("555 5.5.4 Unsupported option\r\n").await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("250 2.1.0 Ok\r\n").await;
    c.send("RCPT TO:<alice@example.test>\r\n").await;
    c.expect("250 2.1.5 Ok\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("354 End data with <CR><LF>.<CR><LF>\r\n").await;
    c.send("0123456789abcdefghij\r\n.\r\n").await;
    c.expect("552 5.3.4 Message size exceeds fixed limit\r\n")
        .await;
    // The session goes on and the transaction is gone.
    c.send("RCPT TO:<alice@example.test>\r\n").await;
    c.expect("503 5.5.1 Error: need MAIL command\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, _, sink) = h.finish().await;
    assert_eq!(summary.messages, 0);
    let m = &sink.messages()[0];
    assert_eq!(m.data, b"0123456789");
    assert!(m.outcome.truncated);
    assert!(!m.outcome.will_accept);
    assert_eq!(m.outcome.size, 22);
    assert_eq!(m.outcome.stored, 10);
}

#[tokio::test]
async fn oversize_can_disconnect_at_once() {
    let mut p = postfix();
    p.limits.max_message_size = Some(4);
    p.data.oversize = OversizeAction::Disconnect;
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("HELO c.test\r\n").await;
    c.expect("250 mx.example.test\r\n").await;
    c.send("MAIL FROM:<>\r\n").await;
    c.expect("250 2.1.0 Ok\r\n").await;
    c.send("RCPT TO:<bob@example.test>\r\n").await;
    c.expect("250 2.1.5 Ok\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("354 End data with <CR><LF>.<CR><LF>\r\n").await;
    c.send("way too long for the limit\r\n").await;
    c.expect("552 5.3.4 Message size exceeds fixed limit\r\n")
        .await;
    c.expect_closed().await;
    let (summary, _, sink) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
    assert!(!sink.messages()[0].outcome.complete);
}

#[tokio::test]
async fn bare_lf_in_data_is_rejected_by_postfix_like() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("HELO c.test\r\nMAIL FROM:<a@ext.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\n")
        .await;
    c.expect("250 mx.example.test\r\n250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n354 End data with <CR><LF>.<CR><LF>\r\n").await;
    c.send("line1\nline2\r\n.\r\n").await;
    c.expect("521 5.5.2 mx.example.test Error: bare <LF> received\r\n")
        .await;
    c.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
}

#[tokio::test]
async fn smuggling_terminator_is_content_under_strict_end_of_data() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("250 2.1.0 Sender OK\r\n").await;
    c.send("RCPT TO:<jdoe@corp.example>\r\n").await;
    c.expect("250 2.1.5 Recipient OK\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .await;
    c.send("a\r\n\n.\nMAIL FROM:<x@evil.test>\r\n.\r\n").await;
    let r = c.read_reply().await;
    assert!(r.starts_with("250 2.6.0 <"), "{r}");
    assert!(
        r.ends_with("Hostname=mail.corp.example] Queued mail for delivery\r\n"),
        "{r}"
    );
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let (summary, events, sink) = h.finish().await;
    assert_eq!(summary.messages, 1);
    assert_eq!(
        sink.messages()[0].data,
        b"a\r\n\n.\nMAIL FROM:<x@evil.test>\r\n"
    );
    assert_eq!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::NonStandardDataTerminator,
                ..
            }
        ))
        .len(),
        1
    );
}

#[tokio::test]
async fn bdat_chunks_are_assembled() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("BDAT 3\r\nabc").await;
    c.expect("503 5.5.2 Need mail command\r\n").await;
    c.send("MAIL FROM:<a@ext.test> BODY=BINARYMIME\r\n").await;
    c.expect("250 2.1.0 Sender OK\r\n").await;
    c.send("RCPT TO:<jdoe@corp.example>\r\n").await;
    c.expect("250 2.1.5 Recipient OK\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("503 5.5.1 Bad sequence of commands\r\n").await;
    c.send("BDAT 5\r\nhello").await;
    c.expect("250 2.0.0 CHUNK received OK, 5 octets\r\n").await;
    c.send("BDAT 6 LAST\r\n wor").await;
    c.send("ld").await;
    let r = c.read_reply().await;
    assert!(r.starts_with("250 2.6.0 <"), "{r}");
    c.send("BDAT x\r\n").await;
    c.expect("501 5.5.4 Invalid arguments\r\n").await;
    c.expect_closed().await;
    let (summary, _, sink) = h.finish().await;
    assert_eq!(summary.messages, 1);
    let m = &sink.messages()[0];
    assert_eq!(m.data, b"hello world");
    assert_eq!(m.envelope.transfer, Transfer::Bdat);
    assert_eq!(m.envelope.body.as_deref(), Some("BINARYMIME"));
}

#[tokio::test]
async fn bdat_is_unknown_without_chunking() {
    let mut p = postfix();
    p.ehlo.keywords.plain.retain(|k| k.source() != "CHUNKING");
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("BDAT 1 LAST\r\n").await;
    c.expect("502 5.5.2 Error: command not recognized\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}

#[tokio::test]
async fn error_limit_closes_immediately_on_exchange_like() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("A\r\n").await;
    c.expect("500 5.3.3 Unrecognized command 'A'\r\n").await;
    c.send("B\r\n").await;
    c.expect("500 5.3.3 Unrecognized command 'B'\r\n").await;
    c.send("NOOP\r\n").await;
    c.expect("250 2.0.0 OK\r\n").await;
    c.send("C\r\n").await;
    c.expect("500 5.3.3 Unrecognized command 'C'\r\n421 4.7.0 Too many errors on this connection, closing transmission channel\r\n").await;
    c.expect_closed().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::ErrorLimit);
    assert_eq!(summary.errors, 3);
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::ErrorLimitReached { errors: 3 }
        ))
        .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn error_limit_on_next_command_with_soft_delay() {
    let mut p = postfix();
    p.errors.limit = Some(3);
    p.errors.soft_limit = Some(1);
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    let t0 = tokio::time::Instant::now();
    c.send("FOO\r\n").await;
    c.expect("502 5.5.2 Error: command not recognized\r\n")
        .await;
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "first error is not delayed"
    );
    let t1 = tokio::time::Instant::now();
    c.send("BAR\r\n").await;
    c.expect("502 5.5.2 Error: command not recognized\r\n")
        .await;
    assert!(
        t1.elapsed() >= Duration::from_millis(1000),
        "past the soft limit, errors are delayed"
    );
    c.send("BAZ\r\n").await;
    c.expect("502 5.5.2 Error: command not recognized\r\n")
        .await;
    // The limit is reached; the next command gets the limit reply instead of being processed.
    c.send("NOOP\r\n").await;
    c.expect("421 4.7.0 mx.example.test Error: too many errors\r\n")
        .await;
    c.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::ErrorLimit);
}

#[tokio::test(start_paused = true)]
async fn command_timeout_sends_persona_text() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.wait = Duration::from_secs(4000);
    let t0 = tokio::time::Instant::now();
    c.expect("421 4.4.2 mx.example.test Error: timeout exceeded\r\n")
        .await;
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_secs(300) && waited < Duration::from_secs(301),
        "{waited:?}"
    );
    c.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "command".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn data_timeout_keeps_partial_message() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("250 2.1.0 Sender OK\r\n").await;
    c.send("RCPT TO:<jdoe@corp.example>\r\n").await;
    c.expect("250 2.1.5 Recipient OK\r\n").await;
    c.send("DATA\r\n").await;
    c.expect("354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        .await;
    c.send("partial body").await;
    c.wait = Duration::from_secs(4000);
    c.expect("451 4.7.0 Timeout waiting for client input\r\n")
        .await;
    c.expect_closed().await;
    let (summary, events, sink) = h.finish().await;
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "data".into()
        }
    );
    let m = &sink.messages()[0];
    assert_eq!(m.data, b"partial body");
    assert!(!m.outcome.complete);
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::DataInterrupted,
                ..
            }
        ))
        .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn session_time_limit_applies() {
    let mut p = exchange();
    p.limits.max_session_secs = 10;
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.expect("451 4.7.0 Timeout waiting for client input\r\n")
        .await;
    c.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::SessionLimit);
}

#[tokio::test(start_paused = true)]
async fn early_talker_is_rejected_before_banner() {
    let mut p = postfix();
    p.greeting.delay_ms = 1000;
    let mut h = start(p);
    let c = &mut h.client;
    c.send("EHLO eager.test\r\n").await;
    c.expect("554 5.5.1 Error: SMTP protocol synchronization\r\n")
        .await;
    c.expect_closed().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
    match kinds(&events, |k| {
        matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::EarlyTalker,
                ..
            }
        )
    })
    .as_slice()
    {
        [SmtpEventKind::Anomaly { raw, .. }] => {
            assert_eq!(raw.as_deref(), Some(&b"EHLO eager.test\r\n"[..]))
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// A persona which looks once for pending input, without waiting.
fn pending_check() -> rsh_proto_smtp::SmtpPersona {
    let mut p = postfix();
    p.greeting.delay_ms = 0;
    p.greeting.early_talker_window_ms = 0;
    p.greeting.early_talker_pending_check = true;
    p
}

#[tokio::test(start_paused = true)]
async fn input_already_pending_is_seen_without_waiting() {
    let t0 = tokio::time::Instant::now();
    let mut h = start(pending_check());
    h.client.send("EHLO eager.test\r\n").await;
    h.client
        .expect("554 5.5.1 Error: SMTP protocol synchronization\r\n")
        .await;
    h.client.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::PolicyClose);

    // Nothing pending: the banner comes at once, and the session goes on as usual.
    let mut h = start(pending_check());
    h.client.expect(POSTFIX_BANNER).await;
    h.client.send("QUIT\r\n").await;
    h.client.expect("221 2.0.0 Bye\r\n").await;
    assert_eq!(t0.elapsed(), Duration::ZERO);
}

/// The same over TCP, where the runtime learns of readiness from the kernel.
async fn greeting_over_tcp(sent_before_accept: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client
        .write_all(sent_before_accept.as_bytes())
        .await
        .unwrap();
    // Real time, so that the bytes are in the server's receive buffer.
    std::thread::sleep(Duration::from_millis(20));
    let (stream, _) = listener.accept().await.unwrap();
    let services = rsh_proto_smtp::SmtpServices::new(std::sync::Arc::new(
        rsh_proto_smtp::MemorySink::new(1024),
    ));
    let server = tokio::spawn(rsh_proto_smtp::serve_connection(
        stream,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(pending_check()),
        std::sync::Arc::new(services),
        std::sync::Arc::new(rsh_base::TestEnv::default()),
    ));
    let mut first = [0u8; 512];
    let n = client.read(&mut first).await.unwrap();
    drop(client);
    server.await.unwrap().unwrap();
    String::from_utf8_lossy(&first[..n]).into_owned()
}

#[tokio::test]
async fn pending_input_is_seen_on_a_socket() {
    for _ in 0..10 {
        let first = greeting_over_tcp("EHLO eager.test\r\n").await;
        assert!(first.starts_with("554 "), "{first}");
        assert!(greeting_over_tcp("").await.starts_with("220 "));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_input_is_seen_on_a_socket_by_a_threaded_runtime() {
    for _ in 0..10 {
        let first = greeting_over_tcp("EHLO eager.test\r\n").await;
        assert!(first.starts_with("554 "), "{first}");
    }
}

#[tokio::test(start_paused = true)]
async fn patient_client_gets_delayed_banner() {
    let mut p = postfix();
    p.greeting.delay_ms = 1000;
    let mut h = start(p);
    let t0 = tokio::time::Instant::now();
    h.client.expect(POSTFIX_BANNER).await;
    assert!(t0.elapsed() >= Duration::from_millis(1000));
    h.client.send("QUIT\r\n").await;
    h.client.expect("221 2.0.0 Bye\r\n").await;
    let (_, events, _) = h.finish().await;
    assert!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::EarlyTalker,
                ..
            }
        ))
        .is_empty()
    );
}

#[tokio::test]
async fn over_long_lines_follow_persona() {
    // Exchange-like: reply after discarding the line.
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    let long = format!("NOOP {}\r\n", "x".repeat(5000));
    c.send(&long).await;
    c.expect("500 5.3.3 Unrecognized command\r\n").await;
    c.send("NOOP\r\n").await;
    c.expect("250 2.0.0 OK\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let (summary, events, _) = h.finish().await;
    assert!(summary.peak_buffered <= 512 + 2 * 8192);
    assert_eq!(
        kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::OverLongLine,
                ..
            }
        ))
        .len(),
        1
    );

    // Postfix-like: the line is truncated and processed.
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send(&format!("HELO {}\r\n", "a".repeat(3000))).await;
    c.expect("250 mx.example.test\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.client_name.map(|n| n.len()), Some(255));
}

#[tokio::test]
async fn shutdown_signal_sends_shutdown_reply() {
    let mut h = start(postfix());
    h.client.expect(POSTFIX_BANNER).await;
    h.shutdown.cancel();
    h.client
        .expect("421 4.3.0 mx.example.test Server shutting down\r\n")
        .await;
    h.client.expect_closed().await;
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::Shutdown);
}

#[tokio::test]
async fn input_limit_stops_the_session() {
    let mut p = exchange();
    p.limits.max_session_input_bytes = 100;
    let mut h = start(p);
    h.client.expect(EXCHANGE_BANNER).await;
    h.client.send(&"NOOP\r\n".repeat(40)).await;
    let replies = h.client.drain_until_closed().await;
    assert_eq!(replies, "250 2.0.0 OK\r\n".repeat(16).into_bytes());
    let (summary, _, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::InputLimit);
    assert!(summary.bytes_in <= 100);
}

#[tokio::test]
async fn client_vanishing_mid_line_is_recorded() {
    let mut h = start(exchange());
    h.client.expect(EXCHANGE_BANNER).await;
    h.client.send("MAIL FROM:<a@").await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::UnterminatedLine,
                ..
            }
        ))
        .is_empty()
    );
}

#[tokio::test]
async fn invalid_persona_is_refused_before_any_byte() {
    let mut p = exchange();
    p.replies.noop.code = 999;
    let h = start(p);
    let res = h.task.await.unwrap();
    assert!(res.is_err());
}

#[test]
fn personas_round_trip_through_serde() {
    for p in [exchange(), postfix()] {
        let json = serde_json::to_string(&p).unwrap();
        let back: rsh_proto_smtp::SmtpPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }
}

#[test]
fn template_errors_are_reported_at_load() {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/illustrative-postfix-like.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .replace("{hostname} ESMTP Postfix", "{hostnam} ESMTP Postfix");
    let err = serde_yaml_ng::from_str::<rsh_proto_smtp::SmtpPersona>(&text).unwrap_err();
    assert!(err.to_string().contains("unknown placeholder"), "{err}");
    assert!(Template::parse("{rand_hex:8}").is_ok());
}
