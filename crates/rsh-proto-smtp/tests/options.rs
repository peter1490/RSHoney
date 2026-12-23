//! Persona options: order of checks, junk-command limit, DSN, XOAUTH2 and OAUTHBEARER, ETRN,
//! XCLIENT and XFORWARD, HELO validation, the failed state of a BDAT transfer and forbidden
//! lines. Command examples follow the RFCs named at each test; every reply text is invented
//! (the illustrative Postfix-like persona plus the rules set here).

mod common;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_smtp::{
    AnomalyKind, AuthCheck, BdatCheck, DataCheck, EndReason, EtrnCheck, EtrnConfig,
    ForbiddenCommands, HeloCharset, HeloValidation, JunkPolicy, MailCheck, MechanismKind,
    ProxyCheck, ProxyCommandConfig, RcptCheck, Reply, SmtpEventKind, SmtpPersona, StartTlsCheck,
    XclientEffects,
};

fn reply(yaml: &str) -> Reply {
    serde_yaml_ng::from_str(yaml).expect("reply")
}

fn text(code: u16, text: &str) -> Reply {
    reply(&format!("{{ code: {code}, text: \"{text}\" }}"))
}

fn persona_with(f: impl FnOnce(&mut SmtpPersona)) -> SmtpPersona {
    let mut p = postfix();
    p.greeting.early_talker_window_ms = 0;
    f(&mut p);
    p.validate().expect("modified persona validates");
    p
}

/// A session past the banner.
async fn open(p: SmtpPersona) -> Harness {
    let mut h = start(p);
    h.client.read_reply().await;
    h
}

async fn say(h: &mut Harness, line: &str) -> String {
    h.client.send(&format!("{line}\r\n")).await;
    h.client.read_reply().await
}

async fn ehlo(h: &mut Harness) {
    assert!(say(h, "EHLO client.example.org").await.starts_with("250-"));
}

fn anomalies(events: &[rsh_proto_smtp::SmtpEvent], kind: AnomalyKind) -> usize {
    events
        .iter()
        .filter(|e| matches!(&e.kind, SmtpEventKind::Anomaly { kind: k, .. } if *k == kind))
        .count()
}

async fn done(mut h: Harness) -> Vec<rsh_proto_smtp::SmtpEvent> {
    say(&mut h, "QUIT").await;
    h.finish().await.1
}

// ---------------------------------------------------------------------------------------------
// Order of checks
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn mail_and_rcpt_checks_follow_the_persona_order() {
    let strict = persona_with(|p| p.syntax.require_helo = true);
    let mut h = open(strict.clone()).await;
    assert!(
        say(&mut h, "MAIL nonsense")
            .await
            .starts_with("503 5.5.1 Error: send HELO")
    );
    assert!(
        say(&mut h, "RCPT nonsense")
            .await
            .starts_with("503 5.5.1 Error: send HELO")
    );

    let mut p = strict.clone();
    p.check_order.mail = vec![MailCheck::Syntax, MailCheck::NeedHelo];
    p.check_order.rcpt = vec![RcptCheck::Syntax, RcptCheck::NeedHelo, RcptCheck::NeedMail];
    let mut h = open(p).await;
    assert!(say(&mut h, "MAIL nonsense").await.starts_with("501 5.1.7 "));
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("503 5.5.1 Error: send HELO")
    );
    assert!(say(&mut h, "RCPT nonsense").await.starts_with("501 5.1.3 "));

    // A check left out is not made.
    let mut p = strict;
    p.check_order.mail = vec![MailCheck::Syntax];
    let mut h = open(p).await;
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    // Nested MAIL is not refused either.
    assert!(
        say(&mut h, "MAIL FROM:<c@b.test>")
            .await
            .starts_with("250 ")
    );
}

#[tokio::test]
async fn data_bdat_auth_and_starttls_checks_follow_the_persona_order() {
    let p = persona_with(|_| {});
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(say(&mut h, "DATA x").await.starts_with("501 "));
    assert!(say(&mut h, "STARTTLS x").await.starts_with("501 "));

    let p = persona_with(|p| {
        p.check_order.data = vec![DataCheck::NeedMail, DataCheck::Syntax];
        p.check_order.bdat = vec![BdatCheck::NeedMail, BdatCheck::Syntax];
        p.check_order.starttls = vec![StartTlsCheck::AlreadyActive, StartTlsCheck::Syntax];
    });
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "DATA x")
            .await
            .starts_with("503 5.5.1 Error: need MAIL")
    );
    assert!(say(&mut h, "STARTTLS").await.starts_with("220 "));
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "STARTTLS x")
            .await
            .starts_with("554 5.5.1 Error: TLS already active")
    );

    // AUTH: the NotAdvertised check before syntax, or left out.
    let p = persona_with(|p| {
        p.check_order.auth = vec![AuthCheck::NotAdvertised, AuthCheck::Syntax];
    });
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "AUTH")
            .await
            .starts_with("503 5.5.1 Error: authentication not enabled")
    );
    let p = persona_with(|p| p.check_order.auth = vec![AuthCheck::Syntax]);
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "AUTH")
            .await
            .starts_with("501 5.5.4 Syntax: AUTH")
    );
}

#[tokio::test]
async fn a_check_listed_twice_is_rejected() {
    let mut p = postfix();
    p.check_order.data = vec![DataCheck::Syntax, DataCheck::Syntax];
    assert!(p.validate().is_err());
    let mut p = postfix();
    p.check_order.proxy = vec![ProxyCheck::Syntax, ProxyCheck::Syntax];
    assert!(p.validate().is_err());
}

// ---------------------------------------------------------------------------------------------
// Junk commands
// ---------------------------------------------------------------------------------------------

fn junk(reset_on_message: bool) -> SmtpPersona {
    persona_with(|p| {
        p.errors.limit = Some(2);
        p.errors.soft_limit = None;
        p.errors.junk = Some(JunkPolicy {
            limit: 2,
            commands: vec!["NOOP".into(), "RSET".into()],
            reset_on_message,
        });
    })
}

#[tokio::test]
async fn junk_commands_count_as_errors_past_their_limit() {
    let mut h = open(junk(false)).await;
    ehlo(&mut h).await;
    for _ in 0..2 {
        assert!(say(&mut h, "NOOP").await.starts_with("250 "));
    }
    // VRFY is not listed: it never counts.
    for _ in 0..4 {
        assert!(say(&mut h, "VRFY alice").await.starts_with("252 "));
    }
    assert!(say(&mut h, "RSET").await.starts_with("250 "));
    assert!(say(&mut h, "NOOP").await.starts_with("250 "));
    // Two errors are reached: the next command gets the limit reply.
    assert!(say(&mut h, "NOOP").await.starts_with("421 4.7.0 "));
    h.client.expect_closed().await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.end_reason, EndReason::ErrorLimit);
    assert_eq!(summary.errors, 2);
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, SmtpEventKind::ErrorLimitReached { errors: 2 }))
    );
}

async fn send_message(h: &mut Harness) {
    assert!(say(h, "MAIL FROM:<a@b.test>").await.starts_with("250 "));
    assert!(
        say(h, "RCPT TO:<alice@example.test>")
            .await
            .starts_with("250 ")
    );
    assert!(say(h, "DATA").await.starts_with("354 "));
    assert!(say(h, "x\r\n.").await.starts_with("250 "));
}

#[tokio::test]
async fn an_accepted_message_resets_the_junk_count_only_when_told() {
    for (reset, survives) in [(true, true), (false, false)] {
        let mut h = open(junk(reset)).await;
        ehlo(&mut h).await;
        say(&mut h, "NOOP").await;
        say(&mut h, "NOOP").await;
        send_message(&mut h).await;
        say(&mut h, "NOOP").await;
        say(&mut h, "NOOP").await;
        let r = say(&mut h, "NOOP").await;
        assert_eq!(r.starts_with("250 "), survives, "reset={reset}: {r}");
    }
}

// ---------------------------------------------------------------------------------------------
// DSN (RFC 3461)
// ---------------------------------------------------------------------------------------------

fn dsn() -> SmtpPersona {
    persona_with(|p| {
        p.mail.dsn_checks = ["RET", "ENVID", "NOTIFY", "ORCPT"]
            .map(String::from)
            .to_vec();
        p.mail
            .param_value_errors
            .insert("NOTIFY".into(), text(501, "bad NOTIFY"));
        p.recipients.domains.push("Example.COM".into());
        p.recipients.users = None;
    })
}

#[tokio::test]
async fn dsn_parameters_are_checked_and_delivered_with_the_message() {
    let mut h = open(dsn()).await;
    ehlo(&mut h).await;
    // RFC 3461 §10.1: the dialogue of a sender that asks for notifications.
    assert!(
        say(
            &mut h,
            "MAIL FROM:<Alice@Pure-Heart.ORG> RET=HDRS ENVID=QQ314159"
        )
        .await
        .starts_with("250 ")
    );
    for rcpt in [
        "RCPT TO:<Bob@Example.COM> NOTIFY=SUCCESS ORCPT=rfc822;Bob@Example.COM",
        "RCPT TO:<Carol@Ivory.EDU> NOTIFY=NEVER",
        "RCPT TO:<Dana@Ivory.EDU> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;Dana@Ivory.EDU",
        "RCPT TO:<Eric@Example.COM> NOTIFY=FAILURE ORCPT=rfc822;Eric+2Bx@Example.COM",
    ] {
        let r = say(&mut h, rcpt).await;
        assert!(
            r.starts_with("250 ") || r.starts_with("454 "),
            "{rcpt}: {r}"
        );
    }
    assert!(say(&mut h, "DATA").await.starts_with("354 "));
    assert!(
        say(&mut h, "Subject: x\r\n\r\ny\r\n.")
            .await
            .starts_with("250 ")
    );
    say(&mut h, "QUIT").await;
    let (_, events, sink) = h.finish().await;
    let message = sink.messages().pop().expect("delivered");
    let dsn = message.envelope.dsn.expect("DSN request");
    assert_eq!(dsn.ret.as_deref(), Some("HDRS"));
    assert_eq!(dsn.envid.as_deref(), Some("QQ314159"));
    // Recipients at Ivory.EDU are relay and were refused.
    let names: Vec<_> = dsn.recipients.iter().map(|r| r.address.as_str()).collect();
    assert_eq!(names, ["Bob@Example.COM", "Eric@Example.COM"]);
    assert_eq!(dsn.recipients[0].notify, ["SUCCESS"]);
    assert_eq!(
        dsn.recipients[0].orcpt.as_deref(),
        Some("rfc822;Bob@Example.COM")
    );
    assert_eq!(
        dsn.recipients[1].orcpt.as_deref(),
        Some("rfc822;Eric+x@Example.COM")
    );
    assert!(events.iter().any(|e| matches!(&e.kind,
        SmtpEventKind::CapabilityUsed { capability, detail: Some(d) }
            if capability == "DSN" && d == "RET=HDRS ENVID=QQ314159")));
}

#[tokio::test]
async fn bad_dsn_values_are_refused() {
    let mut h = open(dsn()).await;
    ehlo(&mut h).await;
    for bad in [
        "MAIL FROM:<a@b.test> RET=ALL",
        "MAIL FROM:<a@b.test> RET",
        "MAIL FROM:<a@b.test> ENVID",
        "MAIL FROM:<a@b.test> ENVID=a+zz",
        &format!("MAIL FROM:<a@b.test> ENVID={}", "e".repeat(101)),
    ] {
        let r = say(&mut h, bad).await;
        assert!(r.starts_with("501 5.5.4 "), "{bad}: {r}");
    }
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    for bad in [
        "NOTIFY=NEVER,SUCCESS",
        "NOTIFY=SOMETIMES",
        "NOTIFY=",
        "ORCPT=Bob@Example.COM",
        "ORCPT=rfc822;",
    ] {
        let r = say(&mut h, &format!("RCPT TO:<bob@Example.COM> {bad}")).await;
        assert!(r.starts_with("501 "), "{bad}: {r}");
    }
    assert_eq!(
        say(&mut h, "RCPT TO:<bob@Example.COM> NOTIFY=NOPE").await,
        "501 bad NOTIFY\r\n"
    );
}

#[tokio::test]
async fn dsn_values_are_not_checked_unless_listed_and_need_the_extension() {
    let p = persona_with(|p| {
        p.mail.dsn_checks = Vec::new();
    });
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test> RET=ALL")
            .await
            .starts_with("250 ")
    );
    let p = persona_with(|p| {
        p.ehlo.keywords.plain.retain(|k| k.source() != "DSN");
    });
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test> RET=HDRS")
            .await
            .starts_with("555 ")
    );
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    assert!(
        say(&mut h, "RCPT TO:<alice@example.test> NOTIFY=NEVER")
            .await
            .starts_with("555 ")
    );
}

// ---------------------------------------------------------------------------------------------
// XOAUTH2 and OAUTHBEARER (RFC 7628)
// ---------------------------------------------------------------------------------------------

fn oauth(error_document: bool) -> SmtpPersona {
    persona_with(|p| {
        p.auth
            .mechanisms
            .insert("XOAUTH2".into(), MechanismKind::Xoauth2);
        p.auth
            .mechanisms
            .insert("OAUTHBEARER".into(), MechanismKind::OAuthBearer);
        p.ehlo
            .keywords
            .plain
            .push(serde_yaml_ng::from_str("\"AUTH XOAUTH2 OAUTHBEARER\"").expect("keyword"));
        if error_document {
            p.auth.oauth_error = Some(
                serde_yaml_ng::from_str("'{{\"status\":\"invalid_token\"}}'").expect("template"),
            );
        }
    })
}

fn credentials(
    events: &[rsh_proto_smtp::SmtpEvent],
) -> Vec<(String, Option<String>, CapturedSecret)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Credential { credential, .. } => Some((
                credential.mechanism.clone(),
                credential.username.clone(),
                credential.secret.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn plaintext(s: &str) -> CapturedSecret {
    CapturedSecret::Plaintext {
        password: s.to_owned(),
    }
}

#[tokio::test]
async fn xoauth2_captures_the_bearer_token() {
    let mut h = open(oauth(false)).await;
    ehlo(&mut h).await;
    let bad = b64(b"user=alice\x01auth=Bearer wrong-token\x01\x01");
    assert!(
        say(&mut h, &format!("AUTH XOAUTH2 {bad}"))
            .await
            .starts_with("535 ")
    );
    let good = b64(b"user=alice\x01auth=Bearer s3cret\x01\x01");
    assert_eq!(say(&mut h, "AUTH XOAUTH2").await, "334 \r\n");
    assert!(say(&mut h, &good).await.starts_with("235 "));
    let events = done(h).await;
    assert_eq!(
        credentials(&events),
        [
            (
                "xoauth2".into(),
                Some("alice".into()),
                plaintext("wrong-token")
            ),
            ("xoauth2".into(), Some("alice".into()), plaintext("s3cret")),
        ]
    );
    // The token is not kept in the command record.
    assert!(events.iter().all(|e| !matches!(&e.kind,
        SmtpEventKind::Command { raw, .. } if raw.windows(8).any(|w| w == good.as_bytes()[..8].as_ref()))));
}

#[tokio::test]
async fn oauthbearer_parses_the_rfc_7628_example_and_runs_the_error_round() {
    let mut h = open(oauth(true)).await;
    ehlo(&mut h).await;
    // RFC 7628 §4.1.
    let initial = b64(
        b"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01",
    );
    let challenge = say(&mut h, &format!("AUTH OAUTHBEARER {initial}")).await;
    let doc = unb64(
        challenge
            .strip_prefix("334 ")
            .expect("challenge")
            .trim_end(),
    );
    assert_eq!(doc, br#"{"status":"invalid_token"}"#);
    // §3.2.3: the client answers with a single %x01.
    assert!(say(&mut h, "AQ==").await.starts_with("535 "));
    let events = done(h).await;
    assert_eq!(
        credentials(&events),
        [(
            "oauthbearer".into(),
            Some("user@example.com".into()),
            plaintext("vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==")
        )]
    );
}

#[tokio::test]
async fn oauth_cancellation_and_malformed_responses() {
    let mut h = open(oauth(false)).await;
    ehlo(&mut h).await;
    assert_eq!(say(&mut h, "AUTH OAUTHBEARER").await, "334 \r\n");
    assert!(
        say(&mut h, "*")
            .await
            .starts_with("501 5.7.0 Authentication aborted")
    );
    assert!(
        say(&mut h, "AUTH XOAUTH2 !!!")
            .await
            .starts_with("501 5.5.2 ")
    );
    // Decodable, but not the mechanism's shape: recorded as a failed credential.
    let odd = b64(b"just bytes");
    assert!(
        say(&mut h, &format!("AUTH XOAUTH2 {odd}"))
            .await
            .starts_with("535 ")
    );
    let events = done(h).await;
    assert_eq!(anomalies(&events, AnomalyKind::MalformedSasl), 2);
    // What did not decode at all is kept too, as sent.
    let undecoded = CapturedSecret::PlaintextBytes {
        password: b"!!!".to_vec(),
    };
    assert_eq!(
        credentials(&events),
        [
            ("xoauth2".into(), None, undecoded),
            ("xoauth2".into(), None, plaintext("just bytes"))
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// ETRN (RFC 1985)
// ---------------------------------------------------------------------------------------------

fn etrn() -> SmtpPersona {
    persona_with(|p| {
        p.etrn = Some(EtrnConfig {
            ok: text(250, "queue started for {domain}"),
            refused: text(459, "no queue for {domain}"),
            syntax: text(501, "want one domain"),
            invalid: Some(text(501, "not a domain")),
            in_transaction: text(503, "finish the message first"),
            need_helo: Some(text(503, "hello first")),
            domains: vec!["example.test".into()],
        });
    })
}

#[tokio::test]
async fn etrn_answers_by_domain_and_state() {
    let mut h = open(etrn()).await;
    assert_eq!(
        say(&mut h, "ETRN example.test").await,
        "503 hello first\r\n"
    );
    ehlo(&mut h).await;
    assert_eq!(
        say(&mut h, "ETRN EXAMPLE.test").await,
        "250 queue started for EXAMPLE.test\r\n"
    );
    // §5: '@' asks for the domain and its subdomains, '#' names a queue.
    assert_eq!(
        say(&mut h, "ETRN @example.test").await,
        "250 queue started for example.test\r\n"
    );
    assert_eq!(
        say(&mut h, "ETRN other.test").await,
        "459 no queue for other.test\r\n"
    );
    assert_eq!(say(&mut h, "ETRN").await, "501 want one domain\r\n");
    assert_eq!(
        say(&mut h, "ETRN a.test b.test").await,
        "501 want one domain\r\n"
    );
    assert_eq!(
        say(&mut h, "ETRN bad_domain!").await,
        "501 not a domain\r\n"
    );
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    assert_eq!(
        say(&mut h, "ETRN example.test").await,
        "503 finish the message first\r\n"
    );
    let events = done(h).await;
    assert!(events.iter().any(|e| matches!(&e.kind,
        SmtpEventKind::CapabilityUsed { capability, detail: Some(d) }
            if capability == "ETRN" && d == "other.test")));
}

#[tokio::test]
async fn etrn_check_order_and_absent_rules() {
    let mut p = etrn();
    p.check_order.etrn = vec![EtrnCheck::Syntax, EtrnCheck::InTransaction];
    p.validate().expect("valid");
    let mut h = open(p).await;
    // NeedHelo is not listed, so ETRN works before EHLO.
    assert!(say(&mut h, "ETRN example.test").await.starts_with("250 "));
    ehlo(&mut h).await;
    say(&mut h, "MAIL FROM:<a@b.test>").await;
    assert_eq!(say(&mut h, "ETRN").await, "501 want one domain\r\n");
    // Without rules the verb is unknown.
    let mut h = open(persona_with(|p| p.etrn = None)).await;
    ehlo(&mut h).await;
    assert!(say(&mut h, "ETRN example.test").await.starts_with("502 "));
}

// ---------------------------------------------------------------------------------------------
// XCLIENT and XFORWARD (Postfix XCLIENT_README and XFORWARD_README)
// ---------------------------------------------------------------------------------------------

fn proxy_rules(allowed: bool, attributes: &[&str], ok: Reply) -> ProxyCommandConfig {
    ProxyCommandConfig {
        allowed,
        ok,
        unauthorized: text(550, "not for you"),
        syntax: text(501, "attribute syntax"),
        in_transaction: text(503, "not during mail"),
        attributes: attributes.iter().map(|s| (*s).to_owned()).collect(),
        bad_attribute: Some(text(501, "bad attribute")),
        not_a_pair: None,
        require_value: false,
        values: Default::default(),
        bad_value: None,
        max_value_length: None,
        value_too_long: None,
        values_end_at_nul: false,
        value_mask: None,
        effects: None,
    }
}

fn proxy(allowed: bool) -> SmtpPersona {
    persona_with(|p| {
        p.syntax.require_helo = true;
        p.xclient = Some(proxy_rules(
            allowed,
            &["NAME", "ADDR", "PORT", "PROTO", "HELO", "LOGIN"],
            text(220, "{hostname} again"),
        ));
        p.xforward = Some(proxy_rules(
            allowed,
            &["NAME", "ADDR", "PROTO", "HELO", "SOURCE"],
            text(250, "forwarded"),
        ));
    })
}

fn attrs(v: &[rsh_proto_smtp::MailParam]) -> Vec<(String, String)> {
    v.iter()
        .map(|p| (p.keyword.clone(), p.value.clone().unwrap_or_default()))
        .collect()
}

#[tokio::test]
async fn an_unauthorised_client_is_refused_and_recorded() {
    let mut h = open(proxy(false)).await;
    ehlo(&mut h).await;
    assert_eq!(
        say(
            &mut h,
            "XCLIENT NAME=spike.porcupine.org ADDR=168.100.189.2"
        )
        .await,
        "550 not for you\r\n"
    );
    assert_eq!(
        say(&mut h, "XFORWARD NAME=a ADDR=192.0.2.9").await,
        "550 not for you\r\n"
    );
    assert_eq!(say(&mut h, "XCLIENT").await, "501 attribute syntax\r\n");
    let events = done(h).await;
    assert_eq!(anomalies(&events, AnomalyKind::XclientAttempt), 1);
    assert_eq!(anomalies(&events, AnomalyKind::XforwardAttempt), 1);
}

#[tokio::test]
async fn an_accepted_xclient_restarts_the_session_and_marks_the_envelope() {
    let mut h = open(proxy(true)).await;
    ehlo(&mut h).await;
    assert_eq!(
        say(
            &mut h,
            "XCLIENT NAME=spike.porcupine.org ADDR=168.100.189.2 HELO=spike.porcupine.org"
        )
        .await,
        "220 mx.example.test again\r\n"
    );
    // The client has to greet again.
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("503 ")
    );
    ehlo(&mut h).await;
    assert_eq!(
        say(&mut h, "XFORWARD NAME=ident.example HELO=a+20b").await,
        "250 forwarded\r\n"
    );
    assert_eq!(
        say(&mut h, "XFORWARD SOURCE=REMOTE").await,
        "250 forwarded\r\n"
    );
    send_message(&mut h).await;
    send_message(&mut h).await;
    say(&mut h, "QUIT").await;
    let (_, _, sink) = h.finish().await;
    let messages = sink.messages();
    let first = &messages[0].envelope;
    assert_eq!(
        attrs(&first.xclient),
        [
            ("NAME".into(), "spike.porcupine.org".into()),
            ("ADDR".into(), "168.100.189.2".into()),
            ("HELO".into(), "spike.porcupine.org".into()),
        ]
    );
    assert_eq!(
        attrs(&first.xforward),
        [
            ("NAME".into(), "ident.example".into()),
            ("HELO".into(), "a b".into()),
            ("SOURCE".into(), "REMOTE".into()),
        ]
    );
    // XFORWARD applies to one message, XCLIENT to the session.
    assert!(messages[1].envelope.xforward.is_empty());
    assert_eq!(messages[1].envelope.xclient.len(), 3);
}

#[tokio::test]
async fn proxy_attribute_errors() {
    let mut h = open(proxy(true)).await;
    ehlo(&mut h).await;
    assert_eq!(say(&mut h, "XCLIENT NAME").await, "501 bad attribute\r\n");
    assert_eq!(say(&mut h, "XCLIENT =x").await, "501 bad attribute\r\n");
    assert_eq!(
        say(&mut h, "XCLIENT SHOE=42").await,
        "501 bad attribute\r\n"
    );
    // At most 16 distinct attributes are read; a repeated one replaces the earlier value.
    let mut any = proxy(true);
    any.xclient = Some(proxy_rules(true, &[], text(220, "again")));
    let mut many = open(any).await;
    let distinct: String = (0..17).map(|i| format!("A{i}=x ")).collect();
    assert_eq!(
        say(&mut many, &format!("XCLIENT {distinct}")).await,
        "501 attribute syntax\r\n"
    );
    let repeated = "NAME=x ".repeat(17);
    assert_eq!(
        say(&mut many, &format!("XCLIENT {repeated}")).await,
        "220 again\r\n"
    );
    say(&mut h, "MAIL FROM:<a@b.test>").await;
    assert_eq!(
        say(&mut h, "XCLIENT NAME=x").await,
        "503 not during mail\r\n"
    );
    // Order of the proxy checks: authorisation first refuses even an empty command.
    let mut p = proxy(false);
    p.check_order.proxy = vec![ProxyCheck::Authorization, ProxyCheck::Syntax];
    let mut h = open(p).await;
    assert_eq!(say(&mut h, "XCLIENT").await, "550 not for you\r\n");
}

/// Whether a recipient in a foreign domain is taken.
async fn relays(h: &mut Harness) -> bool {
    say(h, "RSET").await;
    say(h, "EHLO client.example.org").await;
    assert!(say(h, "MAIL FROM:<a@b.test>").await.starts_with("250 "));
    let answer = say(h, "RCPT TO:<someone@elsewhere.test>").await;
    say(h, "RSET").await;
    answer.starts_with("250 ")
}

fn acting(login: bool) -> SmtpPersona {
    let mut p = proxy(true);
    p.recipients.relay_networks = vec!["10.0.0.0/8".parse().expect("network")];
    if let Some(c) = &mut p.xclient {
        c.effects = Some(XclientEffects {
            login_authenticates: login,
            authorized_networks: Vec::new(),
        });
    }
    p
}

#[tokio::test]
async fn xclient_claims_are_only_recorded_unless_the_persona_lets_them_act() {
    let mut p = acting(true);
    if let Some(c) = &mut p.xclient {
        c.effects = None;
    }
    let mut h = open(p).await;
    for claim in ["XCLIENT LOGIN=alice", "XCLIENT ADDR=10.1.2.3"] {
        say(&mut h, claim).await;
        assert!(!relays(&mut h).await, "{claim}");
    }
}

#[tokio::test]
async fn claimed_logins_and_addresses_decide_relaying() {
    let mut h = open(acting(true)).await;
    assert!(!relays(&mut h).await);
    // A login lasts until the next XCLIENT; only [UNAVAILABLE] names nobody.
    for (claim, taken) in [
        ("XCLIENT LOGIN=alice", true),
        ("XCLIENT NAME=x.test", false),
        ("XCLIENT LOGIN=[TEMPUNAVAIL]", true),
        ("XCLIENT LOGIN=[unavailable]", false),
        // An address stays until another replaces it.
        ("XCLIENT ADDR=10.1.2.3", true),
        ("XCLIENT NAME=y.test", true),
        ("XCLIENT ADDR=192.0.2.9", false),
        ("XCLIENT ADDR=10.1.2.3", true),
        ("XCLIENT ADDR=[UNAVAILABLE]", false),
        ("XCLIENT ADDR=IPV6:2001:db8::7", false),
        // XFORWARD decides nothing.
        ("XFORWARD ADDR=10.1.2.3", false),
    ] {
        say(&mut h, claim).await;
        assert_eq!(relays(&mut h).await, taken, "{claim}");
    }
    // A persona which does not count claimed logins.
    let mut h = open(acting(false)).await;
    say(&mut h, "XCLIENT LOGIN=alice").await;
    assert!(!relays(&mut h).await);
}

#[tokio::test]
async fn a_claimed_login_satisfies_mail_authentication() {
    let mut p = acting(true);
    p.auth.required_for_mail = true;
    let mut h = open(p).await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("530 ")
    );
    say(&mut h, "XCLIENT LOGIN=alice").await;
    ehlo(&mut h).await;
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    send_message_after_mail(&mut h).await;
    let (_, _, sink) = {
        say(&mut h, "QUIT").await;
        h.finish().await
    };
    // The claim is recorded as a claim, never as an authentication.
    let envelope = &sink.messages()[0].envelope;
    assert_eq!(envelope.authenticated_as, None);
    assert_eq!(attrs(&envelope.xclient), [("LOGIN".into(), "alice".into())]);
}

async fn send_message_after_mail(h: &mut Harness) {
    assert!(
        say(h, "RCPT TO:<alice@example.test>")
            .await
            .starts_with("250 ")
    );
    assert!(say(h, "DATA").await.starts_with("354 "));
    assert!(
        say(h, "Subject: t\r\n\r\nbody\r\n.")
            .await
            .starts_with("250 ")
    );
}

#[tokio::test]
async fn a_claimed_address_outside_the_authorised_networks_withdraws_xclient() {
    let mut p = proxy(true);
    for line in ["XCLIENT NAME ADDR", "XFORWARD NAME ADDR"] {
        let line = rsh_proto_smtp::Template::parse(line).expect("template");
        p.ehlo.keywords.plain.push(line);
    }
    if let Some(c) = &mut p.xclient {
        c.effects = Some(XclientEffects {
            login_authenticates: false,
            authorized_networks: vec!["203.0.113.0/24".parse().expect("network")],
        });
    }
    let mut h = open(p).await;
    let announced = |ehlo: &str| (ehlo.contains("XCLIENT"), ehlo.contains("XFORWARD"));
    assert_eq!(announced(&say(&mut h, "EHLO a.test").await), (true, true));
    assert!(
        say(&mut h, "XCLIENT ADDR=203.0.113.200")
            .await
            .starts_with("220 ")
    );
    assert_eq!(announced(&say(&mut h, "EHLO a.test").await), (true, true));
    assert!(
        say(&mut h, "XCLIENT ADDR=192.0.2.9")
            .await
            .starts_with("220 ")
    );
    assert_eq!(announced(&say(&mut h, "EHLO a.test").await), (false, true));
    assert_eq!(say(&mut h, "XCLIENT NAME=x").await, "550 not for you\r\n");
    assert_eq!(say(&mut h, "XCLIENT").await, "501 attribute syntax\r\n");
    assert_eq!(say(&mut h, "XFORWARD NAME=z").await, "250 forwarded\r\n");
    say(&mut h, "MAIL FROM:<a@b.test>").await;
    assert_eq!(
        say(&mut h, "XCLIENT NAME=x").await,
        "503 not during mail\r\n"
    );
}

/// The replies Postfix 3.10.13 gave an authorised proxy (PROVENANCE, "Authorised proxy").
#[tokio::test]
async fn the_captured_persona_refuses_proxy_attributes_as_the_reference_did() {
    let mut p: SmtpPersona = serde_yaml_ng::from_str(include_str!(
        "fixtures/captured-postfix-3.10.13/persona.yaml"
    ))
    .expect("captured persona");
    p.greeting.early_talker_window_ms = 0;
    p.errors.soft_delay_ms = 0;
    p.errors.limit = None;
    for c in [&mut p.xclient, &mut p.xforward] {
        c.as_mut().expect("configured").allowed = true;
    }
    p.validate().expect("authorised persona validates");
    let long = "h".repeat(256);
    let fits = "h".repeat(255);
    let label = "a".repeat(64);
    let pair = "501 5.5.4 Error: attribute=value expected";
    let too_long = "501 5.5.4 Error: attribute value too long";
    let ok = "220 ";
    let done = "250 2.0.0 Ok";
    let bad = |name: &str, value: &str| format!("501 5.5.4 Bad {name} syntax: {value}");
    let unknown = |verb: &str, name: &str| format!("501 5.5.4 Bad {verb} attribute name: {name}");
    let mut cases: Vec<(String, String)> = [
        ("XCLIENT", "501 5.5.4 Syntax: XCLIENT attribute=value..."),
        ("XCLIENT NAME", pair),
        ("XCLIENT NAME=", pair),
        ("XCLIENT PROTO=ESMTP", ok),
        ("XCLIENT NAME=a_b", ok),
        ("XCLIENT NAME=a.123", ok),
        ("XCLIENT NAME=[TEMPUNAVAIL]", ok),
        ("XCLIENT PORT=99999", ok),
        ("XCLIENT PORT=+31", ok),
        ("XCLIENT DESTPORT=[UNAVAILABLE]", ok),
        ("XCLIENT HELO=a..b", ok),
        ("XFORWARD", "501 5.5.4 Syntax: XFORWARD attribute=value..."),
        ("XFORWARD PORT=", pair),
        ("XFORWARD PROTO=zz", done),
        ("XFORWARD source=Remote", done),
        ("XFORWARD NAME=a_b", done),
    ]
    .iter()
    .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
    .collect();
    cases.extend([
        (format!("XCLIENT HELO={fits}"), ok.to_owned()),
        (format!("XCLIENT HELO={long}"), too_long.to_owned()),
        (format!("XCLIENT BOGUS={long}"), too_long.to_owned()),
        ("XCLIENT bogus=1".into(), unknown("XCLIENT", "bogus")),
        ("XFORWARD =x".into(), unknown("XFORWARD", "")),
        ("XCLIENT addr=nonsense".into(), bad("ADDR", "nonsense")),
        ("XCLIENT proto=abc".into(), bad("PROTO", "abc")),
        (
            "XCLIENT PROTO=[UNAVAILABLE]".into(),
            bad("PROTO", "[UNAVAILABLE]"),
        ),
        (
            "XCLIENT ADDR=IPV6:2001:db8::7".into(),
            bad("ADDR", "IPV6:2001:db8::7"),
        ),
        (
            "XCLIENT ADDR=[TEMPUNAVAIL]".into(),
            bad("ADDR", "[TEMPUNAVAIL]"),
        ),
        ("XCLIENT DESTADDR=zz".into(), bad("DESTADDR", "zz")),
        ("XCLIENT PORT=100000".into(), bad("PORT", "100000")),
        ("XCLIENT DESTPORT=x".into(), bad("DESTPORT", "x")),
        ("XCLIENT NAME=a+20b".into(), bad("NAME", "a b")),
        ("XCLIENT NAME=1.2.3.4".into(), bad("NAME", "1.2.3.4")),
        ("XCLIENT NAME=x.example.".into(), bad("NAME", "x.example.")),
        (format!("XCLIENT NAME={label}"), bad("NAME", &label)),
        ("XCLIENT REVERSE_NAME=-x".into(), bad("REVERSE_NAME", "-x")),
        ("XFORWARD NAME=a..b".into(), bad("NAME", "a..b")),
        (
            "XFORWARD SOURCE=[TEMPUNAVAIL]".into(),
            bad("SOURCE", "[TEMPUNAVAIL]"),
        ),
        ("XFORWARD PORT=x".into(), bad("PORT", "x")),
        // How the reference shows a refused value: which characters become `?`, and that a
        // decoded NUL ends the value.
        ("XFORWARD NAME=a+20b".into(), bad("NAME", "a?b")),
        (
            "XFORWARD ADDR=a+20+22+28+29+3B+3C+3E+40+5B+5C+5D+2C+3A+3D+01-".into(),
            bad("ADDR", "a????????[?],:=?-"),
        ),
        (
            "XCLIENT DESTADDR=a+20+22+28+29+3B+3C+3E+40+5B+5C+5D+2C+3A+3D+01-".into(),
            bad("DESTADDR", "a????????[?],:=?-"),
        ),
        ("XFORWARD PORT=a+20+22-".into(), bad("PORT", "a \"-")),
        ("XCLIENT PORT=+C3+A9+80".into(), bad("PORT", "\u{e9}?")),
        ("XCLIENT NAME=a+80-".into(), bad("NAME", "a?-")),
        ("XCLIENT NAME=a+C3+28".into(), bad("NAME", "a?(")),
        ("XFORWARD NAME=a+C2+85b".into(), bad("NAME", "a\u{85}b")),
        ("XCLIENT NAME=+00abc".into(), bad("NAME", "")),
        ("XCLIENT NAME=A+00B".into(), ok.to_owned()),
        ("XFORWARD NAME=a+00-".into(), done.to_owned()),
    ]);
    // Accepted XCLIENT claims are kept between cases, so each gets its own session.
    for (line, expected) in cases {
        let mut h = open(p.clone()).await;
        let answer = say(&mut h, &line).await;
        if expected == ok {
            assert!(answer.starts_with(ok), "{line}: {answer}");
        } else {
            assert_eq!(answer, format!("{expected}\r\n"), "{line}");
        }
    }
}

/// The reference refused input that was there when it accepted the connection, and greeted a
/// client that sent 0.5 ms later (measured inside its container, 20 connections each).
#[tokio::test(start_paused = true)]
async fn the_captured_persona_checks_for_early_input_at_once() {
    let p: SmtpPersona = serde_yaml_ng::from_str(include_str!(
        "fixtures/captured-postfix-3.10.13/persona.yaml"
    ))
    .expect("captured persona");
    let mut h = start(p.clone());
    h.client.send("EHLO eager.test\r\n").await;
    h.client
        .expect("554 5.5.0 Error: SMTP protocol synchronization\r\n")
        .await;
    h.client.expect_closed().await;

    let t0 = tokio::time::Instant::now();
    let mut h = start(p);
    let banner = h.client.read_reply().await;
    assert!(banner.starts_with("220 "), "{banner}");
    assert!(
        t0.elapsed() <= std::time::Duration::from_millis(2),
        "{:?}",
        t0.elapsed()
    );
    h.client.send("QUIT\r\n").await;
    h.client.expect("221 2.0.0 Bye\r\n").await;
}

// ---------------------------------------------------------------------------------------------
// HELO validation
// ---------------------------------------------------------------------------------------------

fn helo_rules(refuse: bool) -> SmtpPersona {
    persona_with(|p| {
        p.helo.validation = Some(HeloValidation {
            max_length: Some(40),
            single_word: true,
            charset: HeloCharset::Hostname,
            require_dot: true,
            validate_literals: true,
            reply: refuse.then(|| text(501, "bad name")),
            ehlo_reply: refuse.then(|| text(501, "bad extended name")),
        });
    })
}

#[tokio::test]
async fn helo_names_are_validated() {
    let mut h = open(helo_rules(true)).await;
    for bad in [
        "two words.example",
        "a-name-that-is-much-too-long-to-be-accepted.example.org",
        "semi;colon.example",
        "nodot",
        "[300.1.2.3]",
        "[192.0.2.1",
        "[IPv6:zz]",
        "[IPv6:192.0.2.1]",
        "[é.é.é]",
    ] {
        assert_eq!(
            say(&mut h, &format!("HELO {bad}")).await,
            "501 bad name\r\n",
            "{bad}"
        );
    }
    assert_eq!(say(&mut h, "EHLO nodot").await, "501 bad extended name\r\n");
    for good in [
        "client_1.example.org",
        "[192.0.2.1]",
        "[IPv6:2001:db8::1]",
        "[ipv6:::1]",
    ] {
        let r = say(&mut h, &format!("HELO {good}")).await;
        assert_eq!(r, "250 mx.example.test\r\n", "{good}");
    }
    let events = done(h).await;
    assert_eq!(anomalies(&events, AnomalyKind::InvalidHeloName), 10);
}

#[tokio::test]
async fn without_a_reply_an_invalid_name_is_only_reported() {
    let mut h = open(helo_rules(false)).await;
    assert_eq!(say(&mut h, "HELO nodot").await, "250 mx.example.test\r\n");
    let events = done(h).await;
    assert_eq!(anomalies(&events, AnomalyKind::InvalidHeloName), 1);
}

// ---------------------------------------------------------------------------------------------
// BDAT after a refused chunk (RFC 3030)
// ---------------------------------------------------------------------------------------------

fn bdat_failed_state() -> SmtpPersona {
    persona_with(|p| {
        p.data.bdat_discarded = Some(text(554, "dropping {chunk_size}"));
        p.mail.after_bdat = Some(text(503, "transfer pending"));
        p.rcpt.after_bdat = Some(text(503, "no more recipients"));
    })
}

#[tokio::test]
async fn a_refused_chunk_leaves_the_transfer_failed_until_it_ends() {
    let mut h = open(bdat_failed_state()).await;
    ehlo(&mut h).await;
    // Refused before MAIL, not LAST: the chunk is consumed, the transfer is failed.
    assert!(
        say(&mut h, "BDAT 4\r\nab")
            .await
            .starts_with("503 5.5.1 Error: need MAIL")
    );
    assert_eq!(
        say(&mut h, "MAIL FROM:<a@b.test>").await,
        "503 transfer pending\r\n"
    );
    assert_eq!(
        say(&mut h, "RCPT TO:<alice@example.test>").await,
        "503 5.5.1 Error: need MAIL command\r\n"
    );
    assert!(say(&mut h, "DATA").await.starts_with("503 "));
    // Further chunks are read and dropped.
    assert_eq!(say(&mut h, "BDAT 6\r\nabcd").await, "554 dropping 6\r\n");
    assert_eq!(say(&mut h, "BDAT 2 LAST\r\n").await, "554 dropping 2\r\n");
    // The failed transfer is over.
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    assert!(say(&mut h, "QUIT").await.starts_with("221 "));
}

#[tokio::test]
async fn rset_ends_a_failed_transfer_and_a_refused_last_chunk_ends_it_at_once() {
    let mut h = open(bdat_failed_state()).await;
    ehlo(&mut h).await;
    say(&mut h, "MAIL FROM:<a@b.test>").await;
    assert!(
        say(&mut h, "BDAT 2\r\n")
            .await
            .starts_with("503 5.5.1 Error: need RCPT")
    );
    assert_eq!(
        say(&mut h, "RCPT TO:<alice@example.test>").await,
        "503 no more recipients\r\n"
    );
    assert!(say(&mut h, "RSET").await.starts_with("250 "));
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    say(&mut h, "RSET").await;
    assert!(say(&mut h, "BDAT 2 LAST\r\n").await.starts_with("503 "));
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
}

#[tokio::test]
async fn without_the_rule_a_refused_chunk_changes_nothing() {
    let mut h = open(persona_with(|_| {})).await;
    ehlo(&mut h).await;
    assert!(say(&mut h, "BDAT 2\r\n").await.starts_with("503 "));
    assert!(
        say(&mut h, "MAIL FROM:<a@b.test>")
            .await
            .starts_with("250 ")
    );
    assert!(
        say(&mut h, "RCPT TO:<alice@example.test>")
            .await
            .starts_with("250 ")
    );
    assert!(say(&mut h, "DATA").await.starts_with("354 "));
}

// ---------------------------------------------------------------------------------------------
// Forbidden lines
// ---------------------------------------------------------------------------------------------

fn forbidding() -> SmtpPersona {
    persona_with(|p| {
        p.custom_commands.clear();
        p.replies.forbidden = Some(ForbiddenCommands {
            verbs: vec!["GET".into(), "POST".into()],
            header_lines: true,
            non_letter_start: true,
            reply: reply("{ code: 221, text: \"go away\", close: true }"),
        });
    })
}

#[tokio::test]
async fn forbidden_lines_are_refused_before_parsing() {
    for line in [
        "get / HTTP/1.1",
        "Post /x HTTP/1.1",
        "Subject: hello",
        "{\"a\":1}",
        "123",
    ] {
        let mut h = open(forbidding()).await;
        ehlo(&mut h).await;
        assert_eq!(say(&mut h, line).await, "221 go away\r\n", "{line}");
        h.client.expect_closed().await;
        let (summary, events, _) = h.finish().await;
        assert_eq!(summary.end_reason, EndReason::PolicyClose);
        assert_eq!(
            anomalies(&events, AnomalyKind::ForbiddenCommand),
            1,
            "{line}"
        );
    }
    // Ordinary commands, unknown ones and an empty line are not affected.
    let mut h = open(forbidding()).await;
    ehlo(&mut h).await;
    assert!(say(&mut h, "NOOP get").await.starts_with("250 "));
    assert!(say(&mut h, "GETX").await.starts_with("502 "));
    assert!(say(&mut h, "").await.starts_with("500 "));
}

#[tokio::test]
async fn proxy_headers_in_a_data_stream_are_not_commands() {
    // A header line inside DATA is message text, not a forbidden command.
    let mut h = open(forbidding()).await;
    ehlo(&mut h).await;
    say(&mut h, "MAIL FROM:<a@b.test>").await;
    say(&mut h, "RCPT TO:<alice@example.test>").await;
    say(&mut h, "DATA").await;
    assert!(
        say(&mut h, "Subject: x\r\n\r\nGET /\r\n.")
            .await
            .starts_with("250 ")
    );
    let events = done(h).await;
    assert_eq!(anomalies(&events, AnomalyKind::ForbiddenCommand), 0);
}
