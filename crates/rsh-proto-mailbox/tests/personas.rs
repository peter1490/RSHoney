//! Personas and the store seed: strict deserialisation, `validate()`, round trips, and the
//! engines refusing an invalid persona before sending a byte.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_mailbox::{
    ImapPersona, MailboxError, MemoryStore, Pop3Persona, StoreLimits, StoreSeed,
};
use tokio::io::AsyncReadExt;

fn fixture_text(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/illustrative-{name}.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).expect("fixture")
}

#[test]
fn fixtures_parse_validate_and_round_trip() {
    for name in ["imap-a", "imap-b"] {
        let p = imap_persona(name);
        let json = serde_json::to_string(&p).expect("serialise");
        let back: ImapPersona = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back, p, "{name} round-trips");
        back.validate().expect("still valid");
    }
    for name in ["pop3-a", "pop3-b"] {
        let p = pop3_persona(name);
        let json = serde_json::to_string(&p).expect("serialise");
        let back: Pop3Persona = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back, p, "{name} round-trips");
    }
    let s = seed();
    let json = serde_json::to_string(&s).expect("serialise seed");
    let _: StoreSeed = serde_json::from_str(&json).expect("seed round-trips");
}

#[test]
fn unknown_fields_and_placeholders_are_rejected() {
    let text = fixture_text("imap-a");
    let with_field = text.replacen("identity:\n", "bogus_field: 1\nidentity:\n", 1);
    assert!(serde_yaml_ng::from_str::<ImapPersona>(&with_field).is_err());
    let with_nested = text.replacen(
        "  hostname: mail.example.test\n",
        "  hostname: mail.example.test\n  colour: red\n",
        1,
    );
    assert!(serde_yaml_ng::from_str::<ImapPersona>(&with_nested).is_err());
    let bad_placeholder = text.replacen("Mailhost A ready.", "Mailhost {nonexistent} ready.", 1);
    let e =
        serde_yaml_ng::from_str::<ImapPersona>(&bad_placeholder).expect_err("unknown placeholder");
    assert!(e.to_string().contains("nonexistent"), "{e}");
    let pop = fixture_text("pop3-a");
    let bad = pop.replacen("maildrop:\n", "maildrop:\n  surprise: true\n", 1);
    assert!(serde_yaml_ng::from_str::<Pop3Persona>(&bad).is_err());
}

#[test]
fn validate_reports_the_offending_path() {
    let mut p = imap_a();
    p.capabilities.plain.push("AUTH PLAIN".into());
    assert_eq!(p.validate().unwrap_err().path, "capabilities.plain[13]");

    let mut p = imap_a();
    p.commands.authenticated.push("FROBNICATE".into());
    assert_eq!(p.validate().unwrap_err().path, "commands.authenticated");

    let mut p = imap_a();
    p.limits.line_max = 10;
    assert_eq!(p.validate().unwrap_err().path, "limits.line_max");

    let mut p = imap_a();
    p.limits.command_max = 100;
    assert_eq!(p.validate().unwrap_err().path, "limits.command_max");

    let mut p = imap_a();
    p.auth.cram_md5_challenge = None;
    assert_eq!(p.validate().unwrap_err().path, "auth.mechanisms.CRAM-MD5");

    let mut p = imap_a();
    p.auth.login_ok = serde_yaml_ng::from_str("\"BYE nope\"").unwrap();
    let e = p.validate().unwrap_err();
    assert_eq!(e.path, "auth.login_ok");
    assert!(e.reason.contains("tagged"), "{e}");

    let mut p = imap_a();
    p.flags.permanent.push("bad flag".into());
    assert!(p.validate().unwrap_err().path.starts_with("flags["));

    let mut p = imap_a();
    p.timeouts.idle_secs = 0;
    assert_eq!(p.validate().unwrap_err().path, "timeouts.idle_secs");

    let mut p = pop3_a();
    p.limits.line_max = 1;
    assert!(p.validate().is_err());
}

#[test]
fn store_seed_is_checked() {
    let mut s = seed();
    s.delimiter = 'a';
    assert!(MemoryStore::new(&s, StoreLimits::default()).is_err());
    let text = fixture_text("mailbox").replacen("uid: 2\n", "uid: 1\n", 1);
    let dup: StoreSeed = serde_yaml_ng::from_str(&text).expect("parses");
    assert!(
        MemoryStore::new(&dup, StoreLimits::default()).is_err(),
        "duplicate UIDs are refused"
    );
}

#[tokio::test]
async fn engines_refuse_an_invalid_persona_before_any_byte() {
    let rig = Rig::new();
    let mut p = imap_a();
    p.limits.nesting_max = 0;
    let (mut a, b) = tokio::io::duplex(1024);
    let r = rsh_proto_mailbox::imap::serve_connection(
        b,
        ConnInfo::for_test(),
        Arc::new(p),
        Arc::new(rig.services(None)),
        env(),
    )
    .await;
    assert!(
        matches!(r, Err(MailboxError::Persona(ref e)) if e.path == "limits.nesting_max"),
        "{r:?}"
    );
    let mut buf = Vec::new();
    a.read_to_end(&mut buf).await.expect("read");
    assert!(buf.is_empty());

    let mut p = pop3_a();
    p.timeouts.authorization_secs = 0;
    let (mut a, b) = tokio::io::duplex(1024);
    let r = rsh_proto_mailbox::pop3::serve_connection(
        b,
        ConnInfo::for_test(),
        Arc::new(p),
        Arc::new(rig.services(None)),
        env(),
    )
    .await;
    assert!(matches!(r, Err(MailboxError::Persona(_))), "{r:?}");
    let mut buf = Vec::new();
    a.read_to_end(&mut buf).await.expect("read");
    assert!(buf.is_empty());
}
