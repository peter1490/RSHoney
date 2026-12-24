//! `limits.client_rates`: what the replay of the captured limits (`submission_parity.rs`) does
//! not show.

mod common;

use common::*;
use rsh_proto_smtp::{ClientRates, SmtpEventKind, SmtpPersona};

fn limited() -> SmtpPersona {
    let rates: ClientRates = serde_yaml_ng::from_str(include_str!(
        "fixtures/captured-postfix-3.10.13-submission/rates.yaml"
    ))
    .expect("rates");
    let mut p = postfix();
    p.limits.client_rates = Some(rates);
    p.validate().expect("valid");
    p
}

fn open(persona: SmtpPersona) -> Harness {
    let mut o = Options::new(persona);
    o.conn.tls = Some(tls_summary());
    start_with(o)
}

const REFUSED: &str = "450 4.7.1 Error: too many AUTH commands from";

/// A password offered by a client that is over the rate is refused unheard, and kept.
#[tokio::test]
async fn a_refused_auth_still_records_its_credential() {
    let mut p = limited();
    p.limits
        .client_rates
        .as_mut()
        .expect("rates")
        .auth
        .as_mut()
        .expect("auth")
        .max = 1;
    let mut h = open(p);
    h.client.read_reply().await;
    h.client.send("EHLO client.example\r\n").await;
    h.client.read_reply().await;
    for password in ["first-guess", "second-guess"] {
        let line = b64(format!("\0bob\0{password}").as_bytes());
        h.client.send(&format!("AUTH PLAIN {line}\r\n")).await;
        let reply = h.client.read_reply().await;
        assert_eq!(
            reply.starts_with(REFUSED),
            password == "second-guess",
            "{reply}"
        );
    }
    h.client.send("QUIT\r\n").await;
    h.client.read_reply().await;
    let (summary, events, _) = h.finish().await;
    let passwords: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Credential { credential, .. } => {
                Some(format!("{:?}", credential.secret))
            }
            _ => None,
        })
        .collect();
    assert_eq!(passwords.len(), 2, "{passwords:?}");
    assert!(passwords[1].contains("second-guess"), "{passwords:?}");
    assert_eq!(summary.credentials, 2);
}

/// A client that may send XCLIENT is not limited, as by the reference's `!xclient_allowed`.
#[tokio::test]
async fn an_xclient_host_is_not_limited() {
    let mut p: SmtpPersona = serde_yaml_ng::from_str(include_str!(
        "fixtures/captured-postfix-3.10.13/persona.yaml"
    ))
    .expect("persona");
    p.limits.client_rates = limited().limits.client_rates;
    p.limits
        .client_rates
        .as_mut()
        .expect("rates")
        .auth
        .as_mut()
        .expect("auth")
        .max = 0;
    p.xclient.as_mut().expect("xclient").allowed = true;
    p.validate().expect("valid");
    let mut h = open(p);
    h.client.read_reply().await;
    h.client.send("AUTH FOOBAR\r\n").await;
    let reply = h.client.read_reply().await;
    assert!(!reply.starts_with(REFUSED), "{reply}");
}

/// The 454 of `STARTTLS` and the 421 after a handshake are two replies; a rate of zero makes
/// the first session the one too many.
#[tokio::test]
async fn the_first_session_over_the_tls_rate_is_told_and_closed() {
    let mut p = limited();
    p.limits
        .client_rates
        .as_mut()
        .expect("rates")
        .new_tls_sessions
        .as_mut()
        .expect("tls")
        .max = 0;
    let mut h = start_with(Options::new(p));
    h.client.read_reply().await;
    h.client.send("EHLO client.example\r\n").await;
    h.client.read_reply().await;
    h.client.send("STARTTLS\r\n").await;
    assert!(h.client.read_reply().await.starts_with("220 "));
    let last = h.client.read_reply().await;
    assert!(
        last.starts_with("421 4.7.0 ") && last.contains("too many new TLS sessions"),
        "{last}"
    );
    h.client.expect_closed().await;
}

#[test]
fn the_window_must_have_a_length() {
    let mut p = limited();
    for secs in [0, rsh_proto_smtp::MAX_RATE_WINDOW_SECS + 1] {
        p.limits.client_rates.as_mut().expect("rates").window_secs = secs;
        assert!(p.validate().is_err(), "{secs}");
    }
}
