//! The penalty the captured submission persona holds against an address that keeps failing to
//! authenticate (`auth.failure_penalty`), timed on the paused tokio clock. The values are
//! Dovecot's as observed behind Postfix (`sub-penalty-*` and the timed probes of the
//! persona's `PROVENANCE.md`).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
};
use rsh_proto_smtp::{
    MemorySink, SmtpHandler, SmtpPersona, SmtpServices, Template, serve_connection,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::Instant;

/// An environment whose monotonic clock is tokio's, so that paused time moves it.
struct Clock(Instant);

impl Env for Clock {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000) + self.0.elapsed()
    }

    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        buf.fill(7);
    }
}

struct OnlyRight;

impl AuthPolicy for OnlyRight {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let good = matches!(&credential.secret, CapturedSecret::Plaintext { password } if password == "right");
        Box::pin(async move {
            if good {
                AuthDecision::Accept {
                    principal: "jsmith".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(
        &self,
        _service: &str,
        _username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        None
    }
}

fn persona() -> SmtpPersona {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-postfix-3.10.13-submission/persona.yaml"
    ))
    .expect("persona");
    let mut p: SmtpPersona = serde_yaml_ng::from_str(&text).expect("parses");
    // Over a plain connection: no TLS is needed to time AUTH.
    p.starttls.required = None;
    p.ehlo
        .keywords
        .plain
        .push(Template::parse("AUTH PLAIN LOGIN CRAM-MD5").expect("keyword"));
    p.validate().expect("validates");
    p
}

struct Client {
    io: BufReader<DuplexStream>,
}

impl Client {
    fn connect(persona: &Arc<SmtpPersona>, services: &Arc<SmtpServices>, env: &Arc<Clock>) -> Self {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let handler = services.clone() as Arc<dyn SmtpHandler>;
        tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            persona.clone(),
            handler,
            env.clone() as Arc<dyn Env>,
        ));
        Self {
            io: BufReader::new(client),
        }
    }

    /// The last line of the next reply.
    async fn reply(&mut self) -> String {
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(120), self.io.read_line(&mut line))
                .await
                .expect("a reply")
                .expect("read");
            assert!(read > 0, "closed");
            if line.get(3..4) == Some(" ") {
                return line;
            }
        }
    }

    /// Sends a line and gives the reply code and the time it took, to the nearest second.
    async fn say(&mut self, line: &str) -> (u16, u64) {
        let start = Instant::now();
        self.io
            .get_mut()
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("send");
        let reply = self.reply().await;
        let code = reply[..3].parse().expect("code");
        (
            code,
            (start.elapsed() + Duration::from_millis(500)).as_secs(),
        )
    }

    /// `AUTH PLAIN` with `password`.
    async fn login(&mut self, password: &str) -> (u16, u64) {
        use base64::Engine as _;
        let response =
            base64::engine::general_purpose::STANDARD.encode(format!("\0jsmith\0{password}"));
        self.say(&format!("AUTH PLAIN {response}")).await
    }
}

async fn session(
    persona: &Arc<SmtpPersona>,
    services: &Arc<SmtpServices>,
    env: &Arc<Clock>,
) -> Client {
    let mut c = Client::connect(persona, services, env);
    assert!(c.reply().await.starts_with("220 "));
    assert_eq!(c.say("EHLO c.example").await.0, 250);
    c
}

fn world() -> (Arc<SmtpPersona>, Arc<SmtpServices>, Arc<Clock>) {
    let services =
        SmtpServices::new(Arc::new(MemorySink::new(1 << 20))).with_auth_policy(Arc::new(OnlyRight));
    (
        Arc::new(persona()),
        Arc::new(services),
        Arc::new(Clock(Instant::now())),
    )
}

#[tokio::test(start_paused = true)]
async fn the_wait_grows_with_the_failures_of_an_address() {
    let (persona, services, env) = world();
    let mut c = session(&persona, &services, &env).await;
    // 2 s is the failure delay; before it come 0, 4 and 8 s of penalty.
    assert_eq!(c.login("wrong0").await, (535, 2));
    assert_eq!(c.login("wrong1").await, (535, 6));
    assert_eq!(c.login("wrong2").await, (535, 10));
    // 15 s of penalty outlasts the 10 s Postfix waits, and counts for nothing.
    assert_eq!(c.login("wrong3").await, (454, 10));
    assert_eq!(c.login("right").await, (454, 10));
    // 15 s after the count was last raised it is forgotten.
    assert_eq!(c.login("right").await, (235, 0));
}

/// A PLAIN response of four empty fields is a failed exchange like any other: it is counted,
/// so the next one outlasts the 10 s Postfix waits.
#[tokio::test(start_paused = true)]
async fn a_response_with_more_fields_is_a_failure_like_any_other() {
    let (persona, services, env) = world();
    let mut c = session(&persona, &services, &env).await;
    assert_eq!(c.say("AUTH PLAIN =").await, (535, 2));
    assert_eq!(c.say("AUTH PLAIN AA==").await, (535, 6));
    assert_eq!(c.say("AUTH PLAIN AAAA").await, (535, 10));
    assert_eq!(c.say("AUTH LOGIN").await, (454, 10));
}

#[tokio::test(start_paused = true)]
async fn an_address_that_authenticates_is_held_nothing_against() {
    let (persona, services, env) = world();
    let mut c = session(&persona, &services, &env).await;
    assert_eq!(c.login("wrong0").await, (535, 2));
    // The right password waits its turn, without the delay of a failure.
    assert_eq!(c.login("right").await, (235, 4));
    let mut next = session(&persona, &services, &env).await;
    assert_eq!(next.login("wrong1").await, (535, 2));
}

#[tokio::test(start_paused = true)]
async fn the_same_password_raises_nothing_more() {
    let (persona, services, env) = world();
    let mut c = session(&persona, &services, &env).await;
    assert_eq!(c.login("wrong").await, (535, 2));
    // Still counted once: 4 s of penalty, not 8.
    for _ in 0..2 {
        assert_eq!(c.login("wrong").await, (535, 6));
    }
    // The one raise is 14 s old: forgotten a second later, and no failure has renewed it.
    assert_eq!(c.login("wrong").await, (535, 6));
    assert_eq!(c.login("wrong").await, (535, 2));
}

#[tokio::test(start_paused = true)]
async fn the_penalty_follows_the_address_to_its_next_connection() {
    let (persona, services, env) = world();
    let mut first = session(&persona, &services, &env).await;
    assert_eq!(first.login("wrong0").await, (535, 2));
    // The wait comes before the first prompt of the next exchange.
    let mut second = session(&persona, &services, &env).await;
    assert_eq!(second.say("AUTH LOGIN").await, (334, 4));
    assert_eq!(second.say("*").await, (501, 0));
    // A command that starts no password exchange is not held back.
    assert_eq!(second.say("AUTH FOO").await.1, 0);
    assert_eq!(second.say("NOOP").await, (250, 0));
}
