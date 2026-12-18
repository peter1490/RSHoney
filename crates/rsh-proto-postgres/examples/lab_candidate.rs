//! Lab candidate: serves the engine on a TCP port with a persona, an exchange descriptor and
//! honey accounts, so that the Golden Lab tools (`rsh-lab diff`, `rsh-lab tools`, the
//! `lab_probe` scenarios) can be pointed at it like at the reference.
//!
//! ```text
//! cargo run --example lab_candidate -- --listen 127.0.0.1:18161 \
//!     --persona tests/fixtures/captured-postgres-18.7/persona.yaml \
//!     --exchanges tests/fixtures/captured-postgres-18.7/exchanges.yaml \
//!     --accounts tests/fixtures/captured-postgres-18.7/lab-accounts.yaml \
//!     [--peer 10.231.11.2:40000] [--events]
//! ```
//!
//! `--peer` replaces the client address the engine sees (the reference sees every client as its
//! lab gateway, and error texts carry that address). `--events` prints engine events as JSON
//! lines on stderr. The engine never acts on what it is told; this binary only listens.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
    SystemEnv,
};
use rsh_proto_postgres::{
    PgEvent, PgObserver, PgPersona, PgServices, RecordedResponder, serve_connection,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Accounts {
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    user: String,
    password: String,
}

/// Accepts a known user whose proof the engine verifies against the known password.
struct Honey(BTreeMap<String, String>);

impl AuthPolicy for Honey {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = c.username.clone().unwrap_or_default();
        let d = match (&c.secret, self.0.get(&user)) {
            (CapturedSecret::Plaintext { password }, Some(p)) if p == password => {
                AuthDecision::Accept { principal: user }
            }
            (CapturedSecret::ChallengeResponse { .. }, Some(_)) => {
                AuthDecision::Accept { principal: user }
            }
            _ => AuthDecision::Reject,
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.0.get(username).cloned()
    }
}

struct Printer;

impl PgObserver for Printer {
    fn on_event(&self, conn: &ConnInfo, ev: &PgEvent) {
        if let Ok(j) = serde_json::to_string(ev) {
            eprintln!("{} {j}", conn.session_id);
        }
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:0".into());
    let persona: PgPersona = serde_yaml_ng::from_str(&std::fs::read_to_string(
        arg(&args, "--persona").ok_or("--persona")?,
    )?)?;
    persona.validate()?;
    let responder = RecordedResponder::from_yaml(&std::fs::read_to_string(
        arg(&args, "--exchanges").ok_or("--exchanges")?,
    )?)?;
    let accounts: Accounts = serde_yaml_ng::from_str(&std::fs::read_to_string(
        arg(&args, "--accounts").ok_or("--accounts")?,
    )?)?;
    let honey = Honey(
        accounts
            .accounts
            .into_iter()
            .map(|a| (a.user, a.password))
            .collect(),
    );
    let peer: Option<SocketAddr> = arg(&args, "--peer").map(|p| p.parse()).transpose()?;
    let mut services = PgServices::new(Arc::new(responder)).with_auth_policy(Arc::new(honey));
    if args.iter().any(|a| a == "--events") {
        services = services.with_observer(Arc::new(Printer));
    }
    let services = Arc::new(services);
    let persona = Arc::new(persona);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let local = listener.local_addr()?;
    println!("listening on {local}");
    let counter = AtomicU64::new(0);
    loop {
        let (io, real_peer) = listener.accept().await?;
        let _ = io.set_nodelay(true);
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let conn = ConnInfo {
            peer: peer.unwrap_or(real_peer),
            local,
            decoy_id: "lab-candidate".into(),
            session_id: format!("s{n}"),
            tls: None,
            ..ConnInfo::for_test()
        };
        let (p, s, e) = (persona.clone(), services.clone(), env.clone());
        tokio::spawn(async move {
            let _ = serve_connection(io, conn, p, s, e).await;
        });
    }
}
