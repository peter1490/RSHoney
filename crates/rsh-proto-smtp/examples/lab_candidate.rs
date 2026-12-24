//! Serves the engine with the persona captured from Postfix 3.10.13 over TCP, the way the lab
//! reference is published, so that `lab_scenarios` and real SMTP clients can be pointed at it.
//!
//! ```text
//! cargo run --example lab_candidate -- --listen 127.0.0.1:18130 \
//!     --cert lab/out/certs/northwind/mail/cert.pem --key lab/out/certs/northwind/mail/key.pem \
//!     [--persona tests/fixtures/captured-postfix-3.10.13/persona.yaml] [--peer-ip 10.231.8.2]
//!     [--local-ip 10.231.8.10] [--local-port 25] [--account NAME:PASSWORD]...
//! cargo run --example lab_candidate -- --check [--persona FILE]
//! ```
//!
//! Run it only while the reference is down (same port). Every client is presented to the
//! engine as the lab gateway, as the reference sees it, and the server as having the
//! reference's own address (it decides which address literals are local). Without `--cert`/`--key` STARTTLS
//! presents a throw-away self-signed certificate for the persona's host name. Accepted
//! messages are kept in memory and dropped. Every password is refused unless `--account` names
//! it (the submission persona is served with `--local-port 587`). `--check` loads and validates the persona, prints
//! a one-line summary and exits (status 1 if it does not load).

#[path = "../tests/parity/scenario.rs"]
mod scenario;
#[path = "../tests/parity/tls.rs"]
mod tls;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, SystemEnv,
};
use rsh_proto_smtp::{MemorySink, SmtpPersona, SmtpServices, serve_connection};
use tokio::net::TcpListener;

/// The captured persona, relative to the crate.
const DEFAULT_PERSONA: &str = "tests/fixtures/captured-postfix-3.10.13/persona.yaml";
/// The lab gateway address the reference sees every client as (lab/refs/postfix-3.10.13).
const GATEWAY_IP: &str = "10.231.8.2";
/// The reference's own address in the lab network.
const SERVER_IP: &str = "10.231.8.10";
/// The accounts given with `--account`; anything else is refused. User names are compared
/// without regard to case, as the captured service does.
struct Accounts(Vec<(String, String)>);

impl Accounts {
    fn password(&self, user: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(u, _)| u.eq_ignore_ascii_case(user))
            .map(|(_, p)| p.as_str())
    }
}

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = credential.username.clone().unwrap_or_default();
        let good = self
            .password(&user)
            .is_some_and(|wanted| match &credential.secret {
                CapturedSecret::Plaintext { password } => password == wanted,
                // The engine has already checked the digest against `known_password`.
                CapturedSecret::ChallengeResponse { .. } => true,
                _ => false,
            });
        let decision = if good {
            AuthDecision::Accept {
                principal: user.to_ascii_lowercase(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { decision })
    }

    fn known_password(&self, _service: &str, user: &str, _domain: Option<&str>) -> Option<String> {
        self.password(user).map(str::to_owned)
    }
}

/// Bytes of accepted mail kept in memory before the oldest messages are dropped.
const SINK_BUDGET: usize = 64 << 20;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn load(path: &str) -> Result<SmtpPersona, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let p: SmtpPersona = serde_yaml_ng::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    p.validate().map_err(|e| format!("{path}: {e}"))?;
    Ok(p)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = arg(&args, "--persona")
        .unwrap_or_else(|| format!("{}/{DEFAULT_PERSONA}", env!("CARGO_MANIFEST_DIR")));
    let persona = match load(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::from(1);
        }
    };
    if args.iter().any(|a| a == "--check") {
        println!(
            "{path}: ok (host {}, {} EHLO keywords before TLS, {} local users)",
            persona.identity.hostname,
            persona.ehlo.keywords.plain.len(),
            persona.recipients.users.as_ref().map_or(0, Vec::len)
        );
        return std::process::ExitCode::SUCCESS;
    }
    let Ok(listen) = arg(&args, "--listen")
        .unwrap_or_else(|| "127.0.0.1:18130".into())
        .parse::<SocketAddr>()
    else {
        eprintln!("--listen HOST:PORT");
        return std::process::ExitCode::from(2);
    };
    let Ok(peer_ip) = arg(&args, "--peer-ip")
        .unwrap_or_else(|| GATEWAY_IP.into())
        .parse::<IpAddr>()
    else {
        eprintln!("--peer-ip ADDRESS");
        return std::process::ExitCode::from(2);
    };
    let Ok(local_ip) = arg(&args, "--local-ip")
        .unwrap_or_else(|| SERVER_IP.into())
        .parse::<IpAddr>()
    else {
        eprintln!("--local-ip ADDRESS");
        return std::process::ExitCode::from(2);
    };
    let tls = match (arg(&args, "--cert"), arg(&args, "--key")) {
        (Some(c), Some(k)) => match tls::ServerTls::from_pem(c.as_ref(), k.as_ref()) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("certificate and key: {e}");
                return std::process::ExitCode::from(2);
            }
        },
        _ => tls::ServerTls::self_signed(&persona.identity.hostname),
    };
    let accounts: Vec<(String, String)> = args
        .windows(2)
        .filter(|w| w.first().is_some_and(|a| a == "--account"))
        .filter_map(|w| w.get(1)?.split_once(':'))
        .map(|(u, p)| (u.to_owned(), p.to_owned()))
        .collect();
    let local_port = arg(&args, "--local-port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(25);
    let services = Arc::new(
        SmtpServices::new(Arc::new(MemorySink::new(SINK_BUDGET)))
            .with_tls(Arc::new(tls))
            .with_auth_policy(Arc::new(Accounts(accounts))),
    );
    let persona = Arc::new(persona);
    let env = Arc::new(SystemEnv::new());
    let listener = match TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {listen}: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    eprintln!("serving {path} on {listen}, clients seen as {peer_ip}");
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        let conn = ConnInfo {
            peer: SocketAddr::new(peer_ip, peer.port()),
            local: SocketAddr::new(local_ip, local_port),
            ..ConnInfo::for_test()
        };
        let persona = Arc::clone(&persona);
        let handler = Arc::clone(&services) as Arc<dyn rsh_proto_smtp::SmtpHandler>;
        let env = Arc::clone(&env) as Arc<dyn rsh_base::Env>;
        tokio::spawn(async move {
            let _ = serve_connection(sock, conn, persona, handler, env).await;
        });
    }
}
