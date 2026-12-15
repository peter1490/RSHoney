//! Interoperability with real MIT Kerberos client tools (`kinit`, `klist`, `kvno`) in a
//! small container (`tests/docker/Dockerfile`, image `rsh-proto-kerberos-mitkrb5:1`), talking
//! to the engine on an ephemeral loopback port over TCP and UDP. Skips cleanly when Docker or
//! the image is missing; never needs the internet at test time.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_proto_kerberos::crypto::{Etype, Key};
use rsh_proto_kerberos::events::{CredentialVerdict, HoneytokenUsage, KdcEventKind};
use rsh_proto_kerberos::{
    DatagramAction, DecoyState, EventLog, HeuristicTable, KdcDatagram, KdcHandler, KdcServices,
    serve_connection,
};
use tokio::net::{TcpListener, UdpSocket};

const IMAGE: &str = "rsh-proto-kerberos-mitkrb5:1";

fn docker_ready() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "skipping: docker or image {IMAGE} unavailable \
             (docker build -t {IMAGE} crates/rsh-proto-kerberos/tests/docker)"
        );
    }
    ok
}

/// MIT keytab (format 0x0502) with one entry. Test-only writer.
fn keytab(principal: &[&str], realm: &str, kvno: u32, key: &Key) -> Vec<u8> {
    let mut e = Vec::new();
    let counted = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(b);
    };
    e.extend_from_slice(&(principal.len() as u16).to_be_bytes());
    counted(&mut e, realm.as_bytes());
    for c in principal {
        counted(&mut e, c.as_bytes());
    }
    e.extend_from_slice(&1u32.to_be_bytes()); // name type
    e.extend_from_slice(&0u32.to_be_bytes()); // timestamp
    e.push(kvno as u8);
    e.extend_from_slice(&(key.etype().id() as u16).to_be_bytes());
    counted(&mut e, key.bytes());
    e.extend_from_slice(&kvno.to_be_bytes());
    let mut out = vec![0x05, 0x02];
    out.extend_from_slice(&(e.len() as i32).to_be_bytes());
    out.extend_from_slice(&e);
    out
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

struct Server {
    port: u16,
    log: EventLog,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// TCP and UDP on the same loopback port, persona B (real clock), with the datagram
/// amplification bound given in percent.
async fn serve(amplification_percent: u32) -> Server {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::default());
    let mut persona = persona_b();
    persona.transport.datagram.max_amplification_percent = Some(amplification_percent);
    let persona = Arc::new(persona);
    let state = Arc::new(DecoyState::new(
        env.as_ref(),
        &persona,
        HeuristicTable::shipped(),
    ));
    let log = EventLog::new(100_000);
    let services = KdcServices::new(directory(), state).with_observer(Arc::new(log.clone()));
    let handler: Arc<dyn KdcHandler> = Arc::new(services);
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)).await {
            break (tcp, udp);
        }
    };
    let port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut tasks = Vec::new();
    {
        let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
        tasks.push(tokio::spawn(async move {
            while let Ok((stream, peer)) = tcp.accept().await {
                let mut conn = rsh_base::ConnInfo::for_test();
                conn.peer = peer;
                let (p, h, e) = (persona.clone(), handler.clone(), env.clone());
                tokio::spawn(async move {
                    let _ = serve_connection(stream, conn, p, h, e).await;
                });
            }
        }));
    }
    {
        let dg = KdcDatagram::new(persona, handler, env.clone(), "dcy_interop")
            .unwrap_or_else(|e| panic!("{e}"));
        let local = udp.local_addr().unwrap_or_else(|e| panic!("{e}"));
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                for DatagramAction::Send { to, bytes, delay } in dg
                    .handle_datagram(
                        env.monotonic(),
                        peer,
                        local,
                        buf.get(..n).unwrap_or_default(),
                    )
                    .await
                {
                    tokio::time::sleep(delay).await;
                    let _ = udp.send_to(&bytes, to).await;
                }
            }
        }));
    }
    Server { port, log, tasks }
}

async fn run(script: &str) -> (bool, String) {
    let name = format!("rsh-proto-kerberos-mit-{}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &name,
        "--memory",
        "128m",
        "--add-host=host.docker.internal:host-gateway",
        IMAGE,
        script,
    ])
    .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(180), cmd.output()).await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            panic!("container did not finish: {other:?}");
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("{text}");
    (out.status.success(), text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_kinit_klist_kvno_against_the_facade() {
    if !docker_ready() {
        return;
    }
    let srv = serve(300).await;
    let port = srv.port;
    // A second decoy whose UDP replies may not exceed the request: every AS-REP becomes
    // KRB_ERR_RESPONSE_TOO_BIG over UDP, and the client must retry over TCP.
    let tight = serve(100).await;
    let tight_port = tight.port;
    let svc_key = |pw: &str| {
        rsh_proto_kerberos::crypto::string_to_key(
            Etype::Aes256Sha1,
            pw.as_bytes(),
            &salt_of("svc_sql"),
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"))
    };
    let parts = ["MSSQLSvc", SPN_HOST];
    let good_kt = b64(&keytab(&parts, REALM, 5, &svc_key(SPN_PW)));
    let bad_kt = b64(&keytab(
        &parts,
        REALM,
        5,
        &svc_key("not-the-planted-password"),
    ));
    let script = format!(
        r#"
cat > /etc/krb5.conf <<EOF
[libdefaults]
  default_realm = {REALM}
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
  dns_canonicalize_hostname = false
[realms]
  {REALM} = {{
    kdc = host.docker.internal:{port}
  }}
EOF
sed 's/^\[libdefaults\]$/[libdefaults]\n  udp_preference_limit = 1/' /etc/krb5.conf > /etc/krb5-tcp.conf
echo 'wrong-password' | kinit {HONEY_USER} ; echo "RC_WRONG=$?"
echo '{HONEY_PW}' | kinit {HONEY_USER} ; echo "RC_GOOD=$?"
klist -e ; echo "RC_KLIST=$?"
kvno 'MSSQLSvc/{SPN_HOST}' ; echo "RC_KVNO=$?"
echo '{good_kt}' | base64 -d > /tmp/good.keytab
echo '{bad_kt}' | base64 -d > /tmp/bad.keytab
kvno -k /tmp/good.keytab 'MSSQLSvc/{SPN_HOST}' ; echo "RC_KT_GOOD=$?"
kvno -k /tmp/bad.keytab 'MSSQLSvc/{SPN_HOST}' ; echo "RC_KT_BAD=$?"
kvno 'HTTP/intranet.corp.example.org' ; echo "RC_KEYLESS=$?"
sed 's/:{port}$/:{tight_port}/' /etc/krb5.conf > /etc/krb5-tight.conf
KRB5_CONFIG=/etc/krb5-tight.conf KRB5CCNAME=/tmp/tight.cc sh -c "echo '{HONEY_PW}' | kinit {HONEY_USER}" ; echo "RC_FALLBACK=$?"
export KRB5_CONFIG=/etc/krb5-tcp.conf KRB5CCNAME=/tmp/tcp.cc
echo '{HONEY_PW}' | kinit {HONEY_USER} ; echo "RC_TCP_GOOD=$?"
kvno 'MSSQLSvc/{SPN_HOST}' ; echo "RC_TCP_KVNO=$?"
"#
    );
    let (_, out) = run(&script).await;
    for t in srv.tasks.iter().chain(&tight.tasks) {
        t.abort();
    }
    let rc = |k: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(-1)
    };
    assert_ne!(rc("RC_WRONG"), 0, "kinit with a wrong password must fail");
    assert_eq!(
        rc("RC_GOOD"),
        0,
        "kinit with the honey password must succeed"
    );
    assert!(
        out.contains(&format!("krbtgt/{REALM}@{REALM}")),
        "TGT in the cache"
    );
    assert_eq!(rc("RC_KVNO"), 0, "service ticket for the bait SPN");
    assert!(out.contains("kvno = 5"));
    assert_eq!(
        rc("RC_KT_GOOD"),
        0,
        "the planted password's key opens the service ticket"
    );
    assert_ne!(rc("RC_KT_BAD"), 0, "any other key does not");
    assert_ne!(
        rc("RC_KEYLESS"),
        0,
        "no ticket for a service without planted key"
    );

    // Real-client fallback: too-big over UDP, then the same exchange over TCP.
    assert_eq!(
        rc("RC_FALLBACK"),
        0,
        "kinit after the response-too-big fallback"
    );
    let tight_kinds: Vec<KdcEventKind> = tight.log.events().into_iter().map(|e| e.kind).collect();
    let too_big_udp = tight_kinds
        .iter()
        .filter(|k| matches!(k, KdcEventKind::Reply(r) if r.too_big))
        .count();
    let tight_tcp = tight_kinds
        .iter()
        .filter(
            |k| matches!(k, KdcEventKind::Request(r) if r.transport == rsh_base::Transport::Tcp),
        )
        .count();
    let tight_issued = tight_kinds
        .iter()
        .filter(|k| matches!(k, KdcEventKind::TicketIssued(_)))
        .count();
    eprintln!(
        "fallback decoy: {too_big_udp} too-big over UDP, {tight_tcp} requests over TCP, {tight_issued} issued"
    );
    assert!(too_big_udp >= 1 && tight_tcp >= 1 && tight_issued == 1);

    let kinds: Vec<KdcEventKind> = srv.log.events().into_iter().map(|e| e.kind).collect();
    let verdicts: Vec<CredentialVerdict> = kinds
        .iter()
        .filter_map(|k| match k {
            KdcEventKind::Credential(c) => Some(c.verdict),
            _ => None,
        })
        .collect();
    assert!(verdicts.contains(&CredentialVerdict::Wrong), "{verdicts:?}");
    assert!(
        verdicts.contains(&CredentialVerdict::Verified),
        "{verdicts:?}"
    );
    let usages: Vec<HoneytokenUsage> = kinds
        .iter()
        .filter_map(|k| match k {
            KdcEventKind::Honeytoken(h) => Some(h.usage),
            _ => None,
        })
        .collect();
    assert!(usages.contains(&HoneytokenUsage::PasswordUsed));
    assert!(usages.contains(&HoneytokenUsage::ServiceTicketIssued));
    assert_eq!(rc("RC_TCP_GOOD"), 0, "kinit over TCP");
    assert_eq!(rc("RC_TCP_KVNO"), 0, "service ticket over TCP");
    let over = |t: rsh_base::Transport| {
        kinds
            .iter()
            .filter(|k| matches!(k, KdcEventKind::Request(r) if r.transport == t))
            .count()
    };
    let (udp, tcp) = (
        over(rsh_base::Transport::Udp),
        over(rsh_base::Transport::Tcp),
    );
    assert!(udp >= 4 && tcp >= 2, "udp {udp}, tcp {tcp}");
    let too_big = kinds
        .iter()
        .filter(|k| matches!(k, KdcEventKind::Reply(r) if r.too_big))
        .count();
    eprintln!(
        "requests: {udp} over UDP, {tcp} over TCP; replies replaced by response-too-big: {too_big}"
    );
    // Keep the shapes of real-client requests visible in the test log.
    for k in &kinds {
        if let KdcEventKind::Request(r) = k {
            eprintln!("{:?} {}", r.transport, r.shape);
        }
    }
}
