//! Interoperability with real MIT Kerberos client tools (`kinit`, `klist`, `kvno`) in a
//! small container (`tests/docker/Dockerfile`, image `rsh-proto-kerberos-mitkrb5:1`), talking
//! to the engine on an ephemeral loopback port over TCP and UDP. Skips cleanly when Docker or
//! the image is missing; never needs the internet at test time.

mod common;

use common::docker::{self, HOST, Server, b64, keytab};
use common::*;
use rsh_proto_kerberos::crypto::Etype;
use rsh_proto_kerberos::events::{CredentialVerdict, HoneytokenUsage, KdcEventKind};

const IMAGE: &str = "rsh-proto-kerberos-mitkrb5:1";

/// Persona B with the datagram amplification bound given in percent.
async fn serve(amplification_percent: u32) -> Server {
    let mut persona = persona_b();
    persona.transport.datagram.max_amplification_percent = Some(amplification_percent);
    docker::serve(persona, directory(), None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_kinit_klist_kvno_against_the_facade() {
    if !docker::image_ready(IMAGE, "tests/docker") {
        return;
    }
    let _lock = docker::container_lock();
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
    kdc = {HOST}:{port}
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
    let out = docker::run(IMAGE, "mit", &script).await;
    let rc = |k: &str| docker::status(&out, k);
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
