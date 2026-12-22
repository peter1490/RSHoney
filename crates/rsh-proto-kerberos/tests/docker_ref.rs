//! What the engine writes, judged by independent implementations in the reference container
//! (`tests/docker/ref/Dockerfile`, image `rsh-proto-kerberos-ref:1`): MIT libkrb5 verifies the
//! PAC the way an MIT KDC does and Samba's `ndrdump` decodes it; MIT `kinit`, `kvno` and
//! `kpasswd` drive FAST, the password-change service, PKINIT and a cross-realm referral.
//! Every test skips when the image is missing; none needs the internet.
//!
//! The persona sections added here are UNVERIFIED — not captured from a reference system: they
//! are invented values that exercise the engine.

mod common;

use std::sync::{Arc, Mutex};

use common::docker::{self, Server, b64, keytab, status};
use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_kerberos::crypto::{self, Etype};
use rsh_proto_kerberos::events::{
    CredentialRecord, CredentialVerdict, IssuedKind, KdcEventKind, KpasswdRecord,
};
use rsh_proto_kerberos::persona::{EData, PaHint};
use rsh_proto_kerberos::principal::DirectoryDescriptor;
use rsh_proto_kerberos::{KdcPersona, Outcome, SealedSecrets, TicketStore};

const IMAGE: &str = "rsh-proto-kerberos-ref:1";

fn ready() -> bool {
    docker::image_ready(IMAGE, "tests/docker/ref")
}

/// Persona B with a datagram budget that a handful of client commands stays inside.
fn interop_persona() -> KdcPersona {
    let mut p = persona_b();
    p.transport.datagram.rate.per_source.burst = 200;
    p.transport.datagram.rate.per_source.per_second = 100;
    p
}

fn pac_persona() -> KdcPersona {
    let mut p = interop_persona();
    p.tickets.pac = Some(pac_config());
    p
}

/// Keeps the sealed keys so that the test can give the decoy's ticket-granting keys to the
/// reference implementation.
#[derive(Default)]
struct Capture(Mutex<Option<SealedSecrets>>);

impl TicketStore for Capture {
    fn load_secrets(&self, _decoy_id: &str) -> Option<SealedSecrets> {
        None
    }

    fn save_secrets(&self, _decoy_id: &str, sealed: &SealedSecrets) {
        *self.0.lock().unwrap_or_else(|e| panic!("{e}")) = Some(sealed.clone());
    }
}

impl Capture {
    /// The key of type `etype`, hex: `RSHKDCS1 | instance[8] | count | (etype, len, key)* | tag`.
    fn tgt_key(&self, etype: i32) -> String {
        let sealed = self.0.lock().unwrap_or_else(|e| panic!("{e}"));
        let b = sealed
            .as_ref()
            .unwrap_or_else(|| panic!("not sealed"))
            .as_bytes();
        let mut pos = 17;
        for _ in 0..b[16] {
            let id = i32::from_be_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]]);
            let len = usize::from(b[pos + 4]);
            if id == etype {
                return hex::encode(&b[pos + 5..pos + 5 + len]);
            }
            pos += 5 + len;
        }
        panic!("no key of type {etype}");
    }
}

fn service_key_hex(account: &str, password: &str, etype: Etype) -> String {
    let salt = salt_of(account);
    let key = crypto::string_to_key(etype, password.as_bytes(), &salt, None)
        .unwrap_or_else(|e| panic!("{e}"));
    hex::encode(key.bytes())
}

fn kinds(s: &Server) -> Vec<KdcEventKind> {
    s.log.events().into_iter().map(|e| e.kind).collect()
}

fn credentials(s: &Server) -> Vec<CredentialRecord> {
    kinds(s)
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Credential(c) => Some(*c),
            _ => None,
        })
        .collect()
}

/// The part of `out` between `--- NAME` and the next `---`.
fn section<'a>(out: &'a str, name: &str) -> &'a str {
    out.split(&format!("--- {name}\n"))
        .nth(1)
        .and_then(|s| s.split("\n---").next())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_verifies_the_pac_and_samba_decodes_it() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let capture = Arc::new(Capture::default());
    let srv = docker::serve(
        pac_persona(),
        store_of(&directory_descriptor()),
        Some(capture.clone()),
    )
    .await;
    let tgt_key = capture.tgt_key(20);
    let svc_key = service_key_hex("svc_sql", SPN_PW, Etype::Aes256Sha1);
    let svc = format!("MSSQLSvc/{SPN_HOST}@{REALM}");
    let krbtgt = format!("krbtgt/{REALM}@{REALM}");
    let wrong = "11".repeat(32);
    let script = format!(
        r#"{conf}
echo '{HONEY_PW}' | kinit -c /tmp/cc {HONEY_USER} ; echo "RC_KINIT=$?"
kvno -c /tmp/cc 'MSSQLSvc/{SPN_HOST}' ; echo "RC_KVNO=$?"
klist -e -c /tmp/cc
kref verify-pac /tmp/cc '{svc}' 18 {svc_key} 20 {tgt_key} /tmp/svc.pac ; echo "RC_SVC=$?"
kref verify-pac /tmp/cc '{krbtgt}' 20 {tgt_key} 20 {tgt_key} /tmp/tgt.pac ; echo "RC_TGT=$?"
echo '{HONEY_PW}' | kinit -c /tmp/as.cc -S 'MSSQLSvc/{SPN_HOST}' {HONEY_USER} ; echo "RC_AS_SERVICE=$?"
kref verify-pac /tmp/as.cc '{svc}' 18 {svc_key} 20 {tgt_key} /tmp/as.pac ; echo "RC_AS_PAC=$?"
kref verify-pac /tmp/cc '{svc}' 18 {svc_key} 20 {wrong} /tmp/x.pac ; echo "RC_WRONG_KDC_KEY=$?"
echo '{HONEY_PW}' | kinit -c /tmp/no.cc --no-request-pac {HONEY_USER} ; echo "RC_NOPAC_KINIT=$?"
kref verify-pac /tmp/no.cc '{krbtgt}' 20 {tgt_key} 20 {tgt_key} /tmp/no.pac ; echo "RC_NOPAC=$?"
echo "--- SVC"
ndrdump krb5pac PAC_DATA struct /tmp/svc.pac ; echo "RC_NDR_SVC=$?"
echo "--- TGT"
ndrdump krb5pac PAC_DATA struct /tmp/tgt.pac ; echo "RC_NDR_TGT=$?"
echo "--- END"
"#,
        conf = docker::krb5_conf(REALM, &[(REALM, srv.port, srv.kpasswd_port)]),
    );
    let out = docker::run(IMAGE, "pac", &script).await;
    for k in [
        "RC_KINIT",
        "RC_KVNO",
        "RC_SVC",
        "RC_TGT",
        "RC_AS_SERVICE",
        "RC_AS_PAC",
    ] {
        assert_eq!(status(&out, k), 0, "{k}");
    }
    // The service ticket carries all nine buffers; the TGT has no ticket or full signature.
    assert!(out.contains("types: 1 10 12 17 18 6 7 16 19\nPAC-VERIFIED"));
    assert!(out.contains("types: 1 10 12 17 18 6 7\nPAC-VERIFIED"));
    assert_ne!(
        status(&out, "RC_WRONG_KDC_KEY"),
        0,
        "MIT does check the KDC key"
    );
    // PA-PAC-REQUEST false: the persona honours it, so there is no PAC to verify.
    assert_eq!(status(&out, "RC_NOPAC_KINIT"), 0);
    assert!(out.contains("error: the ticket carries no PAC"));

    assert_eq!(
        status(&out, "RC_NDR_SVC"),
        0,
        "Samba decodes the service ticket's PAC"
    );
    assert_eq!(status(&out, "RC_NDR_TGT"), 0, "Samba decodes the TGT's PAC");
    let decoded = section(&out, "SVC");
    let field = |name: &str, value: &str| {
        let found = decoded.lines().any(|l| {
            l.trim_start().starts_with(name)
                && l.split_once(':')
                    .is_some_and(|(n, v)| n.trim() == name && v.contains(value))
        });
        assert!(found, "{name}: {value} missing from the decoded PAC");
    };
    assert!(decoded.contains("dump OK"));
    field("string", "'backup.operator'");
    field("string", "'Backup Operator'");
    field("string", "'DC01'");
    field("string", "'CORP'");
    field("rid", "1105");
    field("primary_gid", "513");
    field("logon_count", "0x0007");
    field("bad_password_count", "0x0001");
    field("upn_name", "'backup.operator@corp.example.org'");
    field("dns_domain_name", "'corp.example.org'");
    field("samaccountname", "'backup.operator'");
    field("account_name", "'backup.operator'");
    assert!(decoded.contains("S-1-5-21-1111111111-2222222222-3333333333"));
    assert!(decoded.contains("S-1-18-1"));
    for signature in [
        "TICKET_CHECKSUM",
        "FULL_CHECKSUM",
        "SRV_CHECKSUM",
        "KDC_CHECKSUM",
    ] {
        assert!(decoded.contains(signature), "{signature}");
    }

    let issued: Vec<IssuedKind> = kinds(&srv)
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::TicketIssued(t) => Some(t.kind),
            _ => None,
        })
        .collect();
    assert!(issued.len() >= 4, "{issued:?}");
}

/// Persona B with FX-FAST: MIT learns from the enc-pa-rep checksum of the armor ticket that
/// the KDC offers it.
fn fast_persona() -> KdcPersona {
    let mut p = interop_persona();
    p.as_exchange.encrypted_pa_data = Some(yaml(
        "[{ kind: req_enc_pa_rep, pa_type: 149 }, { kind: empty, pa_type: 136 }]",
    ));
    p.fast = Some(yaml(
        r#"
error_padata:
  - { kind: etype_info2, pa_type: 19, etypes: client_order, salt: always, s2kparams: always, omit_if_empty: true }
  - { kind: fx_error, pa_type: 137 }
  - { kind: raw, pa_type: 133, hex: "696c6c757374726174697665" }
preauth_padata:
  - { kind: empty, pa_type: 138 }
reply_padata: []
strengthen_key: true
tgs: true
invalid_armor: ticket_invalid
unsupported_option: bad_option
"#,
    ));
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_kinit_and_kvno_over_fast() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let srv = docker::serve(fast_persona(), store_of(&directory_descriptor()), None).await;
    let script = format!(
        r#"{conf}
echo '{HONEY_PW}' | kinit -c /tmp/armor.cc {HONEY_USER} ; echo "RC_ARMOR=$?"
export KRB5_TRACE=/tmp/trace
echo '{HONEY_PW}' | kinit -T /tmp/armor.cc -c /tmp/fast.cc {HONEY_USER} ; echo "RC_FAST=$?"
echo 'wrong-password' | kinit -T /tmp/armor.cc -c /tmp/bad.cc {HONEY_USER} ; echo "RC_FAST_WRONG=$?"
kvno -c /tmp/fast.cc 'MSSQLSvc/{SPN_HOST}' ; echo "RC_KVNO=$?"
echo "--- TRACE"
cat /tmp/trace
echo "--- END"
"#,
        conf = docker::krb5_conf(REALM, &[(REALM, srv.port, srv.kpasswd_port)]),
    );
    let out = docker::run(IMAGE, "fast", &script).await;
    for k in ["RC_ARMOR", "RC_FAST", "RC_KVNO"] {
        assert_eq!(status(&out, k), 0, "{k}");
    }
    assert_ne!(status(&out, "RC_FAST_WRONG"), 0);
    let trace = section(&out, "TRACE");
    for expected in ["FAST negotiation: available", "Decoding FAST response"] {
        assert!(trace.contains(expected), "no {expected:?} in MIT's trace");
    }

    let fast: Vec<(bool, String)> = kinds(&srv)
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Extension(e) if e.kind == "fast" => Some((e.honoured, e.detail)),
            _ => None,
        })
        .collect();
    assert!(fast.iter().all(|(opened, _)| *opened), "{fast:?}");
    // Two AS round trips per kinit, and the service request.
    assert!(fast.len() >= 4, "{fast:?}");
    assert!(
        fast.iter().any(|(_, d)| d.contains("MSSQLSvc")),
        "MIT armours its TGS request: {fast:?}"
    );
    assert!(
        fast.iter().any(|(_, d)| d.contains("133")),
        "the cookie comes back inside the armor: {fast:?}"
    );
    let challenges: Vec<CredentialVerdict> = credentials(&srv)
        .iter()
        .filter(|c| c.credential.mechanism == "kerberos-pa-encrypted-challenge")
        .map(|c| c.verdict)
        .collect();
    assert_eq!(
        challenges,
        [CredentialVerdict::Verified, CredentialVerdict::Wrong]
    );
}

/// Persona B with an authenticated password-change service answering `change`.
fn kpasswd_persona(change: &str) -> KdcPersona {
    let mut p = interop_persona();
    p.served.kpasswd = true;
    p.kpasswd.change = Some(yaml(change));
    p
}

fn kpasswd_records(s: &Server) -> Vec<KpasswdRecord> {
    kinds(s)
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Kpasswd(r) => Some(r),
            _ => None,
        })
        .collect()
}

/// The plaintext passwords captured from password-change requests, with their account.
fn new_passwords(s: &Server) -> Vec<(String, String)> {
    credentials(s)
        .into_iter()
        .filter(|c| c.verdict == CredentialVerdict::PasswordChange)
        .map(|c| {
            assert_eq!(c.credential.mechanism, "kpasswd-new-password");
            let password = match c.credential.secret {
                CapturedSecret::Plaintext { password } => password,
                other => panic!("{other:?}"),
            };
            (c.credential.username.unwrap_or_default(), password)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_changes_a_password_and_sets_one() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let directory = directory_descriptor();
    let accepting = docker::serve(
        kpasswd_persona(
            "{ result: { code: 0, text: '' }, reply: priv, \
               undecryptable: { code: 1, text: 'illustrative: unreadable' } }",
        ),
        store_of(&directory),
        None,
    )
    .await;
    // The same request refused with a soft error carried in a KRB-ERROR.
    let refusing = docker::serve(
        kpasswd_persona(
            "{ result: { code: 4, text: 'illustrative: too simple' }, reply: error, \
               undecryptable: { code: 1, text: 'illustrative: unreadable' } }",
        ),
        store_of(&directory),
        None,
    )
    .await;
    let script = format!(
        r#"{conf}
printf '%s\n%s\n%s\n' '{HONEY_PW}' 'New-Illustrative-Pw9!' 'New-Illustrative-Pw9!' | kpasswd {HONEY_USER} ; echo "RC_CHANGE=$?"
kref set-password {HONEY_USER} '{HONEY_PW}' 'j.smith@{REALM}' 'Set-Illustrative-Pw8!' ; echo "RC_SET=$?"
{refusing_conf}
printf '%s\n%s\n%s\n' '{HONEY_PW}' 'Short-Pw7!' 'Short-Pw7!' | kpasswd {HONEY_USER} ; echo "RC_REFUSED=$?"
"#,
        conf = docker::krb5_conf(REALM, &[(REALM, accepting.port, accepting.kpasswd_port)]),
        refusing_conf = docker::krb5_conf(REALM, &[(REALM, refusing.port, refusing.kpasswd_port)]),
    );
    let out = docker::run(IMAGE, "kpasswd", &script).await;
    assert_eq!(status(&out, "RC_CHANGE"), 0);
    assert!(out.contains("Password changed."), "MIT accepts the reply");
    assert_eq!(status(&out, "RC_SET"), 0);
    assert!(out.contains("result: 0 ["));
    assert_ne!(status(&out, "RC_REFUSED"), 0);
    assert!(
        out.contains("illustrative: too simple"),
        "MIT reads the result text"
    );

    assert_eq!(
        new_passwords(&accepting),
        [
            (HONEY_USER.to_owned(), "New-Illustrative-Pw9!".to_owned()),
            ("j.smith".to_owned(), "Set-Illustrative-Pw8!".to_owned()),
        ]
    );
    let records = kpasswd_records(&accepting);
    assert_eq!(records.len(), 2, "{records:?}");
    for r in &records {
        assert!(
            r.verified && r.password_captured && r.answered_with_priv,
            "{r:?}"
        );
        assert_eq!(
            r.client.as_deref(),
            Some("backup.operator@CORP.EXAMPLE.ORG")
        );
        assert!(
            r.issued.is_some(),
            "the ticket is traced to its issuance: {r:?}"
        );
    }
    assert_eq!(records[0].version, Some(1));
    assert_eq!(records[0].target, None);
    assert_eq!(records[1].version, Some(0xff80));
    assert_eq!(
        records[1].target.as_deref(),
        Some("j.smith@CORP.EXAMPLE.ORG")
    );

    assert_eq!(
        new_passwords(&refusing),
        [(HONEY_USER.to_owned(), "Short-Pw7!".to_owned())]
    );
    let records = kpasswd_records(&refusing);
    assert!(
        matches!(records.as_slice(), [r] if r.result_code == 4 && !r.answered_with_priv),
        "{records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_pkinit_certificate_is_recorded_and_refused() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let mut persona = interop_persona();
    // Asking for preauthentication again would make MIT sign and send once more, many times.
    persona.as_exchange.pkinit = Some(Outcome::PreauthFailed);
    // MIT offers its certificate when the KDC advertises PA-PK-AS-REQ (16).
    if let Some(spec) = persona.errors.outcomes.get_mut(&Outcome::PreauthRequired)
        && let EData::MethodData { entries } = &mut spec.e_data
    {
        entries.push(PaHint::Empty { pa_type: 16 });
    }
    let srv = docker::serve(persona, store_of(&directory_descriptor()), None).await;
    let script = format!(
        r#"{conf}
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout cakey.pem -out ca.pem -days 2 -subj '/CN=Illustrative CA' 2>/dev/null
printf '[ext]\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=1.3.6.1.5.2.3.4\nsubjectAltName=otherName:1.3.6.1.4.1.311.20.2.3;UTF8:administrator@corp.example.org\n' > ext.cnf
openssl req -newkey rsa:2048 -nodes -keyout key.pem -out user.csr -subj '/CN=backup.operator' 2>/dev/null
openssl x509 -req -in user.csr -CA ca.pem -CAkey cakey.pem -CAcreateserial -out user.pem -days 2 -extfile ext.cnf -extensions ext 2>/dev/null
echo "CERT=$(openssl x509 -in user.pem -outform DER | sha256sum | cut -d' ' -f1)"
KRB5_TRACE=/dev/stdout kinit -X X509_user_identity=FILE:/tmp/user.pem,/tmp/key.pem -X X509_anchors=FILE:/tmp/ca.pem {HONEY_USER} </dev/null ; echo "RC_PKINIT=$?"
"#,
        conf = docker::krb5_conf(REALM, &[(REALM, srv.port, srv.kpasswd_port)]),
    );
    let out = docker::run(IMAGE, "pkinit", &script).await;
    assert_ne!(
        status(&out, "RC_PKINIT"),
        0,
        "the certificate is never accepted"
    );
    let cert = out
        .lines()
        .find_map(|l| l.strip_prefix("CERT="))
        .unwrap_or_default();
    assert_eq!(cert.len(), 64);
    let offered: Vec<CredentialRecord> = credentials(&srv)
        .into_iter()
        .filter(|c| c.verdict == CredentialVerdict::CertificateOffered)
        .collect();
    let first = offered
        .first()
        .unwrap_or_else(|| panic!("no certificate captured"));
    assert_eq!(first.credential.mechanism, "kerberos-pkinit");
    assert_eq!(first.credential.username.as_deref(), Some(HONEY_USER));
    match &first.credential.secret {
        CapturedSecret::PublicKey {
            algorithm,
            fingerprint_sha256,
            ..
        } => {
            assert_eq!(
                fingerprint_sha256, cert,
                "openssl's digest of the same file"
            );
            assert_eq!(algorithm, "x509:1.2.840.113549.1.1.1");
        }
        other => panic!("{other:?}"),
    }
    let named = kinds(&srv).into_iter().find_map(|k| match k {
        KdcEventKind::Extension(e) if e.kind == "pkinit" => Some(e.detail),
        _ => None,
    });
    let named = named.unwrap_or_default();
    assert!(named.contains("CN=backup.operator"), "{named}");
    assert!(named.contains("CN=Illustrative CA"), "{named}");
    assert!(named.contains("administrator@corp.example.org"), "{named}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_follows_a_cross_realm_referral() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let mut parent = interop_persona();
    parent.tgs_exchange.referrals = yaml(&format!(
        "[{{ domain: child.corp.example.org, realm: {CHILD} }}]"
    ));
    let parent = docker::serve(parent, store_of(&directory_descriptor()), None).await;
    // The child realm has no share of the trust key: it can only record what arrives.
    let mut child = interop_persona();
    child.realm.name = CHILD.to_owned();
    let child_directory: DirectoryDescriptor = yaml(&format!(
        "{{ realm: {CHILD}, principals: [ {{ name: [krbtgt, {CHILD}], name_type: 2, \
          kind: ticket_granting, state: active, preauth_required: true, etypes: [20, 18], \
          kvno: 2 }} ] }}"
    ));
    let child = docker::serve(child, store_of(&child_directory), None).await;
    let trust_key = crypto::string_to_key(
        Etype::Aes256Sha1,
        TRUST_PW.as_bytes(),
        format!("{REALM}krbtgt{CHILD}").as_bytes(),
        None,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let trust_keytab = b64(&keytab(&["krbtgt", CHILD], REALM, 4, &trust_key));
    let script = format!(
        r#"{conf}
echo '{HONEY_PW}' | kinit {HONEY_USER} ; echo "RC_KINIT=$?"
echo '{trust_keytab}' | base64 -d > /tmp/trust.keytab
kvno -k /tmp/trust.keytab 'krbtgt/{CHILD}@{REALM}' ; echo "RC_TRUST=$?"
kdestroy
echo '{HONEY_PW}' | kinit {HONEY_USER} ; echo "RC_KINIT2=$?"
KRB5_TRACE=/dev/stdout kvno 'host/db02.child.corp.example.org' ; echo "RC_REFERRED=$?"
"#,
        conf = docker::krb5_conf(
            REALM,
            &[
                (REALM, parent.port, parent.kpasswd_port),
                (CHILD, child.port, child.kpasswd_port),
            ]
        ),
    );
    let out = docker::run(IMAGE, "referral", &script).await;
    assert_eq!(status(&out, "RC_KINIT"), 0);
    assert_eq!(
        status(&out, "RC_TRUST"),
        0,
        "the planted trust key opens the referral ticket"
    );
    assert_eq!(status(&out, "RC_KINIT2"), 0);
    assert_ne!(
        status(&out, "RC_REFERRED"),
        0,
        "the other realm does not take it"
    );
    assert!(
        out.contains(&format!("krbtgt/{CHILD}@{REALM}")),
        "MIT holds the referral ticket"
    );

    let referred: Vec<String> = kinds(&parent)
        .into_iter()
        .filter_map(|k| match k {
            KdcEventKind::Extension(e) if e.kind == "cross_realm_referral" => Some(e.detail),
            _ => None,
        })
        .collect();
    assert!(
        referred
            .iter()
            .any(|d| d.contains("db02.child.corp.example.org")),
        "{referred:?}"
    );
    assert!(
        kinds(&parent)
            .iter()
            .any(|k| matches!(k, KdcEventKind::TicketIssued(t) if t.kind == IssuedKind::Referral))
    );
    // MIT went on to the child KDC with the ticket it was given.
    assert!(
        kinds(&child).iter().any(|k| matches!(
            k,
            KdcEventKind::TicketPresented(p)
                if !p.verified && p.sname.contains("krbtgt/CHILD")
        )),
        "{:?}",
        kinds(&child)
    );
}

/// What MIT's client tools report for each way of asking for the password-change ticket. The
/// same steps run against an MIT KDC and against the engine.
fn changepw_steps() -> String {
    format!(
        r#"
export TZ=UTC0 KRB5_TRACE=/tmp/trace
seconds() {{ date -u -D '%m/%d/%y %H:%M:%S' -d "$1" +%s; }}
step() {{
  n=$1; shift
  : > /tmp/trace; rm -f /tmp/cc
  "$@" >/tmp/out 2>&1; rc=$?
  err=; life=
  if [ $rc != 0 ]; then
    e=$(grep -oE '(Received error from KDC|TGS request result): -[0-9]+' /tmp/trace | tail -n 1 | grep -oE -e '-[0-9]+$')
    [ -n "$e" ] && err=$((e + 1765328384))
    rc=1
  fi
  if [ -f /tmp/cc ]; then
    set -- $(klist -c /tmp/cc | grep 'kadmin/changepw@')
    [ $# -ge 5 ] && life=$(($(seconds "$3 $4") - $(seconds "$1 $2")))
  fi
  echo "STEP $n rc=$rc err=$err life=$life"
}}
step as_changepw sh -c "echo '{HONEY_PW}' | kinit -c /tmp/cc -S kadmin/changepw {HONEY_USER}"
step tgt sh -c "echo '{HONEY_PW}' | kinit -c /tmp/tgt {HONEY_USER}"
step tgs_changepw kvno -c /tmp/tgt kadmin/changepw
step tgs_service kvno -c /tmp/tgt 'MSSQLSvc/{SPN_HOST}'
step expired_changepw sh -c "echo '{STALE_PW}' | kinit -c /tmp/cc -S kadmin/changepw {STALE_USER}"
rm -f /tmp/cc; : > /tmp/trace
echo '{STALE_PW}' | kinit -c /tmp/cc {STALE_USER} >/tmp/out 2>&1; rc=$?
echo "STEP expired_tgt rc=$rc told=$(grep -q -e -1765328361 /tmp/trace && echo expired) prompted=$(grep -c 'You must change it now' /tmp/out)"
step expired_kpasswd sh -c "printf '%s\\n%s\\n%s\\n' '{STALE_PW}' 'Fresh-Illustrative-Pw7!' 'Fresh-Illustrative-Pw7!' | kpasswd {STALE_USER}"
echo "STEP changed=$(grep -c 'Password changed' /tmp/out)"
"#
    )
}

const STALE_USER: &str = "stale.honey";
const STALE_PW: &str = "Illustrative-Stale-Pw6";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mit_kdc_and_the_engine_agree_on_the_password_change_ticket() {
    if !ready() {
        return;
    }
    let _lock = docker::container_lock();
    let mit = format!(
        r#"
command -v krb5kdc >/dev/null || {{ echo NOKDC; exit 0; }}
{conf}
export KRB5_KDC_PROFILE=/tmp/kdc.conf
cat > /tmp/kdc.conf <<EOF
[realms]
  {REALM} = {{
    database_name = /tmp/principal
    key_stash_file = /tmp/stash
    acl_file = /tmp/acl
  }}
EOF
: > /tmp/acl
kdb5_util create -r {REALM} -s -P illustrative-master >/dev/null 2>&1
kadmin.local -q "addprinc +requires_preauth -pw {HONEY_PW} {HONEY_USER}" >/dev/null 2>&1
kadmin.local -q "addprinc +requires_preauth -pw {STALE_PW} {STALE_USER}" >/dev/null 2>&1
kadmin.local -q 'modprinc -pwexpire "1/1/2020 00:00:00 GMT" {STALE_USER}' >/dev/null 2>&1
kadmin.local -q "addprinc -randkey MSSQLSvc/{SPN_HOST}" >/dev/null 2>&1
krb5kdc; kadmind; sleep 1
{steps}"#,
        conf = docker::krb5_conf(REALM, &[(REALM, 88, 464)]).replace(docker::HOST, "127.0.0.1"),
        steps = changepw_steps(),
    );
    let reference = docker::run_isolated(IMAGE, "mitkdc", &mit).await;
    if reference.contains("NOKDC") {
        eprintln!(
            "skipping: {IMAGE} has no KDC \
             (docker build -t {IMAGE} crates/rsh-proto-kerberos/tests/docker/ref)"
        );
        return;
    }

    let mut persona = kpasswd_persona(
        "{ result: { code: 0, text: '' }, reply: priv, \
           undecryptable: { code: 1, text: 'illustrative: unreadable' } }",
    );
    persona.kpasswd.ticket = yaml("{ tgs: policy, expired_password: true, lifetime_secs: 300 }");
    let mut directory = directory_descriptor();
    directory.principals.push(yaml(&format!(
        "{{ name: [{STALE_USER}], name_type: 1, kind: user, state: password_expired, \
            preauth_required: true, etypes: [18, 17], kvno: 1, bait: {{ role: honey_account, \
            honeytoken_id: ht-krb-stale-01, password: {STALE_PW} }} }}"
    )));
    let srv = docker::serve(persona, store_of(&directory), None).await;
    let script = format!(
        "{}{}",
        docker::krb5_conf(REALM, &[(REALM, srv.port, srv.kpasswd_port)]),
        changepw_steps()
    );
    let ours = docker::run(IMAGE, "changepw", &script).await;

    let steps = |out: &str| -> Vec<String> {
        out.lines()
            .filter(|l| l.starts_with("STEP "))
            .map(str::to_owned)
            .collect()
    };
    let reference = steps(&reference);
    assert_eq!(reference.len(), 8, "{reference:#?}");
    // The reference really did the things the persona settings describe.
    assert!(
        reference[0].ends_with("rc=0 err= life=300"),
        "{reference:#?}"
    );
    assert!(reference[2].contains("rc=1 err=12"), "{reference:#?}");
    assert!(
        reference[4].ends_with("rc=0 err= life=300"),
        "{reference:#?}"
    );
    assert_eq!(reference[7], "STEP changed=1", "{reference:#?}");
    assert_eq!(steps(&ours), reference);
    assert_eq!(
        new_passwords(&srv),
        [(STALE_USER.to_owned(), "Fresh-Illustrative-Pw7!".to_owned())]
    );
}
