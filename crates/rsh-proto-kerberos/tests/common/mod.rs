//! Shared test toolkit: fixtures, a minimal Kerberos client built on the crate's own codec,
//! and helpers to inspect events.
#![allow(dead_code)]

pub mod docker;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo, Env, TestEnv};
use rsh_proto_kerberos::crypto::{self, Etype, Key};
use rsh_proto_kerberos::der::{DecodeLimits, Decoder, Tolerances};
use rsh_proto_kerberos::events::{KdcEvent, KdcEventKind};
use rsh_proto_kerberos::msg::padata::{self, PaEncTsEnc};
use rsh_proto_kerberos::msg::{
    ApReq, Authenticator, Checksum, EncKdcRepPart, EncTicketPart, EncryptedData, KString, KdcRep,
    KdcReq, KdcReqBody, KerberosFlags, KrbError, Message, PaData, PrincipalName, Ticket, app,
    decode_message,
};
use rsh_proto_kerberos::persona::PacConfig;
use rsh_proto_kerberos::principal::{DirectoryDescriptor, PrincipalDescriptor};
use rsh_proto_kerberos::time::{KerberosTime, TimePrecision};
use rsh_proto_kerberos::{
    DatagramAction, DecoyState, EventLog, HeuristicTable, KdcDatagram, KdcHandler, KdcPersona,
    KdcServices, MemoryPrincipalStore,
};

pub const REALM: &str = "CORP.EXAMPLE.ORG";
pub const HONEY_USER: &str = "backup.operator";
pub const HONEY_PW: &str = "Illustrative-Honey-Pw1!";
pub const ROAST_USER: &str = "legacy.scanner";
pub const ROAST_PW: &str = "Illustrative-Roast-Pw2";
pub const SPN_HOST: &str = "db01.corp.example.org:1433";
pub const SPN_PW: &str = "Illustrative-Kerberoast-Pw3";

pub fn fixture_text(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn persona(name: &str) -> KdcPersona {
    KdcPersona::from_yaml(&fixture_text(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub fn persona_a() -> KdcPersona {
    persona("illustrative-persona-a.yaml")
}

pub fn persona_b() -> KdcPersona {
    persona("illustrative-persona-b.yaml")
}

pub fn directory() -> Arc<MemoryPrincipalStore> {
    Arc::new(
        MemoryPrincipalStore::from_yaml(&fixture_text("illustrative-directory.yaml"))
            .unwrap_or_else(|e| panic!("{e}")),
    )
}

/// A test auth policy: accepts listed principals, knows listed passwords.
#[derive(Default)]
pub struct TestPolicy {
    pub accept: Vec<String>,
    pub passwords: HashMap<String, String>,
}

impl AuthPolicy for TestPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = c.username.clone().unwrap_or_default();
        let ok = self.accept.contains(&user);
        Box::pin(async move {
            if ok {
                AuthDecision::Accept { principal: user }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.passwords.get(username).cloned()
    }
}

/// One decoy: persona, directory, state, event log.
pub struct Decoy {
    pub persona: Arc<KdcPersona>,
    pub env: Arc<TestEnv>,
    pub log: EventLog,
    pub services: KdcServices,
    pub handler: Arc<dyn KdcHandler>,
    pub udp: KdcDatagram,
}

impl Decoy {
    pub fn new(persona: KdcPersona) -> Self {
        Self::build(persona, Arc::new(TestPolicy::default()), 1)
    }

    pub fn with_seed(persona: KdcPersona, seed: u64) -> Self {
        Self::build(persona, Arc::new(TestPolicy::default()), seed)
    }

    pub fn build(persona: KdcPersona, policy: Arc<dyn AuthPolicy>, seed: u64) -> Self {
        Self::over(directory(), persona, policy, seed)
    }

    /// Like `build`, over `principals`.
    pub fn over(
        principals: Arc<MemoryPrincipalStore>,
        persona: KdcPersona,
        policy: Arc<dyn AuthPolicy>,
        seed: u64,
    ) -> Self {
        let env = Arc::new(TestEnv::new(1_767_225_600, seed));
        let persona = Arc::new(persona);
        let state = Arc::new(DecoyState::new(
            env.as_ref(),
            &persona,
            HeuristicTable::shipped(),
        ));
        let log = EventLog::new(100_000);
        let services = KdcServices::new(principals, state)
            .with_observer(Arc::new(log.clone()))
            .with_auth_policy(policy);
        let handler: Arc<dyn KdcHandler> = Arc::new(services.clone());
        let env_dyn: Arc<dyn Env> = env.clone();
        let udp = KdcDatagram::new(persona.clone(), handler.clone(), env_dyn, "dcy_test")
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            persona,
            env,
            log,
            services,
            handler,
            udp,
        }
    }

    pub fn now(&self) -> i64 {
        self.env
            .now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    /// Sends one datagram from `peer`; returns the reply payload, if any.
    pub async fn udp_from(&self, peer: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        // One second per request keeps the tests inside every persona's rate budget.
        self.env.advance(Duration::from_secs(1));
        let acts = self
            .udp
            .handle_datagram(self.env.monotonic(), peer, local(), bytes)
            .await;
        assert!(acts.len() <= 1);
        acts.into_iter()
            .next()
            .map(|DatagramAction::Send { bytes, .. }| bytes)
    }

    /// Sends one datagram from the default test source.
    pub async fn udp(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        self.udp_from(peer(), bytes).await
    }

    pub fn events(&self) -> Vec<KdcEvent> {
        self.log.events()
    }

    pub fn kinds(&self) -> Vec<KdcEventKind> {
        self.events().into_iter().map(|e| e.kind).collect()
    }
}

pub fn peer() -> SocketAddr {
    "192.0.2.10:50123".parse().unwrap_or_else(|e| panic!("{e}"))
}

pub fn local() -> SocketAddr {
    "198.51.100.5:88".parse().unwrap_or_else(|e| panic!("{e}"))
}

pub const CHILD: &str = "CHILD.CORP.EXAMPLE.ORG";
pub const CHANGEPW_PW: &str = "Illustrative-Changepw-Pw4";
pub const TRUST_PW: &str = "Illustrative-Trust-Pw5";

pub fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::from_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

/// The shared directory plus the principals these tests need.
pub fn directory_descriptor() -> DirectoryDescriptor {
    let mut d: DirectoryDescriptor = yaml(&fixture_text("illustrative-directory.yaml"));
    for p in &mut d.principals {
        match p.name.first().map(String::as_str) {
            // The same types the persona generates ticket-granting keys for.
            Some("krbtgt") => p.etypes = vec![Etype::Aes256Sha384, Etype::Aes256Sha1],
            Some("backup.operator") => {
                p.pac = Some(yaml(
                    "{ user_rid: 1105, primary_group_rid: 513, group_rids: [1110, 1111], \
                      extra_sids: [S-1-18-1], full_name: Backup Operator, logon_count: 7, \
                      bad_password_count: 1, user_account_control: 16, \
                      password_last_set: 1700000000 }",
                ));
            }
            _ => {}
        }
    }
    let extra: Vec<PrincipalDescriptor> = yaml(&format!(
        r#"
- {{ name: [kadmin, changepw], name_type: 2, kind: service, state: active, preauth_required: true,
    etypes: [18, 17], kvno: 2,
    bait: {{ role: roastable, honeytoken_id: ht-krb-changepw-01, password: "{CHANGEPW_PW}" }} }}
- {{ name: [krbtgt, {CHILD}], name_type: 2, kind: service, state: active, preauth_required: true,
    etypes: [18, 17], kvno: 4,
    bait: {{ role: roastable, honeytoken_id: ht-krb-trust-01, password: "{TRUST_PW}" }} }}
"#
    ));
    d.principals.extend(extra);
    d
}

pub fn store_of(d: &DirectoryDescriptor) -> Arc<MemoryPrincipalStore> {
    Arc::new(MemoryPrincipalStore::from_descriptor(d).unwrap_or_else(|e| panic!("{e}")))
}

/// A PAC section with every buffer the engine writes.
///
/// UNVERIFIED — not captured from a reference system: invented values.
pub fn pac_config() -> PacConfig {
    yaml(
        r#"
in_tgt: true
in_service_tickets: true
honour_pac_request: true
version: 0
buffers:
  - logon_info
  - client_info
  - upn_dns_info
  - attributes
  - requestor
  - server_checksum
  - kdc_checksum
  - ticket_checksum
  - full_checksum
domain_sid: S-1-5-21-1111111111-2222222222-3333333333
logon_domain_name: CORP
logon_server: DC01
dns_domain_name: corp.example.org
upn_dns_flags: 2
logon:
  user_flags: 0
  group_attributes: 7
  extra_sid_attributes: 7
  logoff_time: 9223372036854775807
  kickoff_time: 9223372036854775807
  password_must_change: 9223372036854775807
  password_can_change_after_secs: 86400
"#,
    )
}

// ---------------------------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------------------------

pub fn salt_of(user: &str) -> Vec<u8> {
    format!("{REALM}{user}").into_bytes()
}

pub fn user_key(e: Etype, password: &str, salt: &[u8]) -> Key {
    crypto::string_to_key(e, password.as_bytes(), salt, None).unwrap_or_else(|e| panic!("{e}"))
}

pub fn name(nt: i32, parts: &[&str]) -> PrincipalName {
    PrincipalName::new(nt, parts)
}

pub fn ktime(unix: i64) -> KerberosTime {
    KerberosTime::format(unix, 0, TimePrecision::Seconds)
}

/// A KDC-REQ body.
pub struct Req {
    pub app_tag: u32,
    pub pvno: i64,
    pub options: u32,
    pub cname: Option<PrincipalName>,
    pub realm: String,
    pub sname: Option<PrincipalName>,
    pub till: i64,
    pub rtime: Option<i64>,
    pub nonce: u32,
    pub etypes: Vec<i32>,
    pub padata: Vec<PaData>,
    pub addresses: Option<Vec<rsh_proto_kerberos::msg::HostAddress>>,
    pub additional_tickets: Option<Vec<Ticket>>,
}

impl Req {
    pub fn as_req(user: &str, etypes: &[i32], now: i64) -> Self {
        Self {
            app_tag: app::AS_REQ,
            pvno: 5,
            options: 0x5000_0000, // forwardable, proxiable
            cname: Some(name(1, &[user])),
            realm: REALM.to_owned(),
            sname: Some(name(2, &["krbtgt", REALM])),
            till: now + 36_000,
            rtime: None,
            nonce: 0x1234_5678,
            etypes: etypes.to_vec(),
            padata: Vec::new(),
            addresses: None,
            additional_tickets: None,
        }
    }

    pub fn body(&self) -> KdcReqBody {
        KdcReqBody {
            kdc_options: KerberosFlags::from_u32(self.options),
            cname: self.cname.clone(),
            realm: KString::general(&self.realm),
            sname: self.sname.clone(),
            from: None,
            till: ktime(self.till),
            rtime: self.rtime.map(ktime),
            nonce: self.nonce,
            etypes: self.etypes.clone(),
            addresses: self.addresses.clone(),
            enc_authorization_data: None,
            additional_tickets: self.additional_tickets.clone(),
            extra: Vec::new(),
            raw: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        KdcReq {
            app_tag: self.app_tag,
            pvno: self.pvno,
            msg_type: i64::from(self.app_tag),
            padata: if self.padata.is_empty() {
                None
            } else {
                Some(self.padata.clone())
            },
            body: self.body(),
            extra: Vec::new(),
        }
        .encode()
    }
}

/// PA-ENC-TIMESTAMP for `key` at `unix`.
pub fn enc_ts(key: &Key, unix: i64, env: &dyn Env) -> PaData {
    let ts = PaEncTsEnc {
        patimestamp: ktime(unix),
        pausec: Some(1234),
    }
    .encode();
    let cipher = crypto::encrypt_with_env(key, 1, &ts, env).unwrap_or_else(|e| panic!("{e}"));
    PaData::new(
        padata::PA_ENC_TIMESTAMP,
        EncryptedData {
            etype: key.etype().id(),
            kvno: None,
            cipher,
            extra: Vec::new(),
        }
        .encode(),
    )
}

pub enum Reply {
    Rep(KdcRep),
    Err(KrbError),
}

impl Reply {
    pub fn error_code(&self) -> Option<i32> {
        match self {
            Reply::Err(e) => Some(e.error_code),
            Reply::Rep(_) => None,
        }
    }

    pub fn rep(self) -> KdcRep {
        match self {
            Reply::Rep(r) => r,
            Reply::Err(e) => panic!(
                "expected a KDC-REP, got error {} {:?}",
                e.error_code, e.e_text
            ),
        }
    }

    pub fn err(self) -> KrbError {
        match self {
            Reply::Err(e) => e,
            Reply::Rep(_) => panic!("expected a KRB-ERROR, got a KDC-REP"),
        }
    }
}

/// Decodes a reply strictly (our own output must be strict DER).
pub fn parse(bytes: &[u8]) -> Reply {
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    match decode_message(&mut dec, bytes) {
        Ok(Message::AsRep(r)) | Ok(Message::TgsRep(r)) => Reply::Rep(r),
        Ok(Message::KrbError(e)) => Reply::Err(e),
        other => panic!("unexpected reply {other:?}"),
    }
}

pub fn decrypt_part(rep: &KdcRep, key: &Key, usage: u32) -> Option<EncKdcRepPart> {
    let pt = crypto::decrypt(key, usage, &rep.enc_part.cipher).ok()?;
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    EncKdcRepPart::decode(&mut dec, &pt).ok()
}

pub fn decrypt_ticket(t: &Ticket, key: &Key) -> Option<EncTicketPart> {
    let pt = crypto::decrypt(key, 2, &t.enc_part.cipher).ok()?;
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    EncTicketPart::decode(&mut dec, &pt).ok()
}

/// A ticket and its session key, as a client holds them.
#[derive(Clone)]
pub struct Creds {
    pub ticket: Ticket,
    pub session: Key,
    pub cname: PrincipalName,
    pub crealm: String,
}

impl Creds {
    pub fn from_rep(rep: &KdcRep, part: &EncKdcRepPart) -> Self {
        Self {
            ticket: rep.ticket.clone(),
            session: part.key.to_key().unwrap_or_else(|| panic!("session key")),
            cname: rep.cname.clone(),
            crealm: String::from_utf8_lossy(&rep.crealm.bytes).into_owned(),
        }
    }
}

/// Options for building a TGS-REQ.
pub struct TgsOpts {
    pub options: u32,
    pub checksum: Option<i32>,
    pub corrupt_checksum: bool,
    pub authenticator_key: Option<Key>,
    pub cname_override: Option<PrincipalName>,
    pub ctime_offset: i64,
    pub extra_padata: Vec<PaData>,
    pub subkey: Option<Key>,
}

impl Default for TgsOpts {
    fn default() -> Self {
        Self {
            options: 0x4000_0000,
            checksum: None,
            corrupt_checksum: false,
            authenticator_key: None,
            cname_override: None,
            ctime_offset: 0,
            extra_padata: Vec::new(),
            subkey: None,
        }
    }
}

/// A TGS-REQ for `sname` presenting `creds`.
pub fn tgs_req(
    creds: &Creds,
    sname: PrincipalName,
    etypes: &[i32],
    now: i64,
    env: &dyn Env,
    o: TgsOpts,
) -> Req {
    let mut req = Req {
        app_tag: app::TGS_REQ,
        pvno: 5,
        options: o.options,
        cname: None,
        realm: REALM.to_owned(),
        sname: Some(sname),
        till: now + 36_000,
        rtime: None,
        nonce: 0x0abc_def1,
        etypes: etypes.to_vec(),
        padata: Vec::new(),
        addresses: None,
        additional_tickets: None,
    };
    let body = req.body().encode();
    let ctype = o
        .checksum
        .unwrap_or_else(|| creds.session.etype().checksum_type());
    let mut sum =
        crypto::checksum(ctype, &creds.session, 6, &body).unwrap_or_else(|_| vec![0u8; 12]);
    if o.corrupt_checksum
        && let Some(b) = sum.first_mut()
    {
        *b ^= 1;
    }
    let auth = Authenticator {
        vno: 5,
        crealm: KString::general(&creds.crealm),
        cname: o
            .cname_override
            .clone()
            .unwrap_or_else(|| creds.cname.clone()),
        cksum: Some(Checksum {
            cksumtype: ctype,
            checksum: sum,
            extra: Vec::new(),
        }),
        cusec: 0,
        ctime: ktime(now + o.ctime_offset),
        subkey: o
            .subkey
            .as_ref()
            .map(rsh_proto_kerberos::msg::EncryptionKey::from_key),
        seq_number: None,
        authorization_data: None,
        extra: Vec::new(),
    };
    let akey = o.authenticator_key.as_ref().unwrap_or(&creds.session);
    let cipher =
        crypto::encrypt_with_env(akey, 7, &auth.encode(), env).unwrap_or_else(|e| panic!("{e}"));
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: KerberosFlags::from_u32(0),
        ticket: creds.ticket.clone(),
        authenticator: EncryptedData {
            etype: akey.etype().id(),
            kvno: None,
            cipher,
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };
    req.padata
        .push(PaData::new(padata::PA_TGS_REQ, ap.encode()));
    req.padata.extend(o.extra_padata);
    req
}

/// Logs in as the honey account and returns its TGT.
pub async fn honey_tgt(d: &Decoy, etypes: &[i32]) -> Creds {
    let e = Etype::from_id(*etypes.first().unwrap_or(&18)).unwrap_or(Etype::Aes256Sha1);
    let key = user_key(e, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, etypes, d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let rep = parse(
        &d.udp(&req.encode())
            .await
            .unwrap_or_else(|| panic!("no reply")),
    )
    .rep();
    let part = decrypt_part(
        &rep,
        &user_key(
            Etype::from_id(rep.enc_part.etype).unwrap_or(e),
            HONEY_PW,
            &salt_of(HONEY_USER),
        ),
        3,
    )
    .unwrap_or_else(|| panic!("AS-REP enc-part does not open with the honey password"));
    Creds::from_rep(&rep, &part)
}

pub fn spn() -> PrincipalName {
    name(2, &["MSSQLSvc", SPN_HOST])
}
