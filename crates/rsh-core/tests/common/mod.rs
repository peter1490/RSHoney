//! Sample events, one per dataset, for the integration tests.
#![allow(dead_code)]

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, TestEnv};
use rsh_core::event::*;
use rsh_core::ids::*;
use rsh_core::{AttackStage, Dataset, Fidelity, ResponseSource, Severity, SourceClass, Timestamp};

pub const SHA_A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
pub const SHA_B: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn ts() -> Timestamp {
    Timestamp::parse("2026-12-14T03:12:44.218Z").unwrap()
}

/// Common block filled with valid identifiers.
pub fn with_common(mut e: Event, env: &TestEnv) -> Event {
    let mut conn = ConnInfo::for_test();
    conn.decoy_id = DecoyId::generate(env).to_string();
    conn.session_id = SessionId::generate(env).to_string();
    e.set_conn(&conn);
    let d = e.decoy_mut();
    d.persona = Some("fw-edge-02".into());
    d.profile = Some("fortinet-fortigate@7.2.4".into());
    d.exposure = Some(rsh_core::ExposureClass::ExternalUnattributed);
    e.rshoney.sensor = Some(SensorBlock {
        id: Some(SensorId::generate(env).to_string()),
        ..Default::default()
    });
    e.rshoney.transaction = Some(TransactionBlock {
        id: Some(TransactionId::generate(env).to_string()),
        sequence: Some(3),
        ..Default::default()
    });
    e.rshoney.actor = Some(ActorBlock {
        id: Some(ActorId::generate(env).to_string()),
        confidence: Some(0.82),
        ..Default::default()
    });
    let r = e.response_mut();
    r.source = Some(ResponseSource::Replica);
    r.fidelity = Some(Fidelity::Exact);
    r.route = Some("GET /remote/login".into());
    let a = e.attribution_mut();
    a.vuln = Some(vec!["CVE-2024-21762".into()]);
    a.stage = Some(Some(AttackStage::Trigger));
    a.technique = Some(vec!["T1190".into()]);
    a.tool = Some(None);
    a.source_class = Some(Some(SourceClass::ExploitSprayer));
    a.confidence = Some(Some(0.95));
    e.rshoney.novelty = Some(0.07);
    e.rshoney.capture = Some(Capture {
        pcap: Some("obj://captures/session.pcapng".into()),
        request_body_sha256: Some(SHA_A.into()),
        ..Default::default()
    });
    e
}

pub fn object(sha: &str) -> ObjectRef {
    ObjectRef {
        sha256: Some(sha.into()),
        size: Some(517),
        ..Default::default()
    }
}

pub fn captured_password() -> CapturedCredential {
    CapturedCredential {
        mechanism: "password".into(),
        username: Some("admin".into()),
        domain: None,
        workstation: Some("KALI".into()),
        secret: CapturedSecret::Plaintext {
            password: "Northwind2023!".into(),
        },
    }
}

/// One payload per dataset.
pub fn payloads(env: &TestEnv) -> Vec<Payload> {
    vec![
        Payload::Connection(ConnectionEvent {
            detail: ConnectionDetail {
                phase: Some(ConnectionPhase::Close),
                close_reason: Some("client_fin".into()),
                engine: Some("rsh-http".into()),
                ..Default::default()
            },
            client_bytes: Some(1200),
            server_bytes: Some(48_000),
            duration_ns: Some(2_500_000_000),
        }),
        Payload::Tls(TlsHandshake {
            tls: Tls {
                version: Some("1.2".into()),
                version_protocol: Some("tls".into()),
                cipher: Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()),
                established: Some(true),
                client: Some(TlsClient {
                    ja3: Some("e7d705a3286e19ea42f587b344ee6865".into()),
                    ja4: Some("t13d1516h2_8daaf6152771_02713d6af862".into()),
                    server_name: Some("vpn.northwind.example".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            detail: Some(TlsDetail {
                client_hello: Some(object(SHA_B)),
                offered_versions: Some(vec!["1.3".into(), "1.2".into()]),
                offered_alpn: Some(vec!["h2".into(), "http/1.1".into()]),
                ..Default::default()
            }),
        }),
        Payload::Http(HttpTransaction {
            http: Http {
                version: Some("1.1".into()),
                request: Some(HttpRequest {
                    method: Some("POST".into()),
                    body: Some(HttpBody {
                        bytes: Some(4096),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                response: Some(HttpResponse {
                    status_code: Some(200),
                    ..Default::default()
                }),
                ..Default::default()
            },
            url: Some(Url {
                original: Some("/remote/hostcheck_validate".into()),
                path: Some("/remote/hostcheck_validate".into()),
                ..Default::default()
            }),
            user_agent: Some(UserAgent {
                original: Some("python-requests/2.31.0".into()),
                ..Default::default()
            }),
            detail: Some(HttpDetail {
                request_headers: Some(vec![HeaderField {
                    name: Some("Host".into()),
                    value: Some("198.51.100.20".into()),
                    ..Default::default()
                }]),
                header_order: Some("Host,User-Agent,Accept-Encoding,Accept,Connection".into()),
                ..Default::default()
            }),
        }),
        Payload::Line(LineCommand {
            line: LineDetail {
                protocol: Some("smtp".into()),
                verb: Some("MAIL".into()),
                argument: Some("FROM:<a@b.example>".into()),
                reply_code: Some(250),
                sequence: Some(2),
                ..Default::default()
            },
            email: Some(Email {
                from: Some(EmailAddresses {
                    address: Some(vec!["a@b.example".into()]),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }),
        Payload::Ssh(SshDetail {
            client_version: Some("SSH-2.0-Go".into()),
            hassh: Some("b5752e36ba6c5979a575e43178908adf".into()),
            kex: Some(SshKexInit {
                kex_algorithms: Some(vec!["curve25519-sha256".into()]),
                raw: Some(object(SHA_A)),
                ..Default::default()
            }),
            channel: Some(SshChannel {
                id: Some(0),
                channel_type: Some("session".into()),
                request: Some("exec".into()),
                ..Default::default()
            }),
            exec: Some(SshExec {
                command: Some("uname -a".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        Payload::Rdp(RdpDetail {
            cookie: Some("mstshash=administr".into()),
            requested_protocols: Some(vec!["ssl".into(), "hybrid".into()]),
            selected_protocol: Some("hybrid".into()),
            ..Default::default()
        }),
        Payload::Smb(SmbDetail {
            dialects_offered: Some(vec!["2.0.2".into(), "3.1.1".into()]),
            dialect: Some("3.1.1".into()),
            command: Some("TREE_CONNECT".into()),
            share: Some("\\\\filesrv-01\\finance".into()),
            status: Some("STATUS_SUCCESS".into()),
            ..Default::default()
        }),
        Payload::Ike(IkeDetail {
            version: Some(1),
            exchange: Some("aggressive".into()),
            initiator_spi: Some("0011223344556677".into()),
            vendor_ids: Some(vec!["4048b7d56ebce88525e7de7f00d6c2d3".into()]),
            ..Default::default()
        }),
        Payload::Snmp(SnmpDetail {
            version: Some("2c".into()),
            pdu: Some("getbulk".into()),
            request_id: Some(-17),
            oids: Some(vec!["1.3.6.1.2.1.1".into()]),
            ..Default::default()
        }),
        Payload::Ldap(LdapDetail {
            operation: Some("search".into()),
            message_id: Some(2),
            base_dn: Some("DC=corp,DC=northwind,DC=example".into()),
            scope: Some("sub".into()),
            filter: Some("(objectClass=user)".into()),
            ..Default::default()
        }),
        Payload::Database(DatabaseDetail {
            system: Some("mysql".into()),
            command: Some("COM_QUERY".into()),
            statement: Some("SELECT @@version".into()),
            ..Default::default()
        }),
        Payload::Dns(Dns {
            id: Some("4242".into()),
            question: Some(DnsQuestion {
                name: Some("c2.attacker.example".into()),
                record_type: Some("A".into()),
                ..Default::default()
            }),
            answers: Some(vec![DnsAnswer {
                name: Some("c2.attacker.example".into()),
                record_type: Some("A".into()),
                ttl: Some(60),
                data: Some("192.0.2.200".into()),
                ..Default::default()
            }]),
            resolved_ip: Some(vec!["192.0.2.200".parse().unwrap()]),
            ..Default::default()
        }),
        Payload::Credential(CredentialAttempt::from_captured(
            "ssh",
            &captured_password(),
            Some(&AuthDecision::Accept {
                principal: "admin".into(),
            }),
        )),
        Payload::Command(CommandExecution {
            process: Process {
                command_line: Some("cat /etc/passwd".into()),
                args: Some(vec!["cat".into(), "/etc/passwd".into()]),
                working_directory: Some("/root".into()),
                exit_code: Some(0),
                ..Default::default()
            },
            detail: Some(CommandDetail {
                interface: Some("cli".into()),
                sequence: Some(4),
                output: Some(object(SHA_B)),
                synthetic: Some(false),
                ..Default::default()
            }),
        }),
        Payload::File(FileArtifact {
            file: File {
                name: Some("x.php".into()),
                size: Some(517),
                hash: Some(Hashes {
                    sha256: Some(SHA_A.into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            artifact: ArtifactDetail {
                id: Some(ArtifactId::generate(env).to_string()),
                origin: Some(ArtifactOrigin::Upload),
                names: Some(vec!["x.php".into()]),
                via: Some("http".into()),
                object: Some(object(SHA_A)),
                ..Default::default()
            },
        }),
        Payload::Outbound(OutboundAttempt {
            target: Endpoint {
                ip: Some("192.0.2.200".parse().unwrap()),
                port: Some(4444),
                ..Default::default()
            },
            url: None,
            detail: OutboundDetail {
                verdict: Some(OutboundVerdict::Sinkholed),
                twin_id: Some("twin-7".into()),
                ..Default::default()
            },
        }),
        Payload::Honeytoken(HoneytokenDetail {
            id: Some(HoneytokenId::generate(env).to_string()),
            kind: Some(HoneytokenKind::Credential),
            action: Some(HoneytokenAction::Tripped),
            planted_decoy: Some(DecoyId::generate(env).to_string()),
            planted_session: Some(SessionId::generate(env).to_string()),
            observed_on: Some("production".into()),
            ..Default::default()
        }),
        Payload::Twin(TwinDetail {
            id: Some("twin-7".into()),
            pool: Some("wordpress-6".into()),
            state: Some(TwinState::Attached),
            dressed: Some(false),
            ..Default::default()
        }),
        Payload::Alert(AlertRaised {
            rule: Some(Rule {
                name: Some("internal-decoy-touched".into()),
                ..Default::default()
            }),
            alert: AlertDetail {
                id: Some(AlertId::generate(env).to_string()),
                severity: Some(Severity::Critical),
                title: Some("SMB session on an internal decoy".into()),
                case_id: Some(CaseId::generate(env).to_string()),
                sessions: Some(vec![SessionId::generate(env).to_string()]),
                actors: Some(vec![ActorId::generate(env).to_string()]),
                ..Default::default()
            },
        }),
        Payload::Anomaly(AnomalyDetail {
            protocol: Some("http".into()),
            code: Some("header_line_too_long".into()),
            offset: Some(8193),
            ..Default::default()
        }),
        Payload::Tunnel(TunnelActivity {
            sensor_id: Some(SensorId::generate(env).to_string()),
            detail: TunnelDetail {
                action: Some(TunnelAction::Heartbeat),
                endpoint: Some("198.51.100.77:51820".into()),
                addresses: Some(3),
                heartbeat: Some(SensorHeartbeat {
                    version: Some(1),
                    sequence: Some(42),
                    clock_unix_ms: Some(1_797_822_764_218),
                    uptime_ms: Some(86_400_000),
                    tunnel_state: Some("up".into()),
                    captured: Some(1_000),
                    forwarded: Some(990),
                    injected: Some(12),
                    drops: Some([("queue_full".to_owned(), 10)].into_iter().collect()),
                    queue_depth: Some(0),
                    ..Default::default()
                }),
                farm_node: Some("farm-01".into()),
                ..Default::default()
            },
        }),
    ]
}

/// One complete event per dataset.
pub fn sample_events() -> Vec<Event> {
    let env = TestEnv::default();
    payloads(&env)
        .into_iter()
        .map(|p| {
            // Connection context first (as the farm does), then the payload: an outbound
            // payload legitimately replaces `destination` with the target.
            let mut e = with_common(Event::new(ts(), p.dataset()), &env);
            e.set_payload(p);
            e
        })
        .collect()
}

pub fn all_datasets() -> &'static [Dataset] {
    Dataset::ALL
}
