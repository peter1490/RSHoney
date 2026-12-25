# rsh-core

Shared vocabulary of the RSHoney integration crates: the farm, workers, store, admin API and
world builder all speak it. Protocol engines do **not** depend on it: they emit their own typed
events, and the integration crates adapt them into `rsh_core::Event`.

Depends only on `rsh-base` and light external crates (serde, schemars, ed25519-dalek, hmac/sha2,
time, uuid). `#![forbid(unsafe_code)]`, no I/O, no global clock or RNG: time and randomness come
from `rsh_base::Env`.

| Module | What it holds |
|---|---|
| `ids` | Typed, prefixed, time-sortable IDs (`dcy_`, `prs_`, `sns_`, `ses_`, `txn_`, `act_`, `cmp_`, `art_`, `tok_`, `alr_`, `cas_`), ordered within a millisecond by the clock's fraction; `IdGenerator` for strictly increasing IDs |
| `event` | The event envelope (ECS names plus `rshoney.*`), typed per-dataset payloads, the flat projection |
| `schema` | JSON Schema generation (`schemas/event.schema.json`) and field-path listing |
| `persona` | Typed persona fact sheet, YAML loading with precise errors, dotted-path facts, consistency checker and consistency rules given as data |
| `fleet` | Desired state (decoys, sensors, farm nodes, twin pools), validation, the kill list, ed25519 signing |
| `ports` | Object-safe async traits `EventSink`, `ObjectStore`, `ActorStateStore` (with optional revisions and compare-and-swap), `SecretBox`, plus in-memory doubles |
| `ocsf` | OCSF exporter driven by the mapping table (`schemas/ocsf-mapping.yaml`; `data/ocsf-mapping.yaml` is generated from it) |
| `vocab` | `Severity` (docs/05 §6), `SourceClass` (docs/06 §4.4), `ResponseSource`, `Fidelity`, `AttackStage`, `ExposureClass` |
| `timestamp`, `digest`, `profile_ref` | `Timestamp` (UTC, canonical RFC 3339), `Sha256Digest`, `ProfileRef` (`name@version`) |

## Public API sketch

```rust
// IDs: `<prefix>_<26 lower-case Crockford base32 chars>`, a UUIDv7 in TypeID layout.
let decoy = DecoyId::generate(env);              // time (to ~244 ns) from env.now(), randomness from env
let parsed: DecoyId = "dcy_01h455vb4pex5vsknk084sn02q".parse()?;  // strict: prefix, v7, variant
let any: AnyId = text.parse()?;                  // any of the 11 kinds
decoy.created_at(); decoy.uuid(); decoy.cast::<kind::Persona>();
static IDS: IdGenerator = IdGenerator::new();   // RFC 9562 method 2: strictly increasing,
let s: SessionId = IDS.generate(env);           // also within one millisecond or a clock step back
let s = SessionId::generate_with(&IDS, env);

// OCSF export (redacted view; the credential secret is never exported).
let exporter = OcsfExporter::bundled(OcsfOptions::default())?;  // or OcsfExporter::new(&OcsfMapping::from_yaml_str(y)?, opts)
match exporter.export(&event) { OcsfExport::Event(obj) => {}, OcsfExport::Skipped(why) => {} }
let v: Option<serde_json::Value> = exporter.export_value(&event);

// Events.
let mut e = Event::from_payload(Timestamp::now(env), Payload::Ssh(detail)); // sets dataset, kind, category, type, protocol
e.set_conn(&conn_info);                          // endpoints, transport, TLS summary, decoy and session IDs
e.attribution_mut().vuln = Some(vec!["CVE-2024-3400".into()]);
let payload: Option<Payload> = e.payload();      // typed view back
let issues: Vec<Issue> = e.validate();           // IDs, units, CVE/ATT&CK shapes, digests, clear secrets
e.seal_secrets(&*secret_box).await?;             // credential secret -> SecretField::Sealed
let row: FlatRow = e.to_flat_row();              // one value per `event::columns()` entry
let e = Event::from_json_slice(bytes, &EventLimits::default())?; // bounded, error carries the JSON path
let json: serde_json::Value = e.to_json_value(); // unknown fields preserved

// Credentials.
let attempt = CredentialAttempt::from_captured("ssh", &captured, Some(&decision));
let back: Option<CapturedCredential> = attempt.to_captured();

// Schema.
let schema: serde_json::Value = rsh_core::schema::event_schema();
let paths: Vec<String> = rsh_core::schema::field_paths(&schema);

// Personas.
let persona = Persona::from_yaml_str(text)?;     // PersonaError::Parse { path, line, column, .. }
let findings: Vec<Finding> = persona::check(&persona, now);
let facts = persona.facts_at(env);               // serde_json::Value tree
persona::lookup(&facts, "host.fqdn");            // Option<&Value>

// Fleet.
let issues: Vec<FleetIssue> = desired.validate(now);
let doc: SignedDocument = desired.sign(&signing_key, &key_id_for(&signing_key.verifying_key()))?;
let desired = DesiredState::verify(&doc, &trusted_keys)?;   // kind-bound, strict ed25519

// Ports (all return rsh_base::BoxFuture, usable as Arc<dyn Trait>).
trait EventSink       { fn publish(&self, &Event) -> Result<(), PortError>; }
trait ObjectStore     { fn put(&self, Bytes) -> StoredObject; fn get(&self, &Sha256Digest) -> Option<Bytes>; fn exists(..) -> bool; }
trait ActorStateStore { fn get(ns, key) -> Option<Bytes>; fn put(ns, key, Bytes, ttl: Option<Duration>); fn delete(ns, key); fn keys(ns, limit) -> Vec<String>;
                        // optional (defaults refuse with PortError::Invalid(REVISIONS_UNSUPPORTED)):
                        fn supports_revisions() -> bool; fn get_revisioned(ns, key) -> Option<Revisioned>;
                        fn compare_and_swap(ns, key, expected: Option<u64>, Bytes, ttl) -> SwapOutcome;
                        fn delete_if_revision(ns, key, expected: u64) -> SwapOutcome; }
trait SecretBox       { fn seal(context, &[u8]) -> SealedSecret; fn open(context, &SealedSecret) -> Vec<u8>; fn keyed_hash(context, &[u8]) -> String; }
```

## Event model

One `Event` struct mirrors the JSON document of docs/06 §2: ECS field sets at the top
(`@timestamp`, `event`, `source`, `destination`, `network`, `related`, `tls`, `http`, `url`,
`user_agent`, `user`, `dns`, `process`, `file`, `email`, `rule`) and RSHoney's own block under
`rshoney`. The common `rshoney` sub-blocks are `decoy {id, persona, profile, exposure}`, `sensor`,
`session`, `transaction`, `actor {id, confidence}`, `response {source, fidelity, route}`,
`attribution {vuln[], stage, technique[], tool, source_class, confidence}`, `novelty` and
`capture {pcap, request_body_sha256, response_body_sha256, keylog}`. Each dataset adds its
detail block (`rshoney.ssh`, `rshoney.credential`…).

Wire rules:

- **Unknown fields survive.** Every object has a flattened `extra` map, at every level, so a
  newer producer's fields round-trip through an older consumer.
- **Lossless round trip** of the docs/06 §2 example (`tests/docs_example.rs`), with these
  normalisations: an explicit `null` on an optional field reads as absent, except in
  `rshoney.attribution`, where `null` means "evaluated, nothing found" and is kept (tri-state:
  absent / null / value); timestamps are rewritten in canonical form (`Z`, 0/3/6/9 fraction
  digits); IP addresses in canonical spelling. `[]` and an absent array stay distinct.
- **ID references are plain strings on the wire**, checked by `Event::validate()`, so an event
  with a malformed ID is still readable and reported rather than dropped.
- **Credential secrets** sit in `rshoney.credential.secret` as `{"state": "clear" | "sealed" |
  "redacted"}`. Workers seal them through `SecretBox` before publishing (field-level encryption);
  `secret_hash` is a keyed hash for correlation. The flat row and `event_json` never carry a
  clear secret.
- Closed vocabularies (ours: severity, source class, stage, response source, fidelity…) reject
  unknown values; ECS vocabularies (`event.kind`, `event.category`, `event.type`,
  `event.outcome`) are open and keep unknown values.

### Datasets

<!-- datasets:begin -->
| `event.dataset` | What it records | Detail section | `event.kind` | `event.category` |
|---|---|---|---|---|
| `rshoney.connection` | Connection opened or closed. | `rshoney.connection` | `event` | `network` |
| `rshoney.tls` | TLS handshake. | `tls` | `event` | `network` |
| `rshoney.http` | HTTP transaction. | `http` | `event` | `network`, `web` |
| `rshoney.line` | One command of a line protocol (SMTP, FTP, POP3, IMAP, Telnet). | `rshoney.line` | `event` | `network` |
| `rshoney.ssh` | SSH key exchange, authentication step, channel or exec. | `rshoney.ssh` | `event` | `network` |
| `rshoney.rdp` | RDP negotiation and connection. | `rshoney.rdp` | `event` | `network` |
| `rshoney.smb` | SMB negotiation, session, tree and file operations. | `rshoney.smb` | `event` | `network` |
| `rshoney.ike` | IKE / IPsec negotiation. | `rshoney.ike` | `event` | `network` |
| `rshoney.snmp` | SNMP request. | `rshoney.snmp` | `event` | `network` |
| `rshoney.ldap` | LDAP operation. | `rshoney.ldap` | `event` | `network` |
| `rshoney.db` | Database protocol command (MySQL, PostgreSQL, TDS, Redis…). | `rshoney.db` | `event` | `database`, `network` |
| `rshoney.dns` | DNS query. | `dns` | `event` | `network` |
| `rshoney.credential` | Credential attempt. | `rshoney.credential` | `event` | `authentication` |
| `rshoney.command` | Command in a shell, CLI or webshell. | `process` | `event` | `process` |
| `rshoney.file` | File artifact (upload or fetch). | `file` | `event` | `file` |
| `rshoney.outbound` | Outbound attempt from a twin. | `rshoney.outbound` | `event` | `network` |
| `rshoney.honeytoken` | Honeytoken emitted or tripped. | `rshoney.honeytoken` | `event` | `threat` |
| `rshoney.twin` | Twin lifecycle. | `rshoney.twin` | `state` | `host` |
| `rshoney.alert` | Alert raised. | `rshoney.alert` | `alert` | `intrusion_detection` |
| `rshoney.anomaly` | Protocol anomaly. | `rshoney.anomaly` | `event` | `network` |
| `rshoney.tunnel` | Sensor tunnel and decoy address lifecycle: sensors authorised, up, down, roamed, revoked, heartbeats, address conflicts, decoy hosts started and stopped. | `rshoney.tunnel` | `event` | `network` |
<!-- datasets:end -->

## Flat projection

`event::columns()` is the static, ordered column list the store crate derives its DDL from;
`Event::to_flat_row()` returns one value per column in that order. Columns are append-only.
`StringArray` columns are never null (empty when absent). The last column, `event_json`, keeps
the whole event, so nothing without a column of its own is lost.

<!-- columns:begin -->
| # | Column | Type | Null | Low card. | Source | Description |
|---|---|---|---|---|---|---|
| 1 | `timestamp` | Timestamp |  |  | `@timestamp` | When the activity happened (UTC). |
| 2 | `event_id` | String | yes |  | `event.id` | Unique event identifier. |
| 3 | `event_dataset` | String |  | yes | `event.dataset` | Dataset (payload type). |
| 4 | `event_kind` | String | yes | yes | `event.kind` | ECS kind. |
| 5 | `event_category` | StringArray |  | yes | `event.category` | ECS categories. |
| 6 | `event_type` | StringArray |  | yes | `event.type` | ECS types. |
| 7 | `event_action` | String | yes | yes | `event.action` | Action. |
| 8 | `event_outcome` | String | yes | yes | `event.outcome` | Outcome. |
| 9 | `event_severity` | Int64 | yes |  | `event.severity` | Numeric severity. |
| 10 | `event_duration` | UInt64 | yes |  | `event.duration` | Duration, nanoseconds. |
| 11 | `event_ingested` | Timestamp | yes |  | `event.ingested` | When the pipeline ingested it. |
| 12 | `source_ip` | Ip | yes |  | `source.ip` | Attacker (or twin) address. |
| 13 | `source_port` | UInt16 | yes |  | `source.port` | Source port. |
| 14 | `source_domain` | String | yes |  | `source.domain` | Source domain (reverse DNS). |
| 15 | `source_bytes` | UInt64 | yes |  | `source.bytes` | Bytes sent by the source. |
| 16 | `source_packets` | UInt64 | yes |  | `source.packets` | Packets sent by the source. |
| 17 | `source_as_number` | UInt32 | yes |  | `source.as.number` | Source autonomous system. |
| 18 | `source_as_organization_name` | String | yes | yes | `source.as.organization.name` | Holder of the source autonomous system. |
| 19 | `source_geo_country_iso_code` | String | yes | yes | `source.geo.country_iso_code` | Source country. |
| 20 | `destination_ip` | Ip | yes |  | `destination.ip` | Decoy (or outbound target) address. |
| 21 | `destination_port` | UInt16 | yes |  | `destination.port` | Destination port. |
| 22 | `destination_domain` | String | yes |  | `destination.domain` | Destination domain. |
| 23 | `destination_bytes` | UInt64 | yes |  | `destination.bytes` | Bytes sent by the destination. |
| 24 | `destination_packets` | UInt64 | yes |  | `destination.packets` | Packets sent by the destination. |
| 25 | `network_transport` | String | yes | yes | `network.transport` | Transport. |
| 26 | `network_protocol` | String | yes | yes | `network.protocol` | Application protocol. |
| 27 | `network_direction` | String | yes | yes | `network.direction` | Direction. |
| 28 | `network_community_id` | String | yes |  | `network.community_id` | Community ID flow hash. |
| 29 | `related_ip` | StringArray |  |  | `related.ip` | Every IP address in the event. |
| 30 | `related_user` | StringArray |  |  | `related.user` | Every user name in the event. |
| 31 | `related_hash` | StringArray |  |  | `related.hash` | Every hash in the event. |
| 32 | `tls_version` | String | yes | yes | `tls.version` | TLS version. |
| 33 | `tls_cipher` | String | yes | yes | `tls.cipher` | Negotiated cipher suite. |
| 34 | `tls_established` | Bool | yes |  | `tls.established` | Handshake completed. |
| 35 | `tls_next_protocol` | String | yes | yes | `tls.next_protocol` | Negotiated ALPN. |
| 36 | `tls_client_server_name` | String | yes |  | `tls.client.server_name` | SNI. |
| 37 | `tls_client_ja3` | String | yes |  | `tls.client.ja3` | JA3. |
| 38 | `tls_client_ja4` | String | yes |  | `tls.client.ja4` | JA4. |
| 39 | `tls_server_ja3s` | String | yes |  | `tls.server.ja3s` | JA3S of our server hello. |
| 40 | `http_version` | String | yes | yes | `http.version` | HTTP version. |
| 41 | `http_request_method` | String | yes | yes | `http.request.method` | Method as sent. |
| 42 | `http_request_body_bytes` | UInt64 | yes |  | `http.request.body.bytes` | Request body size. |
| 43 | `http_response_status_code` | UInt16 | yes |  | `http.response.status_code` | Status code. |
| 44 | `http_response_body_bytes` | UInt64 | yes |  | `http.response.body.bytes` | Response body size. |
| 45 | `url_original` | String | yes |  | `url.original` | Request target as sent. |
| 46 | `url_path` | String | yes |  | `url.path` | Path. |
| 47 | `url_query` | String | yes |  | `url.query` | Query string. |
| 48 | `url_domain` | String | yes |  | `url.domain` | Host part. |
| 49 | `user_agent_original` | String | yes |  | `user_agent.original` | User agent as sent. |
| 50 | `user_name` | String | yes |  | `user.name` | User name presented. |
| 51 | `user_domain` | String | yes |  | `user.domain` | Domain, realm or database. |
| 52 | `dns_question_name` | String | yes |  | `dns.question.name` | Name queried. |
| 53 | `dns_question_type` | String | yes | yes | `dns.question.type` | Record type queried. |
| 54 | `dns_response_code` | String | yes | yes | `dns.response_code` | Response code. |
| 55 | `process_command_line` | String | yes |  | `process.command_line` | Command line. |
| 56 | `process_working_directory` | String | yes |  | `process.working_directory` | Working directory. |
| 57 | `process_exit_code` | Int64 | yes |  | `process.exit_code` | Exit code. |
| 58 | `file_name` | String | yes |  | `file.name` | File name. |
| 59 | `file_path` | String | yes |  | `file.path` | File path. |
| 60 | `file_size` | UInt64 | yes |  | `file.size` | File size. |
| 61 | `file_mime_type` | String | yes | yes | `file.mime_type` | Sniffed MIME type. |
| 62 | `file_hash_sha256` | String | yes |  | `file.hash.sha256` | SHA-256 of the file. |
| 63 | `rule_name` | String | yes | yes | `rule.name` | Rule behind an alert. |
| 64 | `rshoney_decoy_id` | String | yes |  | `rshoney.decoy.id` | Decoy. |
| 65 | `rshoney_decoy_persona` | String | yes | yes | `rshoney.decoy.persona` | Persona name. |
| 66 | `rshoney_decoy_profile` | String | yes | yes | `rshoney.decoy.profile` | Profile `name@version`. |
| 67 | `rshoney_decoy_exposure` | String | yes | yes | `rshoney.decoy.exposure` | Exposure class. |
| 68 | `rshoney_sensor_id` | String | yes | yes | `rshoney.sensor.id` | Sensor. |
| 69 | `rshoney_session_id` | String | yes |  | `rshoney.session.id` | Session. |
| 70 | `rshoney_transaction_id` | String | yes |  | `rshoney.transaction.id` | Transaction. |
| 71 | `rshoney_transaction_sequence` | UInt64 | yes |  | `rshoney.transaction.sequence` | Position of the transaction in its session. |
| 72 | `rshoney_actor_id` | String | yes |  | `rshoney.actor.id` | Actor. |
| 73 | `rshoney_actor_confidence` | Float64 | yes |  | `rshoney.actor.confidence` | Confidence of the actor attribution. |
| 74 | `rshoney_response_source` | String | yes | yes | `rshoney.response.source` | Component that answered. |
| 75 | `rshoney_response_fidelity` | String | yes | yes | `rshoney.response.fidelity` | Exactness of the answer. |
| 76 | `rshoney_response_route` | String | yes | yes | `rshoney.response.route` | Route matched. |
| 77 | `rshoney_attribution_vuln` | StringArray |  | yes | `rshoney.attribution.vuln` | CVE identifiers. |
| 78 | `rshoney_attribution_stage` | String | yes | yes | `rshoney.attribution.stage` | Exploit stage reached. |
| 79 | `rshoney_attribution_technique` | StringArray |  | yes | `rshoney.attribution.technique` | ATT&CK techniques. |
| 80 | `rshoney_attribution_tool` | String | yes | yes | `rshoney.attribution.tool` | Tool identified. |
| 81 | `rshoney_attribution_source_class` | String | yes | yes | `rshoney.attribution.source_class` | Source class. |
| 82 | `rshoney_attribution_confidence` | Float64 | yes |  | `rshoney.attribution.confidence` | Confidence of the attribution. |
| 83 | `rshoney_novelty` | Float64 | yes |  | `rshoney.novelty` | Novelty score. |
| 84 | `rshoney_capture_pcap` | String | yes |  | `rshoney.capture.pcap` | Packet capture URI. |
| 85 | `rshoney_capture_request_body_sha256` | String | yes |  | `rshoney.capture.request_body_sha256` | Request body digest. |
| 86 | `rshoney_capture_response_body_sha256` | String | yes |  | `rshoney.capture.response_body_sha256` | Response body digest. |
| 87 | `rshoney_connection_phase` | String | yes | yes | `rshoney.connection.phase` | Open or close. |
| 88 | `rshoney_connection_close_reason` | String | yes | yes | `rshoney.connection.close_reason` | Why the connection closed. |
| 89 | `rshoney_tls_client_hello_sha256` | String | yes |  | `rshoney.tls.client_hello.sha256` | Digest of the raw client hello. |
| 90 | `rshoney_http_header_order` | String | yes |  | `rshoney.http.header_order` | Request header names in order. |
| 91 | `rshoney_http_ja4h` | String | yes |  | `rshoney.http.ja4h` | JA4H. |
| 92 | `rshoney_line_protocol` | String | yes | yes | `rshoney.line.protocol` | Line protocol. |
| 93 | `rshoney_line_verb` | String | yes | yes | `rshoney.line.verb` | Command verb. |
| 94 | `rshoney_line_argument` | String | yes |  | `rshoney.line.argument` | Command argument. |
| 95 | `rshoney_line_reply_code` | UInt16 | yes |  | `rshoney.line.reply_code` | Reply code sent. |
| 96 | `rshoney_ssh_client_version` | String | yes | yes | `rshoney.ssh.client_version` | SSH client identification string. |
| 97 | `rshoney_ssh_hassh` | String | yes |  | `rshoney.ssh.hassh` | HASSH. |
| 98 | `rshoney_ssh_channel_request` | String | yes | yes | `rshoney.ssh.channel.request` | Channel request type. |
| 99 | `rshoney_ssh_exec_command` | String | yes |  | `rshoney.ssh.exec.command` | Exec command. |
| 100 | `rshoney_rdp_cookie` | String | yes |  | `rshoney.rdp.cookie` | RDP routing cookie. |
| 101 | `rshoney_rdp_requested_protocols` | StringArray |  | yes | `rshoney.rdp.requested_protocols` | RDP protocols requested. |
| 102 | `rshoney_smb_dialect` | String | yes | yes | `rshoney.smb.dialect` | SMB dialect. |
| 103 | `rshoney_smb_command` | String | yes | yes | `rshoney.smb.command` | SMB command. |
| 104 | `rshoney_smb_share` | String | yes |  | `rshoney.smb.share` | SMB share. |
| 105 | `rshoney_smb_path` | String | yes |  | `rshoney.smb.path` | Path inside the share. |
| 106 | `rshoney_ike_exchange` | String | yes | yes | `rshoney.ike.exchange` | IKE exchange type. |
| 107 | `rshoney_ike_vendor_ids` | StringArray |  |  | `rshoney.ike.vendor_ids` | IKE vendor IDs, hexadecimal. |
| 108 | `rshoney_snmp_version` | String | yes | yes | `rshoney.snmp.version` | SNMP version. |
| 109 | `rshoney_snmp_pdu` | String | yes | yes | `rshoney.snmp.pdu` | SNMP PDU type. |
| 110 | `rshoney_snmp_oids` | StringArray |  |  | `rshoney.snmp.oids` | OIDs requested. |
| 111 | `rshoney_ldap_operation` | String | yes | yes | `rshoney.ldap.operation` | LDAP operation. |
| 112 | `rshoney_ldap_base_dn` | String | yes |  | `rshoney.ldap.base_dn` | LDAP base DN. |
| 113 | `rshoney_ldap_filter` | String | yes |  | `rshoney.ldap.filter` | LDAP search filter. |
| 114 | `rshoney_db_system` | String | yes | yes | `rshoney.db.system` | Database system. |
| 115 | `rshoney_db_statement` | String | yes |  | `rshoney.db.statement` | Statement text. |
| 116 | `rshoney_credential_service` | String | yes | yes | `rshoney.credential.service` | Service attacked. |
| 117 | `rshoney_credential_mechanism` | String | yes | yes | `rshoney.credential.mechanism` | Authentication mechanism. |
| 118 | `rshoney_credential_secret_kind` | String | yes | yes | `rshoney.credential.secret_kind` | Form of the secret. |
| 119 | `rshoney_credential_secret_hash` | String | yes |  | `rshoney.credential.secret_hash` | Keyed hash of the secret (no clear text). |
| 120 | `rshoney_credential_public_key_fingerprint_sha256` | String | yes |  | `rshoney.credential.public_key_fingerprint_sha256` | Public-key fingerprint. |
| 121 | `rshoney_credential_result` | String | yes | yes | `rshoney.credential.result` | Accepted or rejected. |
| 122 | `rshoney_credential_honey_account` | Bool | yes |  | `rshoney.credential.honey_account` | User name is a honey account. |
| 123 | `rshoney_command_interface` | String | yes | yes | `rshoney.command.interface` | Shell, CLI, webshell… |
| 124 | `rshoney_command_synthetic` | Bool | yes |  | `rshoney.command.synthetic` | Output generated without a reference. |
| 125 | `rshoney_artifact_id` | String | yes |  | `rshoney.artifact.id` | Artifact. |
| 126 | `rshoney_artifact_origin` | String | yes | yes | `rshoney.artifact.origin` | Upload, fetch or dropped. |
| 127 | `rshoney_artifact_source_url` | String | yes |  | `rshoney.artifact.source_url` | Where a fetched artifact came from. |
| 128 | `rshoney_outbound_verdict` | String | yes | yes | `rshoney.outbound.verdict` | Egress verdict. |
| 129 | `rshoney_honeytoken_id` | String | yes |  | `rshoney.honeytoken.id` | Honeytoken. |
| 130 | `rshoney_honeytoken_kind` | String | yes | yes | `rshoney.honeytoken.kind` | Token kind. |
| 131 | `rshoney_honeytoken_action` | String | yes | yes | `rshoney.honeytoken.action` | Emitted or tripped. |
| 132 | `rshoney_twin_id` | String | yes |  | `rshoney.twin.id` | Twin instance. |
| 133 | `rshoney_twin_state` | String | yes | yes | `rshoney.twin.state` | Twin state. |
| 134 | `rshoney_alert_id` | String | yes |  | `rshoney.alert.id` | Alert. |
| 135 | `rshoney_alert_severity` | String | yes | yes | `rshoney.alert.severity` | Alert severity. |
| 136 | `rshoney_anomaly_code` | String | yes | yes | `rshoney.anomaly.code` | Anomaly code. |
| 137 | `event_json` | Json |  |  | `(whole event)` | The whole event as JSON, clear-text secrets redacted. |
<!-- columns:end -->

## Schemas (`/schemas`)

- `event.schema.json`: JSON Schema (draft 2020-12, `$id` `urn:rshoney:schema:event:v1`)
  generated from the types, keys sorted. `tests/schema_fresh.rs` fails when it is stale;
  regenerate with `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh`.
- `ocsf-mapping.yaml`: per-dataset OCSF class and field correspondences, with protocol variants
  (SMTP → Email Activity, FTP → FTP Activity, tripped honeytoken → Detection Finding).
  `tests/ocsf_mapping.rs` checks that every dataset is mapped once, that `category_uid` matches
  `class_uid`, and that every RSHoney path named exists in the schema.

## Persona reference

A persona is the fictional identity of one host, loaded from YAML. Unknown keys are rejected,
errors carry the path, line and column. Default size limit 1 MiB.

| Key | Type | Notes |
|---|---|---|
| `persona` | slug | required, lower-case letters, digits and `-` |
| `id` | `prs_…` | optional |
| `world` | `{id, organisation}` | the fictional organisation |
| `host` | `{hostname, fqdn, netbios_name, dns_domain, netbios_domain, forest}` | `fqdn` derived from `hostname` + `dns_domain` when absent |
| `os` | `{family, name, version, build, edition, release_date}` | |
| `addresses[]` | `{ip, interface, prefix_len, mac}` | |
| `timezone` | IANA name | |
| `install_date`, `last_boot` | timestamp | |
| `patch` | `{level, installed, released}` | |
| `certificates[]` | `{id, usage[], reference, template, subject_cn, subject_alt_names[], issuer_cn, self_signed, not_before, not_after, key_algorithm, key_bits, serial, parameters}` | `reference` points at a captured certificate; `template` at a generator |
| `accounts[]` | `{username, domain, password, role, honey, services[], display_name, email, created, disabled}` | `role`: administrator, operator, user, read_only, service, guest |
| `content_roots[]` | `{name, source, mount}` | VFS content to mount |
| `facts` | free YAML map | product-specific facts, addressed as `facts.<…>` |

`Persona::facts()` turns it into a `serde_json::Value` tree addressable by dotted path
(`host.fqdn`, `os.build`, `accounts.0.username`, `facts.appliance.serial`); `facts_at(env)` adds
`runtime.now` and `runtime.uptime_seconds`.

`persona::check(&persona, now)` returns `Finding {code, severity, path, message}` for
inconsistencies an attacker could notice: dates in the future or out of order (install, boot,
OS release, patch, certificate validity, account creation), certificate names that do not match
the host, NetBIOS / domain / forest mismatches, duplicate accounts (case-insensitive),
certificates or addresses, and honey accounts without a password or a service.

### Consistency rules

What one product fact implies about another (a build and its version, a serial number's format
and the model, a release date) is not in the code. A rule set says it, as data that comes with a
captured profile; `persona::check_rules(&persona, &rules, now)` returns a `rule_violated`
finding for each requirement of a broken rule.

```yaml
rules:
  - id: build-of-version
    severity: error          # or warning; error by default
    message: the build does not ship with this version
    when:                    # all must hold; none: always
      - { path: facts.appliance.version, equals: "9.9.1" }
    require:
      - { path: facts.appliance.build, one_of: ["0101", "0102"] }
      - { path: os.release_date, not_after: now }
```

A condition names a dotted path (`*` is every element of an array or map; the condition must
hold for each) and one or more tests, which must all hold: `exists`, `equals`, `one_of`, `like`
(`*`, `?`), `same_as` (another path), `at_least`, `at_most`, `version_at_least`,
`version_at_most` (runs of digits compared in turn), `not_before`, `not_after` (an RFC 3339
time, `now` or `@path`). A value that is not there fails every test but `exists: false`; a
`*` path over an empty array holds. The tree is
`Persona::facts()`, derived values such as `host.fqdn` included. A finding quotes the offending
value, never a password, a secret or a key: a path naming one, and any field so named inside a
quoted object or list (a rule on `accounts`, say), read `(not shown)`.
`ConsistencyRules::from_yaml_str` refuses a document it cannot apply (bounded: 1 MiB, 2 000
rules, 64 conditions a list). `tests/fixtures/illustrative-consistency-rules.yaml` shows every
test; its product facts are invented, not captured.

No catalogue, loader or API route reads a rule set yet: a caller parses the file and calls
`check_rules` itself.

## Fleet

`DesiredState {generation, issued_at, decoys, sensors, farm_nodes, twin_pools, internal_ranges}` is what the admin
backend publishes and nodes apply. `validate(now)` reports duplicates, address conflicts,
addresses not owned by the sensor, unknown sensor groups or twin pools, surface conflicts,
exposure, loosened egress (a fetch proxy or a fake internet) or controlled callbacks without the
required approvals (docs/05 §7), expired callbacks, inert twin policies and inverted pool sizes.

A decoy is internet-facing when its class says so or any of its addresses is public:
`is_internal_address` takes private, loopback, link-local, unique-local and documentation
ranges (and the organisation's `internal_ranges`, a field of the desired state) as internal and
everything else, carrier-grade NAT included, as public. `validate` asks for two exposure
approvers on that basis (`Decoy::is_internet_facing`).

Two fields express kill switches in the desired state, and both are absent from the JSON when
off: `twins_disabled` (no twins, the replica keeps serving) and `Sensor.killed` (the sensor loses
its authorisation; `state: down` keeps meaning unreachable).

The kill list (`fleet::kill`): `KillList {generation, issued_at, engaged: [{id, scope, target}]}`,
document kind `rshoney.kill-switches.v1`, scopes `session`, `decoy`, `sensor`, `sensor_group`,
`twin_farm` and `global`. It is complete (an unlisted switch is released), `engaged` is required,
unknown fields are ignored, and a scope a node does not know reads as `unknown`: it stops
everything instead of refusing the list. `issued_at` is what nodes age the list by.

Signing: `SignedDocument {kind, key_id, payload, signature}`. The signed message is
`"rshoney signed document\0" + kind + "\0" + payload`, so a signature for one document kind is
never valid for another; verification uses `verify_strict`, a trusted-key map keyed by
`key_id_for(key)` (first 16 hex digits of the key's SHA-256) and a payload size limit (16 MiB for
desired state).

### Node catalogue

The desired state names personas and profile releases. It does not carry them. The node
catalogue does: a second signed document, published with the desired state, that names the
content by hash. Nodes pull it and the content. The control plane never connects to a node
(docs/02 §2).

Kind `rshoney.node-catalogue.v1`, in the same `SignedDocument` envelope and under the same
keys as the desired state (`fleet::catalogue`):

```json
{"generation": 42, "issued_at": "2026-12-22T10:00:00Z",
 "personas": [{"id": "prs_…", "sha256": "…", "size": 1830}],
 "releases": [{"profile": "nginx-1.30.9@1.30.9",
               "manifest": {"sha256": "…", "size": 2210},
               "signature": {"sha256": "…", "size": 190}}],
 "worlds": [{"id": "<world id>", "sha256": "…", "size": 5000}]}
```

- `generation` is the generation of the desired state published with it. `issued_at` moves
  when the publication is signed again.
- `personas[].sha256` is the SHA-256 of the persona as compact JSON. A persona holds honey
  passwords: it travels only over this signed, node-authenticated path.
- `releases[].manifest` is the bundle's `manifest.yaml`. Its SHA-256 is the bundle's
  identity (`ProfileVersion.bundle_sha256`). `signature` is `signature.yaml`, absent for an
  unsigned bundle. The other files are the ones the manifest lists, fetched by their hash.
- `worlds[]` name one frozen world per world id that a persona's `world:<id>/…` content roots
  use. The object is the world's canonical JSON, so its SHA-256 is the `frozen_sha256` of the
  generation that made it. A node also checks that the world inside has that id. Left out
  when empty.

Each farm node has its own documents. Its desired state and its catalogue hold only the
decoys that no `rsh.farm-node` label gives to another node (`on_farm_node`), and what those
refer to: a node's token reads nothing of the others'. Decoys without the label go to every
node. The documents have the same kinds and keys as before, and every node's carry the
generation of the publication they come from.

Both documents name their node (`audience`, the farm node's name), and the desired state lists
no other farm node. A node refuses a document that names another node. It takes one that names
none until it has verified one that names it, and refuses it from then on, also after a
restart (the stored copy says it). `DesiredState` refuses unknown fields: a node built before
`audience` refuses the new documents, so **nodes are upgraded before the control plane**.

Node endpoints, beside the desired-state URL, with the farm node's token:

| Request | Answer |
|---|---|
| `GET …/nodes/catalogue` | The node's signed catalogue. 404: none published. |
| `GET …/nodes/objects/{sha256}` | The bytes of one object the node's current catalogue names, or of a file of a release it names. Anything else: 404. |
| `POST …/nodes/report` | A `NodeReport`: the generations held, the release each decoy runs, and failures. |

Refusal rules of a node:

1. The signature is checked first, under a pinned `desired_state.trusted_keys` key and this
   kind. Only then is the payload parsed. Unknown fields, duplicate entries, a hash that is
   not 64 lower-case hex digits and a size over its limit are refused.
2. A generation older than the newest accepted one is refused. The same generation is
   "unchanged".
3. A refused, missing or unreachable catalogue changes nothing. The node keeps what it
   accepted last, also across a restart, where it verifies it again from disk.
4. An object is used only when its size and SHA-256 are the ones named. A bundle is used
   only once it is whole: the manifest named by the catalogue, the signature under a pinned
   `catalog.bundle_keys` key, every file, then the checks a local bundle passes. Objects whose
   hash matches may be kept before that, so that a large bundle is completed over several
   polls.
5. Objects are stored by hash only, in the state directory, readable by the node alone,
   written under a temporary name and renamed. No path of a document is used as a file path.
6. A named entry that cannot be fetched or verified keeps the last version of that entry
   that did verify. A node that never had one does not fall back to a local file: the decoy
   waits and the node reports why.

Which wins: for a persona, release or world the catalogue names, the delivered content
wins over local files. Local files serve everything it does not name (a release whose bundle
was never uploaded, a node with a file-based desired state). The control plane is where
decoys are defined and reviewed, so a stale file on a node must not replace its content
silently.

A `NodeReport` holds codes and hashes only, never free text, so no content can leak into it.
`labelled_only` says the node serves only the decoys labelled for it, `local_content` that it
takes no personas or releases from the control plane. `desired_generation` is the generation a
restart would still know, and `desired_state_problems` (`DocumentFailure`) why the node does
not apply, or could not keep, what it was given.

## Verified against a real system, and not

- **Verified by tests:** the docs/06 §2 example round-trips to an equal JSON value; every sample
  event validates against the generated schema (`jsonschema` crate); every flat value fits its
  column type; the README, schema and OCSF mapping are checked against the code; property tests
  feed arbitrary bytes, JSON trees, mutated sample events and mutated persona YAML to every parser
  and verifier without a panic.
- **Assumed, not verified:** ECS field names and vocabularies were written from knowledge of ECS
  8.x, not checked against the ECS reference. OCSF class UIDs and attribute names in
  `ocsf-mapping.yaml` were written from knowledge of OCSF 1.3 and are marked `status: unverified`.
  The two persona fixtures under `tests/fixtures/` are `illustrative-*` and not captured from
  reference systems. `MemorySecretBox` (HMAC-SHA256 counter mode, encrypt-then-MAC) is a test
  double, not a production cipher.

## Known gaps

- Revisions and compare-and-swap on `ActorStateStore` are optional in the trait: an
  implementation that does not override them refuses with `REVISIONS_UNSUPPORTED` (no
  non-atomic emulation). `MemoryActorStateStore` here and rsh-store's PostgreSQL and in-memory
  adapters implement them; rsh-vfs's in-memory actor state and test doubles do not. `put` stays
  last-write-wins.
- `Id::generate` orders IDs of one process by the clock it is given, to about 244 ns; IDs of
  the same instant, or after the clock steps back, are in no particular order. Only IDs of one
  `IdGenerator` are strictly increasing. Under `TestEnv` at a whole millisecond the fraction is
  zero.
- `rsh_base::CapturedSecret` has no `JsonSchema`, so the schema uses a hand-written mirror
  (`CapturedSecretSchema`); a change to that enum in `rsh-base` must be mirrored here.
- Persona checks built into `check` cover dates, names and duplicates. Product-specific ones
  need a rule set written from captures; none ships.

## Tests

```sh
cd crates/rsh-core
cargo test                                         # all suites
RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh    # regenerate event.schema.json and data/ocsf-mapping.yaml
RSH_UPDATE_README=1 cargo test --test readme           # regenerate the tables above
PROPTEST_CASES=100000 cargo test --release --test proptests
```
