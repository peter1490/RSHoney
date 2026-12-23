# `tds` service (feature `svc-tds`)

Turns the `rsh-proto-tds` engine into a Microsoft SQL Server decoy surface (protocols `tds`
and `mssql`, TCP). The engine does the wire work: packet framing, pre-login, TLS carried in
pre-login packets (or TLS-first "strict" mode), LOGIN7 and its obfuscated password, SSPI
legs, batches, RPCs, transaction requests, statement classification. This service supplies
the documents it runs from, decides credentials from the decoy's honey accounts, answers
requests from descriptors, and turns engine events into node events. It never binds or
listens, never runs a statement, never touches the host, and never opens a connection.

| Module | Role |
|---|---|
| `mod.rs` | `TdsService` / `TdsInstance`: loads the documents, builds the engine handler of each session |
| `descriptor.rs` | the service descriptor |
| `responder.rs` | recorded exchanges, then captured answers by category, else a miss |
| `tls.rs` | the persona TLS handed to the engine, with ClientHello capture and the TLS event |
| `telemetry.rs` | engine events → `rsh_core` events; host-statement capture; outbound targets |
| `dbcommon` | `src/shared/dbcommon.rs`, shared with `redis` (built whatever features are on) |

Public API: `services::tds::service() -> Arc<dyn Service>` (the registry calls it);
`TdsInstance::build(&DecoyContext) -> Result<TdsInstance, String>`.

## Descriptor reference

Every document is named; a missing one is a build error naming it (`tds/<profile>`,
`tds-persona/<name>`, `tds-exchanges/<name>`, `tds-heuristics/<name>`, TLS and NTLM
personas), never a default.

```yaml
# descriptor("tds", <profile name>)
persona: illustrative-tds-persona   # tds-persona/<name>: rsh_proto_tds::TdsPersona — pre-login
                                    # option order and values (version), encryption table,
                                    # TLS carriage, LOGINACK, post-login ENVCHANGE/INFO, every
                                    # error number/state/class/text, databases, lockout, SSPI,
                                    # limits, timeouts, pacing
exchanges: illustrative-exchanges   # tds-exchanges/<name>: rsh_proto_tds::ExchangeDescriptor —
                                    # recorded answers (exact / normalized / pattern)
classifier: shipped                 # or { descriptor: <name> } (tds-heuristics/<name>);
                                    # classification only, never visible to the client
facts:                              # values of ${fact:<name>} in the persona text
  server_name: { decoy_fact: host.name }   # (same sources as redis: decoy_fact, value, kept)
  machine_name: { decoy_fact: sql.machine }
tls: { tls_persona: illustrative-modern, certificate: db }
                                    # required when the persona can answer with TLS (an
                                    # encryption mode login_only/full or strict accept/require);
                                    # a surface `tls` block wins
ntlm_persona: illustrative-standalone-server
                                    # required when login.sspi.enabled
captured:                           # answers to requests no recorded exchange knows, by the
  - name: command-shell             # categories of the classifier's facts, first match wins
    categories: [command_execution]
    response: [ …TokenSpec… ]       # same token specs as exchanges ({server}, {spid}…)
    # source: exact                 # tag reported in events (default exact)
lockout: { max_accounts: 1000, max_entries: 16 }   # failed-login memory per surface (required)
capture:                            # node side, not visible to the client (defaults shown)
  event_queue: 1024
  max_queued_bytes: 33554432
  max_statement_bytes: 1048576      # stored statement text
basis: synthetic
```

Order of answers: recorded exchange → captured answer → the persona's `session.miss`.
Packet size, message size, messages per session (statements), input bytes, RPC calls and
parameters, value size, login/idle/session timeouts all come from the persona.

## Behaviour

* **Pre-login and TLS.** The persona's options and encryption table answer. When it says
  TLS, the engine calls this service's upgrader: the farm's TLS persona and the decoy's
  certificate (`rsh-tls`), recorded as a child stream, ClientHello stored, a
  `rshoney.tls` event with JA3/JA4, and later events carry the TLS summary.
* **LOGIN7.** The engine decodes the password into a credential; `HoneyAuth` decides
  (accounts listing `tds` or `*`); the persona's lockout uses the instance's bounded
  tracker. Host name, application, library (`client_interface`), client version and pid,
  flags, features: a `rshoney.db` `Login7` event; the record with passwords zeroed is stored.
* **Integrated authentication** goes through `rsh_proto_ntlm::NtlmFactory` over the named
  NTLM persona and `HoneyAuth` (NTLMv2 verified without the service reading a password).
* **Requests.** Every batch and RPC is a `rshoney.db` transaction event (`SQLBatch` / `RPC`)
  with the text as sent (passwords of accounts redacted), the classifier's facts, the answer
  source and rule; a miss carries the persona's error number and wording.
* **Host statements** (categories `command_execution_enable`, `command_execution`,
  `automation_procedure`, `file_procedure`, `registry_procedure`, `assembly_loading`,
  `extended_procedure_loading`, `bulk_operation`, `job_creation`, `outbound_connection`):
  the full text is stored in the recording; one `rshoney.command` event per fact
  (interface `sql`, `executed: false`, command line as extracted) and an anomaly
  `host_statement`. Nothing is executed.
* **Linked servers and remote data** (`OPENROWSET`, `OPENDATASOURCE`, `OPENQUERY`,
  `sp_addlinkedserver`, `EXEC … AT`, UNC paths, URLs): never contacted; for each address
  found (connection-string `Server=`/`Data Source=`, UNC `\\host[@port]`, URL, bare
  address) an anomaly `outbound_target` and a `rshoney.outbound` event (verdict `denied`).
* `ctx.cancel` is the engine's shutdown signal; the close reason is then `cancelled`.

## Events

| Engine event | Node events |
|---|---|
| `PreLogin` | `rshoney.db` `PreLogin` (client version, encryption, instance, thread id, MARS, options in order) |
| `EncryptionNegotiated` | `rshoney.db` `Encryption` |
| `Tls` | (the upgrader's `rshoney.tls`); failures: anomaly `tls_failed` / `tls_unavailable` |
| `Login` | `rshoney.db` `Login7` (record stored) |
| `Credential` | `rshoney.credential` (account passwords redacted) |
| `SspiLeg`, `FedAuth`, `LoginResult` | `rshoney.db` `SSPI`, `FedAuth`, `LoginResult` (an `SSPI` event whose token is more than an NTLM negotiate says `access: credential`: the token can be cracked) |
| `Batch`, `Rpc`, `TransactionManager` | `rshoney.db` (transaction) `SQLBatch`, `RPC`, `TransactionManager` |
| host-category facts | stored statement, `rshoney.command`, anomaly `host_statement` |
| `outbound_connection` targets | anomaly `outbound_target`, `rshoney.outbound` (denied) |
| `Miss`, `Attention` | `rshoney.db` `Miss`, `Attention` |
| `Anomaly` | `rshoney.anomaly` with the engine's kind |

## Verified and assumed

* Tests: `cargo test --features svc-tds` (`--lib services::tds` and `--test it svc_tds::`).
  They prove: SQL logins (wrong, right, another service's account) as credential events with
  no account password in anything published, the persona's wording with the server name
  from the decoy's facts, recorded batch and RPC answers, misses, host statements captured
  and stored with no host effect, a listener on the address named by `OPENROWSET`,
  `xp_dirtree`, `sp_addlinkedserver` seeing no connection, two descriptors answering
  differently on the wire, missing documents (descriptor, TLS, NTLM persona, engine persona)
  refusing the decoy with a message, NTLMv2 integrated login accepted and rejected through
  the NTLM persona, TLS-first connections over the farm's TLS persona, prompt cancellation,
  arbitrary bytes never panicking and always ending the session (proptest, 48 cases, plus
  an endless message far over the persona's bound).
* **Not verified against a real SQL Server or a real client**: no `sqlcmd`/`tsql` was
  installed and no SQL Server client image was present; `sql_client_when_available` runs one
  when it is on the PATH and skips otherwise. TLS inside pre-login packets is the engine's
  (verified there against `tiberius`); here only TLS-first was driven end to end.
* The personas, exchanges and captured answers used by the tests are illustrative
  (`tests/fixtures/svc-tds/`, and rsh-proto-tds's fixtures in place). No product profile
  ships with this service; real error numbers, texts and versions must come from captures.

## Gaps

* No in-band (pre-login packet) TLS client in the farm's tests; no real-client run.
* Password redaction in SQL text is by whole literal or word equal to an account password,
  not by substring.
* Stored statements are kept as sent (evidence); they are not redacted.
* Outbound targets are parsed heuristically from the classifier's indicators; a linked
  server named only by an alias (`EXEC … AT TRAP`) yields the anomaly but no address.
* Federated authentication is captured by the engine but no token validator is wired.
