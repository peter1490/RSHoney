# Provenance: captured Babelfish for PostgreSQL 5.4.0 persona

What a TDS client of a real server saw, byte for byte, and the persona compiled from it. This
is Babelfish, not Microsoft SQL Server: SQL Server was not captured, because its images ask
for a licence to be accepted.

## Reference

| | |
|---|---|
| Lab reference | `babelfish-5.4.0`, variant a (`lab/refs/babelfish-5.4.0/`, target `a/target.yaml`) |
| Product | Babelfish for PostgreSQL 5.4.0 on PostgreSQL 17.7, started as the image documents it (single-db mode, no TLS) with the lab password |
| Image | `jonathanpotts/babelfishpg:BABEL_5_4_0__PG_17_7@sha256:ff2777cf3f4b43b7ede0a79504109dffe603face6f467cf82c8b218d899ea861`, a community build of the official release tarball (Dockerfile: github.com/jonathanpotts/docker-babelfishpg, MIT), Ubuntu 22.04.5, OpenSSL 3.0.2, linux/amd64 |
| TLS variants | the same image with `ssl=on` (`sql-tls`), and also `babelfishpg_tds.tds_ssl_encrypt=on` (`sql-tls-required`) |
| Clients | FreeTDS 1.3.17 (`tsql`, unixODBC), python-tds 1.16.0, impacket 0.12.0, nmap 7.95 (Debian trixie, `client/Dockerfile`), go-sqlcmd 1.11.0 built from its Go module |
| Captured | 2026-12-23T22:33Z (scripted conversations), 22:40Z (client programs), x86_64 host |

`captures/versions.txt` holds the versions the run itself recorded.

## Commands

```sh
lab/refs/babelfish-5.4.0/capture/run.sh OUT            # fresh stack, every group, then down
cp OUT/*.json OUT/versions.txt captures/               # in this directory
python3 -B lab/refs/babelfish-5.4.0/capture/compile.py crates/rsh-proto-tds/tests/fixtures/captured-babelfish-5.4.0
```

`probe.py` sends scripted conversations; `clients.py` runs the client programs through the
recording relay `relay.py`. `compile.py` writes `exchanges.yaml`, `persona-tls.yaml` and
`persona-tls-required.yaml` from `captures/` and `persona.yaml`; `persona.yaml` itself was
written by hand from the captures. Since this capture, `clients.py` only gained an
`UPSTREAM_PORT` variable for the replay against the engine.

The account is the lab's own (`babelfish_user`, fictional password); it appears in the bytes.
The database `northwind` and its table `dbo.shipments` are made by the group `seed`.

## Where each persona value comes from

| persona.yaml | capture |
|---|---|
| `identity` | `session.json` (`@@SERVERNAME`, `@@SERVICENAME`, `SERVERPROPERTY`) |
| `framing.*_spid`, `packet_id`, `first_packet_id` | headers of every reply in every file: spid 0, packet id 0 |
| `prelogin.order`, `unlisted`, `response` | `prelogin.json` |
| `prelogin.on_*`, `without_prelogin`, `legacy_login`, `unexpected`, `before_*` | `stages.json`, `recovery.json`, `malformed.json` |
| `encryption`, `tls` | `prelogin.json`, `tls.json` (and the TLS variants, written by `compile.py`) |
| `login.versions`, `login_ack`, `success` | `login.json` |
| `login.databases`, `database_case_insensitive`, `packet_size` | `login.json`, `session.json` |
| `login.failures`, `sspi`, `ignore_fedauth` | `login.json`, `client_impacket_windows_auth.json` |
| `login.malformed*` | `recovery.json`, `malformed.json` |
| `session.use_*`, `set_*`, `*_transaction*`, `miss` | `session.json` |
| `session.tm_*`, `transaction_ids`, `attention`, `reset_ack` | `attention.json`, `rpc.json`, `malformed.json`, `long.json` |
| `session.rpc_*`, `unknown_proc_id`, `prepared` | `rpc.json`, `malformed.json` |
| `session.batch_odd_length`, `malformed`, `unexpected`, `honour_ignore_status` | `malformed.json`, `limits.json` |
| `bulk_load` | `malformed.json` |
| `limits.max_packet_len`, `packet_len_is_packet_size` | `limits.json` |
| `timeouts.login_secs` | `timeouts.json`: closed after 60.0 s, whatever had been sent before the login |

## Values that are not observations

| value | why |
|---|---|
| `framing.spid_min`, `spid_max` | the identifier is PostgreSQL's process number; one was recorded (181). The range is an assumption |
| `timeouts.idle_secs`, `session_secs`, `write_secs`, `tls_handshake_secs` | bounds of the engine. The reference kept an idle logged-in connection for the 75 s that were watched |
| `limits.max_message_bytes`, `max_messages`, `max_input_bytes`, `max_rpc_*`, `max_value_bytes`, `max_headers`, `max_features`, `max_event_text`, `prelogin.max_options` | bounds of the engine |
| `session.prepared.max_statements` | bound of the engine |
| `tls.handshake_packet_size` | the handshake records seen fit one packet |

## What the recorded answers can and cannot do

- An answer is found by the text of a batch or the statement of an RPC. It does not depend on
  the values of parameters, and a statement that was not captured gets the captured answer for
  a syntax error (or, for a procedure, for a procedure that does not exist).
- Result sets are typed (`col_metadata`, `row`) where the types are ones the engine encodes
  and the client asked with TDS 7.2 or later; the rest are replayed bytes
  (`min_tds_version: 0x72000000`), which a TDS 7.1 client gets as a miss. One captured TDS 7.1
  answer (`EXEC sp_helpuser`, impacket) could not be typed and is left out.
- Dates, times and catalog values are those of the capture.

## Differences from the reference that the replay lists

`tests/captured_babelfish.rs` replays every recorded conversation and compares the replies
byte for byte; each conversation that differs is named there with its reason, and the test
fails if a listed one starts to match:

| conversation | difference |
|---|---|
| `login/postgres_user` | the reference has an error of its own for the user name `postgres` |
| `login/packet_size_512`, `4095`, `8000`, `16384`, `32767` | the reference cuts a large `nvarchar(max)` value into chunks at packet boundaries; the engine sends one chunk |
| `malformed/rpc_garbage` | the reference reads past the end of the call and names the byte it finds there |
| `recovery/prelogin_bad_offset_then_good` | the reference answers the next pre-login with the version option alone |
| `client_pytds` | transaction descriptors are PostgreSQL transaction numbers |
| `client_pyodbc` | a recorded answer does not depend on parameter values |
| `tls/tls_tls10`, `tls_tls11`, `tls_tls13` | not replayed: the client's TLS bytes are not in the record, and the protocol versions are the TLS upgrader's configuration. The reference took TLS 1.2 and answered a TLS 1.3 hello with `protocol_version`; the capture client could not offer 1.0 or 1.1, so those are unknown |

Timing is not compared.
