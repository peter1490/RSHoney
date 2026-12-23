# Provenance: captured-mariadb-11.8

What **MariaDB 11.8.10** sends for the protocol extensions this crate implements
(`COM_STMT_BULK_EXECUTE` and its unit results, `MARIADB_CLIENT_CACHE_METADATA`,
`MARIADB_CLIENT_EXTENDED_METADATA`, statement id `0xFFFFFFFF`, server-side cursors,
`COM_MULTI`). Nothing here comes from memory.

| | |
|---|---|
| Image | `mariadb:11.8@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8` |
| Product | `11.8.10-MariaDB-ubu2404` (`mariadb.org binary distribution`), image defaults |
| Host | Linux x86_64, container published on 127.0.0.1 only |
| Capture date | 2026-12-21 |

| File | What |
|---|---|
| `scenarios.yaml` | the client actions (format `rsh-mysql-scenarios/1`) |
| `expected.yaml` | what the server sent, normalised (scramble, connection id masked) |
| `overlay.yaml` | the persona values read from those answers |

The tables were made first by a scenario that is not replayed:

```sql
CREATE TABLE rshlab.t (id INT AUTO_INCREMENT PRIMARY KEY, v VARCHAR(20) UNIQUE, n INT DEFAULT 7);
CREATE TABLE rshlab.x (j JSON, u UUID, i4 INET4, i6 INET6, p POINT);
INSERT INTO rshlab.x VALUES ('{"a":1}', '123e4567-e89b-12d3-a456-426614174000', '192.0.2.1', '2001:db8::1', POINT(1,2));
```

Capture, from `crates/rsh-proto-mysql`:

```sh
docker run -d --name rsh-proto-mysql-mariadb --memory 768m -p 127.0.0.1:0:3306 \
  -e MARIADB_ROOT_PASSWORD=LabRoot-2026 -e MARIADB_DATABASE=rshlab mariadb@sha256:2b25…
cargo run --example lab_scenarios -- --target 127.0.0.1:<port> --scenarios <setup + scenarios> \
  --reps 1 --out <scratch> --expected tests/fixtures/captured-mariadb-11.8/expected.yaml
```

## `parsec`

On the same server, `INSTALL SONAME 'auth_parsec'` and
`CREATE USER pu IDENTIFIED VIA parsec USING PASSWORD('parsec-pw-2026')`. Stored:
`P0:BSpf3pcP83M2yM+J5XcP73Y0:dbVn3kNVzyyhMmGa8GmAht43jJlmgp+pDGU6DRFXJ0Q`. The exchange:
auth switch to `parsec` with a 32-byte nonce and no NUL; the client sends an empty packet; the
server answers `0x01`, `P`, the iteration factor `0`, the 18-byte salt; the client sends its
32-byte nonce and a 64-byte signature. A wrong answer gets error 1045 with
`using password: NO`; an unknown user is switched to `mysql_native_password`. A successful
Connector/C login read through a logging proxy gives the signature checked in
`tests/captured_mariadb_11_8.rs`: PBKDF2-HMAC-SHA512(password, salt, 1024 rounds) is the
Ed25519 seed, and the signed message is server nonce then client nonce.

## Connector/C

`tests/interop_mariadb_capi.rs` holds what `tests/docker/capi/client.c` printed against this
server with the table empty.

Not captured: `MARIADB_CLIENT_PROGRESS` reports (no statement ran long enough),
other MariaDB versions, a combined bulk OK for statements other than `INSERT` and
`UPDATE`, warnings in a bulk reply.
