# rsh-proto-ftp

A persona-driven, byte-exact FTP/FTPS server engine for RSHoney decoys. It holds the mechanism:
the control state machine, data transfers, a virtual filesystem and upload capture. Every byte
an attacker can see comes from an `FtpPersona` (design rule R1), including:

- the greeting and every reply text and code;
- multi-line layouts and the FEAT, HELP, SYST and STAT outputs;
- listing formats and line endings;
- limits, timeouts and delays;
- tolerance of malformed input.

The engine never binds, listens or dials. It depends only on `rsh-base`.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,            // the control stream (already TLS for implicit FTPS)
    conn: rsh_base::ConnInfo,         // conn.tls set for implicit FTPS
    persona: Arc<FtpPersona>,
    handler: Arc<dyn FtpHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<FtpSummary, FtpError>;    // FtpError::Persona only; I/O ends go in FtpSummary.end_reason
```

### `FtpHandler`

`FtpServices` is a ready-made builder for this trait.

| Method | Purpose |
|---|---|
| `on_event(&ConnInfo, &FtpEvent)` | typed, serde telemetry |
| `tls_upgrader()` | `AUTH TLS/SSL` and `PROT P` data connections, through `rsh_base::TlsUpgrader` |
| `auth_policy()` | every `USER`/`PASS` as a `CapturedCredential`; service name `"ftp"` |
| `filesystem(conn, principal) -> Arc<dyn FtpFileSystem>` | the tree each session sees |
| `data_channels() -> &dyn DataChannelProvider` | passive listeners opened by the caller |
| `upload_sink() -> &dyn UploadSink` | streaming evidence sink |
| `shutdown_signal()` | level-triggered stop |

### `DataChannelProvider`

- `open_passive(conn, PassiveRequest{family, port_range, extended})` returns a
  `Box<dyn PassiveListener>`. Its `local_addr()` gives the address, and `accept()` must be
  cancel-safe.
- `connect_active(conn, target)` refuses by default. The client then gets `transfer.cant_open`.
  A caller may allow it only through the platform's fetch-proxy policy path; the engine itself
  never dials.

### `FtpFileSystem`

- Async methods: `stat`, `list(dir, max)` and `read(path, offset, len)`.
- Optional: `mkdir`, `remove_file`, `remove_dir`, `rename` and `open_write`. They return
  `ReadOnly` by default.
- Implementations:
  - `MemoryFs::from_seed(&FsSeed)`: an immutable tree with optional case-insensitive names.
    Synthetic content (`size` + `pattern`) costs no memory.
  - `OverlayFs`: a bounded copy-on-write layer.
  - `OverlayRegistry`: one overlay per principal, bounded with oldest-first eviction. The
    seeded tree is never altered.

### Uploads

- Uploads stream through `HashingUpload` into `UploadSink::open(conn, info) -> UploadWriter`.
  It computes SHA-256 over exactly what the sink received and caps at `limits.max_upload_bytes`.
- `MemoryUploadSink` and `NullUploadSink` are provided.

### Events (`FtpEventKind`)

| Event | Fields / notes |
|---|---|
| `SessionStart`, `SessionEnd(EndReason)` | |
| `Command` | verb, raw bytes, line ending, reply codes; the `PASS` argument is redacted |
| `Credential` | `CapturedCredential`, raw user name bytes, decision |
| `Login` | |
| `Tls` | upgrade outcome, plain-text bytes discarded after `AUTH` |
| `PassiveOpened` | |
| `ActiveTarget` | target, foreign or privileged, accepted |
| `DataConnection` | peer, outcome, TLS |
| `Listing` | |
| `Download` | offset, bytes, SHA-256, ASCII, complete |
| `Upload` | raw name, mode, offset, size, stored, SHA-256, truncated, sink and fs results |
| `FsChange` | |
| `Anomaly` | see below |

Anomaly kinds:
- bare LF, bare CR, NUL;
- over-long line, oversized argument;
- Telnet sequence, binary verb, unterminated line;
- path traversal, with shapes: above root, backslash, NUL, percent-encoding, drive prefix,
  too long;
- bounce attempt, privileged port, data peer mismatch;
- `AUTH` pipelining injection;
- bad address argument.

`FtpSummary` holds counters, the user name, the principal, TLS, active targets, byte counts and
the duration.

## Persona reference (`FtpPersona`, YAML/JSON, `deny_unknown_fields`)

`validate()` runs before any byte is sent. It checks:
- reply codes, CR/LF in texts and template placeholders;
- limit ranges, verb spelling and alias targets;
- time formats and fact names;
- that every FEAT line naming a verb is backed by an implemented command.

Two shared shapes:
- **Replies** are `{code, text (string or list), continuation: code_dash|bare, raw?, delay_ms,
  close}`.
- **Templates** accept:
  - `{hostname} {client_ip} {client_port} {local_ip} {local_port} {date} {unix_time}`;
  - `{user} {principal} {cwd} {cwd_quoted} {path} {path_quoted} {name} {arg} {command}`;
  - `{size} {offset} {mtime} {bytes} {pasv} {port} {address} {facts} {target}`;
  - `{rand_hex:N} {rand_HEX:N} {rand_alnum:N} {rand_digits:N} {uuid} {UUID}`.

  Echoed values lose CR, LF and NUL and are capped at 1024 bytes.

| Section | What it fixes |
|---|---|
| `identity`, `date_format` | host name; `{date}` format and clock offset |
| `wire` | case-insensitive verbs; `crlf_only` or `lf_accepted`; reply line ending; Telnet `literal` / `strip` / `strip_and_refuse`; extra-space and trailing-space handling; pipelining (`process` or `discard` queued input; flush `each_reply` or `when_input_drained`) |
| `greeting` | banner reply and delay |
| `limits` | line length and over-long action (`reply`, `truncate`, `disconnect`); oversized-argument threshold; failed logins; session input and time; write timeout; upload cap; listing entries; data chunk; path length |
| `timeouts` | idle; login (from connect); data connect; data stall; TLS handshake |
| `replies` | unknown command, not implemented, syntax error, missing argument, empty line, permission denied; idle, login, session and shutdown texts |
| `pre_login` | verbs allowed before login; reply to others; unknown-verb reply |
| `login` | `USER`/`PASS` replies; check delay range; limit reply; home template; chroot; missing home; writable |
| `anonymous` | names; password rule (`any`, `non_empty`, `email_like`); replies; principal; jail root; upload directories; writable |
| `tls` | `AUTH` mechanisms and replies; `PBSZ`/`PROT` replies; TLS before login (anonymous exemption); private data required; `CCC` (reply only, never downgrades); plain bytes pipelined after `AUTH` (`discard` or `process`); implicit `PROT P`; `AUTH SSL` ⇒ `PROT P` |
| `paths` | backslash as separator; empty argument; `..` above the root (`clamp` or `fail`) |
| `listing` | line format (`{mode} {nlink:>3} {owner:<8} … {name}{link}`); recent/old date formats, window, future tolerance, offset; sort; hidden files; `.`/`..` entries; option words (`honour`, `ignore`, `as_path`); `total` line; directory size text; link arrow; missing-path reply; NLST prefix |
| `mlst` | facts (spelling, order, defaults); type and perm values; modify format; cdir/pdir lines; MLST layout; replies; `OPTS MLST` |
| `passive` | PASV/EPSV replies; announced address (`control_local`, `listener`, `fixed`); port range; IPv6, `EPSV ALL` and bad-protocol replies; peer check and its reply |
| `active` | PORT/EPRT replies; syntax and protocol errors; refusal of foreign and privileged targets |
| `transfer` | opening/complete replies per verb (`already_open` 125 variant); STOU name template; preliminary reply before or after connecting; error replies; over-cap action (`truncate` or `abort`); ASCII conversions |
| `commands` | one optional block per verb (an absent block means `not_implemented`), including FEAT plain/TLS, HELP, STAT, SITE sub-commands, `OPTS`, `ABOR` and the rest |
| `aliases`, `custom_commands` | e.g. `XPWD: PWD`; extra verbs with fixed replies |

Filesystem seeds (`FsSeed`):
- `{case_insensitive, defaults{owner, group, uid, gid, dir_mode, file_mode, mtime}, entries[]}`;
- each entry has `path`, `type` (file, dir or symlink), one of `content` / `content_hex` /
  `size`+`pattern`, `target`, and optional mode, owner, group, uid, gid, mtime and nlink.

Fixtures: `tests/fixtures/illustrative-kestrel.yaml` and `illustrative-lumen.yaml`, plus
their seeds. They describe **invented** products and carry the UNVERIFIED header.

## Verified vs assumed

Verified, in tests on loopback:
- interop with curl 8.7.1 (SecureTransport): plain `ftp://`, explicit TLS (`--ssl-reqd`),
  implicit `ftps://` and uploads;
- interop with the `suppaftp` 13.1 client crate;
- TLS with rustls on both the control and data connections.

None of these check fidelity against a real server: no persona here was captured from a
reference system.

Assumed (product behaviour the persona cannot yet express):

**Transfers**
- For transfers, the data-connection check (`PORT`/`PASV` first, then `PROT P`) comes before
  the path check.
- Each transfer consumes the `PASV`/`PORT` setup. A transfer refused before connecting keeps
  it.
- A stalled transfer gets `transfer.aborted`. It does not close the control connection.

**`ABOR` and pipelining**
- During a transfer, only the first complete control line is examined. `ABOR` aborts, with
  `abor.aborted` then `abor.success`. Any other command waits until the transfer ends.
- Telnet urgent data (TCP OOB) is not visible through `Io`. The inline `IAC IP IAC DM` is
  handled by the Telnet rule.

**Paths and listings**
- Paths are echoed as typed. There is no case canonicalisation on case-insensitive trees.
- The `total` line is the sum of 1 KiB blocks, plus `.`/`..` when shown.

**MLSx**
- `size` is omitted for directories.
- `unique` is the FNV-1a hash of the path.
- The cdir and pdir names are `.` and `..`.

**Uploads**
- The sink receives the wire bytes; the overlay receives ASCII-converted bytes.
- If the store is read-only or full at open, the upload is still accepted and captured to the
  sink only.
- Store errors in mid-upload still end with `complete`.

**Anonymous login**
- Accepted by the persona rule, without `AuthPolicy`. It is still reported as a credential.

## Known gaps

- Timers use tokio time, because `rsh_base::Env` has no sleep. Wall clock, elapsed time and
  randomness do come from `Env`.
- Not implemented:
  - wildcards in `LIST`/`NLST`;
  - `MODE B/C`, `STRU R/P`, `TYPE E`;
  - `STAT` during a transfer (it is queued);
  - `SITE` sub-commands with behaviour (replies are fixed);
  - `LANG` and `CLNT` beyond `custom_commands`;
  - per-command delays other than `delay_ms` on replies.
- One data connection per `PASV`. A second client connecting to the same listener is never
  accepted.
- `STOU` ignores its argument for naming.
