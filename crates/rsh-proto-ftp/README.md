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
| `unix_identity(conn, principal) -> Option<UnixIdentity>` | uid, gid and groups for personas with `unix_permissions` (default `None`) |
| `client_count(conn) -> u32` | `{client_count}` in STAT (default 1) |
| `data_tls_upgrader() -> Option<&dyn DataTlsUpgrader>` | data-connection TLS that reports session resumption, for `tls.data_not_resumed` (default `None`: the control upgrader, resumption unknown) |

`FtpServices` builders: `with_overlays`, `with_observer`, `with_tls`, `with_data_tls`,
`with_auth_policy`, `with_data_channels`, `with_upload_sink`, `with_shutdown`,
`with_unix_identities(BTreeMap<String, UnixIdentity>)`.

### `DataChannelProvider`

- `open_passive(conn, PassiveRequest{family, port_range, extended})` returns a
  `Box<dyn PassiveListener>`. Its `local_addr()` gives the address, and `accept()` must be
  cancel-safe.
- `connect_active(conn, target)` refuses by default. The client then gets `transfer.cant_open`.
  A caller may allow it only through the platform's fetch-proxy policy path; the engine itself
  never dials.

### `FtpFileSystem`

- Async methods: `stat`, `list(dir, max)` and `read(path, offset, len)`.
- Optional: `mkdir`, `remove_file`, `remove_dir`, `rename`, `open_write` and `set_mode`
  (`SITE CHMOD`). They return `ReadOnly` by default. `set_owner` and `set_mtime` (used with
  `unix_writes`) return `Unsupported` by default. `OverlayFs` implements all of them.
  `directory_order(dir)` gives the `readdir` order (default `None`).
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
| `Command` | verb, raw bytes, line ending, reply codes; the `PASS` argument is redacted (the `Credential` event has it) |
| `Credential` | `CapturedCredential`, raw user name bytes, decision; also for a `PASS` that was refused without a check (no `USER`, already logged in, TLS required): `reject` |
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

## A client that leaves

A client may write every command at once and close, or reset. The engine then finds out when a
reply cannot be written or the input ends. What had been sent is still recorded:

- the lines already received, and those that arrive within `limits.close_grace_ms` (default
  2000) and `limits.close_grace_bytes` (default 256 KiB);
- each as a `Command` with `served: false` and no replies: nothing was answered or run, no data
  connection was opened and no file was changed;
- a password among them as a `Credential` with `served: false`. The policy is not asked and
  `decision` is `Reject`;
- the unfinished line at the end as an `unterminated line` anomaly. A password begun in it is a
  credential and is cut from the excerpt.

The same records are made, with no further read, of what was already received when the server
ends the session itself (`QUIT`, a policy close, a login limit), and of what a persona drops
unread (`extra_input: discard`, plain bytes behind `AUTH` with `discard`). Reading on in those
cases would change how the connection closes.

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
| top level | `gated_commands` (verb → fixed reply, checked after the login gate: e.g. writes refused by configuration); `unix_permissions` (enforce the seed's mode bits with the principal's `UnixIdentity`: search on every directory of a path, read to open a file, copy it or list a directory, ownership for `SITE CHMOD`); `unix_writes` (with it: write bits and sticky directories are checked for writes, deletes and renames; new nodes belong to the session, with the umask applied; the directory's time moves) |
| `wire` | case-insensitive verbs; `crlf_only` or `lf_accepted`; reply line ending; Telnet `literal` / `strip` / `strip_and_refuse`; extra-space and trailing-space handling; `strip_trailing_crs`; pipelining (`process` or `discard` queued input; flush `each_reply` or `when_input_drained`) |
| `greeting` | banner reply and delay |
| `limits` | line length (`line_max_includes_terminator`) and over-long action (`reply`, `truncate`, `disconnect`; `over_long_line_immediate`: act at the limit without waiting for the end of the line); oversized-argument threshold; failed logins; session input and time; write timeout; upload cap; listing entries; data chunk; path length; `close_grace_ms` and `close_grace_bytes` (what is still read from a client that left; not seen by it) |
| `timeouts` | idle; login (from connect); data connect; data stall (`data_stall_periodic`: checked every period, fires after a period without progress); TLS handshake; `close_release_us` (gap between the FIN of a close and the release of the socket, hence the RST that unread input causes) |
| `replies` | unknown command, not implemented, syntax error, missing argument, empty line, permission denied; idle, login, session and shutdown texts |
| `pre_login` | verbs allowed before login (`plain_only`: not under TLS); reply to others; unknown-verb reply; `max_rejections` / `too_many` |
| `login` | `USER`/`PASS` replies (`user_without_argument`, `same_user_after_login`); check delay and `failed_delay` ranges (`draws`: mean of N uniform draws); limit reply; home template; chroot; missing home; writable |
| `anonymous` | names; password rule (`any`, `non_empty`, `email_like`); replies; principal; jail root; upload directories; writable |
| `tls` | `AUTH` mechanisms and replies; `PBSZ`/`PROT` replies; TLS before login (anonymous exemption); private data required; `CCC` (reply only, never downgrades); plain bytes pipelined after `AUTH` (`discard` or `process`); implicit `PROT P`; `AUTH SSL` ⇒ `PROT P`; `private_mechanisms` ⇒ `PROT P`; `prot_requires_pbsz`; `auth_after_login`; `refused_users`; `close_notify`; data handshake after the 150 (`data_handshake_after_mark`); `data_tls_failed_close`; `data_not_resumed` |
| `paths` | backslash as separator; empty argument; `..` above the root (`clamp` or `fail`); `tilde_home` |
| `listing` | line format (`{mode} {nlink:>3} {owner:<8} … {name}{link}`); recent/old date formats, window, future tolerance, offset; sort; hidden files; `.`/`..` entries; option words (`honour`, `ignore`, `as_path`); `total` line; directory size text; link arrow; missing-path reply; NLST prefix; `glob` (wildcard operands with `argument: path`: `braces`, `expand_directories`, `no_match`); `argument: directory_or_filter` (one option word, then a directory or a `*?{a,b}` filter) with `honoured_flags` (`aAdrtFl`), `dot_filter_implies_all`, `classify` marks, `dot_entries_sorted`, `unreadable` reply |
| `mlst` | facts (spelling, order, defaults); type and perm values; modify format; cdir/pdir lines; MLST layout; replies; `OPTS MLST` |
| `passive` | PASV/EPSV replies; announced address (`control_local`, `listener`, `fixed`); port range; IPv6, `EPSV ALL` and bad-protocol replies (`epsv_bad_argument`, `epsv_all_allows_eprt`); peer check and its reply; `foreign_peers` (`refuse`, or `skip` with `max`) |
| `active` | PORT/EPRT replies; syntax and protocol errors; refusal of foreign and privileged targets; `eprt_parse` (`strict` or C-like `lenient`), `eprt_bad_syntax`, `eprt_refused`; `clear_setup_first` |
| `transfer` | opening/complete replies per verb (`already_open` 125 variant); STOU name template and `stou_naming` (`use_argument`, `collision_suffix` with `{n}`, `suffix_default`, `max_tries`; `{arg}` in the STOU replies is then the chosen name); `rest_stor_keeps_tail`; preliminary reply before or after connecting; error replies; over-cap action (`truncate` or `abort`); ASCII conversions; `watch_abor`; `stall_reply` |
| `commands` | one optional block per verb (an absent block means `not_implemented`), including FEAT plain/TLS, HELP, STAT (`path_all`, `words` for `{type_word}` `{control_word}` `{data_word}`), SITE sub-commands, `SITE UMASK` (`{umask}`), `SITE CHMOD` (`site.chmod`, `lenient_mode`, `mode_mask`), `rnfr_persists` and `SITE CPFR`/`CPTO` (`site.copy`, `max_bytes`), STAT `during_transfer` (`{bytes}`), MODE/STRU/TYPE `values` (per-argument replies), `mode_block`, `mode_compressed`, `stru_record` and `type_ebcdic` (`reply`, `newline: nl|lf`), which make the transfers of RFC 959 3.1 and 3.4 take effect, `lang` (`languages`, `ok`, `unsupported`; RFC 2640), `REST` (`lenient_max_digits`), `OPTS` (`utf8_exact`), `ABOR` (`idle_keeps_data`) and the rest |
| `aliases`, `custom_commands` | e.g. `XPWD: PWD`; extra verbs with fixed replies |
| `command_delays` | per verb (after aliases): a `{min_ms, max_ms, draws}` delay before the command is handled |

Filesystem seeds (`FsSeed`):
- `{case_insensitive, defaults{owner, group, uid, gid, dir_mode, file_mode, mtime}, entries[]}`;
- each entry has `path`, `type` (file, dir or symlink), one of `content` / `content_hex` /
  `size`+`pattern`, `target`, and optional mode, owner, group, uid, gid, mtime and nlink;
- an entry for `/` sets the root's metadata; a directory's `size` is the size it reports, its
  `order` the `readdir` order (`.` and `..` included).

Fixtures:
- `tests/fixtures/captured-vsftpd-3.0.5/`: **captured** from vsftpd 3.0.5 (Debian 13), with
  `PROVENANCE.md` (where each value was observed): `persona.yaml` (stock, `write_enable=NO`)
  and `persona-writable.yaml` (`write_enable=YES`);
- `tests/fixtures/illustrative-kestrel.yaml` and `illustrative-lumen.yaml`, plus their seeds:
  **invented** products, with the UNVERIFIED header.

## Verified against a real system

### vsftpd 3.0.5 (Debian 13), lab reference `vsftpd-3.0.5`

`tests/fixtures/captured-vsftpd-3.0.5/` holds a persona and a filesystem captured from the
reference on 2026-12-16, and the write-enabled variant and two probes on 2026-12-22.
`PROVENANCE.md` there gives the image, the capture commands and, for each persona field,
where it was observed.

What is verified, and how:

| Check | Result |
|---|---|
| `tests/vsftpd_parity.rs` (plain `cargo test`, no Docker): 57 recorded conversations replayed in memory against the engine with the captured persona, byte for byte (replies, listings and file data, connection ends, TLS outcomes), plus timing classes (delays and timeouts within 1.1 s + 1 %) | 57 / 57 identical |
| 16 write conversations (`write_enable=YES`: STOR, APPE, STOU, REST, MKD, RMD, DELE, RNFR/RNTO, SITE CHMOD, umask, permissions) replayed the same way with `persona-writable.yaml` | 16 / 16 identical; two captures of the reference were identical to each other |
| Same conversations over TCP against `examples/lab_candidate.rs` on loopback | 57 / 57 identical (the 55 quick ones on the final build; the 2 slow ones on the build before the last close change, which does not affect them) |
| The reference against itself: a second run of the 55 quick scenarios | 55 / 55 identical |
| curl 8.7.1 (LibreSSL), 24 cases: listings, RETR (REST, ASCII, PASV/EPSV), every write command with `upload`, wrong password, anonymous, active mode, AUTH TLS with PROT P/C, CCC | 24 / 24 identical (replies, data, exit codes, delay class) |
| Python 3.14 `ftplib`, 10 cases (plain and `FTP_TLS`) | 10 / 10 identical |
| `rsh-lab diff` / `score`, corpus `lab/corpus/ftp` (72 probes + idle timeout, 3 runs each), candidate directly on host loopback | bytes 73 / 73 identical after normalisation; timing 2 / 67 route classes; score 86.1, gate **fail** on timing alone (see below) |
| Same, candidate behind a socat relay container on the Docker network (the same path shape as the reference's gateway; build before the last close change) | bytes 73 / 73; timing 56 / 67; score 97.7, gate **fail** on timing alone |
| Connection ends seen directly inside the lab network (no gateway): FIN, then a RST only when input was left unread, 0.16–0.5 ms later | engine: the same order, `close_release_us` 300; a client reading continuously sees the FIN (`close_ends_the_stream_before_releasing_the_socket`) |

Reproduce:

```sh
cargo test --test vsftpd_parity                     # replay (no Docker)
lab/up.sh vsftpd-3.0.5                              # live: the reference on 127.0.0.1:18140
RSH_FTP_LIVE=1 cargo test --test vsftpd_parity live_recapture
cargo run --example lab_scenarios -- run --target 127.0.0.1:18140 --own-ip 10.231.9.2 \
    --sni ftp.northwind-trading.example \
    --scenarios tests/fixtures/captured-vsftpd-3.0.5/scenarios.yaml --out ref.json [--slow]
lab/down.sh vsftpd-3.0.5
# the write-enabled variant: PROVENANCE.md; the engine as it: lab_candidate --writable
# the engine on the same ports (reference down), then the same runner, rsh-lab or any client
cargo run --example lab_candidate -- --listen 127.0.0.1:18140 --passive 18141-18144 \
    --cert lab/out/certs/northwind/ftp/cert.pem --key lab/out/certs/northwind/ftp/key.pem
cargo run --example lab_scenarios -- compare --scenarios <scenarios.yaml> \
    --reference tests/fixtures/captured-vsftpd-3.0.5/transcripts.json --reference-own-ip 10.231.9.2 \
    --candidate cand.json --candidate-own-ip 10.231.9.2
# rsh-lab gate (from the repository root; the candidate target is a copy of the reference's
# target definition with another `ref:` name, pointing at the candidate's ports)
lab/out/bin/rsh-lab capture --corpus lab/corpus/ftp --target <reference or candidate target.yaml> \
    --label immediate --reps 3 --out <dir> --probe <every probe but idle-timeout>...
lab/out/bin/rsh-lab capture ... --label idle --probe idle-timeout
lab/out/bin/rsh-lab analyze <reference capture dirs> --out ref-analysis.json
lab/out/bin/rsh-lab diff --analysis ref-analysis.json --candidate-captures <dirs> --json diff.json
lab/out/bin/rsh-lab score --diff diff.json --out score.json
```

Known differences and limits of the evidence:
- **rsh-lab timing** compares the network path more than the server: the reference answers
  through Docker Desktop's port publishing and the lab's socat gateway (median about 1.6 ms a
  reply), the candidate on loopback in about 0.3 ms. Behind a relay container 56 of 67 classes
  match; the 11 others (`list-before-login`, `login` and nine nmap probes) are slower on the
  candidate, which has one more hop (VM to host). `nmap -sV` tool parity was not run: the tool
  container cannot reach a candidate on the host loopback, and the candidate could not be built
  for Linux here (*ring* needs a musl C toolchain).
- **Close with unread input**: vsftpd shuts the socket down and then exits, so a client sees the
  FIN and, if input was left unread, a RST 0.16–0.5 ms later; the engine does the same with
  `close_release_us`. vsftpd reads one line at a time and leaves what follows in the kernel
  (the blank line after `GET / HTTP/1.0`), while the engine reads in chunks and has already
  consumed it, so there the engine sends no RST. Only a client that watches packets, or
  writes after the close, can tell.
- **TLS session that ends with unread input**: vsftpd shuts the TCP socket down under TLS
  (no close_notify, but a FIN); the engine has no access to the TCP stream under the TLS layer
  and releases it at once, so with input pending the client may see a RST without a FIN. Not
  observed on the reference.
- **Assumed** (not observed): `timeouts.tls_handshake_secs`, `tls.pipelined_after_auth`, the
  exact recent-date window (`recent_window_secs`, only bounded) and `future_tolerance_secs`.
- **Data stall** (421 after a period without progress, checked every 300 s) was observed with a
  probe (421 and the close at 600.0 s with a 4 KiB receive buffer), not in the transcripts,
  since when it fires depends on the client's buffers; `data_stall_fires_after_a_period_without_progress`
  checks the engine against that figure.
- **Session reuse** on data connections needs a caller that reports resumption
  (`FtpServices::with_data_tls`); with only `with_tls`, a data connection that does not resume
  is accepted.
- `passive.announce` and `port_range` are the lab's `pasv_address` and port range: set them per
  deployment. The filesystem `order:` of volatile directories (`/dev`, `/proc`…) may differ
  between containers.

### RFC 959 representations and `LANG` (no reference server)

Block, compressed and record-structure framing and EBCDIC (code page 037; the table was
generated from Python's `cp037` codec) are checked against the byte layouts of RFC 959 3.1.1.2,
3.1.2.2 and 3.4 in unit tests, with round-trip and arbitrary-input property tests
(`src/framing.rs`), and end to end in `tests/options.rs`. No independent client or server was
run against them; vsftpd 3.0.5 has none of these. What a real server compresses is its own
choice: the engine sends literal runs only.

### Interop

In tests on loopback:
- curl 8.7.1 (SecureTransport): plain `ftp://`, explicit TLS (`--ssl-reqd`), implicit `ftps://`
  and uploads;
- the `suppaftp` 13.1 client crate;
- TLS with rustls on both the control and data connections.

## Assumed

For the illustrative personas (product behaviour not taken from a reference):

**Transfers**
- For transfers, the data-connection check (`PORT`/`PASV` first, then `PROT P`) comes before
  the path check.
- Each transfer consumes the `PASV`/`PORT` setup. A transfer refused before connecting keeps
  it.
- A stalled transfer gets `transfer.aborted` unless `transfer.stall_reply` is set. A client that
  breaks the data connection of an upload gets `transfer.upload_aborted` (default: `aborted`).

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

- A client that stays but never reads may see the connection close up to 2 s later, and the
  deadline of a departed client's lines has no test. Not compared with a capture.
- Input a client sent but the network had not delivered when the connection was reset is lost:
  the operating system drops it.
- A client that leaves while the server waits for its data connection is noticed only when that
  wait ends (`timeouts.data_connect_secs`); its later lines are recorded then.
- A close after an HTTP verb sends no reset. vsftpd reads its control connection one line at
  a time, so the blank line that follows `GET` is unread at the close and a reset follows the
  FIN (`PROVENANCE.md`, T-close). The engine reads in chunks (up to 4096 bytes) and its
  transport cannot peek, so it has read that line already and only the FIN is sent. Only a
  client that goes on reading after the end of the stream, or writes again, can tell. The
  over-long line is not affected: its rest is still unread.
- Timers use tokio time, because `rsh_base::Env` has no sleep. Wall clock, elapsed time and
  randomness do come from `Env`.
- Not implemented:
  - `STRU P` (page structure), and `TYPE E T`/`E C` carriage controls;
  - restart markers in block and compressed mode (`REST` counts bytes of the file);
  - `CLNT` beyond `custom_commands`;
  - `MDTM <YYYYMMDDHHMMSS> <file>` as a way to set the time (vsftpd 3.0.5 with
    `write_enable=YES` answers `213 File modification time set.`; the engine looks for a file
    of that name);
  - `SITE` sub-commands with behaviour other than `UMASK`, `CHMOD` and `CPFR`/`CPTO`;
  - `SITE CHMOD` and uploads on the seeded `MemoryFs` alone and on filesystems that keep the default
    `FtpFileSystem::set_mode` (read-only): the reply is `chmod.fail`.
- Wildcards (`listing.glob`): only the last component of an operand is a pattern (`*`, `?`,
  optionally `{a,b}`; `[…]` is literal); matches come in listing order; an expanded
  directory lists its entries without a header line. Matches and expanded entries together
  stay within `limits.max_listing_entries`.
- During a transfer only `ABOR` (with `transfer.watch_abor`) and `STAT` (with
  `commands.stat.during_transfer`) are served; other commands wait for the end of the
  transfer.
- One data connection per `PASV`: after the client's connection the listener is closed.
  `passive.foreign_peers: skip` only lets connections from foreign addresses be closed while
  waiting.
- `listing.glob`, `values` replies, `stat.during_transfer`, `site.copy`, `command_delays` and
  `passive.foreign_peers: skip` have no values captured from a real server (vsftpd 3.0.5 has
  none of them). `tests/options.rs` tests their mechanism with invented values; their defaults
  keep the earlier behaviour.
