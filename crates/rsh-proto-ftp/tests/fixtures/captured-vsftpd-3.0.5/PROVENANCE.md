# Provenance — captured vsftpd 3.0.5 persona

Everything in this directory was read from the Golden Lab reference `vsftpd-3.0.5`, not written
from memory. This file says where each persona value was observed; values that no client can
observe, or that the reference never reached, are marked as such.

## Reference

| | |
|---|---|
| Lab reference | `vsftpd-3.0.5`, instance A (`lab/refs/vsftpd-3.0.5/`, persona Northwind Trading) |
| Product | vsftpd 3.0.5, Debian 13 package `vsftpd=3.0.5-0.2` (with `ssl-cert=1.1.3`) |
| TLS library | OpenSSL 3.5.9 (`libssl3t64 3.5.9-1~deb13u1`) |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z`, Debian 13.8 |
| Image | `rshlab/vsftpd:3.0.5-0.2`, local build of `lab/refs/vsftpd-3.0.5/Dockerfile`, created 2026-12-16T05:37:46Z, arm64; manifest-list digests of the three (cached) builds used: `sha256:4a58ce4d…3a8b`, `sha256:541abf99…a582`, `sha256:e9f84611…5cee` |
| Gateway | `alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed`: the server sees every client as `10.231.9.2` |
| Configuration | Debian stock `vsftpd.conf` plus the lab lines (`listen=YES`, `ssl_enable=YES`, passive ports 18141–18144 with `pasv_address=127.0.0.1`); see `/etc/vsftpd.conf` in `fs.yaml` |
| Captured | 2026-12-16, 05:44–06:52 UTC, Docker Desktop on macOS (arm64) |

## Files

| File | What | How it was captured |
|---|---|---|
| `persona.yaml` | The engine persona | Written from the observations below |
| `fs.yaml` | 118 paths of the reference's filesystem: `/`, `/etc` (text files), the two homes, `/home/jsmith/reports`, the top-level directories | `docker exec rshlab-vsftpd-3-0-5-ftp-1 find <paths> -printf '%y\|%m\|%n\|%U\|%G\|%u\|%g\|%s\|%T@\|%p\|%l\n'`, file bodies with `cat`; per-directory `order:` from `ls -fa <dir>` (the order `readdir` returns). `/etc/resolv.conf` (Docker's resolver), `/etc/ld.so.cache` and one library are size-only, not content |
| `scenarios.yaml` | 66 client conversations | 57 written for the first capture, 9 added on 2026-12-24 (see below) |
| `persona-writable.yaml` | The persona of the same server with `write_enable=YES` | `persona.yaml` with the values observed below |
| `scenarios-writable.yaml`, `transcripts-writable.json` | 18 write conversations and what the reference answered | See "The write-enabled variant" and "Session of 2026-12-24" |
| `transcripts.json` | What the client observed in each scenario on the reference, normalised (client address → `{own_ip}`, passive ports → `{p1},{p2}`/`{port}`, the container-start times of `/dev`, `/etc`, `/run`, `/proc`, `/sys` → `{boot}`); timings kept as observed (`ms`) | `cargo run --example lab_scenarios -- run --target 127.0.0.1:18140 --own-ip 10.231.9.2 --sni ftp.northwind-trading.example --scenarios scenarios.yaml --out ref.json [--slow] [--only ID]`, merged with `lab_scenarios merge` |

Repetitions: the 55 quick scenarios were captured twice (06:04 and 06:49 UTC) and were identical
after normalisation; `login-repeat`, `auth-tls-p` and `list-dot-filter` come from a later run
(the first `auth-tls-p` capture overlapped another session and showed `client count was 2`).
The two slow scenarios (`accept-timeout`, `idle-timeout-logged-in`) were captured once. The lab
corpus `lab/corpus/ftp` (72 probes) was captured 3 times; its analysis classified every byte as
constant.

Other evidence (raw files under `lab/out/rsh-proto-ftp/`, not committed):

- **T-ok**: 24 successful logins, PASS → 230 in 30–39 ms (`login-timing-ref.txt`).
- **T-fail**: 144 failed logins sampled with a script (24 sequential, 120 over 10 parallel
  connections): PASS → 530 in 2201–3851 ms, p05 2434, median 3028, p95 3616
  (`login-timing-ref*.txt`); the failures in the scenario runs fell in 2078–3672 ms.
- **T-stall**: a download into a client that stops reading (4 KiB receive buffer):
  `421 Data timeout. Reconnect. Sorry.` and the close at 600.0 s (`ref-data-stall2.txt`).
- **T-close**: closes seen from inside the lab network, without the gateway (a client in a
  container on `rshlab-vsftpd-3-0-5_lab` talking to `10.231.9.10:21`; `rstcheck-ref.txt`,
  `closecheck-ref.txt`, `latecheck-ref.txt`, `gapfine-ref.txt`, 2026-12-16 ~11:00 UTC). After
  `QUIT`, an over-long line, an HTTP verb and the third failed login, the client reads the
  reply and then the end of the stream (FIN), even when it starts reading 1 s late. When input
  was left unread (the rest of a 5000- or 8000-byte line, the blank line after `GET`), a RST
  follows the FIN: polled every 0.16 ms, 20 closes saw it after 1–3 polls (about 0.16–0.5 ms,
  median 0.3 ms). Without unread input there is no RST until the client sends more.
  The engine differs after `GET`: it has read the blank line already (it reads in chunks), so
  it sends the FIN only (`README.md`, known gaps).
- **K**: curl 8.7.1 (macOS, LibreSSL 3.3.6), 24 cases (`curl-ref/`).
- **P**: Python 3.14.6 `ftplib`, 10 cases (`ftplib-ref.json`).

## Persona fields and where they were observed

Scenario ids refer to `transcripts.json`; `C:` to corpus probes; T, K, P as above.

| Field(s) | Value | Evidence |
|---|---|---|
| `greeting` | `220 (vsFTPd 3.0.5)` | every scenario, `C:banner` |
| `wire.verbs_case_insensitive` | true | `blank-and-spaces`, `C:lowercase` |
| `wire.line_ending` | `lf_accepted` | `line-limit-lf`, `pre-login-more`, `C:bare-lf` |
| `wire.telnet` | `literal` | `control-bytes`, `C:telnet-iac` |
| `wire.skip_extra_spaces`, `trim_trailing_whitespace` | false | `blank-and-spaces`, `auth-variants` (`AUTH  TLS`, `AUTH TLS ` → 504), `list-flags` (`LIST  reports` → empty) |
| `wire.strip_trailing_crs` | true | `pre-login-more` (`SYST\r\r\n`), `control-bytes` |
| `wire.pipelining` | process, flush each | `C:early-input`, `control-bytes` |
| `limits.line_max` 4096, `line_max_includes_terminator`, `over_long_line` (+ `_immediate`) | 500 `Input line too long.`, close | `line-limit-crlf`, `line-limit-lf`, `line-limit-after-login`, `C:long-line`, `C:very-long-line` |
| `limits.max_failed_logins` | 3 | `login-fail-limit`, `C:max-login-fails` |
| other `limits` | engine bounds | not observable (operational) |
| `timeouts.idle_secs` 300, `replies.idle_timeout` | `421 Timeout.` | `idle-timeout-logged-in`, `C:idle-timeout` |
| `timeouts.data_connect_secs` | 60 | `accept-timeout` |
| `timeouts.data_stall_secs` 300, `data_stall_periodic`, `transfer.stall_reply` | `421 Data timeout. Reconnect. Sorry.`, close | T-stall (not in `transcripts.json`: the result depends on client buffers; `tests/vsftpd_parity.rs` checks the 600 s figure) |
| `timeouts.tls_handshake_secs` | 300 | **assumed** (not observed) |
| `timeouts.close_release_us` | 300 (FIN, then the socket is released; unread input then gives a RST) | T-close (median gap; the tokio timer rounds it up to 1 ms) |
| `replies.unknown_command`, `not_implemented` | `500 Unknown command.` | `post-login-commands` (MLSD, MLST, CCC, HOST, CLNT, LANG, FOOBAR) |
| `replies.syntax_error` | `504 Unknown AUTH type.` | `pre-login-security` (`AUTH` alone; the only verb that reaches it) |
| `pre_login.allowed`, `reply`, `unknown` | FEAT OPTS AUTH PBSZ PROT QUIT; 530 | `pre-login-info`, `-transfer`, `-misc`, `-write`, `-security`, `-more` |
| `pre_login.plain_only` | AUTH | `tls-prot-variants` (AUTH under TLS → 530) |
| `pre_login.max_rejections`, `too_many` | 10; `500 Too many errors.`, close | `pre-login-error-limit` |
| `login.*` replies | | `login-ok`, `login-edge`, `login-repeat`, `pass-empty`, `login-fail-then-ok` |
| `login.same_user_after_login`, `user_after_login` | 331 `Any password will do.`; 530 | `login-repeat` (also `USER` alone after login) |
| `login.user_without_argument` | 331 | `login-edge` |
| `login.check_delay` | 25–45 ms | T-ok |
| `login.failed_delay` | 2000–4000 ms, mean of 3 draws (on top of `check_delay`) | T-fail (fitted to T-fail: the model gives p05 2.48 s, median 3.04 s, p95 3.59 s with `check_delay`) |
| `login.home`, `chroot` false | `/home/{user}`, not chrooted | `login-ok`, `cwd-paths` (`CWD /etc`) |
| anonymous refused | `530 Login incorrect.` after 331 | `login-anonymous`, `C:user-anonymous`, K:anonymous |
| `tls.mechanisms`, `auth_ok`, `auth_unknown` | TLS TLS-C SSL TLS-P (any case) | `auth-variants`, `auth-ssl`, `auth-tls-p` |
| `tls.ssl_implies_private`, `private_mechanisms` | SSL, TLS-P → PROT P | `auth-ssl`, `auth-tls-p` (STAT) |
| `tls.pbsz_*`, `prot_*`, `prot_requires_pbsz` false | | `tls-prot-variants`, `post-login-commands` |
| `tls.auth_after_login` | `500 Unknown command.` | `post-login-commands`, `tls-session` |
| `tls.refused_users` | anonymous, ftp: 530 `Anonymous sessions may not use encryption.` | `tls-anonymous` |
| `tls.data_handshake_after_mark` | handshake after the 150 | `tls-session`, `tls-data-no-resume` |
| `tls.data_not_resumed` | 522 `SSL connection failed: session reuse required`, close | `tls-data-no-resume`, K:tls-list, P:tls (curl and ftplib do not resume) |
| `tls.data_tls_failed_close` | close without reply | `tls-data-plain-client` |
| `tls.close_notify` false | control closes without close_notify (data connections send it) | `tls-session`, `auth-tls-p` (end `error`) |
| `tls.pipelined_after_auth` | discard | **assumed** (not probed) |
| `tls.already_active`, `unavailable`, `login_requires_tls`, `data_requires_private`, `data_tls_failed` | | unreachable with this configuration (placeholders) |
| `paths.*` | invalid empty argument, clamp `..`, `~` = home, no backslash separator | `cwd-paths` |
| `listing.line`, dates, `utc_offset` | `ls -l` columns, `Mmm dd HH:MM` / `Mmm dd  YYYY`, UTC | `list-jsmith`, `list-upload`, `list-root`, `stat-paths` |
| `listing.recent_window_secs`, `future_tolerance_secs` | 15724801, 0 | **bounded, not verified**: a file 37 days old shows the time, one 292 days old the year; no future-dated file was observed |
| `listing.hidden`, `dot_entries`, `dot_entries_sorted`, `sort` | | `list-jsmith`, `list-flags`, `nlst-jsmith` |
| `listing.honoured_flags` `artFl`, `argument` `directory_or_filter` | one option word, then a directory or a glob filter | `list-flags`, `list-jsmith`, `nlst-jsmith`, `list-dot-filter` |
| `listing.dot_filter_implies_all` | true | `list-dot-filter` |
| `listing.classify` | `/` on directories (long and names), `@` on links (names only) | `list-flags`, `list-dot-filter` |
| `listing.nlst_prefix`, `link_arrow` | | `nlst-jsmith`, `list-dot-filter`, `list-root` |
| `listing.unreadable` | `226 Transfer done (but failed to open directory).` | `list-upload` |
| `fs.yaml` `order:` | `readdir` order | `list-flags` (`-at`/`-art` keep it for equal times) |
| `passive.pasv`, `epsv`, `epsv_*`, `after_epsv_all`, `epsv_all_allows_eprt` | | `passive-extended`, `data-setup-reset` |
| `passive.announce` `control_local`, `port_range` 18141–18144 | | **lab deployment values** (`pasv_address`, `pasv_min_port`/`pasv_max_port`), not product defaults: set them for each deployment |
| `passive.check_peer`, `bad_peer`, default `foreign_peers` (refuse) | `425 Security: Bad IP connecting.`, listener closed | probe of 2026-12-22: control connection from the lab host to the server's own address, data through the gateway; the client's own later connection was refused or reset (`tests/vsftpd_parity.rs`) |
| `passive.pasv_on_ipv6`, `unavailable` | | unobservable here (IPv4 lab) |
| `active.*` | lenient EPRT, setup cleared first | `active-mode`, `data-setup-reset`, P:active (`500 Illegal PORT command.` for a foreign address) |
| `transfer.list`, `transfer.retr` | 150 texts (RETR always says BINARY), 226 | `list-*`, `retr`, `retr-etc`, `tls-session` |
| `transfer.mark_before_connect` false | 150 after the data connection | `order-preliminary` |
| `transfer.no_data_connection`, `cant_open` | 425 | `no-data-setup`, `accept-timeout`, `active-mode` |
| `transfer.not_found`, `ascii_download` none | | `retr`, `retr-etc` (TYPE A sends the bytes unchanged) |
| `transfer.watch_abor` false, `aborted` | | `abor-during-transfer` |
| `transfer.stor`, `upload_denied`, `stou_name`, `over_cap`, `ascii_upload` | | unreachable (writes are refused by `gated_commands`) |
| `commands.syst`, `feat`, `help`, `noop`, `quit`, `allo` | | `login-ok`, `post-login-commands`, `pre-login-info`, `C:feat`, `C:help` |
| `commands.stat` (general, words, path) | | `login-ok`, `tls-session`, `auth-ssl`, `stat-paths` |
| `commands.site` (HELP, UMASK, initial 077) | | `site` |
| `commands.pwd`, `cwd`, `cdup`, aliases `X*` | | `cwd-paths`, `write-refused` |
| `commands.size`, `mdtm` | | `size-mdtm` |
| `commands.rest` (`lenient_max_digits` 15) | | `rest-parse`, K:retr-rest |
| `commands.type`, `mode`, `stru` | | `type-mode-stru`; probe of 2026-12-22: `TYPE E N`, `E T`, `L 7`, `L 16`, `L`, `MODE C`, `Z`, `S x`, `STRU P`, `r`, `F x` get the same replies, so no `values` are needed; `LANG` is unknown |
| `commands.stat.during_transfer` absent | | probe of 2026-12-22: `STAT` sent while a download was stalled was answered only after its `226` |
| `commands.abor` (`idle_keeps_data`) | | `data-setup-kept`, `post-login-commands` |
| `commands.opts` (`utf8_exact`) | | `post-login-commands` |
| `custom_commands` (GET POST HEAD OPTIONS CONNECT) | 500 `HTTP protocol commands not allowed.`, close | `http-*`, `C:http-get`, `C:nmap-getrequest` |
| `gated_commands` | writes: 550 `Permission denied.`; REIN SMNT ACCT: 502 | `write-refused`, `post-login-commands`, K:upload/append/dele/rename/mkd |
| `unix_permissions` | permission bits of `fs.yaml` | `cwd-paths`, `size-mdtm`, `list-upload`, `retr-etc` |
| `identity.hostname` | `nwt-ftp01` | not sent by the server; host name of the lab instance |

The lab accounts, their passwords and their Unix identities (jsmith 1000:1000, upload 1001:1001,
user private groups from `useradd -m`) are supplied by the test harness
(`tests/parity/engine.rs`), not by the persona.

## The write-enabled variant

`persona-writable.yaml` is the same reference with `write_enable=YES`. Captured 2026-12-22 on
Linux x86_64 (the image built there from the same lab files): the line was appended to
`/etc/vsftpd.conf` in the running container, vsftpd reloaded it on `SIGHUP`, and root made
`/tmp/w-root` (10 bytes, 0644). Then `lab_scenarios run` with `scenarios-writable.yaml`
(`--own-ip 10.231.9.2`) and `lab_scenarios merge`. Two captures, each from a fresh container,
were identical after normalisation. `tests/vsftpd_parity.rs` replays them (the engine's tree
is `fs.yaml` plus `/tmp/w-root`); `lab_candidate --writable` serves the persona.

| Field(s) | Observed | Scenarios |
|---|---|---|
| `transfer.stor`, `appe` | `150 Ok to send data.`, `226 Transfer complete.` | `w-store`, `w-appe` |
| `transfer.stou`, `stou_name`, `stou_naming` | `150 FILE: name`: `STOU.1`, `STOU.2` without argument (never a bare `STOU`); with one, the name or path as given, then `.1`, `.2` | `w-stou`, `w-stou-path` |
| `transfer.upload_denied` | `553 Could not create file.` | `w-store-errors`, `w-other-owner` |
| `transfer.rest_stor_keeps_tail` | `REST 4` + `STOR ab` over `0123456789` gives `0123ab6789`; `APPE` ignores `REST` | `w-rest-stor` |
| `transfer.ascii_upload` none | a `TYPE A` upload is stored as sent | `w-store-ascii` |
| `commands.mkd`, `rmd`, `dele`, `rnfr`, `rnto` | their success and failure texts; `503 RNFR required first.` | `w-mkd`, `w-dele`, `w-rename` |
| `commands.rnfr_persists` | `RNFR`, `NOOP`, `RNTO` renames; a failed `RNTO` forgets the name | `w-rename` |
| `commands.site` | `SITE HELP` → `214 CHMOD UMASK HELP`; `CHMOD` texts; the mode is the leading octal digits (`abc` and `8` are 0, `75x` is 75); set-id bits are dropped | `w-chmod` |
| `unix_writes` | files 0666 and directories 0777 less the umask (077 at login), owned by the user; an overwritten file keeps its mode; no write where the directory or file forbids it; in `/tmp` another's file is neither removed, renamed, written nor chmod-ed, while `RNFR` accepts it | `w-umask`, `w-other-owner`, `w-store-errors` |
| `login.writable` true | uploads work | all |
| `transfer.upload_aborted` | `426 Failure reading network stream.` after a reset of the data connection; the bytes received stay in the file | by hand, 2026-12-22 (no scenario) |

Also observed, and matched by the engine: after a refused `STOR` or `RETR` the passive setup
is kept, so the next transfer command uses the data connection already made
(`w-after-refusal`). Not modelled: the link counts of directories, which are those of the
lab's overlay filesystem and are masked for `..`.

## Session of 2026-12-24

The same image built from the same lab files on Linux x86_64, run as a private container
(`docker run` with the persona certificate, `VSFTPD_PASV_MIN/MAX` = 18296-18299, ports
published on loopback, no socat gateway: the server saw the client as the Docker network's
gateway, masked as `{own_ip}`). Captured with `lab_scenarios run --only ID`, merged into the
transcripts.

| Observation | Scenarios |
|---|---|
| `TYPE E T`, `E C`, `E N`, `A C` get `500 Unrecognised TYPE command.`; `STRU P` and `MODE C` their 504; `REST` with a marker (`abc`, `110 1`, `-1`, `5,6`) is accepted as `0` | `type-carriage-and-page` |
| `SITE` with `CHGRP`, `UTIME`, `EXEC`, `IDLE`, `ZONE`, `WHO`, `MKDIR`, `CPFR`, `CPTO`: `500 Unknown SITE command.` | `site-unknown` |
| `[...]` is not a wildcard; a pattern in a directory component is not expanded (`226 Transfer done (but failed to open directory).`); `{a,b}` matches | `list-brackets` |
| `MDTM <time> <file>` with `write_enable=YES` (`commands.mdtm.set`): the argument is split when it names nothing, starts with a digit and its first word is 8 or 14 bytes long, or longer than 15 with `.` at the fifteenth; fields are read like `atoi` and carry over (month 13, 30 February, hour 25); times are kept within 1901-12-13 20:45:52 and 2446-05-10 22:38:55 (the filesystem's limits); another user's file, a directory, a missing name and an empty name get `550 Could not set file modification time.`; 13 or 15 characters (`20200101000000.` too) are part of a file name. With writes off the whole argument is a file name | `w-mdtm-set`, `w-mdtm-shapes` (writable); the read-only case by hand |

Three more conversations were added later the same day, `type-spacing`, `ascii-resume` and
`tilde-arguments`. On 2026-12-24T19:39:55Z they were captured again from the lab reference
itself (`lab/up.sh vsftpd-3.0.5`, image id `sha256:00576a34…c7cd`, x86_64, client
`10.231.9.2` through the gateway) and agreed with the checked-in transcripts
(`lab_scenarios compare`: same 3). At 2026-12-24T19:40:38Z, with `write_enable=YES` set in
that container as under "The write-enabled variant", all 18 write conversations were run and
agreed too (same 18), `w-mdtm-set` and `w-mdtm-shapes` among them.

`auth-then-command`, `auth-then-http` and `auth-then-connect` (`tls.bad_hello`) were
captured on a fresh container of the same image at 2026-12-24T19:44:49Z and merged into
`transcripts.json`. A probe in the same session: another command line, an unknown record
version and a long line get the `wrong version number` text; a TLS record that cannot be
taken (a broken or unexpected one) gets the library's alert and then the text of its error;
fewer than five bytes are waited on.

Observed by hand in the same session as the table above (no scenario):

- A client that closes, or shuts down its side, while the server waits for its data
  connection: the server goes on waiting, sends the listing to a connection made 3 s later,
  and then serves the commands it had already received. The engine does the same and reports
  the departure at once (`tests/departed.rs`).
- Closes: after `GET / HTTP/1.1` with its headers, or `GET` and a blank line, the client reads
  the reply, the FIN and then finds `EPIPE` (a reset) on the socket; after the request line
  alone there is no reset. `wire.unread_input_resets`; `tests/reset.rs`.

