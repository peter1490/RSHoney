# Provenance — captured ProFTPD 1.3.8c persona

Everything in this directory was read from the lab reference `proftpd-1.3.8c`, not written from
memory. This file says where each persona value was observed; values that no client can
observe, or that the reference never reached, are marked as such.

## Reference

| | |
|---|---|
| Lab reference | `proftpd-1.3.8c`, instance A (`lab/refs/proftpd-1.3.8c/`, persona Northwind Trading) |
| Product | ProFTPD 1.3.8c, Debian 13 packages `proftpd-core=1.3.8.c+dfsg-4+deb13u5`, `proftpd-mod-crypto` (same version), `ssl-cert=1.1.3` |
| Modules that matter | `mod_copy`, `mod_site_misc`, `mod_facts`, `mod_delay` (as Debian ships them), `mod_tls` |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Image | `rshlab/proftpd:1.3.8c-dfsg-4-deb13u5`, local build of `lab/refs/proftpd-1.3.8c/Dockerfile`, image id `sha256:c13d21e55407c7b8efd07cd539dd3ccc212645225131aad0f7c8627e1ca50901`, created 2026-12-24T00:51:05Z, x86_64 |
| Gateway | `alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed`: the server sees every client as `10.231.29.2` |
| Configuration | Debian stock `/etc/proftpd/` plus `conf.d/rshlab.conf` (`mod_tls` with `TLSRequired off`, `PassivePorts 18291 18294`, `MasqueradeAddress 127.0.0.1`) |
| Captured | 2026-12-24, on Linux x86_64 with Docker |

## Sessions

1. **Quick scenarios** (69 minus 3 slow), 2026-12-24T04:46:25Z, on a container recreated just
   before. The scenarios write to the tree and share it, in file order. The same day,
   `RSH_FTP_LIVE=1 cargo test --test proftpd_parity live_recapture` ran them again on another
   fresh container, with the same result.
2. **Time limits** (`login-timeout`, `no-transfer-timeout`, `accept-timeout`),
   2026-12-24T03:26:38Z, three runs of `lab_scenarios ... --only ID` side by side on the
   previous container of the same image (they write nothing).
3. **Added conversations** (`password-trailing-space` to `long-names`, 21 of them),
   2026-12-24T19:27:38Z. All 87 quick scenarios of that time were run in file order on a
   freshly recreated container; the checked-in transcripts of the 21 are from this run. Its
   first 66 agreed with the transcripts of session 1 (`lab_scenarios compare`: same 66,
   differ 0). Nine of the 21 replace captures of the same day whose time was not recorded.
4. **`further-words`**, 2026-12-24T19:34:56Z, with `--only` on the container of session 3 (it
   makes and uses its own names).
5. **`auth-then-command`**, 2026-12-24T19:44:49Z, with `--only` on the same container (it
   writes nothing). The other payloads named under `tls.bad_hello` below were sent by a probe
   in the same session.

```sh
lab/down.sh proftpd-1.3.8c && lab/up.sh proftpd-1.3.8c --no-build
cd crates/rsh-proto-ftp
cargo run --example lab_scenarios -- run --target 127.0.0.1:18290 --own-ip 10.231.29.2 \
    --sni ftp.northwind-trading.example \
    --scenarios tests/fixtures/captured-proftpd-1.3.8c/scenarios.yaml --out quick.json
# ... --only login-timeout --out t1.json (and the other two)
# sessions 3 to 5: the same `run` on a fresh container, then with --only further-words and
# --only auth-then-command; the merge takes the transcripts already checked in first and the
# new conversations after them
cargo run --example lab_scenarios -- merge \
    --scenarios tests/fixtures/captured-proftpd-1.3.8c/scenarios.yaml --own-ip 10.231.29.2 \
    --in quick.json --in t1.json --in t2.json --in t3.json \
    --out tests/fixtures/captured-proftpd-1.3.8c/transcripts.json
```

Earlier runs of the same scenarios (and one-off probe scripts) on the same day were used to
write the persona; the checked-in transcripts are only those of the two sessions above. Two
thresholds come from the probes, by bisection (lengths without CR LF): a command line of up
to 4100 bytes is served and one of 4101 is dropped unanswered (the scenarios cover both), and
one of 12306 bytes or more closes the connection (the scenarios cover 12000, still open, and
13005, closed; the exact boundary is from the probes only).

## Files

| File | What | How it was captured |
|---|---|---|
| `persona.yaml` | The engine persona | Written from the observations below |
| `fs.yaml` | The paths an attacker meets: `/`, `/etc` and `/etc/proftpd`, the two homes, the top level of `/srv`, `/tmp`, `/var`, `/usr`; names, sizes, modes, owners and link targets in `/usr/bin`, `/usr/sbin`, `/etc/init.d`, `/etc/apt` (with `trusted.gpg.d`), `/etc/alternatives`, `/etc/ssl`, `/dev` and a few names of `/proc` (no contents there except `/usr/lib/os-release` and `openssl.cnf`) | `docker exec ... find <dir> -maxdepth N -printf`, file bodies with `cat`, `readdir` order with `ls -U -a1`. Size only, never content: the TLS key, `blacklist.dat`, `ld.so.cache`, `resolv.conf` (it names the capture host's resolver), files without world read and files that are not text. `/.dockerenv` is left out. The system directories were added on the same day from a fresh container of the same image (`find -printf`, `ls -f` for the order) |
| `scenarios.yaml` | 92 client conversations | |
| `transcripts.json` | What the client observed in each, normalised (client address → `{own_ip}`, passive ports → `{p1},{p2}`/`{port}`, the per-scenario `normalise` rules); timings kept (`ms`) | |

Two deliberate differences between `fs.yaml` and the captured tree: the lab's own
`conf.d/rshlab.conf` is not in it (it names the lab), and directories that the container's
overlayfs reported with one link have 2 + their listed subdirectories, as on ext4.

What the normalisation hides, and why (rules are in `scenarios.yaml`):

- The reverse name of the client in `STAT` (the gateway container's name).
- `unique=` in `MLST`/`MLSD` (device and inode numbers).
- Dates and times of files made during the capture, and of `/` and `/etc`.
- The client's data port in a `STAT` sent during a transfer.
- `tls-variants`, `stat-after-listing`: the order of names made during the capture (`readdir`
  order of the host filesystem). `NLST` of the engine lists them in name order.
- `facts`, `list`, `stat`, `stat-after-listing`, `list-options`, `dot-patterns`,
  `further-words`: link counts of 1 that overlayfs gives (`/home`, a directory the server
  changed with `MFF` or `SITE CHMOD`), and those of directories the conversation made.
- `link-operations`, `link-listings`, `further-words`: times of files made during the
  capture (`213` replies, `modify=`).

## Persona fields and where they were observed

Scenario names are those of `scenarios.yaml`.

| Fields | Scenarios |
|---|---|
| `greeting`, `login.*` replies, `limits.max_failed_logins` | `login-ok`, `login-fail-limit`, `login-fail-then-ok`, `login-edge`, `login-anonymous` |
| `login.failed_delay` (1.5–2.95 s: seen 1.54–2.94 s), `login.check_delay` (50–300 ms, seen 52–423 ms), `login.account_check` | the `ms` of the same scenarios: only a real account outside `/etc/ftpusers` waits |
| `login.umask` | the modes of files and directories made (`write`, `site-misc`) |
| `pre_login`, `commands.site.before_login` | `pre-login`, `pre-login-site`, `gated-commands`, `site-help-topics` |
| `silent_close` | `http-get`, `http-post`, `smtp-ehlo`, `ssh-banner`, `verb-*`, `http-verbs-logged-in` |
| `wire.*` | `garbage`, `pipelined`, `bare-lf`, `variants`, `long-lines` |
| `wire.echo_max_bytes`, `limits.line_max`, `limits.over_long_line`, `limits.max_path_bytes` | `long-lines`, `long-line-close` and the bisection above |
| `argument_filter` | `deny-filter`, `glob` |
| `commands.feat`, `commands.help`, `commands.syst`, `commands.noop` | `feat-help`, `help-verbs` |
| `commands.cwd`, `cdup`, `pwd`, `paths` | `cwd`, `variants` |
| `listing`, `transfer.list`, `commands.stat` | `list`, `list-recursive`, `nlst`, `glob`, `stat` |
| `mlst` | `mlst`, `site-misc`, `other-owner`, `facts` |
| `transfer.retr`/`stor`/`appe`/`stou`, `commands.size`, `mdtm`, `rest` | `retr`, `size-mdtm`, `write`, `stou`, `restart-and-overwrite` |
| `commands.mfmt`, `commands.mff` | `mfmt`, `facts` |
| `commands.site.copy` | `site-copy`, `copy-permissions`, `pre-login-site`, `variants` |
| `transfer.during` (verbs refused, `NOOP`, `AUTH`, `CCC`; commands read only as data moves), `commands.stat.during_upload`, `commands.abor` | `during-upload`, `abort-upload`, `abort-upload-ascii`, `quit-upload`; for downloads and `PROT P`, the probes below |
| `commands.stat.general_after_transfer` | `stat-after-listing`, `during-upload` |
| `transfer.linger_secs` | `linger`; a `LIST` behaves the same (probe: its 226 came 10.5 s after the data) |
| `commands.site.chmod`/`chgrp`/`utime`/`mkdir`/`rmdir`/`symlink`, `error_texts`, `unix_permissions`, `unix_writes` | `site-misc`, `other-owner`, `refusals-more`, `variants` |
| `commands.type`/`mode`/`stru`/`allo`/`abor`, `custom_commands` | `params`, `variants` |
| `commands.opts`, `lang`, `host`, `gated_commands`, `without_argument`, `with_argument`, `after_login*` | `opts`, `pre-login`, `gated-commands`, `help-verbs`, `variants`, `facts` |
| `passive`, `active` | `active`, `no-data-setup` |
| `tls.*`, `ccc*` | `tls-session`, `tls-variants`, `tls-no-resume`, `gated-commands` |
| `timeouts.login_secs`, `no_transfer_secs`, `data_connect_secs`, `replies.*_timeout`, `transfer.connect_timeout_closes` | the three slow scenarios |
| `error_texts.busy`, `invalid_argument`, `name_too_long` | `bad-arguments`, `rename-gate`, `copy-failures`, `further-words`, `long-names` |
| `wire.telnet` (`negotiate`), `wire.nul_truncates` | `telnet-and-odd-bytes` |
| `wire.untrimmed_verbs` | `password-trailing-space`, `copy-words`, `telnet-and-odd-bytes`, `further-words`; `USER`, `STOR`, `STOU`, `APPE`, `RETR`, `LIST`, `NLST`, `MLSD`, `RNTO`, `XMKD`, `XRMD` from probes |
| `wire.tab_separates`, `login.user_echo_first_word`, `tls.prot_missing`/`pbsz_missing`, `commands.opts.utf8_on_words`/`utf8_off_words` | `reply-words`, `copy-words` |
| `login.max_user_bytes`, `user_too_long` | `bad-arguments` |
| `paths.tilde` | `tilde`, `further-words` |
| `listing.honoured_flags`, `almost_all_without_dots`, `human_sizes`, `link_argument_from_cwd`, `hidden_names_need_all`, `glob.nlst_dot_patterns`, `backslash_escapes`, `nlst_reverse_order` | `list-options` |
| `listing.recursive_dot_is_bare`, `glob.dot_files_need_dot` | `dot-patterns` |
| `listing.nlst_skips_dangling_links`, `mlst.links_as_links` | `link-listings` |
| `listing.nlst_drops_dot_slash`, `nlst_ignores_directory_flag` | `further-words` |
| `commands.cwd_resolves_links` | `working-directory`, `link-listings` |
| `commands.rmd_resolves_dots`, `dele_checks_directory_first` | `bad-arguments` |
| `commands.rnfr_pending`, `commands.rnto.file_onto_directory_reason` | `rename-pending`, `rename-gate`, `further-words` |
| `commands.walk_errors` | `bad-arguments`, `further-words` |
| `commands.rest` (`ascii_refused`, `like_strtoull`, `extra_words`), `transfer.restart_beyond_end`, `stou_after_restart` | `restart-ascii`, `further-words` |
| `transfer.retr.one_byte`/`no_bytes`, `retr_nothing_left` | `dot-patterns` |
| `transfer.refusal_closes_data`, `argument_filter.drops_data` | `glob`, `deny-filter`, `tls-no-resume`; that the data connection ends rather than resets: `glob` over TCP |
| `transfer.upload_onto_directory` | `retr` (`RETR`); `STOR` and `APPE` of a directory from a probe |
| `commands.mfmt.loose_values`, `commands.mff.loose_values`, `fail_other` | `mfmt`, `facts`, `mfmt-loose` |
| `commands.site.copy_command`, `copy_command.single_space_words` | `site-copy`, `copy-directories`, `copy-words` |
| `commands.site.copy.merges_directories`, `copies_links`, `keeps_mode`, `invalid_sources`, `skips_extra_spaces`, `directory_denied_reason`, `unreadable_directory_reason`, `bare_cpto_pending` | `copy-directories`, `copy-failures`, `bare-cpto`; `keeps_mode` from probes |
| `commands.site.groups`, `symlink_absolute`, `utime_utc_form`, `utime_normalises` | `site-commands`, `link-operations` |
| `passive.epsv_bad_argument`, `epsv_ignores_extra_words` | `bad-arguments` |
| `active.eprt_parse` (`protocol_first`), `eprt_bad_syntax`, `eprt_after_epsv_all`, `port_zero` | `active-arguments`, `bad-arguments` |
| `tls.bad_hello` | `auth-then-command`; the probe got the same `421` for another command, an HTTP and a `CONNECT` request line, and after the TLS alert for a broken record |

## Probes of transfers

What depends on data still being on its way cannot be replayed, so it was observed with
one-off scripts run in a container on the lab network (no gateway, 48 MiB file), 2026-12-24
04:00–04:45 UTC. `tests/proftpd_parity.rs` (module `during`) checks the engine against these.

- A plain `TYPE I` download: nothing is read until the transfer ends; `ABOR` then gets
  `226 Transfer complete` and `226 Abort successful` (`transfer.during.not_plain_binary_downloads`).
- An ASCII download, and a `TYPE I` download over `PROT P`: commands are answered at once.
  `PASV PORT EPRT EPSV LIST NLST MLSD RETR STOR APPE STOU RNFR RNTO` get
  `450 <VERB>: data transfer in progress`; `NOOP`, `200 NOOP: data transfer in progress`;
  `AUTH TLS`, `534`; the others are run. `QUIT` gets `221` and the connection closes.
- `STAT` then: the upload form of `during-upload` with `RETR <absolute path> (<size>/<sent>)`;
  in active mode the line reads `Active data transfer to from` (`words.active_transfer`).
- `ABOR` during an ASCII download: `426 Transfer aborted. Data connection closed.` then
  `226 Abort successful`; during a `PROT P` download: `226 Abort successful` then
  `426 Transfer aborted. Data connection closed` (`during.abort_protected`), three of three.
- The client closing the data connection in the middle of a download: `426 Transfer aborted.
  Data connection closed` (`transfer.aborted`).

Some conversations: not sent, the survey needs the server to stay up.

## Not observed (assumed, or never reached)

- `timeouts.idle_secs` and `data_stall_secs` are the configured values (1200, 600): the login
  and no-transfer limits come first, and no transfer was stalled. `tls_handshake_secs` is a
  bound.
- `limits.argument_anomaly_len`, `max_session_input_bytes`, `max_session_secs`,
  `write_timeout_secs`, `max_upload_bytes`, `max_listing_entries`, `data_chunk_bytes`,
  `transfer.over_cap`: bounds of the engine.
- `replies.permission_denied`, `replies.not_implemented`, `tls.unavailable`,
  `tls.login_requires_tls`, `tls.data_requires_private`, `passive.pasv_on_ipv6`,
  `passive.unavailable`, `commands.abor.aborted`: unreachable with this configuration.
- `commands.mff.denied` (worded like `MFMT`'s), commands sent while a listing goes out (the
  engine reads them when it has gone), the order of the replies to `ABOR` during a `PROT P`
  upload (the engine uses `commands.abor`), `linger_secs` for a transfer that was aborted,
  `listing.recent_window_secs`, `future_tolerance_secs`, `tls.pipelined_after_auth`,
  `passive.epsv_all_allows_eprt`.
- `RANG` in binary mode: only the ASCII refusal was captured.

## Real clients

On 2026-12-24 the same three client runs were made against the reference (fresh container) and
against `examples/lab_candidate` with this persona (`--fixtures captured-proftpd-1.3.8c`), and
their outputs compared:

- Python 3.13 `ftplib`: login (also a wrong password), `FEAT`, `SYST`, `NLST`, `LIST`, `MLSD`,
  `CWD`, `SIZE`, `MDTM`, `RETR` with and without `REST`, `MKD`, `STOR`, rename, `SITE
  CPFR`/`CPTO`, delete, `SITE HELP`, `SITE CHMOD`, `FTP_TLS` with `PROT P`, then `STAT` before
  and after transfers: identical (98 lines) but for the client's own name and address in the
  three `STAT` replies.
- curl 8.5.0 (`EPSV`), 8 invocations including `--ssl-reqd`, `-I`, anonymous and `-Q 'SITE
  CPFR'`/`CPTO`: identical output, exit codes and server replies.
- nmap 7.94SVN `-sV --script ftp-anon,ftp-syst,banner`: identical except the timing lines.
