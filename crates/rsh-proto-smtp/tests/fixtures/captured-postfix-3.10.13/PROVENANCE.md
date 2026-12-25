# Provenance — captured Postfix 3.10.13 persona

Everything in this directory was read from the Golden Lab reference `postfix-3.10.13`, not
written from memory. This file says where each persona value was observed; values that no
client can reach on this reference are marked as such, with where they come from instead.

## Reference

| | |
|---|---|
| Lab reference | `postfix-3.10.13`, instance A (`lab/refs/postfix-3.10.13/`, persona Northwind Trading) |
| Product | Postfix 3.10.13, Debian 13 package `postfix=3.10.13-0+deb13u1` (with `ssl-cert=1.1.3`) |
| TLS library | OpenSSL 3.5.9 (`libssl3t64 3.5.9-1~deb13u1`) |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Image | `rshlab/postfix:3.10.13-0-deb13u1`, local build of `lab/refs/postfix-3.10.13/Dockerfile` |
| Configuration | Debian postinst `main.cf` ("Internet Site", compatibility level 3.9) plus `myhostname`, `mydestination`, the persona certificate, `inet_protocols = ipv4`; no SASL; aliases postmaster, root, info, sales, abuse |
| Gateway | socat: the server sees every client as the gateway address |
| Captured | 2026-12-16 (scenarios ~13:00 local time; `rsh-lab` captures 11:40 UTC); the 20 added scenarios and the observations below dated 2026-12-22 on an image built from the same files. Docker Desktop on macOS (arm64) |

## Files

| File | What | How it was captured |
|---|---|---|
| `scenarios.json` | 256 client conversations (250 quick, 6 slow) | 194 written for the first capture (`lab/out/rsh-proto-smtp/scripts/gen_scenarios.py`); 20 added on 2026-12-22 (`bdat-limit-*`, `long-line-straddle`, `addr-*`, `params-*`, `bdat-null*`); 42 added on 2026-12-24 in three rounds of 16, 18 and 8 (see below) |
| `transcripts.json` | What the client observed in each scenario on the reference, normalised by `tests/parity/scenario.rs` (queue ids → `{queue_id}`, arrival times kept only above 500 ms) | `cargo run --example lab_scenarios -- --target 127.0.0.1:18130 --scenarios scenarios.json --out ref-new.json`, and `--slow` for the six timeout scenarios (`ref-slow.json`), merged in scenario order |
| `persona.yaml` | The engine persona | Written from the observations below |

## Session of 2026-12-24

Same lab files, image built on Linux x86_64 (`postfix=3.10.13-0+deb13u1`, `libssl3t64
3.5.9-1~deb13u1`), reference up with `lab/up.sh postfix-3.10.13`. In the first round sixteen
scenarios were added and captured with `lab_scenarios --only ID --jobs 2`; their transcripts were merged into
`transcripts.json` without touching the earlier ones.

- **Address literals** (`lit-*`, `addr-more`, `addr-routes-literal`): IPv4 literals may have
  leading zeros (`[127.000.000.001]` is the loopback literal and local, see `addr-routing-*`
  for how they are read); other literals are
  relayed (`[127.0.0.2]`, `[10.231.8.11]`, `[IPv6:...]`: `454 4.7.1`); `[x:1]`, `[1.2.3]`,
  blanks inside brackets, a bare `127.0.0.1` domain are bad syntax. `a@@domain`, `"a@"@domain`
  are refused as recipients (`syntax.reject_at_before_domain`), `""@localhost` is delivered
  (`recipients.empty_local_part_exists`).
- **Control bytes** (`echo-control-bytes`): an unsupported parameter is echoed with its
  control bytes (`syntax.echo_control_bytes`); VT and FF split words.
- **Input after STARTTLS that is no TLS hello** (`tlsg-*`): plaintext, junk and HTTP close
  without a byte; a bad handshake message, a long record, an alert record and an SSL 3.0 hello
  get a two-byte TLS alert and a close (`starttls.silent_on_non_tls`,
  `starttls.hello_alerts`). An SSLv2 form of the first record (high bit set, message type 1)
  is waited on only up to the length it announces, at most 16384 (`tlsg-ssl2*`,
  `tlsg-high-bit`): a longer one gets a record-overflow alert, a shorter one than 9 bytes or
  of version 2 gets an alert at once. `tlsg-heartbeat`, `tlsg-unknown-type`, `tlsg-appdata*`,
  `tlsg-ccs`, `tlsg-alert-33`, `tlsg-version-4` and `tlsg-short-ssl3` are the other record
  heads, added 2026-12-24 with `lab_scenarios --only ID --reps 2`.
- **Routed addresses** (`addr-routing-*`, added 2026-12-24 with `lab_scenarios --only ID
  --reps 2`): a local domain at the end is taken off and the rest read again, `site!user` as
  `user@site` and `user%host` as `user@host`; an operator that names no domain is `501 5.1.3`
  (`501 5.1.7` for the sender). A literal part with a leading zero is octal when it is compared
  with the server's addresses (`[0127.0.0.1]` and `[010.231.008.010]` are relayed,
  `[127.000.000.001]` is local). `recipients.resolve_routing`.

The second round was the 14 record heads and 4 `addr-routing-*` scenarios named above. All 18
were captured again at 2026-12-24T19:57:29Z on the lab reference (image id
`sha256:b401d951…defa`) with `--only ID --reps 2` and agreed with the checked-in transcripts
(arrival times aside), which were kept.

The third round, 2026-12-24T19:56:08Z and 19:57:09Z on the same container, `--only ID
--reps 2`, merged without touching the other transcripts:

- **Routes** (`addr-route-chains`): the parser takes off the route a path starts with; routes
  still in front after that do not count for the decision, while the refusal shows them
  (`<@a:@b:u@other.example>` → `454 … <@b:u@other.example>`). `<@a:@b:>` is accepted.
- **Literals** (`addr-literal-dot`): one final dot is taken off an address literal as off a
  name.
- **`double-bounce`** (`addr-double-bounce`): accepted in a local domain under its exact name,
  not with an extension (`recipients.unextended_users`; `postconf double_bounce_sender`).
- **Empty records** (`tlsg-empty*`): handshake records without a body before the hello are
  read past (`hello_alerts.empty_records: 32`, the 33rd gets `excess_empty_record`), and after
  one, bytes of no TLS version get `version_after_empty_record` instead of a silent close. A
  probe in the session: an empty ChangeCipherSpec record is read past too, and an empty alert
  or application-data record is refused as one with a body is.

Observed by hand in the same session, not part of these transcripts (the containers and
commands are in `../captured-postfix-3.10.13-submission/PROVENANCE.md`): ETRN for a queued
domain, XCLIENT LOGIN and its effect on AUTH, the limit of 50 connections per client
(`limits.client_connections`), and ten queue ids of one server.

Serve the persona with `cargo run --example lab_candidate` (same port as the reference, run it
while the reference is down) and point `lab_scenarios` at it to compare.

## Where each value comes from

Scenario ids are those of `transcripts.json`.

- **Greeting, EHLO and HELO** (`greeting-quit`, `ehlo`, `helo`, `helo-ehlo-syntax`,
  `ehlo-case`, `starttls-*`): banner, keyword list and order before and after TLS (STARTTLS
  disappears), the HELO/EHLO syntax replies without enhanced code. Leading and trailing blanks
  are accepted (`ehlo-case`).
- **Early talker** (`early-ehlo`, `early-crlf`, `early-binary`, `early-after-delay`): input
  before the greeting gets `554 5.5.0 … synchronization` and a close, without a banner; a
  client that waits 200 ms gets the banner. Measured inside the container on 2026-12-22: input
  sent with the connection was refused 20 times of 20, input sent 0.5 ms or more later was
  accepted 20 times of 20. `early_talker_window_ms: 1` is the smallest step of the engine's
  timer. `early_talker_pending_check` is not used: looking right after `accept`, before
  Postfix would, misses bytes still on their way.
- **Command lines** (`simple-commands`, `unknown-commands`, `noop-*`, `rset-*`, `nul-*`, `crcrlf-*`, `long-line-*`,
  `http-*`, `header-line*`, `forbidden-*`):
  unknown verb `500 5.5.2`, empty line `500 5.5.2 Error: bad syntax`, invalid UTF-8
  `500 5.5.2 Error: bad UTF-8 syntax`, `RSET x` → `501 5.5.4 Syntax: RSET`, NOOP with
  arguments accepted, tab after the verb, `NOOP\r\r\n` accepted, NUL truncates the line;
  `GET`, `POST`, `CONNECT`, a header-like first word and a non-letter first byte →
  `221 2.7.0 Error: I can break rules, too. Goodbye.` and a close; lines truncated at 2048,
  and a line of more than 4096 bytes with its end is taken as pieces of 4096, each answered,
  with a close after the last one (`long-line-4096`, `-4097`, `-5000`, `-rset-9000`,
  `-rset-8193`: `limits.command_line_split`).
- **HELP** (`simple-commands`, `help-*`): one line, independent of the argument.
- **MAIL** (`mail-*`): replies for syntax (`Syntax: MAIL FROM:<address>`), bad address
  (`5.1.7`), nested MAIL, SIZE (missing value 555, bad value 501, overflow and limit 552), BODY,
  SMTPUTF8 and unknown parameters (`555 … Unsupported option: {param}`, parameter echoed as
  sent), `RET=BOGUS` 501; `ENVID`, `AUTH=` (not advertised) and duplicate parameters accepted;
  bare local parts, nested brackets and a 290-byte local part accepted.
- **RCPT and recipients** (`rcpt-*`): `Syntax: RCPT TO:<address>`, `5.1.3` bad
  address, `NOTIFY=BOGUS` 501, `ORCPT` accepted, need MAIL; the user list is every local name
  the scenarios saw accepted (`rcpt-local`, `rcpt-aliases`); `+` extension, case-insensitive domain and user,
  quoted local part echoed unquoted, `%`, `!`, an extra `@` and address literals of other hosts
  relayed (`454 4.7.1`); 1000 recipients then `452 4.5.3`.
- **Address forms** (`addr-*`): a path is read as RFC 822 tokens. Comments and blanks drop
  out, quoting is removed, `\x` stands for `x`, `,` and `;` split addresses (one non-empty one
  allowed), a `<…>` address may follow a phrase, the domain is a host name or an address
  literal, a route is dropped only when the path starts with `@`, control bytes show as
  spaces, a leading `-` is refused, a non-ASCII domain needs SMTPUTF8. `VRFY` reads the same
  way and echoes its argument. `[10.231.8.10]` (the server's address) and `[127.0.0.1]` are
  local.
- **Parameters** (`params-*`): words split at blanks outside quotes and brackets; an unknown
  one is echoed whole. DSN values: `ENVID` is any printable text with valid `+HH` escapes
  (either case of hex digits) and no repeat; `ORCPT` needs a type and `;`, and well-formed
  escapes; `NOTIFY` takes empty items; `RET`, `ENVID`, `NOTIFY` and `ORCPT` may not repeat.
- **DATA** (`data-*`, `smuggle-*`, `bare-*`, `cr-*`, `eightbit-*`, `unterminated-*`): order of checks (DATA after BDAT, need RCPT `503`, no valid recipients
  `554`, then syntax), the 354 text, bare LF and bare CR accepted in content, NUL and 8-bit
  accepted, `552 5.3.4 Error: message file too big` after the whole message, pipelined command
  after the dot answered.
- **BDAT** (`bdat-*`): chunk and final replies (size counted with normalised line endings),
  `521 … Syntax: BDAT count [LAST]` with close, `552 5.3.4 Chunk exceeds message size limit`
  with close above 15360000 bytes, counted with the message so far, `551 5.7.1 Null BDAT
  request` for `BDAT 0` without LAST, the failed-transfer state (`551 5.0.0 Discarded …`, MAIL
  and RCPT after BDAT).
- **VRFY, EXPN, ETRN** (`vrfy-*`, `expn-*`, `other-*`, `etrn-forms`): VRFY replies (known user echoed
  as sent, `{address}` stripped of brackets and route), EXPN not recognised, ETRN replies
  without enhanced codes, accepted before HELO, refused in a transaction.
- **XCLIENT, XFORWARD, AUTH** (`xclient-forms`, `other-*`, `auth-initial`, `auth-forms`): not authorised `550
  5.7.0`, empty `501 5.5.4 Syntax: …`, in a transaction `503 5.5.1`; every AUTH form gets
  `503 5.5.1 Error: authentication not enabled`.
- **Pipelining** (`pipe-*`, `quit-pipelined`): which commands end a group, QUIT exempt,
  unknown commands not checked, a pipelined command before EHLO is a violation, replies held
  while input remains.
- **Error and junk limits** (`errors-*`, `junk-*`): soft limit 10 then 1 s before every reply
  (each line of a multi-line reply), hard limit 20 then `421 4.7.0 … too many errors` 1 s
  later; NOOP, RSET, VRFY, ETRN, HELO, EHLO count as junk after the first 101; an accepted
  message resets both counters.
- **Timeouts** (`timeout-*`, slow): `421 4.4.2 … timeout exceeded` at 300 s for commands, DATA
  and BDAT, a partial line, and after EHLO.

## Authorised proxy (observed 2026-12-22, not part of the transcripts)

The reference authorises no proxy. For these observations `smtpd_authorized_xclient_hosts` and
`smtpd_authorized_xforward_hosts` were set to the client's /24 in the running container, and the
lines were sent by hand with a small client; nothing replays them against a live reference.

- EHLO gains `XCLIENT NAME ADDR PROTO HELO REVERSE_NAME PORT LOGIN DESTADDR DESTPORT` and
  `XFORWARD NAME ADDR PROTO HELO SOURCE PORT IDENT`, after `STARTTLS`.
- An accepted XCLIENT answers with the greeting; XFORWARD with `250 2.0.0 Ok`.
- Refusals, checked in this order per word: `501 5.5.4 Error: attribute=value expected` (no
  `=`, or nothing after it); `501 5.5.4 Error: attribute value too long` (more than 255 bytes
  as sent); `501 5.5.4 Bad XCLIENT attribute name: bogus` (the name as sent, possibly empty);
  `501 5.5.4 Bad ADDR syntax: …` (the canonical name, the decoded value).
- A refused value is shown decoded, cut at the first NUL, with control bytes, invalid UTF-8
  and, for ADDR and DESTADDR (XFORWARD: NAME and ADDR), ` "();<>@\` replaced by `?`.
- Values refused: NAME and REVERSE_NAME that are not host names (`a..b`, `-x`, `a-.b`, `123`,
  `1.2.3.4`, a trailing dot, a space, a 64-byte label; `a_b` and `a.123` pass); ADDR and
  DESTADDR that are not IPv4 (`IPV6:…` too: `inet_protocols = ipv4`); PORT and DESTPORT that
  are not at most five digits (`99999` passes); PROTO other than SMTP or ESMTP; SOURCE other
  than LOCAL or REMOTE. XFORWARD takes anything for PROTO.
- `[UNAVAILABLE]` (any case) is taken by every attribute probed but XCLIENT PROTO; `[TEMPUNAVAIL]` only by
  XCLIENT NAME, REVERSE_NAME and LOGIN and by the attributes without a syntax.
- Order: in a transaction `503` even for a client that may no longer send XCLIENT; no argument
  gets the `501 Syntax` reply before authorisation is looked at.
- `LOGIN=alice` permits relaying although SASL is off, survives STARTTLS, and is dropped by the
  next XCLIENT that names no login. `LOGIN=[UNAVAILABLE]` names nobody, while
  `LOGIN=[TEMPUNAVAIL]` and `LOGIN=<>` count as logins.
- `ADDR=` replaces the client address for later decisions and stays across further XCLIENT
  commands: an address in `mynetworks` may relay; an address outside the authorised hosts (or
  `[UNAVAILABLE]`) removes the XCLIENT line from EHLO and gets `550 5.7.0` on the next XCLIENT.
  XFORWARD stays available, and XFORWARD ADDR changes no decision.

Observed on 2026-12-24 on the SASL-enabled server: a claimed LOGIN counts as authentication
(AUTH answers `503 5.5.1 Error: already authenticated`), and EHLO keeps its AUTH line.
An unknown attribute name keeps its control bytes on the reference (`echo_control_bytes`).

## Unreached or assumed

- `auth.*` other than `not_advertised`, `limits.auth_line_max`, `timeouts.auth_secs`: no SASL;
  values repeat observed replies so that nothing new is presented.
- `starttls.unavailable`: TLS is always offered; set to the observed unknown-command reply.
- `timeouts.tls_handshake_secs: 300`: the reference closed a stalled handshake silently within
  the 330 s window of `timeout-starttls`; the exact time was not measured.
- `bdat_discarded` `{chunk_size}`: every observation had one chunk after the error, so chunk
  size and cumulative size could not be told apart.
- `data.failed`, `replies.need_helo`, `replies.shutdown`, `mail.auth_required`:
  unreachable on this reference (no queue failure, `require_helo` off, no shutdown during a
  capture, no SASL); RFC wording or an observed reply.
- `etrn.ok` (`250 Queuing started`): from the variant server with `relay_domains` set
  (submission fixtures, `var25-etrn`).
- `queue_id: "{usec_HEX:5}482{rand_HEX:3}"`: observed ids are 11 upper-case hex digits
  (Postfix short ids: five digits of the microseconds, then the queue file's inode number).
  Ten messages of one server on 2026-12-24 had inodes from `482519` to `4829CC`, several of
  them more than once. The engine keeps the high digits and draws the last three at random; it
  does not reuse inodes the way a file system does, and `482` is that server's, so a
  deployment should choose its own.
- Recipients: local accounts the scenarios did not probe (other system accounts in the image's
  `/etc/passwd`) are rejected by the engine.

## Comparison with the reference

`tests/postfix_parity.rs` repeats it: the quick scenarios against the engine, compared with
`transcripts.json` and, when the lab reference is up, with the reference itself. Run again on
2026-12-22 on macOS arm64 with the image built from the same lab files.
