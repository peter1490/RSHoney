# Provenance — captured Dovecot 2.4.1 persona

## Reference

Golden Lab reference `lab/refs/dovecot-2.4.1`, image built locally from its `Dockerfile`:

- Debian packages `dovecot-core`, `dovecot-imapd`, `dovecot-pop3d` `1:2.4.1+dfsg1-6+deb13u7` (`dovecot --version`: `2.4.1-4 (7d8c0e5759)`), OpenSSL `3.5.9-1~deb13u1`, Debian 13.8.
- Base `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from the snapshot archive `20261123T000000Z`. Image id of the captured build: `sha256:6ead3a32b8462378a27068119a15b24af723b01b379879c9ec421224a329fc66`.
- Stock Debian configuration with Maildir, `listen = *` and the persona certificate. Stock PAM passdb, so `PLAIN` is the only mechanism.
- Data: `seed/` of the reference. `seed.yaml` here is the same accounts, mailboxes, messages, flags, UIDs, internal dates, UIDVALIDITY, mod-sequences and subscription order.

The server sees every lab client as the gateway address `10.231.21.2`.

## Captured on

2026-12-23 (UTC): `scenarios.yaml` and `corpus-scenarios.yaml` between 19:00 and 20:10, `variants-scenarios.yaml` between 21:30 and 22:45.

## Commands

```sh
lab/up.sh dovecot-2.4.1
cd crates/rsh-proto-mailbox
cargo run --example capture_reference -- \
  --scenarios tests/fixtures/captured-dovecot-2.4.1/scenarios.yaml --out run.json \
  --imap 127.0.0.1:18210 --imaps 127.0.0.1:18211 --pop3 127.0.0.1:18212 --pop3s 127.0.0.1:18213 \
  --restart 'docker restart rshlab-dovecot-2-4-1-mail-1 >/dev/null && sleep 6' \
  [--only ID,ID] [--slow]
python3 -I tests/fixtures/captured-dovecot-2.4.1/clients.py 127.0.0.1 18210 18211 18212 18213 \
  > tests/fixtures/captured-dovecot-2.4.1/clients.txt      # after a container restart
```

`--restart` runs before each scenario: the mailbox is reseeded and the login penalty forgotten. `scenarios.yaml` has 89 scenarios; `transcripts.json` holds one conversation for each (bytes received per step as Latin-1, milliseconds to the reply, end of connection). They were taken in several runs and merged, a later run replacing the same scenario of an earlier one: a first run of the bulk, then the slow ones (timeouts), then scenarios added while the persona was written (`imap-enable-selected`, `imap-literal-limits-command`, the pre-authentication literal cases, `imap-penalty-forget`, `imap-notify`, `imap-extensions-errors`, `imap-append-envelope-gaps`, `imap-expunge-multi`, `imap-literal-nonsync-post`, `pop3-stls-pipelined`, `imap-preview`, a second take of `imap-idle-keepalive`), and last the 13 of malformed input (the block so headed in `scenarios.yaml`).

`corpus-scenarios.yaml` (87 scenarios) is the probe sets `lab/corpus/imap` and `lab/corpus/pop3` as conversations, written by `python3 lab/tools/corpus/sets_mailbox.py --scenarios FILE` and captured into `corpus-transcripts.json` with the same program. The persona was not written from these: their first replay found five exchanges that differed (STARTTLS with an argument, a ClientHello on the clear port, the reply to the first line of an HTTP request, the text for a bad initial response), which led to the malformed-input scenarios and the options below.

`variants-scenarios.yaml` (120 scenarios, `variants-transcripts.json`, ids `variant-*`) was recorded after the persona had been written from the first two files, to find what it did not yet answer alike: other spellings and spacing, tags, ID, SELECT and STATUS forms, partial fetches, mailbox names, APPEND heads, IDLE, search, sort and list options, the commands of every advertised extension (REPLACE, SAVEDATE, WITHIN, CATENATE, CONTEXT, PREVIEW, NOTIFY), user names with unusual characters, and POP3 numbers, spaces and AUTH. It was recorded in batches with the same program and merged. The persona values and engine options that came out of it were then written from these transcripts, so their replay is a regression check, not an independent one.

## Where the persona values come from

| Values | Scenarios |
|---|---|
| Greetings, capability lists before and after TLS and login, STARTTLS/STLS replies and the alert on pipelined input | `*-greeting*`, `imap-starttls*`, `pop3-stls*` |
| Pre-login command set, texts, bad-command limit of 3, literal and line limits | `imap-prelogin-*`, `pop3-prelogin-*` |
| Lines refused before they end (`syntax.streaming_checks`), the texts of lexical errors, which of them count toward the limit of 3, STARTTLS/STLS with an argument | `imap-prelogin-binary`, `-tag-chars`, `-name-chars`, `-atom-chars`, `-atom-bytes`, `-literal-syntax`, `imap-postlogin-malformed-*`, `imap-starttls-argument`, `pop3-stls-argument` |
| Bad base64 as initial response and as continuation | `imap-auth-bad-base64`, `pop3-auth-bad-base64` |
| POP3 commands with arguments, the echo of unknown words byte for byte, NUL ending a line | `pop3-transaction-arguments` |
| Login replies, delay, rising penalty per address, repeated password not counted, forgetting, early refusal of an empty user or a foreign authorisation identity | `imap-login-*`, `imap-auth-*`, `imap-penalty-forget`, `pop3-login-errors`, `pop3-failures-growth`, `pop3-auth-*` |
| Mailbox, message, CONDSTORE, NOTIFY, COMPRESS, PREVIEW replies and every text after login | the `imap-*` scenarios of that name; `imap-postlogin-*` for errors and limits |
| Timeouts: 180 s before login (IMAP and POP3), 600 s in a POP3 transaction, 1800 s authenticated IMAP, IDLE keepalive every 120 s aligned to the clock | `imap-prelogin-idle-timeout`, `pop3-idle-timeout`, `pop3-transaction-idle-timeout`, `imap-authenticated-idle-timeout`, `imap-idle-keepalive` |
| POP3 replies, UIDL form, byte counts | `pop3-transaction`, `pop3-errors`, `pop3-bad-limit` |
| Longest pre-login tag (126), ID before and after login, extra and trailing arguments, lenient quoted escapes | `variant-pre-*`, `variant-id-*`, `variant-extra-args*`, `variant-quoting`, `variant-login-quoting*` |
| Mailbox name rules, the order of RENAME refusals, STATUS repeating the requested name, SELECT closing before it fails | `variant-create-names`, `variant-name-*`, `variant-status-*`, `variant-select-*` |
| APPEND refused before its literal, system flags and dates, REPLACE | `variant-append-*`, `variant-replace*` |
| Partial fetches, part zero, the order of FETCH items, quoted header names, SAVEDATE, PREVIEW and SNIPPET, search keys (OLDER, YOUNGER, SAVED*, FUZZY), SORT and THREAD REFS | `variant-*partial*`, `variant-fetch-*`, `variant-savedate`, `variant-preview-snippet`, `variant-within`, `variant-search-keys`, `variant-sort*` |
| Characters a user name may hold (another one is refused in 1.5 to 2.0 s, over IMAP and POP3): letters, digits and `.-_@`; only `+ space $ ! # = / % \' * & ~ : TAB` were tried as refused | `variant-user-*`, `variant-pop-user-*` |
| POP3 numbers above 32 and 64 bits, `LAST`, spaces before arguments and in AUTH | `variant-pop-*` |

`fetch.seeded_save_date` is the capture day: the reference gave its seeded messages the time its Maildirs were first read.

Line limits: found by halving on the running reference (content, CRLF excluded). POP3: in a transaction 2046 bytes are taken and 2047 answered `Input line too long`; before login an unknown word of 1032 and a `USER` line of 1029 are taken (the persona says 1029). IMAP before login: `a1 NOOP ` plus 1025 bytes and `a1 LOGIN u ` plus 1025 bytes are taken, so the reference bounds what it has not parsed rather than the line; the persona bounds the line at 1036. SASL response and initial-response lines of 5000 bytes are taken, 9000 end the connection (the persona keeps 8192).

Login failure delay: measured separately over POP3S, one login per container restart. Wrong password of a known user 3375 to 4364 ms (16 samples, median 4041), unknown user 3145 to 4262 ms (10), foreign authorisation identity about 2000 ms (4), empty name 1502 to 2007 ms (4). The persona draws 3150 to 4350 ms, and 1200 to 2400 ms for the early refusals.

## Replay

`tests/dovecot_parity.rs` compares the reply bytes, the end of the connection and the delays of 800 ms and more (tolerance 1.6 s) after replacing Dovecot's command times `(n.nnn + n.nnn secs)`, the time of day in dates of the capture day and the UIDVALIDITY of mailboxes made during a conversation. 2175 exchanges of the three scenario files are compared.

Differences chosen or left as quirks (`KNOWN_DIFFERENCES`; each must still differ):

- `imap-literal-limits` #2 to #5: the reference answers `+ OK` to `APPEND INBOX {200000000}` and reads on; the decoy refuses above `append_max` (32 MiB) to bound its memory.
- `imap-enable-selected` #6: after `ENABLE` in a selected mailbox the reference adds `[HIGHESTMODSEQ n]` to the next tagged reply.
- `corpus-imap-starttls-argument` #2: clear text where a ClientHello is due is answered by the TLS library. The reference (OpenSSL) sends alert 80, the test's rustls alert 50; a deployment answers as its `TlsUpgrader` does.

- `variant-append-errors` #15 to #17 and `variant-append-errors2` #7: after an APPEND the reference cannot read (bad literal size, a literal inside the flag list) it reads the rest differently, and an APPEND before the first SELECT changes which message is recent and the keyword order.

Gaps (`GAPS`, 31 exchanges; each must still differ): `\UnMarked` on mailboxes the reference has opened; mod-sequences when CONDSTORE is first enabled on a selected mailbox; REPLACE in a mailbox opened read-only; `SEARCH RETURN (CONTEXT|UPDATE|PARTIAL|RELEVANCY)`, `CANCELUPDATE`, `INTHREAD`; a literal inside a `HEADER.FIELDS` list; `APPEND CATENATE`; the STATUS lines after a refused `NOTIFY SET`. `variant-create-names` #25 is the directory order of `LIST`.

Narrower allowances: the order of mailboxes created during a session in `LIST` (the reference returns directory order, which depends on its file system) and the `NOTIFY` status lines it sends unasked after the refusal in `imap-notify` #6.

`tests/real_clients.rs` runs `clients.py` (imaplib, poplib, curl, openssl s_client; 76 steps) against the engines and compares with `clients.txt` from the reference. The script also drops the `\Marked`/`\UnMarked` attributes Dovecot adds to some mailboxes from their file times; the decoy does not send them.

## Assumed: not seen on the reference

- Texts that no captured conversation contains: `errors.read_only`, `errors.server_failure`, `errors.shutdown`; `argument_errors` `bare_cr`, `unexpected_paren`, `missing_lf_after_literal`, `select_options_non_atoms` and `partial_trailing`; `starttls.unavailable`, `mailboxes.has_children`, `mailboxes.limit_reached`, `fetch.unknown_cte`, `append.too_big`, `append.over_quota`, `compress.already_active`, `notify.too_complex`; POP3 `errors.syntax_error`, `errors.server_failure`, `errors.shutdown`, `stls.unavailable`. Their wording follows the Dovecot 2.4.1 source where it has one. POP3 `Input line too long` was seen while finding the line limits and is in no transcript.
- Timeouts while IDLE, inside a literal, during authentication and during the TLS handshake.
- A foreign authorisation identity over POP3 (captured over IMAP).
- Which other characters a user name may hold than those tried (the set is Dovecot's `auth_username_chars` default as read from its source).
- The save date of a message copied from another mailbox (the decoy keeps the source's), and of one appended before this process started.
- `POP3` `STLS` with pipelined input: the reference sent the TLS alert for `NOOP`, `USER` and `QUIT` after `STLS` (6 of 6 each) and not for `CAPA` (0 of 6); the decoy always sends it.
- `PREVIEW` is Dovecot's rule as read from its source (first text part, quoted lines left out, 200 characters), checked on the 13 seeded messages, all plain text; HTML parts are reduced to text more simply than Dovecot does.
- `SORT RETURN` with `MIN`, `MAX`, `COUNT` or over a range that runs backwards (only `ALL` in ascending order was captured).
- `SETMETADATA` (only `GETMETADATA` was captured as refused) is answered as an unknown command.
- The post-login texts for `bare_cr`, `unexpected_paren` and `missing_lf_after_literal`: seen only before login; worded after the other lexical errors.
- Which commands read no arguments after login (their arguments are not checked): taken from the IMAP grammar; `NOOP` was captured.
- The line limits between the measured words above, and lines that reach the limit inside a literal or a SASL exchange.
- Anything with other passdbs, mechanisms, plugins (quota, ACL, Sieve) or configuration than the stock package.
