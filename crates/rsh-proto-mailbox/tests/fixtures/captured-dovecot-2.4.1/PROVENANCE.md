# Provenance — captured Dovecot 2.4.1 persona

## Reference

Golden Lab reference `lab/refs/dovecot-2.4.1`, image built locally from its `Dockerfile`:

- Debian packages `dovecot-core`, `dovecot-imapd`, `dovecot-pop3d` `1:2.4.1+dfsg1-6+deb13u7` (`dovecot --version`: `2.4.1-4 (7d8c0e5759)`), OpenSSL `3.5.9-1~deb13u1`, Debian 13.8.
- Base `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from the snapshot archive `20261123T000000Z`. Image id of the build captured on 2026-12-23: `sha256:6ead3a32b8462378a27068119a15b24af723b01b379879c9ec421224a329fc66`; of the build captured on 2026-12-24: `sha256:06828875d34ca989bdda9fd498014aaf6072553bf92d7d37ff11e7b6403564e9` (same packages, two more seeded messages in the Sent folder of `mlopez`).
- Stock Debian configuration with Maildir, `listen = *` and the persona certificate. Stock PAM passdb, so `PLAIN` is the only mechanism.
- Data: `seed/` of the reference. `seed.yaml` here is the same accounts, mailboxes, messages, flags, UIDs, internal dates, UIDVALIDITY, mod-sequences and subscription order; the folders of each account are in the order the reference lists them.

The server sees every lab client as the gateway address `10.231.21.2`.

## Captured on

2026-12-23 (UTC): `scenarios.yaml` and `corpus-scenarios.yaml` between 19:00 and 20:10, `variants-scenarios.yaml` between 21:30 and 22:45.
2026-12-24 (UTC): `fixes-scenarios.yaml`, `clients.txt`, `round2-scenarios.yaml`,
`round3-scenarios.yaml` and, between 17:00 and 18:30, `round4-scenarios.yaml`.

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

`fixes-scenarios.yaml` (45 scenarios, `fixes-transcripts.json`, ids `fix-*`) covers what a review found the first three files had not shown: LOGIN and AUTHENTICATE after CAPABILITY, the order of FETCH items with an implicit `\Seen`, CONDSTORE replies, descriptions of MIME messages uploaded with APPEND (text parts, multiparts, RFC 2231 parameters, header forms, bare LF), changes made by a second and third connection (IDLE, NOOP, SEARCH, CHECK, `\Recent`), CREATE of nested names, subscriptions, mailbox names, PREVIEW and POP3 `LIST`. A step with `open` makes another connection. Most of it was captured before the code was written. Two sets of the MIME conversations (`fix-held-*`) were recorded after their rules had been implemented, from the earlier captures and the reference's source, to test them: the first showed three differences (the order of RFC 2231 parameters, the line break after a closing delimiter inside another multipart, trailing blanks of header texts), the second one (a blank before the colon of a field name). The code was then changed, so their replay is now a regression check.

`variants-scenarios.yaml` (120 scenarios, `variants-transcripts.json`, ids `variant-*`) was recorded after the persona had been written from the first two files, to find what it did not yet answer alike: other spellings and spacing, tags, ID, SELECT and STATUS forms, partial fetches, mailbox names, APPEND heads, IDLE, search, sort and list options, the commands of every advertised extension (REPLACE, SAVEDATE, WITHIN, CATENATE, CONTEXT, PREVIEW, NOTIFY), user names with unusual characters, and POP3 numbers, spaces and AUTH. It was recorded in batches with the same program and merged. The persona values and engine options that came out of it were then written from these transcripts, so their replay is a regression check, not an independent one.

`round2-scenarios.yaml` (120 scenarios, `round2-transcripts.json`, ids `r2-*`) and
`round3-scenarios.yaml` (11 scenarios, `round3-transcripts.json`, ids `r3-*`) were recorded
to reproduce what a second review found: repeated FETCH items and their order, COPY and FETCH
of messages another session expunged, DELETE and RENAME of the selected mailbox, POP3 after
another session expunged, SEARCH and SORT strings in other charsets and in attached headers,
keywords (case, repeats, length, registration), mod-sequences, mailbox name lengths, long
argument lists and COMPRESS algorithms. The persona values, seed options and engine options
listed below came out of them, so their replay is a regression check. The save date of the
seeded messages is the time of that run (`24-Dec-2026 11:28:00 +0000`; the test sets it for
these two files).

`round4-scenarios.yaml` (49 scenarios, `round4-transcripts.json`, ids `r4-*`) was recorded
after a third review: PREVIEW of text in other charsets, the STATUS lines of NOTIFY, UID
REPLACE into another mailbox, FETCH of messages another session expunged, flags another
session changed, malformed arguments, `BINARY` with `HEADER`, `TEXT` and `MIME`, lines past
the limit, many literals in one command, mailbox names of 8,000 characters and APPEND dates
outside the range kept. Most were recorded before the code and the persona values which answer
them; the PREVIEW conversion and the BINARY sections were written first and then corrected
against them. Their replay is a regression check. `r4-args-literals` was recorded on its own and
spliced into the transcripts.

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
| `auth.after_capability_ok` (and when it is used: CAPABILITY before STARTTLS counts, after it does not) | `fix-login-*`, `clients.txt` |
| `fetch.items_ahead` with PREVIEW and SNIPPET, `implicit_seen_modseq_after`, the UID in replies (`condstore.uid_only_with_qresync_enabled`), `condstore.expunge_ok` | `fix-seen-order`, `fix-condstore-*`, `fix-qresync-*` |
| `fetch.envelope`, `fetch.structure`, `fetch.header_blanks_kept`, `rfc2231_params`, `bodystructure_case`, `bare_lf_as_crlf` in the seed | `fix-mime-*`, `fix-held-*` |
| `idle.push_delay_ms` (500 ms is `NOTIFY_DELAY_MSECS` of the reference's `mailbox-watch.c`; the captured pushes agree) | `fix-idle-*` |
| `list.implied_parents`, `parents_implied` and `subscriptions_by_name` in the seed, `mailboxes.undecodable_name`, `fetch.unknown_cte` and `unknown_cte_omits_item` | `fix-create-*`, `fix-lsub-*`, `fix-mutf7-*`, `fix-binary-*`, `fix-list-inbox-case` |
| Order of the unsolicited responses, `\Recent`, what each command reports of other sessions' changes (engine behaviour) | `fix-noop-order`, `fix-unsolicited-commands`, `fix-check-after-copy`, `fix-recent-two-sessions` |
| Which part PREVIEW is made from and how HTML is reduced (engine behaviour) | `fix-preview` |
| `maildrop.seen_at_quit`, `errors.noise_keeps_cr` (POP3) | `fix-pop-*` |
| `flags.keyword_length`, `repeated_keyword_ends_list`, `keywords_known_when_named`, `select.keyword_update_read_only` | `r2-append-keywords`, `r2-search-unkeyword*`, `r3-keyword-length` |
| `keywords_in_folder_order`, `modseq_per_keyword` in the seed | `r2-modseq`, `r2-store` |
| `search.charsets_by_label`, `invalid_key`, `dateless_sent_at_epoch` | `r2-search-*`, `r3-charset-koi` |
| `syntax.fetch_macros_only_alone`, `fetch_item_suffix_ignored`, the further `argument_errors`, `fetch.repeated_items_once`, `nul_sent_as`, `structure.header_ends_at_blank_line` and `leaf_part_one_is_itself` | `r2-fetch-*`, `r2-mime-raw` |
| `limits` for long lists, `mailboxes.name_lengths`, `rename_under_self` | `r2-limits-*`, `r2-names`, `r3-rename-order` |
| `fetch.expunged`, `copy.expunged`, `mailboxes.selected_gone`, `special_use_by_name` in the seed, POP3 `maildrop.expunged` | `r2-exp-*`, `r2-gone-*`, `r2-self-rename*`, `r2-pop-gone*` |
| `compress.unsupported` | `r3-compress-*` |
| The charsets PREVIEW converts (engine behaviour) | `r4-preview-*` |
| `notify.status_flag_change_enables_condstore`, `full_first_status`, `inbox_first_change_twice` | `r4-notify-*` |
| `fetch.binary_sections`; how encoded parts inside a section are given (engine behaviour) | `r4-args-fetch`, `r4-args-binary-*` |
| `errors.argument_errors` `section_trailing`, `missing_charset`, `invalid_qresync` | `r4-args-fetch`, `r4-args-search`, `r4-args-qresync` |
| `errors.over_long_line.many_words` | `r4-args-line-*` |
| `limits.sequence_ranges_max`, `literals_per_command`, `echo_chars_max` | `r4-args-line-under`, `r4-args-literals`, `r4-long-names` |
| `append.internaldate_kept` | `r4-append-dates` |

`fetch.seeded_save_date` is the capture day: the reference gave its seeded messages the time its Maildirs were first read.

Line limits: found by halving on the running reference (content, CRLF excluded). POP3: in a transaction 2046 bytes are taken and 2047 answered `Input line too long`; before login an unknown word of 1032 and a `USER` line of 1029 are taken (the persona says 1029). IMAP before login: `a1 NOOP ` plus 1025 bytes and `a1 LOGIN u ` plus 1025 bytes are taken, so the reference bounds what it has not parsed rather than the line; the persona bounds the line at 1036. SASL response and initial-response lines of 5000 bytes are taken, 9000 end the connection (the persona keeps 8192).

Login failure delay: measured separately over POP3S, one login per container restart. Wrong password of a known user 3375 to 4364 ms (16 samples, median 4041), unknown user 3145 to 4262 ms (10), foreign authorisation identity about 2000 ms (4), empty name 1502 to 2007 ms (4). The persona draws 3150 to 4350 ms, and 1200 to 2400 ms for the early refusals.

## Replay

`tests/dovecot_parity.rs` compares the reply bytes, the end of the connection and the delays of 800 ms and more (tolerance 1.6 s) after replacing Dovecot's command times `(n.nnn + n.nnn secs)`, the time of day in dates of the capture days and the UIDVALIDITY of mailboxes made during a conversation. 4642 exchanges of the seven scenario files (521 conversations) are compared.

Differences chosen or left as quirks (`KNOWN_DIFFERENCES`; each must still differ):

- `imap-literal-limits` #2 to #5: the reference answers `+ OK` to `APPEND INBOX {200000000}` and reads on; the decoy refuses above `append_max` (32 MiB) to bound its memory.
- `imap-enable-selected` #6: after `ENABLE` in a selected mailbox the reference adds `[HIGHESTMODSEQ n]` to the next tagged reply.
- `corpus-imap-starttls-argument` #2: clear text where a ClientHello is due is answered by the TLS library. The reference (OpenSSL) sends alert 80, the test's rustls alert 50; a deployment answers as its `TlsUpgrader` does.

- `variant-append-errors` #15 to #17 and `variant-append-errors2` #7: after an APPEND the reference cannot read (bad literal size, a literal inside the flag list) it reads the rest differently, and an APPEND before the first SELECT changes which message is recent and the keyword order.

- `r2-names` #17, `r3-rename-order` #4 and `r4-long-names` #6 and #8: for a name longer than it can handle the reference answers an internal error with its wall-clock time; the decoy says the mailbox does not exist.

Gaps (`GAPS`, 57 exchanges; each must still differ): `\UnMarked` on mailboxes the reference has opened; mod-sequences when CONDSTORE is first enabled on a selected mailbox; HIGHESTMODSEQ in the SELECT of a session which has not enabled CONDSTORE after another one has; SEARCH in a session which has not yet been told of a change (the reference searches what the session knows); REPLACE in a mailbox opened read-only; `SEARCH RETURN (CONTEXT|UPDATE|PARTIAL|RELEVANCY)`, `CANCELUPDATE`, `INTHREAD`; `APPEND CATENATE`; what the reference's cache still holds of an expunged message (`r2-exp-cached` #9); the position of a renamed mailbox in `LIST` (`r2-self-rename-list` #4); the STATUS lines after a refused `NOTIFY SET`; the order of mailboxes made during a session in `LIST` (the reference returns directory order, which depends on its file system); PREVIEW of UTF-7, of blanks at the end of quoted-printable lines and of the byte 0x81 in EUC-KR; after `NOTIFY SET STATUS`, the report of every mailbox once more before the first change; HIGHESTMODSEQ after an APPEND into a mailbox nobody has selected; a change NOTIFY tells a second time; no FETCH line for STORE under NOTIFY without a SELECTED item; SAVEDATE of an appended message.

One narrower allowance: the `NOTIFY` status lines sent unasked after the refusal in `imap-notify` #6, and the same directory order in `variant-create-names` #25.

`tests/real_clients.rs` runs `clients.py` against the engines and compares what it prints with `clients.txt`, printed against the reference: imaplib, poplib, plain TLS sockets, curl and openssl s_client, 86 steps. The reference was recorded with Python 3.11, 3.12 and 3.13 and printed the same. The script replaces or removes these three things and nothing else:

- Dovecot's command times, `(n.nnn + n.nnn secs)`, printed as `(T secs)`;
- the `\Marked` and `\UnMarked` mailbox attributes, which the reference derives from file times and the decoy does not send (a gap, above);
- the `b'...'` which imaplib before Python 3.13 puts around a server text inside an error.

Login replies are printed as they arrive: the sessions of imaplib ask for CAPABILITY before they log in (Python before 3.13 does so by itself), and the clients which do not are spoken over plain sockets.

## Assumed: not seen on the reference

- INTERNALDATE: 19 January 2038 03:14:07 UTC and later are stored as the time of the APPEND, as captured; the second before it was not tried.
- `BINARY` of a section with encoded parts was seen for multiparts with quoted-printable and base64 parts; an encoded part inside a `message/rfc822` part is treated alike without a capture.
- `errors.over_long_line.many_words` is chosen when what was kept of the line still has a space in its second half; the reference's own rule was seen only for one line of each kind.

- Texts that no captured conversation contains: `errors.read_only`, `errors.server_failure`, `errors.shutdown`; `argument_errors` `bare_cr`, `unexpected_paren`, `missing_lf_after_literal`, `select_options_non_atoms` and `partial_trailing`; `starttls.unavailable`, `mailboxes.has_children`, `mailboxes.limit_reached`, `append.too_big`, `append.over_quota`, `compress.already_active`, `notify.too_complex`; POP3 `errors.syntax_error`, `errors.server_failure`, `errors.shutdown`, `stls.unavailable`. Their wording follows the Dovecot 2.4.1 source where it has one. POP3 `Input line too long` was seen while finding the line limits and is in no transcript.
- Timeouts while IDLE, inside a literal, during authentication and during the TLS handshake.
- A foreign authorisation identity over POP3 (captured over IMAP).
- Which other characters a user name may hold than those tried (the set is Dovecot's `auth_username_chars` default as read from its source).
- Which charsets the reference's iconv knows beyond those tried (the engine takes the WHATWG labels and the persona's list).
- The limits above which the reference refuses long argument lists (the persona's are chosen; see the crate README).
- The save date of a message copied from another mailbox (the decoy keeps the source's), and of one appended before this process started.
- `POP3` `STLS` with pipelined input: the reference sent the TLS alert for `NOOP`, `USER` and `QUIT` after `STLS` (6 of 6 each) and not for `CAPA` (0 of 6); the decoy always sends it.
- `PREVIEW` is Dovecot's rule as read from its source (which text part, quoted lines and quoted HTML left out, 200 characters), checked on the seeded messages and the uploaded ones of `fix-preview*`; its reduction of HTML to text is followed for the forms captured there.
- The MIME and ENVELOPE rules of `fetch.structure` and `fetch.envelope` were checked on the forms of `fix-mime-*` and `fix-held-*`; for other forms of a broken header they are as read from the reference's source (`message-part-data.c`, `message-parser.c`, `message-address.c`, `rfc2231-parser.c`).
- `SORT RETURN` with `MIN`, `MAX`, `COUNT` or over a range that runs backwards (only `ALL` in ascending order was captured).
- `SETMETADATA` (only `GETMETADATA` was captured as refused) is answered as an unknown command.
- The post-login texts for `bare_cr`, `unexpected_paren` and `missing_lf_after_literal`: seen only before login; worded after the other lexical errors.
- Which commands read no arguments after login (their arguments are not checked): taken from the IMAP grammar; `NOOP` was captured.
- The line limits between the measured words above, and lines that reach the limit inside a literal or a SASL exchange.
- Anything with other passdbs, mechanisms, plugins (quota, ACL, Sieve) or configuration than the stock package.
