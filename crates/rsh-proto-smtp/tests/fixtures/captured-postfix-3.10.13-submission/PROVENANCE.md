# Provenance: Postfix 3.10.13 submission service with Dovecot SASL

Everything in this directory was read from a running system, not written from memory. It is a
second captured persona beside `captured-postfix-3.10.13/` (port 25, no SASL): the same Debian
packages with SASL added and the submission service (587) turned on, which is where
credential attacks arrive.

## Reference

| | |
|---|---|
| Built from | `reference/` in this directory (`docker build reference/`); it is not a Golden Lab reference |
| Product | `postfix=3.10.13-0+deb13u1`, `dovecot-core=1:2.4.1+dfsg1-6+deb13u7`, `ssl-cert=1.1.3`, `openssl` and `libssl3t64 3.5.9-1~deb13u1` |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Local image id | `sha256:e2bd1c158a94cefc49fa4dddc9c2bb97a77ab3c958e93670ddf4f94edcd38b5d` (built 2026-12-24); `sha256:550f6ecf0f5eab17ac222caa48dc0396c11bac9be6fa075021773aa0fd8888b1` (the same `reference/`, rebuilt the same day) for `sub-vrfy-*`, `sub-rcpt-postmaster`, `sub-auth-equals`, `sub-auth-tabs`, `sub-penalty-*` |
| Configuration | Debian "Internet Site" `main.cf` plus the identity, `smtpd_sasl_type = dovecot`, `smtpd_sasl_path = private/auth`; the submission service with `smtpd_tls_security_level=encrypt`, `smtpd_sasl_auth_enable=yes`, `smtpd_tls_auth_only=yes`, `smtpd_reject_unlisted_recipient=no`, `smtpd_relay_restrictions=permit_sasl_authenticated,reject` (`reference/entrypoint.sh`) |
| Dovecot | `auth_mechanisms = plain login cram-md5`, passwd-file, `auth_username_format = %{user \| lower}`, everything else default (`reference/dovecot.conf`) |
| Accounts | `jsmith` / `Northwind2026!`, `mlopez` / `Sales#2026` (lab values) |
| Network | a private Docker network; ports 25 and 587 published on loopback; the server saw the client as `172.27.0.1` |
| Captured | 2026-12-24 (UTC), Docker on Linux x86_64 |

## Files

| File | What | How it was captured |
|---|---|---|
| `scenarios.json` | 51 client conversations (50 quick, 1 slow), ids `sub-*` | `lab_scenarios --only ID` against a **new container for every scenario**: `docker run`, 9 s, one scenario, `docker rm`. Dovecot delays the requests of an address that has failed before (see below), and restarting a used container gave `454 ... Connection lost to authentication server` once, so neither was reused |
| `transcripts.json` | What the client observed, normalised by `tests/parity/scenario.rs` (queue ids, the CRAM-MD5 challenge; in these scenarios the arrival times of `235`, `334`, `454` and `535` lines are dropped) | the same runs |
| `variants.json`, `variants-transcripts.json` | ETRN with queued domains and XCLIENT from an authorised client, on port 25 (`var25-*`) and on the submission service (`sub-var-*`) | a second container with `EXTRA_POSTCONF` = `relay_domains = partner.example, .sub.example` and `smtpd_authorized_xclient_hosts = 172.27.0.0/16` |
| `rates.json`, `rates-transcripts.json`, `rates.yaml` | The `anvil` rate limits, and the `limits.client_rates` block read from them | see "Rate limits" |
| `persona.yaml` | The engine persona | The port-25 persona with the values below |

## Where each value comes from

Scenario ids are those of `transcripts.json`. Everything not listed here is the port-25
persona's value, and the scenarios of this set that touch it (greeting, HELP, errors, DATA)
match it.

- `vrfy.known`, `unknown`, `not_local`: after `AUTH` any address that parses gets
  `252 2.0.0 <as sent>`, whether or not it exists (`sub-vrfy-auth`); before it, `554 5.7.1` as
  for a recipient (`sub-vrfy-unauth`), and a bare `postmaster` is taken from anyone
  (`sub-rcpt-postmaster`).

- `ehlo.keywords`: `sub-ehlo-plain`, `sub-ehlo-tls`. STARTTLS before TLS and no AUTH; after
  TLS `AUTH PLAIN LOGIN CRAM-MD5` after `ETRN`.
- `starttls.required` (`530 5.7.0 Must issue a STARTTLS command first`; exempt verbs):
  `sub-before-tls`, `sub-before-tls-more`.
- `starttls.silent_on_non_tls`, `starttls.hello_alerts`: observed on port 25 of the lab
  reference (`tlsg-*` in `captured-postfix-3.10.13/`), the same OpenSSL. The empty-record
  probes were also run against port 587 of image `sha256:14dfbddd…ce5f`, with the same
  answers.
- `auth.mechanisms`, prompts, `cram_md5_challenge` (`<16 digits.unix time@mail>`):
  `sub-auth-plain-ok`, `sub-auth-plain-challenge`, `sub-auth-login-*`, `sub-auth-cram-*`.
- `auth.success`, `failed`: `sub-auth-plain-ok`, `sub-fail-*`. `failed.delay_ms: 2000` is
  Dovecot's `auth_failure_delay`: the first failure on a fresh server arrived about 2 s after
  the response.
- `auth.unsupported`, `echo_mechanism_as_sent`: `sub-auth-syntax`, `sub-auth-unknown-case`.
- `auth.syntax`, `extra_words`, `already_authenticated`, `in_transaction`, `cancelled`,
  `bad_base64`, `bad_base64_initial`: `sub-auth-syntax`, `sub-auth-plain-ok`,
  `sub-auth-transaction`, `sub-auth-cancel`, `sub-auth-bad-base64`.
- `auth.response_too_long` (`500 5.5.6 SASL response limit exceeded`), `limits.auth_line_max
  12288`: `sub-auth-long-response`, `sub-auth-long-initial`.
- `login_empty_initial_prompts`, `login_empty_username_fails`: `sub-login-empty`,
  `sub-fail-empty`. `cram_md5_ignores_initial_response`: `sub-auth-cram-initial`.
  `foreign_authzid_fails`: `sub-auth-plain-authzid-other`.
- A PLAIN response of more than three fields has no reply of its own. The `454` that the
  fourth-field step of `sub-auth-syntax` got is the penalty (it follows three failures on the
  connection). On new containers built from `reference/` on 2026-12-24 (image
  `sha256:14dfbddd…ce5f`), `\0\0\0`, `\0u\0p\0x` and `a\0b\0c\0d` as first attempts got
  the ordinary `535`, and after three failures a good password got `454` too.
- `timeouts.auth_secs: 300`: `sub-timeout-auth` (`421 4.4.2` after 299.7 s).
- `rcpt.unauthenticated` (`554 5.7.1 <address>: Recipient address rejected: Access denied` for
  every domain, local ones too), `recipients.relay_for_authenticated`: `sub-relay-noauth`,
  `sub-relay-auth`.
- `syntax.reject_at_before_domain`, `recipients.empty_local_part_exists`,
  `recipients.resolve_routing`, `echo_control_bytes`: observed on port 25 of the lab reference
  (`addr-more`, `addr-routing-*`, `echo-control-bytes`).
- `auth.continuation_equals_is_invalid`: a continuation line that is `=` alone is
  `501 5.5.2` (Dovecot, `sub-auth-equals`); tabs separate the words of `AUTH`
  (`sub-auth-tabs`).
- `auth.failure_penalty`: see "Dovecot's penalty".
- `errors.*`: a failed AUTH counts toward the soft and hard error limits (`sub-fail-many`,
  `sub-fail-then-errors`); an unknown mechanism is answered without the delay
  (`sub-errors-unknown-mechanism`).
- `etrn.ok` (`250 Queuing started`): `var25-etrn`. A domain under a `.sub.example` entry of
  `relay_domains` is still `459`.
- `xclient`: a claimed `LOGIN` authenticates the session (`AUTH` then gets `503 5.5.1 Error:
  already authenticated`), replaces a SASL login, and `LOGIN=[UNAVAILABLE]` removes it
  (`var25-xclient-login`, `sub-var-*`).
- `limits.client_connections`: 53 connections opened at once on port 25 of a container without
  XCLIENT authorisation: the first 50 got the banner, the rest `421 4.7.0
  mail.northwind-trading.example Error: too many connections from 172.27.0.1` and a close
  (the server logged `Connection concurrency limit exceeded: 51 ... for service smtp`). With
  the client authorised for XCLIENT all 53 got the banner. Observed by hand; the settings were
  `smtpd_client_connection_count_limit = 50`, rate limits 0.

## Rate limits

All are 0 (off) by default, so the personas have no `limits.client_rates`. Captured 2026-12-24
at 05:31 UTC on one new container of the reference (rebuilt from `reference/`, image
`sha256:7be90cff47aae9a3a056021da8f5f0c4301834cf5c6402c44b4daa28599a5b48`), ports 25 and 587,
with `EXTRA_POSTCONF` setting the connection, message, recipient, AUTH and new-TLS-session
rate limits to 6, 3, 3, 3 and 4 and `anvil_rate_time_unit = 300s`. The 13 conversations of
`rates.json` were run one after another in file order, so that they share their windows; the
server saw the client as `172.17.0.1`.

Probes by hand on the same image (10 s windows):

- A window starts with the first event counted in it and lasts one time unit: with a limit of 6
  connections, one connection at 0 s and six at 7 s got the seventh refused; at 11.3 s six were
  accepted again and the seventh refused.
- `AUTH` is counted before anything else: a command without mechanism, with an unknown one, with
  bad base64, and where `AUTH` is not enabled. A `530` before `STARTTLS` is not counted.
- `MAIL` and `RCPT` are not counted until `FROM:` or `TO:` and something after it are there
  (`501` is not counted, nor `503`); a refused parameter or recipient is counted.
- A refusal counts toward the error limits: 3 syntax errors and 17 `450` replies to `AUTH`, then
  `421 ... too many errors` on the 21st command.
- The new-TLS-session rate is looked at before a handshake (`454`, the connection stays) and
  counted after it: the session that exceeds it is sent the `421` over TLS and closed.

Not captured: an exemption by `smtpd_client_event_limit_exceptions` (default `$mynetworks`,
which the lab clients are not in), resumed TLS sessions (the reference does not count them;
the engine does), and the connection count and connection rate both exceeded at once.

## Dovecot's penalty

Dovecot holds failures against the client address, across connections and users. Observed on
2026-12-24 on new containers of the image (`sha256:550f6ecf...`), with `AUTH PLAIN` after
`STARTTLS`, timing each reply:

- Different wrong passwords on one connection took 1.5, 6 and 10 s, then `454 4.7.0 Temporary
  authentication failure: Connection lost to authentication server` after 10 s (Postfix's
  SASL timeout); the same across separate connections and users.
- The same wrong password again took 2, 6, 6, 6 s: an attempt already counted raises nothing.
  Two passwords in turn took 2, 6, 10 (`454`), 10 (`535`), 2, 2 s.
- One failure, then 12 s: the next took 6 s; 16 s or more: 2 s. Two failures, then 12 s: 10 s;
  18 s or more: 2 s. A count is forgotten 15 s after it was last raised.
- A success forgets the address (the next failure takes 2 s). A success while a count stands
  is delayed too (one failure: `235` after 4 s).
- The wait comes before the exchange: before `334` of `AUTH LOGIN` and of `PLAIN` with no
  initial response, and before the CRAM-MD5 challenge. An unknown mechanism and a bad initial
  response are answered at once. CRAM-MD5 failures always raise the count.

After two failures the third attempt's wait (8 s and the 2 s of the failure) ties with
Postfix's 10 s: the reference answered it `535` on some runs and `454` on others, both at
10 s. The engine answers `535`.

The model (`auth.failure_penalty`): waits of 4, 8 and 15 s for a count of 1, 2 and 3 or more,
added to the 2 s of `auth.failed`; 15 s of forgetting; a give-up reply at 10 s. `sub-penalty-distinct`,
`sub-penalty-same` and `sub-penalty-cram` record the replies; `tests/penalty.rs` checks the
waits on a paused clock. Assumed, not measured: how many attempts are remembered per address
(10) and how long a record is kept without a raise (3600 s), and that the waits of concurrent
attempts from one address do not affect each other. The engine keeps the state in the
handler's connection counter; a handler without one has no penalty.

## Not modelled

- SASL mechanisms Dovecot does not offer here, `smtps` (465), and certificate authentication.

## Comparison with the reference

`tests/submission_parity.rs` replays `scenarios.json` and `variants.json` against the engine
serving this persona and compares reply bytes, grouping and how each step ends; each
connection of the main set meets a new server, as each capture met a new container. It does not
compare arrival times, and reads a reset after `sub-auth-long-initial` as a close (the
reference closes with input still unread). The slow scenario runs with the SASL timeout cut
to 2 s. Real clients, on 2026-12-24, against the reference container and against
`examples/lab_candidate` serving this persona: Python `smtplib` (PLAIN, LOGIN and CRAM-MD5
with a good, a wrong and an unknown user, a relayed message, an unauthenticated `RCPT`, the
EHLO features) gave identical output; `curl --ssl-reqd` with each mechanism and both passwords
gave the same 217 protocol lines; nmap 7.x `smtp-commands`, `smtp-ntlm-info`,
`smtp-enum-users` and `-sV` gave identical results.
