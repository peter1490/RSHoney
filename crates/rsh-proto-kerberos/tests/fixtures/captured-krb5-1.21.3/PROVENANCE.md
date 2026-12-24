# Provenance: captured MIT Kerberos 1.21.3 KDC

## Reference

| | |
|---|---|
| Product | MIT Kerberos 5 KDC (`krb5kdc`) and `kadmind` (password changes), stock `kdc.conf` written by the package's own postinst |
| Packages | `krb5-kdc`, `krb5-admin-server`, `krb5-user`, `libkrb5-3`, `libk5crypto3`, `libkdb5-10t64` 1.21.3-5+deb13u2 |
| Image | built from `lab/refs/krb5-kdc-1.21.3/Dockerfile`: `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Image id of the run | `sha256:cd6aa3800718cacd7923f9fc3a9428900d74236f7ea4e8c0f0ef2460d420f6bc`, amd64 (`versions.txt`) |
| Capture client | image of `lab/refs/krb5-kdc-1.21.3/client/`: MIT `krb5-user` 1.21.3-5+deb13u2, nmap 7.95+dfsg-3, impacket 0.13.1 (pyasn1 0.6.5, pycryptodomex 3.24.2), all pinned by hash |
| Date (UTC) | 2026-12-24T09:53:20Z to 09:58:14Z; the groups `fastreq`, `canon`, `emptyaddl` and `optorder` 14:19Z to 14:24Z, and `ended`, `optfault`, `fastopt` and `canontrust` 14:54Z to 14:55Z, same images |
| Realm | `NORTHWIND-TRADING.EXAMPLE`; every account and password is invented (`lab/refs/krb5-kdc-1.21.3/seed.sh`) |

## Commands

```sh
lab/up.sh krb5-kdc-1.21.3            # builds the reference image (lab/down.sh afterwards)
lab/refs/krb5-kdc-1.21.3/capture/run.sh OUT
```

`run.sh` starts the stack fresh, runs `capture/capture.py` in a client container on the
internal lab network (UDP and TCP, ports 88 and 464), reads the lab database's own keys with
`kadmin.local ktadd -norandkey`, and takes the stack down. The capture script builds every
request itself (`kdc.py`, `der.py`); the tool runs go through a relay in the client container
that records each datagram and TCP stream. Nothing comes from the engine.

The groups `fastreq`, `canon`, `emptyaddl` and `optorder` were added later: a fresh stack of
the same images, `capture.py --only` with those groups in the client container as `run.sh`
starts it, and the 75 scenarios appended to `transcripts.json`. The realm's random keys were
read the same way and equal those of `klist.txt`. The groups `ended`, `optfault`, `fastopt` and
`canontrust` (146 scenarios) were appended later still, in the same way. A full `run.sh`
includes all these groups.

## Files

| file | content |
|---|---|
| `transcripts.json` | 1140 scenarios: for each request the bytes sent, the bytes received, times in milliseconds, whether the server closed; for the 53 tool runs the command, exit status, output and relayed exchanges |
| `klist.txt` | the lab database's random keys of `krbtgt`, `kadmin/changepw`, `kadmin/admin` and the trust, so that the tests can open the reference's tickets. Throw-away keys of a database that exists only inside the lab image |
| `versions.txt` | package versions, image ids, `kdc.conf`, host kernel |
| `persona.yaml` | the persona compiled from the transcripts |
| `directory.yaml` | the principals of the lab database (`listprincs`) with the states and pre-authentication flags of `getprinc`; the accounts of `seed.sh` have their lab passwords as planted bait, the principals MIT creates itself have invented ones |

## Where the persona's values come from

Scenario ids are those of `transcripts.json`; `-udp`/`-tcp` pairs are written without suffix.

| persona field | scenarios |
|---|---|
| `encoding.*` (GeneralString, microseconds, APPLICATION 26 in AS-REP, kvno placement) | `as-preauth-ok`, `tgs-service` |
| `encoding.susec: clock_count` | `susec-udp-*`, `susec-tcp-*` (answers 70 ms apart: the first of a second carries the clock, every further one the last plus one, over both transports) |
| `encoding.omit_empty_addresses` | `as-addr-empty`, `tgs-addr-forward-empty` |
| `encoding.signed_nonce` | `dec-nonce-*` |
| `decoding.limits` (the decoy's own numbers, above what was answered) | `dec-etypes-5000`, `dec-padata-5000`, `dec-cname-100000`, `dec-components-600`, `malformed-many-etypes`, `malformed-huge-name` |
| `decoding.tolerances` not marked assumed | `dec-cname-*`, `dec-realm-utf8`, `dec-sname-utf8` (string tags), `dec-till-*` (time format and ranges), `dec-nonce-*`, `dec-field-*` (extensible SEQUENCEs), `malformed-long-form-length`, `malformed-indefinite`, `malformed-trailing`, `malformed-pvno-4`, `malformed-msg-type-12-in-as`, `tgs-cusec-*` |
| `encryption.supported`, `session_etypes`, `session_assumed`, `tgs_etypes`, `reply_etype`, `session_etype` | `as-etypes-*`, `as-preauth-rc4-rc4only`, `as-preauth-rc4only-aes-session`, `tgs-service-etype-*`, `tgs-rc4-service-*`, `as-sess-*`, `tgs-sess-*` |
| `names.reply_cname: canonical_if_requested`, `tgt_sname_canonical_if_requested` (with the canonicalize option the stored name types are written; without it those of the request) | group `canon` |
| `errors.cases.fast_request_etype`; inside FAST only the armored PA-REQ-ENC-PA-REP and KDC options count (engine) | group `fastreq` |
| order of the checks under `tgs_exchange.option_server_rules`, and an empty additional-tickets list (engine) | groups `optorder`, `optfault`, `emptyaddl` |
| a ticket past its end time: refused beyond the skew, renewals too (engine); `tgs_exchange.issue_from_ended_ticket` within the skew | group `ended` (variant `kdc-shortskew`), `fastopt-ended-renew-*` |
| under FAST the armored body alone decides whether a service ticket serves (engine) | group `fastopt` |
| the name type of `krbtgt/<trusted realm>` with and without canonicalize (`tgt_sname_canonical_if_requested`) | group `canontrust` |
| `names.*` (with `ignore_name_type`), `issue_trust_tickets`, `tgt_sname_as_requested` | `as-cname-*`, `as-realm-*`, `as-canonicalize`, `as-unknown`, `as-sname-krbtgt-other`, `as-sname-krbtgt-unknown`, `tgs-krbtgt-*`, `tgs-account-name`, `tgs-srv-hst`, `as-order-cname-enterprise-type*` |
| `accounts.*` (which account's state answers first; services with an expired password) | `as-order-*`, `tgs-service-state-*` |
| `clock_skew_secs` | `as-skew-within`, `as-skew-future`, `as-skew-past` (variant: `as-shortskew-skew`) |
| `as_exchange.*` (state checked before pre-authentication, ETYPE-INFO2, encrypted-pa-data, clients without a key) | `as-old.admin-*`, `as-temp.contractor-*`, `as-pw.expired-*`, `as-unsupported-padata`, `as-enc-pa-rep`, `as-nopreauth-enc-pa-rep`, `as-etypes-*-rc4only`, `as-service-*` |
| `as_exchange.invalid_options`, `anonymous_needs_anonymous_name` | `as-opt-*` |
| `as_exchange.postdate_after_preauth`, `challenge_without_fast` | `as-order-*-postdated`, `as-order-*-then-*`, `as-order-challenge-without-fast*` |
| `as_exchange.preauth_attempts` (no limit seen: the last of 9 to 2000 timestamps opens the account) | group `attempts` |
| `as_exchange.encrypted_pa_data` `pac_options`, `errors.cases.as_pac_options_undecodable` | group `aspac` |
| `tickets.time32` (times before 1970 and after 2038 wrap modulo 2^32, one second before 1970 does not decode) | group `time32` |
| `tickets` lifetimes, flags, `renew_policy`, `past_endtime`, `starttime*` | `as-preauth-ok`, `as-options-all`, `as-renewable-ok-long-till`, `as-till-*`, `as-rtime-without-renewable`, `as-from-future`, `as-nopreauth-option-renewable`, `tgs-till-*`, `tgs-renewable-service`, `tgs-options-proxiable`, `tgs-renew*`, `tgs-forward*`, `tgs-proxy*` |
| `tickets.service_max_life`, `client_max_life` | `as-service-kadmin-admin`, `as-client-kadmin-*` |
| `tickets.pac` (buffers, order, version, request flag) | `as-preauth-ok`, `as-service-preauth`, `as-pac-request-false`, `tgs-service` |
| `tgs_exchange.*` | `tgs-renew*`, `tgs-forward*`, `tgs-proxy*`, `tgs-no-checksum`, `tgs-bad-checksum`, `tgs-wrong-checksum`, `tgs-md5-checksum`, `tgs-unknown-checksum`, `tgs-changepw`, `tgs-kadmin-admin` |
| `tgs_exchange.require_preauth` | `tgs-np-*` (a TGT got without pre-authentication) |
| `tgs_exchange.extra_checksums`, `other_key_checksums` | `tgs-cksum-*` |
| `tgs_exchange.ignore_unasked_tickets`, `renew_service_tickets`, `renewable_only_on_request`, `reply_addresses_only_when_changed` | `tgs-additional-unasked`, `tgs-renewx-*`, `tgs-caddr-*` |
| `tgs_exchange.authorization_data`, `encrypted_pa_data_on_request` | `tgs-authz-*`, `tgs-pa-*` |
| `tgs_exchange.lone_netbios_unbound` (one NetBIOS address binds a ticket to nothing) | group `addr` (with three controls: with the client's address, with another, two NetBIOS names) |
| `tgs_exchange.copied_flags`, `renew_copies_ticket`, `forward_service_tickets`; `errors.cases` `tgs_server_instance`, `tgs_cname_no_ticket`, `tgs_*_undecodable` | group `tgsflags` |
| `errors.outcomes`, `errors.tgs`, `errors.cases`, layouts, e-data order | the scenario of the same condition in groups `as`, `tgs`, `malformed`, `tcp`, `options`, `order`, `names`, `nopreauth`, `tgsx`, `decode`; `toobig-*` for `response_too_big` |
| `transport.stream.max_request_bytes`, `empty_record`, `close_after_reply` | group `tcp` (`tcp-declared-1048572`/`-1048573`, `tcp-zero-*`) |
| `transport.stream.close: plain` (a reset when the server closes with input unread) | `tcp-pipelined`, `tcp-high-bit`, `tcp-zero-then-request`, `kpasswd-tcp-high-bit` |
| `transport.datagram.max_request_bytes` / `max_reply_bytes` | `malformed-name-30k`; `toobig-*` shows the mechanism with a lowered limit |
| `transport.lookaside` | group `lookaside`, `as-resend-*`, `tgs-resend-*`: the same octets are answered alike after 60 s and anew after 135 s |
| `kpasswd.*` | group `kpasswd`, tool runs `kpasswd-change`, `kpasswd-wrong-old`, `kpasswd-expired-user`, `as-*-changepw` |
| `kpasswd.change.rules` | group `kpwchange`, tool run `kpasswd-empty` |
| `kpasswd.unreadable_ap_req_is_auth_error`; the skew check of the authenticator | group `kpwerr` |
| RC4 key usages (engine, RFC 4757): a TGS-REP under an RC4 subkey keeps usage 9 | group `rc4sub` |
| `fast.*` | tool runs `kinit-fast`, `kinit-fast-wrong`, `kinit-fast-unknown`, `kinit-fast-disabled`, `kpasswd-wrong-old` |
| `errors.cases.fast_*` (each armor and request fault), `fast.hide_client_names` | group `fast`, `fast-armor-expired` (variant `kdc-shortskew`) |

## Assumed (not captured, or chosen for the decoy)

- `decoding.tolerances` marked `assumed` in `persona.yaml`; the sizes in `decoding.limits`.
- `transport.stream`: the idle and session timeouts (still open after 6 s was seen) and
  `max_requests`.
- `as_exchange.preauth_attempts: 65535`: no limit was found up to 2000; a request holds far
  fewer timestamps than that number. `max_reported_preauth` is a limit of the decoy.
- `tgs_exchange.authorization_data`: the types 96, 97 and 512 (4, 8 and 128 were captured).
  The PA-PAC-OPTIONS mask was captured with the resource-based delegation bit, with no bit
  set and with all of them.
- `tgs_exchange.copied_flags`: the captured tickets show FORWARDED (2) carried over; PROXY
  (4) and HW-AUTHENT (11) are from the MIT source.
- `transport.datagram.rate` and the `rate_limited` outcome: MIT has no rate limit.
- `transport.lookaside`: the lifetime of 120 s (between 60 s and 135 s was observed), and its
  size bounds.
- `pacing`: zero. The reference answered half of the requests within 0.3 ms and 99 % within
  16 ms.
- Error codes and texts of conditions that were not captured: `never_valid`,
  `padata_unsupported`, `service_not_served`, `service_without_key`, and the text of
  `bad_option` in an AS exchange (the engine refuses a postdated request there; MIT issues
  the ticket). `fast.invalid_armor` and `fast.unsupported_option` are only fallbacks: every
  armor fault captured has its own `errors.cases` entry.
- Armor faults the capture did not send: a ticket not yet valid, an armor key that cannot be
  derived. They answer as a ticket that does not open.
- `s4u_refused`, `delegation_refused` (partly: `tgs-s4u2proxy` matches) and
  `user_to_user_refused`: MIT serves S4U2self and user-to-user; the engine refuses them.

## Differences from the reference that remain

This list covers what the captured scenarios showed. A request no scenario sends may still be
answered differently; nothing is claimed about it.

Listed, with the engine's answer, in `tests/captured_mit.rs` (`DIVERGENCES`, `TOOL_LOCKED`,
`TOOL_STILL_EXPIRED`, `TOOL_SKIPPED`) and `tests/captured_mit_tools.rs` (`DIFFERENT`):

- per-account lockout policies are not modelled;
- postdated tickets are not issued;
- S4U2self and user-to-user are refused;
- no password is ever changed: the persona's success answer is sent, the old password keeps
  working and an expired one stays expired;
- SPAKE is not emulated (`spake-*`, variant `spake_preauth_groups`; off in the stock
  configuration);
- a stream record of length zero followed by exactly one octet ends with a reset from MIT,
  which leaves the octet unread, and in order from the engine, which has to read it to learn
  that it arrived (`tcp-zero-then-octet`).
