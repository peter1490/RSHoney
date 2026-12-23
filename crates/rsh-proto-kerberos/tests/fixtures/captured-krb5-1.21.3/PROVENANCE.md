# Provenance: captured MIT Kerberos 1.21.3 KDC

## Reference

| | |
|---|---|
| Product | MIT Kerberos 5 KDC (`krb5kdc`) and `kadmind` (password changes), stock `kdc.conf` written by the package's own postinst |
| Packages | `krb5-kdc`, `krb5-admin-server`, `krb5-user`, `libkrb5-3`, `libk5crypto3`, `libkdb5-10t64` 1.21.3-5+deb13u2 |
| Image | built from `lab/refs/krb5-kdc-1.21.3/Dockerfile`: `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, packages from snapshot.debian.org `20261123T000000Z` |
| Image id of the run | `sha256:cd6aa3800718cacd7923f9fc3a9428900d74236f7ea4e8c0f0ef2460d420f6bc`, amd64 (`versions.txt`) |
| Capture client | image of `lab/refs/krb5-kdc-1.21.3/client/`: MIT `krb5-user` 1.21.3-5+deb13u2, nmap 7.95+dfsg-3, impacket 0.13.1 (pyasn1 0.6.5, pycryptodomex 3.24.2), all pinned by hash |
| Date (UTC) | 2026-12-23T19:14:58Z to 19:19:10Z |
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

## Files

| file | content |
|---|---|
| `transcripts.json` | 360 scenarios: for each request the bytes sent, the bytes received, times in milliseconds, whether the server closed; for the 48 tool runs the command, exit status, output and relayed exchanges |
| `klist.txt` | the lab database's random keys of `krbtgt`, `kadmin/changepw` and the trust, so that the tests can open the reference's tickets. Throw-away keys of a database that exists only inside the lab image |
| `versions.txt` | package versions, image ids, `kdc.conf`, host kernel |
| `persona.yaml` | the persona compiled from the transcripts |
| `directory.yaml` | the accounts of `seed.sh`, with their passwords as planted bait |

## Where the persona's values come from

Scenario ids are those of `transcripts.json`; `-udp`/`-tcp` pairs are written without suffix.

| persona field | scenarios |
|---|---|
| `encoding.*` (GeneralString, microseconds, APPLICATION 26 in AS-REP, kvno placement) | `as-preauth-ok`, `tgs-service` |
| `decoding.limits`, `tolerances.*` not marked assumed | `malformed-many-etypes`, `malformed-huge-name`, `malformed-name-30k`, `malformed-long-form-length`, `malformed-indefinite`, `malformed-trailing`, `malformed-pvno-4`, `malformed-msg-type-12-in-as` |
| `encryption.supported`, `session_etypes`, `tgs_etypes`, `reply_etype`, `session_etype` | `as-etypes-*`, `as-preauth-rc4-rc4only`, `as-preauth-rc4only-aes-session`, `tgs-service-etype-*`, `tgs-rc4-service-*` |
| `names.*`, `issue_trust_tickets`, `tgt_sname_as_requested` | `as-cname-*`, `as-realm-*`, `as-canonicalize`, `as-unknown`, `as-sname-krbtgt-other`, `as-sname-krbtgt-unknown`, `tgs-krbtgt-*`, `tgs-account-name`, `tgs-srv-hst` |
| `clock_skew_secs` | `as-skew-within`, `as-skew-future`, `as-skew-past` (variant: `as-shortskew-skew`) |
| `as_exchange.*` (state checked before pre-authentication, ETYPE-INFO2, encrypted-pa-data, clients without a key) | `as-old.admin-*`, `as-temp.contractor-*`, `as-pw.expired-*`, `as-unsupported-padata`, `as-enc-pa-rep`, `as-nopreauth-enc-pa-rep`, `as-etypes-*-rc4only`, `as-service-*` |
| `tickets` lifetimes, flags, `renew_policy`, `past_endtime`, `starttime*` | `as-preauth-ok`, `as-options-all`, `as-renewable-ok-long-till`, `as-till-*`, `as-rtime-without-renewable`, `as-from-future`, `as-nopreauth-option-renewable`, `tgs-till-*`, `tgs-renewable-service`, `tgs-options-proxiable`, `tgs-renew*`, `tgs-forward*`, `tgs-proxy*` |
| `tickets.service_max_life` | `as-service-kadmin-admin` |
| `tickets.pac` (buffers, order, version, request flag) | `as-preauth-ok`, `as-service-preauth`, `as-pac-request-false`, `tgs-service` |
| `tgs_exchange.*` | `tgs-renew*`, `tgs-forward*`, `tgs-proxy*`, `tgs-no-checksum`, `tgs-bad-checksum`, `tgs-wrong-checksum`, `tgs-md5-checksum`, `tgs-unknown-checksum`, `tgs-changepw`, `tgs-kadmin-admin` |
| `errors.outcomes`, `errors.tgs`, `errors.cases`, layouts, e-data order | the scenario of the same condition in groups `as`, `tgs`, `malformed`, `tcp`; `toobig-*` for `response_too_big` |
| `transport.stream` | group `tcp` |
| `transport.datagram.max_request_bytes` / `max_reply_bytes` | `malformed-name-30k`; `toobig-*` shows the mechanism with a lowered limit |
| `transport.lookaside` | group `lookaside`, `as-resend-*`, `tgs-resend-*`: the same octets are answered alike after 60 s and anew after 135 s |
| `kpasswd.*` | group `kpasswd`, tool runs `kpasswd-change`, `kpasswd-wrong-old`, `kpasswd-expired-user`, `as-*-changepw` |
| `fast.*` | tool runs `kinit-fast`, `kinit-fast-wrong`, `kinit-fast-unknown`, `kinit-fast-disabled`, `kpasswd-wrong-old` |

## Assumed (not captured, or chosen for the decoy)

- `decoding.tolerances` marked `assumed` in `persona.yaml`; `encryption.session_assumed`.
- `transport.stream`: the exact boundary of the request size (a declared 1 MiB + 1 is
  refused), the idle and session timeouts (still open after 6 s was seen), `max_requests`.
- `transport.datagram.rate` and the `rate_limited` outcome: MIT has no rate limit.
- `transport.lookaside`: the lifetime of 120 s (between 60 s and 135 s was observed), and its
  size bounds.
- `pacing`: zero. The reference answered half of the requests within 0.3 ms and 99 % within
  16 ms.
- Error codes and texts for conditions the capture could not provoke: `never_valid`,
  `padata_unsupported`, `service_not_served`, `service_without_key`, `invalid_armor`,
  `unsupported_option`, and the text of `bad_option` in an AS exchange.
- `s4u_refused`, `delegation_refused` (partly: `tgs-s4u2proxy` matches) and
  `user_to_user_refused`: MIT serves S4U2self and user-to-user; the engine refuses them.

## Differences from the reference that remain

Listed, with the engine's answer, in `tests/captured_mit.rs` (`DIVERGENCES`, `TOOL_LOCKED`,
`TOOL_STILL_EXPIRED`, `TOOL_SKIPPED`) and `tests/captured_mit_tools.rs` (`DIFFERENT`):

- per-account lockout policies are not modelled;
- postdated tickets are not issued;
- S4U2self and user-to-user are refused;
- no password is ever changed;
- SPAKE is not emulated (`spake-*`, variant `spake_preauth_groups`; off in the stock
  configuration).
