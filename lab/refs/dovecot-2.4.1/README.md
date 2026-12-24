# Lab reference `dovecot-2.4.1` — Dovecot 2.4.1 IMAP and POP3 (Debian 13 package)

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **Dovecot, Debian packages `dovecot-core`, `dovecot-imapd`, `dovecot-pop3d` = `1:2.4.1+dfsg1-6+deb13u7`** (with `ssl-cert=1.1.3`), built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `Dockerfile`).
- Configuration: the Debian stock `/etc/dovecot` with `mail_driver = maildir`, `mail_path = %{home}/Maildir` (the `mail_inbox_path` line of `conf.d/10-mail.conf` is removed, so INBOX is the Maildir root), and a `local.conf` written by `entrypoint.sh` with `listen = *` (containers have no IPv6 socket), `log_path = /dev/stderr` and the persona certificate. Authentication is the stock PAM passdb, so the mechanisms are `PLAIN` only; `auth_mechanisms` can be overridden with the environment variable `RSHLAB_AUTH_MECHANISMS`.
- Data: two fictional accounts with a Maildir each, seeded from `seed/` at **every start** (`seed/seed.sh` removes the previous Maildirs). UIDs, flags, internal dates, UIDVALIDITY, UIDNEXT, mailbox GUIDs and subscriptions are fixed, so two runs answer the same bytes.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | mail | 10.231.21.10 | mail | mail.northwind-trading.example | imap 18210, imaps 18211, pop3 18212, pop3s 18213 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3).

```sh
lab/up.sh dovecot-2.4.1          # build if needed, start, wait until healthy
docker restart rshlab-dovecot-2-4-1-mail-1   # fresh mailbox and no login penalty
lab/down.sh dovecot-2.4.1        # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- `jsmith` / `Northwind2026!` (INBOX with six messages, Sent, Drafts, Trash, Junk, Archive, Archive.2025).
- `mlopez` / `Welcome123` (INBOX with two messages, Sent with two that name no charset).

## Probe sets

`lab/corpus/`: imap, pop3. The persona compiled from captures of this reference, with its conversations and provenance, is in `crates/rsh-proto-mailbox/tests/fixtures/captured-dovecot-2.4.1/`.

## Behaviour to know about before capturing

- **Login penalty.** A failed login slows the next attempts from the same address: the server's anvil process keeps a per-address penalty that decays in seconds, and the penalty applies to successful attempts too. Restart the container before any capture that depends on timing.
- **Folder order.** `LIST` returns folders in the order of `readdir`, which depends on the filesystem of the Docker host (ext4 hashes directory names with a per-filesystem seed). Another host may order them differently.

## Assumed, deviations and known gaps

- Only the PAM passdb with `PLAIN` is configured; `CRAM-MD5`, `LOGIN`, `APOP` and other mechanisms are refused. Dovecot setups with other passdbs advertise more and are not covered.
- Each lab client is seen by the server as the gateway address `10.231.21.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker's port publishing, not of the server.
- No mail is delivered (no LMTP, no SMTP): the mailboxes hold the seed and what IMAP clients append.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
