# IMAP COMPRESS=DEFLATE between a real client and a real server

Captured 2026-12-23 (UTC) for `tests/inflate.rs`.

- **Server:** Dovecot 2.4.1, Debian package `dovecot-imapd` / `dovecot-core`
  `1:2.4.1+dfsg1-6+deb13u7`, from the image of `lab/refs/dovecot-2.4.1` (built from
  `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  and the Debian snapshot of 2026-11-23). Lab persona mailbox and account. Added for the
  capture, to `local.conf`: `auth_allow_cleartext = yes` (cleartext capture) and
  `rawlog_dir` (the server's own decoded record).
- **Client:** `mbsync` of isync 1.4.4 (Ubuntu 24.04 package `1.4.4-5build3`), with its own
  zlib; `mbsync -c mbsyncrc -D -V inbox`, `SSLType None`, `AuthMechs LOGIN`, one channel on
  `INBOX`. mbsync turns COMPRESS on by itself when the server offers it.
- **Path:** a TCP forwarder between the two logged every chunk it read, per direction, with
  the microseconds since the connection.

| File | Content |
|---|---|
| `chunks.jsonl` | The forwarder's log: `{"dir":"in"\|"out","t_us":N,"hex":"…"}` per chunk. `in` is client to server, `out` server to client; the wire bytes, unchanged. |
| `rawlog.in`, `rawlog.out` | Dovecot's rawlog of the post-login process, which records what it reads and writes *above* its compression: the decoded bytes of both directions. The rawlog puts `<seconds>.<microseconds> ` in front of every line; that prefix was removed, nothing else. |

The compressed part of a direction starts right after the client's `2 COMPRESS DEFLATE` line
(`in`) and after the server's `2 OK Begin compression …` line (`out`). Inflating it with
Python 3.13's `zlib` (runtime 1.3), raw DEFLATE, gives bytes equal to `rawlog.in` (263 bytes)
and `rawlog.out` (6099 bytes). The server ends its DEFLATE stream with a final block before it
closes; the client does not.

The password in `chunks.jsonl` is the lab-only password of `lab/refs/dovecot-2.4.1`.
