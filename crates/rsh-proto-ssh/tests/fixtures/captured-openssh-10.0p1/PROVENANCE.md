# Provenance: `captured-openssh-10.0p1`

`persona.yaml`, `probe-views.json`, `corpus-replay.json`, `sftp-exchanges.json` and
`scp-transcripts.json` were all read from captures of one reference, built twice from the same
pinned inputs (see "SFTP and SCP" for the second time). None of them was written from memory.

## Reference

| | |
|---|---|
| Golden Lab reference | `openssh-10.0p1`, variant A (`lab/refs/openssh-10.0p1/a/target.yaml`) |
| Product | OpenSSH 10.0p1 as packaged by Debian 13: `openssh-server 1:10.0p1-7+deb13u4` |
| `sshd -V` | `OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9` |
| Banner | `SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4` |
| Image | `rshlab/openssh:10.0p1-7-deb13u4`, ID `sha256:09aba5cabd5b1a4f3eea93cfe718cc43dab60718b46078ac765ca5f658c54d29`, built 2026-12-16T05:37:53Z from `lab/refs/openssh-10.0p1/Dockerfile` |
| Base image | `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` (Debian 13.8), apt snapshot 20261123T000000Z |
| Libraries | OpenSSL 3.5.9 (`libssl3t64 3.5.9-1~deb13u1`), Linux-PAM 1.7.0 (`libpam-modules 1.7.0-5`) |
| Configuration | Debian stock `sshd_config`: `UsePAM yes`, `KbdInteractiveAuthentication no`, `X11Forwarding yes`, `PrintMotd no`, `AcceptEnv LANG LC_* COLORTERM NO_COLOR`, `Subsystem sftp`. One lab deviation: `PerSourcePenaltyExemptList 10.231.7.2` (the lab gateway). `sshd -T` gives `maxauthtries 6`, `maxsessions 10`, `logingracetime 120`, `rekeylimit 0 0`, host keys RSA 3072, ECDSA P-256 and Ed25519, in that order. |
| Host | Docker Desktop, arm64 VM. Reached through the lab's socat gateway (`alpine/socat:1.8.1.3@sha256:2443f596…`) on `127.0.0.1:18120`. Accounts `jsmith`, `mlopez`, `deploy` (lab-only passwords, Northwind Trading persona). |
| Capture date | 2026-12-16 |

The reference's host keys (`lab/out/keys/northwind/ssh/`) are not in the repository. The
fixtures keep only the type and size of host keys and the algorithm of signatures.

## Commands

From the repository root, with the reference up (`lab/up.sh openssh-10.0p1`):

```sh
# 1. rsh-lab corpus lab/corpus/ssh (v1): fast probes, 2 × 5 reps; idle probes, 3 reps.
lab/out/bin/rsh-lab capture --corpus lab/corpus/ssh --target lab/refs/openssh-10.0p1/a/target.yaml \
    --reps 5 --out lab/out/rsh-proto-ssh/captures $(for p in <every probe but idle-*>; do echo --probe $p; done)
lab/out/bin/rsh-lab capture --corpus lab/corpus/ssh --target lab/refs/openssh-10.0p1/a/target.yaml \
    --reps 3 --out lab/out/rsh-proto-ssh/captures-slow --probe idle-after-version --probe idle-no-version
#    captures: openssh-10.0p1-A-immediate-20261216T053907Z-7a65, …-20261216T065922Z-6d6e (fast),
#              openssh-10.0p1-A-immediate-20261216T054735Z-f8ac (idle)

# 2. Scripted client scenarios (src/probe.rs, the same code drives reference and engine).
cd crates/rsh-proto-ssh
cargo run --example lab_probe -- --target 127.0.0.1:18120 --out ../../lab/out/rsh-proto-ssh/probe-ref --reps 3
cargo run --example lab_probe -- --target 127.0.0.1:18120 --out ../../lab/out/rsh-proto-ssh/probe-ref-pty \
    --reps 12 --scenario session-requests

# 3. Fixtures (lab/out/rsh-proto-ssh/tools/make_fixtures.py, git-ignored scratch).
python3 lab/out/rsh-proto-ssh/tools/make_fixtures.py lab/out/rsh-proto-ssh/probe-ref,lab/out/rsh-proto-ssh/probe-ref-pty \
    lab/corpus/ssh crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1 <the three capture directories>

# 4. Latency, product side: inside the reference's network (no gateway), and through the gateway
#    with idle gaps (tools/meter.sh, tools/idle2.py in lab/out/rsh-proto-ssh).
docker run --rm --network rshlab-openssh-10-0p1_lab -v $PWD/lab/out/rsh-proto-ssh/tools/meter.sh:/meter.sh:ro \
    --entrypoint bash rshlab/openssh:10.0p1-7-deb13u4 /meter.sh 10.231.7.10 22 12
python3 lab/out/rsh-proto-ssh/tools/idle2.py 18120 8 0,10,30,60,100,200,400,1000

# 5. Latency through the gateways, reference and engine interleaved (one repetition of the
#    fast corpus each, five rounds), three sessions (il1, il2, il3); per-session quantiles with
#    lab/out/rsh-proto-ssh/tools/drift.py.
bash lab/out/rsh-proto-ssh/capture-interleaved.sh 5 lab/out/rsh-proto-ssh/il3

# 6. Real client: OpenSSH_10.0p2 Debian-7+deb13u4 (the reference image's own ssh), 20 scenarios,
#    run from a container on the reference's lab network (lab/out/rsh-proto-ssh/client/client.sh).
docker run --rm --name rsh-proto-ssh-client --network rshlab-openssh-10-0p1_lab \
    -v $PWD/lab/out/rsh-proto-ssh/client:/w --entrypoint bash rshlab/openssh:10.0p1-7-deb13u4 \
    /w/client.sh 10.231.7.10 /w/ref.out
```

Some single-message checks, listed below as "raw", were made with throw-away socket scripts
(`lab/out/rsh-proto-ssh/tools/prekex.py`, `inkex.py`). Each check sent one message before or
during the first key exchange; each result also appears in a probe scenario or corpus probe
where one exists.

`probe-views.json` holds each scenario's comparable server entries (`probe::Entry::comparable`)
from every repetition, deduplicated with counts. Only `session-requests` has two variants (see
below). `corpus-replay.json` holds, for every corpus probe, the client bytes of repetition 0
and the reference's responses from all repetitions, with KEXINIT cookies zeroed. All
repetitions were identical.

## Field by field

Evidence names refer to `probe-views.json` scenarios (S:) and `corpus-replay.json` probes (C:).

| Field | Value | Evidence |
|---|---|---|
| `identification.version`, `line_ending` | banner, CRLF | C: banner, every probe |
| `identification.timing`, `kexinit_timing` | banner at once; KEXINIT only after the client line | C: banner (no KEXINIT within 1.5 s), banner-and-kexinit, nmap-null |
| `identification.accepted_client_versions` | `2.*`, `1.99` | C: version-199 (accepted), version-ssh1 ("Protocol major versions differ.") |
| `identification.client_line` | NUL and bare CR rejected; numeric version; software required; 8192 bytes | C: version-nul, version-empty-software, version-lowercase, pre-banner-lines, http-get, binary-garbage; version-long (300 bytes accepted). The 8192-byte limit (`SSH_MAX_BANNER_LEN`) is from the source and was not probed. |
| `identification.delay`, `kexinit_delay` | 2–5 ms; 3–5 ms (mean of three) | The back-to-back `nmap-*` probes of the corpus (banner after the client's first bytes), through the gateway, in five capture sessions of the day: reference p50 4.0, 3.7, 5.2, 5.0 and 4.2 ms (p10 3.4–4.4, p90 5.1–7.9). The engine's own path through the same kind of gateway adds about 0.9 ms when warm, so the range is centred on the day's 4.4 ms. Inside the lab network (meter): banner 3.1–5.0 ms, KEXINIT 3.0–4.0 ms back to back. |
| `identification.delay_after_idle`, `kexinit_delay_after_idle` | idle from 10 to 100 ms: a linear mix; idle 100 ms or more: 3–9 ms; 3–11 ms (uniform) | The corpus probes that follow 1.5–12 s of silence (seq ≥ 31), same five sessions: first response (banner) p50 8.9, 8.9, 9.3, 7.7, 7.9 ms; KEXINIT after the client line p50 8.6, 9.3, 10.2, 7.2, 9.2 ms; p10 4.4–7.7, p90 11.5–15.6. The engine's path adds about 1.5–1.8 ms when cold (it runs on the same VM), so the ranges are centred on 8.5 and 8.9 ms minus that. idle2.py: banner 4.5 → 10–13 ms and KEXINIT 3.2 → 8.5–11.8 ms after 100 ms of idleness, a mix at 30–60 ms. This is fork/exec of `sshd-session` and `sshd-auth` on an idle VM; it moves with the host's load. Idleness, in the engine: time since the last connection served with the same persona instance started or reached its first KEXINIT. |
| `kexinit.*` | lists as captured | C: banner-and-kexinit and every KEXINIT response (packet length 1036, padding 9, zero padding); `sshd -T` |
| (no `allow_unimplemented_algorithms`) | | every advertised algorithm runs: sntrup761x25519-sha512 (IETF draft known-answer vector, `tests/fixtures/sntrup761-kat0/`) and umac-64/128 (RFC 4418 test vectors) were added to the engine for this persona, and both work with the real OpenSSH client |
| `packet.padding_fill` | zero | every captured KEXINIT and encrypted packet padding (zero bytes) |
| `packet.max_incoming_packet_length` | 262144 | `PACKET_MAX_SIZE` from the source; C: bad-packet-length (0xfffffff0 → silent close) |
| `ext_info.after_first_newkeys` | server-sig-algs, publickey-hostbound@openssh.com=0, ping@openssh.com=0 | S: kex-curve25519 (sent after NEWKEYS without a SERVICE_REQUEST), kex-no-ext-info (none without ext-info-c) |
| `ext_info.at_first_auth_request`, `in_auth_requires_client_extension` | server-sig-algs again | S: auth-success-ext-info-in-auth (only when the client's EXT_INFO names ext-info-in-auth@openssh.com) |
| `auth.methods` | publickey,password | S: auth-none |
| `auth.max_attempts`, `count_none`, `none_free_on_first_request`, `on_max_attempts` | 6; first `none` free; DISCONNECT 2 "Too many authentication failures" instead of the 6th FAILURE | S: auth-max-tries, auth-none-repeated |
| `auth.failure_delay` (+ `failure_delay_methods`) | 1–3 s, mean of three, password only | S: auth-password-wrong, auth-password-unknown-user (2.73 s and 2.98 s); the shape is pam_unix's 2 s fail delay (Linux-PAM `_pam_compute_delay`), from the source |
| `auth.user_delay` | 5 ms + 0–4.295 ms per user, doubled until it exceeds the elapsed time, capped at 5 s; not for `none` | S: auth-other-methods, auth-publickey (6–8.6 ms); the password totals above are 5.33 ms × 512 and 5.82 ms × 512. The formula (`user_specific_delay`, `ensure_minimum_time_since`) is from the source; two users observed. |
| `auth.success_delay` | 22–26 ms | S: auth-success (23–26 ms, sometimes about 46 ms) |
| `auth.on_user_change` | DISCONNECT 2 "Change of username or service not allowed: (…) -> (…)" | S: auth-user-change, auth-service-change |
| `auth.on_unknown_service`, `unknown_service_fails_auth` | user treated as invalid; correct password → silent close | S: auth-unknown-service, -wrong, -none |
| `auth.refuse_password_change` | failure without the PAM delay | S: auth-other-methods |
| `auth.after_success` | UNIMPLEMENTED | S: auth-success |
| `connection.initial_window_size`, `max_packet_size`, `session.window_on_start` | 0, 32768, WINDOW_ADJUST 2097152 before CHANNEL_SUCCESS | S: exec, session-requests |
| `session.start_delay`, `backend_delay` | 1–2 ms; 1–2 ms | probe transcripts (`probe-ref`): `exec` request → WINDOW_ADJUST + SUCCESS 1.1–2.7 ms; SUCCESS → first output 0.7–2.4 ms (the engine answered in 0.5 ms and wrote output 0.3 ms later). With a real client whose stdin is `/dev/null`, its CHANNEL_EOF therefore reaches the reference before a short command ends, and no eow@openssh.com is sent; without these delays the engine sent eow first. |
| `connection.window_adjust_threshold` | 98305 | S: exec-window (102400 after 25 × 4096 bytes) |
| `connection.max_channels`, `too_many_channels` | 10, code 2 "open failed" | S: max-sessions |
| `session.*` requests | pty, env LANG/LC_*, agent: success; TERM, unknown env: failure; x11: DEBUG "No xauth program; cannot forward X11." then failure | S: session-requests |
| `session.close_sequence`, `close_sequence_pty`, `eow_client_software` | eof, exit-status, eow, close; with a pty exit-status, eow, eof, close; eow only to `OpenSSH*` | S: exec, exec-exit-code, exec-stdin, session-requests (pty order in 10 of 15 runs; EOF first in 5 — a race in the reference, see below) |
| `session.close_orders` | no pty, client EOF within 100 ms of the request: EOF first 17, exit-status first 10; pty: exit-status first 10, EOF first 5; otherwise `close_sequence` (EOF first; probes with a later client EOF: 12 of 12). The 100 ms bound is a choice: the real client sends EOF with the request, the probes 300 ms or more after it | the counts below ("Known reference variability"): the real client's 27 sessions with stdin `/dev/null`, and `session-requests` (15 runs). The two real-client pty sessions are left out (other conditions). |
| `connection.direct_tcpip`, `unknown_channel_type`, `session_after_no_more_sessions` | code 2 "Connection refused"; code 2 "open failed"; DISCONNECT 2 "Possible attack: …" | S: channel-open-refusals |
| `connection.tcpip_forward` | success; port 0 → 32768–60999; cancel only for a granted forward; port 80 accepted | S: global-requests; `ip_local_port_range` of the reference container |
| `connection.global_requests_success` | none (keepalive@openssh.com fails) | S: global-requests |
| `connection.hostkeys_announcement` | hostkeys-00 after SUCCESS, RSA/ECDSA/Ed25519 order, 2–4 ms; proofs; RSA proof alg from the client's KEXINIT list, else ssh-rsa | S: auth-success, hostkeys-prove |
| `rekey.rekey_kexinit` | same lists without ext-info-s and the strict-KEX marker | S: rekey |
| `timeouts.login_grace_ms` | 120000, silent close | C: idle-no-version, idle-after-version (FIN at about 120 s) |
| `transport.ping` | PONG after authentication only | S: transport-messages, transport-before-auth, before-kex-messages |
| `violations.bad_identification`, `unsupported_version`, `identification_too_long` | "Invalid SSH identification string." / "Protocol major versions differ." then FIN | C: version-*, pre-banner-lines, http-get, binary-garbage, nmap-* |
| `violations.bad_packet_length`, `no_common_algorithm` | silent close | C: bad-packet-length, small-packet-length, kexinit-dh-group1, kexinit-dss-only, kexinit-3des-only, kexinit-cbc-only, kexinit-md5-only, kexinit-empty, kexinit-unknown-names, kexinit-rsa-sha1-only |
| `violations.non_transport_before_kex`, `kex_unexpected_message`, `unexpected_message`, `unknown_message` | 90/150 before KEXINIT: silent close; 5, 21, 30: UNIMPLEMENTED | C: unknown-msg-before-kex; S: before-kex-messages; raw (prekex.py) |
| `violations.strict_kex`, `strict_kex_not_first`, `strict_kex_covers_sequence` | DISCONNECT 2 texts as captured | S: strict-kex-ignore-first, strict-kex-ignore-during; C: kexinit-twice; raw (inkex.py) |
| `violations.unknown_service` | DISCONNECT 2 "bad service request {detail}" | S: service-unknown |
| `violations.unknown_channel`, `unknown_channel_by_message` | texts per message, others ignored | S: channel-unknown-id, -extended, -eof, -close, -request, -window, -success |
| `violations.short_padding`, `trailing_bytes`, `refused_messages`; `rekey.before_auth`; `identification.refused_client_software` | see "Raw probes of 2026-12-22" | that section |
| `violations.window_exceeded` | ignore | raw probes: 200000 bytes beyond the window are taken without a word; 269715 are not (see "not modelled" below) |
| `violations.bad_padding` (longer than the packet), `mac_error`, `bad_kex_value`, `malformed_message`, `compression_error`, `resource_limit` | close | **Not captured**: from the source (`sshpkt_fatal` closes without a message after the key exchange) |
| `limits.max_identification_line`, `max_pre_identification_lines` | 8194, 0 | client lines before the identification are rejected (C: pre-banner-lines); the length is from the source |

## SFTP and SCP (`sftp:` and `scp:` of the persona)

Captured on 2026-12-22 on a second build of the same reference: same `Dockerfile`, pinned base
image and apt snapshot, image `rshlab/openssh:10.0p1-7-deb13u4`, ID
`sha256:e3f36d94c10ab6e434bc35a503d368ea5e14411252823922b5c4fe9accce69bc`, x86_64, Docker
Engine on Linux, the same `openssh-server 1:10.0p1-7+deb13u4` (`OpenSSH_10.0p2
Debian-7+deb13u4, OpenSSL 3.5.9`), account `jsmith`.

```sh
lab/up.sh openssh-10.0p1
python3 -I crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1/capture_files.py \
    crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1
lab/down.sh openssh-10.0p1
```

`capture_files.py` creates the files, sends each SFTP request over `ssh -s sftp` and each SCP
record over `ssh ... 'scp ...'`, and writes every packet and line with what came back.
`tests/captured_files.rs` replays all of it against this persona. It compares byte for byte
except for times taken during the capture (5 s of slack) and the order of directory entries,
which the reference's file system decides.

| Field | Evidence (labels of the two files) |
|---|---|
| `sftp.version`, `extensions` | init; "init 2" (an older client is answered 3 as well) |
| `sftp.status_messages`, `error_status` | stat missing (2), open forbidden (3), mkdir existing (4), readlink file and stat name too long (5), unknown extension (8), readdir end (1); "stat through a file" (`ENOTDIR` is 2) |
| `sftp.bad_descriptor_status`, `fstat_needs_file_handle` | close again, close garbage handle, write a handle opened for reading (2); read, write, fstat on a closed or directory handle (4) |
| `sftp.empty_read_is_data` | read nothing |
| `sftp.ignore_unknown_requests` | unknown type (no reply; the next request is answered) |
| `sftp.close_on_malformed`, `malformed_exit_status`, `exit_status` | truncated request (exit 255); the older client's session (exit 0) |
| `sftp.symlink_target_first` | symlink, readlink new link |
| `sftp.realpath_longname` | realpath dot, expand-path, home-directory |
| `sftp.readdir_batch`, `readdir_dot_entries` | readdir many (100), second (22), end |
| `sftp.handles` | open a … f: u32 from 0, the last one closed is the first reused |
| `sftp.longname` | the listings of `cap2` and `age`. The reference shows a time of day within about half a year and the year otherwise or for the future; 15768000 s (half of 365 days) lies inside the 600 s the `age/inside` and `age/outside` files bracket |
| `sftp.limits_reply` | limits |
| `scp.reasons`, `not_regular_file`, `report_paths_as_given` | source missing, source forbidden, source a device, sink below missing |
| `scp.protocol_error_lines`, `protocol_errors_are_warnings` | unrecognised first record … "time: atime microseconds" |
| `scp.end_without_directory_ends`, `four_digit_modes` | sink end without a directory, mode not delimited |
| `scp.usage` | no mode (stderr) |

Where the engine still differs from the reference:

- it holds 256 open handles, not the 1019 it announces;
- the reference's `scp` runs under the account's shell, which expands wildcards in every
  component of an unquoted path; the engine expands those of the last component (with `~/`,
  `{a,b}` and `[…]`; not `~user`, variables or `{1..3}`);
- a file name that is not UTF-8 is refused by the engine's SCP sink; the reference takes any
  bytes;
- a file being written can be seen with `stat` from the moment it is opened only if the
  caller's `SshFileSystem::create` makes it then; what is written shows through other handles
  and paths only after the close, and a file removed or renamed while open is no longer read;
- `CREAT` or `TRUNC` without `WRITE` opens a file for reading only (the reference creates or
  empties it);
- `..` is resolved by name: after a symbolic link to a directory, or a missing component, the
  reference goes by the file system;
- `lsetstat` changes the link's target; `expand-path ~user` and `home-directory` of another
  account are not answered;
- a packet length of 0 or above 256 KiB ends the subsystem with status 255 (reference: silence
  for 0 and 2^32 - 1, status 11 for 262145); a second INIT is not answered (reference: VERSION).

## Raw probes of 2026-12-22 (transport, authentication, channels)

Made during a review, on the image of "SFTP and SCP", with a raw client (Python) that sent the
same bytes to the reference and to the engine. The scripts are not in the repository.

| Persona field | What the reference did |
|---|---|
| `identification.refused_client_software` | `Probe-1`, `Probe-` and any version with `SSH_Version_Mapper` in it: closed after the identification, no KEXINIT. `PROBE-x`, `probe-x`, `xProbe-1` and `Probe` are served |
| `violations.refused_messages` | message 0, before or after authentication and during the key exchange: DISCONNECT 2 "Invalid ssh2 packet type: 0"; 255: closed; 17 other numbers without a meaning: UNIMPLEMENTED |
| `violations.short_padding` | padding of 0 and 3: DISCONNECT 2 "Corrupted padlen 0 on input." (3 likewise) |
| `violations.trailing_bytes` | one byte after KEXINIT, the ECDH value, SERVICE_REQUEST, a `none` or `password` request, or INFO_RESPONSE: closed |
| `rekey.before_auth` | KEXINIT between the first key exchange and the login: UNIMPLEMENTED |
| `sftp.posix_paths`, `offset_overflow_status` | NUL in a path: subsystem ends with status 255; empty path: status 2 (REALPATH: the home); `file/`: status 2, or 4 when it is opened to be created; READ, WRITE or size reaching 2^63: status 5 |
| `scp.posix_paths`, `shell_expansion` | `scp -O` of `[ab]1.log`, `[!b]*.log`, `{a1,b1}.log`, `~/w/ten`; upload to `ten/`: "Is a directory" |

Seen on the reference and not modelled:

- Transport: a malformed EXT_INFO closes the connection, one with a huge count or after the
  login is UNIMPLEMENTED; a re-key without a common algorithm closes without the server's
  KEXINIT; a channel opened during a client's re-key is not answered (engine: UNIMPLEMENTED).
- Authentication: a password followed by NUL and `user:style` are accepted; a user name with
  NUL, a short password change, a wrong host key in `publickey-hostbound`, a malformed GSSAPI
  token and a second token after a refused one close the connection (engine: FAILURE or
  UNIMPLEMENTED); GSSAPI for an unknown user is refused at once; with PAM,
  keyboard-interactive ends with an INFO_REQUEST without prompts.
- Channels: after the program has started, `signal`, `break`, `pty-req` and `env` fail; a second
  `pty-req` is DISCONNECT 2 "Protocol error: you already have a pty."; a second agent request
  fails; malformed pty modes, trailing bytes after `exec`, data or a session open, and a short
  `x11-req` close the connection; 269715 bytes of data beyond the window are
  DISCONNECT 2 "channel 0: peer ignored channel window", a window above 2^32 - 1 closes; the
  server's CLOSE waits for the program to end.
- Forwarding: a host that does not resolve is "Name or service not known", port 70000 code 1;
  a forward asked twice or on a port in use (22) fails; `streamlocal-forward@openssh.com` and
  `no-more-sessions@openssh.com` with a reply wanted succeed; a confirmation or refusal of a
  channel nobody opened is a DISCONNECT 2.
- With a pty and the real client the reference sent EOF before `exit-status` in 10 of 10 runs,
  the engine the other way round: the weights of `session.close_orders` come from probes only.

## Known reference variability

- The order of CHANNEL_EOF and `exit-status` at the end of a session is a race in the
  reference (pipe end of file against the reaping of the child). Observed:
  - probe scenarios, no pty, client EOF after the command: EOF first in 12 of 12 runs;
  - `session-requests`, pty: exit-status, eow, EOF, close in 10 of 15 runs, EOF first in 5;
  - real OpenSSH 10.0p2 client, stdin `/dev/null` (client EOF first), 2 × 15 sessions: EOF
    first in 17 of 27, exit-status first in 10; the pty session EOF first in 2 of 2; the
    server finishing before the client's EOF (eow sent) in 3.

  The persona draws between the observed orders with the observed counts as weights
  (`session.close_orders`); without a matching entry it uses one order per case (no pty: EOF
  first; pty: exit-status first), the most frequent one where the probes saw it.
- Latency depends on the lab host (Docker Desktop VM), its load and how long the server has
  been idle. The delays above are the best estimate on 2026-12-16; they are not a product
  constant.

## Not modelled

- `PerSourcePenalties` (OpenSSH 10 default `crash:90 authfail:5 noauth:1 grace-exceeded:10
  refuseconnection:10 max:600 min:15 max-sources4:65536 max-sources6:65536`): a source that
  accumulates 15 s of penalty is refused at once (TCP accepted, then closed without a banner).
  Seen from inside the lab network after about ten connections that did not authenticate;
  the lab gateway is exempt. `MaxStartups 10:30:100` (random early drop of unauthenticated
  connections). Both act per listener and per source address, which the engine does not see;
  they belong to the listener in front of it.
