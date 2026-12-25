# Provenance: `captured-openssh-10.0p1`

`persona.yaml`, `probe-views.json`, `gap-views.json`, `corpus-replay.json`, `sftp-exchanges.json`,
`scp-transcripts.json`, `close-orders.json` and the files of the "Sessions of 2026-12-23 and
2026-12-24" below were all read from captures of one reference, built from the same pinned
inputs. None of them was written from memory.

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

# 3. Fixtures. `probe-views.json` is written by `probe_views.py`, beside this file (see "Probe
#    scenarios added on 2026-12-22"). `corpus-replay.json` was built by
#    lab/out/rsh-proto-ssh/tools/make_fixtures.py, git-ignored scratch.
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
from every repetition, deduplicated with counts. Scenarios that end a session have more than one
variant (see "Known reference variability"). `corpus-replay.json` holds, for every corpus probe, the client bytes of repetition 0
and the reference's responses from all repetitions, with KEXINIT cookies zeroed. All
repetitions were identical.

## Probe scenarios added on 2026-12-22

Same Golden Lab reference, rebuilt: image `rshlab/openssh:10.0p1-7-deb13u4`, ID
`sha256:f1845e8bfe9bd14aa1cb584465793623ed876e1344d0ffc233b3e7b7697da761` (arm64), with the
commands below from `crates/rsh-proto-ssh`. `$F` is this directory, `$P` is
`cargo run --example lab_probe -- --user jsmith --password 'Northwind2026!'`, and `$S(...)`
stands for one `--scenario NAME` for each name. 18120 is the lab reference, 18128 the
host-default copy (below).

```sh
# Ends of sessions and channel numbers, lab reference.
$P --target 127.0.0.1:18120 --out ends --reps 10 $S(exec exec-exit-code exec-stdin \
    session-requests exec-window channel-numbers forward-listeners agent-listener \
    sessions-and-forwards channel-unknown-request subsystem-unknown)
# global-requests (ports 80 and 2222), host-default copy.
$P --target 127.0.0.1:18128 --out global --reps 3 --scenario global-requests
python3 -I $F/probe_views.py $F/probe-views.json add ends replace global

# Cut, overlong and repeated messages, lab reference.
$P --target 127.0.0.1:18120 --out edges --reps 2 $S(trailing-open trailing-direct-tcpip \
    trailing-shell trailing-exec trailing-subsystem trailing-env trailing-window-change \
    trailing-agent trailing-x11 trailing-pty malformed-x11 pty-modes-cut pty-modes-unended \
    trailing-data trailing-break trailing-window-adjust trailing-eof trailing-close \
    window-overflow unknown-channel-confirmation unknown-channel-refusal forward-twice \
    openssh-global-requests ext-info-cut ext-info-1023 ext-info-1024 ext-info-late \
    auth-password-change-cut auth-hostbound-other-host)
python3 -I $F/probe_views.py $F/probe-views.json add edges

# Forwarding, and a signal the persona accepts, host-default copy.
$P --target 127.0.0.1:18128 --out forwards --reps 10 $S(forward-cut-port forward-cut-empty \
    forward-cancel-cut forward-trailing forward-privileged-edge streamlocal-numbers \
    streamlocal-cut streamlocal-cancel-cut streamlocal-long-path direct-cut)
$P --target 127.0.0.1:18128 --out signal --reps 10 --scenario trailing-signal
python3 -I $F/probe_views.py $F/probe-views.json add forwards replace signal
```

## Windows of forwarding channels

`forward-windows.json` is written by `forward_windows.py` from the same image (the real `ssh`
client of the capturing machine, OpenSSH_10.6p1, forwarding a local port to a remote forward
of the same connection, so that both kinds of channel carry data):

```sh
python3 -I $F/forward_windows.py $F
```

The reference advertises 2097152 bytes and packets of 32768, both in its confirmation of a
`direct-tcpip` open and in its `forwarded-tcpip` open. How often it adjusts the window while
data flows depends on when it writes the data on; the engine's one threshold
(`window_adjust_threshold`) is not claimed to match it on forwards.

## Field by field

Evidence names refer to `probe-views.json` and `gap-views.json` scenarios (S:) and
`corpus-replay.json` probes (C:).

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
| `connection.forwarding_window_size` | 2097152 | `forward-windows.json` ("Windows of forwarding channels") |
| `session.start_delay`, `backend_delay` | 1–2 ms; 1–2 ms | probe transcripts (`probe-ref`): `exec` request → WINDOW_ADJUST + SUCCESS 1.1–2.7 ms; SUCCESS → first output 0.7–2.4 ms (the engine answered in 0.5 ms and wrote output 0.3 ms later). With a real client whose stdin is `/dev/null`, its CHANNEL_EOF therefore reaches the reference before a short command ends, and no eow@openssh.com is sent; without these delays the engine sent eow first. |
| `connection.window_adjust_threshold` | 98305 | S: exec-window (102400 after 25 × 4096 bytes) |
| `connection.max_channels`, `too_many_channels` | 10, code 2 "open failed" | S: max-sessions |
| `session.*` requests | pty, env LANG/LC_*, agent: success; TERM, unknown env: failure; x11: DEBUG "No xauth program; cannot forward X11." then failure | S: session-requests |
| `session.close_sequence`, `close_sequence_pty`, `eow_client_software` | eof, exit-status, eow, close; with a pty exit-status, eow, eof, close; eow only to `OpenSSH*` | S: exec, exec-exit-code, exec-stdin, session-requests (pty order in 10 of 15 runs; EOF first in 5 — a race in the reference, see below) |
| `session.close_orders` | weights by pty and client EOF; the 100 ms bound is a choice: the real client sends EOF with the request, the probes 300 ms or more after it. `output_at_end_ms` (5, the engine's default) is a choice too, not captured | `close-orders.json` ("Known reference variability") |
| `connection.direct_tcpip`, `unknown_channel_type`, `session_after_no_more_sessions` | code 2 "Connection refused"; code 2 "open failed"; DISCONNECT 2 "Possible attack: …" | S: channel-open-refusals |
| `connection.tcpip_forward` | success; port 0 → 32768–60999; cancel only for a granted forward; ports below 1024 refused; a port already granted refused | S: global-requests, forward-twice, forward-privileged-edge (1023 refused, 1024 granted); `ip_local_port_range`; the host-default copy ("The host-default copy") |
| `connection.streamlocal_forward` | granted up to 107 bytes of path, takes one channel number until cancelled; a path once granted is refused again, after its cancel too; a second or unknown cancel fails | S: streamlocal-numbers, streamlocal-long-path |
| `connection.tcpip_forward.listener_channels` | 1 channel number for `127.0.0.1` and `::1`, 2 for any other address | S: forward-listeners (one socket per address family) |
| `connection.channel_numbering`, `session.agent_listener_channels` | lowest free number; agent forwarding takes one and keeps it | S: channel-numbers, agent-listener |
| `connection.max_channels_scope` | `MaxSessions` counts sessions only | S: sessions-and-forwards |
| `connection.global_requests_success` | `no-more-sessions@openssh.com` (keepalive@openssh.com fails) | S: global-requests, openssh-global-requests |
| `ext_info.client_only_before_service`, `client_max_extensions` | a client's EXT_INFO after SERVICE_REQUEST: UNIMPLEMENTED; 1023 extensions are read, 1024 are UNIMPLEMENTED | S: ext-info-late, ext-info-1023, ext-info-1024, ext-info-cut |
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
| `violations.trailing_bytes`, `trailing_bytes_by_message`, `trailing_bytes_refused_requests` | closed, except: WINDOW_ADJUST, EOF and CLOSE get DISCONNECT 2 "Invalid window adjust message" / "Invalid ieof message" / "Invalid oclose message"; `signal` fails (sent with `INT`, which is accepted without the byte); bytes after a global request are ignored | S: trailing-*, forward-trailing |
| `violations.window_overflow`, `hostbound_mismatch` | close | S: window-overflow, auth-hostbound-other-host |
| `violations.unknown_channel_by_message` 91, 92 | DISCONNECT 2 "open confirmation/failure packet referred to nonexistent channel N" | S: unknown-channel-confirmation, -refusal |
| (engine, any persona) | a cut `x11-req`, terminal modes cut inside an argument, a password change without the new password, a cut `tcpip-forward`, `cancel-tcpip-forward`, socket forward or cancel (where the persona grants them) or `direct-tcpip` open: `malformed_message` | S: malformed-x11, pty-modes-cut, pty-modes-unended, auth-password-change-cut, forward-cut-port, forward-cut-empty, forward-cancel-cut, streamlocal-cut, streamlocal-cancel-cut, direct-cut |
| `violations.window_exceeded`, `connection.window_overrun` | DISCONNECT 2 "channel N: peer ignored channel window" once the bytes beyond the window pass 10 % of the largest window granted | S: window-oversize-packet, window-slightly-over, window-far-over (2 MiB + 160 KiB survive, 3 MiB do not); raw probes of 2026-12-22 |
| `violations.bad_padding` (longer than the packet), `mac_error`, `bad_kex_value`, `malformed_message`, `compression_error`, `resource_limit` | close | **Not captured**: from the source (`sshpkt_fatal` closes without a message after the key exchange) |
| `limits.max_identification_line`, `max_pre_identification_lines` | 8194, 0 | client lines before the identification are rejected (C: pre-banner-lines); the length is from the source |

## SFTP and SCP (`sftp:` and `scp:` of the persona)

Captured on 2026-12-22, arm64, account `jsmith`, from the host-default copy of the reference
("The host-default copy" below): image `rshlab/openssh:10.0p1-7-deb13u4`, ID
`sha256:f1845e8bfe9bd14aa1cb584465793623ed876e1344d0ffc233b3e7b7697da761`.

```sh
python3 -I crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1/capture_files.py \
    crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1 --port 18128
```

`capture_files.py` creates the files, sends each SFTP request over `ssh -s sftp` and each SCP
record over `ssh ... 'scp ...'`, and writes every packet and line with what came back.
`tests/captured_files.rs` replays all of it against this persona. It compares byte for byte
except for times taken during the capture (5 s of slack) and the order of directory entries,
which the reference's file system decides. The file tree the replay serves is
`tests/common/reference_fs.rs`; `lab_candidate --reference-fs` serves the same one over TCP, so
the script can be run against the engine too (`--port N --prepared`).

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
| (engine, any persona) | SFTP: a create of `file/x/` is `ENOTDIR` (create below a file, slash). SCP with `shell_expansion`: a wildcard ending in `/` names directories only (source a wildcard ending in a slash) |

`sftp.limits.max_handles` is 1019: `RLIMIT_NOFILE` 1024 less 5. `sftp.created_mode` is
`0o100664`: the account's umask is 002. `account_umasks` states it, for `jsmith` alone, for
what creates files for a session (SFTP, SCP, the shell). `umask` in an `exec` session of the
image prints `0002` too (observed on 2026-12-22, with `mkdir` 0775 and a redirection 0664).
`root` is not stated: the image gives it `0022` under `su -`, but no SSH session of root's
was observed (the server refuses its password). `mlopez` and `deploy` were not observed.

`scp.expansion_limit_error` (`not_found`) is **not captured**: the reference has no bound on
what a wildcard may expand to. It is the answer a shell leads to for a word it cannot expand.

Where the engine still differs from the reference:

- the reference's `scp` runs under the account's shell, which also expands `~user`, variables and
  `{1..3}`;
- the access time of a file the reference read is stamped by its file system; the engine leaves
  that to the caller's.

## The host-default copy

The lab container differs from an ordinary host in two limits an attacker can see: it allows
unprivileged ports from 0 and gives a process 1048576 open files. The persona follows an ordinary
host (1024 and 1024), captured from a second container of the same image:

```sh
docker run -d --name rsh-proto-ssh-hostdef --network rshlab-openssh-10-0p1_lab --ip 10.231.7.11 \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 --ulimit nofile=1024:524288 \
    -e RSHLAB_PENALTY_EXEMPT=10.231.7.12 \
    -v $PWD/lab/out/keys/northwind/ssh:/run/rshlab/hostkeys:ro rshlab/openssh:10.0p1-7-deb13u4
```

with the lab's socat gateway in front of it (`FORWARDS=18128=10.231.7.11:22`). Its answers
differ from the lab reference's in the port 80 forward (refused) and `max-open-handles`
(1019, not 1048571). The `global-requests` views in `probe-views.json`, and those of the
forwarding scenarios and `trailing-signal`, are this copy's.

## Raw probes of 2026-12-22 (transport, authentication, channels)

Made during a review with a raw client that sent the same bytes to the reference and to the
engine.

| Persona field | What the reference did |
|---|---|
| `identification.refused_client_software` | `Probe-1`, `Probe-` and any version with `SSH_Version_Mapper` in it: closed after the identification, no KEXINIT. `PROBE-x`, `probe-x`, `xProbe-1` and `Probe` are served |
| `violations.refused_messages` | message 0, before or after authentication and during the key exchange: DISCONNECT 2 "Invalid ssh2 packet type: 0"; 255: closed; 17 other numbers without a meaning: UNIMPLEMENTED |
| `violations.short_padding` | padding of 0 and 3: DISCONNECT 2 "Corrupted padlen 0 on input." (3 likewise) |
| `violations.trailing_bytes` | one byte after KEXINIT, the ECDH value, SERVICE_REQUEST, a `none` or `password` request, or INFO_RESPONSE: closed |
| `rekey.before_auth` | KEXINIT between the first key exchange and the login: UNIMPLEMENTED |
| `sftp.posix_paths`, `offset_overflow_status` | NUL in a path: subsystem ends with status 255; empty path: status 2 (REALPATH: the home); `file/`: status 2, or 4 when it is opened to be created; READ, WRITE or size reaching 2^63: status 5 |
| `scp.posix_paths`, `shell_expansion` | `scp -O` of `[ab]1.log`, `[!b]*.log`, `{a1,b1}.log`, `~/w/ten`; upload to `ten/`: "Is a directory". The words braces and quotes make (`{x}y,z}`, `{}` at the start of a word, dropped empty words, quoted wildcards, a trailing backslash): bash 5.2.37 of the reference image, run by itself on 2026-12-22, not through the server |

What the review of 2026-12-22 found the engine to do differently (`user:style`, a CLOSE while
the program runs, a re-key without a common algorithm, a channel opened during a re-key, the
socket forwards, data far beyond the window, a second GSSAPI token) is captured again and
modelled; see "Sessions of 2026-12-23 and 2026-12-24".

## Sessions of 2026-12-23 and 2026-12-24

Same Dockerfile and package versions, built on an x86_64 Linux host (kernel 6.18): image
`rshlab/openssh:10.0p1-7-deb13u4`, ID
`sha256:43ba930834f2ee1cb3c76138bdfd64fb085436dba0c82e1f351262f6ccb04689` (amd64, built
2026-12-23T18:42:21Z), `openssh-server 1:10.0p1-7+deb13u4`, `libssl3t64 3.5.9-1~deb13u1`,
`libpam-modules 1.7.0-5`, `bash 5.2.37`, Debian 13.8. Scenarios are those of
`src/probe/conversations.rs`, run with `cargo run --example lab_probe -- --target ... --out DIR
--reps N --scenario NAME`, and merged with `probe_views.py gap-views.json add DIR`. The
scenarios of these two days are in `gap-views.json`: each needs a server set up for it (files,
a directory for sockets, an authorised key), so whoever replays `probe-views.json` against a
server of its own is not asked for them.

This host has no IPv6 loopback in the containers: `::1` and `localhost` forwards behave as on
the earlier arm64 captures only where noted, and the earlier values were not overwritten.

| What | Server it was captured from | Files |
|---|---|---|
| `user-*` (12 repetitions of the three password orders), `close-while-*`, `eof-close-*`, `rekey-*`, `window-*`, `data-before-*`, `socket-forward-*`, `direct-streamlocal-*`, `stray-method-*` | the lab reference (`lab/up.sh openssh-10.0p1`, port 18120) | `gap-views.json` |
| `user-*-publickey*` | a second container of the image with the probe's public key (Ed25519, seed of 32 bytes `0x5a`) in `jsmith`'s `authorized_keys` | `gap-views.json` |
| `gssapi-*` with stock configuration | the same container | `gap-views.json` |
| `gssapi-*` with `GSSAPIAuthentication yes`, without and then with `/etc/krb5.keytab` (made with `ktutil`: `host/nwt-bastion01@NORTHWIND-TRADING.EXAMPLE` and `host/nwt-bastion01.northwind-trading.example@NORTHWIND-TRADING.EXAMPLE`, `aes256-cts-hmac-sha1-96`, mode 0600) | the same container | `gssapi-nokeytab-views.json`, `gssapi-views.json` |
| `ssh -v` with an authorised key: the "key options" DEBUG after success, once for each publickey request the key matched (two for a query and a signed request) | a third copy, `ssh` in the container | `auth.publickey.accepted_key_debug` |
| hard links over SFTP (`fs.protected_hardlinks` 1), `scp -f` with 39 bracket expressions in the POSIX locale | the lab reference with `/srv/rsh-shared` (root's, mode 0666) | `sftp-links.json`, `scp-classes.json` (`capture_more.py`) |
| `PerSourcePenalties`, `MaxStartups` | a copy with `RSHLAB_PENALTY_EXEMPT` empty on a network of its own, and a client container holding 150 addresses | `penalty-captures.jsonl` (`capture_penalties.py`) |

Comparing the engine (`lab_candidate --reference-fs`) with the reference by real clients on
2026-12-24, from a container with `OpenSSH_10.0p2`, `paramiko 5.1.0`, `asyncssh 2.25.0`,
`ssh-audit 3.9.0` and `nmap 7.95`: the OpenSSH client (exec, exit status, stderr, 1 MiB through
`cat` with and without re-keys, `user:style` and `user/role`, wrong password and unknown user,
`-W` to a closed port and a missing socket, legacy and SFTP `scp` with a character class, an
`sftp` batch with hard link, symbolic link and errors, connection sharing, `-vv`), paramiko
(authentication, exec, forwards, unknown channel and global request, SFTP, a shell) and
asyncssh (methods, exec, SFTP, a program whose channel is closed, Unix and TCP forwards, a
wrong password) printed the same lines for both, but for the byte rate, the order of two log
lines on stderr, and `eow@openssh.com` after a command whose client had no standard input (sent
by the reference in 4 of 30 runs, by the engine in 9). `ssh-audit` and the six `ssh*` scripts of
`nmap` reported the same, but for timings and the order two scripts' outputs were printed in.

| Persona field | Value | Evidence |
|---|---|---|
| `auth.user_name_suffixes` | style `:`, role `/`; `user:x`, `user/x`, `user:` log in as `user`; mixing is no user change; a signature covers the account and the style of the first request; an empty style gives up at the signature | S: user-* |
| `auth.unusable_gssapi_uncounted`, `gssapi_accounts` (GSSAPI fixtures) | requests whose mechanisms are all unsupported are not counted; only existing accounts get a RESPONSE | S: gssapi-* |
| `auth.close_on_stray_messages` | 61 and 63 after a request: closed; 60, 66, 79, 80, and 61 before any request: UNIMPLEMENTED | S: stray-method-* |
| `auth.publickey.accepted_key_debug` | the `authorized_keys` line's options | `ssh -v` |
| `connection.session.close_while_running` | a CLOSE while the program runs: the session stays; `exit-signal` HUP (pty) or PIPE (output lost), then CLOSE; no EOF | S: close-while-*, eof-close-* |
| `connection.session.exit_status_before_held_output` | with output held by the window, `exit-status` and `eow` at once, EOF and CLOSE after it | S: close-while-held-back, exit-while-held-back |
| `connection.window_overrun`, `program_input_buffer`, `adjust_window_by_use`, `direct_streamlocal` | as in the field table and below; refused with 2 "open failed" | S: window-*, data-before-start, direct-streamlocal-* |
| `connection.streamlocal_forward.check_path`, `grant_empty_path`, `loop_back` | a missing, unwritable or taken path fails; a socket left by an earlier connection makes its path taken; an empty path is granted once; a `direct-streamlocal` open of the connection's own forward comes back as a `forwarded-streamlocal` open | S: socket-forward-*, direct-streamlocal-own |
| `rekey.silent_on_no_common_algorithm`, `serve_during_kex` | closed with no KEXINIT; during a client's re-key its messages are handled and the replies held | S: rekey-* |
| `timeouts.login_grace_jitter_ms` | closed after 120.1, 122.3, 121.6 and 122.2 s | the grace runs of the penalty capture; up to 4 s of jitter is from the source |
| `sftp.protected_hardlinks` | another's file only when it is a regular file the account may read and write, no set-id bits; no directory; `EEXIST`, `ENOENT` and another file system come first | `sftp-links.json` |
| (engine) scp bracket expressions | classes of the POSIX locale, `[=c=]`, `[.x.]` and the POSIX portable character set names, `[:` without `:]`, classes as range ends | `scp-classes.json`; `-`/`z` after a class and the `[.` rules also checked by comparing 200000 generated patterns with `bash 5.2.37` of the image (19 differed, all with a class as the end of a range or a `[=`/`[:` nested in another set, where bash's own matcher is not consistent). Collating names other than `hyphen` are from POSIX, not captured. |
| `admission` | `maxstartups 10:30:100`, `persourcepenalties crash:90 authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10 max:600 min:15 max-sources4/6:65536 overflow permissive`, `persourcenetblocksize 32:128`, refusal "Not allowed at this time" | `sshd -T`; `penalty-captures.jsonl`: refused after 9 failed logins or 17–19 bare connections, 4 failed public keys, 24 banner reads, two grace time-outs at once (three in a row are not refused); a success clears nothing; authenticated connections leave the startup count; MaxStartups held 55–64 of 110 |

The same penalty script run against the engine (`lab_candidate --admission`) on 2026-12-24:

| Experiment | Reference: first refused attempt, admitted again after | Engine |
|---|---|---|
| failed passwords | 10th, 16.9 s | 8th and 7th, 18.4 s |
| connect and leave after the key exchange | 18th, 16.9 s | 18th, 16.9 s |
| `none` only | 20th | 19th |
| unknown public key | 5th, 19.4 s | 5th, 19.9 s |
| read the banner and leave | 25th, 16.9 s | 24th, 16.4 s |
| two grace time-outs at once | refused, 18.8 s | refused, 19.4 s |
| 110 connections held, mean of 8 trials | 59.4 | 58.5 |

A success after three failures and twelve authenticated connections before ten new ones gave
the same verdicts. The counts move with how long each attempt takes: a failed password took
3.6 s on the reference each time and 2.1 or 3.9 s on the engine (`user_delay` around the PAM
delay), so the engine's penalty grew faster; `captured_admission.rs` replays the model at the
reference's own times.

`live_reference_matches_fixtures` against the reference on 2026-12-24 (158 scenarios): all
matched but `exec-stdin` and `data-before-program` (the other order of EOF and `exit-status`),
the four `user-*-publickey*` scenarios that need the authorized key, which this server did not
have, and `global-requests`, `channel-numbers`, `forward-listeners`, `forward-privileged-edge`
(a container without IPv6 and with port 80 open to the account).

`crash` and `refuseconnection` penalties and the IPv6 behaviour were not provoked. `ssh-mldsa44-ed25519`
host keys and GSSAPI key exchange are not offered by the reference.

Still different (captured, not modelled):

- an exchange of GSSAPI tokens for a mechanism the persona lists ends in a failure after the
  first token; the reference's further rounds need a KDC of its realm;
- the order of EOF and `exit-status` at the end of a session remains the reference's race (below).

### A second pass on 2026-12-24 (after review)

Same image (ID above), a container of it on a Docker network without a route out, `jsmith` with
the probe's public key, `/tmp/rsh-download` (29 bytes of text) and `/tmp/rsh-large` (200000
zero bytes) made in it for the `scp` scenarios, and a second container with
`RSHLAB_PENALTY_EXEMPT` empty for the penalties. 36 scenarios were added to `gap-views.json`
with `probe_views.py ... add` (none that was there before changed):

| Scenarios (3 to 5 repetitions each, `close-after-sftp-request` 35) | What the reference did |
|---|---|
| `close-while-writing-later`, `-stderr`, `-then-exit`, `close-while-exiting`, `close-then-requests-while-sleeping`, `close-then-signal-while-sleeping`, `signal-while-sleeping` | after a client's CLOSE the program's first write ends it (`exit-signal` PIPE, CLOSE); a program that writes nothing ends by itself (`exit-status`); meanwhile channel requests are answered and a `signal` is delivered |
| `close-while-scp-download`, `-upload`, `-download-large`, `close-after-input-for-cat`, `close-after-sftp-request`, `scp-upload-eof-midway`, `scp-download-eof-unanswered` | `scp` ends with status 1 when its input ends; a sink mid-file first sends `\x01scp: Broken pipe`; a source whose output still filled the pipe is ended by PIPE; `sftp-server` ended with status 0 in 29 of 35 runs and by PIPE in 6 |
| `window-used-up-*`, `window-zero-*`, `window-one-to-spare` | output that uses the window to the last byte gets no EOF or CLOSE until the window is opened; one byte to spare gets both |
| `window-excess-*` | data past the window is passed to the program up to 10 per cent of the 2 MiB window (209715 bytes) past it; one byte more ends the connection |
| `user-role-style-*` | `user/role:style` is a user, a role and a style |
| `direct-streamlocal-*` | a NUL, a cut open or one that stops after its path ends the connection; a relative path reaches the forward of the same path under `/`; when the far end refuses, EOF comes at once and CLOSE only after the client's EOF, data or CLOSE |

Besides the scenarios:

- **Buffer bound.** What waits unread for one channel is bounded in the reference too; at the
  bound it ends the connection without a DISCONNECT. Measured:
  `connection.window_overrun.buffer_bytes: 134217728`.
- **Penalties** (`capture_penalties.py`, kinds `publickey-nouser`, `password-nouser` and
  `password-change`, paramiko 5.1.0, one restart of the server per experiment, from one host
  address). A signed request for an account that does not exist costs what `none` costs (refused
  at the 20th connection, admitted after 17.9 s), a password for one what a wrong password costs
  (8th, 18.9 s), a refused password change what `none` costs (30th, 16.9 s). `auth.accounts` is
  the reference's `/etc/passwd`.
- **Empty password** (paramiko, `PermitEmptyPasswords no`): refused after 6 to 17 ms for
  `jsmith`, `root` and a name without account, a wrong password after 2.1 to 3.8 s. Hence
  `auth.refuse_empty_password`.
- **`scp` bracket expressions** (`bash 5.2.37` of the image): a backslash quotes a character in a
  bracket expression (`[a\-z]` is `a`, `-` or `z`), and a negated set that ends in an
  equivalence class matches nothing (`[![=a=]]`, `[^:[=a=]]`), one followed by another item does
  not.

Still different after this pass, besides what is listed below: data past window, pipe and grace
for a program that reads late is dropped where the reference passes it on; a program's output
beyond the window waits in the engine, not in a pipe, so its status can come early; the
`PIPE` ending of `sftp-server` in one run of six is not reproduced.

### A third pass on 2026-12-24 (after review)

Same image (ID above), the lab reference of `lab/up.sh openssh-10.0p1` and containers of the
image on a Docker network without a route out. `gap-views.json` grew by the scenarios below,
captured with `lab_probe --reps 4` to `12` and merged with `probe_views.py gap-views.json add`
(which now counts views that differ only by the random part of a socket path as one).

| Scenarios | What the reference did |
|---|---|
| `socket-loop-*` (13) | the two channels of a socket forwarded and opened by one connection are a stream in two directions: the client's EOF on one is the EOF of the other, and each direction goes on after the other has ended; CLOSE follows once both have, or the client's data finds nobody; EOF waits for window; extended data is dropped |
| `requests-during-a-command`, `requests-while-output-is-held` | once a channel runs its program, `env`, `exec`, `shell`, `subsystem`, `pty-req`, `x11-req` and the agent request fail whatever follows their name; after the program ended `signal` and `break` fail, `window-change` succeeds |
| `requests-after-the-close` | nothing follows the server's own CLOSE, not even the answer to a request |
| `break-request-cut-short`, `eow-request-trailing` | a `break` without its length and an `eow@openssh.com` with a byte too many end the connection |
| `extended-data-*`, `data-unreadable-before-program` | on a running channel extended data goes nowhere, costs no window and is read no further than its type (`Invalid extended_data message` without one); after the client's EOF it gets `Received extended_data after EOF on channel N.`; a session with no program ignores all data, whatever it holds |
| `window-adjust-cut-short`, `open-confirmation-unasked`, `open-failure-unasked` | `Invalid window adjust message`, `Received open confirmation for non-opening channel N.` and the same for a failure |
| `data-cut-after-close`, `eof-trailing-after-close`, `window-adjust-cut-after-close`, `open-confirmation-after-close` | after the client's CLOSE, with the program still running, what the client sends is read as ever |
| `eow-*` (9, `--reps 6`, all identical) | after the client's `eow@openssh.com` no standard output and no EOF are sent; what waited for the window is dropped; a command (or `sftp-server`) that writes afterwards ends with `exit-signal` PIPE, but not one with a terminal, nor one asked for after the `eow`; standard error goes on |
| `publickey-rsa-queries` (on a server with the probe's Ed25519 key and a 2048-bit RSA key in `authorized_keys`), `publickey-unused-key-trailing` | `ssh-rsa` (SHA-1) is refused whatever the key; bytes after a request end the connection only for an accepted algorithm and a key that is read whole |

Besides the scenarios:

- **Public-key penalties** (`publickey-penalties.json`, replayed by
  `tests/admission_outcomes.rs`): connections until refused, one `publickey` query each, the
  server restarted before each experiment, `RSHLAB_PENALTY_EXEMPT` empty. A request is a login
  attempt only for a key of an accepted algorithm that is read in full: not for `ssh-rsa`, an
  algorithm that does not fit the key, bytes left over in the blob, a short Ed25519 key, an RSA
  key of 768 bits or an ECDSA point off its curve; an untrusted or expired certificate is one.
- **`sshd -T`**: `pubkeyacceptedalgorithms` (in the persona's `accepted_algorithms`) and
  `requiredrsasize 1024` (`minimum_rsa_bits`).
- **Silent programs at the end of a session.** A program that writes nothing, or wrote its last
  byte some time before it exits, has EOF first nearly always (`close_orders.sh HOST 30
  'exit 3'`, 120 runs; `close_orders.py --silent` adds them to `close-orders.json`). The
  persona keeps separate weights for the two (`session.close_orders`, `output_at_end`).
- **Client half-close** was also checked with `ssh -L` to a forwarded socket and `socat` (the
  engine returned nothing before this pass, 3 of 3; the reference all 11 bytes).

Still different after this pass, besides what the list above says:

- The reference reads every message it has before it writes, so a connection that ends on the
  second of two messages sent together has no answer to the first; a `tcpip-forward`,
  `keepalive` or UNIMPLEMENTED answer is written at once; and a channel closed and another
  opened in one write get different numbers. The engine writes each answer as it goes.
- A program that runs on after the client's EOF has EOF first nearly always on the reference;
  the engine draws from the same weights as for one that ends at once (23 of 30).

## Known reference variability

The reference sometimes sends `exit-status` before the program's last output (3 or 4 of 30 runs
of a short command in a review on 2026-12-24). The engine never does, and `close_orders.sh`
does not read the output's place, so no capture here shows it.

- The order of CHANNEL_EOF and `exit-status` at the end of a session is a race in the
  reference (pipe end of file against the reaping of the child), and `eow@openssh.com` is sent
  only when the program ends before the client's EOF arrives. `close-orders.json` holds the
  orders seen and how they add up to the persona's weights (`session.close_orders`): 30 runs
  each of a real OpenSSH 10.0p2 client with and without a pty, stdin `/dev/null` or closed after
  a second (`close_orders.sh`), and 15 runs each of the `exec` and `session-requests` scenarios.
  `close_orders.py` turns the two into the file:

  ```sh
  docker run --rm --network rshlab-openssh-10-0p1_lab -e PW='<jsmith password>' \
      -v $PWD/crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1:/w:ro \
      --entrypoint sh rshlab/openssh:10.0p1-7-deb13u4 /w/close_orders.sh 10.231.7.10 30 > orders.log
  cargo run --example lab_probe -- --target 127.0.0.1:18120 --out probes --reps 15 \
      --scenario exec --scenario session-requests
  python3 -I close_orders.py orders.log probes > close-orders.json
  ```

  The shares move with the host's load, so a replay accepts any captured order. The weights
  for a program that writes nothing came from `close_orders.sh 10.231.7.10 30 'exit 3'` on
  2026-12-24 and `close_orders.py --silent silent.log close-orders.json`.

  `close_orders.sh` run again on 2026-12-24 (x86_64 host, 30 runs of each), against the
  reference and against the engine (`lab_candidate --reference-fs`), gave the same orders, in
  other shares. The persona's weights for output at the end were not changed for this.

  | stdin | pty | reference: EOF first, `eow` sent | engine: EOF first, `eow` sent |
  |---|---|---|---|
  | `/dev/null` | no | 13, 11 | 12, 20 |
  | `/dev/null` | yes | 17, 7 | 7, 23 |
  | closed after 1 s | no | 13, 29 | 11, 30 |
  | closed after 1 s | yes | 12, 29 | 4, 30 |

  `eow` with stdin `/dev/null` depends on whether the client's EOF is in before the program
  ends: here the program was the scripted one, which ends at once after `backend_delay`
  (1 to 2 ms, the captured value).
- Latency depends on the lab host (Docker Desktop VM), its load and how long the server has
  been idle. The delays above are the best estimate on 2026-12-16; they are not a product
  constant.

## Not applied by the engine

`PerSourcePenalties` and `MaxStartups` act per listener and per source address, which the engine
does not see: the persona's `admission` holds them and `admission::Admission` applies them for
whoever accepts connections (`lab_candidate --admission` does). The reference refuses with the
line "Not allowed at this time" and closes.
