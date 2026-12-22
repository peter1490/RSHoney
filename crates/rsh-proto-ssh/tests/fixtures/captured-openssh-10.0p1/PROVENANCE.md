# Provenance: `captured-openssh-10.0p1`

`persona.yaml`, `probe-views.json`, `corpus-replay.json`, `sftp-exchanges.json`,
`scp-transcripts.json` and `close-orders.json` were all read from captures of one reference,
built from the same pinned inputs. None of them was written from memory.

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
| `connection.forwarding_window_size` | 2097152 | `forward-windows.json` ("Windows of forwarding channels") |
| `session.start_delay`, `backend_delay` | 1–2 ms; 1–2 ms | probe transcripts (`probe-ref`): `exec` request → WINDOW_ADJUST + SUCCESS 1.1–2.7 ms; SUCCESS → first output 0.7–2.4 ms (the engine answered in 0.5 ms and wrote output 0.3 ms later). With a real client whose stdin is `/dev/null`, its CHANNEL_EOF therefore reaches the reference before a short command ends, and no eow@openssh.com is sent; without these delays the engine sent eow first. |
| `connection.window_adjust_threshold` | 98305 | S: exec-window (102400 after 25 × 4096 bytes) |
| `connection.max_channels`, `too_many_channels` | 10, code 2 "open failed" | S: max-sessions |
| `session.*` requests | pty, env LANG/LC_*, agent: success; TERM, unknown env: failure; x11: DEBUG "No xauth program; cannot forward X11." then failure | S: session-requests |
| `session.close_sequence`, `close_sequence_pty`, `eow_client_software` | eof, exit-status, eow, close; with a pty exit-status, eow, eof, close; eow only to `OpenSSH*` | S: exec, exec-exit-code, exec-stdin, session-requests (pty order in 10 of 15 runs; EOF first in 5 — a race in the reference, see below) |
| `session.close_orders` | weights by pty and client EOF; the 100 ms bound is a choice: the real client sends EOF with the request, the probes 300 ms or more after it | `close-orders.json` ("Known reference variability") |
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
| `violations.window_exceeded` | ignore | raw probes: 200000 bytes beyond the window are taken without a word; 269715 are not (see "not modelled" below) |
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

Seen on the reference and not modelled (each checked again on 2026-12-22 unless marked):

- `user:style` logs in as `user` (engine: an unknown user).
- A client's CLOSE while the program runs: the reference closes the program's input, waits for it
  to end, and sends `exit-status` before its CLOSE (engine: CLOSE at once, no status; the
  program then gets its end of input and what was queued, and `limits.close_grace_ms` to wait
  for anything else, before it is dropped).
- A re-key whose KEXINIT shares no algorithm: closed with no server KEXINIT (engine: its KEXINIT,
  then closed).
- A channel opened between a client's re-key KEXINIT and NEWKEYS is held until the exchange ends
  (engine: UNIMPLEMENTED).
- A socket forward (`streamlocal-forward`) on a path an earlier connection used fails: the
  reference leaves the socket file behind (engine: success; within one connection the engine
  refuses it too). Not captured, and granted by the engine: a path in a directory that is
  missing or not writable. Refused by the engine without a capture: an empty path.
- Not checked again: a malformed or second GSSAPI token closes; 269715 bytes beyond the window
  are DISCONNECT 2 "channel 0: peer ignored channel window", 200000 are taken without a word
  (engine: ignored).

## Known reference variability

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

  The shares move with the host's load, so a replay accepts any captured order.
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
