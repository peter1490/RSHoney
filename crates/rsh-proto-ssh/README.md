# rsh-proto-ssh

SSH-2 server engine for RSHoney decoys. Everything a client can see on the wire comes from
an `SshPersona` (serde): the identification line, the exact KEXINIT, the auth methods and
texts, the limits, timeouts, and how each protocol violation is answered. The engine
records everything a client does as typed events. After authentication it hands sessions
to a `SessionBackend` you supply. It never executes anything, never opens a socket, never
performs a forward.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: ConnInfo,
    persona: Arc<SshPersona>,
    handler: Arc<dyn SshHandler>,
    env: Arc<dyn Env>,
) -> Result<SshSummary, SshError>;   // Err only for configuration errors, before any byte

pub fn check_configuration(persona: &SshPersona, keys: &HostKeySet) -> Result<(), SshError>;

pub trait SshHandler: Send + Sync {
    fn host_keys(&self) -> &HostKeySet;
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;
    fn backend(&self) -> &dyn SessionBackend;
    fn event(&self, conn: &ConnInfo, event: SshEvent);
}
// Ready-made: SshServices::new(host_keys, Arc<dyn AuthPolicy>, Arc<dyn SessionBackend>)
//                 .with_events(|conn, ev| ...)

pub trait SessionBackend: Send + Sync {
    fn start(&self, request: SessionRequest, io: SessionIo)
        -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal>;
}
// SessionRequest { conn, principal, username, channel, kind: Shell | Exec{command} |
//                  Subsystem{name}, pty: Option<PtyRequest>, env }
// SessionIo { stdin: ChannelReader (AsyncRead), stdout/stderr: ChannelWriter (AsyncWrite),
//             signals: mpsc::Receiver<SessionSignal> (WindowChange | Signal | Break) }
// ExitStatus::Code{code} | Signal{name, core_dumped, message} | None.  RefuseAll refuses.

// Host keys: material comes from the caller.
HostKey::from_openssh(pem) | ed25519_from_seed | ecdsa_p256/384/521_from_scalar
       | rsa_from_components | generate(kind, env);   HostKeySet::new().with(key)

// Optional SshHandler methods (default bodies; SshServices: with_file_system,
// with_file_sink, with_file_events, with_forward_policy):
fn file_system(&self) -> Option<Arc<dyn SshFileSystem>>;   // SFTP / SCP served by the engine
fn file_sink(&self) -> Option<Arc<dyn FileSink>>;          // every upload
fn file_event(&self, conn: &ConnInfo, event: FileEvent);    // file telemetry
fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>>; // direct-tcpip / tcpip-forward

pub trait SshFileSystem {          // files::*, paths absolute and normalised by the engine
    fn home(ctx) -> String;  fn stat(ctx, path, follow);  fn read_dir(ctx, path);
    fn read(ctx, path, offset, len) -> Bytes;               // required
    fn canonicalize | read_link | create(ctx, path, OpenFlags, attrs) | make_dir | remove_dir
       | remove_file | rename(from, to, overwrite) | symlink | hard_link | set_attributes
       | statvfs;                                            // defaults: refuse / POSIX checks
}
pub trait FileSink { fn store(&self, ctx: &FileContext, file: &UploadedFile); }  // non-blocking
// FileEvent: sftp_started, scp_started, operation, download, upload, protocol_error,
//            client_message.

pub trait ForwardPolicy {          // forward::*, every method defaults to "the persona decides"
    fn direct_tcpip(&self, &DirectTcpipRequest) -> BoxFuture<ForwardDecision>;
        // Persona | Refuse{code, description} | AcceptAndDiscard | AcceptAndClose | Stream(BoxedIo)
    fn tcpip_forward(&self, &RemoteForwardRequest) -> BoxFuture<RemoteForwardDecision>;
        // Persona | Refuse | Accept{bound_port, connections: mpsc::Receiver<ForwardedConnection>}
    fn cancel_tcpip_forward(&self, conn, address, port);
}
// userkey: parse_certificate(blob) -> Option<Certificate>, verify_signature_ex(...) ->
// Verification {check, certificate, security_key}; CERTIFICATE_ALGORITHMS,
// SECURITY_KEY_ALGORITHMS.
```

`SshEvent` (serde, tag `event`): `client_identification` (raw bytes, pre-lines, CRLF),
`client_kex_init` (raw payload, parsed lists, HASSH string and MD5), `negotiated`
(algorithms, strict-KEX, ext-info), `kex_complete`, `client_ext_info`, `service_request`,
`auth` (an `rsh_base::CapturedCredential` plus policy verdict, wire outcome, signature check,
keyboard-interactive responses, password-change new password), `auth_success`,
`channel_open`, `direct_tcpip`, `forward_data`, `remote_forward`, `global_request`,
`channel_request`, `pty_request`, `env`, `shell`, `exec`, `subsystem`, `window_change`,
`signal`, `channel_data` (both directions), `session_ended`, `anomaly` (one kind per
violation/limit/timeout), `client_debug`, `disconnected`. The caller records the raw stream
by wrapping `io`. `auth` carries the parsed certificate (`certificate`) and the security
key's application, flags and counter (`security_key`). Server-opened `forwarded-tcpip`
channels are reported as `remote_forward` with request `forwarded-tcpip`; relayed bytes from
the client as `forward_data`. File transfers report through `file_event` (`FileEvent`).

## File transfer (SFTP, SCP)

With `sftp` in the persona and a handler that returns a file system, `subsystem sftp` is
served by the engine (version 3 wire format): open/read/write/close, stat/lstat/fstat,
setstat/fsetstat, opendir/readdir, remove, mkdir, rmdir, realpath, rename, readlink,
symlink, and the extensions `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`,
`lsetstat`, `limits`, `expand-path` (`@openssh.com`), `home-directory`, `copy-data`, each
only when the persona advertises it. With `scp` in the persona, `exec scp -t|-f [-r -p -d]
…` is served the same way (sink: `C`, `D`, `E`, `T` lines; source: globbing of the last
component, recursion, `-p` times). Everything else (`exec` of other commands, a compound
command line containing `scp`) still goes to the backend. Uploads are captured up to the
persona's limit and handed to the `FileSink` when the handle closes, or as incomplete when the
channel or connection ends mid-transfer. Without a file system the backend gets both, as
before.

## Forwarding

The engine never connects or listens. A `ForwardPolicy` may decide `direct-tcpip` (refuse,
discard, close, or relay to a stream it supplies) and `tcpip-forward` (grant with a supply of
connections: each becomes a `forwarded-tcpip` channel the engine opens to the client and
relays). Without a policy, or when the policy answers `Persona` or does not answer within
`limits.forward_decision_ms`, the persona's `direct_tcpip` / `tcpip_forward` apply.

## Transport: own implementation (decision)

The transport is written here on RustCrypto primitives, not on `russh`. A library server
cannot advertise arbitrary name-lists byte for byte, control `first_kex_packet_follows`,
the reserved field, pre-banner lines, line endings, the moment KEXINIT is sent, or answer
each violation the way a given product does. Cryptographic primitives are not
re-implemented. Packet framing, key exchange and key derivation are, and they are tested
against two independent clients (OpenSSH 10.5 and russh 0.66).

Implemented (any of them may appear in a persona; validation rejects names the engine
cannot run unless `allow_unimplemented_algorithms` is set, and those are never chosen):

| Kind | Names |
|---|---|
| KEX | `mlkem768x25519-sha256`, `sntrup761x25519-sha512(@openssh.com)`, `curve25519-sha256(@libssh.org)`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group-exchange-sha256/sha1`, `diffie-hellman-group1-sha1`, `group14-sha1/sha256`, `group15/16/17/18-sha512`; markers `ext-info-s`, `kex-strict-s-v00@openssh.com` |
| Host key | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa` |
| Cipher | `chacha20-poly1305@openssh.com`, `aes128/256-gcm@openssh.com`, `aes128/192/256-ctr`, `aes128/192/256-cbc`, `rijndael-cbc@lysator.liu.se`, `3des-cbc` |
| MAC | `hmac-sha2-256/512`, `hmac-sha1`, `hmac-sha1-96`, `hmac-md5`, `hmac-md5-96`, `umac-64@openssh.com`, `umac-128@openssh.com`, each also `-etm@openssh.com` |
| Compression | `none`, `zlib@openssh.com` (delayed), `zlib` |
| User keys verified | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256/512`, `ssh-rsa` (others are captured, not verified) |

Streamlined NTRU Prime 761 (`src/sntrup761.rs`) is ported here from the public-domain
reference implementation (encapsulation only, which is all a server needs) and checked
against the IETF draft's known-answer vector 0 (`tests/fixtures/sntrup761-kat0/`): the
available crate pulls a SHA-512 with assembly. UMAC (`src/umac.rs`, RFC 4418, as OpenSSH
uses it: the sequence number is the nonce) is written here too, for want of a pure-Rust crate,
and checked against the RFC's test vectors for 32-, 64- and 96-bit tags.

Also: strict KEX (sequence reset, no stray messages), RFC 8308 ext-info (after first
NEWKEYS and/or before USERAUTH_SUCCESS), `publickey-hostbound-v00@openssh.com`, wrong-guess
`first_kex_packet_follows` handling, server- and client-initiated re-keying.

## Persona reference

YAML/JSON, `deny_unknown_fields`. Examples: `tests/fixtures/illustrative-*.yaml` (invented) and
`tests/fixtures/captured-openssh-10.0p1/persona.yaml` (captured from a reference, with
`PROVENANCE.md`).

| Section | Controls |
|---|---|
| `identification` | `version` line, `pre_banner_lines`, `line_ending` (crlf/lf), `timing` (immediately / after client id), `kexinit_timing` (with id / after client id / after client KEXINIT), `accepted_client_versions` (wildcards), `delay` / `kexinit_delay` and their `*_after_idle` variants (`from_ms`, `to_ms`, `delay`: slower answers after the server has been idle), `client_line` (NUL, bare CR, numeric version, software required, maximum length) |
| `kexinit` | the 10 name-lists in order, `first_kex_packet_follows`, `reserved`; `rekey.rekey_kexinit` may differ for re-keys |
| `ext_info` | extensions after first NEWKEYS, before auth success, and at the first USERAUTH_REQUEST (`at_first_auth_request`, gated by `in_auth_requires_client_extension`) |
| `packet` | padding fill (random/zero), extra padding blocks, max incoming packet length |
| `gex` | group-exchange groups (hex prime, generator) |
| `auth` | `methods` and order, `max_attempts`, `count_none`, `none_free_on_first_request`, `failure_delay` (+ which methods; `shape` uniform or mean of three), `user_delay` (per-user minimum failure time, doubling, cap), `success_delay`, `banner` (text + timing), `on_max_attempts`, `on_user_change`, `on_unknown_service`, `unknown_service_fails_auth`, `refuse_password_change`, `after_success`, `keyboard_interactive` (name, instruction, prompts), `publickey` (accepted algorithms, answer/count queries; `certificates`: trusted CA fingerprints, principal and validity checks, empty principals, unknown critical options; `security_keys`: user presence / verification required). Certificate and `sk-*` algorithms authenticate only when listed in `accepted_algorithms`. |
| `connection` | initial window, max packet, window-adjust threshold, max channels, session policy (pty/x11/agent replies, `x11_refusal_debug`, `env_accept` wildcards, close sequence with and without pty, `close_orders` (weighted alternative orders, by pty, by whether the client had sent EOF and how soon after the start), `eow` step and the client software that gets it, `window_on_start`, `start_delay` before an accepted shell/exec/subsystem is acknowledged, `backend_delay` before the backend starts), `direct_tcpip` and `tcpip_forward` (refuse with code/text, accept-and-discard, accept-and-close, cancel only for granted forwards, low ports; never performed), refusals for unknown channel types and too many channels, global request replies, `session_after_no_more_sessions`, `hostkeys_announcement` (hostkeys-00 after auth, prove requests, RSA proof algorithm) |
| `timeouts` | identification, login grace, idle, each with its reaction |
| `keepalive` | interval, max unanswered, request name, channel vs global, reaction |
| `rekey` | after bytes / packets / ms, accept client re-key, `rekey_kexinit` |
| `transport` | `ping` (request/reply numbers, before auth, during KEX), `client_guess` (`rfc`, `always_ignore`, `never_ignore`), `server_guess` (payload hex sent after a KEXINIT with `first_kex_packet_follows`, optionally on re-keys) |
| `sftp` | `subsystems`, `version`, `answer_lower_client_version`, `extensions` (+ `allow_unimplemented_extensions`), `status_messages` per code, `status_language`, `error_status` per failure kind, `malformed_status` / `close_on_malformed`, `longname` (template with aligned placeholders, recent/old time formats, window, UTC offset), `handles` (u32 big-endian or decimal, first number), `readdir_batch`, `readdir_dot_entries`, `realpath_must_exist`, `realpath_longname`, `realpath_attributes`, `symlink_target_first`, `created_mode`, `exit_status`, `limits_reply`, `limits` (packet, read, handles, upload capture, path, directory entries, file-system timeout) |
| `scp` | `programs`, `error_template`, `reasons` per failure kind, `protocol_error`, `not_regular_file`, `directory_without_recursive`, `usage`, `exit_success`, `exit_failure`, `limits` (line, capture, announced size, files, depth, read chunk, path, timeout) |
| `violations` | one `Reaction` per violation: `disconnect {code, description, language}`, `line {text}` (pre-binary), `close`, `ignore`, `unimplemented`; texts may use `{user}`, `{service}`, `{old_user}`, `{old_service}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}`, `{detail}`, `{msg_type}`, `{seqnr}`, `{channel_id}`. Also `non_transport_before_kex`, `strict_kex_not_first`, `strict_kex_covers_sequence`, `unknown_channel_by_message` (per message number), `read_on_mac_error` / `read_on_bad_length` (`bytes` to read and discard from the start of the bad packet, `max_ms`, before the reaction) |
| `limits` | id line length, pre-id lines, names per list, auth requests, key exchanges, env per channel, total channels, forward capture bytes, pending output bytes, write stall, `forward_decision_ms` |

Defaults are neutral mechanism values, not a product imitation. Real product profiles must
be captured from reference systems (rule R1).

## What is verified, and against what

- **OpenSSH 10.5p1 (`/usr/bin/ssh`)** (`tests/openssh_interop.rs`, skips if absent):
  password accepted for the honey account and rejected otherwise (credential captured);
  exec with stdout, stderr and exit code; 200 KB stdin through `cat`; interactive `-tt`
  shell with pty, env accepted/refused per persona; public key offered and captured (and
  fingerprint matches `ssh-keygen -l`), then accepted with a verified signature; `-W`
  direct-tcpip captured and refused; keyboard-interactive and the banner on the legacy
  persona; disconnect code and text at the auth limit; an algorithm matrix of 35 forced
  choices (every KEX, cipher, MAC and host-key signature above that the client build
  supports, plus `Compression=yes`; sntrup761 against the captured persona).
- **russh 0.66** (`tests/russh_interop.rs`): password + exec across 6 KEX/host-key/cipher/
  MAC combinations, host-key fingerprint, 300 KB stdin round trip, stderr and exit codes.
- **Exact bytes** (`tests/kexinit_exact.rs`): the identification line, pre-banner lines and
  the KEXINIT tail equal the persona exactly for two different personas (one waits for the
  client's KEXINIT and uses zero padding); bad identification gets the persona's line.
- **Hostile input** (`src/testclient.rs`, proptest): arbitrary bytes before KEX (client
  closes or stays silent), arbitrary encrypted packets after a real KEX, and structured
  hostile connection-layer traffic after authentication all end the connection (paused
  time, 1 h virtual bound); endless garbage before and after KEX is cut off after less than
  512 KiB / 1 MiB; parsers (`KexInit::parse`, packet decoder plain and encrypted, `Reader`)
  never panic.
- The two illustrative fixtures are **unverified**. The captured persona
  (`captured-openssh-10.0p1/`) is replayed byte for byte against its reference's captures by
  `tests/captured_openssh.rs`.
- **Implemented, not verified against a reference system**: SFTP and SCP served by the
  engine, certificate and security-key authentication, the forwarding handover, the close
  orders' draw, reading on after a MAC error, guessed key-exchange packets. No persona
  captures SFTP or SCP replies yet (the captured persona has neither section, so its decoys
  hand both to the backend).

## Known gaps

- Not implemented: `ssh-dss`, `ssh-mldsa44-ed25519` host keys, GSSAPI. `hostbased` is
  captured as a method name and refused. DSA certificates are not parsed. Certificate
  `force-command` is captured, not applied (the backend runs what the client asked). UMAC is
  limited to messages of 16 MiB (64-bit polynomial only), far above any packet the engine
  accepts.
- SFTP: only the version 3 wire format (versions 4 to 6 attribute and request formats are not
  implemented); `users-groups-by-id@openssh.com` and other extensions may be advertised only
  with `allow_unimplemented_extensions` and are answered as unsupported. Requests are served
  one at a time. SCP: `-t`/`-f` server modes only (a remote `scp` acting as a client is
  refused with the persona's `usage`); globbing covers the last path component.
- Per-source and per-listener admission control (OpenSSH's `PerSourcePenalties`,
  `MaxStartups`) is outside the engine: it never sees other connections. The listener in
  front of it must model them.
- Latency is persona data (`delay`, `*_after_idle`, `start_delay`, `backend_delay`) measured
  on one host; the reference's own latency drifts by a few milliseconds with host load.
- `direct-tcpip` is never performed by the engine: without a `ForwardPolicy` handing it a
  stream, the persona refuses or fakes every target (the reference connects, so a reachable
  target would succeed there).
- Timers use the tokio clock. Randomness (cookies, padding, ephemeral keys, delays) comes from
  `Env`. Keep-alive counters reset only on replies to the engine's own requests.
- RSA signing uses the `rsa` crate (RUSTSEC-2023-0071 timing advisory, relevant only to the
  honeypot's own host key).
- `x11-req` / `auth-agent-req` are captured and answered per persona; no channel is ever opened
  back to the client.
