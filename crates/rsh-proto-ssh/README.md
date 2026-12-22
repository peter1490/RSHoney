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
keyboard-interactive responses, password-change new password; `hostbased`: the claimed
client host and user; `gssapi`: the mechanisms offered and the first token), `auth_success`,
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
`lsetstat`, `limits`, `expand-path`, `users-groups-by-id` (`@openssh.com`), `home-directory`,
`copy-data`, each only when the persona advertises it. With `scp` in the persona, `exec scp -t|-f [-r -p -d]
…` is served the same way (sink: `C`, `D`, `E`, `T` lines; source: unquoted wildcards in the
last component, recursion, `-p` times; `~/`, `{a,b}` and `[…]` when the persona's remote shell
expands them). Everything else (`exec` of other commands, a compound
command line containing `scp`) still goes to the backend. Uploads are captured up to the
persona's limit and handed to the `FileSink` when the handle closes, or as incomplete when the
channel or connection ends mid-transfer. All open uploads of a session together are held to
`limits.max_buffered_capture` bytes (64 MiB). Without a file system the backend gets both, as
before.

What the file system must do (the engine relies on it):

- `read` with a length of 0 says whether a file may be read: it is called when a file is
  opened for reading over SFTP and before SCP announces one.
- `canonicalize` keeps a missing last component under its resolved parent and fails when the
  parent is missing or not a directory.
- `create` decides whether a path may be opened for writing. To show the file while it is
  being written (`stat`, `fstat`), create it there, empty.
- `FileSink` is handed only what the client wrote; the gaps in `UploadedFile::data` are zeros.
  Compose it with the previous content by the flags `create` saw: with `append`, add `data` to
  the end; otherwise use `UploadedFile::over(old, max_len)`, with `old` empty after `truncate`.
  Copying `data` over the start of the old content destroys what lies in the gaps, and a client
  that reads the file back sees it. An upload with nothing in `written`, no `kept` and no
  `truncate` changed nothing, the modification time included.
- `set_attributes` follows links (`lsetstat` too: the trait has no way to ask for the link).
- `names_by_id` answers `users-groups-by-id`. Without it `ls` in OpenSSH's `sftp` prints an
  error and numbers for owners.

An OpenSSH `scp` client (which speaks SFTP) reports a failed transfer unless the persona sets
`sftp.exit_status: 0`, and OpenSSH sends the arguments of `SSH_FXP_SYMLINK` reversed
(`symlink_target_first: true`). The captured persona sets both.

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
against two independent clients (OpenSSH and russh 0.66).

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
| `identification` | `refused_client_software` (wildcards: scanners closed without a KEXINIT), `version` line, `pre_banner_lines`, `line_ending` (crlf/lf), `timing` (immediately / after client id), `kexinit_timing` (with id / after client id / after client KEXINIT), `accepted_client_versions` (wildcards), `delay` / `kexinit_delay` and their `*_after_idle` variants (`from_ms`, `to_ms`, `delay`: slower answers after the server has been idle), `client_line` (NUL, bare CR, numeric version, software required, maximum length) |
| `kexinit` | the 10 name-lists in order, `first_kex_packet_follows`, `reserved`; `rekey.rekey_kexinit` may differ for re-keys |
| `ext_info` | extensions after first NEWKEYS, before auth success, and at the first USERAUTH_REQUEST (`at_first_auth_request`, gated by `in_auth_requires_client_extension`) |
| `packet` | padding fill (random/zero), extra padding blocks, max incoming packet length |
| `gex` | group-exchange groups (hex prime, generator) |
| `auth` | `methods` and order, `max_attempts`, `count_none`, `none_free_on_first_request`, `failure_delay` (+ which methods; `shape` uniform or mean of three), `user_delay` (per-user minimum failure time, doubling, cap), `success_delay`, `banner` (text + timing), `on_max_attempts`, `on_user_change`, `on_unknown_service`, `unknown_service_fails_auth`, `refuse_password_change`, `after_success`, `keyboard_interactive` (name, instruction, prompts), `publickey` (accepted algorithms, answer/count queries; `certificates`: trusted CA fingerprints, principal and validity checks, empty principals, unknown critical options, `apply_force_command` (run the certificate's command instead of what the client asks, with `SSH_ORIGINAL_COMMAND`; off by default); `security_keys`: user presence / verification required). Certificate and `sk-*` algorithms authenticate only when listed in `accepted_algorithms`. `gssapi_mechanisms` (hexadecimal DER identifiers): with `gssapi-with-mic` in `methods`, a listed mechanism is taken up and its first token captured before the refusal. `hostbased` and `gssapi-with-mic` never succeed. |
| `connection` | initial window, max packet, window-adjust threshold, max channels, session policy (pty/x11/agent replies, `x11_refusal_debug`, `env_accept` wildcards, close sequence with and without pty, `close_orders` (weighted alternative orders, by pty, by whether the client had sent EOF and how soon after the start), `eow` step and the client software that gets it, `window_on_start`, `start_delay` before an accepted shell/exec/subsystem is acknowledged, `backend_delay` before the backend starts), `direct_tcpip` and `tcpip_forward` (refuse with code/text, accept-and-discard, accept-and-close, cancel only for granted forwards, low ports; never performed), refusals for unknown channel types and too many channels, global request replies, `session_after_no_more_sessions`, `hostkeys_announcement` (hostkeys-00 after auth, prove requests, RSA proof algorithm) |
| `timeouts` | identification, login grace, idle, each with its reaction |
| `keepalive` | interval, max unanswered, request name, channel vs global, reaction |
| `rekey` | after bytes / packets / ms, accept client re-key, `before_auth` (reaction to a client's KEXINIT before it has authenticated), `rekey_kexinit` |
| `transport` | `ping` (request/reply numbers, before auth, during KEX), `client_guess` (`rfc`, `always_ignore`, `never_ignore`), `server_guess` (payload hex sent after a KEXINIT with `first_kex_packet_follows`, optionally on re-keys) |
| `sftp` | `posix_paths` (NUL, empty and `/`-terminated paths as the C library treats them), `offset_overflow_status`, `subsystems`, `version`, `answer_lower_client_version`, `extensions` (+ `allow_unimplemented_extensions`), `status_messages` per code, `status_language`, `error_status` per failure kind, `malformed_status` / `close_on_malformed` / `malformed_exit_status`, `ignore_unknown_requests`, `bad_descriptor_status`, `fstat_needs_file_handle`, `empty_read_is_data`, `longname` (template with aligned placeholders, recent/old time formats, window, UTC offset), `handles` (u32 big-endian or decimal, first number, `reuse_last_closed`), `readdir_batch`, `readdir_dot_entries`, `realpath_must_exist`, `realpath_longname`, `realpath_attributes`, `symlink_target_first`, `created_mode`, `exit_status`, `limits_reply`, `limits` (packet, read, handles, upload capture, all upload buffers together, path, directory entries, file-system timeout) |
| `scp` | `posix_paths`, `shell_expansion` (`~/`, `{a,b}`, `[…]`), `programs`, `error_template`, `reasons` per failure kind, `protocol_error`, `protocol_error_lines` (a whole line per fault, `{line}` for the client's record), `protocol_errors_are_warnings`, `four_digit_modes`, `end_without_directory_ends`, `report_paths_as_given`, `not_regular_file`, `directory_without_recursive`, `usage`, `exit_success`, `exit_failure`, `limits` (line, capture, announced size, files, depth, read chunk, path, timeout) |
| `violations` | one `Reaction` per violation: `disconnect {code, description, language}`, `line {text}` (pre-binary), `close`, `ignore`, `unimplemented`; texts may use `{user}`, `{service}`, `{old_user}`, `{old_service}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}`, `{detail}`, `{msg_type}`, `{seqnr}`, `{channel_id}`. Also `non_transport_before_kex`, `strict_kex_not_first`, `strict_kex_covers_sequence`, `unknown_channel_by_message` (per message number), `refused_messages` (per message number, before anything else), `short_padding`, `trailing_bytes`, `read_on_mac_error` / `read_on_bad_length` (`bytes` to read and discard from the start of the bad packet, `max_ms`, before the reaction) |
| `limits` | id line length, pre-id lines, names per list, auth requests, key exchanges, env per channel, total channels, forward capture bytes, pending output bytes, write stall, `forward_decision_ms` |

Defaults are neutral mechanism values, not a product imitation. Real product profiles must
be captured from reference systems (rule R1).

## What is verified, and against what

- **The installed OpenSSH client** (`/usr/bin/ssh`, last run with 9.6p1, which has no
  `mlkem768x25519-sha256` and no `sntrup761x25519-sha512` under its bare name: russh covers
  the first; `tests/openssh_interop.rs`, skips if absent):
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
- **SFTP and SCP with the OpenSSH clients** (`tests/openssh_files.rs`, in-memory file
  system): upload, resume, download, listing, rename, links, permissions, recursive `scp` in
  both modes (`-O` and SFTP), status texts, the upload memory budget; writes into the middle of
  a file, odd paths and offsets, what the remote shell expands, compression across re-keys.
- **Certificates** (`tests/openssh_certificates.rs`): `ssh-keygen` authorities of every key
  type, user keys, principals, validity, source address, `verify-required`, unknown critical
  options, `force-command`; a host certificate and an altered one are refused (sent with
  russh: `ssh` will not present them).
- **Forwarding** (`tests/openssh_forwarding.rs`): `-W` relayed through a policy (5 MB), the
  refuse / discard / close / slow / persona decisions, `-R` with connections fed by the
  policy, refused and cancelled forwards.
- **`hostbased` and `gssapi-with-mic`** (`tests/openssh_auth_container.rs`, Linux, skips
  without the image of `tests/docker/auth-client`): OpenSSH 10.0p2 with `ssh-keysign`
  (signature verified, claim captured) and with a ticket of an MIT KDC (the AP-REQ captured).
  Both are refused.
- **Guessed key exchange**: which guess is used, and which message counts as the guess (31
  message numbers, with and without strict key exchange), was checked against OpenSSH 10.0p1
  with a scripted client; the rules are held by `src/testclient.rs`, as are the weighted close orders and reading on after a bad MAC.
- The two illustrative fixtures are **unverified**. The captured persona
  (`captured-openssh-10.0p1/`) is replayed byte for byte against its reference's captures by
  `tests/captured_openssh.rs` (transport, authentication, sessions) and
  `tests/captured_files.rs` (109 SFTP exchanges and 43 SCP transcripts; times taken during the
  capture and the order of directory entries excepted). Where the engine still differs is in
  its `PROVENANCE.md`.
- **Security keys** (`tests/security_keys.rs`): both `sk-*` types log in with russh and the
  application, flags and counter are recorded; the persona's presence and verification
  requirements hold. The signatures are made by the test as PROTOCOL.u2f describes them, and
  `ssh-keygen -Y verify` accepts that construction. **No hardware authenticator** was used.

## Known gaps

- Not implemented: `ssh-dss`, `ssh-mldsa44-ed25519` host keys, GSSAPI key exchange, and the
  completion of a GSSAPI or host-based authentication (both are captured and refused). DSA
  certificates are not parsed. UMAC is limited to messages of 16 MiB (64-bit polynomial
  only), far above any packet the engine accepts.
- SFTP: only the version 3 wire format (versions 4 to 6 attribute and request formats are not
  implemented); extensions the engine does not have may be advertised only with
  `allow_unimplemented_extensions` and are answered as unsupported. Requests are served
  one at a time. SCP: `-t`/`-f` server modes only (a remote `scp` acting as a client is
  refused with the persona's `usage`); wildcards are expanded in the last path component only;
  a file name that is not UTF-8 is refused.
- Certificates: `permit-*` extensions are reported, not enforced; `source-address` does not
  match an IPv4 peer seen as an IPv4-mapped IPv6 address.
- `direct-streamlocal@openssh.com` targets are refused without being parsed (the raw stream has
  them). Granted forwards beyond 64 on one connection are answered but not remembered.
- Data for a command that does not read is queued up to the channel window. The upload budget is
  per SFTP session, not per connection (a connection has at most `max_channels` of them).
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
