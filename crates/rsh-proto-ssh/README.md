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
    // Default None. Some(future): waited for before a shell, exec or subsystem request is
    // answered (the engine sends what it has queued and handles nothing else meanwhile, so
    // the future bounds its own time); false refuses the request. For a backend that has a
    // machine to get first.
    fn admit(&self, request: &SessionRequest) -> Option<BoxFuture<'static, bool>>;
}
// SessionRequest { conn, principal, username, channel, kind: Shell | Exec{command} |
//                  Subsystem{name}, pty: Option<PtyRequest>, env }
// SessionIo { stdin: ChannelReader (AsyncRead), stdout/stderr: ChannelWriter (AsyncWrite),
//             signals: mpsc::Receiver<SessionSignal> (WindowChange | Signal | Break) }
// ExitStatus::Code{code} | Signal{name, core_dumped, message} | None.  RefuseAll refuses.
// ChannelWriter::eof().await: the program has no more output but goes on; CHANNEL_EOF
// follows what was written. Without it EOF goes with the exit status (the persona's close
// sequence).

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
    fn write(ctx, path, offset, data);                       // default: nothing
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
// admission::*, for whoever accepts connections (the engine never sees other connections):
Admission::new(AdmissionPolicy) -> Result<Admission, AdmissionError>;   // persona.admission
  .connect(now: Duration, peer: IpAddr, draw: u32) -> Result<Ticket, Refused>;
  .authenticated(&mut Ticket);                      // on SshEvent::AuthSuccess
  .ended(now, Ticket, SshSummary.admission);        // every ticket, once
  .refusal() -> &[u8];                              // written to a refused client, then closed
  .starting() -> u32;                               // connections not yet authenticated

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
the client as `forward_data`; socket forwards a persona grants as `remote_forward` with the
path as `address` and port 0. File transfers report through `file_event` (`FileEvent`). A
password change also carries the new password with its bytes as sent (`new_secret`).

What a message carried is recorded even when the message is what ends the connection (bytes
after its last field, a NUL, a cut request, an EXT_INFO that is not read), once per message.
Names a client gives (channel and request types, hosts, originators, forward addresses,
socket paths) are cut at `limits.max_recorded_name` bytes (4096) in the events; policies
are given them whole. `channel_data.refused` marks data no program was given: past a window
or a packet limit, for a channel that is not open, or on a session with nothing to read it
(before its program, after its end of input, extended data). A backend that records what it
reads never sees those bytes.

What is refused is recorded too:

- the target of a `direct-tcpip` open past a channel limit (`direct_tcpip`): the first
  `limits.max_refused_targets` of the connection; the rest are counted in one
  `resource_limit` anomaly when it ends;
- the socket path of a `direct-streamlocal@openssh.com` open (`channel_open.socket_path`)
  or of a socket forward: the first `limits.max_recorded_sockets` (256) of the connection;
  the rest are counted in one anomaly;
- data past a window or the packet limit, and data for a channel that is not open
  (`channel_data` or `forward_data`): `limits.max_refused_capture` bytes over the connection;
- the credential of a request the connection ends on without weighing it (`auth`): another
  user or service name, an unknown service, one request too many.

When the client closes a channel, or the connection ends for any reason, the program's
input ends, it takes what was already received and is then dropped. So an upload sent in the
same segment as the CLOSE or the disconnect is recorded, whole if the protocol saw it
finished, as incomplete otherwise. This also holds when a write to the client fails first:
what had arrived is still handled. What a program writes meanwhile goes nowhere (up to
4 MiB, then its writes fail), SFTP reads and listings are skipped, an SCP download stops,
and a relay gives the far end what was sent without waiting for it. A program is polled at
most 100000 times and waits for something else (a delay of its own, a slow file system) at
most `limits.close_grace_ms` (100), during which the connection's other messages wait; then
it is dropped. All of this is reported before anything of a later channel, also one that
takes the same number at once, and before `disconnected`.

With `session.close_while_running` (the captured persona), a client's CLOSE while the program
runs does not end the session at once: the program's input ends and nobody takes its output,
while its channel keeps its number and still takes requests (a `signal` reaches the program).
The session ends when the program returns (`exit-status`), or at its first write, as `SIGPIPE`
ends a process: `exit-signal` with the persona's signal and CLOSE go out then and the number
is free again. It ends at once when more than a pipe (`program_input_buffer`) of its output
was still waiting, since it would be blocked writing it. The engine's SFTP service is the
exception: like `sftp-server` it ends on the end of its input and reports its status (the
reference's ended by `SIGPIPE` instead in 6 of 35 runs, which the engine does not do). A
session with a terminal is ended at once with the persona's hang-up signal. Such a program
lives no longer than the connection. A session whose program had returned while its output
still waited for the window is reported `session_ended`.

## File transfer (SFTP, SCP)

With `sftp` in the persona and a handler that returns a file system, `subsystem sftp` is
served by the engine (version 3 wire format): open/read/write/close, stat/lstat/fstat,
setstat/fsetstat, opendir/readdir, remove, mkdir, rmdir, realpath, rename, readlink,
symlink, and the extensions `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`,
`lsetstat`, `limits`, `expand-path`, `users-groups-by-id` (`@openssh.com`), `home-directory`,
`copy-data`, each only when the persona advertises it. With `sftp.protected_hardlinks`,
`hardlink` follows `fs.protected_hardlinks`: another account's file only when it is a regular
file the account may read and write, without set-id bits. With `scp` in the persona, `exec scp -t|-f [-r -p -d]
…` is served the same way (sink: `C`, `D`, `E`, `T` lines; source: unquoted wildcards in any
component of a path, recursion, `-p` times; `~/`, `{a,b}` and `[…]` (POSIX classes,
equivalence classes and collating symbols in the POSIX locale) when the persona's remote
shell expands them, as bash 5.2 does: `{x}y,z}` is `x}y` and `z`, a `{}` that starts a word
stays, an empty word is dropped unless quotes are part of it, a quoted wildcard, brace or
comma is an ordinary character). Everything else (`exec` of other commands, a compound
command line containing `scp`) still goes to the backend. Uploads are captured up to the
persona's limit and handed to the `FileSink` when the handle closes, or as incomplete when the
channel or connection ends mid-transfer (after what was already received, see above). All open uploads of a session together are held to
`sftp.limits.max_buffered_capture` bytes, and all uploads of a connection to
`limits.max_buffered_uploads` (64 MiB each). Without a file system the backend gets both, as
before.

Three bounds the reference does not have, all only reached by abuse:

- what a connection makes the server produce without sending it is limited to
  `limits.max_generated_bytes` (64 MiB): the zeros up to a write past the end of an upload,
  what `copy-data` reads and copies, and the content kept for open handles when a file is
  removed or overwritten. It is spent once and never given back. Past it every request is
  answered as before; the upload keeps its size, is marked `truncated` and does not hold
  those bytes, and a handle on a removed file then reads empty. Filling, copying and hashing
  yield to the runtime every MiB, so does each directory load, and a session start without
  `start_delay`. An upload still being hashed when the caller drops the connection is hashed
  there and then (at most `max_buffered_uploads`);
- expanding one `scp` command is bounded. Braces make at most `scp.limits.max_brace_words`
  (256) paths and read and write at most `max_brace_work` (256 KiB); a word past either
  stands as written. Wildcards share `max_expansion_steps` (65536): a listing, a name and a
  lookup are a step each, and every 32 characters read, matched or written are one more, so
  a long pattern or path costs what it takes; braces draw on the same. A word past it is
  answered with the persona's `scp.expansion_limit_error` reason (default `not_found`; not
  captured, the reference has no such limit) and recorded as `scp:expansion-limit`. Braces,
  brackets and patterns are read without recursion or repeated scans. Expansion yields to
  the runtime every 256 steps;
- the entries of directories not yet sent by READDIR are held to
  `limits.max_buffered_listings` bytes (16 MiB) over every handle of the connection. A
  listing past it fails that READDIR with the failure status (`readdir:listing-limit`); the
  handle stays usable.

What the file system must do (the engine relies on it):

- `read` with a length of 0 says whether a file may be read: it is called when a file is
  opened for reading over SFTP and before SCP announces one.
- `canonicalize` keeps a missing last component under its resolved parent and fails when the
  parent is missing or not a directory.
- `create` decides whether a path may be opened for writing. To show the file while it is
  being written (`stat`, `fstat`), create it there, empty.
- `write` is called for every write to a file opened with `create`, as it arrives, and its
  error answers that write (SFTP status; SCP's line after the file). It is for a file system
  that keeps content itself, such as one that is another machine: it sees every byte, past the
  capture limit too, at the client's offsets (with `append`, the offset is to be ignored).
  `FileSink` is still handed the upload when it closes.
- `FileSink` is handed only what the client wrote; the gaps in `UploadedFile::data` are zeros.
  Compose it with the previous content by the flags `create` saw: with `append`, add `data` to
  the end; otherwise use `UploadedFile::over(old, max_len)`, with `old` empty after `truncate`.
  Copying `data` over the start of the old content destroys what lies in the gaps, and a client
  that reads the file back sees it. An upload with nothing in `written`, no `kept` and no
  `truncate` changed nothing, the modification time included.
- `set_attributes` follows links (`lsetstat` too: the trait has no way to ask for the link).
- New files and directories take the mode `sftp.created_mode` or the one the client asks for,
  less whatever the account's umask removes: the umask is the file system's to apply. The
  persona states the reference's by account in `account_umasks` (002 for `jsmith`, the one
  account of the captured OpenSSH persona), and the caller applies each to the sessions that
  run as that account, over SFTP, SCP and the shell.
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

A forwarding channel opens with a window of `connection.forwarding_window_size` (captured:
2 MiB, in both directions of opening), a session channel with `initial_window_size`
(captured: 0, and `session.window_on_start` once it runs). Without the field a forward gets
`initial_window_size`; a persona whose forwards would get 0 does not validate.

`connection.streamlocal_forward` makes the persona grant socket forwards and their cancel
(longest path, channel numbers held, whether a cancelled path can be granted again). With
`check_path`, a path must be free: missing, unwritable or taken paths fail, asked through
`SshFileSystem::bind_socket` (or, where the file system has none, judged from the parent
directory). A socket stays behind when its connection ends if the file system keeps it.
`grant_empty_path` grants an empty path once. With `loop_back`, a
`direct-streamlocal@openssh.com` open of a path this connection forwards (a relative one
starts at `/`) is answered as the reference answers it: the server opens
`forwarded-streamlocal@openssh.com` back to the client and relays the two, without asking the
policy. Every other such open gets `connection.direct_streamlocal`; one that cannot be read, or
names a NUL, gets the violation reaction first. A cut `tcpip-forward`, `cancel-tcpip-forward`,
socket forward or `direct-tcpip` open gets `violations.malformed_message`.

A relayed channel (a policy's stream, or the two ends of a looped socket) is a stream in two
directions, each ending by itself: the client's EOF becomes the far end's end of input, the far
end's end of output becomes EOF on the channel (held while the window is used up, as output is),
and what the other side still sends goes on. With `relay_close_waits_for_client` (the captured
persona) CLOSE follows the EOF once the client has sent its own, or sends data that nobody
takes (the far end's side of a write fails), or closes the channel; without it EOF and CLOSE go
together when the far end has nothing more to send. With `ignore_client_extended_data` (the
captured persona) extended data a client sends is dropped, costs no window and reaches nobody.

## Admission

`MaxStartups`, `PerSourceMaxStartups` and `PerSourcePenalties` act across connections, so they
are a component of their own with no I/O (`admission`), configured by `persona.admission`. The
listener keeps one `Admission`, asks it before it serves a connection and tells it how each one
ended:

```rust
let mut admission = Admission::new(policy)?;
match admission.connect(uptime(), peer_ip, env_draw) {
    Err(_) => socket.write_all(admission.refusal()).await?, // and close
    Ok(mut ticket) => {
        // on SshEvent::AuthSuccess:  admission.authenticated(&mut ticket);
        let served = serve_connection(..).await;
        // Every ticket ends, however the connection did: one that does not is never freed.
        let outcome = served.as_ref().map_or(Outcome::NoAuth, |s| s.admission);
        admission.ended(uptime(), ticket, outcome);
        served?;
    }
}
```

`examples/lab_candidate.rs --admission` is a complete caller. Time is what has passed since a
moment the caller chose; `draw` is a random number. Tables are bounded
(`max_sources_v4`/`v6`), IPv4-mapped IPv6 peers count as IPv4. The engine sets
`SshSummary.admission` to `Authenticated`, `AuthFailed` (a credential was weighed and none
accepted), `GraceExceeded` or `NoAuth`; `Crashed` and `RefusedByConfig` are for callers. As
the captured reference has it, a `publickey` or `hostbased` request for a name that is not in
`auth.accounts` (empty: every name is) and a password change the persona refuses are no
attempt (`tests/admission_outcomes.rs`).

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
| `ext_info` | extensions after first NEWKEYS, before auth success, and at the first USERAUTH_REQUEST (`at_first_auth_request`, gated by `in_auth_requires_client_extension`); how the client's own is read (`client_only_before_service`, `client_max_extensions`) |
| `packet` | padding fill (random/zero), extra padding blocks, max incoming packet length |
| `gex` | group-exchange groups (hex prime, generator) |
| `auth` | `accounts` (who exists, for admission), `refuse_empty_password`, `methods` and order, `max_attempts`, `count_none`, `none_free_on_first_request`, `failure_delay` (+ which methods; `shape` uniform or mean of three), `user_delay` (per-user minimum failure time, doubling, cap), `success_delay`, `banner` (text + timing), `on_max_attempts`, `on_user_change`, `on_unknown_service`, `unknown_service_fails_auth`, `refuse_password_change`, `after_success`, `keyboard_interactive` (name, instruction, prompts), `publickey` (accepted algorithms, `minimum_rsa_bits`, answer/count queries; a request is a login attempt, and read to its end, only for an accepted algorithm and a key that is read whole; `certificates`: trusted CA fingerprints, principal and validity checks, empty principals, unknown critical options, `apply_force_command` (run the certificate's command instead of what the client asks, with `SSH_ORIGINAL_COMMAND`; off by default); `security_keys`: user presence / verification required). Certificate and `sk-*` algorithms authenticate only when listed in `accepted_algorithms`. `gssapi_mechanisms` (hexadecimal DER identifiers): with `gssapi-with-mic` in `methods`, a listed mechanism is taken up and its first token captured before the refusal. `hostbased` and `gssapi-with-mic` never succeed. `unusable_gssapi_uncounted`, `gssapi_accounts` (who gets a mechanism taken up; empty: everyone). `user_name_suffixes` (`user:style`, `user/role`), `close_on_stray_messages`, `publickey.accepted_key_debug` (DEBUG sent after success, `{user}`). |
| `connection` | initial window (`forwarding_window_size` for forwards), max packet, window-adjust threshold, max channels (`max_channels_scope`: all channels or sessions only), `channel_numbering` (sequential, the default, or lowest free), numbers held by listeners (`session.agent_listener_channels`, `tcpip_forward.listener_channels` by address, `streamlocal_forward.listener_channels`), session policy (pty/x11/agent replies, `x11_refusal_debug`, `env_accept` wildcards, close sequence with and without pty, `close_orders` (weighted alternative orders, by pty, by whether the client had sent EOF and how soon after the start, by `output_at_end`: whether the program's last output came within `output_at_end_ms` of its end), `eow` step and the client software that gets it, `refuse_after_start` (requests refused unread once the program runs), `read_and_refused` (requests read to their end, then refused), `eow_stops_output` (the client's `eow@openssh.com` drops standard output for good, no EOF follows, and a program without a terminal that writes afterwards ends by `close_while_running.broken_pipe_signal`), `window_on_start`, `start_delay` before an accepted shell/exec/subsystem is acknowledged, `backend_delay` before the backend starts), `direct_tcpip` and `tcpip_forward` (refuse with code/text, accept-and-discard, accept-and-close, cancel only for granted forwards, low ports, `refuse_port_in_use`; never performed), `streamlocal_forward` (`check_path`, `grant_empty_path`, `loop_back`), `direct_streamlocal`, `window_overrun` (`grace_percent`: how far past the window before the connection ends; `buffer_bytes`: what may wait unread for a channel before the connection ends without a word), `program_input_buffer` (a pipe), `adjust_window_by_use`, `relay_close_waits_for_client`, `ignore_client_extended_data`, `session.close_while_running`, `exit_status_before_held_output` and `eof_waits_for_window` (a window used up to the last byte holds EOF and CLOSE), refusals for unknown channel types and too many channels, global request replies, `session_after_no_more_sessions`, `hostkeys_announcement` (hostkeys-00 after auth, prove requests, RSA proof algorithm) |
| `timeouts` | identification, login grace (`login_grace_jitter_ms`), idle, each with its reaction |
| `keepalive` | interval, max unanswered, request name, channel vs global, reaction |
| `rekey` | after bytes / packets / ms, accept client re-key, `before_auth` (reaction to a client's KEXINIT before it has authenticated), `rekey_kexinit`, `serve_during_kex` (handle messages and hold the replies), `silent_on_no_common_algorithm` |
| `transport` | `ping` (request/reply numbers, before auth, during KEX), `client_guess` (`rfc`, `always_ignore`, `never_ignore`), `server_guess` (payload hex sent after a KEXINIT with `first_kex_packet_follows`, optionally on re-keys) |
| `admission` | `max_startups` (begin, rate, full), `per_source_max_startups`, `netblock_v4`/`v6`, `penalties` (seconds per outcome, `min_s`, `max_s`, table sizes, overflow), `exempt` (CIDR), `refusal` |
| `sftp` | `protected_hardlinks`, `posix_paths` (NUL, empty and `/`-terminated paths as the C library treats them), `offset_overflow_status`, `subsystems`, `version`, `answer_lower_client_version`, `extensions` (+ `allow_unimplemented_extensions`), `status_messages` per code, `status_language`, `error_status` per failure kind, `malformed_status` / `close_on_malformed` / `malformed_exit_status`, `ignore_unknown_requests`, `bad_descriptor_status`, `fstat_needs_file_handle`, `empty_read_is_data`, `longname` (template with aligned placeholders, recent/old time formats, window, UTC offset), `handles` (u32 big-endian or decimal, first number, `reuse_last_closed`), `readdir_batch`, `readdir_dot_entries`, `realpath_must_exist`, `realpath_longname`, `realpath_attributes`, `symlink_target_first`, `created_mode`, `exit_status`, `limits_reply`, `limits` (packet, read, handles, upload capture, all upload buffers together, path, directory entries, file-system timeout) |
| `scp` | `posix_paths`, `shell_expansion` (`~/`, `{a,b}`, `[…]`), `programs`, `error_template`, `reasons` per failure kind, `protocol_error`, `protocol_error_lines` (a whole line per fault, `{line}` for the client's record), `protocol_errors_are_warnings`, `expansion_limit_error`, `four_digit_modes`, `end_without_directory_ends`, `report_paths_as_given`, `not_regular_file`, `directory_without_recursive`, `lost_connection` (what an input that ends mid-transfer leads to), `usage`, `exit_success`, `exit_failure`, `limits` (line, capture, announced size, files, depth, read chunk, path, expansion steps, brace words and work, timeout) |
| `violations` | one `Reaction` per violation: `disconnect {code, description, language}`, `line {text}` (pre-binary), `close`, `ignore`, `unimplemented`; texts may use `{user}`, `{service}`, `{old_user}`, `{old_service}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}`, `{detail}`, `{msg_type}`, `{seqnr}`, `{channel_id}`. Also `non_transport_before_kex`, `strict_kex_not_first`, `strict_kex_covers_sequence`, `unknown_channel_by_message` (per message number), `refused_messages` (per message number, before anything else), `short_padding`, `trailing_bytes` (with `trailing_bytes_by_message` and `trailing_bytes_refused_requests`), `malformed_by_message` and `unexpected_by_message` (per message number, instead of `malformed_message` / `unexpected_message`), `extended_data_after_eof`, `window_overflow`, `hostbound_mismatch`, `read_on_mac_error` / `read_on_bad_length` (`bytes` to read and discard from the start of the bad packet, `max_ms`, before the reaction) |
| `limits` | id line length, pre-id lines, names per list, auth requests, key exchanges, env per channel, total channels, forward capture bytes, refused data bytes and refused targets recorded, pending output bytes, write stall, `forward_decision_ms`, upload bytes and pending listing bytes per connection, bytes filled or copied unsent (`max_generated_bytes`), time a program gets after its channel closes (`close_grace_ms`), bytes recorded of a name and socket paths recorded |

A session ends when its program has returned and its output has left the engine. The closing
messages then go together, in the order the persona gives: a program ending its output sends
nothing by itself, and neither which of the two the engine sees first nor a WINDOW_ADJUST
changes the order (`tests/close_order.rs`). Where the reference itself varies between EOF and
`exit-status`, `close_orders` draws among the orders it showed.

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
- **Bounded input** (`tests/input_bounds.rs`): a client that sends past its window again and
  again, on a session and on a relay channel, is kept to the window, a pipe and the grace.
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
  `tests/captured_openssh.rs` (transport, authentication, sessions, forwarding requests,
  malformed messages: 234 probe scenarios in `probe-views.json` and `gap-views.json` and the
  raw corpus, and 9 GSSAPI scenarios against
  each of a server without and with a keytab), `tests/captured_files.rs` (214 SFTP exchanges,
  39 more for hard links, how 4 sessions end, 49 SCP transcripts and 39 bracket expressions;
  times taken during the capture and the order of directory entries excepted) and
  `tests/captured_admission.rs` (penalties for failed and missing authentication, the refusal
  line, `MaxStartups` over 8 trials, against `penalty-captures.jsonl`;
  `tests/admission_outcomes.rs` checks what the engine reports for each kind of request, and
  which public keys make a request a login attempt against `publickey-penalties.json`). Where
  the engine still differs is in its `PROVENANCE.md`.
- **Relayed streams** (`tests/relay_half_close.rs`): for `direct-tcpip` and `forwarded-tcpip`
  channels handed to a caller's stream, each direction ends on its own and the other goes on.
- **Real clients against the reference and the engine** (2026-12-24, same scripts): OpenSSH
  `ssh`, `scp` and `sftp` 10.0p2, `paramiko` 5.1.0, `asyncssh` 2.25.0, `ssh-audit` 3.9.0 and
  `nmap` 7.95 `ssh*` scripts gave the same output but for rates, timings, the order of log
  lines and how often `eow@openssh.com` follows a command without standard input. The penalty
  script run against `lab_candidate --admission` gave the reference's verdicts, with counts
  that differ by up to three where attempts take another time.
- **Against the running reference** (2026-12-22, `lab/up.sh openssh-10.0p1`, the engine in a
  container beside it, serving the same files with `lab_candidate --reference-fs`): the 76
  scenarios there were then (the ten forwarding ones added since are only replayed by the
  test, as is the changed `trailing-signal`); the reference's own `ssh` (20 cases), `sftp` and `scp` clients; `ssh-audit` 3.9.0
  and `nmap -sV -sC` with `ssh2-enum-algos`, `ssh-hostkey` and `ssh-auth-methods` (no
  difference but measured rates and durations); the `lab/corpus/ssh` probes with `rsh-lab`
  (byte parity 59 of 59). What differed: the end-of-session race below, and a forward of port
  80, which the lab container allows and an ordinary host refuses (the persona follows the
  host). Latency was not compared.
- **Security keys** (`tests/security_keys.rs`): both `sk-*` types log in with russh and the
  application, flags and counter are recorded; the persona's presence and verification
  requirements hold. The signatures are made by the test as PROTOCOL.u2f describes them, and
  `ssh-keygen -Y verify` accepts that construction. **No hardware authenticator** was used.

## Known gaps

- Not implemented: `ssh-dss`, `ssh-mldsa44-ed25519` host keys, GSSAPI key exchange (the
  OpenSSH 10.0p1 reference offers neither of the last two), and the completion of a GSSAPI or
  host-based authentication (both are captured and refused). DSA
  certificates are not parsed. UMAC is limited to messages of 16 MiB (64-bit polynomial
  only), far above any packet the engine accepts.
- SFTP: only the version 3 wire format (versions 4 to 6 attribute and request formats are not
  implemented); extensions the engine does not have may be advertised only with
  `allow_unimplemented_extensions` and are answered as unsupported. Requests are served
  one at a time. SCP: `-t`/`-f` server modes only (a remote `scp` acting as a client is
  refused with the persona's `usage`); `~user`, variables and `{1..3}` are not expanded.
  A command of which braces leave no path at all is answered with `usage` (not captured).
- A program still running `close_grace_ms` after its connection ended, or after its channel
  closed in a persona without `close_while_running`, is dropped (the reference lets the
  process run on). If the caller drops the `serve_connection` future
  itself, what a program had not yet read is not taken; what it had is recorded.
- The values of `max_generated_bytes`, `close_grace_ms`, `max_recorded_name`,
  `max_recorded_sockets` and `output_at_end_ms` are choices, not captures. The 5 ms of
  `output_at_end_ms` show in the order a session ends, and are probably too long: a command
  that prints and exits 2 ms later has EOF first far more often on the reference.
- The order in which a session ends is drawn from weights measured on one host under one load;
  on another the reference shows the same orders in other shares (`PROVENANCE.md`). A program
  that runs on after the client's EOF takes the same weights as one that ends at once, though
  the reference has EOF first nearly always then.
- When a program ends while a client re-key is open, the reference sends `exit-status` (or
  `exit-signal`) before EOF; the engine draws from the ordinary weights and mostly sends EOF
  first.
- The reference sometimes sends `exit-status` before the program's last output (about one run
  in ten on a loaded host); the engine never does.
- After the client's `eow@openssh.com` on a session with a terminal, output of a program that
  writes without end is thrown away as fast as it comes, using CPU for as long as the
  connection is open; the reference's program blocks. A backend that relays a real shell
  should bound this itself. Standard error waiting for the client's window when the program
  ends is held until the window opens, where the reference drops it and closes.
- On a relay channel `eow@openssh.com` is ignored (the reference stops data and EOF to it); a
  channel with maximum packet size 0 gets one-byte packets (the reference sends no data); a
  `tun@openssh.com` open gets no `DEBUG`.
- Public keys: the engine has no upper bound on an RSA modulus (the reference reads none
  above 16384 bits, so such a request is no login attempt there); a `publickey-hostbound`
  request naming another host key counts as a failed login (the reference disconnects before
  counting); bytes after the signature inside the signature blob are accepted, and a
  has-signature byte of 2 fails.
- Answers are written message by message. The reference reads all it has before it writes, so
  a connection that ends on the second of two messages sent together has no answer to the
  first, and a CLOSE and a CHANNEL_OPEN in one write do not share a channel number.
- Numbers held by forward listeners assume a server with both IPv4 and IPv6 (a reference in a
  container without IPv6 gives other channel numbers).
- A GSSAPI token exchange ends in a failure after the client's first token; the reference's
  later rounds need a KDC of its realm.
- `crash` and `refuseconnection` penalties, IPv6 sources, netblocks wider than one address,
  `per_source_max_startups`, the exempt list and the `deny_all` overflow follow OpenSSH's
  source, not a capture. The engine does not apply `admission` itself.
- Certificates: `permit-*` extensions are enforced only when the persona sets
  `certificates.permissions`; `source-address` does not match an IPv4 peer seen as an
  IPv4-mapped IPv6 address.
- A `direct-streamlocal@openssh.com` open reaches nothing but the connection's own forwards.
  TCP forwards granted beyond 64 on one connection are answered but not remembered; a 65th
  socket forward is refused.
- Without `SshFileSystem::bind_socket`, whether a socket path is free is judged from the
  parent directory's owner and mode; group permissions are not judged.
- `scp` wildcards with a class as the end of a range, or `[=`/`[:` nested inside another
  bracket, can differ from bash. Collating symbol names other than `hyphen` are from POSIX.
- Data for a program or relay that does not read is kept up to the channel's window, a pipe
  and the grace; past that it is counted and dropped, so a program that reads late gets a
  prefix of what an overrunning client sent, where the reference passes on all of it.
- A program's output beyond the client's window is held in the engine (up to
  `limits.max_pending_output` and the queue in front of it), not in a pipe: a program that
  writes more than a pipe holds returns while the reference's would still be blocked, so its
  `exit-status` comes early for a client that keeps its window closed.
- A channel opened with a tiny maximum packet size gets its output in packets that small, all
  built at once: with a large window, memory follows the pending output times the cost of a
  packet.
- `scp.lost_connection` covers an input that ends inside a file's data or while an
  acknowledgement is awaited; one that ends inside a control line was not captured.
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
