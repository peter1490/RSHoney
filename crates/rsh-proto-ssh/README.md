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
by wrapping `io`.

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
| KEX | `mlkem768x25519-sha256`, `curve25519-sha256(@libssh.org)`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group-exchange-sha256/sha1`, `diffie-hellman-group1-sha1`, `group14-sha1/sha256`, `group15/16/17/18-sha512`; markers `ext-info-s`, `kex-strict-s-v00@openssh.com` |
| Host key | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa` |
| Cipher | `chacha20-poly1305@openssh.com`, `aes128/256-gcm@openssh.com`, `aes128/192/256-ctr`, `aes128/192/256-cbc`, `rijndael-cbc@lysator.liu.se`, `3des-cbc` |
| MAC | `hmac-sha2-256/512`, `hmac-sha1`, `hmac-sha1-96`, `hmac-md5`, `hmac-md5-96`, each also `-etm@openssh.com` |
| Compression | `none`, `zlib@openssh.com` (delayed), `zlib` |
| User keys verified | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256/512`, `ssh-rsa` (others are captured, not verified) |

Also: strict KEX (sequence reset, no stray messages), RFC 8308 ext-info (after first
NEWKEYS and/or before USERAUTH_SUCCESS), `publickey-hostbound-v00@openssh.com`, wrong-guess
`first_kex_packet_follows` handling, server- and client-initiated re-keying.

## Persona reference

YAML/JSON, `deny_unknown_fields`. Examples: `tests/fixtures/illustrative-*.yaml`.

| Section | Controls |
|---|---|
| `identification` | `version` line, `pre_banner_lines`, `line_ending` (crlf/lf), `timing` (immediately / after client id), `kexinit_timing` (with id / after client id / after client KEXINIT), `accepted_client_versions` |
| `kexinit` | the 10 name-lists in order, `first_kex_packet_follows`, `reserved`; `rekey.rekey_kexinit` may differ for re-keys |
| `ext_info` | extensions after first NEWKEYS and before auth success |
| `packet` | padding fill (random/zero), extra padding blocks, max incoming packet length |
| `gex` | group-exchange groups (hex prime, generator) |
| `auth` | `methods` and order, `max_attempts`, `count_none`, `failure_delay` (+ which methods), `success_delay`, `banner` (text + timing), `on_max_attempts`, `on_user_change`, `on_unknown_service`, `keyboard_interactive` (name, instruction, prompts), `publickey` (accepted algorithms, answer/count queries) |
| `connection` | initial window, max packet, window-adjust threshold, max channels, session policy (pty/x11/agent replies, `env_accept` wildcards, close sequence), `direct_tcpip` and `tcpip_forward` (refuse with code/text, accept-and-discard, accept-and-close; never performed), refusals for unknown channel types and too many channels, global request replies |
| `timeouts` | identification, login grace, idle, each with its reaction |
| `keepalive` | interval, max unanswered, request name, channel vs global, reaction |
| `rekey` | after bytes / packets / ms, accept client re-key |
| `violations` | one `Reaction` per violation: `disconnect {code, description, language}`, `line {text}` (pre-binary), `close`, `ignore`, `unimplemented`; texts may use `{user}`, `{peer_ip}`, `{peer_port}`, `{local_ip}`, `{local_port}`, `{detail}` |
| `limits` | id line length, pre-id lines, names per list, auth requests, key exchanges, env per channel, total channels, forward capture bytes, pending output bytes, write stall |

Defaults are neutral mechanism values, not a product imitation. Real product profiles must
be captured from reference systems (rule R1).

## What is verified, and against what

- **OpenSSH 10.5p1 (`/usr/bin/ssh`)** (`tests/openssh_interop.rs`, skips if absent):
  password accepted for the honey account and rejected otherwise (credential captured);
  exec with stdout, stderr and exit code; 200 KB stdin through `cat`; interactive `-tt`
  shell with pty, env accepted/refused per persona; public key offered and captured (and
  fingerprint matches `ssh-keygen -l`), then accepted with a verified signature; `-W`
  direct-tcpip captured and refused; keyboard-interactive and the banner on the legacy
  persona; disconnect code and text at the auth limit; an algorithm matrix of 33 forced
  choices (every KEX, cipher, MAC and host-key signature above that the client build
  supports, plus `Compression=yes`).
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
- The two fixtures are **illustrative and unverified**. No product's real lists, texts,
  codes or timings are claimed.

## Known gaps

- Not implemented: `sntrup761x25519-sha512` (no stable pure-Rust crate), `umac-*`,
  `ssh-dss`, certificates (`*-cert-v01`), security keys (`sk-*`), `ssh-mldsa44-ed25519`
  host keys, GSSAPI. `hostbased` is captured as a method name and refused.
- SFTP/SCP: no `FileSink` yet. `subsystem sftp` and `exec scp ...` are delivered to the
  backend (and emitted as events). The backend may refuse; the persona controls the reply.
- OpenSSH's behaviour of reading on after a MAC error, before it disconnects, is not modelled.
  The persona chooses the reaction, which is applied immediately.
- The server never sends a guessed KEX packet (`first_kex_packet_follows` may be advertised).
- Timers use the tokio clock. Randomness (cookies, padding, ephemeral keys, delays) comes from
  `Env`. Keep-alive counters reset only on replies to the engine's own requests.
- RSA signing uses the `rsa` crate (RUSTSEC-2023-0071 timing advisory, relevant only to the
  honeypot's own host key).
- `x11-req` / `auth-agent-req` are captured and answered per persona; no channel is ever opened
  back to the client.
