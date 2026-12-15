# `ssh` and `telnet` services (feature `svc-shell`)

These services connect the SSH engine (`rsh-proto-ssh`) and the Telnet engine (`rsh-proto-telnet`)
to the farm node. A decoy with an `ssh` or `telnet` surface serves real sessions: the client logs in
against the persona's honey accounts, gets a Unix-like shell or a network-OS CLI (`rsh-clishell`)
over a per-actor filesystem (`rsh-vfs`), and every step is reported as a typed `rsh_core` event.

The code that both services share lives here, in `services/ssh/`. `services/telnet/` imports it.

| File | Role |
|---|---|
| `mod.rs` | `ssh::service()`, `SshInstance`, the SSH engine handler and session backend, and the shared helpers `load_descriptor` and `account_warnings` |
| `../telnet/mod.rs` | `telnet::service()`, `TelnetInstance`, the Telnet engine handler and session backend |
| `descriptor.rs` | The service descriptor (serde, `deny_unknown_fields`) and the catalogue kinds it names |
| `hostkeys.rs` | SSH host keys: supplied keys (OpenSSH format) or keys generated once per decoy and kept with `catalog.persistent` |
| `shell.rs` | `CommandLine` (dialect, facts, world, honeytoken hook, capture observer), `ConnRuntime` (interactive and exec runs, cancellation, save at the end) |
| `actorfs.rs` | The per-actor world: an rsh-vfs `OverlayStore` over the node's `StateStore`, rsh-clishell's `ShellFs` over a session copy, and the save step that writes changes back |
| `telemetry.rs` | A bounded queue of notes from the engines and the command line, and the pump that turns them into `rsh_core` events and stored bodies |

## Public API

```rust
// crate::services::ssh
pub const KIND: &str = "ssh";
pub fn service() -> Arc<dyn Service>;            // protocols ["ssh"], TCP
pub struct SshInstance;                           // impl ServiceInstance

// crate::services::telnet
pub const KIND: &str = "telnet";
pub fn service() -> Arc<dyn Service>;            // protocols ["telnet"], TCP
pub struct TelnetInstance;                        // impl ServiceInstance
```

The registry already calls both `service()` functions under `#[cfg(feature = "svc-shell")]`.
Everything else is `pub(crate)`.

`build()` loads `ctx.catalog.descriptor("ssh" | "telnet", <profile name>)`, the engine persona, the
dialect, the filesystem seed and the host keys. It fails with a message that names what is missing
or wrong. `warnings()` (shown by `--check`) lists problems that do not stop the service:

- no persona account accepts the service, or none of those accounts is a honey account;
- a host key that no algorithm the persona offers uses (SSH);
- `host_keys` set on a Telnet descriptor;
- Telnet line input mode with a dialect that shows no prompt without a terminal;
- settings that the chosen engine ignores (shell settings with `cli`, `config` with `shell`,
  `filesystem` with `cli`, `cli` without a configuration model);
- `download_outcome: fetched`, which answers every download with the same body.

## Descriptors

Each value an attacker can fingerprint comes from a catalogue document (rule R1). The service
descriptor, `ssh/<profile>` or `telnet/<profile>`, names the other documents:

```yaml
persona: <name>                 # ssh-persona/<name> or telnet-persona/<name> (engine loaders)
host_keys:                      # SSH only, one entry per key type
  - { type: ssh-ed25519 }                 # generated once per decoy, kept
  - { type: ssh-rsa, bits: 2048 }         # bits required for a generated RSA key
  - { type: ecdsa-sha2-nistp256, openssh: <name> }   # supplied: ssh-hostkey/<name>
command_line:
  engine: shell | cli
  dialect: <name>               # shell-dialect/<name> or cli-dialect/<name>
  download_outcome: { outcome: connection_refused }  # rsh-clishell FetchOutcome; nothing is fetched
  facts: { ... }                # merged over the persona's runtime facts (the descriptor wins)
  limits: { ... }               # rsh-clishell Limits (its defaults when absent)
  umask: "0022"                 # shell
  cwd: /root                    # shell; the login's home when absent
  logins: { admin: root }       # shell: typed user name -> virtual login in /etc/passwd
  fallback_login: root          # shell: login used when the typed name has no passwd entry
  config: <name>                # cli: cli-config/<name>
  persist_config: false         # cli: keep each actor's configuration across sessions
  honeytokens: { <placement>: <kind> }   # values derived by the node's honeytoken key
filesystem:                     # required by the shell engine
  manifest: <name>              # vfs-manifest/<name> (rsh-vfs Manifest, unix flavour)
  special: <name>               # shell-fs/<name> (rsh-clishell FsSpec: devices, FIFOs; never saved)
  config: { ... }               # rsh_vfs::VfsConfig (fs_id, world_mode, quota, ttl, new_entries, limits)
  providers: { <name>: <template> }      # content providers named by the manifest
  load: { max_nodes: 4096, max_bytes: 4194304, max_snapshot_bytes: 33554432 }
  keep_secs: 604800             # expiry of a saved world in the state store; none = no expiry
capture:                        # not visible to the attacker; all optional
  max_file_bytes: 16777216
  max_session_bytes: 67108864
  max_output_bytes: 65536
  store_command_output: true
  max_forward_bytes: 65536
  queue: 4096
  max_queued_bytes: 33554432
cancel_grace_ms: 2000           # time a cancelled session gets to save the actor's world
```

Catalogue kinds: `ssh-persona`, `telnet-persona`, `ssh-hostkey`, `shell-dialect`, `cli-dialect`,
`cli-config`, `vfs-manifest`, `shell-fs`. The shell's facts are the persona's runtime fact tree
without `accounts`, plus `hostname` from `host.hostname`, merged with `command_line.facts`.

Worked, illustrative examples: `tests/fixtures/svc-shell/illustrative-*.yaml`.

## Behaviour

- **Login.** Both engines check credentials through `ctx.auth` (the persona's honey accounts). Every
  attempt becomes a `rshoney.credential` event, accepted or rejected, with `honey_account` set. A
  `DOMAIN\user` principal is reduced to `user`.
- **Sessions.** An SSH `shell` or `exec` request, or a Telnet login, runs an `rsh_clishell` session.
  SSH subsystems (SFTP) are refused. A Telnet terminal is a pty only in the engine's raw input mode.
  Window changes are passed on. Exit codes are clamped to 0..=255. A command line that fails
  internally gives exit status 1 and a `command_line_unavailable` anomaly. A cancelled run gives no
  exit status.
- **Per-actor world.** The world is keyed by `ctx.actor` and falls back to `session:<id>`. It is
  saved through the node's `StateStore` (profile `rsh-farm/vfs`, decoy scope) as a JSON snapshot cut
  into 45 000-byte base64 chunks. A corrupt or oversized saved world is ignored and the base tree is
  used. A session works on a copy bounded by `filesystem.load`. At the end, the changes are written
  back through rsh-vfs (quotas apply). Partial loads and saves are reported as the anomalies
  `world_partly_loaded` and `world_partly_saved`. A CLI configuration is saved per actor
  (`rsh-farm/cli`, actor scope) when `persist_config` is set; when it does not fit, the anomaly is
  `cli_config_not_saved`.
- **Telemetry.** Commands go to `rshoney.command`, with the output hash and the stored output body.
  Each file a command creates or changes produces one `rshoney.file` event per path, carrying the
  final content and its stored body. SSH identification, the raw KEXINIT (stored), the negotiated
  algorithms, HASSH, channel, forwarding, global and channel requests go to `rshoney.ssh`. Telnet
  login-stage lines and the negotiation fingerprint go to `rshoney.line`. Engine anomalies go to
  `rshoney.anomaly`. A read of a honeytoken path or a served honeytoken goes to `rshoney.honeytoken`.
  Download attempts go to `rshoney.outbound`, as denied or simulated (nothing is fetched). The
  session summary carries a close reason: `client_disconnect`, `client_closed`, `server_*`,
  `io_error`, the Telnet limits, or `cancelled`. The telemetry queue is bounded by count and by
  queued file bytes; anything dropped is counted and reported as `telemetry_dropped`.
- **Cancellation.** When `ctx.cancel` fires, SSH and Telnet sessions stop. Running command lines get
  `cancel_grace_ms` to save the world, then the connection is dropped and the session ends with
  `cancelled`.
- **Host keys.** A generated key is kept with `catalog.persistent("ssh-hostkey",
  "<decoy>.<type>[.<bits>]")`, so a node restart keeps the same key. Supplied keys must be
  unencrypted OpenSSH private keys.
- **Hostile input.** No input-derived panics. All buffers, queues, captures and copies are bounded.
  Each command line runs on its own task, so a panic there ends only that session (with an anomaly).

## Verified against a real system, and what is not

Verified with the system OpenSSH client (OpenSSH_10.5p1, LibreSSL 3.3.6) in `tests/svc_shell.rs`:

- password login with a honey account, and a refused wrong password;
- `exec` output that comes from the dialect;
- a file written with a redirection, captured as an event and a stored body;
- a strict host-key check that passes after a node restart (private `known_hosts`, `-F /dev/null`);
- an interactive `-tt` session that ends when the decoy is killed.

Telnet is exercised only with the test's own minimal client (IAC stripping, no option negotiation).
No real Telnet client, keyboard-interactive login, SFTP/SCP, port forwarding from a real client, or
the `cli` engine is exercised end to end. Every persona, dialect, manifest and descriptor used in
the tests is illustrative (`UNVERIFIED — not captured from a reference system`). None was captured
from a reference device.

## Known gaps

- No twin hand-over. `ctx.twin` relays HTTP requests and has no way to hand over a stream session.
- SSH subsystems (SFTP) are refused. SCP works only if the dialect implements `scp`.
- rsh-core has no Telnet section. The negotiation fingerprint is sent as `Payload::Line` with verb
  `negotiation` and a `client_fingerprint` extra.
- The state store cannot list keys, so `OverlayStore::list` returns nothing. Superseded chunks are
  overwritten with a 1-second TTL instead of being deleted.
- A rename is saved as a delete followed by a create. Inode numbers are not kept across sessions.
- A command event is emitted when the command completes, not when it starts.
- Credential events carry the secret in clear, as rsh-core and the HTTP service do.
- `decoy::input_fingerprint` covers only the persona and bundle digests. A change made only to a
  service descriptor, dialect or manifest does not cause a running decoy version to be rebuilt.
- `rsh-world` is not used at runtime. Facts come from the persona fact tree and the descriptor.
