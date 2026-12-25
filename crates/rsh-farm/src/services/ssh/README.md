# `ssh` and `telnet` services (feature `svc-shell`)

These services connect the SSH engine (`rsh-proto-ssh`) and the Telnet engine (`rsh-proto-telnet`)
to the farm node. A decoy with an `ssh` or `telnet` surface serves real sessions: the client logs in
against the persona's honey accounts, gets a Unix-like shell, a Windows `cmd.exe` or a network-OS CLI
(`rsh-clishell`) over a per-actor filesystem (`rsh-vfs`), and every step is reported as a typed
`rsh_core` event.

The code that both services share lives here, in `services/ssh/`. `services/telnet/` imports it.

| File | Role |
|---|---|
| `mod.rs` | `ssh::service()`, `SshInstance`, the SSH engine handler and session backend, and the shared helpers `load_descriptor` and `account_warnings` |
| `../telnet/mod.rs` | `telnet::service()`, `TelnetInstance`, the Telnet engine handler and session backend |
| `descriptor.rs` | The service descriptor (serde, `deny_unknown_fields`) and the catalogue kinds it names |
| `hostkeys.rs` | SSH host keys: supplied keys (OpenSSH format) or keys generated once per decoy and kept with `catalog.persistent` |
| `shell.rs` | `CommandLine` (dialect, facts, world, honeytoken hook, capture observer), `ConnRuntime` (interactive and exec runs, cancellation, save at the end) |
| `input.rs`, `refused.rs` | What the client sent to `exec` commands: what they read, and what nobody read |
| `departed.rs` | The command lines that go on after their client left |
| `actorfs.rs` | The per-actor world: rsh-vfs over `shared::overlay::StateOverlayStore` (the node's `StateStore`, shared with FTP and SMB), rsh-clishell's `ShellFs` over a session copy, and the save step that writes changes back |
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
  `filesystem` with `cli`, `cli` without a configuration model, `uid`/`gid` with `shell`,
  `umask`/`fallback_login`/`config` with `cmd`);
- a `filesystem.config.actor_quota` with `world_mode: private` (it applies to shared worlds);
- `download_outcome: fetched`, which answers every download with the same body.

With `engine: cmd`, a missing or invalid `cmd-dialect/<name>` document, a missing `filesystem`
section, a missing `command_line.cwd` or a `cwd` that is not on one of the dialect's drives stops
the build (the decoy version is refused with the message). There is no built-in `cmd` dialect.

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
  engine: shell | cli | cmd
  dialect: <name>               # shell-dialect/<name>, cli-dialect/<name> or cmd-dialect/<name>
  download_outcome: { outcome: connection_refused }  # rsh-clishell FetchOutcome; nothing is fetched
  facts: { ... }                # merged over the persona's runtime facts (the descriptor wins)
  limits: { ... }               # rsh-clishell Limits (its defaults when absent)
  umask: "0022"                 # shell
  cwd: /root                    # shell; the login's home when absent
                                # cmd: required, Windows form ('C:\Users\admin'), on a dialect drive
  logins: { admin: root }       # shell: typed user name -> virtual login in /etc/passwd
                                # cmd: typed user name -> account the session runs as
  fallback_login: root          # shell: login used when the typed name has no passwd entry
  uid: 0                        # cmd: owner of the files the session creates (default none = 0)
  gid: 0                        # cmd: group of those files (default none = 0)
  config: <name>                # cli: cli-config/<name>
  persist_config: false         # cli: keep each actor's configuration across sessions
  honeytokens: { <placement>: <kind> }   # values derived by the node's honeytoken key
filesystem:                     # required by the shell and cmd engines
  manifest: <name>              # vfs-manifest/<name> (rsh-vfs Manifest, unix flavour)
  special: <name>               # shell-fs/<name> (rsh-clishell FsSpec: devices, FIFOs; never saved)
  config: { ... }               # rsh_vfs::VfsConfig (fs_id, world_mode, quota, actor_quota, ttl,
                                # new_entries, limits); actor_quota bounds each actor of a shared world
  providers: { <name>: <template> }      # content providers named by the manifest
  load: { max_nodes: 4096, max_bytes: 4194304, max_snapshot_bytes: 33554432 }
  keep_secs: 604800             # expiry of a saved world in the state store; none = no expiry
  world:                        # optional: content of the persona's generated world
    roots: [file_trees, shells, log_streams]   # or content root names of the persona
    home: "/home/{account}"     # where home trees go and accounts' homes are
    share: "/srv/{name}"        # where share trees go
    web: "/var/www/{name}"      # where web roots go
    history: .bash_history      # required for shell histories
    accounts:                   # account lines added to /etc/passwd and /etc/group
      uid_base: 2000
      shell: /bin/sh
      gecos: "{display_name}"
      shadow: "{account}:!:{days}:0:99999:7:::"
    logs:                       # required for log streams
      time: "%b %e %H:%M:%S"    # %Y %m %d %H %M %S %b %a %e %z
      line: "{time} {host} {event}: {fields}"
    max_file_bytes: 16777216    # also max_total_bytes, max_entries, filler: { ext: hex }
capture:                        # not visible to the attacker; all optional
  max_file_bytes: 16777216
  max_session_bytes: 67108864
  max_output_bytes: 65536
  store_command_output: true
  max_forward_bytes: 65536
  queue: 4096
  max_queued_bytes: 33554432
cancel_grace_ms: 2000           # time a cancelled session gets to save the actor's world
client_gone_ms: 30000           # time a command line has once its client has left
```

`world` (see `../../../SERVICES.md`) adds to the manifest, whose own entries win. The whole
finished tree (the manifest's entries, the directories they imply, what the world adds and the
special files) has to fit `load.max_nodes`: a build over it fails. `load.max_bytes` bounds what
a session writes, not the tree, and is not checked at build time.

Catalogue kinds: `ssh-persona`, `telnet-persona`, `ssh-hostkey`, `shell-dialect`, `cli-dialect`,
`cmd-dialect`, `cli-config`, `vfs-manifest`, `shell-fs`. The shell's (and cmd's) facts are the
persona's runtime fact tree without `accounts`, plus `hostname` from `host.hostname`, merged with
`command_line.facts`. A `cmd-dialect` document is a file the catalogue maps
(`catalog.descriptors.cmd-dialect.<name>: <path>` or `descriptors_dir/cmd-dialect/<name>.yaml`).

Worked, illustrative examples: `tests/fixtures/svc-shell/illustrative-*.yaml`.

## Behaviour

- **Login.** Both engines check credentials through `ctx.auth` (the persona's honey accounts). Every
  attempt becomes a `rshoney.credential` event, accepted or rejected, with `honey_account` set. A
  `DOMAIN\user` principal is reduced to `user`.
- **Windows `cmd`.** With `engine: cmd`, the session is `rsh_clishell::ShellSession::cmd` over the
  same per-actor world copy as the shell (its drives are directories of the unix-flavour world, as
  the dialect maps them), with the shell's facts, the mapped login as the account, `cwd`, `uid` and
  `gid`. Files it writes are captured as for the shell. SFTP and SCP are not served over it.
- **Hard links.** The world copy forwards `ln` (without `-s`) to the in-memory tree when that tree
  can link (`ShellFs::supports_links`); world files with several names load as links of the copy,
  and the save recreates the copy's link groups with `Vfs::link` (a link broken in the session is
  broken in the world, as a separate file).
- **Sessions.** An SSH `shell` or `exec` request, or a Telnet login, runs an `rsh_clishell` session.
  SFTP and SCP are served (when the SSH persona has `sftp`/`scp`) over the actor's shell world by
  `files::ActorFiles`: permissions from the world's `/etc/passwd` and `/etc/group`, uploads stored
  in the recording and kept in the world. Files and directories that the shell, SFTP or SCP
  create lose the bits of the umask of the account the session runs as: what the SSH persona
  states in `account_umasks` for that name (002 for `jsmith`, the account captured on
  OpenSSH), else the descriptor's `command_line.umask`. Forwarding follows the descriptor's `forwarding` section
  (`forward::ConnForward`): persona, refuse, discard, close or the decoy's twin service, never the
  requested host. A Telnet terminal is a pty only in the engine's raw input mode.
  Window changes are passed on. An `exec` with a pty (`ssh -t host command`) sends both streams to
  the terminal with the dialect's line endings. Exit codes are clamped to 0..=255. A command line that fails
  internally gives exit status 1 and a `command_line_unavailable` anomaly. A cancelled run gives no
  exit status.
- **A client that leaves.** Without a terminal (`exec`, or a shell reading commands from the
  client), what was started is finished, as on the reference: the command line goes on, sleeps
  nothing and writes nothing, works on the input already received, and the connection waits for
  it before it saves the world. `client_gone_ms` (30 s) bounds that time; one cut there gives a
  `command_outlived_its_client` anomaly. With a terminal it is stopped (`SIGHUP`). One
  difference: on the reference a builtin that writes after the client left kills the shell
  (`SIGPIPE`); here the rest runs. Telnet always has a terminal.
- **Standard input of `exec`.** The command reads it as it arrives (`cat > x`, `sh < script`,
  see `rsh-clishell`), with a terminal's line discipline when the client asked for one. What
  the command read is one `rshoney.ssh` event a channel when the connection ends:
  `input_bytes`, `input_truncated`, and the raw bytes as the object `input_data`. What it did
  not read, or what came after it ended, is the channel's refused data (`refused_bytes`,
  `refused_truncated`, `refused_data`): every byte is counted in one of the two, once. Over
  all channels, the first `capture.max_file_bytes` of `exec` input are kept, read or not, as
  far as the upload budget allows (below). Past it, the counts go on and the `*_truncated`
  flag is set; what is kept of a channel is always the start of what it was sent. The same
  flag says that an object was refused over `capture.max_session_bytes`. A file the command
  wrote has its own `rshoney.file` event, and the same bytes are stored once (objects are kept
  by hash).
- **A secret in raw input.** The `input_data` and `refused_data` objects are not cut: a
  password typed to a command that asks for one is in them. The connection's recording of an
  SSH session is ciphertext, so these objects are the one place where such a password is in
  clear. They are raw captured bytes, as sensitive as uploads and recordings, and no event,
  log or error text holds their content. The recorder has no access class to mark them with
  yet; when it has one, `ssh-exec-input` and `ssh-refused-data` need it.
- **Per-actor world.** The world is keyed by `ctx.actor` and falls back to `session:<id>`. It is
  saved through the node's `StateStore` (profile `rsh-farm/vfs`, decoy scope) as a JSON snapshot cut
  into 45 000-byte base64 chunks. A corrupt or oversized saved world is ignored and the base tree is
  used. A session works on a copy bounded by `filesystem.load`: it holds the names and metadata
  of the whole tree (`max_nodes`) and the bytes of what the session creates or changes
  (`max_bytes`); the bytes of a file of the base tree that is unchanged are shared by all
  sessions and not copied, so a tree far larger than `max_bytes` loads whole. Appending to or
  resizing a shared file takes its bytes into the copy and counts them. At the end, the changes are written
  back through rsh-vfs (quotas apply). A file or directory that was moved is saved as a rename,
  so a move costs no quota and a file larger than the quota can be moved. When a new copy of a
  removed file cannot be saved, the old file is kept. Partial loads and saves are reported as the anomalies
  `world_partly_loaded` and `world_partly_saved`. A CLI configuration is saved per actor
  (`rsh-farm/cli`, actor scope) when `persist_config` is set; when it does not fit, the anomaly is
  `cli_config_not_saved`.
- **Telemetry.** Commands go to `rshoney.command`, with the output hash and the stored output body.
  Each file a command creates or changes produces one `rshoney.file` event per path, carrying the
  final content and its stored body. SSH identification, the raw KEXINIT (stored), the negotiated
  algorithms, HASSH, channel, forwarding, global and channel requests go to `rshoney.ssh`. Input
  that no program reads (`ssh host true < payload`, data for a channel that is not open) is one
  `rshoney.ssh` event a channel when the connection ends: `refused_bytes`, `refused_messages`,
  and the first `capture.max_forward_bytes` as the object `refused_data` (`exec` input: see
  above). Telnet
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

## What one source can make a node hold

With the defaults, one connection holds at most:

- 64 MiB of upload budget (the engine persona's `limits.max_buffered_uploads`): SFTP and SCP
  captures, the `exec` input kept, and the input that command lines hold (a file being
  written by `cat`, a script read from the input). A command line that would hold more than is
  left is killed. SFTP and SCP uploads over it are accepted and left out of the capture;
- 32 MiB of file content in the telemetry queue (`capture.max_queued_bytes`);
- its copy of the actor's world: names and metadata of the tree (at most `load.max_nodes`
  objects), and the bytes of what was changed (`filesystem.load.max_bytes`, plus what it
  writes, within the filesystem's quota). Generated file content that was read is kept for the
  node, at most 64 MiB (`catalog::world::content::MAX_CACHED_BYTES`);
- the file last read over SFTP, when the session changed it (an unchanged file is shared with
  all sessions, not copied): one file, no larger than the copy holds it;
- the memory budget of each command line that is running (`command_line.limits.max_line_memory`,
  64 MiB), one a session channel, at most `max_channels` (10) of them.

A source may have `limits.max_sessions_per_source` (64) connections, each with budgets of its
own: 4 GiB of upload budget alone, if it fills them all. There is no budget over the node.
On a small node, lower that limit, the persona's `max_buffered_uploads` or both.

## Verified against a real system, and what is not

Verified with the system OpenSSH client (OpenSSH_10.5p1, LibreSSL 3.3.6) in `tests/it/svc_shell.rs`:

- password login with a honey account, and a refused wrong password;
- `exec` output that comes from the dialect;
- `cat > file < payload` (binary bytes kept, the file there in the next session), a script
  piped to `sh`, and input no command reads;
- a file written with a redirection, captured as an event and a stored body;
- a strict host-key check that passes after a node restart (private `known_hosts`, `-F /dev/null`);
- an interactive `-tt` session that ends when the decoy is killed.

Telnet is exercised only with the test's own minimal client (IAC stripping, no option negotiation).
No real Telnet client, keyboard-interactive login, SFTP/SCP, port forwarding from a real client, or
the `cli` engine is exercised end to end. Every persona, dialect, manifest and descriptor used in
the tests is illustrative (`UNVERIFIED — not captured from a reference system`). None was captured
from a reference device.

## Verified against OpenSSH 10.0p1

`tests/it/svc_ssh_captured.rs` serves the captured persona of `rsh-proto-ssh`
(`captured-openssh-10.0p1`) through the farm and replays the reference's recordings over TCP: the
engine's scripted client (42 scenarios: authentication, channels, sessions, transport) and 59 raw
identification and key-exchange probes. All match.
The two probes that wait out the 120 s login grace time run only in the engine's own test. The
host keys, command line and filesystem are the test's, not the reference's: what the reference's
shell prints for real commands is not verified here.

## Known gaps

- No twin hand-over. `ctx.twin` relays HTTP requests and has no way to hand over a stream session.
- SFTP `statvfs` is not supported (the engine's default answers), although the captured OpenSSH
  persona advertises it: the numbers would be invented. Uploads of unknown users are refused. SFTP over a world without a filesystem is refused (build warning).
- rsh-core has no Telnet section. The negotiation fingerprint is sent as `Payload::Line` with verb
  `negotiation` and a `client_fingerprint` extra.
- The state store cannot list keys, so `OverlayStore::list` returns nothing. Superseded chunks are
  overwritten with a 1-second TTL instead of being deleted.
- Inode numbers are not kept across sessions. A move is recognised by the file or directory
  that stays the same object in the session's copy; a copy followed by a removal (`cp` then
  `rm`, or a move across the copy's own limits) is a removal and a creation.
- Hard links persist through the shell (`ln`) and SFTP (`hardlink@openssh.com`); a broken link
  group is saved by rewriting its names as separate files.
- The `cmd` engine reports POSIX paths of the world copy (`/c/...`) in its file events, and no `cmd`
  dialect exists in the repository other than rsh-clishell's illustrative test fixture, which the
  farm never loads.
- A command event is emitted when the command completes, not when it starts.
- A client that vanishes without its FIN or RST reaching the node (a network cut; on macOS also a
  reset lost over loopback) leaves its connection open until the persona's idle timeout (none in
  the captured persona, as on the reference) or until the node stops. The input of an `exec` is
  reported, and the actor's world saved, only then; a node that dies meanwhile loses both.
- Credential events carry the secret in clear, as rsh-core and the HTTP service do.
- Content from a generated world (`filesystem.world`, see `../../../SERVICES.md`): the account
  lines, histories and logs are laid out as the descriptor says, not as any reference system
  was seen to. The shell's other facts (processes, sockets, kernel) come from the persona fact
  tree and the descriptor only.
- A command line typed ahead of a slow command and never run, because the client left, is
  recorded from the last 64 KiB of what was typed on the connection. It is told from the lines
  that ran by its text: a blank Enter costs no other line, and a line changed with control keys
  (history, completion, cursor movement) goes with the next command run while it is the oldest
  one waiting. Input a command or a here-document read itself, with no command run after it, is
  still reported as not executed. At most the first 32 and the last 32 such lines of a channel
  are reported; the anomaly `typed_lines_not_reported` counts the rest.
