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
| `telemetry.rs` | A bounded queue of notes from the engines and the command line, and the pump that turns them into `rsh_core` events |
| `telemetry/bodies.rs` | The bounded queue of objects waiting for the store, and the events that name them |
| `twin.rs`, `twin/` | SSH sessions on the decoy's twin (`twin_shell`): the choice of who answers (`twin.rs`), the SSH client and its captured profile (`client.rs`, `openssh-client.json`), the channels (`channel.rs`), the twin's files over a bounded SFTP client (`files.rs`, `sftp.rs`), and the evidence: the terminal model and line reader (`screen.rs`, `lines.rs`), the command events (`evidence.rs`) and the recorded clear text (`record.rs`) |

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
- `twin_shell` on a decoy without a twin policy (every session takes `fallback`), and algorithms
  of a `twin_shell.client` that this build cannot offer;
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
  max_queued_bytes: 33554432    # in the telemetry queue; apart from it, waiting to be stored
  max_queued_objects: 256
  store_timeout_ms: 5000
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

### `twin_shell` (SSH only)

With this block, the sessions of an accepted honey login run on the decoy's twin, over SSH; the
rest of the descriptor is the fallback. Without it nothing changes.

```yaml
# UNVERIFIED example
twin_shell:
  service: ssh                     # the twin kind's service that speaks SSH
  fallback: emulator               # emulator | refuse: when no twin can be had
  fallback_after_twin: refuse      # the same, for an actor this decoy gave a twin before
  fallback_after_emulator: emulator  # emulator | twin: what an actor the emulator answered
                                   # gets afterwards: the emulator again, or a twin as anybody
  emulator_memory_secs: 3600       # how long that holds after the emulator last answered
  keep_secs: 900                   # how long an actor's twin is kept without a connection;
                                   # 0: it goes with the last one
  host_keys: [twin-ed25519]        # ssh-hostkey/<name> public key lines the twin may present;
                                   # absent: the key is recorded, not checked
  connect_timeout_ms: 5000
  login_timeout_ms: 10000
  client: { ... }                  # identification and algorithm lists (all six); absent:
                                   # those of a captured OpenSSH client
  limits:                          # all optional; the defaults
    acquire_timeout_ms: 30000      # for the pool to give a twin
    request_timeout_ms: 10000      # one request on the twin
    line_quiet_ms: 3000            # silence after which a command's output is taken as complete
    max_line_bytes: 8192
    max_commands: 4096             # reported per channel
    max_alternate_lines: 512       # and those entered on the alternate screen
    max_typed_bytes: 1048576       # of one shell channel, the last ones
    reader_work: 8388608           # screen cells and bytes reading one terminal may take at once
    reader_work_per_byte: 512      # what each byte typed or drawn earns it
    sftp_max_packet_bytes: 262144
    sftp_max_names: 20000          # in one directory
    sftp_max_listing_bytes: 8388608  # held for one listing; extended attributes are dropped
    flush_timeout_ms: 5000         # for uploads to finish when the connection ends
```

The decoy's persona should be the twin's own (identification, algorithms, SFTP behaviour): the
client talks to the farm's SSH engine, and only what runs behind it is the twin. The account
the intruder logs in as must exist in the twin with the same password: the honey table and the
twin image have to agree.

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
- **Stored objects.** A task of the session's own stores them (`telemetry/bodies.rs`), so that
  a slow object store holds up neither the shell nor the other events. An event that names an
  object leaves once the object is stored; while the store keeps up, events leave in the order
  of what they report. Objects wait within `capture.max_queued_objects` and
  `capture.max_queued_bytes` (one object alone may be larger). A note waits 250 ms at most for
  a store that answers nothing, then not again until it does. An object that finds no room, is
  refused, or is not stored within `capture.store_timeout_ms` is not named: its event says
  `stored: false` with `body_sha256` and `body_size` (a file event: `stored: false` beside its
  own hash and size), and the session ends with the anomaly `bodies_not_stored` and their
  number. When the session ends, what is queued has `store_timeout_ms` in all; then it is
  given up, and its events leave as above. A cancelled session (a node that stops, a kill
  switch) has one second for its objects, whatever `store_timeout_ms` says, so that its events
  and its summary still leave.
- **Cancellation.** When `ctx.cancel` fires, SSH and Telnet sessions stop. Running command lines get
  `cancel_grace_ms` to save the world, then the connection is dropped and the session ends with
  `cancelled`.
- **Host keys.** A generated key is kept with `catalog.persistent("ssh-hostkey",
  "<decoy>.<type>[.<bits>]")`, so a node restart keeps the same key. Supplied keys must be
  unencrypted OpenSSH private keys.
- **Hostile input.** No input-derived panics. All buffers, queues, captures and copies are bounded.
  Each command line runs on its own task, so a panic there ends only that session (with an anomaly).

## Sessions on the twin

- **When.** At the first session channel after a login the honey table accepted (the pool's
  usual qualification; the session's honey login is among its facts).
- **One actor, one machine.** A twin is held per decoy and actor key, not per connection: the
  actor's connections share it, at once or one after the other (forwarded channels too,
  `forwarding`), and it is kept for `keep_secs` after the last of them, so that `scp payload`
  and then `ssh ./payload` find the same disk and what was left running is still there. Each
  connection logs in to it by itself, with its own account and password; connections that come
  together wait for one acquisition. The pool's limits hold: its session and idle limits and
  the decoy's `max_session_seconds` end a kept twin too, it counts against the decoy's
  `max_concurrent` and the pool's size, and when there is no place the kept twin without a
  connection that was left longest ago is given up for another actor. A twin no connection was
  served by is not kept. Without an actor key (`state.actor_key: none`) a twin is one
  connection's. The key is what the node's configuration makes it (the source address by
  default): intruders who share it share the machine. Held by the twin manager
  (`TwinManager::share_for`), for other stream services to use.
- **Switches.** Stopping one session ends its connection; the twin goes when that was the only
  one that held it (or, kept without one, the last). A stopped decoy, a pool freeze, the node
  or twin-farm switch and a desired state that takes the decoy's twins away end its kept twins.
- **Fake internet.** What the twin does on the network is named by who holds it (`outbound/`):
  one connection (`session`), several of the actor's at once (`actor`, listing them), or, kept
  without one, the last that held it (`after_session`, `last_session_id`). A connection the twin
  opened before it was given up is never named for the actor who has its address afterwards.
  The fake internet's session directory, which only places fetch grants and recordings, names
  the latest connection, or the last; fetch grants last as long as the twin.
- **Fallback.** No twin policy, a refusal of the pool, a twin that does not answer, presents
  another host key or refuses the login: `fallback` (`emulator`, or `refuse`: the channel is
  refused), with a `rshoney.twin` `unavailable` event and its reason. A login that is not a
  honey one gets the emulator. A login without a password the farm can use (a public key)
  gets the fallback. An actor this decoy gave a twin before, or is giving one in another
  connection (asked again when this connection got none), is answered by
  `fallback_after_twin`, across connections, and across restarts when the node's state store
  survives them (`state.kind: bus_kv`). An actor the emulator answered keeps it for
  `emulator_memory_secs` (`fallback_after_emulator`), so that it does not meet a second machine
  once a twin is free.
- **Login to the twin.** As the account the intruder used (a `DOMAIN\` part dropped), with the
  password they used. The password is in the credential event and nowhere else. The farm
  greets the twin with a captured OpenSSH client's identification and algorithms, asks for no
  agent, and sends only the environment variables the persona accepted from the client.
- **What the twin opens.** The farm asked for no agent, no X11 and no forwarding: every channel
  the twin opens towards it is refused (`open failed`), with the anomaly `twin_opened_channel`,
  and after a few the link is ended. Global requests are refused by russh (a keepalive is
  answered); they are not counted.
- **Channels.** Shell and exec, the pty with its size and modes, window changes, signals, end
  of input, stdout and stderr apart, exit status and exit signal as the twin gives them,
  back-pressure both ways. The end of the output and the exit reach the client **in the order
  the twin says them** (`ChannelWriter::eof` and `::exit` of the engine), not in the order of
  the decoy persona's close sequence. A client that closes its channel or goes away closes the twin's
  channel, and what runs there fares as the twin's own server has it. Login texts and prompts
  are the twin's; the farm adds nothing. Break requests are not passed on. Subsystems other
  than the engine's own SFTP are refused.
- **Ends.** A kill switch or a drain ends the channels without an exit status. A twin taken
  back under an open connection (its time or idle limit, a pool freeze, a switch that leaves the
  session) drops the connection as a machine that went away does: no end of channel, no status,
  no disconnect message; the summary's close reason is `twin_gone`, and the actor's next
  connection gets a fresh twin. A connection that only forwards a port to the twin keeps the
  decoy's server, and the forwarded channel ends. What passes on a session, its files and its
  forwarded channels counts as activity for the pool's idle limit.
- **Files.** SFTP and SCP are the engine's own services over the twin's SFTP subsystem, so
  attributes, owners, permissions and errors are the twin's, and uploads are written to it as
  they arrive, then given their mode and times. They are captured as without a twin
  (`rshoney.command` operations, `rshoney.file`). The engine announces what the persona lists
  (`users-groups-by-id` among it): a twin that lacks an extension fails the request.
- **Commands.** The same `rshoney.command` events as the emulator's, with
  `command.twin: true` and source `real`, basis `twin`:
  - `exec`: the command as sent, exit code or `exit_signal`, the output up to
    `capture.max_output_bytes` (`output_truncated`);
  - a shell on a terminal: one event a line, **as the shell had it at Enter** (`read:
    "screen"`): completion, history and editing are resolved. The farm follows the terminal:
    where the cursor stood when a line's first key came, and the line's text when the cursor
    leaves it; wrapped rows are joined, and a pasted multi-line command is one command. A line
    recalled from history that is longer than the screen has lost its start: what is still
    shown is reported, with `line_start_missing: true`.
    An `exec` with a pty (`ssh -t host bash`) is read the same way, and its command is
    reported too. `output` is what the terminal showed up to the next prompt;
  - **the echo decides what is a command.** A line is one only if the terminal showed what
    was typed: where it was typed, or behind the shell's prompt that drew it again (typed
    ahead of a slow command, or of the shell). A line typed with a key that edits, recalls or
    completes at a shell's prompt is only ever what the screen shows: where it was typed, or
    behind a shell's
    prompt, also one that changed with the directory or the user (`user@host:/tmp$ `,
    `root@host:~# `, `[user@host dir]$ `, `bash-5.2# `, `> `); the prompt is no part of the
    text. A prompt drawn after such a line was entered is left to a line typed behind it when
    it shows that line. A program that writes something else there after the echo leaves the
    command, with what stood there in `shown` and `disagrees: true`.
  - **hidden input is no command.** Anything else was never echoed, whatever the words around
    it (`read -s`, `stty -echo`, `getpass`, `sudo`, a masked `****`, a twin that draws what
    was not typed): a `rshoney.credential` event as the emulator's prompts give. So are
    further answers typed behind a hidden one with nothing drawn in between, and the
    credential holds what the program was given where the answer was corrected: Backspace,
    Ctrl-W and Ctrl-U apply as the terminal driver applies them (Tab and the arrows are left
    out). What a program writes on the row of such an answer is not taken for it: at the
    first column only the driver's own echo of the keys is (`^[[A` for an arrow), or what the
    shell draws of them behind its next prompt. `context` is what stood before the cursor when it was typed, empty when nothing did; `command` is the
    command line that was running, when known. `in_session`, `channel`, `twin: true`, no
    `result` (whether the machine took it is not known), the account only when the context
    names it. Nothing of it is in a command event, an argument or an anomaly, and what follows
    stays the output of the command that asked. A prompt that asks for a password is a second
    reason to take an echoed line for a secret. A secret typed where nothing stood before the
    cursor is told when the next line is, or when the channel ends;
  - **on the alternate screen** (`tmux`, `screen`, an editor, a pager) the same holds on its
    grid: what it echoed is reported as typed, with `alternate_screen: true`, up to
    `max_alternate_lines` a channel; hidden input behind some text is a credential, and hidden
    input with nothing before the cursor (the keys of an editor) is counted and its text
    withheld. So **text typed into an editor appears as command events** so marked, and keys
    typed to a pager behind its prompt as credential events;
  - lines given up unread (more than 512 waiting, an interrupt, a program that takes the
    screen over, when no later prompt says they had their chance to show), and lines with
    editing keys of which nothing was typed or read (a recall the screen did not show), are
    counted and their text withheld: the anomaly `twin_input_withheld` gives the number. What
    was typed is still in `typed_data` and in the recording. Without a terminal there is no echo to see:
    the line after `su`, `sudo -S`, or the two after `passwd`, are taken for secrets;
  - a shell without a terminal: each line of its input, without output.
  Lines over `max_commands` are counted in the anomaly `twin_commands_not_reported`.
- **A terminal that asks too much.** The client and the twin are both hostile: a few bytes can
  redraw a whole screen, and thousands of lines can be typed ahead. At most 512 lines and
  64 KiB wait to be read (past that the oldest is counted, its text withheld), a line of the
  terminal is compared with the 4 oldest (and, behind the shell's prompt, the newest), and a terminal's reader may do only the work its bytes
  earn (`reader_work`, `reader_work_per_byte`; counted in cells and bytes touched). Beyond it
  the reader stops, once, with the anomaly `twin_line_reader_stopped`: that channel's commands
  are no longer reported, what was typed is still kept and the recording is whole.
- **What was typed** on a shell channel is also one `rshoney.ssh` event: `typed_bytes`,
  `typed_truncated` and the raw bytes as the object `typed_data` (`access: credential`: a
  password typed at a prompt is in it).
- **A client that reads slowly.** All of a connection's channels on the twin share one SSH
  connection to it, and the farm's client takes the twin's messages one at a time: a channel
  whose client does not read (a stopped `ssh`, a paused `scp`) fills its buffer and then
  holds up the other channels of that connection, SFTP included, until it reads again or
  closes. A real `sshd` keeps the others going. Other connections, of the same actor too, are
  not affected.
- **Recording.** The clear text of every channel is a stream of its own
  (`ssh-twin-channel:<number>`), a child of the recorded wire stream, within the recorder's
  limits.
- **Events.** `rshoney.twin` `attached` (with `ssh_session`: `service`, `user`, `host_key`),
  `unavailable`, `detached`; the anomaly `twin_channel_refused` when a twin that took the
  login starts no program.
- **Why a connection left its twin** (`detached`, `reason`). `ssh connection ended`, followed
  by `: kill switch` or `: node shutdown` when that is what cut it. `the twin was taken back:`
  and one of `time limit`, `idle limit`, `kill switch`, `freeze`, `recorder failure`,
  `VM gone`, `node shutdown`, `withdrawn by the desired state`, or `no cause reported` when
  none reached the node in 100 ms. The words are the farm's: nothing a twin says is in them.
  A forwarded channel says `ssh direct-tcpip channel closed`, followed by the take-back when
  there was one. A virtual machine that dies is `VM gone` once the pool's health check has
  seen it; a connection that loses its link to the twin first has `ssh connection ended`.

## What one source can make a node hold

With the defaults, one connection holds at most:

- 64 MiB of upload budget (the engine persona's `limits.max_buffered_uploads`): SFTP and SCP
  captures, the `exec` input kept, and the input that command lines hold (a file being
  written by `cat`, a script read from the input). A command line that would hold more than is
  left is killed. SFTP and SCP uploads over it are accepted and left out of the capture;
- 32 MiB of file content in the telemetry queue and as much waiting to be stored
  (`capture.max_queued_bytes`);
- its copy of the actor's world: names and metadata of the tree (at most `load.max_nodes`
  objects), and the bytes of what was changed (`filesystem.load.max_bytes`, plus what it
  writes, within the filesystem's quota). Generated file content that was read is kept for the
  node, at most 64 MiB (`catalog::world::content::MAX_CACHED_BYTES`);
- the file last read over SFTP, when the session changed it (an unchanged file is shared with
  all sessions, not copied): one file, no larger than the copy holds it;
- the memory budget of each command line that is running (`command_line.limits.max_line_memory`,
  64 MiB), one a session channel, at most `max_channels` (10) of them.

With `twin_shell`, a connection also holds one SSH connection to its twin, per shell channel the
typed bytes (`max_typed_bytes`) and a bounded screen model, and uploads in the engine's upload
budget until they are stored. The twins themselves, kept ones included, are bounded by the
pool and its quotas.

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

## Sessions on the twin: verified and not

Verified in `tests/it/svc_ssh_twin.rs`:

- against **OpenSSH 10.0p1 (Debian 13) as the twin**, in a container of the lab's image
  `rshlab/openssh:10.0p1-7-deb13u4` (skipped where it is not built), with the system `ssh`,
  `sftp` and `scp` (OpenSSH_10.6p1): `exec` with input, both outputs, exit status and a
  signal; a shell on a terminal (the twin's login texts, a completed command read off the
  screen, a silent password marked); a window change; SFTP and both `scp` protocols, with
  digest, owner, mode and times checked inside the twin; the server saw the captured client's
  identification;
- against an in-process twin (this project's engine) without Docker: the fallbacks, timeouts,
  a twin that stalls, sends garbage or closes early, a wrong host key, drain, the shared twin
  with forwarding, the memory of the actor, two connections at once, a twin taken back and
  the cause its event gives, the idle limit, and whom the fake internet's record names through a kept twin's life. A twin
  hostile after the login (channels opened towards the farm, extended attributes, a terminal
  that draws what was not typed or asks for too much work) is tested where each is handled.

The line reader is tested on sessions recorded from OpenSSH with `bash` 5.2 and `dash` 0.5
(`tests/fixtures/twin/sessions/`, `PROVENANCE.md`): completion, history, Ctrl-R, editing,
wrapped lines, pastes, `less` and `vi`, password prompts. Hidden input is tested on
`bash` 5.2 in a container, with `python3`'s `getpass`, `screen` and `vim`
(`capture-hidden-input.py`), and so are corrected answers, hidden and echoed, and lines
recalled or completed ahead of the shell. The other cases of several answers in a row and of a
changed prompt are tested on streams written as `bash` draws them, and one case of each in the
Debian machine below. Other shells (`zsh`, `fish`, a Windows `cmd` over SSH), customised prompts
and `set -o vi` are not: a line their screen does not show as typed is taken for hidden input.

`a_login_ends_in_a_real_debian` (`tests/it/svc_ssh_firecracker.rs`) is the whole of it: an
unprivileged farm, the twin agent, and the Debian of `twins/debian` in a Firecracker machine. It
is skipped without KVM and a built image (its first lines say what it needs): `cargo test` does not
say anything of it. It has run on arm64 only.

Not verified: an image other than the lab's and that one, and x86_64.

## Known gaps

- The twin sees the farm's address, not the intruder's (`who`, `last`, `SSH_CONNECTION`,
  its logs).
- Password logins only: a public key login gets the fallback. A password that is not UTF-8
  cannot be used.
- A kept twin goes after `keep_secs`, or at the pool's limits: an intruder who returns later
  finds a fresh disk.
- Forwarding by itself (a decoy with `forwarding` and no `twin_shell`) shares a twin between
  the actor's channels and does not keep it.
- Port forwarding is not done by the twin's `sshd`; `forwarding` rules decide, and a
  forwarded channel alone does not count as the actor having seen the twin.
- The decoy's host keys are not the twin's (`cat /etc/ssh/*.pub` in the twin shows others):
  the image has to be given the decoy's keys.
- Without an actor key (`state.actor_key: none`) nothing is remembered across connections.
  Forwarded channels do not ask whether the actor met the emulator.
- russh does not offer the `umac` MACs of the captured client, and sends no break.
- A channel the client reads slowly holds up the others of its connection ("A client that
  reads slowly", above): an intruder can tell this from a real `sshd`. It takes russh's client
  to hand each channel its data without waiting for the slowest.
- A honeytoken read inside the twin is not seen as such; only the output shows it.
- On a terminal, what a command shows is told apart from the next prompt by what the shell
  announces (bracketed paste) or by the prompt's text; keys typed ahead of a slow command
  may have their output attributed to the line before or after.
- What is taken for an echo is what the screen shows. These cases are read wrong: a command
  interrupted by the output of a background job may be taken for hidden input (a credential
  event); a hidden answer sent whole (pasted), that a program then writes by itself before the
  next prompt, is taken for echoed (a later answer is not, when the one before it was typed
  key by key); lines sent key by key faster than the terminal answers, in a shell that does
  not draw them again behind its prompt (`dash`), are taken for hidden input; so is an answer
  sent whole to a question with a line editor of its own (`read -e -p 'name: '`) when an arrow
  moved within it; and an intruder
  who turns the echo off has the lines that follow reported as hidden input, not as commands.
- A prompt of another form than those above (`user@host ~ $ `, one without a blank) is not
  told from the line when it changes: a recalled or completed line typed ahead of it may then
  carry the prompt, or be counted, or be taken for hidden input.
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
