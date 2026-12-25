# `smb` service

SMB2/3 file server decoy for the farm node, backed by `rsh-proto-smb`. Feature `svc-windows`,
protocols `smb` and `netbios-ssn` over TCP. The engine does the protocol; this service supplies
what a decoy needs around it: personas from the catalogue, NTLM/SPNEGO through the decoy's honey
accounts, file shares backed by `rsh-vfs` with a private overlay per actor, captured uploads,
honeytokens and telemetry.

## Public API

```rust
pub fn service() -> Arc<dyn Service>;                         // registry entry
pub struct SmbService;                                        // name "smb"
pub struct SmbInstance;                                       // one surface of one decoy version
impl SmbInstance { pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String>; }
pub mod descriptor { SmbDescriptor, ShareSpec, ListingOrder, ErrorMap, FsErrorKind, ServiceLimits,
                     PERSONA_KIND = "smb-persona", MANIFEST_KIND = "vfs-manifest" }
pub const DESCRIPTOR_KIND: &str = "smb";
```

`common` (crate-private) holds the pieces the RDP service shares: descriptor loading, the NTLM
factory, the bounded engine-to-bus bridge, the per-session event budget, credential, anomaly
and object helpers.

## Descriptor reference

`descriptor("smb", <profile name>)`, YAML or JSON, unknown fields refused. Annotated example
(the test fixture `tests/fixtures/svc-windows/illustrative-smb-service.yaml`):

```yaml
persona: illustrative-smb-persona-a     # descriptor kind smb-persona (rsh_proto_smb::SmbPersona):
                                        # dialects, security mode, GUID, blob, shares and their
                                        # access per session kind, pipes, statuses, engine limits
ntlm_persona: illustrative-ntlm-fs-store  # catalogue ntlm_personas: SESSION_SETUP challenges
shares:                                 # one entry per reachable disk share of the persona
  Public:
    manifest: illustrative-share-public # descriptor kind vfs-manifest: windows flavour, drives: []
    config: { ... }                     # rsh_vfs::VfsConfig: world_mode (private|shared),
                                        # read_only, quota (+ which error each quota gives),
                                        # actor_quota (shared worlds: what each actor may
                                        # add; ignored in private mode, with a warning),
                                        # ttl, persist, new_entries, host-protection limits
                                        # (limits.max_open_handles bounds open files)
    providers: {}                       # content providers the manifest names (templates)
    alternate_streams: false            # default false: keep the manifest's rules;
                                        # true: clients may create, write, read and list
                                        # NTFS named streams (`name:stream`)
    listing: name                       # name (default): sorted, ignoring case; creation:
                                        # manifest order, then the order entries were created
homes:                                  # optional, one ShareSpec as above: the home shares of a
  manifest: illustrative-share-empty    # persona with `homes` (Samba [homes]). Each persona
  config: { ... }                       # account that accepts smb, and the guest name when
                                        # anonymous or guest sessions have a home, gets its own
                                        # world (`fs_id` suffixed with the name)
errors:                                 # VFS errors with no single SMB meaning -> engine error
  invalid_name: not_found               # one of: not_found, path_not_found, not_a_directory,
  reserved_name: not_found              #   is_a_directory, already_exists, not_empty,
  name_too_long: not_found              #   access_denied, read_only, no_space, io
  path_too_long: path_not_found         # (each engine error maps to a status of the persona's
  no_such_drive: path_not_found         #  status table)
  too_many_symlinks: not_found
  invalid_argument: access_denied
  busy: access_denied
  not_permitted: access_denied
  quota_exceeded: no_space
  file_too_large: no_space
  io: io
limits:                                 # bounds around the engine, invisible to clients
  event_queue: 1024                     # engine events queued; past it dropped and counted
  max_events: 2000                      # events per session; past it dropped and counted
  kept_events: 100                      # optional: of those, kept for each kind of what the
                                        # client did (default: max_events / 20; at most / 5)
  max_stored_file_bytes: 262144         # bytes of one written file kept in the recording
  max_stored_files: 16                  # written files stored per session
```

Build rules (a failed rule refuses the decoy version with a message naming the document):
the descriptor, the engine persona, the NTLM persona and every manifest must exist and parse;
the persona must validate; every share of the descriptor must be a disk share of the persona;
every disk share some session kind may reach (any non-null `access`) must have a filesystem;
`homes` needs a persona with home shares.
Warnings (reported by `--check`): a persona with home shares and no `homes` (connecting one
fails); no account accepts `smb` while anonymous and guest are off;
the persona's NetBIOS name is not the decoy persona's host name; a writable share on a
read-only filesystem; an `actor_quota` on a private world.

**Open files are rsh-vfs handles.** A file the engine opens at `CREATE` is opened in the
actor's overlay, read-only (a mere open never copies a base file up); its first write or
truncation reopens it for writing. Reads, writes and truncations of the open go through the
handle, so a file renamed or deleted while open stays readable and writable through it, and
a file deleted on close is still read back for the recording. The handle is closed when the
engine reports the open closed (`CLOSE`, tree disconnect, logoff), when the engine refuses the
`CREATE` it was opened for, and at the end of the connection for every open the engine never
closed (connection lost, cancelled). The world's `limits.max_open_handles` bounds them; past
it, or with a handle rsh-vfs no longer knows (world evicted), the path is used as before.
The `rshoney.file` event of a written file is emitted at close exactly as before: the path
is read back first, the handle only when the path no longer names the file.

**What connections see of each other** (`scopes.rs`). The engine applies share modes, oplocks,
leases, byte-range locks and change notifications between the connections of one
`rsh_proto_smb::CachingScope`. The scope follows the files. When every share of the surface is
a `shared` world (home shares included), all its connections are in one scope. When any share
is `private` (an overlay per actor), each actor has a scope of its own: two connections of one
source meet, two sources do not, so a directory watch never tells one the names another
created. A scope lasts as long as a connection holds it. Share modes are enforced only when
the engine persona sets `status.sharing_violation`; the captured Samba persona does not.

**Path depth.** An engine persona with `files.path_limits` bounds a path by its bytes, so each
share's filesystem is widened to them: length `max_parent_bytes + max_name_bytes + 2`, depth
half of `max_parent_bytes` up to 2,049 levels, what the captured Samba takes (a manifest that
sets more keeps its own, up to the same 2,049; above that the build fails). Without
`path_limits` the manifest's `rules` stand.

`rsh-vfs` walks a tree by recursion, and 2,049 levels take about 1.7 MiB of stack in an
unoptimised build, where a worker thread has 2 MiB. The sessions of a decoy with a share
deeper than 512 levels therefore run on a runtime of their own with 8 MiB per thread, and its
filesystems are freed on such a thread (`deep.rs`). The runtime is started by the first such
decoy (2 to 8 threads) and lasts as long as the process.

**Content from a world** (`SERVICES.md`). `shares.<name>.world` adds file trees and logs of
the persona's world to a share; `homes.world` gives each account its own home trees of it (at
most 256 accounts); `world_shares` makes one disk share per share tree that
`spec.world.roots` selects (at most 64), with the persona settings of the share `like`:

```yaml
# UNVERIFIED example
world_shares:
  like: Public
  remark: "{name}"            # the share's remark
  path: ""                    # what srvsvc reports; empty: that of `like`
  spec:                       # as in `shares`
    manifest: <vfs-manifest>
    world: { roots: [file_trees] }
    config: { ... }           # the tree's name is added to `fs_id`
```

A share the persona or `shares` already names wins over a world tree of the same name.

Limits come from documents, never from code: frame size, compound depth, sessions, trees, opens,
directory entries, pipe buffers, connection lifetime and idle time from the engine persona's
`limits`; written bytes, files and size of one file from the share's `config.quota`; read
chunk and path lengths from `config.limits` and the manifest's rules (widened as above).

## Events

| Dataset | When | Content |
|---|---|---|
| `rshoney.smb` `NEGOTIATE` | SMB2 negotiate | dialects offered, dialect selected, client GUID, signing required, capabilities, client start time, contexts (type and hex), request hex (first 1 KiB), `request_object` (the stored request) |
| `rshoney.smb` `SMB1_NEGOTIATE`, `SMB1_SESSION_SETUP`, `NETBIOS_SESSION_REQUEST` | SMB1 and port-139 material | dialect strings, outcome, native OS and LAN manager, NetBIOS names |
| `rshoney.credential` | every authentication attempt | user, domain, workstation, NTLM scheme, response material in cracking-tool form, result, principal, `honey_account`, `outcome` (anonymous/guest/authenticated/rejected), `wrapper` (ntlm/spnego), `signing`; failed exchanges with `failure` |
| `rshoney.smb` `TREE_CONNECT` | every tree connect | share, UNC as sent, server name, accepted, status |
| `rshoney.smb` `CREATE`, `READ`, `WRITE`, `QUERY_DIRECTORY`, `SET_INFO`, `CLOSE`, `IOCTL` | file activity | share, path, status (hex NTSTATUS), access, disposition, offsets, lengths, first 64 bytes written; repeated operations on one path reported once |
| `rshoney.smb` `LOCK` | first byte-range lock request per file and status (an unlock that also succeeds is not shown again) | share, path, status, number of ranges, the first 16 ranges |
| `rshoney.smb` `CREATE` (`pipe`), `RPC_BIND`, `RPC` | named pipes | pipe, interfaces, operation (`NetrShareEnum`…), level and arguments, result |
| `rshoney.file` | close of a file the client wrote | name, path, size, SHA-256 of the whole content, `rshoney.artifact` (origin `upload`, via `smb`, stored object) |
| `rshoney.honeytoken` | first open and first read of a manifest honey file per session | token id and kind, value hash, `planted_in` `smb:\\share\path`, access |
| `rshoney.anomaly` | engine anomalies; VFS path anomalies (`vfs_path`) | code, detail, excerpt hex |
| `rshoney.smb` `SESSION_SUMMARY` | end of the connection | sessions (account used), shares, files opened, bytes, requests, anomalies, end reason; also a recording note `smb_summary` |

Written content is stored in the recording (`BodyRole::Upload`) and never executed or
interpreted. Attacker paths reach only the virtual filesystem: the engine refuses `.`/`..`,
leading separators, streams other than `::$DATA` (unless the share keeps streams), forbidden characters, long components and
deep paths; the VFS applies the manifest's reserved names, trailing dot and space stripping,
length and depth limits. A UNC path naming another server is answered from the local shares.
The service names no socket, file or process API (tested).

## Verified and not verified

Verified by tests (raw SMB2 client built byte by byte, real NTLMv2 from `rsh-proto-ntlm`'s
client): negotiate answers from the persona and two personas answer differently; NTLMv2 honey
login, wrong password and unknown account all emit credential events; anonymous access per
share; listings, reads, honeytokens; writes stay in the actor's overlay and are stored; hostile
paths stay inside the share; descriptor limits; srvsvc share enumeration; cancellation; arbitrary
bytes (proptest) end every session. A file held unshared is refused to the next connection of
the same source until the holder's connection ends, and another source sees neither the file nor
the hold. Locks, leases and notifications between connections are tested in the engine's crate,
not through the farm.

macOS `smbutil` (a real client) runs when installed; the test skips when it cannot reach the
decoy. Against the honey account it negotiates SMB 3.1.1, completes NTLMv2 (the decoy's signed
SESSION_SETUP answer is accepted) and tree-connects `IPC$`. It then disconnects before opening
`srvsvc`, so `smbutil view` lists nothing. Its guest login and `-a` anonymous login are refused
too. Both failures happen inside `rsh-proto-smb`, not in this service, and are not diagnosed.

**The captured Samba 4.22.11 persona** (`tests/it/svc_smb_captured.rs`) is served through the
farm and compared with the engine alone over the same documents: the 115 corpus probes (frames
and how the connection ends, random and clock values zeroed) and, logged in as both accounts,
the tree connect, listing and content of every share. All are equal. This is not a comparison with
Samba: no answer of the reference was kept, and the persona values are themselves marked
UNVERIFIED in the engine's `PROVENANCE.md`. The share trees are copied from the reference's
Dockerfile; allocation sizes and file ids are not compared.

Not verified against a real Windows server: every fixture (`illustrative-*`) is written from
documentation and memory; the error map choices (which status a reserved name or a quota gives)
are plausible, not observed. No Windows, Samba or impacket client was run against the service.

## Gaps

* Overlays are kept in the node's state store (`shared::overlay::StateOverlayStore`) and saved
  at the end of every session, so a decoy rebuild or a node restart keeps what an actor wrote
  (`svc_windows::written_files_survive_a_decoy_reload`). Files over a share's
  `persist.externalise_over` stay in memory only (a build warning says so). A session still
  open when its decoy is rebuilt has its last writes saved only if `persist.write_through`
  is on.
* Signed and encrypted sessions are the engine's: SMB3 encryption is not supported by the
  engine (transform headers are anomalies).
* Directory change notifications, oplocks/leases, byte-range locks and DFS referrals are what
  the engine offers (status answers from the persona).
* The deep-share runtime (above) is a way round the recursion in `rsh-vfs`; an iterative walk
  and drop there would make it unnecessary. FTP and SSH put no cap on a manifest's
  `rules.max_depth`: a manifest that sets thousands of levels there can overflow a worker.
* On a surface with both `private` and `shared` shares, two actors read and write the same
  files of a `shared` one but do not see each other's locks, share modes or notifications.
* Status names in events are hex codes, not `STATUS_*` names.
* macOS `smbutil` share listing and anonymous logon fail in the engine (see above).
* Handles are matched to engine opens by share and path (the engine's filesystem trait has
  no open identifier): two opens of one file share the newest handle for reads and writes;
  a rename moves every handle of the renamed path; the handles of a `CREATE` are kept only
  when the engine's `CREATE` event (emitted in order, synchronously) reports success. An
  `rsh-proto-smb` open/close hook carrying the open's identity would remove the matching.
