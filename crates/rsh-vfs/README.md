# rsh-vfs

This crate provides the virtual filesystem and the per-actor state used by every decoy
surface that exposes files: FTP and SMB shares, the emulated shell, webshell landing paths
and file-disclosure vulnerability packs (plan: `docs/02-architecture.md` §8,
`docs/03-fidelity-engine.md` §7–§8, FR-04).

- An **immutable base tree** is loaded from a YAML or JSON manifest.
- Each actor gets a **private copy-on-write overlay**. A filesystem can instead give all
  actors one shared world.
- Overlays have quotas and expiry, and they persist through a store trait.
- Every path an attacker supplies is resolved **inside** the virtual root: `..`, symbolic
  links, drive letters, stream suffixes, short names and verbatim prefixes cannot escape it.
- Errors come back as flavour-appropriate kinds that the protocol engine maps to its own
  codes.
- **Typed events** are emitted for every operation, path anomaly, honeytoken read or mint,
  and upload (with SHA-256).
- **No host filesystem access**: content lives in memory or behind `BlobStore`,
  `OverlayStore` and `ContentProvider`.

The crate depends only on `rsh-base` (for `Env`, `BoxFuture` and `TestEnv`). Time comes from
`Env`. The crate uses no randomness.

## Public API sketch

```rust
// Build once per decoy surface.
let manifest = Manifest::from_yaml(text)?;                 // or from_json
let base = Arc::new(BaseTree::from_manifest(&manifest)?);
base.verify_blobs(&*blob_store).await;                     // -> Vec<(String, BlobProblem)>
let vfs = Vfs::builder(base, config /* VfsConfig */, env /* Arc<dyn Env> */)
    .blob_store(blobs)          // Arc<dyn BlobStore>     (needed if the manifest has blobs)
    .overlay_store(store)       // Arc<dyn OverlayStore>  (default: none, state is volatile)
    .observer(observer)         // Arc<dyn VfsObserver>
    .provider("wp-config", p)   // Arc<dyn ContentProvider>, by the name the manifest uses
    .build()?;                  // BuildError::UnknownProvider if one is missing

// Per operation: who, where (cwd), what (the raw attacker string).
let actor = Actor::new(cluster_id).with_session(sid).with_creds(creds /* optional */);
let cwd: VPath = vfs.default_cwd();
vfs.chdir(&actor, &cwd, "../../etc").await?;               // -> VPath
vfs.stat(&actor, &cwd, path, follow).await?;               // -> Stat
vfs.list(&actor, &cwd, path).await?;                       // -> Vec<DirEntry>, sorted by key
vfs.read(&actor, &cwd, path, offset, len).await?;          // -> Bytes (len capped by limits)
vfs.read_link(&actor, &cwd, path).await?;                  // -> String
vfs.create(&actor, &cwd, path, CreateOptions { exclusive, truncate, mode }).await?;
vfs.write(&actor, &cwd, path, offset, data, create).await?; // -> new size
vfs.append(&actor, &cwd, path, data, create).await?;
vfs.write_file(&actor, &cwd, path, data).await?;           // create/replace + report upload
vfs.truncate(&actor, &cwd, path, size).await?;
vfs.finish_write(&actor, &cwd, path).await?;               // STOR / close: report upload now
vfs.mkdir(&actor, &cwd, path, mode).await?;
vfs.symlink(&actor, &cwd, target, link).await?;
vfs.unlink / rmdir / remove_all(&actor, &cwd, path).await?;
vfs.rename(&actor, &cwd, from, to, RenameOptions { replace }).await?;
vfs.chmod(.., Mode) / chown(.., Ownership, follow) / set_times(.., SetTimes, follow)
   / set_attributes(.., u32)
vfs.resolve_path(&actor, &cwd, path, follow).await?;       // -> VPath; vfs.display(&p)

// Lifecycle.
vfs.end_session(&actor).await?;   // reports pending uploads, persists
vfs.flush_uploads(&actor).await?; vfs.persist(&actor).await?; vfs.persist_all().await;
vfs.evict(&actor).await?;         // persist and drop from memory
vfs.sweep_expired().await;        // -> number of overlays discarded (resident and stored)
vfs.usage(&actor).await?;         // -> Usage { bytes, files, nodes }
vfs.snapshot(&actor).await?;      // -> OverlaySnapshot (what the store receives)
```

Traits for integration crates to implement (each has an in-memory implementation in this
crate):

| Trait | Methods | In-memory impl |
|---|---|---|
| `BlobStore` | `get(&Sha256) -> Option<Bytes>`, `put(Bytes) -> Sha256` | `MemoryBlobStore::new(max_bytes)` |
| `OverlayStore` | `load/save/delete(fs_id, world)`, `list(fs_id)` | `MemoryOverlayStore` (JSON-encoded, like a real backend) |
| `ContentProvider` | `generate(&GenerateRequest) -> Generated { content, minted }` | `TemplateProvider` (`{{world}}`, `{{actor}}`, `{{path}}`) |
| `VfsObserver` | `on_event(&VfsEvent)` (synchronous; queue and return) | `NullObserver`, `CollectingObserver` |
| `ActorStateStore` | `get/put(ttl)/delete(ns, actor, key)`, `list(ns, actor)`; `get_json`/`put_json` helpers | `MemoryActorState::new(env, StateLimits)` |

All futures are `rsh_base::BoxFuture`.

## Manifest (the base layer descriptor)

```yaml
# UNVERIFIED example; see tests/fixtures/illustrative-*.yaml
rules:                      # PathRules: everything an attacker could fingerprint about paths
  flavor: unix              # unix | windows
  case_sensitive: true      # false: case-preserving, case-insensitive lookups and collisions
  dotdot: physical          # physical (POSIX, after symlinks) | lexical (Win32) | reject
  max_component_len: 255    # bytes (unix) / UTF-16 units (windows)
  max_path_len: 4096
  max_depth: 64             # also bounds memory and recursion
  max_symlink_hops: 40
  drives: []                # windows: e.g. [C]; empty = share addressed without drive
  reserved_names: []        # windows: CON, NUL, COM1, ...
  reserved_names_with_extension: false   # windows: is CON.txt reserved too?
  strip_trailing_dots_spaces: false      # windows: Win32 "a.txt. " -> "a.txt"
  strip_default_stream: false            # windows: accept and strip "::$DATA"
  short_names: false        # windows: generate and accept 8.3 names
  dir_link_count: subdirs_plus_two       # subdirs_plus_two | one
  block_size: 4096
defaults:                   # metadata of entries that do not say otherwise
  file_mode: "0644"         # octal string or integer
  dir_mode: "0755"
  symlink_mode: "0777"
  uid: 0
  gid: 0
  owner: root               # optional names
  group: root
  file_attributes: []       # windows: list of names (readonly, hidden, system, archive, ...) or integer
  dir_attributes: []
  mtime: "2024-01-15T08:00:00Z"   # RFC 3339 or integer seconds
  dir_size: 4096
  first_inode: 2
entries:
  - { path: /etc/hostname, type: file, content: { inline: "web01\n" } }
  - { path: /var/backups/db.sql, type: file, content: { blob: { sha256: "<hex>", size: 78 } } }
  - path: /var/www/html/wp-config.php
    type: file
    mode: "0640"
    owner: www-data
    content: { generated: { provider: wp-config, params: { db: wordpress } } }
    honeytoken: { id: ht-wpconfig, kind: db_password }
  - { path: /bin/sh, type: symlink, target: bash }
  - { path: /tmp, type: dir, mode: "1777" }
```

- `content` is exactly one of `inline` (UTF-8), `inline_base64`, `blob` (digest and size,
  fetched from the `BlobStore` on first read; `verify_blobs` checks the store at load time),
  or `generated` (a named provider, called once per world, with the result cached and
  persisted).
- Entries can also set `uid`, `gid`, `owner`, `group`, `attributes`, `atime`, `ctime`,
  `btime`, `inode`, `short_name` (Windows) and `size` (directories). Missing parent
  directories are created with the directory defaults.
- Loading rejects paths that are duplicates or collide by case (on case-insensitive
  filesystems), entries under a file, invalid names and reserved names.

## Configuration (`VfsConfig`, per filesystem instance, serde)

| Field | Meaning |
|---|---|
| `fs_id` | Identifies the surface. Keys stored overlays and appears in every event. |
| `world_mode` | `private` (an overlay per actor, the default posture) or `shared` (one world, actors see each other's leftovers). |
| `read_only` | Every modification fails with `ReadOnlyFilesystem`. |
| `quota` | `max_bytes`, `max_files`, `max_file_size`, `max_nodes`, and the error each one reports (`no_space`, `quota_exceeded`, `file_too_large`), so the persona picks ENOSPC, EDQUOT or "disk full". |
| `ttl` | `idle_secs` and `max_age_secs` (optional). An expired overlay is discarded on next access or by `sweep_expired`, and `OverlayExpired` is emitted. |
| `persist` | `write_through` (save after mutations, rate-limited by `min_interval_secs`) and `externalise_over` (files above this size go to the blob store, referenced by digest). |
| `new_entries` | `umask`, default modes, owner and group for actors without credentials, attributes of new entries, and `modify_attributes` (for example the archive bit set on write). |
| `limits` | Host protection: `max_input_path_bytes`, `max_read_len`, `max_generated_size`, `max_generated_cache_bytes`, `blob_cache_bytes`, `max_resident_worlds` (LRU eviction with persistence), `max_symlink_target_len`. |

There are no built-in defaults for fingerprintable values: the persona or the decoy
descriptor supplies them all (rule R1).

## Semantics

- **Overlay.** Overlayfs-style. A write copies the base file up. A delete leaves a whiteout
  only where the base has the entry. If a directory is deleted and then recreated, the new
  one is opaque and no longer shows the base directory's contents. A renamed base directory
  keeps showing its base contents. Metadata changes copy up only the node. Unchanged base
  content is never duplicated, in memory or in snapshots.
- **Resolution.** A relative path resolves against `cwd`. `..` follows `rules.dotdot`.
  Climbing above the root or a drive root is clamped there (as the kernel does) and reported
  as `TraversalAboveRoot`. Absolute symlink targets are re-rooted at the virtual root, and
  hops are bounded (`TooManySymlinks`).
- **Windows parsing.**
  - Accepted: `\` and `/` separators, drive letters, drive-relative paths (`C:foo`), and the
    `\\?\`, `\\.\` and `\??\` prefixes when followed by a drive.
  - Refused with `InvalidName`: UNC paths, alternate streams (`name:stream`), and the
    forbidden characters `<>:"|?*` plus control characters.
  - Normalised: `::$DATA` is stripped, trailing dots and spaces are removed, reserved device
    names are refused with `ReservedName`, and 8.3 short names are accepted for lookup and
    reported as an anomaly.
- **Errors (`VfsError`).** When an intermediate component is missing, both flavours return
  `ParentNotFound`. When an intermediate component is a file, Unix returns `NotADirectory`
  and Windows returns `ParentNotFound` ("path not found"). When the target of `list`,
  `chdir` or `rmdir` is a file, both flavours return `NotADirectory`. The remaining kinds
  are `NotFound`, `AlreadyExists`, `IsADirectory`, `DirectoryNotEmpty`, `PermissionDenied`,
  `NotPermitted`, `NoSpace`, `QuotaExceeded`, `FileTooLarge`, `NameTooLong`, `PathTooLong`,
  `InvalidName`, `ReservedName`, `NoSuchDrive`, `TooManySymlinks`, `InvalidArgument`,
  `Busy` (root or drive root), `ReadOnlyFilesystem` and `Io` (store or provider failure).
  The persona maps each kind to a protocol code.
- **Permissions.** These checks apply only when `Actor.creds` is set:
  - Unix: owner, group and other bits; root bypasses them. Sticky directories return
    `NotPermitted`. Only the owner or root may `chmod`, only root may give a file away, and
    an owner may change the group to one of their own.
  - Windows: the `READONLY` attribute blocks writes and deletes.
- **Quotas.** A write that would exceed a quota is rejected whole, with no partial write.
  Deletions always succeed, even on a full overlay.
- **Uploads.** One `Upload { path, sha256, size, created }` event is emitted per finished
  write: on `finish_write`, `write_file` or `end_session`, before an overwrite or delete, and
  at eviction or expiry. A file the actor never changed is not reported.
- **Honeytokens.** Reading a file with `honeytoken` set emits `HoneytokenRead` with the
  actor, path, offset and length. A generated file emits `HoneytokenMinted` once per world,
  with the provider's per-actor secrets. `stat` and `list` trigger generation, so the sizes
  they report are exact.
- **Persistence.** Snapshots are flat (a parent index instead of nesting), so decoders hit
  no recursion limit. They are versioned, and restore checks them against the base tree and
  the limits. If a snapshot is inconsistent, `OverlayRestoreFailed` is emitted and the actor
  starts from the base. If loading fails, the world is never saved over the stored state, so
  a store outage cannot erase evidence.

## Hostile input

The crate contains no `unwrap`, `expect`, unchecked indexing or unchecked arithmetic on
input-derived values. Memory is bounded by the path length and depth limits, the quotas,
`max_nodes`, the cache limits and `max_resident_worlds`. Raw paths appear in events
truncated to `max_input_path_bytes`.

Property tests cover the following:
- Arbitrary operation sequences on arbitrary, tricky and structured paths, for both flavours.
  The checks are: no panic, never outside the root, and the overlay's invariants hold.
- Arbitrary manifests.
- A model test: random operation sequences, with restarts in between, compared against a
  plain in-memory tree.

## What is verified and what is not

**Not verified against a real system.** Every value in the fixtures and every error choice
was written from documentation knowledge, not captured from a reference system:
- Windows normalisation order: reserved names vs stream suffix vs trailing dots, `..`
  followed by spaces, and `\\?\` handling.
- The 8.3 algorithm. Only the `~n` form is implemented: there is no hash form after `~4`,
  and the character set is simplified.
- Case folding uses Unicode simple uppercase, not the NTFS `$UpCase` table.
- Windows renames that replace a directory return `PermissionDenied`.
- A trailing separator on a Windows file path returns `InvalidName`.
- Listing order is by key (sorted), not ext4 hash order or NTFS collation.
- Directory `nlink`, size and blocks follow the descriptor's rules.

Fixtures: `tests/fixtures/illustrative-unix.yaml` and `illustrative-windows.yaml` are
illustrative only and begin with the UNVERIFIED comment. Real personas must come from
captures (the fidelity loop in `docs/03-fidelity-engine.md`).

## Known gaps

This round added hard links (`Vfs::link`, `type: hardlink` manifest entries sharing an
inode with an earlier file), open handles (`Vfs::open` → `FileHandle`, `read_at`,
`write_at`, `set_len`, `stat_handle`, `close`; content survives rename and delete while a
handle is open), named alternate data streams (`PathRules::alternate_streams`, Windows only:
`name:stream[:$DATA]`, `Vfs::list_streams`, manifest `streams:`), and per-actor quotas in
shared mode (`VfsConfig::actor_quota`). None of these has dedicated tests yet; existing
tests were only adapted to compile. Remaining gaps:

- Handles do not survive eviction or idle/max-age expiry (the world is reloaded with a new
  epoch and old handles get `InvalidArgument`); worlds with open handles are never evicted
  automatically. Handles are not persisted in snapshots.
- A read-only open of an overlay-owned file promotes it to a shared inode (cheap, but it
  shows in snapshots as a link entry). A base-file handle's link count is not updated when
  the file disappears inside a removed directory.
- Per-actor quotas charge content, nodes and streams to the creator, and content moves to
  the last writer; copy-ups of base files and whiteouts are not charged to anyone.
- Streams on directories are not supported (writes `InvalidName`, reads `NotFound`); stream
  names are not listed by `list`, only by `list_streams`; `::$DATA` remains the unnamed
  stream.
- `Vfs::link` follows a symbolic link in the source (Windows `CreateHardLink`, Linux
  `link(2)` with `AT_SYMLINK_FOLLOW`); linking a directory is refused.
- ACLs and security descriptors are stored opaquely (`Metadata::security`,
  `Vfs::security`/`set_security`, header checks only): permission checks still use `mode`
  and the read-only attribute, and base-tree manifests cannot seed them.
- `atime` updates on read follow `VfsConfig::atime` (`never` by default, `relatime`,
  `strict`); listings and `stat` do not update it, and the update is skipped when the node
  quota refuses the copy-up.
- Blob reads happen while holding the world's lock (correct, but serialises one world's
  readers during a blob-store fetch).
- Restore is all-or-nothing unless `persist.partial_restore` is set; then entries that fail
  validation (and everything below a dropped directory) are left out and reported in
  `OverlayPartiallyRestored`. A snapshot of another version, filesystem or world is always
  refused.
- No cross-node locking: the same world must be served by one node at a time (sticky
  routing).
- Names are `&str`. Protocol engines decode non-UTF-8 names (for example SMB OEM code pages
  or raw FTP bytes) before calling, and record the raw bytes themselves.
- `remove_all` checks permissions only on the parent of the root it removes.
- Every public async method returns a `Send` future; `fs.rs` holds a compile-time guard
  (`_assert_send_futures`) so `cargo check` catches a regression.

## Tests

```
cd crates/rsh-vfs && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```

| File | Covers |
|---|---|
| `tests/overlay.rs` | COW isolation between actors, whiteouts, opaque directories, rename semantics, symlinks, metadata and listings, Unix permissions, read-only mode, offsets and truncation, uploads, one typed event per operation |
| `tests/traversal.rs` | Unix and Windows trick tables (`..` clamping, symlink escapes and loops, drive-relative paths, `::$DATA`, trailing dots and spaces, `\\?\`, UNC, device paths, reserved names, streams, short names) with expected errors and anomalies; proptests on op sequences for both flavours; manifest parser fuzzing |
| `tests/windows.rs` | Case-insensitive collisions and case preservation, case-duplicate manifests rejected, short names, read-only attribute and rename rules, FILETIME round trip, directory-op error kinds |
| `tests/quota_ttl.rs` | Byte, file, file-size and node quotas with configured errors (both flavours, shared world), idle and max-age expiry with `TestEnv`, sweep, resident-world eviction and restore |
| `tests/persistence.rs` | Identical state after restart, write-through and minimum interval, blob externalisation, corrupt snapshot falls back to base, deep trees, an unreachable store never overwrites saved state, flat serialisable snapshot |
| `tests/honeytoken.rs` | Read notifications with byte ranges, renamed vs modified tokens, per-actor minting stable across restarts, shared world mints once, `::$DATA` reads, missing provider, blob verification |
| `tests/model.rs` | Model-based proptests (private and shared) with restarts |
