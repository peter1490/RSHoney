# `ftp` service (`svc-ftp`)

FTP and implicit FTPS for decoys, on the `rsh-proto-ftp` engine and an `rsh-vfs` file system.
Surfaces with protocol `ftp` (clear, `AUTH TLS` when the persona offers it) and `ftps`
(TLS from the first byte), TCP only.

## Public API

```rust
pub fn service() -> Arc<dyn Service>;          // registered by the registry behind svc-ftp
pub struct FtpService;                          // protocols ["ftp", "ftps"], Tcp
pub struct FtpInstance;                         // one per surface; FtpInstance::build(&DecoyContext)
pub mod descriptor { pub struct FtpDescriptor; pub const PERSONA_KIND: &str = "ftp-persona";
                     pub const MANIFEST_KIND: &str = "vfs-manifest"; }
pub mod vfs        { pub struct ActorFs; }      // rsh_proto_ftp::FtpFileSystem over one actor's overlay
pub mod bridge     { pub struct Bridge; pub struct FarmData; pub struct RecorderSink; ... }
```

`bridge::Bridge` is the engine's `FtpHandler`: event translation, `HoneyAuth` as the
`AuthPolicy`, the actor file system, `FarmData` (passive listeners through the node's
data-listener hook, active mode refused), `RecorderSink` (uploads into the recording) and
the TLS upgrader (persona TLS, handshake capture, recording upgrader).

## Documents it loads (all through the catalogue; reload picks changes up)

| What | Catalogue kind / name | Notes |
|---|---|---|
| service descriptor | `ftp` / `<profile name>` | required; missing or invalid: the decoy version fails to build, message names `ftp/<profile>` |
| engine persona | `ftp-persona` / `descriptor.persona` (or `by_protocol.<p>.persona`) | `rsh_proto_ftp::FtpPersona`, validated |
| file-system tree | `vfs-manifest` / `descriptor.filesystem.manifest` | `rsh_vfs::Manifest` (YAML or JSON) |
| TLS persona and certificate | surface `tls` block, else `by_protocol.<p>.tls`, else `descriptor.tls` | certificate id of the decoy persona (or catalogue certificate) |
| honey accounts | the decoy persona's `accounts` (service `ftp` or `*`) | through `HoneyAuth` |

### Service descriptor reference

Every section is required unless marked optional; unknown fields are refused.

```yaml
persona: illustrative-kestrel            # ftp-persona document: greeting, replies, FEAT, SYST,
                                         # listing formats, limits, timeouts, passive/active, TLS
by_protocol:                             # optional, per surface protocol
  ftps: { persona: other-persona, tls: { tls_persona: x, certificate: y } }
tls:                                     # optional; required for ftps surfaces without a tls
  tls_persona: illustrative-modern       # block, and when the persona has a `tls` section
  certificate: ftp
filesystem:
  manifest: illustrative-ftp-tree        # vfs-manifest document
  config: { ... }                        # rsh_vfs::VfsConfig: fs_id, world_mode, quota,
                                         # ttl, persist, new_entries, limits
  providers: { name: "template" }        # optional content providers the manifest names
data:
  any_peer: false     # true: hand data connections from any address to the engine, which
                      # then applies the persona's passive.check_peer / bad_peer
  wait_ms: 30000      # passive listener lifetime (capped by frontend.data_listeners.max_wait_ms)
  max_listeners: 16   # PASV/EPSV per session; beyond: the persona's passive.unavailable reply
capture:
  max_upload_bytes: 32768        # bytes of each upload stored in the recording
  event_queue: 1024              # engine → bus queue; overflow reported as events_dropped
  max_details_per_command: 16    # engine details folded into one command event
```

What the attacker sees comes only from the engine persona, the manifest, the TLS persona and
certificate, and the decoy persona's identity and accounts (rule R1). Build warnings (shown
by reconcile) flag: passive offered with data listeners disabled; a persona port range
outside the node's; `any_peer` with `check_peer` off; no account allowed on ftp; a persona
host name that is neither the decoy's host name nor its FQDN.

## Behaviour

- **Credentials**: every `USER`/`PASS` pair is an `rshoney.credential` (`service: ftp`,
  `mechanism: password`, `honey_account`, non-UTF-8 user names as `username_hex`); the
  decision for named accounts is `HoneyAuth`'s; anonymous names are decided by the persona's
  `anonymous` section (engine rule) and reported the same way.
- **Commands**: each is an `rshoney.line` (`protocol: ftp`, verb and argument as sent,
  `raw` with the password redacted, `reply_code`, `sequence`, `command`, `replies`,
  `line_ending`); the engine's login, TLS, passive, data-connection, listing, download,
  upload and file-system-change details are folded into the command's event
  (`listing`, `download`, `upload`, `passive`, `data_connection`, `fs_change`, `login`,
  `tls`, `active_target`).
- **Anomalies**: `rshoney.anomaly` with the engine's kind as `code` (`over_long_line`,
  `path_traversal`, `bounce_attempt`, `privileged_port`, `data_peer_mismatch`,
  `bare_lf_line_ending`, `telnet_sequence`, `auth_tls_injection`, …) and an excerpt.
- **File system**: each actor (the node's actor key, else the session) works on a
  copy-on-write overlay of the manifest tree; quotas and host-protection limits come from
  `filesystem.config`. Paths are virtual: traversal is clamped or refused by the persona's
  `paths` rules, symlinks resolve inside the tree, odd and non-UTF-8 names stay virtual.
- **Uploads** (`STOR`, `APPE`, `STOU`, with `REST`): written to the overlay (the engine caps
  the transfer at the persona's `limits.max_upload_bytes`), stored in the session recording
  up to `capture.max_upload_bytes` (`BodyRole::Upload`), and reported as `rshoney.file`
  (`origin: upload`, `via: ftp`, SHA-256 of the whole upload, object reference of the stored
  part, `mode`, `offset`, `stored_bytes`, `truncated`, `complete`). Never executed or
  interpreted. `SITE` commands outside the persona's list (`SITE EXEC`) get the persona's
  reply and are only recorded.
- **Passive mode** (`PASV`, `EPSV`): a listener from `SessionCtx::data_listeners` (see the
  data-listener section of `SERVICES.md`) with the persona's port range, the descriptor's
  wait and peer rule; the engine announces the address the persona says
  (`passive.announce`: the control connection's local address, i.e. the decoy's, or a fixed
  one). Data connections are recorded in the session as `ftp-data` streams.
- **Active mode** (`PORT`, `EPRT`, site-to-site): **never dialled**. The persona's reply to
  the command is sent (refusals for third-party or privileged targets as it says), the
  following transfer gets the persona's `cant_open` reply, and an `rshoney.anomaly`
  `active_mode_target` carries `verb`, `target`, `target_ip`, `target_port`, `foreign`,
  `privileged` and `accepted`.
- **TLS**: `AUTH TLS`/`AUTH SSL` upgrade the control connection with the TLS persona and the
  decoy's certificate; `PBSZ`/`PROT` as the persona says; protected data connections are
  upgraded the same way. Each handshake is an `rshoney.tls` event with the stored ClientHello
  (data-channel handshakes carry `channel: data`); the session summary says
  `tls_upgraded`. Implicit TLS on `ftps` surfaces before the greeting.
- **Cancellation**: `ctx.cancel` makes the engine send the persona's shutdown reply and end;
  pending listeners close and data connections fail at once.

## Verified, and not

Verified by tests (`tests/it/svc_ftp.rs`, unit tests in this directory): everything above
against the illustrative fixtures, including two descriptors answering differently, no
outbound connection for any `PORT`/`EPRT` (the test listens on the named addresses), foreign
data peers refused unless `any_peer`, listener time limit, listener and line bounds,
upload caps, cancellation, explicit and implicit TLS on control and data with a rustls
client, interoperation with the system curl (EPSV and PASV downloads, upload, active mode
refused, explicit FTPS), and arbitrary bytes on both surfaces (proptest).

Not verified against any real FTP server: the fixtures (`tests/fixtures/svc-ftp/` and the
engine's `illustrative-kestrel`/`illustrative-lumen`) are invented. No product persona is
shipped; one must be captured from a reference server before deployment.

## Known gaps

- Overlays are kept in the node's state store (`shared::overlay::StateOverlayStore`) and saved
  at the end of every session, so uploads survive a decoy rebuild and a node restart
  (`svc_ftp::uploads_survive_a_decoy_reload`); files over `persist.externalise_over` stay in
  memory only (a build warning says so). A session still open when its decoy is rebuilt has
  its last writes saved only if `persist.write_through` is on.
- File permissions of the manifest are not enforced per user (rsh-vfs actor credentials are
  not set); the persona's `writable` and anonymous `upload_dirs` rules apply.
- With `frontend.ephemeral_ports` (tests) the kernel picks passive ports, outside the
  persona's range.
- Data-channel TLS plaintext is recorded with the control wire stream as parent.
- The TLS and event-pump helpers duplicate the mail service's, which sit behind `svc-mail`.
