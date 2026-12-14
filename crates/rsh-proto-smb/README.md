# rsh-proto-smb

SMB2/3 server engine for internal file-server decoys (use case UC3, workflow W3). A workstation
or an attacker's tool connects, negotiates, logs on, lists shares, walks directories and reads
files. The engine answers from a persona and a virtual filesystem and reports everything it sees
as typed events.

* Everything an attacker could fingerprint comes from `SmbPersona` (rule R1): dialects and how
  one is selected, server GUID, capabilities, sizes, security mode and blob, 3.1.1 negotiate
  contexts (order, values, what to do when nothing matches), clock offset and boot time, SMB1
  handling, NetBIOS session handling, share list, access masks, volume information, identifier
  schemes, RPC answers, IOCTL answers, credits and the NT status of each failure.
* File content comes from a caller-supplied `SmbFilesystem`. The host filesystem is never touched.
  `MemFs` is an in-memory implementation with an optional write overlay.
* Authentication tokens go to `rsh_base::TokenExchangeFactory`. The engine never parses NTLM. It
  only checks whether a token starts with `NTLMSSP\0` (raw NTLM) or not (SPNEGO).
* Time and randomness come only from `rsh_base::Env`. The crate never binds or listens.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: ConnInfo,
    persona: Arc<SmbPersona>,
    handler: Arc<dyn SmbHandler>,
    env: Arc<dyn Env>,
) -> Result<SmbSummary, SmbError>;

pub trait SmbHandler: Send + Sync + 'static {
    fn event(&self, conn: &ConnInfo, event: SmbEvent);            // every event, in order
    fn token_exchange(&self) -> &dyn TokenExchangeFactory;          // SESSION_SETUP tokens
    fn filesystem(&self, share: &str, session: &SessionPrincipal)
        -> Option<Arc<dyn SmbFilesystem>>;                          // None => bad_network_name
}

// Ready-made handler: one auth factory, one filesystem per share, events to a closure.
BasicHandler::new(auth).with_share("Public", fs).with_sink(Arc::new(|conn, ev| { .. }));

pub trait SmbFilesystem: Send + Sync + 'static {   // all methods return BoxFuture
    fn stat(&self, path: &SmbPath) -> Result<FileMeta, FsError>;
    fn open(&self, path: &SmbPath, intent: OpenIntent) -> Result<FileMeta, FsError>; // default: stat
    fn list(&self, dir: &SmbPath, limit: usize) -> Result<Vec<FileMeta>, FsError>;
    fn read(&self, path: &SmbPath, offset: u64, len: u32) -> Result<Bytes, FsError>;
    fn writable(&self) -> bool;                                                       // default false
    // Optional, default Err(ReadOnly): create, write, set_len, delete, rename.
}

let fs = MemFs::new(FileTimes::all(ft), first_file_id).with_writes(max_file_size);
fs.add_dir("Plans", times)?;
fs.add_file("Procedures\\Ouverture caisse.docx", bytes, times)?;
```

`SmbPersona::validate()` runs at the start of every connection and refuses inconsistent personas
with `SmbError::Persona`. `filetime_from_unix` and `filetime` convert times to FILETIME.

### Events (`SmbEvent`, serde tag `event`)

`NetbiosSession`, `Smb1Negotiate` (dialect strings, outcome, raw), `Smb1SessionSetup` (NativeOS,
NativeLanMan, capabilities), `Negotiate` (dialects, security mode, capabilities, client GUID,
contexts, selected dialect, raw request bytes for fingerprinting), `Authentication` (credential as
`CapturedCredential`, decision, outcome anonymous/guest/authenticated/rejected, signing),
`AuthenticationFailed`, `Logoff`, `TreeConnect`/`TreeDisconnect`, `FileOpen` (path, access,
disposition, action, status), `FileRead` (offset, requested, returned), `FileWrite` (offset, length,
accepted, status, first `max_event_bytes` of data), `FileModify` (delete, rename, truncate,
set-info), `FileClose` (bytes read and written), `DirectoryList` (pattern, info class, entries),
`QueryInfo`, `PipeOpen`, `RpcBind`, `RpcCall` (interface, opnum, operation, detail, WERROR),
`Ioctl`, `Anomaly` (kind, command, detail, bounded raw bytes). `SmbSummary` closes the connection
with dialect, client GUID, sessions, shares, counters and an `EndReason`.

## What is implemented

* Transport: direct TCP (4-byte header) and NetBIOS session service (session request accepted for
  persona names, refused with a persona error code, or closed; keepalives).
* SMB1: multi-protocol negotiate upgraded to SMB2 (`SMB 2.???` gives 0x02FF, `SMB 2.002` gives
  0x0202), or refused (close or NT status), or a legacy answer: `NT LM 0.12` negotiate and
  extended-security `SESSION_SETUP_ANDX` that returns the persona's NativeOS and NativeLanMan.
* SMB2/3 commands: NEGOTIATE (2.0.2 to 3.1.1, preauth integrity, encryption, compression, signing
  and raw contexts per persona), SESSION_SETUP (multi-leg, anonymous and guest decided by persona,
  signing key derivation for 2.x HMAC-SHA256 and 3.x AES-CMAC with the 3.1.1 pre-auth hash),
  LOGOFF, TREE_CONNECT/DISCONNECT (disk, IPC$, per-session-kind maximal access), CREATE
  (dispositions, MxAc and QFid contexts, `::$DATA`), CLOSE (post-query), FLUSH, READ, WRITE
  (overlay or refused), LOCK, ECHO, QUERY_DIRECTORY (info classes 1, 2, 3, 12, 37, 38; DOS
  wildcards; restart, single entry, buffer limits), QUERY_INFO (file classes 4–8, 14, 16–18, 21,
  22, 28, 34, 35; fs classes 1, 3, 4, 5, 7, 8, 11; security descriptor), SET_INFO (disposition,
  rename, end of file, basic), CHANGE_NOTIFY (async interim, then cleanup or cancel), CANCEL,
  IOCTL (FSCTL_VALIDATE_NEGOTIATE_INFO, FSCTL_PIPE_TRANSCEIVE, persona status for everything else).
  Compound requests, related operations and chained file ids. Signature verification on signed
  sessions.
* Named pipes and DCE/RPC (NDR32): bind, alter context, fragmented requests and responses,
  faults. srvsvc `NetrShareEnum` (levels 0, 1), `NetrShareGetInfo` (0, 1, 1005),
  `NetrServerGetInfo` (100, 101); wkssvc `NetrWkstaGetInfo` (100). Admin levels refused per
  persona.
* Limits (all in `limits`): frame size, idle and total time, requests, compound length, sessions,
  trees, opens, auth legs, directory entries, pipe buffer, event payload bytes, pending notifies.

## Persona reference

YAML or JSON, `deny_unknown_fields`, no defaults. Every field is wire-visible or a limit. See
`tests/fixtures/illustrative-windows-file-server.yaml` for a complete example.

| Section | Controls |
|---|---|
| `identity` | NetBIOS/DNS names, domain, server GUID, boot time, clock offset, NativeOS/LanMan, srvsvc platform, version, server type, comment |
| `transport` | NetBIOS session request policy: `accept` (called names, reject code), `reject`, `close` |
| `smb1` | `upgrade_wildcard`, `upgrade_2002`, `fallback`: `close`, `error` (status) or `legacy` (dialect, flags, sizes, capabilities, time zone, uid, guest action) |
| `negotiate` | dialects (capabilities and max sizes per dialect), `selection` (highest_common, persona_order, client_order), security mode, security blob, server start time (`zero` or `boot`), `contexts` (ordered rules) |
| `session` | `allow_anonymous`, `guest_fallback`, final SPNEGO accept token, session id scheme, lowest dialect that signs the final SESSION_SETUP response |
| `tree` | tree id scheme, strict server-name checking, accepted server names |
| `shares` | name, kind, srvsvc type, remark, listed, share flags and capabilities, maximal access for anonymous/guest/authenticated (null refuses), writable, volume (label, serial, file system, sizes, sector info, object id), security descriptor, SHI1005 flags |
| `files` | file id schemes, dot entries, oplock level, which create contexts are answered, default stream name, alignment, mode, named-pipe open attributes |
| `pipes` | pipe names, service (srvsvc, wkssvc, generic) and RPC interfaces accepted at bind |
| `rpc` | fragment sizes, association group, secondary address, bind rejection reasons, fault codes, referent ids, WERROR codes, admin levels |
| `ioctl` | validate-negotiate policy for 3.0.x and 3.1.1 (respond, status, disconnect), per-FSCTL statuses, default status |
| `credits` | grant on negotiate, min and max grant, max outstanding |
| `status` | NT status for every failure condition the engine can hit |
| `limits` | see above |

## Verified against a real system, and what is not

Verified, with `tests/docker_smbclient.rs` and Samba's `smbclient` 4.21.9 (image
`rsh-proto-smb-smbclient:1`, built from `tests/docker/Dockerfile`):

* Anonymous logon, share enumeration over srvsvc (`smbclient -L`), directory listing, file read.
* Honey-account logon through SPNEGO/NTLMSSP with signing required by the client, on SMB 3.1.1
  (AES-CMAC, pre-auth hash KDF), 3.0 (AES-CMAC) and 2.1 (HMAC-SHA256). The client verified the
  engine's signatures and the engine verified the client's. Rejected credentials give
  `NT_STATUS_LOGON_FAILURE`.

The NTLMSSP side of those tests is a test double, not `rsh-proto-ntlm`. Crypto primitives are
checked against RFC 4493 (AES-CMAC) and RFC 4231 (HMAC-SHA256) vectors.

**Not verified against a reference Windows server.** The persona fixture is illustrative and
written from memory (`UNVERIFIED` header). In particular these are assumptions, and they must be
replaced by captures before a persona is deployed:

* Every value in the fixture: security blob, capability bits, context order, credit grants, share
  remarks, access masks, volume and sector information, security descriptor, RPC fault codes and
  referent ids, IOCTL statuses, status table.
* Field-level layouts that clients do not check: reserved bytes, padding content, response
  alignment in compounds, the order of directory entries (the engine keeps the filesystem's
  order; `MemFs` sorts by upper-cased name), the 8-byte alignment of the last directory entry.
* Which responses Windows signs (the engine signs every response to a signed request, and the
  final SESSION_SETUP response from `sign_final_response_min_dialect`).
* Timing: the engine answers as fast as it can. Response delays are not modelled.

## Known gaps

* No SMB 3.x encryption (transform header) or compression. A message using either closes the
  connection with an anomaly. A persona that advertises a cipher to a client that requires
  encryption will fail visibly; set encryption `on_no_common: omit` and leave the cipher list
  empty if that matters.
* No AES-GMAC signing (signing algorithm 2), no multichannel session binding (refused), no
  durable or persistent handles, no leases. CREATE reports the persona's fixed `oplock_level`
  whatever the client asked for, and no oplock break is ever sent.
* Credits are granted but the message-id window is not enforced.
* SMB1 beyond negotiate and session setup is answered with the persona's `unsupported_status`.
* Security descriptors are returned whole; `AdditionalInformation` does not filter them.
* SET_INFO basic information is accepted but not stored. Rename and delete need a writable
  filesystem.
* A read on a pipe with nothing queued returns the persona's `pipe_empty` status at once instead
  of pending.
* `guest_fallback` applies to every rejected non-anonymous credential.
* Idle and lifetime timeouts use the tokio clock, not `Env`.
* RPC: only NDR32; srvsvc and wkssvc opnums listed above. lsarpc and samr binds are accepted
  (when listed in the persona) but every call faults with `fault_unimplemented`.

## Tests

```
cd crates/rsh-proto-smb
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# Optional, once, with network access, for the real-client test:
docker build -t rsh-proto-smb-smbclient:1 tests/docker
```

* `src/**` unit tests: crypto vectors, KDF, pre-auth chain, wire readers, path parsing and
  wildcards, info-class layouts, negotiate and create context parsing, NDR strings, RPC
  fragmentation, srvsvc bind and share enumeration known answers, NetBIOS names, SMB1 dialects.
* `tests/engine.rs`: packet-level known-answer tests for every command over an in-memory stream,
  with an independent client (its own encoders, KDF, CMAC and pre-auth hash).
* `tests/proptest.rs`: arbitrary bytes, arbitrary SMB2 bodies after a valid session, mutated
  replays (bit flips, extreme words, truncation, duplication, deletion) of recorded valid
  anonymous and signed sessions, NetBIOS and SMB1 noise. Asserts no panic, termination after the
  client goes away, and bounded event payloads.
* `tests/docker_smbclient.rs`: the real-client tests above. Skips with a message when Docker or
  the image is missing. Containers are named `rsh-proto-smb-e2e-*`, run with `--rm` and 128 MB.
