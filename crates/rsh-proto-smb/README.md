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
    // Optional with defaults: delete_at / rename_at (with the change time, default: delete /
    // rename), set_basic(path, BasicInfo, now) (default: accepted, not stored).
}

pub struct BasicInfo {            // FileBasicInformation as set by a client, rules applied
    pub creation_time: Option<u64>, pub last_access_time: Option<u64>,
    pub last_write_time: Option<u64>, pub change_time: Option<u64>,
    pub attributes: Option<u32>,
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
  extended-security `SESSION_SETUP_ANDX` that returns the persona's NativeOS and NativeLanMan,
  then (when the persona enables them) `ECHO`, `TREE_CONNECT_ANDX` against the persona's shares
  with the SMB2 access rules, `TREE_DISCONNECT` and `LOGOFF_ANDX`; with `files`,
  `NT_CREATE_ANDX`, `READ_ANDX`, `WRITE_ANDX`, `CLOSE`, `TRANSACTION` with
  `TRANS_TRANSACT_NMPIPE` (the pipe's RPC service answers), `TRANSACTION2` `FIND_FIRST2`,
  `FIND_NEXT2`, `QUERY_FS_INFORMATION`, `QUERY_PATH_INFORMATION`, `QUERY_FILE_INFORMATION`
  and `FIND_CLOSE2`, laid out from MS-CIFS 2.2.4–2.2.8 (fetched 2026-12) with the MS-SMB
  pass-through levels when the negotiated capabilities carry `CAP_INFOLEVEL_PASSTHRU`. Opens
  go through the SMB2 create path (same access, dispositions, statuses, events and
  filesystems; the SMB1 session is registered for its principal only, never valid for SMB2).
  Any other command gets its `command_statuses` entry or `unsupported_status`.
* SMB 3.x encryption: transform header, AES-128/256-CCM and -GCM, keys from the 3.0 and 3.1.1
  KDFs (256-bit ciphers use the full session key), nonces per `session.encryption_nonce`.
  Per-session (`session.encrypt_data`, session flag 0x0004) and per-share (share flag 0x8000)
  encryption, `RejectUnencryptedAccess` semantics with `session.reject_unencrypted`. Async
  completions and break notifications are encrypted like the open's session requires.
  AES-GMAC signing (signing algorithm 2).
* Credits: message-id window enforced when `credits.enforce_sequence_window` (also the
  `CreditCharge` of multi-credit requests); `charge_plus_requested` or clamped grants.
* Oplocks and leases (`files.oplocks`): levels II, exclusive and batch up to `max_level`; lease
  v1 and v2 (file and directory states per persona, epochs); a conflicting open breaks
  exclusive and batch oplocks to Level II and write-caching leases, a write or truncation breaks
  Level II oplocks and read leases of other opens; break notifications (oplock 24-byte, lease
  44-byte) and acknowledgements. Durable handle requests (`files.durable`: DHnQ, DH2Q with
  timeouts) granted with a batch oplock or a handle lease; reconnects answered with a persona
  status.
* A read on an empty pipe pends (interim `STATUS_PENDING`) for `rpc.empty_read_wait_ms`, up to
  `limits.max_pending_reads`; a write to the pipe completes it, CANCEL and CLOSE end it.
* SMB2/3 commands: NEGOTIATE (2.0.2 to 3.1.1, preauth integrity, encryption, compression, signing
  and raw contexts per persona), SESSION_SETUP (multi-leg, anonymous and guest decided by persona,
  signing key derivation for 2.x HMAC-SHA256 and 3.x AES-CMAC with the 3.1.1 pre-auth hash),
  LOGOFF, TREE_CONNECT/DISCONNECT (disk, IPC$, per-session-kind maximal access), CREATE
  (dispositions, MxAc and QFid contexts, `::$DATA`), CLOSE (post-query), FLUSH, READ, WRITE
  (overlay or refused), LOCK, ECHO, QUERY_DIRECTORY (info classes 1, 2, 3, 12, 37, 38; DOS
  wildcards; restart, single entry, buffer limits), QUERY_INFO (file classes 4–8, 14, 16–18, 21,
  22, 28, 34, 35; fs classes 1, 3, 4, 5, 7, 8, 11; security descriptor filtered by
  `AdditionalInformation`, READ_CONTROL required, SACL refused), SET_INFO (disposition,
  rename, end of file, basic info stored through `SmbFilesystem::set_basic`), CHANGE_NOTIFY (async interim, then cleanup or cancel), CANCEL,
  IOCTL (FSCTL_VALIDATE_NEGOTIATE_INFO, FSCTL_PIPE_TRANSCEIVE, persona status for everything else).
  Compound requests, related operations and chained file ids. Signature verification on signed
  sessions.
* Named pipes and DCE/RPC (NDR32): bind, alter context, fragmented requests and responses,
  faults. srvsvc `NetrShareEnum` (levels 0, 1), `NetrShareGetInfo` (0, 1, 1005),
  `NetrServerGetInfo` (100, 101); wkssvc `NetrWkstaGetInfo` (100). Admin levels refused per
  persona. Transcript pipes answer from recorded calls with handle translation. Native
  `lsarpc` and `samr` from `rpc.directory`: LsarOpenPolicy/2, LsarQueryInformationPolicy/2
  (levels 3, 5, 12), LsarLookupSids/2, LsarLookupNames/2, LsarClose; SamrConnect/2/4/5,
  SamrEnumerateDomainsInSamServer, SamrLookupDomainInSamServer, SamrOpenDomain,
  SamrQueryInformationDomain/2 (1, 2, 3, 12), SamrEnumerate{Users,Groups,Aliases}InDomain,
  SamrLookupNamesInDomain, SamrLookupIdsInDomain, SamrOpenUser, SamrQueryInformationUser/2
  (1, 21), SamrQueryDisplayInformation/2/3 (1, 2, 3), SamrGet(User)DomainPasswordInformation,
  SamrClose.
* Limits (all in `limits`): frame size, idle and total time, requests, compound length, sessions,
  trees, opens, auth legs, directory entries, pipe buffer, event payload bytes, pending notifies,
  pending pipe reads (`max_pending_reads`); `rpc.directory.max_lookup` and `max_handles`.

## Persona reference

YAML or JSON, `deny_unknown_fields`. Every field is wire-visible or a limit. Fields added after
the first release default to the earlier behaviour (an absent section turns a feature off). See
`tests/fixtures/illustrative-windows-file-server.yaml` for a complete example.

| Section | Controls |
|---|---|
| `identity` | NetBIOS/DNS names, domain, server GUID, boot time, clock offset, NativeOS/LanMan, srvsvc platform, version, server type, comment |
| `transport` | NetBIOS session request policy: `accept` (called names, reject code), `reject`, `close` |
| `smb1` | `upgrade_wildcard`, `upgrade_2002`, `fallback`: `close`, `error` (status), `no_dialect` or `legacy` (dialect, flags, sizes, capabilities, time zone, uid, guest action, `echo_max_count`, `tree` (tid scheme, optional support, extended response, service strings, native file system, bad uid/tid statuses), `command_statuses`, `files` (fid and sid schemes, bad-handle, invalid-level and unsupported-transaction statuses, pipe `ResourceType` and `NMPipeStatus`, search limits, entry / read-data / transaction alignments, empty pipe read status, `SMB_INFO_ALLOCATION` file-system id)) |
| `negotiate` | dialects (capabilities and max sizes per dialect), `selection` (highest_common, persona_order, client_order), security mode, security blob, server start time (`zero` or `boot`), `contexts` (ordered rules) |
| `session` | `allow_anonymous`, `guest_fallback`, final SPNEGO accept token, session id scheme, lowest dialect that signs the final SESSION_SETUP response, `encryption_nonce`, `encrypt_data`, `reject_unencrypted` |
| `tree` | tree id scheme, strict server-name checking, accepted server names |
| `shares` | name, kind, srvsvc type, remark, listed, share flags and capabilities, maximal access for anonymous/guest/authenticated (null refuses), writable, volume (label, serial, file system, sizes, sector info, object id), security descriptor, SHI1005 flags |
| `files` | file id schemes, dot entries, oplock level (fixed, when `oplocks` is absent), `oplocks` (`max_level`, `file_lease_states`, `directory_lease_states`, `send_breaks`), `durable` (`v1`, `v2`, default and max timeout, `reconnect_status`), which create contexts are answered, default stream name, alignment, mode, named-pipe open attributes |
| `pipes` | pipe names, service (srvsvc, wkssvc, generic, transcript, lsarpc, samr) and RPC interfaces accepted at bind |
| `rpc` | fragment sizes, association group, secondary address, bind rejection reasons, fault codes, referent ids, WERROR codes, admin levels, `empty_read_wait_ms`, `directory` (account, primary, DNS and builtin domains with SIDs, accounts with RIDs, kinds, names, times and flags, well-known SIDs, domain password and lockout policy, anonymous and guest access, unmapped-name style, SAMR revision, highest opnums, page size, lookup and handle limits, bad-handle fault, statuses) |
| `ioctl` | validate-negotiate policy for 3.0.x and 3.1.1 (respond, status, disconnect), per-FSCTL statuses, default status |
| `credits` | grant on negotiate, min and max grant, max outstanding |
| `status` | NT status for every failure condition the engine can hit (`lease_not_breaking`, `pending_read_closed` optional) |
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
* Encryption: a response is encrypted when its request was, or when the session or tree
  requires it; NEGOTIATE, SESSION_SETUP and TREE_CONNECT responses only when their request
  was. Refusals of unencrypted requests go out in clear. A re-authentication keeps the first
  keys.
* Oplocks and leases: conflicts are seen only between opens of one connection; a conflicting
  CREATE completes at once without waiting for the break acknowledgement; share modes do not
  break handle caching; a lease epoch moves by one per state change.
* `lsarpc` / `samr` wire choices not captured: an empty string is sent with a NULL buffer and
  `MaximumLength = Length`; unknown names map to `SidTypeUnknown`, RID 0 and domain index -1;
  enumeration contexts are indexes; display-information indexes count from 1 and the size
  fields are 0; an empty lookup succeeds; `UserAllInformation` never discloses hashes.
* SMB1 tree connect: a chained (AndX) command is not executed; `AdditionalInformation` 0 on a
  security query returns the 20-byte header only.

## Known gaps

* No SMB 3.1.1 compression (a compressed message closes the connection with an anomaly), no
  multichannel session binding (refused), no persistent handles; durable reconnects always fail
  (there is nothing to reconnect to across connections).
* Oplock and lease state is per connection; breaks never wait for acknowledgements (not done in
  this round) and other connections' opens are invisible. No directory-lease breaks on child changes.
* SMB1 files: no captured persona has a `files` section (no SMB1 file traffic captured), so the
  SMB1 layouts are checked against MS-CIFS only. Not served: AndX chains (the chained command
  is not executed), transactions split over secondary requests, `NT_TRANSACT`, the extended
  `NT_CREATE_ANDX` response (MS-SMB), `CAP_LARGE_READX`/`WRITEX` lengths, the
  `SMB_INFO_STANDARD`, `SMB_INFO_QUERY_EA_SIZE`, `SMB_INFO_VOLUME` and EA-list levels, RAP
  (`\PIPE\LANMAN`), other pipe subcommands, SET_* information, locks, OEM (non-Unicode) find
  responses (refused with `invalid_level_status`), oplocks (always level 0) and
  `LastTimeModified` on `CLOSE`. FIND resume keys are ignored (the search resumes after the
  named entry or from the last one).
* `guest_fallback` applies to every rejected non-anonymous credential.
* Idle, lifetime and pending-read timeouts use the tokio clock, not `Env`.
* RPC: only NDR32 (NDR64 is refused at bind; negotiating it needs NDR64 marshalling of every
  native service, not done). Native `lsarpc` / `samr` cover the operations
  listed above; group and alias membership (`SamrGetGroupsForUser`, `SamrGetAliasMembership`,
  `SamrGetMembersInGroup`/`Alias`), `LsarLookupSids3`/`LookupNames3`/`4`, `LsarGetUserName`
  and every other opnum fault with `fault_unimplemented`. The captured Samba persona uses
  transcripts for these pipes instead.
* The captured Samba persona has no evidence for oplock/lease grants, durable handles,
  encryption requirements, pending pipe reads or a directory: those sections stay absent
  there (today's behaviour) until captured.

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
