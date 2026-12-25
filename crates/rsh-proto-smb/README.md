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
    // Optional: account_exists(username, domain) (default: unknown),
    fn caching_scope(&self, conn: &ConnInfo) -> Option<Arc<CachingScope>>;   // default None
    // the services and registry behind svcctl and winreg (default: a MemHost per connection),
    fn host(&self, conn: &ConnInfo) -> Option<Arc<dyn SmbHost>>;
    // and the start of a service: Some(status) answers it, None leaves it to the persona.
    fn start_service<'a>(&'a self, conn: &'a ConnInfo, start: &'a ServiceStart)
        -> BoxFuture<'a, Option<u32>>;
}

pub struct CachingScope;                       // new(), connections(), locked_files(); see below

pub trait SmbHost: Send + Sync + Debug {       // never runs or touches anything
    fn services(&self) -> Vec<Service>;
    fn service(&self, name: &str) -> Option<Service>;
    fn put_service(&self, service: Service) -> Result<(), HostFull>;
    fn remove_service(&self, name: &str) -> bool;
    fn key(&self, path: &str) -> Option<KeyInfo>;                   // "HKLM\\SOFTWARE\\..."
    fn create_key(&self, path: &str, class: &str) -> Result<bool, HostFull>;   // true: existed
    fn delete_key(&self, path: &str) -> bool;
    fn set_value(&self, path: &str, value: RegValue) -> Result<(), HostFull>;
    fn delete_value(&self, path: &str, name: &str) -> bool;
    fn record_upload(&self, upload: Upload);                        // files clients wrote
    fn uploads(&self) -> Vec<Upload>;
}
MemHost::new(persona.rpc.services.as_ref(), persona.rpc.registry.as_ref(), persona.rpc.host_limits)

// Ready-made handler: one auth factory, one filesystem per share, events to a closure.
BasicHandler::new(auth).with_share("Public", fs).with_sink(Arc::new(|conn, ev| { .. }));
// .with_host(Arc::new(MemHost::new(..))): what one client creates stays for the next

pub trait SmbFilesystem: Send + Sync + 'static {   // all methods return BoxFuture
    fn stat(&self, path: &SmbPath) -> Result<FileMeta, FsError>;
    fn open(&self, path: &SmbPath, intent: OpenIntent) -> Result<FileMeta, FsError>; // default: stat
    fn list(&self, dir: &SmbPath, limit: usize) -> Result<Vec<FileMeta>, FsError>;
    fn read(&self, path: &SmbPath, offset: u64, len: u32) -> Result<Bytes, FsError>;
    fn writable(&self) -> bool;                                                       // default false
    // Optional, default Err(ReadOnly): create, write, set_len, delete, rename.
    // Optional with defaults: delete_at / rename_at (with the change time, default: delete /
    // rename), set_basic(path, BasicInfo, now) (default: accepted, not stored).

    // Operations on an open: each takes an OpenId and by default calls the path form above,
    // ignoring the id. open_as, create_as, stat_open, list_open, read_open, write_open,
    // set_len_open, set_basic_open, rename_open, delete_open, and:
    fn close(&self, open: OpenId);            // exactly once per open_as, after FileClose

    // Hard links (default: none, `FileLinkInformation` is refused).
    fn has_hard_links(&self) -> bool;         // default false
    fn hard_link(&self, from: &SmbPath, to: &SmbPath, replace: bool, now: u64)
        -> Result<(), FsError>;
    fn link_count(&self, path: &SmbPath) -> Result<u32, FsError>;            // default 1

    // Alternate data streams (default: none, names with a stream are refused).
    fn has_streams(&self) -> bool;            // default false
    fn streams(&self, path: &SmbPath) -> Result<Vec<StreamInfo>, FsError>;   // named ones
}

pub struct OpenId(pub u64);                   // unique within the caching scope, never reused
pub struct StreamInfo { pub name: String, pub size: u64, pub allocation_size: u64 }

pub struct BasicInfo {            // FileBasicInformation as set by a client, rules applied
    pub creation_time: Option<u64>, pub last_access_time: Option<u64>,
    pub last_write_time: Option<u64>, pub change_time: Option<u64>,
    pub attributes: Option<u32>,
}

let fs = MemFs::new(FileTimes::all(ft), first_file_id).with_writes(max_file_size)
    .with_streams();                                          // optional
fs.add_dir("Plans", times)?;
fs.add_file("Procedures\\Ouverture caisse.docx", bytes, times)?;
```

**Open identity.** Every `CREATE` of a file or directory gets an `OpenId`, unique among the
opens of the connections that share a `CachingScope` (of the connection, without one). The
engine passes it to the `*_open` methods for all later work on that open (SMB1 `FID`s
included) and puts it in `FileOpen`, `FileRead`, `FileWrite`, `FileClose` and (when the change
came through an open) `FileModify`, so a filesystem keeps one handle per open without matching
paths. `close` runs for failed creates too, and when the connection ends or its task is
dropped. A durable open that the scope keeps stays open: a reconnect takes the same `OpenId`
and path (its `FileOpen` event reports them), and one that expires, is broken by another open,
is pushed out or dies with the scope is closed then, with its `FileClose` sent to the handler
of the connection that left it (so a handler can receive events after its connection ended).

**Alternate data streams.** With `has_streams()` true, a `CREATE` of `file:stream[:$DATA]`
reaches the filesystem as a path whose last component is `file:stream`; the filesystem decides
what exists and what a create or delete of it does. `FILE_STREAM_INFORMATION` lists the
unnamed stream (files) and then `streams()`; `dir::$DATA` is refused; `:newname` renames a
stream. `MemFs::with_streams` implements all of it.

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
set-info, sparse, zero data with the offset and length the client gave), `FileClose` (bytes read and written), `DirectoryList` (pattern, info class, entries),
`QueryInfo`, `PipeOpen`, `RpcBind`, `RpcCall` (interface, opnum, operation, detail, WERROR),
`ServiceConfig` (create or change: name, display name, type, start type, account, the whole
command line, uploaded files it names, status), `ServiceControl` (start, stop, control, delete),
`ServiceCredential` (the password given with a service, a `CapturedCredential`), `RegistryChange`
(create or delete key, set or delete value, with the data), `RegistrySave` (key and target path),
`Ioctl`, `Lock` (one per `LOCK` or `LOCKING_ANDX` request on a file: open, path, number of ranges, the first of them
with offset, length and flags, as many as `max_event_bytes` holds, and the final status; a request
that waits is reported when it ends, one that still waits when its connection goes as cancelled),
`Anomaly` (kind, command, detail, bounded raw bytes). `SmbSummary` closes the connection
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
* SMB 3.1.1 compression, receive side only, and only when the persona has a `compression`
  negotiate context: chained and unchained transform headers (MS-SMB2 2.2.42), LZNT1, plain
  LZ77, LZ77+Huffman (MS-XCA) and `Pattern_V1`, also inside an encrypted message. The declared
  size is checked before anything is decompressed (MS-SMB2 3.3.5.2.1.2, and never above
  `limits.max_frame_bytes`); no decompressor writes more than that. Refused messages close the
  connection with a `compressed_message` anomaly. The chained flag is announced only to a
  client that offered it. Replies are sent uncompressed. LZ4 (5) blocks are decompressed with
  the safe decoder of `lz4_flex` (MIT).
* Credits: message-id window enforced when `credits.enforce_sequence_window` (also the
  `CreditCharge` of multi-credit requests); `charge_plus_requested` or clamped grants.
* Oplocks and leases (`files.oplocks`): levels II, exclusive and batch up to `max_level`; lease
  v1 and v2 (file and directory states per persona, epochs); a conflicting open breaks
  exclusive and batch oplocks to Level II and write-caching leases; an open that supersedes or
  overwrites breaks everything to none; a write breaks every Level II oplock (the writer's own
  too) and the other read leases; a write that lands while a break is unacknowledged is
  remembered and breaks what is left afterwards; a rename or deletion through an open first asks
  the other leases of the file for handle caching; a change in a directory ends its directory
  leases. Which attribute-only opens are granted or disturbed nothing, and what a lease holder's
  own oplock request gets, follow the persona. Break notifications (oplock 24-byte, lease
  44-byte) and acknowledgements. Durable handles (`files.durable`: DHnQ, DH2Q with timeouts)
  granted with a batch oplock or a handle lease; a reconnect (DHnC, DH2C) takes the open back
  from the `CachingScope` it was left in: for the same user, and an open under a lease only
  from the same `ClientGuid`, with the same lease key and under the same name. An open marked
  for deletion is not kept, nor (`files.durable.drops_locked_opens`) one holding byte-range
  locks. Every open of a connection that ends and is not kept is closed and reported.
* Across connections: those for which `SmbHandler::caching_scope` returns the same
  `Arc<CachingScope>` break each other's oplocks and leases, see each other's share modes and
  byte-range locks, and are told of each other's changes
  (default: none does; `BasicHandler::with_caching_scope`). A lease with the same key from the
  same `ClientGuid` is the same lease. The reply to the request that caused a break is held
  until the other connections have written their notifications, at most
  `limits.break_delivery_ms` (default 500); a connection that does not answer in that time is
  not waited for again until it takes a break up. A scope names files by share and path, so
  its connections must see the same files.
* Share modes (when `status.sharing_violation` is set): an open whose access another open does
  not share, or that does not share what another open does, is refused (MS-FSA 2.1.5.1.2),
  before anything is truncated; a holder with a batch oplock or handle lease is told first and
  may close. SMB1 `DELETE`, `RENAME` and `DELETE_DIRECTORY` by path respect them too.
* Waiting for acknowledgements (`files.oplocks.ack_timeout_ms` above 0): an SMB2 `CREATE` that
  is alone or last in its frame and causes a break that must be acknowledged answers
  `STATUS_PENDING` and completes after the acknowledgement or `CLOSE`, share modes checked
  again. `CANCEL` ends it, and so do the end of its session, tree and connection: it is
  answered `STATUS_CANCELLED` before the `LOGOFF` or `TREE_DISCONNECT` response (as Samba
  4.23.14 does) and reported as a refused `FileOpen`. A break not acknowledged in time takes the
  caching away. At most `limits.max_waiting_creates` (default 32) wait per connection. Other
  requests do not wait.
* A read on an empty pipe pends (interim `STATUS_PENDING`) for `rpc.empty_read_wait_ms`, up to
  `limits.max_pending_reads`; a write to the pipe completes it, CANCEL and CLOSE end it.
* Signing: which responses are signed, the signing key of anonymous and guest sessions, what a
  refusal, an ECHO, an unsigned TREE_CONNECT and a signed request on an unknown session get
  follow the persona (`session.*`).
* SMB2/3 commands: NEGOTIATE (2.0.2 to 3.1.1, preauth integrity, encryption, compression, signing
  and raw contexts per persona), SESSION_SETUP (multi-leg, anonymous and guest decided by persona,
  signing key derivation for 2.x HMAC-SHA256 and 3.x AES-CMAC with the 3.1.1 pre-auth hash),
  LOGOFF, TREE_CONNECT/DISCONNECT (disk, IPC$, per-session-kind maximal access), CREATE
  (dispositions, MxAc and QFid contexts, `::$DATA`, `MAXIMUM_ALLOWED`), CLOSE (post-query),
  FLUSH, READ, WRITE
  (overlay or refused), LOCK, ECHO, QUERY_DIRECTORY (info classes 1, 2, 3, 12, 37, 38; DOS
  wildcards; restart, single entry, buffer limits), QUERY_INFO (file classes 4–8, 14, 16–18, 21,
  22, 28, 34, 35, and with `files.query` 9, 13, 15, 19, 20; fs classes 1, 3, 4, 5, 7, 8, 11;
  security descriptor filtered by `AdditionalInformation`, READ_CONTROL required, SACL
  refused), SET_INFO (disposition, rename, end of file, basic info stored through
  `SmbFilesystem::set_basic`; with their persona sections also hard links, extended attributes
  and security descriptors), CHANGE_NOTIFY
  (async interim, then what changed, cleanup or cancel), CANCEL,
  IOCTL (FSCTL_VALIDATE_NEGOTIATE_INFO, FSCTL_PIPE_TRANSCEIVE, the file and interface codes of
  `ioctl.files` and `ioctl.network_interface`, a persona status for everything else).
  Compound requests, related operations and chained file ids. Signature verification on signed
  sessions.
* Named pipes and DCE/RPC (NDR32): bind, alter context, fragmented requests and responses,
  faults. srvsvc `NetrShareEnum` (levels 0, 1, 2) and, with `rpc.share_enum`, levels 501 and
  502, the resume handle and `NetrShareEnumSticky`; `NetrShareGetInfo` (0, 1, 2, 502, 1005,
  and 501 with `share_enum`),
  `NetrServerGetInfo` (100, 101, 102), `NetrSessionEnum`, `NetrServerDiskEnum`,
  `NetrRemoteTOD`, and `NetrConnectionEnum` / `NetrFileEnum` with their persona statuses; wkssvc
  `NetrWkstaGetInfo` (100) and `NetrWkstaUserEnum` with its persona status. Admin levels refused
  per persona. Transcript pipes answer from recorded calls with handle translation. Native
  `lsarpc` and `samr` from `rpc.directory`: LsarOpenPolicy/2, LsarQueryInformationPolicy/2
  (levels 3, 5, 12), LsarLookupSids/2, LsarLookupNames/2/3, LsarGetUserName, LsarClose;
  SamrConnect/2/4/5, SamrOpenGroup, SamrOpenAlias, SamrGetMembersInGroup,
  SamrGetMembersInAlias, SamrGetGroupsForUser, SamrGetAliasMembership,
  SamrEnumerateDomainsInSamServer, SamrLookupDomainInSamServer, SamrOpenDomain,
  SamrQueryInformationDomain/2 (1, 2, 3, 12), SamrEnumerate{Users,Groups,Aliases}InDomain,
  SamrLookupNamesInDomain, SamrLookupIdsInDomain, SamrOpenUser, SamrQueryInformationUser/2
  (1, 21), SamrQueryDisplayInformation/2/3 (1, 2, 3), SamrGet(User)DomainPasswordInformation,
  SamrClose. LsarLookupSids3 and LsarLookupNames4 are decoded, reported and refused.
  With `rpc.directory.privileges`: LsarEnumeratePrivileges, LsarLookupPrivilegeValue and
  DisplayName, LsarEnumerateAccountRights, LsarOpenAccount,
  LsarEnumeratePrivilegesAccount, LsarGetSystemAccessAccount and LsarQuerySecurityObject;
  with `samr_write_refusal`: SamrCreateUser2InDomain and SamrSetInformationUser2, refused
  with the name asked for in the event. `policy_access` and `privileges.account_access`
  refuse opens that ask for more than they grant.
  Membership, LsarGetUserName, LsarLookupNames3 and the netlogon-only refusal are each off
  unless `rpc.directory` has them (`membership`, `get_user_name`, `lookup_names3`,
  `netlogon_lookups`).
* `svcctl` (MS-SCMR) from `rpc.services` and `winreg` (MS-RRP) from `rpc.registry`, over an
  `SmbHost`. **Simulated only: nothing is started, run, saved to disk or connected to.**
  `svcctl`: open manager and service, close, create, start, control, delete, query status (also
  `Ex`), query and change configuration (also `QueryServiceConfig2` levels 1 and 2), enumerate
  services and dependents, display and key names (locking the database is not served). `winreg`: the predefined
  keys, open, create, close, flush, query information and values, enumerate keys and values, set
  and delete values, delete keys, save a key, get the version. Every other opnum is faulted
  (`rpc.fault_op_range` above `max_opnum`, else `fault_unimplemented`; `faults` overrides).
  - Rights: a principal listed in `rpc.administrators` (compared without case with the
    principal the auth policy accepted) gets the `administrator` masks, another authenticated
    session `user`, the rest `anonymous`; a call asks for the right MS-SCMR or MS-RRP requires
    on its handle, and an open that asks beyond the mask is refused.
  - Passwords of `RCreateServiceW` and `RChangeServiceConfigW` are decrypted with the session's
    application key (MS-LSAD 5.1.2); what does not decrypt is recorded as it came.
  - A command line is linked to the files clients wrote (`uploaded`): by the share's
    `path` (`C:\Windows\x.exe`), a UNC path, or through `path_variables` (`%systemroot%`).
  - A start is offered to `SmbHandler::start_service` first; else the service's `start_status`,
    else `start.foreign_status` for a service a client created or changed, else success. A
    handler that takes longer than `start.handler_wait_ms` answers `codes.request_timeout`.
  - What clients add is bounded by `rpc.host_limits` (services, keys, values, bytes, uploads),
    handles per pipe by `max_handles`, buffers a client asks for at 256 KiB.
* SMB1 names and set-information: `CREATE_DIRECTORY`, `DELETE_DIRECTORY`, `DELETE` (with a
  pattern in the last component), `RENAME`, `CHECK_DIRECTORY`, `QUERY_INFORMATION`, `FLUSH`,
  `TRANSACTION2` `SET_PATH_INFORMATION` (basic, allocation, end of file) and
  `SET_FILE_INFORMATION` (basic, disposition, rename, allocation, end of file).
* SMB1 message signing (MS-CIFS 3.1.4.1) once an authenticated session asks for it or the
  persona requires it; a wrong signature is refused with `access_denied` and recorded.
* SMB1 `AndX` chains (`andx_chains`): each command sees the `UID`, `TID` and `FID` of those
  before it, the answer is one message that ends at the first error, at most
  `limits.max_compound` commands, offsets forward only. `ECHO` and `NT_TRANSACT` are not run as
  follow-ons.
* SMB1 transactions split over secondary requests (`files.max_transaction_bytes`, which bounds
  the bytes held for all pending ones; at most `max_mpx_count` and 64 pend). A secondary of
  another transaction command (as the MS17-010 exploits send) ends the transaction and is
  recorded.
* SMB1 `NT_TRANSACT` (`files.nt_transact`): `QUERY_SECURITY_DESC` with the access rules of SMB2,
  `SET_SECURITY_DESC` refused and recorded, `IOCTL` with the statuses of `ioctl`.
* SMB1 `LOCKING_ANDX` (`files.locking`): answered, every lock granted and none kept; the ranges
  are reported as a `Lock` event (flags as in SMB2).
* File server behaviour, each switched on by its persona section (absent: the earlier, simpler
  behaviour):
  - Byte-range locks (`files.byte_range_locks`, with `status.invalid_lock_range`): shared and
    exclusive locks kept per file, across the connections of a `CachingScope`; every range a
    request names is taken, or none;
    `LOCK_NOT_GRANTED`, `FILE_LOCK_CONFLICT` on reads and writes, `RANGE_NOT_LOCKED`; a lock
    that waits answers `STATUS_PENDING` and can be cancelled. Locks and waiting requests go
    with their file when it is renamed. Without the section `LOCK` is only checked, when
    `status.invalid_lock_range` is set, and no range is kept.
  - `CREATE` checks (`files.create`): impersonation level, reserved options, option
    combinations, context lengths, delete-on-close, read-only files, stored and echoed
    attributes, `.` and `..` in names.
  - `QUERY_INFO` (`files.query`, `files.alternate_name`): access per class, file-system classes
    2, 6 and 8, file classes 9 and 15, 8.3 names, short-buffer and unknown-type statuses,
    security descriptors per share root, directory and file.
  - Hard links (`files.hard_links`), extended attributes (`files.extended_attributes`) and
    security descriptors with their access checks (`files.security`): what a client sets is kept
    beside the filesystem for the connections of a `CachingScope` and read back; a filesystem
    keeps hard links itself (`SmbFilesystem::has_hard_links`, `hard_link`, `link_count`; `MemFs`
    does).
  - `files.directory_temporary_name`: a new directory is told to watches of its parent under a
    temporary name that is then renamed, and that name counts against the name limit.
  - `CHANGE_NOTIFY` (`files.notify`): changes made by any connection of the scope (create,
    write, truncate, attributes, rename, move, delete, link), filtered by the request's filter and
    tree flag; the watched directory going away; `STATUS_NOTIFY_ENUM_DIR` when the answer does
    not fit or records were dropped. What is kept is bounded in records and in bytes (names are
    as long as the client made them): per watched handle (`limits.max_notify_records`,
    `max_notify_bytes_per_watch`, 256 KiB), per connection (`max_notify_bytes`, 4 MiB) and in
    what other requests reported that the connection has not taken up yet
    (`max_notify_backlog_bytes`, 4 MiB). One copy of a name is shared by the watches that see it.
    `delayed_write_ms` tells the write time again that long after the first write of a handle.
  - Name lengths (`files.path_limits`, bytes of UTF-8): a last component over `max_name_bytes`
    is `OBJECT_NAME_INVALID`, a parent path over `max_parent_bytes` is `OBJECT_PATH_NOT_FOUND`,
    for `CREATE`, rename targets and SMB1 paths. The Samba persona has the reference's 255 and
    4095, and then those bytes bound the depth too (2,049 names of one letter, as the reference
    took). Without it only the engine's limits apply (255 UTF-16 units a component, 128
    components, so up to 97 KB of UTF-8). A filesystem may have a depth limit of its own.
  - Search patterns (`files.search`): separators refused, `*.*` needing a period, mangled 8.3
    names matching. `status.empty_search_pattern` refuses an empty pattern.
  - `SET_INFO` (`files.set_info`): statuses of bad buffers, unserved classes and other
    information types, rename targets parsed like `CREATE` names.
  - `IOCTL` (`ioctl.files`): object id, sparse, allocated ranges, zero data, compression state,
    resume key and server-side copy with its limits; a resume key is good in the session that
    asked for it. A copy is reported as one `FileRead` and one `FileWrite` event however many
    pieces it names (first offsets, total lengths, first bytes, the status it ended with). One
    request zeroes at most `limits.max_zero_bytes` (64 MiB) inside a file.
    `ioctl.network_interface` lists one interface with the address the client reached.
  - `tree.bare_share_names`: a tree path may be just a share name, and every bad path is
    `BAD_NETWORK_NAME`.
  `status.open_by_file_id` refuses what it names.
* For every persona, sections or none: the interim answer of a request that waits
  (`CHANGE_NOTIFY`, a `CREATE` waiting for a break, a pipe `READ`, `LOCK`) carries
  `rpc.interim_pad` in its error body (0 by default); `QUERY_INFO` reports `DeletePending`
  once a disposition marked the file (`FILE_DELETE_ON_CLOSE` of the `CREATE` marks nothing
  until the close).
* Limits (all in `limits`): frame size, idle and total time, requests, compound length, sessions,
  trees, opens, auth legs, directory entries, pipe buffer, event payload bytes, pending notifies,
  queued notify records and bytes, bytes zeroed by one request, byte-range locks held and
  waiting, pending pipe reads (`max_pending_reads`); `rpc.directory.max_lookup` and
  `max_handles`.

## Persona reference

YAML or JSON, `deny_unknown_fields`. Every field is wire-visible or a limit. Fields added after
the first release default to the earlier behaviour (an absent section turns a feature off). See
`tests/fixtures/illustrative-windows-file-server.yaml` for a complete example.

| Section | Controls |
|---|---|
| `identity` | NetBIOS/DNS names, domain, server GUID, boot time, clock offset, NativeOS/LanMan, srvsvc platform, version, server type, comment |
| `transport` | NetBIOS session request policy: `accept` (called names, reject code), `reject`, `close` |
| `smb1` | `upgrade_wildcard`, `upgrade_2002`, `fallback`: `close`, `error` (status), `no_dialect` or `legacy` (dialect, flags, sizes, capabilities, time zone, uid, guest action, `echo_max_count`, `tree` (tid scheme, optional support, extended response, service strings, native file system, bad uid/tid statuses), `command_statuses`, `files` (fid and sid schemes, bad-handle, invalid-level and unsupported-transaction statuses, pipe `ResourceType` and `NMPipeStatus`, search limits, entry / read-data / transaction alignments, empty pipe read status, `SMB_INFO_ALLOCATION` file-system id, `max_transaction_bytes`, `nt_transact`, `locking`, `pipe_time`, `delete_share_access`, `delete_wildcard_status`, `find_search_attributes`), `andx_chains`, `andx_offset_zero`, `chain_tree_connect_padded`) |
| `negotiate` | dialects (capabilities and max sizes per dialect), `selection` (highest_common, persona_order, client_order), security mode, security blob, server start time (`zero` or `boot`), `contexts` (ordered rules) |
| `session` | `allow_anonymous`, `guest_fallback`, final SPNEGO accept token, session id scheme, lowest dialect that signs the final SESSION_SETUP response, what anonymous, guest and unknown sessions answer (`unauthenticated_zero_key`, `sign_signature_errors`, `echo_checks_signing`, `tree_connect_signed_min_dialect`, `unknown_session_echoes_signature` and the statuses of odd requests), `encryption_nonce`, `encrypt_data`, `reject_unencrypted` |
| `tree` | tree id scheme, strict server-name checking, accepted server names, `bare_share_names` |
| `compound` | `pads_last_response`, `related_flag_echoed`, `only_tree_commands_carry_the_tree` (absent: the earlier layout of compound replies) |
| `shares` | name, kind, srvsvc type, remark, listed, share flags and capabilities, maximal access for anonymous/guest/authenticated (null refuses), writable, volume (label, serial, file system, sizes, sector info, object id), security descriptor (`security_descriptor`, `directory_security_descriptor`, `root_security_descriptor`), SHI1005 flags |
| `homes` | the fields of a share with `path_template`, the guest's name and path, `list_position`, `other_accounts` (what another account's home answers), `root_descriptor_account` (whose home the root descriptor was taken from: other accounts of `files.security` get their own SID and primary group in its place) and `section_name` (another share name that connects the session's home) |
| `files` | file id schemes, dot entries, oplock level (fixed, when `oplocks` is absent), `oplocks` (`max_level`, `file_lease_states`, `directory_lease_states`, `send_breaks`, `ack_timeout_ms` and the grant rules), `hard_links`, `extended_attributes` (with `high_byte_sort_length`, how names with bytes above 0x7F sort), `security` (accounts with SIDs and groups, statuses, `create_descriptor_invalid_status`, what read-only strips), `directory_temporary_name` (template, pid range), `create_context_order`, `durable` (`v1`, `v2`, default and max timeout, `reconnect_status`, `duplicate_create_guid_status`), which create contexts are answered, default stream name, alignment, mode, named-pipe open attributes, `trim_empty_buffers`, `flush_needs_write`, `pipe_flush_status`, `directory_write_status`, and the sections `byte_range_locks`, `path_limits`, `create` (with `directory_refused_attributes`, `trailing_separator_status`, `allocation_size_reported`, `replace_applies_eas`, `type_before_collision`, `share_access_after_lookup`, `supersede_replaces_attributes`, `dot_files_hidden`), `query`, `alternate_name`, `notify` (with what each change reports: `unchanged_silent`, `sparse_changed`, `allocation_set`, `allocation_shrunk`, `creation_time_set`, `basic_below`), `search` (with `pattern_per_request`, `nul_status`), `set_info` (with `unmark_without_delete`, `pending_directory_has_no_links`, `rename_checks_names_first`, `read_only_rename_status`, `rename_onto_directory`, the attributes a first write and a rename add, `negative_times_are_latest`, `directory_bit_on_file_ignored`); `durable.other_user_status` and `drops_locked_opens`, `security.empty_dacl_keeps` and the accounts' `uid` (see above) |
| `pipes` | pipe names, service (srvsvc, wkssvc, generic, transcript, lsarpc, samr, svcctl, winreg) and RPC interfaces accepted at bind |
| `rpc` | fragment sizes, association group, secondary address, bind rejection reasons, `rebind_nak`, fault codes, referent ids, WERROR codes, admin levels, `share_level_2`, `share_enum` (`sticky`, `resume`, `level_501`, `level_502_uses`, `level_501_missing_werror`), `server_info_102`, `session_enum_status`, `server_disks`, `connection_enum`, `file_enum`, `wksta_user_enum`, `remote_tod`, `empty_read_wait_ms`, `directory` (account, primary, DNS and builtin domains with SIDs, accounts with RIDs, kinds, names, times and flags, well-known SIDs, domain password and lockout policy, anonymous and guest access, unmapped-name style, SAMR revision, highest opnums, page size, lookup and handle limits, bad-handle fault, statuses, `numbered_sid_domains` (domains whose SIDs are named by their number), `domain_info.modified_count_is_time`, `membership` (group attributes; the members themselves are each account's `members` RIDs or `member_sids`), accounts' `unnamed`, `null_home_drive`, `get_user_name`, `lookup_names3`, `netlogon_lookups` (a status or a fault), `policy_access`, `samr_write_refusal`, `privileges` (the list with LUIDs and display names, how many are enumerated, the accounts and their privileges, `system_access`, `account_access`, `policy_security`)) |
| `rpc.administrators` | principals with administrator rights in `svcctl` and `winreg` |
| `rpc.services` | highest opnum and faulted ones, handle attributes, bad-handle fault, handles per pipe, `codes` (`stop_inactive: 0` answers success), `manager_access` and `service_access` per role, database names, default account, whether `pcbBytesNeeded` echoes the buffer size, whether enumeration ignores its filters, `path_variables`, `start` (foreign status, running controls, handler wait), `services` (name, display name, types, start type, error control, command line, account, state, exit code, controls, pid, group, dependencies, description, start status) |
| `rpc.registry` | highest opnum and faulted ones, handles, bad-handle fault, version, how name lengths count (`max_subkey_length`, `max_value_name_length`), security descriptor length, `codes`, predefined keys that open, `access` per role, `save_status`, `sorted_subkeys`, `keys` (path, class, values, `user_access`) |
| `rpc.host_limits` | bounds of what clients add (optional, has defaults) |
| `ioctl` | validate-negotiate policy for 3.0.x and 3.1.1 (respond, status, disconnect), `validate_negotiate_errors` (a file handle, unparsable input, too small an output), per-FSCTL statuses (by target, and without input), default status, `files` (served file codes, object id device, copy limits, `ranges_answer_empty`, `access_checked_first`, `read_only_sparse_status`), `network_interface` |
| `credits` | grant on negotiate, min and max grant, max outstanding |
| `status` | NT status for every failure condition the engine can hit. Optional: `lease_not_breaking`, `pending_read_closed`, and those that also switch a check on: `sharing_violation`, `invalid_lock_range`, `empty_search_pattern`, `open_by_file_id` |
| `limits` | see above |

## Verified against a real system, and what is not

Verified with real clients in Docker. All of them are Samba's; the NTLMSSP side is a test
double (`tests/common/ntlm.rs`), not `rsh-proto-ntlm`.

* `tests/docker_smbclient.rs`, `smbclient` 4.21.9 (`rsh-proto-smb-smbclient:1`): anonymous
  logon, share enumeration over srvsvc, listing and read; honey-account logon with signing
  required on 3.1.1, 3.0 and 2.1. The client verified the engine's signatures and the engine
  the client's. Rejected credentials give `NT_STATUS_LOGON_FAILURE`.
* `tests/docker_torture.rs`, `smbclient` 4.22.11 (`rsh-proto-smb-torture:1`): put, list, get
  (compared byte for byte), rename, mkdir, rmdir and delete at NT1, 2.0.2 and 2.1 (unsigned
  and signed), 3.0 and 3.0.2 (signed and encrypted) and 3.1.1 (all three).
* Same file, `smbtorture` 4.22.11: the listed tests (`PASSING`) for connect, read, write,
  getinfo, compound, create, directory listing, leases (break acknowledgement and timeout
  included), oplocks, share modes, durable handles (`durable-open.oplock` and `.lease`
  included), re-authentication, cancellable locks and streams, and
  `raw.open.chained-ntcreatex` (SMB1 `AndX` chain). These run against the persona overlay
  `illustrative-caching-smb1-overlay.yaml`, which grants oplocks, leases and durable handles
  and waits for acknowledgements.
* Same file, `smbcacls` 4.22.11 over SMB1 with signing: a security descriptor read with
  `NT_TRANSACT`, and a signed `NT_TRANSACT` split over one secondary request reassembled and
  verified. That `smbcacls` cannot complete a split `NT_TRANSACT` against Samba's own `smbd`
  either (it reports `NT_STATUS_INTERNAL_ERROR`), so no real client has taken the answer to
  one, and more than one secondary request is covered by `tests/conformance.rs` only.

Verified against the lab reference Samba 4.22.11 (captured 2026-12-22 and 2026-12-24; what was
run is in `tests/fixtures/captured-samba-4.22.11/PROVENANCE.md`). The replay tests send the
captured bytes to the engine with the captured persona and compare status and body; what varies
per run (times, ids, free space, the numbers of temporary names) is masked.

* `tests/captured_behaviour.rs`: `behaviour/reference.json`, `session2.json`, `session3.json`,
  `session4.json` and `homes.json`, 430 cases, 15674 answers:
  byte-range locks, `CREATE`, `QUERY_INFO`, security descriptors, short names, `CHANGE_NOTIFY`,
  search patterns, path lengths, IOCTLs, copies, `SET_INFO`, tree paths, malformed requests,
  share modes, oplocks, leases, breaks, durable handles and reconnects, hard links, extended
  attributes, `MAXIMUM_ALLOWED`, NDR64 binds, renames into oneself and across pending
  deletion, conflicts through a second hard link, `CREATE` context order, deny entries; which
  reconnect takes a durable open back; marks for deletion across opens and connections;
  directory renames with something open below; `CHANGE_NOTIFY` per filter bit for each kind of
  change; `VALIDATE_NEGOTIATE_INFO` refusals; flush, the read-only share, search patterns,
  `CREATE` context lengths, dot files, compound replies. Nine answers differ
  (`KNOWN_DIFFERENCES`: default ACL inheritance, the print share, the home's skeleton files).
* `tests/captured_logon.rs`: 21 NTLM and SPNEGO logons (with `rsh-proto-ntlm`'s captured
  acceptor answers) and 55 sessions of signed and unsigned requests (520 requests). What
  `smbd` turns away at logon is checked in `rsh-proto-ntlm` (`refusals.json`); this engine
  answers those 67 cases with the same statuses when driven over the network (by hand).
* `tests/captured_rpc.rs`: `lsarpc`, `samr`, `srvsvc`, `wkssvc`, `spoolss` and `winreg` calls,
  `behaviour/rpc.json` and `rpc_admin.json`, 26 cases, 494 answers.
* `tests/captured_smb1.rs`: `smb1.json`, `smb1_2.json` and `smb1_sec.json`, 21 SMB1
  conversations, 416 answers, with a reference that has `server min protocol = NT1`, against
  `persona.yaml` under the `persona-smb1.yaml` overlay. Four answers differ (operations not
  served, below).
* `tests/captured_samba.rs`: the lab's 115 SMB probes, byte for byte.
* By hand, against reference and candidate (`examples/lab_candidate.rs`): `smbclient`,
  impacket 0.12.0's example scripts, nmap's `smb-*` scripts, enum4linux-ng 1.3.4 and NetExec
  1.4.0 print the same, except times, random names, volume sizes, transfer rates, MAC
  addresses, the order of some lines, the home share's files, the print share and the
  attribute of a symbolic link (below). The impacket scripts were last run after the third
  behaviour session and NetExec before it; `smbclient`, `smbcacls`, `rpcclient`, nmap and
  enum4linux-ng again after the fourth.
* `rpcclient` 4.22.11, 113 commands as a user and anonymously: `srvinfo`, share
  enumeration (`netshareenum`, `netshareenumall`, `netshareenum 2`/`502`), `netsharegetinfo`,
  the other `net*` queries, the `enum*`, `query*`, `samlookup*` and `lookupdomain` SAMR
  commands, `createdomuser`, `setuserinfo2`, `deletedomuser`, `getusrdompwinfo`, `lsaquery`,
  `lsaenumsid`, `enumprivs`, `getdispname`, the `lsaenum*`, `lsalookupprivvalue`,
  `lsaquerysecobj`, `lsagetusername`, `lookupsids`, `lookupnames`, `enumtrust`,
  `enumdrivers`, the `wkssvc_*` commands, `winreg_enumkey HKLM` and others print the same
  apart from instance values (times, the SID, the modification count). Nine differ, all for
  operations or pipes that are not served (below). The run is by hand, not a test.

NDR64: smbd 4.22.11 refuses a presentation context that offers only NDR64, and so does the
engine.

### `svcctl` and `winreg`

`tests/docker_admin.rs` runs the clients in `rsh-proto-smb-admin:1` with `--network none`, the
decoy (`examples/admin_decoy.rs`, NTLM from `rsh-proto-ntlm`) inside the same container.

* **Against `smbd`**: Samba's `net rpc service` (list, status, stop, start, pause, resume) and
  `net rpc registry` (enumerate, getvalue, createkey, setvalue, deletevalue, deletekey, save),
  as administrator and ordinary user, print the same lines from the captured persona as from
  `smbd` 4.22.11 (`tests/docker/admin/net_rpc.sh`). The overlay the comparison adds names the
  administrator and serves `lsarpc` natively (`net` asks it for the domain first; the captured
  persona's transcript does not hold that request).
* **Impacket 0.12.0 against the illustrative Windows persona** (how far each gets):
  - `services.py`: list, status, config, create, start (answered 1053), change with a password
    (captured in clear), stop, delete all complete; an ordinary user is refused at
    `ROpenSCManagerW` (recorded);
  - `reg.py`: query, query `-s`, add, delete, save complete (it reports the file as saved);
  - `smbexec.py`: creates and starts its service (the whole command line recorded), then fails
    to read its output file, since nothing ran;
  - `psexec.py`: finds `ADMIN$`, uploads its binary (stored by the filesystem), creates the
    service naming it (`uploaded` in the event), starts it, fails to open its pipe, then stops,
    deletes and removes;
  - `secretsdump.py`: starts `RemoteRegistry`, reads the boot key from the `Lsa` class names,
    saves `SAM` and `SECURITY` (target paths recorded), fails to download them, stops the
    service again. No hash is given out.

The Samba values are captured (`tests/fixtures/captured-samba-4.22.11/PROVENANCE.md`); the
Windows behaviour is from MS-SCMR and MS-RRP and **unverified**. Captures needed from a
reference Windows before a Windows persona ships (with Impacket's scripts and `net rpc`):

* the manager's and each service's granted rights for administrator, user and anonymous, and
  the call at which each is refused;
* the status of a start of a program that is not a service, and how long it takes (the engine
  answers at once: Windows waits before 1053);
* create, change and delete: statuses and their order, `STOP` of a stopped service, the
  start of a running or disabled one;
* enumeration into a buffer too small for all (Windows returns what fits and a resume handle;
  the engine returns all or nothing, as Samba does);
* the rights of the predefined keys, the name lengths of `BaseRegQueryInfoKey`, the status and
  effect of `BaseRegSaveKey`, the security descriptor length, `BaseRegGetKeySecurity`;
* the default service table and registry content of the product being imitated.

Behaviour that `smbtorture` (written against Windows) expects and the engine does not show
with that overlay (the named tests were run on 2026-12-24 and fail):

* a lease is broken once per conflicting open, not in the stages Samba uses when several opens
  wait (`lease.breaking3`, `v2_breaking3`, `breaking4`), nor by `LOCK` (`lease.lock1`);
* `lease.statopen4`, `lease.unlink` and `lease.oplock` see other break notifications than they
  expect;
* a rename is not refused because of another open of the parent directory or of the file
  (`oplock.batch19`, `batch20`, `exclusive6`, `rename.share_delete_and_delete_access`,
  `no_share_delete_no_delete_access`);
* a delete-pending file can be opened again (`oplock.doc`);
* the overlay sets no `byte_range_locks`, `security` or `durable.reconnect`, so locks are not
  kept (`lock.valid-request`, `oplock.brl1`), descriptors cannot be set (`compound.related4`,
  `related7`, `create.aclfile`, `acldir`, `nulldacl`) and reconnects are refused
  (`durable-open.reopen2`, `reopen2-lease`); the captured Samba persona sets all three;
* the last response of a compound is not padded to 8 bytes (`compound-padding`; changing it
  needs a capture), and `notify.valid-req` fails.

Seen in an earlier run and not re-run: the file-system quota class and
`FILE_NORMALIZED_NAME_INFORMATION` are not served; NTFS's maximum file size is not modelled;
`create_options`, `file_attributes` and the impersonation level are not validated without
`files.create`; several credit-granting tests fail.

Compression: no client on this machine sends compressed messages (`smbclient` and
`smbtorture` 4.21/4.22 do not), so the engine has not met a real one. The decompressors are
checked against the examples of MS-XCA 3, streams made by Samba 4.22.11's own LZ77 and
LZ77+Huffman compressors (`tests/fixtures/samba-4.22.11-xca`, which holds the script that made
them), the independent LZNT1 compressor of the `lznt1` crate, and property tests on hostile
input. LZ4 is checked against blocks written by hand from the block format. The transform
headers and `Pattern_V1` are checked against MS-SMB2 only. A Huffman stream is read until the
declared size is reached; what follows is not examined.

Crypto primitives are checked against RFC 4493 (AES-CMAC) and RFC 4231 (HMAC-SHA256) vectors.

**Not verified against a reference Windows server.** The persona fixture is illustrative and
written from memory (`UNVERIFIED` header). In particular these are assumptions, and they must be
replaced by captures before a persona is deployed:

* Every value in the fixture: security blob, capability bits, context order, credit grants, share
  remarks, access masks, volume and sector information, security descriptor, RPC fault codes and
  referent ids, IOCTL statuses, status table (all of the illustrative Windows fixture).
* Field-level layouts that clients do not check: reserved bytes, padding content, response
  alignment in compounds, the order of directory entries (the engine keeps the filesystem's
  order; `MemFs` sorts by upper-cased name), the 8-byte alignment of the last directory entry.
* Which responses Windows signs (the engine signs every response to a signed request, and the
  final SESSION_SETUP response from `sign_final_response_min_dialect`).
* Timing: the engine answers as fast as it can. Response delays are not modelled.
* Encryption: a response is encrypted when its request was, or when the session or tree
  requires it; NEGOTIATE, SESSION_SETUP and TREE_CONNECT responses only when their request
  was. Refusals of unencrypted requests go out in clear. A re-authentication keeps the first
  keys; a failed one ends the session and closes its opens.
* The captured persona's `directory_temporary_name` pid range (1000 to 9999) is assumed.
* `lsarpc` / `samr` wire choices not captured: an empty string is sent with a NULL buffer and
  `MaximumLength = Length`; unknown names map to `SidTypeUnknown`, RID 0 and domain index -1;
  enumeration contexts are indexes; display-information indexes count from 1 and the size
  fields are 0; an empty lookup succeeds; `UserAllInformation` never discloses hashes. An
  empty membership list is a NULL pointer. `SamrGetMembersInGroup` lists the group's `members`
  only: whether a system also lists primary-group users is for the persona. `LsarGetUserName`
  answers `access_denied` for a session it has no name for. These are the engine's choices
  where `rpc.directory` sets nothing else; the captured Samba persona sets what was captured.
* The buffer sizes below which `QUERY_INFO` answers `INFO_LENGTH_MISMATCH` are the fixed
  sizes of MS-FSCC structures, confirmed by `smbtorture`'s checks only.
* A security query with `AdditionalInformation` 0 returns the 20-byte header only.

## Known gaps

Against the Samba reference (`KNOWN_DIFFERENCES` in the replay tests, and the comparisons):

* A directory's inheritable entries do not reach its children as smbd maps them to POSIX
  default ACLs; children get the persona's lists (6 captured answers differ).
* The home share holds what the persona's filesystem holds. The reference's holds the three
  skeleton files of its `bash` package (`.bashrc`, `.profile`, `.bash_logout`), which are not
  copied here.
* `[printers]`, the reference's print share (not listed, but a tree connect to it succeeds), is
  not served: only disk shares and `IPC$`.
* SMB1: `QUERY_INFORMATION_DISK`, the core-protocol `READ` and `SEARCH` and
  `TRANS2_CREATE_DIRECTORY` are not served.
* `srvsvc` and `wkssvc` operations that are not served answer `op_rng_error`; smbd answers a
  malformed call of most of them with `rpc_x_bad_stub_data`.
* Printers: only the empty enumeration of the captured `spoolss` transcript (`enumports` and
  `getprinter` differ).
* RPC the reference answers and the engine does not: `epmapper` answers only its recorded
  calls (`epmmap` and `epmlookup` fault); `dssetup` on the `lsarpc` pipe (`dsroledominfo`) is
  not bound; the `eventlog`, `FssagentRpc`, `ntsvcs`, `mdssvc` and `initshutdown` pipes do not
  open; `srvsvc` `NetprNameValidate` and `NetrpGetFileSecurity` are faulted.
* The home shares `NetrShareEnum` lists on the reference depend on which of its long-lived
  RPC workers answers: after another user connected, an anonymous session can see that user's
  home share instead of `nobody`'s. The engine lists the caller's own.
* A symbolic link `smbclient` creates in a share root is listed with attributes `Ar` by smbd
  and `A` by the engine; not examined.
* `CHANGE_NOTIFY`: basic information that names the creation time the file already has, while
  another field changes, is not told to a watch with filter 0x40 (smbd tells it). A file moved
  out of a sub-directory into the watched directory is told with other records.
* Names are compared by upper-casing that turns `ß` (U+00DF) into `SS`, so `Q_NSS.TXT` opens a
  file named with `ß`; smbd keeps the two names apart.
* `TREE_CONNECT` with an empty path answers another status than smbd.
* The order of the entries of a stored descriptor follows a POSIX ACL, sorted by uid and gid;
  the engine takes the last sub-authority of a SID for the number, which is right only where a
  SID ends in the account's uid or gid (not for domain accounts, whose SIDs end in a RID).
* Not captured, so assumed or left out: `SET_COMPRESSION` with input; notify records seen from
  above a renamed or moved directory; changes to named streams (nothing is notified); named streams with the Samba
  persona; encryption the reference does not require by itself; pending pipe reads.

In the engine:

* Replies are never compressed, also when a READ asks for it (a Windows server compresses
  what gets smaller).
* No multichannel session binding (refused), no persistent handles. A durable reconnect needs a
  `CachingScope` that the old and the new connection share.
* SMB2 `CREATE`, renames and deletions wait for break acknowledgements; writes and SMB1
  requests do not.
* A connection holds at most `limits.max_byte_range_locks` byte-range locks (8,192, 40 bytes
  each); a `LOCK` that would exceed it answers `INSUFFICIENT_RESOURCES`. The reference's limit
  was not looked for (200 ranges in one request were probed).
* A renamed file is followed by its opens of the same name, here and on the other connections
  of a `CachingScope`; an open of another hard link keeps its own name. A directory with
  anything open below it by a live connection is not renamed. An open kept for a durable
  reconnect is not counted: its directory is renamed and the kept open is lost (what smbd does
  was not captured). A connection learns of another's rename when it takes
  up what it was told, so a request it was already serving still uses the old name.
* The reference zeroes a range of any size; the engine stops at `limits.max_zero_bytes`.
* SMB1 reads and writes do not respect SMB2 byte-range locks, and SMB1 writes, renames and
  deletions report nothing to `CHANGE_NOTIFY` watches; SMB1 searches keep the Windows pattern
  rules.
* A `LOCK` that would wait and is not the last of its compound answers `LOCK_NOT_GRANTED`.
* SMB1 files, not served: `OPEN_ANDX` and the other obsolete open, read and write commands
  (most `smbtorture` `raw.*` tests need them), `SET_INFORMATION`, `PROCESS_EXIT`, `NT_RENAME`,
  `NT_CANCEL` of a transaction, wildcard renames, the `NT_TRANSACT` create, notify and rename
  functions, transaction responses split over several messages, the extended `NT_CREATE_ANDX`
  response (MS-SMB), `CAP_LARGE_READX`/`WRITEX` lengths, the `SMB_INFO_QUERY_EA_SIZE` and
  EA-list levels, RAP (`\PIPE\LANMAN`), other pipe subcommands, OEM (non-Unicode) find
  responses (refused with `invalid_level_status`), streams named in path commands, oplocks
  (always level 0) and `LastTimeModified` on `CLOSE`. FIND resume keys are ignored (the search
  resumes after the named entry or from the last one).
* `guest_fallback` applies to every rejected non-anonymous credential.
* Idle, lifetime and pending-read timeouts use the tokio clock, not `Env`.
* `svcctl` and `winreg`: no `BaseRegGetKeySecurity` / `SetKeySecurity`, load, restore or
  notify calls; `DeleteService` removes at once (Windows removes when the last handle closes);
  `QueryServiceConfig2` levels above 2 are refused; a saved hive is never
  written, so a client that reads it back finds no file; the pipes of the programs those tools
  upload do not exist; nothing is kept across connections unless the handler returns a shared
  `SmbHost`.
* RPC: only NDR32. Native `lsarpc` / `samr` cover the operations listed above and fault every
  other opnum with `fault_unimplemented` (among them `SamrQueryInformationGroup`/`Alias`,
  account and policy changes other than the two refused ones, and the netlogon secure
  channel). Context handles are not tied to the access they were opened with.

## Tests

```
cd crates/rsh-proto-smb
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# Optional, once, with network access, for the real-client tests:
docker build -t rsh-proto-smb-smbclient:1 tests/docker
docker build -t rsh-proto-smb-torture:1 tests/docker/torture
```

* `src/**` unit tests: crypto vectors, KDF, pre-auth chain, wire readers, path parsing and
  wildcards, info-class layouts, negotiate and create context parsing, NDR strings, RPC
  fragmentation, srvsvc bind and share enumeration known answers, NetBIOS names, SMB1 dialects.
* `tests/engine.rs`: packet-level known-answer tests for every command over an in-memory stream,
  with an independent client (its own encoders, KDF, CMAC and pre-auth hash).
* `tests/proptest.rs`: arbitrary bytes, arbitrary SMB2 bodies after a valid session, mutated
  replays (bit flips, extreme words, truncation, duplication, deletion) of recorded valid
  anonymous and signed sessions, NetBIOS and SMB1 noise. Asserts no panic, termination after the
  client goes away, and bounded event payloads. Also arbitrary requests on open handles with
  every file-server section on.
* `tests/conformance.rs`: pending pipe reads, open identity, streams, compound and teardown
  rules, re-authentication, SMB1 name commands, signing, chains, split transactions,
  `NT_TRANSACT` and locks (client in `tests/common/smb1.rs`), compressed requests.
* `src/rpc/directory.rs` unit tests: the optional operations fault unless the persona has
  them, `LsarGetUserName` per session kind, and a property test calling every opnum with each
  kind of context handle and arbitrary stubs.
* `src/rpc/admin_tests.rs`: arbitrary bytes on every `svcctl` and `winreg` opnum with each kind
  of handle and principal. `src/host.rs` unit tests: upload linking, overlay bounds.
* `tests/captured_behaviour.rs`, `captured_logon.rs`, `captured_rpc.rs`, `captured_smb1.rs`,
  `captured_samba.rs`: replays of what the Samba reference answered (see above);
  `RSH_SMB_CASE=<prefix>` replays one family of behaviour cases. `captured_rpc.rs` also sends
  arbitrary stubs to the captured persona's pipes. `tests/captured_fixtures.rs`: the
  reference's fixtures still load.
* `tests/admin_pipes.rs`: over SMB2, rights by principal, and a start answered by the handler,
  the persona or the time limit.
* `tests/docker_smbclient.rs`, `tests/docker_torture.rs`, `tests/docker_admin.rs` (needs
  `docker build -t rsh-proto-smb-admin:1 tests/docker/admin` and `cargo build --examples`): the
  real-client tests above. They skip with a message when Docker or the image is missing. Containers are named
  `rsh-proto-smb-e2e-*` (128 MB) and `rsh-proto-smb-torture-*` (512 MB) and run with `--rm`.
  `smbtorture` suites also hold benchmarks: only single functional tests are run.
