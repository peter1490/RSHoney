//! The SMB persona: every wire-visible choice the engine makes, as data.
//!
//! Nothing in here has a product default (rule R1). A persona is loaded from a profile compiled
//! from captures, or — in tests only — from an `illustrative-*` fixture.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

pub use crate::host::{
    AccessMasks, HostLimits, NameLength, RegKeyPersona, RegValuePersona, RegistryCodes,
    RegistryPersona, Service, ServiceCodes, ServiceControlPersona, ServiceStartPersona,
};

/// Opaque bytes carried in the persona as a hexadecimal string (whitespace ignored).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

impl Serialize for HexBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(compact)
            .map(HexBytes)
            .map_err(serde::de::Error::custom)
    }
}

/// How the responses to a compound are put together.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompoundPersona {
    /// The last response of a compound is padded to eight bytes like the others.
    #[serde(default)]
    pub pads_last_response: bool,
    /// A response carries the related flag of its request even when it begins the compound.
    #[serde(default)]
    pub related_flag_echoed: bool,
    /// A related request after one that uses no tree (`ECHO`) finds no tree.
    #[serde(default)]
    pub only_tree_commands_carry_the_tree: bool,
}

/// Everything the SMB engine needs to know to impersonate one server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmbPersona {
    pub identity: IdentityPersona,
    pub transport: TransportPersona,
    pub smb1: Smb1Persona,
    pub negotiate: NegotiatePersona,
    pub session: SessionPersona,
    pub tree: TreePersona,
    pub shares: Vec<SharePersona>,
    pub files: FilePersona,
    pub pipes: Vec<PipePersona>,
    pub rpc: RpcPersona,
    pub ioctl: IoctlPersona,
    pub credits: CreditPersona,
    pub status: StatusTable,
    pub limits: SmbLimits,
    /// Request header flags copied into every response (for example the priority bits 0x70).
    /// Zero copies nothing.
    #[serde(default)]
    pub echo_request_flags: u32,
    /// Responses to compounds.
    #[serde(default)]
    pub compound: CompoundPersona,
    /// The per-user home share (Samba `[homes]`), listed and served under the session's user
    /// name. `None` serves no home share.
    #[serde(default)]
    pub homes: Option<HomesPersona>,
}

/// Host identity, shared with the persona fact sheet of the other protocols (layer L9).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityPersona {
    /// NetBIOS computer name, upper case (for example `FS-STORE-012`).
    pub netbios_name: String,
    /// NetBIOS domain or workgroup name.
    pub domain: String,
    /// Fully qualified DNS name, when the host has one.
    #[serde(default)]
    pub dns_name: Option<String>,
    /// SMB2 `ServerGuid`.
    pub server_guid: Uuid,
    /// Boot time of the host, Unix seconds. `ServerStartTime` and every uptime derive from it.
    pub boot_time_unix_secs: u64,
    /// Offset applied to the environment's clock for `SystemTime` fields, seconds.
    #[serde(default)]
    pub clock_offset_secs: i64,
    /// SMB1 `NativeOS` string (session setup response).
    pub native_os: String,
    /// SMB1 `NativeLanMan` string.
    pub native_lan_manager: String,
    /// SMB1 `PrimaryDomain` string, when the server sends one.
    #[serde(default)]
    pub primary_domain: Option<String>,
    /// `srvsvc` / `wkssvc` platform id (500 for NT).
    pub platform_id: u32,
    /// Operating-system major version as reported by `srvsvc` / `wkssvc`.
    pub version_major: u32,
    /// Operating-system minor version as reported by `srvsvc` / `wkssvc`.
    pub version_minor: u32,
    /// `SV_TYPE_*` bit mask reported by `NetrServerGetInfo`.
    pub server_type: u32,
    /// Server comment reported by `NetrServerGetInfo`.
    pub server_comment: String,
}

/// Transport-level behaviour.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportPersona {
    /// Answer to a NetBIOS `SESSION REQUEST` (type 0x81) received as the first message.
    pub netbios_session_request: NetbiosSessionPolicy,
    /// Read the 24-bit length of every frame, whatever its type, before acting on the type:
    /// an unknown type is then judged only once its declared length has arrived.
    #[serde(default)]
    pub read_length_before_type: bool,
    /// For a session message (type 0x00), read its first four bytes and judge the protocol
    /// identifier before waiting for the rest of a long body: an unknown identifier closes the
    /// connection even when most of the declared length is still to come.
    #[serde(default)]
    pub check_protocol_first: bool,
    /// Before closing the connection, read and discard what the client has already sent
    /// (up to 64 KiB, without waiting), so the close is a FIN rather than a reset.
    #[serde(default)]
    pub drain_before_close: bool,
    /// What to do with a frame longer than `limits.max_frame_bytes`.
    #[serde(default)]
    pub oversized_frame: OversizedFrame,
    /// What to do with a NetBIOS keep-alive (type 0x85) received as the very first frame.
    #[serde(default)]
    pub keepalive_first: KeepaliveFirst,
}

/// Reaction to a frame longer than the frame limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OversizedFrame {
    /// Close at once.
    #[default]
    Close,
    /// Read and discard the declared number of bytes without keeping them (the peer sees a
    /// server that waits for the rest of the frame), then close.
    Drain,
}

/// Reaction to a keep-alive received as the first frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepaliveFirst {
    /// Ignore it, as any later keep-alive.
    #[default]
    Ignore,
    /// Close the connection without answering.
    Close,
}

/// Answer to a NetBIOS session request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetbiosSessionPolicy {
    /// Positive response (0x82) if the called name matches one of `called_names`
    /// (case-insensitive, trailing spaces and suffix byte ignored); empty list accepts any name.
    /// Otherwise a negative response (0x83) with `reject_error_code`.
    Accept {
        called_names: Vec<String>,
        reject_error_code: u8,
    },
    /// Always answer with a negative response carrying `error_code`.
    Reject { error_code: u8 },
    /// Close the connection without answering.
    Close,
}

/// What happens when a client opens with an SMB1 `NEGOTIATE`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smb1Persona {
    /// When the client offers `SMB 2.???`, answer with an SMB2 `NEGOTIATE` response carrying
    /// dialect 0x02FF (the multi-protocol upgrade). Uses the dialect entry 0x02FF.
    pub upgrade_wildcard: bool,
    /// When the client offers `SMB 2.002` but not the wildcard, answer with an SMB2 `NEGOTIATE`
    /// response selecting 2.0.2 (requires a 0x0202 dialect entry).
    pub upgrade_2002: bool,
    /// Behaviour when no upgrade applies.
    pub fallback: Smb1Fallback,
}

/// SMB1 behaviour when no SMB2 upgrade applies.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Smb1Fallback {
    /// Close the connection (SMB1 removed).
    Close,
    /// Answer with an SMB1 error response carrying `status`, then close.
    Error { status: u32 },
    /// Answer the `NEGOTIATE` with `DialectIndex` 0xFFFF ("no dialect acceptable", status 0,
    /// `WordCount` 1, `ByteCount` 0), echoing `TID`, `PID`, `UID` and `MID`, then close. Any
    /// other first SMB1 command closes the connection silently.
    NoDialect {
        /// `Flags` of the response.
        flags: u8,
        /// `Flags2` bits always set in the response.
        flags2: u16,
        /// `Flags2` bits copied from the request.
        #[serde(default)]
        flags2_echo_mask: u16,
    },
    /// Answer as an SMB1 server for `NT LM 0.12`: negotiate and session setup, to expose the
    /// native OS strings, then echo and tree connect when the persona enables them; any other
    /// SMB1 command is refused with its `command_statuses` entry or `unsupported_status`.
    Legacy(Box<Smb1Legacy>),
}

/// SMB1 `NT LM 0.12` negotiate answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smb1Legacy {
    /// Dialect string selected (normally `NT LM 0.12`).
    pub dialect: String,
    pub flags: u8,
    pub flags2: u16,
    /// `NativeOS` of the `SESSION_SETUP_ANDX` response. `None`: `identity.native_os`.
    #[serde(default)]
    pub native_os: Option<String>,
    /// `Flags2` of the `NEGOTIATE` response. `None`: `flags2`.
    #[serde(default)]
    pub negotiate_flags2: Option<u16>,
    pub security_mode: u8,
    pub max_mpx_count: u16,
    pub max_number_vcs: u16,
    pub max_buffer_size: u32,
    pub max_raw_size: u32,
    pub session_key: u32,
    pub capabilities: u32,
    /// Time-zone offset in minutes, as sent in `ServerTimeZone`.
    pub server_time_zone: i16,
    /// SMB1 `UID` assigned on session setup.
    pub uid: u16,
    /// Bits of the `UID` chosen at random for each connection, OR-ed with `uid`.
    #[serde(default)]
    pub uid_random_mask: u16,
    /// `Action` field of a successful session setup for a guest session.
    pub guest_action: u16,
    /// Status of a `SESSION_SETUP_ANDX` that is not one with extended security. `None`:
    /// `unsupported_status`.
    #[serde(default)]
    pub bad_session_setup_status: Option<u32>,
    /// `Flags2` bits added to the responses of the commands named.
    #[serde(default)]
    pub command_flags2: BTreeMap<u8, u16>,
    /// Status for every SMB1 command this engine does not serve (and for `ECHO` and
    /// `TREE_CONNECT_ANDX` when the fields below leave them off).
    pub unsupported_status: u32,
    /// Most responses an `ECHO` gets (one per `EchoCount`, numbered from 1). 0: `ECHO` is
    /// answered with `unsupported_status`.
    #[serde(default)]
    pub echo_max_count: u16,
    /// `TREE_CONNECT_ANDX` and `TREE_DISCONNECT` against the persona's shares; absent: they are
    /// answered with `unsupported_status`.
    #[serde(default)]
    pub tree: Option<Smb1TreePersona>,
    /// Status of other commands, per command code, instead of `unsupported_status`.
    #[serde(default)]
    pub command_statuses: Vec<Smb1CommandStatus>,
    /// File and named-pipe commands on the trees of `tree` (`NT_CREATE_ANDX`, `READ_ANDX`,
    /// `WRITE_ANDX`, `CLOSE`, `TRANSACTION` named-pipe calls, `TRANSACTION2` queries and
    /// searches, `FIND_CLOSE2`), served from the SMB2 shares, filesystems, pipes and RPC
    /// services. Absent: those commands are answered like any other unserved command
    /// (the earlier behaviour).
    #[serde(default)]
    pub files: Option<Smb1FilesPersona>,
    /// Execute the follow-on commands of `AndX` chains (MS-CIFS 3.3.5.2.4) and answer them in
    /// one message, at most `limits.max_compound` commands. Off: only the first command of a
    /// chain is served (the earlier behaviour).
    #[serde(default)]
    pub andx_chains: bool,
    /// `AndXOffset` of an answer that names no command after it (on its own, or last in a
    /// chain) is 0. Off: it is the length of the message.
    #[serde(default)]
    pub andx_offset_zero: bool,
    /// In a chain, the block of a `TREE_CONNECT_ANDX` that another follows is followed by as
    /// many zero bytes as it has data, and one more.
    #[serde(default)]
    pub chain_tree_connect_padded: bool,
}

/// SMB1 file and named-pipe commands (MS-CIFS 2.2.4 and 2.2.6). Access, dispositions,
/// statuses of the open itself, directory contents and volume data come from the SMB2
/// sections (`files`, `shares`, `status`); this section holds what only SMB1 has.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smb1FilesPersona {
    /// `FID`s handed out, in order (low 16 bits; 0 and `0xFFFF` are skipped).
    pub fid: IdScheme,
    /// Search handles (`SID`) of `TRANS2_FIND_FIRST2`, in order (low 16 bits).
    pub sid: IdScheme,
    /// Status for a `FID` or `SID` that names nothing open on the tree.
    pub bad_fid_status: u32,
    /// Status for an information level that is not served.
    pub invalid_level_status: u32,
    /// Status of `TRANSACTION`, `TRANSACTION2` and `NT_TRANSACT` subcommands that are not
    /// served, and of a transaction split over secondary requests while
    /// `max_transaction_bytes` is 0.
    pub unsupported_transaction_status: u32,
    /// `ResourceType` of a named-pipe open in the `NT_CREATE_ANDX` response.
    pub pipe_resource_type: u16,
    /// `NMPipeStatus` of a named-pipe open in the `NT_CREATE_ANDX` response.
    pub pipe_status: u16,
    /// Most entries in one `FIND_FIRST2` / `FIND_NEXT2` response (the client's
    /// `SearchCount` and `MaxDataCount` may lower it).
    pub max_search_entries: u16,
    /// Searches kept open on the connection; a further `FIND_FIRST2` gets
    /// `status.insufficient_resources`.
    pub max_searches: u16,
    /// Alignment of the entries of a find response (1, 2, 4 or 8).
    pub find_entry_alignment: u8,
    /// Alignment of `READ_ANDX` data relative to the SMB header (1, 2, 4 or 8).
    pub read_data_alignment: u8,
    /// Alignment of transaction parameter and data blocks relative to the SMB header
    /// (1, 2, 4 or 8).
    pub transaction_alignment: u8,
    /// `READ_ANDX` of a pipe with nothing to read: absent, a success with no data; a
    /// status, that error.
    #[serde(default)]
    pub empty_pipe_read_status: Option<u32>,
    /// `idFileSystem` of `SMB_INFO_ALLOCATION` (the other fields come from the share's
    /// `volume`).
    #[serde(default)]
    pub allocation_file_system_id: u32,
    /// Most parameter and data bytes collected from the secondary requests of split
    /// transactions, over all of them together (MS-CIFS 3.3.5.2.5); at most `max_mpx_count`
    /// (and 64) are pending at once. A transaction over either bound gets
    /// `status.insufficient_resources`. 0: split transactions are refused with
    /// `unsupported_transaction_status` (the earlier behaviour).
    #[serde(default)]
    pub max_transaction_bytes: u32,
    /// Serve `NT_TRANSACT` (MS-CIFS 2.2.4.62): `QUERY_SECURITY_DESC` from the file's or the
    /// share's descriptor, `SET_SECURITY_DESC` refused and recorded as in SMB2, `IOCTL` with
    /// the statuses of `ioctl`. Off: answered like any other unserved command (the earlier
    /// behaviour).
    #[serde(default)]
    pub nt_transact: bool,
    /// Serve `LOCKING_ANDX` (MS-CIFS 2.2.4.32) on open files. As with SMB2 `LOCK`, every
    /// lock is granted and none is kept. Off: answered like any other unserved command (the
    /// earlier behaviour).
    #[serde(default)]
    pub locking: bool,
    /// Serve find levels 0x105 and 0x106 (the directory classes with file IDs, MS-SMB).
    #[serde(default)]
    pub id_find_levels: bool,
    /// Serve find levels 1 and 2 (`SMB_INFO_STANDARD`, `SMB_INFO_QUERY_EA_SIZE`).
    #[serde(default)]
    pub dos_find_levels: bool,
    /// The last entry of a find response is padded to `find_entry_alignment` too, and its
    /// `NextEntryOffset` says so.
    #[serde(default)]
    pub find_pad_last: bool,
    /// `LastNameOffset` is the offset of the last entry, not of its file name.
    #[serde(default)]
    pub find_last_name_is_entry: bool,
    /// The end of a search is reported only once reading past the last entry was tried: a
    /// response with exactly as many entries as asked for does not report it, and the
    /// `FIND_NEXT2` after it succeeds with no entry and reports the end.
    #[serde(default)]
    pub find_late_end: bool,
    /// Status of `FIND_NEXT2` on a search handle that is not open. `None`: `bad_fid_status`.
    #[serde(default)]
    pub find_next_unknown_status: Option<u32>,
    /// `FIND_CLOSE2` of a search handle that is not open succeeds.
    #[serde(default)]
    pub find_close_unknown_succeeds: bool,
    /// Bytes of `SMB_QUERY_FILE_BASIC_INFO`. `None`: 40, as MS-CIFS lays it out.
    #[serde(default)]
    pub basic_info_bytes: Option<u8>,
    /// Bytes of `SMB_QUERY_FILE_STANDARD_INFO`. `None`: 22.
    #[serde(default)]
    pub standard_info_bytes: Option<u8>,
    /// Pass-through `FileAllInformation` is answered in the `SMB_QUERY_FILE_ALL_INFO` layout.
    #[serde(default)]
    pub passthrough_all_as_cifs: bool,
    /// A transaction response without data carries data offset 0 and no padding after its
    /// parameters.
    #[serde(default)]
    pub trim_empty_trans_data: bool,
    /// `Available` of a `WRITE_ANDX` response for a file. `None`: 0xFFFF.
    #[serde(default)]
    pub file_write_available: Option<u16>,
    /// Status of `CHECK_DIRECTORY` on a file. `None`: `status.object_path_not_found`.
    #[serde(default)]
    pub check_directory_file_status: Option<u32>,
    /// `AndXOffset` of the `LOCKING_ANDX` response is 0.
    #[serde(default)]
    pub lock_andx_offset_zero: bool,
    /// The four times of a named-pipe open in `NT_CREATE_ANDX`. `None`:
    /// `files.pipe_open.time`.
    #[serde(default)]
    pub pipe_time: Option<u64>,
    /// `ShareAccess` of the open `DELETE` makes of the file: it fails with
    /// `status.sharing_violation` while another open does not allow that. `None`: read,
    /// write and delete are shared.
    #[serde(default)]
    pub delete_share_access: Option<u32>,
    /// Status of a `DELETE` whose name holds a wildcard. `None`: the files that match are
    /// deleted.
    #[serde(default)]
    pub delete_wildcard_status: Option<u32>,
    /// `FIND_FIRST2` lists hidden files, system files and directories only when its
    /// `SearchAttributes` ask for them.
    #[serde(default)]
    pub find_search_attributes: bool,
    /// Status of `TRANS2_QUERY_FILE_INFORMATION` on a named pipe. `None`: answered from the
    /// pipe's metadata.
    #[serde(default)]
    pub pipe_query_status: Option<u32>,
    /// Status of a file-system query whose answer does not fit: the answer is cut to the
    /// space offered. `None`: `status.info_length_mismatch` and no data.
    #[serde(default)]
    pub fs_overflow_status: Option<u32>,
    /// Serve file-system level 2 (`SMB_INFO_VOLUME`).
    #[serde(default)]
    pub volume_label_level: bool,
    /// Data of file-system level 0x200 (`SMB_QUERY_CIFS_UNIX_INFO`). `None`: not served.
    #[serde(default)]
    pub unix_info: Option<HexBytes>,
}

/// Status of one SMB1 command code.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smb1CommandStatus {
    pub command: u8,
    pub status: u32,
}

/// SMB1 `TREE_CONNECT_ANDX` answers (share access rules are those of SMB2: `shares[].access`,
/// `valid_users`, `tree.strict_name_checking`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smb1TreePersona {
    /// Status for a tree connect whose service names another kind of share than the one
    /// asked for. `None`: the service is not looked at.
    #[serde(default)]
    pub wrong_service_status: Option<u32>,
    /// Maximal access of the pipe share, when SMB1 gives another than SMB2.
    #[serde(default)]
    pub ipc_maximal_access: Option<u32>,
    /// `GuestMaximalShareAccessRights` of a disk share. `None`: the share's guest access.
    #[serde(default)]
    pub disk_guest_access: Option<u32>,
    /// Status of a file command on a tree that is not connected. `None`: `bad_tid_status`.
    #[serde(default)]
    pub bad_tid_file_status: Option<u32>,
    /// `TID` of the trees connected, in order.
    pub tid: IdScheme,
    /// `OptionalSupport` of the response.
    pub optional_support: u16,
    /// Answer with the extended (7-word) response when the client sets
    /// `TREE_CONNECT_ANDX_EXTENDED_RESPONSE`.
    pub extended_response: bool,
    /// `Service` per share kind.
    pub disk_service: String,
    pub ipc_service: String,
    pub print_service: String,
    /// `NativeFileSystem` of disk shares (pipes and printers send an empty string).
    pub native_file_system: String,
    /// Align a Unicode `NativeFileSystem` on an even offset.
    pub align_native_file_system: bool,
    /// Status for a request whose `UID` names no session.
    pub bad_uid_status: u32,
    /// Status for a request whose `TID` names no tree.
    pub bad_tid_status: u32,
}

/// SMB2 `NEGOTIATE` answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiatePersona {
    /// Dialects the server supports, with per-dialect fields.
    pub dialects: Vec<DialectPersona>,
    pub selection: DialectSelection,
    /// `SecurityMode` (bit 0x1 signing enabled, 0x2 signing required).
    pub security_mode: u16,
    /// `Buffer` of the negotiate response (normally a SPNEGO `negTokenInit2`).
    pub security_blob: HexBytes,
    /// Source of `ServerStartTime`.
    pub server_start_time: StartTimeSource,
    /// Negotiate contexts for 3.1.1, in response order.
    #[serde(default)]
    pub contexts: Vec<ContextRule>,
    /// Keep the connection open after answering a negotiate that has no common dialect
    /// (default: close it).
    #[serde(default)]
    pub keep_open_on_no_common_dialect: bool,
    /// Changes applied when the connection arrived on a NetBIOS session-service port.
    #[serde(default)]
    pub netbios_transport: Option<NetbiosTransportOverride>,
}

/// Negotiate fields that differ on the NetBIOS session service (TCP 139).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetbiosTransportOverride {
    /// Local ports (as in `ConnInfo::local`) that count as NetBIOS session service.
    pub ports: Vec<u16>,
    /// Upper bound of `MaxTransactSize`, `MaxReadSize` and `MaxWriteSize`.
    pub max_size: u32,
    /// Capability bits removed.
    #[serde(default)]
    pub clear_capabilities: u32,
}

/// One supported dialect and the fields of a negotiate response that selects it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialectPersona {
    /// Dialect revision: 0x0202, 0x0210, 0x0300, 0x0302, 0x0311, or 0x02FF for the SMB1 upgrade.
    pub dialect: u16,
    pub capabilities: u32,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    /// Capability bits copied from the client's `Capabilities` when it sets them.
    #[serde(default)]
    pub echo_client_capabilities: u32,
    /// Capability bits removed when the client sent an `SMB2_ENCRYPTION_CAPABILITIES` context.
    #[serde(default)]
    pub clear_capabilities_with_encryption_context: u32,
}

/// How the server picks a dialect among those offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DialectSelection {
    /// The numerically highest dialect both sides support.
    HighestCommon,
    /// The first dialect of the persona list that the client offered.
    PersonaOrder,
    /// The first dialect of the client list that the persona supports.
    ClientOrder,
}

/// Source of `ServerStartTime` in the negotiate response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartTimeSource {
    /// Always zero.
    Zero,
    /// The persona's boot time.
    Boot,
}

/// One 3.1.1 negotiate context of the response.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContextRule {
    /// `SMB2_PREAUTH_INTEGRITY_CAPABILITIES`; always sent. The first algorithm of `hash_algorithms`
    /// that the client offered is selected; the salt is `salt_length` random bytes.
    PreauthIntegrity {
        hash_algorithms: Vec<u16>,
        salt_length: u16,
    },
    /// `SMB2_ENCRYPTION_CAPABILITIES`, sent when the client offered it.
    Encryption {
        /// Ciphers in server preference order.
        ciphers: Vec<u16>,
        /// Use the client's order instead of the persona's.
        #[serde(default)]
        client_order: bool,
        /// What to answer when nothing is common.
        on_no_common: NoCommon,
    },
    /// `SMB2_COMPRESSION_CAPABILITIES`, sent when the client offered it.
    Compression {
        algorithms: Vec<u16>,
        flags: u32,
        #[serde(default)]
        client_order: bool,
        on_no_common: NoCommon,
    },
    /// `SMB2_SIGNING_CAPABILITIES`, sent when the client offered it.
    Signing {
        algorithms: Vec<u16>,
        #[serde(default)]
        client_order: bool,
        on_no_common: NoCommon,
    },
    /// Any other context, sent verbatim.
    Raw {
        context_type: u16,
        data: HexBytes,
        /// Send only if the client sent a context of the same type.
        only_if_offered: bool,
    },
}

/// Answer of a negotiate context when no value is common.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoCommon {
    /// Leave the context out of the response.
    Omit,
    /// Send the context with a single zero value.
    Zero,
}

/// `SESSION_SETUP` behaviour.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPersona {
    /// Accept anonymous (null) sessions.
    pub allow_anonymous: bool,
    /// Accept a rejected, non-anonymous credential as a guest session ("map to guest").
    pub guest_fallback: bool,
    /// Final security token sent when the engine itself accepts an anonymous or guest session
    /// (normally a SPNEGO `negTokenResp` with `accept-completed`). Empty sends no token.
    pub accept_token: HexBytes,
    /// `SessionId` allocation.
    pub session_id: IdScheme,
    /// Sign the final successful `SESSION_SETUP` response of an authenticated session when the
    /// dialect is at least this value (0x0300 follows MS-SMB2 3.x); otherwise only when signing
    /// is required.
    pub sign_final_response_min_dialect: u16,
    /// With `guest_fallback`, map only credentials naming an account that does not exist to a
    /// guest session (Samba `map to guest = Bad User`); a wrong password for an existing account
    /// is a logon failure. Existence is asked of [`crate::SmbHandler::account_exists`].
    #[serde(default)]
    pub guest_unknown_accounts_only: bool,
    /// `SessionFlags` of an accepted anonymous session (default `SMB2_SESSION_FLAG_IS_NULL`).
    #[serde(default)]
    pub anonymous_session_flags: Option<u16>,
    /// Status of a `SESSION_SETUP` whose security buffer is empty, answered before any session
    /// is created (`SessionId` echoed from the request). `None` passes the empty token to the
    /// token exchange.
    #[serde(default)]
    pub empty_token_status: Option<u32>,
    /// Answer a failed first leg (no session yet) with `SessionId` 0 instead of the allocated id.
    #[serde(default)]
    pub first_leg_failure_session_id_zero: bool,
    /// Look the `SessionId` up before refusing a binding request, so an unknown session is
    /// answered with `status.user_session_deleted`.
    #[serde(default)]
    pub binding_checks_session_first: bool,
    /// Close the connection when a `SESSION_SETUP` arrives as a related member of a compound.
    #[serde(default)]
    pub close_on_related_session_setup: bool,
    /// Status of a `LOGOFF` on a session whose authentication is still in progress (default
    /// `status.access_denied`, as for any other request on such a session).
    #[serde(default)]
    pub in_progress_logoff_status: Option<u32>,
    /// Status of a signed request on a session that has no signing key (guest and anonymous
    /// sessions). `None` ignores the signature.
    #[serde(default)]
    pub signed_request_without_key_status: Option<u32>,
    /// Anonymous and guest sessions have signing keys derived from an all-zero session key
    /// (Samba smbd): a signed request on such a session is verified with them and answered
    /// signed, unsigned requests stay allowed.
    #[serde(default)]
    pub unauthenticated_zero_key: bool,
    /// A request refused because its signature is wrong, or missing on a session that requires
    /// signing, is answered signed with the session's key.
    #[serde(default)]
    pub sign_signature_errors: bool,
    /// `ECHO` naming a session is subject to that session's signature checks, like any other
    /// request of the session.
    #[serde(default)]
    pub echo_checks_signing: bool,
    /// From this dialect on, an unsigned and unencrypted `TREE_CONNECT` of an authenticated
    /// session is refused with `status.access_denied`, even when the session does not require
    /// signing (SMB 3.1.1 in Samba smbd).
    #[serde(default)]
    pub tree_connect_signed_min_dialect: Option<u16>,
    /// A signed request naming a session the server does not have is refused with the signed
    /// flag set over the request's own signature (Samba smbd).
    #[serde(default)]
    pub unknown_session_echoes_signature: bool,
    /// How the `Nonce` of an encrypted response is chosen (SMB 3.x encryption).
    #[serde(default)]
    pub encryption_nonce: EncryptionNonce,
    /// Require encryption of authenticated sessions (MS-SMB2 global `EncryptData`): when the
    /// connection negotiated a cipher, the final `SESSION_SETUP` response carries
    /// `SMB2_SESSION_FLAG_ENCRYPT_DATA` and every later response of the session is encrypted.
    /// Per-share encryption is the share's `SMB2_SHAREFLAG_ENCRYPT_DATA` (0x8000) flag.
    #[serde(default)]
    pub encrypt_data: bool,
    /// `RejectUnencryptedAccess`: with `encrypt_data`, a `SESSION_SETUP` on a connection without
    /// a cipher fails with `status.access_denied`; a `TREE_CONNECT` to an encrypted share from a
    /// session that cannot encrypt fails the same way; and an unencrypted request on a session or
    /// tree that requires encryption is refused with `status.access_denied`. Without it such
    /// sessions and trees are served in clear (the share flag is then cleared in the answer).
    #[serde(default)]
    pub reject_unencrypted: bool,
}

/// How the server fills the `Nonce` of the transform header of an encrypted response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionNonce {
    /// Random bytes for every message.
    #[default]
    Random,
    /// An 8-byte little-endian counter starting at 1, then random bytes fixed for the session
    /// filling the rest of the cipher's nonce (3 bytes for CCM, 4 for GCM).
    Counter,
}

/// `TREE_CONNECT` behaviour.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePersona {
    /// `TreeId` allocation.
    pub tree_id: IdScheme,
    /// When set, a tree connect whose server part is neither one of `server_names`, the
    /// persona's names, nor an IP address fails with `status.bad_network_name`.
    pub strict_name_checking: bool,
    /// Extra names the server answers to.
    #[serde(default)]
    pub server_names: Vec<String>,
    /// A path without `\\server\` is a share name, and a path that names no share is
    /// `status.bad_network_name` (Samba). Without it such a path must be `\\server\share`,
    /// and anything else is `status.invalid_parameter`.
    #[serde(default)]
    pub bare_share_names: bool,
}

/// Kind of share, as sent in `TREE_CONNECT` responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareKind {
    Disk,
    Pipe,
    Print,
}

impl ShareKind {
    /// `ShareType` byte of the tree connect response.
    pub fn wire(self) -> u8 {
        match self {
            ShareKind::Disk => 0x01,
            ShareKind::Pipe => 0x02,
            ShareKind::Print => 0x03,
        }
    }
}

/// One share.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharePersona {
    pub name: String,
    pub kind: ShareKind,
    /// `STYPE_*` value reported by `srvsvc` (with 0x80000000 for special shares).
    pub srvsvc_type: u32,
    pub remark: String,
    /// Included in `NetrShareEnum` answers.
    pub listed: bool,
    /// `ShareFlags` of the tree connect response. `SMB2_SHAREFLAG_ENCRYPT_DATA` (0x8000) makes
    /// the share require encryption (see `session.reject_unencrypted`).
    pub flags: u32,
    /// `Capabilities` of the tree connect response.
    pub capabilities: u32,
    /// `MaximalAccess` per kind of session; `None` refuses the tree connect.
    pub access: ShareAccess,
    /// Accept writes into the filesystem when it supports them; otherwise refuse with
    /// `status.write_refused`.
    #[serde(default)]
    pub writable: bool,
    /// Volume information for disk shares.
    #[serde(default)]
    pub volume: Option<VolumePersona>,
    /// Self-relative security descriptor returned for objects of this share when the
    /// filesystem has none.
    #[serde(default)]
    pub security_descriptor: HexBytes,
    /// The same for directories; empty: `security_descriptor`.
    #[serde(default)]
    pub directory_security_descriptor: HexBytes,
    /// The same for the root of the share; empty: `directory_security_descriptor`.
    #[serde(default)]
    pub root_security_descriptor: HexBytes,
    /// `shi1005_flags` reported by `NetrShareGetInfo` level 1005.
    #[serde(default)]
    pub shi1005_flags: u32,
    /// Self-relative share security descriptor reported by `NetrShareGetInfo` level 502
    /// (empty: a NULL descriptor).
    #[serde(default)]
    pub share_security_descriptor: HexBytes,
    /// Local path reported by `srvsvc` levels 2 and 502.
    #[serde(default)]
    pub path: String,
    /// When set, only authenticated sessions of these users (case-insensitive) may connect;
    /// other authenticated sessions are refused with `status.access_denied`. Anonymous and guest
    /// sessions follow `access`.
    #[serde(default)]
    pub valid_users: Option<Vec<String>>,
}

/// A home share served under the session's user name (Samba `[homes]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomesPersona {
    /// Name used for anonymous and guest sessions (the guest account, such as `nobody`).
    pub guest_name: String,
    /// Path reported for anonymous and guest sessions.
    pub guest_path: String,
    /// Path reported for an authenticated user; `{user}` is replaced by the user name.
    pub path_template: String,
    pub remark: String,
    /// `STYPE_*` value reported by `srvsvc`.
    pub srvsvc_type: u32,
    /// Position of the share in `NetrShareEnum` answers (0 = first; past the end = last).
    pub list_position: usize,
    pub flags: u32,
    pub capabilities: u32,
    /// `MaximalAccess` per session kind; `None` refuses the tree connect.
    pub access: ShareAccess,
    /// Volume information (required by disk shares).
    pub volume: VolumePersona,
    #[serde(default)]
    pub security_descriptor: HexBytes,
    #[serde(default)]
    pub directory_security_descriptor: HexBytes,
    #[serde(default)]
    pub root_security_descriptor: HexBytes,
    #[serde(default)]
    pub writable: bool,
    /// Share security descriptor for `NetrShareGetInfo` level 502.
    #[serde(default)]
    pub share_security_descriptor: HexBytes,
    /// What the home of another account answers. `None`: like any name that is no share.
    #[serde(default)]
    pub other_accounts: Option<HomesOthers>,
    /// The account of `files.security` whose home `root_security_descriptor` was taken from.
    /// For another account of that list, the engine puts its SID and its first (primary) group
    /// where this one's stand. `None`: every home has the descriptor as it is.
    #[serde(default)]
    pub root_descriptor_account: Option<String>,
    /// A share name that connects the session's home besides the user's own name (Samba's
    /// `[homes]` section answers to `homes`).
    #[serde(default)]
    pub section_name: Option<String>,
}

/// The homes a session may not connect (Samba `valid users = %S`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomesOthers {
    /// Status of the tree connect.
    pub status: u32,
    /// Accounts of the server beyond those the handler knows (system accounts).
    #[serde(default)]
    pub names: Vec<String>,
}

/// Maximal access granted per session kind; `None` denies the tree connect.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareAccess {
    pub anonymous: Option<u32>,
    pub guest: Option<u32>,
    pub authenticated: Option<u32>,
}

/// File-system information of a disk share.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumePersona {
    pub label: String,
    pub serial_number: u32,
    pub creation_time_unix_secs: u64,
    pub supports_objects: bool,
    /// File-system name, such as `NTFS`.
    pub fs_name: String,
    pub fs_attributes: u32,
    pub max_component_name_length: u32,
    pub total_allocation_units: u64,
    pub available_allocation_units: u64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
    pub device_type: u32,
    pub device_characteristics: u32,
    /// The seven `u32` fields of `FileFsSectorSizeInformation`.
    pub sector_size_information: [u32; 7],
    /// `FileFsObjectIdInformation` (64 bytes); empty refuses the class.
    #[serde(default)]
    pub object_id: HexBytes,
    /// `VolumeId` half of the `QFid` create context answer.
    pub volume_id: u64,
}

impl SharePersona {
    /// The descriptor of an object that has none of its own.
    pub(crate) fn descriptor_for(&self, root: bool, directory: bool) -> &[u8] {
        let dir = if self.directory_security_descriptor.0.is_empty() {
            &self.security_descriptor
        } else {
            &self.directory_security_descriptor
        };
        if root && !self.root_security_descriptor.0.is_empty() {
            &self.root_security_descriptor.0
        } else if directory {
            &dir.0
        } else {
            &self.security_descriptor.0
        }
    }
}

impl VolumePersona {
    /// The label of the share `share`: `{share}` in it stands for the share's name.
    pub(crate) fn label_for(&self, share: &str) -> String {
        self.label.replace("{share}", share)
    }
}

/// Handles, listings and file information.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePersona {
    /// Persistent half of `FileId`.
    pub persistent_id: IdScheme,
    /// Volatile half of `FileId`.
    pub volatile_id: IdScheme,
    /// Include `.` and `..` in directory listings.
    pub dot_entries: bool,
    /// Include them at the root of a share too.
    pub dot_entries_at_root: bool,
    /// The server makes a new directory under a temporary name and renames it: a watch of the
    /// directory that holds it is told of the temporary name, and the temporary name counts
    /// against `path_limits.max_name_bytes`.
    #[serde(default)]
    pub directory_temporary_name: Option<TemporaryNamePersona>,
    /// `OplockLevel` granted on every open.
    pub oplock_level: u8,
    /// Answer the `MxAc` create context.
    pub answer_maximal_access_context: bool,
    /// Answer the `QFid` create context.
    pub answer_query_on_disk_id_context: bool,
    /// Name of the default data stream in `FileStreamInformation`.
    pub default_stream_name: String,
    /// `FileAlignmentInformation`.
    pub alignment_requirement: u32,
    /// `FileModeInformation` for a handle opened without options.
    pub mode: u32,
    /// Fields of an open on a named pipe.
    pub pipe_open: PipeOpenInfo,
    /// Granted access of a `MAXIMUM_ALLOWED` open on a pipe.
    pub pipe_maximal_access: u32,
    /// Oplock and lease grants decided per open (MS-SMB2 3.3.5.9). `None` answers every open
    /// with `oplock_level` and ignores lease requests.
    #[serde(default)]
    pub oplocks: Option<OplockPersona>,
    /// Answers to durable-handle create contexts (`DHnQ`, `DH2Q`, `DHnC`, `DH2C`). `None`
    /// ignores them.
    #[serde(default)]
    pub durable: Option<DurablePersona>,
    /// A `CREATE` response without contexts and a `READ` or `WRITE` response without data end
    /// after their fixed part, as Samba sends them; otherwise one zero byte follows.
    #[serde(default)]
    pub trim_empty_buffers: bool,
    /// Byte-range locks (MS-FSA 2.1.5.7). `None`: every `LOCK` succeeds and none is kept.
    #[serde(default)]
    pub byte_range_locks: Option<ByteRangeLockPersona>,
    /// What `CREATE` checks on a disk share and the attributes it stores. `None`: only the
    /// checks an open needs, and the filesystem chooses the attributes.
    #[serde(default)]
    pub create: Option<CreatePersona>,
    /// Where `QUERY_INFO` differs from the engine's plain answers. `None`: the classes of
    /// MS-FSCC with no access check, and `status.invalid_info_class` for the rest.
    #[serde(default)]
    pub query: Option<QueryPersona>,
    /// Name returned by `FileAlternateNameInformation` (class 21, SMB1 level 0x0108) when the
    /// filesystem gives no short name. `None` returns the long name. Directory listings are not
    /// affected: their `ShortName` field carries only what the filesystem gives.
    #[serde(default)]
    pub alternate_name: Option<AlternateNamePersona>,
    /// How long a name may be, for `CREATE`, rename targets and SMB1 paths. `None`: only the
    /// engine's own limits (255 UTF-16 units a component, 128 components).
    #[serde(default)]
    pub path_limits: Option<PathLimitsPersona>,
    /// What `CHANGE_NOTIFY` reports. `None`: a request waits until it is cancelled or its
    /// handle goes, and no change is ever reported.
    #[serde(default)]
    pub notify: Option<NotifyPersona>,
    /// How directory search patterns are answered. `None`: `*.*` matches every name and a
    /// pattern with a separator finds no file.
    #[serde(default)]
    pub search: Option<SearchPersona>,
    /// What `SET_INFO` answers to requests it does not serve. `None`: a short basic
    /// information buffer is `status.info_length_mismatch`, other classes and information
    /// types get the engine's usual statuses.
    #[serde(default)]
    pub set_info: Option<SetInfoPersona>,
    /// Renaming a directory to a name directly inside itself. A name further down, and either
    /// without this value, is refused `access_denied`.
    #[serde(default)]
    pub rename_into_child_status: Option<u32>,
    /// The order a `CREATE` response lists its contexts in, by name, whatever order the request
    /// had them in; a name the request repeats is answered once. Names not listed follow. Empty:
    /// every context is answered where the request had it, as often as it had it.
    #[serde(default)]
    pub create_context_order: Vec<String>,
    /// Extended attributes kept on files and directories (`SET_INFO` and `QUERY_INFO`
    /// classes 15 and 7, the `ExtA` create context). `None`: a set is refused and no file
    /// has any.
    #[serde(default)]
    pub extended_attributes: Option<EaPersona>,
    /// `FileLinkInformation` on a filesystem that keeps hard links. `None`: refused.
    #[serde(default)]
    pub hard_links: Option<HardLinkPersona>,
    /// Security descriptors a client sets and what they allow, mapped as a server with POSIX
    /// permissions maps them. `None`: `SET_INFO` of a descriptor is refused and access is
    /// decided by the tree connect and the attributes alone.
    #[serde(default)]
    pub security: Option<SecurityPersona>,
    /// `FLUSH` needs write or append access.
    #[serde(default)]
    pub flush_needs_write: bool,
    /// The answer to `FLUSH` on a named pipe. Absent: success.
    #[serde(default)]
    pub pipe_flush_status: Option<u32>,
    /// The answer to a `WRITE` on a directory by an open that may write; without write access
    /// it is access denied. Absent: `status.invalid_device_request` whatever the access. A
    /// `READ` is `status.invalid_device_request` in both, and with this set, before access is
    /// looked at.
    #[serde(default)]
    pub directory_write_status: Option<u32>,
}

/// Extended attributes as a server keeps them.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EaPersona {
    /// The largest list of one file, counted as `list_overhead` plus, per attribute,
    /// `entry_overhead` and the name and the value each rounded up to four bytes.
    pub max_list_bytes: u32,
    pub list_overhead: u32,
    pub entry_overhead: u32,
    /// Longer names are cut to this many bytes.
    pub max_name_bytes: u16,
    /// Characters no name may hold, besides the control characters.
    pub invalid_name_chars: String,
    /// Names the server keeps for itself (case-insensitive).
    #[serde(default)]
    pub protected_names: Vec<String>,
    /// Prefixes of such names (case-insensitive).
    #[serde(default)]
    pub protected_prefixes: Vec<String>,
    /// The list holds the attribute set first, then the others by name length and name.
    /// `false`: in the order they were added.
    pub sort_by_name_after_first: bool,
    /// What a byte of 0x80 or more in a name counts for in the length the names are sorted
    /// by: a server that keeps names in UTF-8 counts 2. Zero stands for 1.
    #[serde(default)]
    pub high_byte_sort_length: u8,
    /// The answer to a name with a character it may not hold.
    pub bad_name_status: u32,
    /// The answer to a set that would pass `max_list_bytes`.
    pub list_too_large_status: u32,
    /// The answer to a query of the list of a file that has none.
    pub none_status: u32,
    /// The least a file that has attributes is said to occupy (`AllocationSize`).
    #[serde(default)]
    pub allocation_bytes: u64,
}

/// `FileLinkInformation`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardLinkPersona {
    /// Replacing a name whose file is open, the linked file itself included.
    pub open_target_status: u32,
    /// Replacing a name whose file is read-only.
    pub read_only_target_status: u32,
    /// Linking a directory, or replacing one.
    pub directory_status: u32,
    /// A target that leaves the share through `..`.
    pub dot_dot_status: u32,
    /// Renaming one name of a file onto another name of it with replacement.
    pub rename_onto_link_status: u32,
}

/// Security descriptors and the identities they speak of.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityPersona {
    /// The `SecD` context of a `CREATE` is applied to the file it makes, and one that cannot
    /// be read refuses the `CREATE` with this status, whether it would make a file or not.
    /// Absent: the context is ignored.
    #[serde(default)]
    pub create_descriptor_invalid_status: Option<u32>,
    /// Accounts by user name (compared without case).
    #[serde(default)]
    pub accounts: BTreeMap<String, SecurityAccount>,
    /// The answer to a descriptor that ends before what it says it holds.
    pub malformed_descriptor_status: u32,
    /// The answer to an owner or group that could not own an object.
    pub invalid_owner_status: u32,
    /// An open of a directory also holds `FILE_READ_ATTRIBUTES`.
    pub directory_read_attributes: bool,
    /// Rights a share that refuses writes takes from the maximal access of an object.
    pub read_only_share_strips: u32,
    /// Rights the read-only attribute takes from it.
    pub read_only_attribute_strips: u32,
    /// A DACL without entries changes nothing.
    #[serde(default)]
    pub empty_dacl_keeps: bool,
}

/// One account: its SID and the SIDs of its groups, in the `S-1-...` form, the primary group
/// first.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAccount {
    pub sid: String,
    #[serde(default)]
    pub groups: Vec<String>,
    /// The Unix user id of the account: an entry naming `S-1-22-1-<uid>` speaks of it.
    #[serde(default)]
    pub uid: Option<u32>,
}

/// The limits of the filesystem behind a POSIX server, in bytes of UTF-8. They come on top of
/// the engine's own.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathLimitsPersona {
    /// Longest last component: `status.object_name_invalid` above it.
    pub max_name_bytes: u32,
    /// Longest path of the directory that holds the name, from the root of the share and with
    /// its separators: `status.object_path_not_found` above it.
    pub max_parent_bytes: u32,
}

/// The answers to a rename over a directory: one that is empty is replaced by a directory.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameOntoDirectory {
    /// A directory onto a directory that has entries.
    pub not_empty: u32,
    /// A directory onto a file, or a file onto a directory.
    pub kind_mismatch: u32,
}

/// Statuses of `FSCTL_VALIDATE_NEGOTIATE_INFO` requests that cannot be checked.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateNegotiateErrors {
    /// A `FileId` other than all ones.
    pub file_id: u32,
    /// An input that is too short for what it says it holds.
    pub malformed: u32,
    /// An output buffer too small for the answer.
    pub output_too_small: u32,
}

/// `FILE_NOTIFY_CHANGE_*` bits by the field of `FileBasicInformation` that changed.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicFilters {
    pub attributes: u32,
    pub creation_time: u32,
    pub last_access_time: u32,
    pub last_write_time: u32,
}

/// Statuses of `SET_INFO` requests that change nothing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetInfoPersona {
    /// The `FileModeInformation` bits that are accepted; any other is `bad_buffer_status`.
    /// Absent: the bits MS-FSA 2.1.5.15.6 names.
    #[serde(default)]
    pub mode_bits: Option<u32>,
    /// `FilePositionInformation` is kept for each open: what was set, or where the last
    /// `READ` ended, is what queries report.
    #[serde(default)]
    pub keeps_position: bool,
    /// A buffer too short for its class (basic, end of file, allocation, disposition,
    /// position, mode), a mode with unknown bits, and an empty rename target.
    pub bad_buffer_status: u32,
    /// Status per file information class, for classes that are not served.
    #[serde(default)]
    pub file_class_status: BTreeMap<u8, u32>,
    /// Any class of file-system information.
    pub file_system_status: u32,
    /// Quota information and unknown information types.
    pub other_type_status: u32,
    /// A mark for deletion is cleared through any open of the name, one without `DELETE`
    /// included.
    #[serde(default)]
    pub unmark_without_delete: bool,
    /// A directory marked for deletion reports no links.
    #[serde(default)]
    pub pending_directory_has_no_links: bool,
    /// A rename answers for its target (the name itself, a name already there, a missing
    /// parent) before it looks at the access of the open.
    #[serde(default)]
    pub rename_checks_names_first: bool,
    /// The status of a rename to a new name on a share that refuses writes. Absent: as other
    /// writes.
    #[serde(default)]
    pub read_only_rename_status: Option<u32>,
    /// What a rename over a directory answers. Absent: access denied, and nothing is
    /// replaced.
    #[serde(default)]
    pub rename_onto_directory: Option<RenameOntoDirectory>,
    /// Attributes the first `WRITE` of an open adds to the file.
    #[serde(default)]
    pub first_write_adds_attributes: u32,
    /// Attributes a rename adds to a file (not to a directory).
    #[serde(default)]
    pub rename_adds_attributes: u32,
    /// A time beyond the sign bit that is neither -1 nor -2 is stored as the latest time, not
    /// refused.
    #[serde(default)]
    pub negative_times_are_latest: bool,
    /// The directory attribute named for a file is dropped, not refused.
    #[serde(default)]
    pub directory_bit_on_file_ignored: bool,
}

/// Where a server's `QUERY_DIRECTORY` differs from the pattern rules of MS-FSA.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchPersona {
    /// The answer to a pattern that holds `\` or `/`, before access is checked.
    pub separator_status: u32,
    /// `*.*` matches every name (Windows); `false`: only names with a period.
    pub star_dot_star_matches_all: bool,
    /// The entry `..` is matched as if it were named `.`.
    pub dot_dot_matches_as_dot: bool,
    /// The patterns `.` and `..` find nothing.
    pub dot_patterns_match_nothing: bool,
    /// A pattern also finds a name by its generated 8.3 name (`files.alternate_name`).
    pub short_names_match: bool,
    /// A search keeps its whole listing and each request filters it by its own pattern; a
    /// search whose first pattern has no wildcard holds that name alone, and only the request
    /// that starts a search can answer "no such file".
    #[serde(default)]
    pub pattern_per_request: bool,
    /// The answer to a pattern that holds a NUL character. Absent: it is part of the name.
    #[serde(default)]
    pub nul_status: Option<u32>,
}

/// The changes a server reports to watches of a directory.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyPersona {
    /// The answer when the changes do not fit, or some were dropped (`STATUS_NOTIFY_ENUM_DIR`).
    pub enum_dir: u32,
    /// The answer to requests that wait on a directory that is being deleted.
    pub delete_pending: u32,
    pub file_created: ChangeReport,
    pub directory_created: ChangeReport,
    /// `FileLinkInformation`: the new name.
    #[serde(default)]
    pub file_linked: ChangeReport,
    /// A `WRITE` with data.
    pub file_written: ChangeReport,
    /// How long after the first `WRITE` of a handle the write time is told again, and with it
    /// every write so far (a handle that wrote nothing since is closed without a report).
    /// Zero: never.
    #[serde(default)]
    pub delayed_write_ms: u64,
    /// The `CLOSE` of a handle that wrote.
    pub file_write_closed: ChangeReport,
    /// A `CREATE` that replaced a file.
    pub file_overwritten: ChangeReport,
    /// `FileEndOfFileInformation`.
    pub file_truncated: ChangeReport,
    /// `FileBasicInformation`.
    pub attributes_set: ChangeReport,
    /// `FileFullEaInformation` that sets a value or removes an attribute the file has.
    #[serde(default)]
    pub ea_changed: ChangeReport,
    /// A security descriptor set with a DACL.
    #[serde(default)]
    pub security_changed: ChangeReport,
    /// A rename within a directory.
    pub file_renamed: ChangeReport,
    pub directory_renamed: ChangeReport,
    /// The old name of a move to another directory.
    pub file_moved_from: ChangeReport,
    /// The new name of a move to another directory.
    pub file_moved_to: ChangeReport,
    pub directory_moved_from: ChangeReport,
    pub directory_moved_to: ChangeReport,
    pub file_deleted: ChangeReport,
    pub directory_deleted: ChangeReport,
    /// What changes nothing (basic information already held, an end of file or a sparse state
    /// the file has, a change time alone) is not reported.
    #[serde(default)]
    pub unchanged_silent: bool,
    /// `FSCTL_SET_SPARSE` that changes the file.
    #[serde(default)]
    pub sparse_changed: ChangeReport,
    /// `FileAllocationInformation` at or above the end of the file.
    #[serde(default)]
    pub allocation_set: ChangeReport,
    /// `FileAllocationInformation` below the end of the file, which truncates it.
    #[serde(default)]
    pub allocation_shrunk: ChangeReport,
    /// Told after `attributes_set` when the creation time changes.
    #[serde(default)]
    pub creation_time_set: ChangeReport,
    /// The filters `FileBasicInformation` is reported with to watches of a tree above, by what
    /// it changed. Absent: `attributes_set.below` as it is.
    #[serde(default)]
    pub basic_below: Option<BasicFilters>,
}

/// What one operation tells: steps in order, each a list of `[action, filter]` records, where
/// `action` is a `FILE_ACTION_*` value (a `RENAMED_NEW_NAME`, 5, carries the new name) and
/// `filter` the `FILE_NOTIFY_CHANGE_*` bits that report it. A waiting request is answered with
/// the first step it is told of; the rest waits for the next one.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReport {
    /// To watches of the directory that holds the name.
    #[serde(default)]
    pub here: Vec<Vec<(u32, u32)>>,
    /// To watches of a tree above that directory.
    #[serde(default)]
    pub below: Vec<Vec<(u32, u32)>>,
}

/// The name a new directory has before it gets its own.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporaryNamePersona {
    /// The name, with `{pid}` (a number of this connection in `pid_min..=pid_max`), `{unique}`
    /// (a 64-bit number of this connection) and `{name}` (the directory's own name).
    pub template: String,
    /// Smallest `{pid}`.
    pub pid_min: u32,
    /// Largest `{pid}`.
    pub pid_max: u32,
}

/// Generated 8.3 names for `FileAlternateNameInformation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternateNamePersona {
    /// How a name that is not a valid 8.3 name is turned into one. A valid 8.3 name is
    /// returned unchanged, case kept.
    pub scheme: ShortNameScheme,
    /// Leading characters of the long name kept in a generated name (1 to 6).
    pub prefix_chars: u8,
    /// Name returned for the root directory of a share.
    pub root_name: String,
}

/// 8.3 name generation scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortNameScheme {
    /// Samba's `hash2` mangling: the first `prefix_chars` characters upper-cased (`_` when not
    /// an ASCII letter, digit or one of `_-$~`), then base-36 digits of a 31-bit FNV-1 hash of
    /// the upper-cased name up to its last dot, `~` in the seventh place, and up to three
    /// ASCII characters of the extension upper-cased.
    SambaHash2,
}

/// How a server answers `QUERY_INFO` (and `QUERY_DIRECTORY` on what is not a directory).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryPersona {
    /// Bytes of the output buffer of a `QUERY_DIRECTORY` that entries may not use; a buffer
    /// of no more than these is `invalid_parameter`. Zero: all of it is for entries.
    #[serde(default)]
    pub directory_buffer_overhead: u32,
    /// Directory information classes answered with a fixed status.
    #[serde(default)]
    pub directory_class_status: BTreeMap<u8, u32>,
    /// File information classes a named pipe answers with a fixed status.
    #[serde(default)]
    pub pipe_class_status: BTreeMap<u8, u32>,
    /// Access a file information class needs, by class: any one of the bits of the mask.
    #[serde(default)]
    pub file_class_access: BTreeMap<u8, u32>,
    /// File information classes answered with a fixed status.
    #[serde(default)]
    pub file_class_status: BTreeMap<u8, u32>,
    /// File-system information classes answered with a fixed status.
    #[serde(default)]
    pub fs_class_status: BTreeMap<u8, u32>,
    /// `FileModeInformation` holds the file's attributes instead of `files.mode`.
    pub mode_is_attributes: bool,
    /// The control bit `SE_DACL_PROTECTED` stays in a descriptor asked for with its owner or
    /// group, with or without the DACL.
    pub keep_dacl_protected: bool,
    /// Answer `FileNameInformation` (9) with the path from the share root.
    pub name_information: bool,
    /// A `FileNameInformation` buffer too small for the name alone (the length field not
    /// counted) is answered as for an empty name.
    #[serde(default)]
    pub omit_unfitting_name: bool,
    /// Answer `FileDispositionInformation` (13), `FileAllocationInformation` (19) and
    /// `FileEndOfFileInformation` (20), classes that otherwise only set.
    pub set_classes_readable: bool,
    /// Answer `FileFsLabelInformation` (2), with the label as single bytes.
    pub label_information: bool,
    /// Shortest output buffer of a file information class, where it is not the structure's size:
    /// a shorter buffer is `STATUS_INFO_LENGTH_MISMATCH`, a longer one that cannot hold the
    /// answer is `STATUS_BUFFER_OVERFLOW`.
    #[serde(default)]
    pub file_class_minimum: BTreeMap<u8, u32>,
    /// The same for file-system information classes.
    #[serde(default)]
    pub fs_class_minimum: BTreeMap<u8, u32>,
    /// `InfoType` 4 (quota) on a file.
    pub quota_info_type: u32,
    /// An `InfoType` that is none of the four.
    pub unknown_info_type: u32,
    /// `QUERY_DIRECTORY` on a handle that is not a directory.
    pub directory_query_on_file: u32,
}

/// The checks of `CREATE` on a disk share (SMB2), and the attributes of a new file.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePersona {
    /// Highest `ImpersonationLevel` accepted.
    pub max_impersonation_level: u32,
    /// The answer above it.
    pub bad_impersonation_level: u32,
    /// `CreateOptions` bits answered with `status.invalid_parameter`.
    pub refused_options: u32,
    /// `status.invalid_parameter` for a directory that is also a non-directory, for a directory
    /// with a disposition that replaces, and for such a disposition on a directory.
    pub refuse_directory_replace: bool,
    /// `DELETE_ON_CLOSE` on an open that was not given `DELETE`.
    pub delete_on_close_without_delete: u32,
    /// `DELETE_ON_CLOSE` on the root of a share.
    pub root_delete_on_close: u32,
    /// Deleting a read-only file (`DELETE_ON_CLOSE` or `FileDispositionInformation`).
    pub cannot_delete: u32,
    /// Access bits that a read-only file does not give.
    pub read_only_denies: u32,
    /// A name that is not well-formed UTF-16.
    pub illegal_character: u32,
    /// Path names as a POSIX server reads them: `/` separates too, repeated separators count
    /// once, `..` goes up, and `.` is refused.
    pub resolve_dot_names: bool,
    /// Refuse an `RqLs`, `DHnQ` or `AlSi` context of the wrong length and a context whose name
    /// is shorter than four bytes.
    pub strict_contexts: bool,
    /// Attribute bits that a new or replaced file or directory keeps from the request.
    pub kept_attributes: u32,
    /// Bits added to a new or replaced file.
    pub new_file_attributes: u32,
    /// Bits that a replacing disposition must name when the file has them.
    pub replace_must_repeat: u32,
    /// Request bits that the answer of a `CREATE` making a file reports without storing them.
    pub echoed_attributes: u32,
    /// Attribute bits with which a `CREATE` of a directory is `invalid_parameter`.
    #[serde(default)]
    pub directory_refused_attributes: u32,
    /// The answer to a name that ends in a separator, asked for with
    /// `NON_DIRECTORY_FILE`. Absent: the name is taken without it.
    #[serde(default)]
    pub trailing_separator_status: Option<u32>,
    /// The `AllocationSize` asked for with `AlSi` is what the open reports for a file it
    /// makes or replaces, until the file needs more. Absent: the context is ignored.
    #[serde(default)]
    pub allocation_size_reported: bool,
    /// The `ExtA` context also sets the attributes of a file that a disposition replaces.
    #[serde(default)]
    pub replace_applies_eas: bool,
    /// `FILE_CREATE` with `NON_DIRECTORY_FILE` on a directory is `file_is_a_directory`, not a
    /// name collision.
    #[serde(default)]
    pub type_before_collision: bool,
    /// A share that gives less than asked is looked at after the name is found (a missing
    /// parent, a collision and a missing target are told first), and a disposition that would
    /// make a file on a share that refuses writes finds no name.
    #[serde(default)]
    pub share_access_after_lookup: bool,
    /// `FILE_SUPERSEDE` need not repeat the attributes of `replace_must_repeat`.
    #[serde(default)]
    pub supersede_replaces_attributes: bool,
    /// A name that begins with `.` is reported with the hidden attribute.
    #[serde(default)]
    pub dot_files_hidden: bool,
}

/// Byte-range locks: kept per file, shared by the connections of a caching scope, enforced on
/// SMB2 `READ` and `WRITE`, and released when their open is closed. A lock that is not asked
/// to fail immediately waits (`STATUS_PENDING`) for a later `LOCK` request on the file. The
/// statuses of a bad range, a directory and a conflict are `status.invalid_lock_range`,
/// `status.invalid_device_request` and `status.lock_not_granted`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRangeLockPersona {
    /// A `READ` or `WRITE` that a lock forbids.
    pub conflict: u32,
    /// Unlocking a range that is not locked; also a waiting lock whose open, tree or session
    /// goes away.
    pub not_locked: u32,
    /// A lock on an open whose access does not allow it (named pipes included).
    pub bad_access: u32,
    /// Granted access bits, any one of which allows a shared lock.
    pub shared_access: u32,
    /// Granted access bits, any one of which allows an exclusive lock.
    pub exclusive_access: u32,
    /// Closing an open (releasing its locks) lets waiting requests try again. When false, only
    /// a later `LOCK` or unlock request on the file does.
    pub close_wakes_waiters: bool,
}

/// Oplock and lease policy.
///
/// The level granted is the lower of what the client asked and what the persona allows, and
/// drops to what can coexist with the other opens of the same file on the connection: a
/// second open gets at most Level II (or a lease without write caching), and an open holding
/// an exclusive or batch oplock, or a lease with write caching, is broken (when `send_breaks`).
/// A write breaks the Level II oplocks and read leases of the file's other opens to none.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OplockPersona {
    /// Highest oplock level granted on a file: 0 none, 1 Level II, 8 exclusive, 9 batch.
    /// Directories never get an oplock.
    pub max_level: u8,
    /// Lease states that may be granted on a file (bits read 0x1, handle 0x2, write 0x4); 0
    /// grants no lease. Leases need dialect 2.1 or later and `SMB2_GLOBAL_CAP_LEASING` in the
    /// negotiated capabilities.
    #[serde(default)]
    pub file_lease_states: u32,
    /// Lease states that may be granted on a directory (read and handle only); 0 grants none.
    /// Needs a version 2 lease request and `SMB2_GLOBAL_CAP_DIRECTORY_LEASING`.
    #[serde(default)]
    pub directory_lease_states: u32,
    /// Send oplock and lease break notifications to the opens that must give up caching.
    /// Otherwise the existing grants stay and the new open gets no caching that conflicts.
    pub send_breaks: bool,
    /// With it set, an SMB2 `CREATE` that causes a break which must be acknowledged is
    /// answered `STATUS_PENDING` and completes when the acknowledgement (or a `CLOSE`) comes,
    /// and a break not acknowledged within this many milliseconds takes the caching away
    /// (MS-SMB2 3.3.2.1, 3.3.6.1, 3.3.6.5). 0: nothing waits. Only a `CREATE` that is alone
    /// in its frame or last of a compound waits.
    #[serde(default)]
    pub ack_timeout_ms: u32,
    /// A granted lease state keeps the bits outside read, handle and write caching that the
    /// request carried (`file_lease_states` still bounds those three).
    #[serde(default)]
    pub keep_unknown_lease_bits: bool,
    /// A version 1 lease request on a directory is granted too.
    #[serde(default)]
    pub directory_leases_for_v1: bool,
    /// Directory leases are granted without `SMB2_GLOBAL_CAP_DIRECTORY_LEASING` in the
    /// negotiated capabilities.
    #[serde(default)]
    pub directory_leases_unadvertised: bool,
    /// An open for attributes only gets no oplock, even when it is the only open (it can
    /// still get a lease).
    #[serde(default)]
    pub no_oplock_for_attribute_opens: bool,
    /// Oplocks and handle-caching leases do not mix: a lease requested beside another open's
    /// oplock gets read caching only, and an oplock requested beside a handle-caching lease
    /// gets none.
    #[serde(default)]
    pub handle_leases_exclude_oplocks: bool,
    /// Status of an acknowledgement that names an oplock level other than none or Level II;
    /// the break stays pending. Unset: the break ends with nothing left and the request gets
    /// `status.invalid_oplock_protocol` (MS-SMB2 3.3.5.22.1).
    #[serde(default)]
    pub bad_ack_level_status: Option<u32>,
    /// A 52-byte (version 2) lease request on a 2.x dialect grants nothing instead of being
    /// read as a version 1 request.
    #[serde(default)]
    pub lease_v2_needs_smb3: bool,
}

/// Durable handle policy (MS-SMB2 3.3.5.9.6 to 3.3.5.9.12). A durable request is granted only
/// to an open that got a batch oplock or a lease with handle caching.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurablePersona {
    /// Answer `SMB2_CREATE_DURABLE_HANDLE_REQUEST` (`DHnQ`).
    pub v1: bool,
    /// Answer `SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2` (`DH2Q`, dialect 3.0 and later).
    pub v2: bool,
    /// `Timeout` (milliseconds) of a `DH2Q` answer when the client asked for 0.
    pub default_timeout_ms: u32,
    /// Largest `Timeout` granted.
    pub max_timeout_ms: u32,
    /// Status of a reconnect request (`DHnC`, `DH2C`) that finds nothing to reconnect to
    /// (default `status.object_name_not_found`).
    #[serde(default)]
    pub reconnect_status: Option<u32>,
    /// A durable open of a connection that ends is kept (in the connections'
    /// [`crate::CachingScope`]) until it times out, another open of the file disturbs it, or a
    /// `DHnC` or `DH2C` takes it up again. Without it, and without a scope, a connection's
    /// opens end with it.
    #[serde(default)]
    pub reconnect: bool,
    /// A `DH2Q` whose `CreateGuid` an open of the same client (by `ClientGuid`, on any
    /// connection of the scope) was asked with is refused with this status, whether that open
    /// was made durable or not. Absent: the `CreateGuid` is not looked at.
    #[serde(default)]
    pub duplicate_create_guid_status: Option<u32>,
    /// The status of a reconnect by another user than the open's. Absent: access denied
    /// (MS-SMB2 3.3.5.9.7).
    #[serde(default)]
    pub other_user_status: Option<u32>,
    /// An open that holds byte-range locks is not kept when its connection ends.
    #[serde(default)]
    pub drops_locked_opens: bool,
}

/// Create response fields of a named-pipe open.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeOpenInfo {
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub attributes: u32,
    /// FILETIME reported for the four times of a pipe open (Samba reports the Unix epoch).
    #[serde(default)]
    pub time: u64,
}

/// RPC service behind a named pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeService {
    /// Server service: share enumeration and server information.
    Srvsvc,
    /// Workstation service: workstation information.
    Wkssvc,
    /// Binds per persona; every call is answered with `rpc.fault_unimplemented`.
    Generic,
    /// Answers from the pipe's recorded `transcript`.
    Transcript,
    /// Local security authority (`lsarpc`): policy information and SID / name translation,
    /// from `rpc.directory`.
    Lsarpc,
    /// Security account manager (`samr`): domains, users, groups and aliases, from
    /// `rpc.directory`.
    Samr,
    /// Service control manager (`svcctl`), from `rpc.services`.
    Svcctl,
    /// Remote registry (`winreg`), from `rpc.registry`.
    Winreg,
}

/// A named pipe on `IPC$`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipePersona {
    /// Pipe name without `\PIPE\` (for example `srvsvc`).
    pub name: String,
    pub service: PipeService,
    /// Interfaces accepted in a bind on this pipe.
    pub interfaces: Vec<RpcInterface>,
    /// Recorded calls answered by a `transcript` pipe.
    #[serde(default)]
    pub transcript: Vec<RpcCall>,
    /// Name of a pipe this one shares its transcript with (for aliases such as `lsass`).
    #[serde(default)]
    pub transcript_of: Option<String>,
}

/// One recorded RPC call: the request stub a reference server received and the stub (or
/// fault) it answered.
///
/// Context handles are translated: a 20-byte handle the reference returned at one of
/// `response_handles` is replaced by a fresh handle, and a request carrying that fresh handle
/// is matched as if it carried the recorded one. A request matches the first call with the
/// same operation number whose stub is equal after translation; failing that, the first call
/// with the same operation number and the same input handles; failing that, the first call
/// with the same operation number marked `default`; failing that, the pipe answers
/// `rpc.fault_op_range` when no call has the number and `rpc.fault_unimplemented` otherwise.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcCall {
    /// Index of the interface (in `interfaces`) the call belongs to.
    #[serde(default)]
    pub interface: usize,
    pub opnum: u16,
    /// Request stub as received.
    pub request: HexBytes,
    /// Offsets of context handles in `request`.
    #[serde(default)]
    pub request_handles: Vec<usize>,
    /// Response stub; ignored when `fault` is set.
    #[serde(default)]
    pub response: HexBytes,
    /// Offsets of context handles in `response`.
    #[serde(default)]
    pub response_handles: Vec<usize>,
    /// Answer with a fault PDU carrying this status instead of a response.
    #[serde(default)]
    pub fault: Option<u32>,
    /// Use this call for requests with this operation number that match no other call.
    #[serde(default)]
    pub default: bool,
}

/// An RPC interface identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcInterface {
    pub uuid: Uuid,
    pub version_major: u16,
    pub version_minor: u16,
}

/// How an enumeration that never has entries answers: an empty list and a status.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyEnum {
    /// `WERROR` returned.
    pub status: u32,
    /// Levels whose status differs.
    #[serde(default)]
    pub levels: BTreeMap<u32, u32>,
}

/// What `NetrRemoteTOD` reports besides the clock (MS-SRVS 2.2.4.105).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteTod {
    /// `tod_timezone`, minutes west of UTC.
    pub timezone: i32,
    /// `tod_tinterval`, ten-thousandths of a second per clock tick.
    pub tinterval: u32,
}

/// The `SERVER_INFO_102` members that level 101 does not have (MS-SRVS 2.2.4.42).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerInfo102 {
    pub users: u32,
    pub disc: u32,
    pub hidden: bool,
    pub announce: u32,
    pub anndelta: u32,
    pub licenses: u32,
    pub userpath: String,
}

/// DCE/RPC over named pipes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcPersona {
    /// Body of the `bind_nak` that answers a `bind` on a pipe that already has a bound
    /// context. `None`: the bind is processed like the first.
    #[serde(default)]
    pub rebind_nak: Option<HexBytes>,
    /// Upper bound of `max_xmit_frag` in a bind acknowledgement.
    pub max_xmit_frag: u16,
    /// Upper bound of `max_recv_frag` in a bind acknowledgement.
    pub max_recv_frag: u16,
    /// Association group allocation.
    pub assoc_group_id: IdScheme,
    /// Secondary address template; `{pipe}` is replaced by the pipe name.
    pub secondary_address: String,
    /// `reason` of a presentation context whose transfer syntaxes are all unsupported (this
    /// engine marshals NDR only, so NDR64 is always refused with it).
    pub reject_reason_transfer_syntax: u16,
    /// `reason` of a presentation context whose abstract syntax is not served on the pipe.
    pub reject_reason_abstract_syntax: u16,
    /// Answer to a bind-time feature negotiation context: the `reason` (feature flags) of a
    /// `negotiate_ack`; `None` treats it as an unknown syntax.
    #[serde(default)]
    pub bind_time_features: Option<u16>,
    /// `reject_reason` of a `bind_nak`, sent for an undecodable bind.
    pub bind_nak_reason: u16,
    /// `pfc_flags` of a fault PDU.
    pub fault_flags: u8,
    /// Fault status for an operation number outside the interface.
    pub fault_op_range: u32,
    /// Fault status for an implemented interface operation this engine does not serve.
    pub fault_unimplemented: u32,
    /// Fault status for undecodable stub data.
    pub fault_bad_stub: u32,
    /// Fault status for a request on an unknown context.
    pub fault_unknown_context: u32,
    /// First NDR referent id and step.
    pub referent_base: u32,
    pub referent_step: u32,
    /// `WERROR` for an unknown information level.
    pub werr_invalid_level: u32,
    /// `WERROR` for a level the session may not read.
    pub werr_access_denied: u32,
    /// `WERROR` (NERR) for an unknown share name.
    pub werr_net_name_not_found: u32,
    /// Share-enumeration and server-info levels restricted to authenticated sessions.
    pub admin_levels: Vec<u32>,
    /// What `NetrServerGetInfo` level 102 adds to level 101. Absent: level 102 is an
    /// unknown level.
    #[serde(default)]
    pub server_info_102: Option<ServerInfo102>,
    /// `NetrServerGetInfo` of an unknown level answers the level and the status alone,
    /// with no union pointer.
    #[serde(default)]
    pub server_info_unknown_level_bare: bool,
    /// `WERROR` of `NetrSessionEnum`, which answers an empty list. Absent: unimplemented.
    #[serde(default)]
    pub session_enum_status: Option<u32>,
    /// Drives of `NetrServerDiskEnum` (`C:`). Empty: the operation is unimplemented.
    #[serde(default)]
    pub server_disks: Vec<String>,
    /// `NetrConnectionEnum`, which answers an empty list. Absent: unimplemented.
    #[serde(default)]
    pub connection_enum: Option<EmptyEnum>,
    /// `NetrFileEnum`, which answers an empty list. Absent: unimplemented.
    #[serde(default)]
    pub file_enum: Option<EmptyEnum>,
    /// `NetrWkstaUserEnum`, which answers an empty list. Absent: unimplemented.
    #[serde(default)]
    pub wksta_user_enum: Option<EmptyEnum>,
    /// `NetrRemoteTOD`, which tells the time of the [`rsh_base::Env`] clock. Absent:
    /// unimplemented.
    #[serde(default)]
    pub remote_tod: Option<RemoteTod>,
    /// Which `FSCTL_PIPE_TRANSCEIVE` requests are answered with an interim `STATUS_PENDING`
    /// response (`AsyncId` = `MessageId`, `CreditCharge` 0) followed by the result as an
    /// asynchronous response granting no credit.
    #[serde(default)]
    pub transceive_interim: TransceiveInterim,
    /// Value of the single byte of an interim response's error body (`ErrorData` padding).
    #[serde(default)]
    pub interim_pad: u8,
    /// Report share paths and permissions in `NetrShareEnum` level 2 answers.
    #[serde(default)]
    pub share_level_2: bool,
    /// Share enumeration beyond `NetrShareEnum` levels 0 to 2 without a resume handle.
    #[serde(default)]
    pub share_enum: Option<ShareEnumPersona>,
    /// NDR referent ids of a response continue the count of non-NULL pointers the request
    /// carried (`referent_base + referent_step * n`) instead of starting at `referent_base`.
    #[serde(default)]
    pub referents_follow_request: bool,
    /// `NetrShareGetInfo` levels 2 and 502 report this connection's tree count across all
    /// shares as `current_uses`, instead of the trees connected to that share.
    #[serde(default)]
    pub get_info_uses_all_trees: bool,
    /// How long a `READ` on a pipe with nothing queued waits (interim `STATUS_PENDING`, then
    /// the data once a write produces some, or `status.pipe_empty` when the time is up),
    /// milliseconds. 0 answers `status.pipe_empty` at once.
    #[serde(default)]
    pub empty_read_wait_ms: u64,
    /// Account database answered by `lsarpc` and `samr` pipes. Absent: their calls fault
    /// with `fault_unimplemented`.
    #[serde(default)]
    pub directory: Option<DirectoryPersona>,
    /// Accounts with administrator rights on `svcctl` and `winreg`, as `AuthPolicy` names the
    /// principals it accepts.
    #[serde(default)]
    pub administrators: Vec<String>,
    /// Services answered by `svcctl` pipes. Absent: their calls fault with
    /// `fault_unimplemented`.
    #[serde(default)]
    pub services: Option<ServiceControlPersona>,
    /// Keys answered by `winreg` pipes. Absent: as for `services`.
    #[serde(default)]
    pub registry: Option<RegistryPersona>,
    /// Bounds of what clients may add to the overlay of services and keys.
    #[serde(default)]
    pub host_limits: HostLimits,
}

/// What `NetrShareEnum`, `NetrShareEnumSticky` and level 501 do.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareEnumPersona {
    /// `NetrShareEnumSticky` is served: it leaves out shares whose name ends in `$` and returns
    /// the number of shares it lists as the resume handle.
    pub sticky: bool,
    /// The resume handle is honoured: entries before it are skipped and the total counts the
    /// rest. One past the end is returned unchanged with no entry.
    pub resume: bool,
    /// Level 501 (name, type, remark, client-side caching flags) is answered, by
    /// `NetrShareGetInfo` too.
    pub level_501: bool,
    /// Level 502 is enumerated too, with this `current_uses`; absent: refused.
    #[serde(default)]
    pub level_502_uses: Option<u32>,
    /// `NetrShareGetInfo` level 501 of a share that does not exist (`ERROR_INVALID_NAME`);
    /// absent: `werr_net_name_not_found`, as for the other levels.
    #[serde(default)]
    pub level_501_missing_werror: Option<u32>,
}

/// A security identifier, written `S-1-5-21-…` in a persona.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sid {
    pub revision: u8,
    /// 48-bit identifier authority.
    pub authority: u64,
    /// At most 15 sub-authorities.
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    /// Parses `S-R-A-S1-S2…` (authority decimal or `0x` hexadecimal).
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s
            .strip_prefix("S-")
            .or_else(|| s.strip_prefix("s-"))?
            .split('-');
        let revision = parts.next()?.parse().ok()?;
        let a = parts.next()?;
        let authority = match a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16).ok()?,
            None => a.parse().ok()?,
        };
        if authority >= 1 << 48 {
            return None;
        }
        let sub_authorities = parts
            .map(|p| p.parse().ok())
            .collect::<Option<Vec<u32>>>()?;
        if sub_authorities.len() > 15 {
            return None;
        }
        Some(Self {
            revision,
            authority,
            sub_authorities,
        })
    }

    /// This SID with `rid` appended, when there is room for it.
    pub fn with_rid(&self, rid: u32) -> Option<Self> {
        if self.sub_authorities.len() >= 15 {
            return None;
        }
        let mut s = self.clone();
        s.sub_authorities.push(rid);
        Some(s)
    }

    /// The SID without its last sub-authority, and that sub-authority.
    pub fn split_rid(&self) -> Option<(Self, u32)> {
        let (&rid, rest) = self.sub_authorities.split_last()?;
        Some((
            Self {
                revision: self.revision,
                authority: self.authority,
                sub_authorities: rest.to_vec(),
            },
            rid,
        ))
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S-{}-", self.revision)?;
        if self.authority >= 1 << 32 {
            write!(f, "0x{:012X}", self.authority)?;
        } else {
            write!(f, "{}", self.authority)?;
        }
        for s in &self.sub_authorities {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for Sid {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::parse(&s).ok_or_else(|| format!("invalid SID {s:?}"))
    }
}

impl From<Sid> for String {
    fn from(s: Sid) -> Self {
        s.to_string()
    }
}

/// A domain as LSA and SAMR name it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryDomain {
    pub name: String,
    /// The name LSA lookups give the domain, when they spell it otherwise than `samr` does.
    #[serde(default)]
    pub lsa_name: Option<String>,
    /// Absent for a workgroup (LSA primary domain of a server that is not joined).
    #[serde(default)]
    pub sid: Option<Sid>,
}

/// LSA `PolicyDnsDomainInformation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsDomainPersona {
    pub name: String,
    pub dns_domain: String,
    pub dns_forest: String,
    pub guid: Uuid,
    #[serde(default)]
    pub sid: Option<Sid>,
}

/// Kind of a directory account (`SID_NAME_USE` 1, 2 and 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    User,
    Group,
    Alias,
}

/// Account times, FILETIME values (0: never).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccountTimes {
    pub last_logon: u64,
    pub last_logoff: u64,
    pub password_last_set: u64,
    pub account_expires: u64,
    pub password_can_change: u64,
    pub password_must_change: u64,
}

/// One account of a directory domain.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryAccount {
    pub name: String,
    pub rid: u32,
    pub kind: AccountKind,
    #[serde(default)]
    pub full_name: String,
    /// Admin comment (description).
    #[serde(default)]
    pub description: String,
    /// `UserAccountControl` (users) or group attributes (groups and aliases).
    #[serde(default)]
    pub account_control: u32,
    /// Primary group of a user; absent: `directory.default_primary_group`.
    #[serde(default)]
    pub primary_group: Option<u32>,
    #[serde(default)]
    pub home_directory: String,
    #[serde(default)]
    pub home_drive: String,
    /// The home drive is no string at all (a null pointer), not an empty one.
    #[serde(default)]
    pub null_home_drive: bool,
    #[serde(default)]
    pub script_path: String,
    #[serde(default)]
    pub profile_path: String,
    #[serde(default)]
    pub times: AccountTimes,
    #[serde(default)]
    pub bad_password_count: u16,
    #[serde(default)]
    pub logon_count: u16,
    /// Members of a group: RIDs of the same domain, as `SamrGetMembersInGroup` lists them. A
    /// user's primary group is reported by `SamrGetGroupsForUser` whether listed or not.
    #[serde(default)]
    pub members: Vec<u32>,
    /// Members of an alias: any SIDs.
    #[serde(default)]
    pub member_sids: Vec<Sid>,
    /// Left out of enumerations, display information and counts; lookups still find it.
    #[serde(default)]
    pub unlisted: bool,
    /// The `SamrOpen*` calls do not find it.
    #[serde(default)]
    pub unopenable: bool,
    /// LSA and SAMR name lookups do not find it (its SID is still translated).
    #[serde(default)]
    pub unnamed: bool,
}

/// Group and alias membership.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipPersona {
    /// `Attributes` reported for every group membership (`SE_GROUP_*`).
    pub group_attributes: u32,
}

/// How a call this engine never serves is refused.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum RpcRefusal {
    /// The call's outputs empty, with this `NTSTATUS`.
    Status { status: u32 },
    /// An RPC fault with this status.
    Fault { status: u32 },
}

/// Another SID that LSA lookups translate (well-known SIDs such as `S-1-1-0`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WellKnownSid {
    pub sid: Sid,
    pub name: String,
    /// `SID_NAME_USE` reported for it.
    pub sid_type: u16,
    /// Referenced domain the lookup names, and its SID.
    pub domain: String,
    pub domain_sid: Sid,
    /// The domain name a lookup by name gives, when it differs from `domain`.
    #[serde(default)]
    pub name_lookup_domain: Option<String>,
}

/// A domain whose SIDs are always translated: one that `well_known` does not name is named by
/// its last sub-authority (smbd's `Unix User` and `Unix Group`, `S-1-22-1-99999` being
/// `99999`). Names are not looked up backwards.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberedSidDomain {
    /// The domain's SID, e.g. `S-1-22-1`.
    pub sid: Sid,
    pub name: String,
    /// `SID_NAME_USE` of its members.
    pub sid_type: u16,
}

/// The privileges and LSA accounts of the server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegePersona {
    /// Every privilege the server knows, in its order (`LsarLookupPrivilegeValue`,
    /// `LsarLookupPrivilegeDisplayName`; names are matched without regard to case).
    pub list: Vec<Privilege>,
    /// How many of `list`, from the first, `LsarEnumeratePrivileges` returns. A resume context
    /// inside that range leaves the entries before it zeroed, as smbd does; one past it is
    /// answered `STATUS_NO_MORE_ENTRIES`.
    pub enumerated: usize,
    /// The accounts the server knows, with their privileges. `LsarEnumerateAccountRights` and
    /// the calls on an account handle answer `object_name_not_found` for any other SID
    /// (`LsarOpenAccount` itself opens any).
    #[serde(default)]
    pub accounts: Vec<PrivilegeAccount>,
    /// `LsarGetSystemAccessAccount` of a known account.
    pub system_access: u32,
    /// The rights `LsarOpenAccount` may ask for, as `directory.policy_access` for policies.
    #[serde(default)]
    pub account_access: Option<u32>,
    /// The descriptor `LsarQuerySecurityObject` returns, whatever information is asked.
    pub policy_security: PolicySecurityPersona,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Privilege {
    pub name: String,
    /// The low part of the LUID; the high part is 0.
    pub luid: u32,
    pub display_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeAccount {
    pub sid: Sid,
    /// Names from [`PrivilegePersona::list`], in the order the server returns them.
    #[serde(default)]
    pub privileges: Vec<String>,
}

/// A self-relative descriptor with an owner and access-allowed entries. `{domain}` in a SID
/// stands for the account domain's SID.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySecurityPersona {
    pub owner: String,
    pub aces: Vec<PolicyAce>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAce {
    pub sid: String,
    pub mask: u32,
}

/// Name an LSA lookup gives a SID it cannot translate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmappedName {
    /// Empty.
    #[default]
    Empty,
    /// The last sub-authority in decimal.
    Rid,
    /// The SID string.
    Sid,
}

/// SAMR domain information (`SamrQueryInformationDomain` levels 1, 2, 3 and 12, and
/// `SamrGetDomainPasswordInformation`). Durations are 100 ns units, negative as on the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainInfoPersona {
    pub min_password_length: u16,
    pub password_history_length: u16,
    pub password_properties: u32,
    pub max_password_age: i64,
    pub min_password_age: i64,
    pub force_logoff: i64,
    #[serde(default)]
    pub oem_information: String,
    #[serde(default)]
    pub replica_source: String,
    pub modified_count: u64,
    pub server_state: u32,
    pub server_role: u32,
    pub uas_compatibility_required: bool,
    /// The modification count (sequence number) is the server's clock in seconds, as smbd's
    /// default account database gives it, not `modified_count`.
    #[serde(default)]
    pub modified_count_is_time: bool,
    pub lockout_duration: i64,
    pub lockout_observation_window: i64,
    pub lockout_threshold: u16,
}

/// NT statuses of `lsarpc` and `samr` answers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DirectoryStatus {
    pub access_denied: u32,
    pub invalid_handle: u32,
    pub invalid_info_class: u32,
    pub invalid_parameter: u32,
    pub none_mapped: u32,
    pub some_not_mapped: u32,
    pub no_such_domain: u32,
    pub no_such_user: u32,
    pub more_entries: u32,
    pub no_such_group: u32,
    pub no_such_alias: u32,
    /// `STATUS_OBJECT_NAME_NOT_FOUND`: an LSA account the server does not have.
    pub object_name_not_found: u32,
    /// `STATUS_NO_SUCH_PRIVILEGE`.
    pub no_such_privilege: u32,
    /// `STATUS_PRIVILEGE_NOT_HELD`: `ACCESS_SYSTEM_SECURITY` asked for.
    pub privilege_not_held: u32,
}

impl Default for DirectoryStatus {
    /// The MS-ERREF values.
    fn default() -> Self {
        Self {
            access_denied: 0xC000_0022,
            invalid_handle: 0xC000_0008,
            invalid_info_class: 0xC000_0003,
            invalid_parameter: 0xC000_000D,
            none_mapped: 0xC000_0073,
            some_not_mapped: 0x0000_0107,
            no_such_domain: 0xC000_00DF,
            no_such_user: 0xC000_0064,
            more_entries: 0x0000_0105,
            no_such_group: 0xC000_0066,
            no_such_alias: 0xC000_0151,
            object_name_not_found: 0xC000_0034,
            no_such_privilege: 0xC000_0060,
            privilege_not_held: 0xC000_0061,
        }
    }
}

/// The account database behind native `lsarpc` and `samr` pipes: what RID cycling, user
/// enumeration and policy queries see.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryPersona {
    /// The server's own account domain (LSA `PolicyAccountDomainInformation`, first SAMR
    /// domain). Needs a SID.
    pub account_domain: DirectoryDomain,
    /// LSA `PolicyPrimaryDomainInformation`.
    pub primary_domain: DirectoryDomain,
    /// LSA `PolicyDnsDomainInformation`; absent: that level is refused.
    #[serde(default)]
    pub dns_domain: Option<DnsDomainPersona>,
    /// Second SAMR domain (`Builtin`, `S-1-5-32`). Needs a SID.
    pub builtin_domain: DirectoryDomain,
    #[serde(default)]
    pub accounts: Vec<DirectoryAccount>,
    /// Aliases of the builtin domain.
    #[serde(default)]
    pub builtin_aliases: Vec<DirectoryAccount>,
    #[serde(default)]
    pub well_known: Vec<WellKnownSid>,
    #[serde(default)]
    pub numbered_sid_domains: Vec<NumberedSidDomain>,
    pub domain_info: DomainInfoPersona,
    /// Primary group of users that name none.
    pub default_primary_group: u32,
    /// Null sessions may open policies and SAM servers.
    pub allow_anonymous: bool,
    /// Guest sessions may.
    pub allow_guest: bool,
    #[serde(default)]
    pub unmapped_name: UnmappedName,
    /// `MaxEntries` of a referenced domain list; absent: the number of entries.
    #[serde(default)]
    pub referenced_domains_max_entries: Option<u32>,
    /// `SamrConnect5` revision information.
    pub samr_revision: u32,
    pub samr_supported_features: u32,
    /// `WhichFields` of a `UserAllInformation` answer.
    #[serde(default)]
    pub user_all_which_fields: u32,
    /// `UnitsPerWeek` of logon hours (every hour allowed).
    pub logon_units_per_week: u16,
    /// Highest operation number of each interface; above it calls fault with
    /// `fault_op_range`, below it unimplemented calls with `fault_unimplemented`.
    pub lsarpc_max_opnum: u16,
    pub samr_max_opnum: u16,
    /// Most entries in one SAMR enumeration or display-information answer.
    pub enum_page: u32,
    /// Most names or SIDs translated by one call; above it the call is refused with
    /// `status.invalid_parameter`.
    #[serde(default = "default_max_lookup")]
    pub max_lookup: u32,
    /// Most context handles one pipe holds; the oldest is forgotten first.
    #[serde(default = "default_max_directory_handles")]
    pub max_handles: u32,
    /// A call naming an unknown or wrong context handle faults with this status (the RPC
    /// runtime's context mismatch); absent: it is answered with `status.invalid_handle`.
    #[serde(default)]
    pub bad_handle_fault: Option<u32>,
    #[serde(default)]
    pub status: DirectoryStatus,
    /// `SamrOpenGroup`, `SamrOpenAlias`, `SamrGetMembersInGroup`, `SamrGetMembersInAlias`,
    /// `SamrGetGroupsForUser` and `SamrGetAliasMembership`. Absent: unimplemented.
    #[serde(default)]
    pub membership: Option<MembershipPersona>,
    /// `LsarGetUserName`: the account domain user of an authenticated session, the `S-1-5-7`
    /// entry of `well_known` for a null session, the account with RID 501 for a guest.
    #[serde(default)]
    pub get_user_name: bool,
    /// `LsarLookupNames3`: `LsarLookupNames2` answering with whole SIDs.
    #[serde(default)]
    pub lookup_names3: bool,
    /// `LsarLookupSids3` and `LsarLookupNames4`, which MS-LSAT serves only on a netlogon
    /// secure channel this engine does not offer: how they are refused. Absent: unimplemented.
    #[serde(default)]
    pub netlogon_lookups: Option<RpcRefusal>,
    /// Empty strings of answers carry a buffer (a non-NULL pointer to nothing).
    #[serde(default)]
    pub empty_strings_have_buffers: bool,
    /// `MaximumLength` of the domain names `lsarpc` answers (referenced domain lists and
    /// policy information), and of the OEM names of `samr` display information, counts a
    /// terminating null.
    #[serde(default)]
    pub strings_count_nul: bool,
    /// A handle that is known but of another kind is answered with `status.invalid_handle`,
    /// and only an unknown one with `bad_handle_fault`.
    #[serde(default)]
    pub wrong_kind_handle_status: bool,
    /// `SamrEnumerateDomainsInSamServer` numbers its entries instead of giving each RID 0.
    #[serde(default)]
    pub domain_enum_rids_are_indexes: bool,
    /// An empty referenced domain list reports `MaxEntries` 0 whatever
    /// `referenced_domains_max_entries` says.
    #[serde(default)]
    pub empty_domain_list_max_zero: bool,
    /// `LsarLookupNames3` gives an unmapped name the SID `S-0-0` rather than a NULL one.
    #[serde(default)]
    pub unmapped_name_zero_sid: bool,
    /// RID `SamrLookupNamesInDomain` reports for a name it does not find.
    #[serde(default)]
    pub unmapped_rid: u32,
    /// `TotalAvailableBytes` and `TotalReturnedBytes` of display information with entries.
    #[serde(default)]
    pub display_sizes: Option<(u32, u32)>,
    /// `SamrEnumerateDomainsInSamServer` answers with enumeration context 0.
    #[serde(default)]
    pub domain_enum_context_zero: bool,
    /// `SamrLookupDomainInSamServer` of an unknown domain returns an empty SID rather than a
    /// NULL one.
    #[serde(default)]
    pub domain_miss_empty_sid: bool,
    /// Domain name of `SamrQueryInformationDomain` levels 2 and 11. `None`: the domain's.
    #[serde(default)]
    pub general_domain_name: Option<String>,
    /// Name of level 5 (`DomainNameInformation`) for every domain. `None`: the domain's.
    #[serde(default)]
    pub name_info_domain_name: Option<String>,
    /// The fault of an undecodable stub. `None`: `rpc.fault_bad_stub`.
    #[serde(default)]
    pub bad_stub_fault: Option<u32>,
    /// Operations of `lsarpc` faulted as unimplemented although this engine has them.
    #[serde(default)]
    pub lsarpc_unimplemented: Vec<u16>,
    /// The same for `samr`.
    #[serde(default)]
    pub samr_unimplemented: Vec<u16>,
    /// Answer stubs of `lsarpc` calls taken from the reference, keyed `"opnum"` or, for
    /// `LsarQueryInformationPolicy`, `"opnum/level"`. They need a valid policy handle.
    #[serde(default)]
    pub lsarpc_answers: BTreeMap<String, HexBytes>,
    /// SIDs `LsarEnumerateAccounts` lists. `None`: unimplemented.
    #[serde(default)]
    pub lsa_accounts: Option<Vec<Sid>>,
    /// Privilege and account calls of `lsarpc`; absent: not served.
    #[serde(default)]
    pub privileges: Option<PrivilegePersona>,
    /// The rights a `LsarOpenPolicy` or `LsarOpenPolicy2` may ask for: one outside them is
    /// refused (`ACCESS_SYSTEM_SECURITY` as a privilege not held). Absent: any are granted.
    #[serde(default)]
    pub policy_access: Option<u32>,
    /// `SamrCreateUser2InDomain` and `SamrSetInformationUser2` are refused with this status,
    /// the name asked for recorded; absent: not served.
    #[serde(default)]
    pub samr_write_refusal: Option<u32>,
    /// An unmapped SID still adds its domain (the SID without its last sub-authority), with
    /// an empty name when unknown, to the referenced domains, and reports no domain index.
    #[serde(default)]
    pub unmapped_sid_references_domain: bool,
    /// A lookup of the account domain's own SID gives it an empty name.
    #[serde(default)]
    pub account_domain_sid_unnamed: bool,
}

fn default_max_lookup() -> u32 {
    1000
}

fn default_max_directory_handles() -> u32 {
    64
}

/// Transceive requests answered asynchronously.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransceiveInterim {
    /// None: every transceive is answered at once.
    #[default]
    Never,
    /// Those carrying a bind or alter-context PDU.
    Bind,
    /// All.
    Always,
}

/// `IOCTL` behaviour.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoctlPersona {
    /// `FSCTL_VALIDATE_NEGOTIATE_INFO` on dialects below 3.1.1.
    pub validate_negotiate: ValidateNegotiatePolicy,
    /// `FSCTL_VALIDATE_NEGOTIATE_INFO` on 3.1.1.
    pub validate_negotiate_311: ValidateNegotiatePolicy,
    /// Status per control code for codes this engine does not implement.
    #[serde(default)]
    pub statuses: Vec<IoctlStatus>,
    /// Status for any other control code.
    pub default_status: u32,
    /// The same on a named pipe. `None`: `default_status`.
    #[serde(default)]
    pub pipe_default_status: Option<u32>,
    /// Answer `FSCTL_VALIDATE_NEGOTIATE_INFO` even on a request with no session.
    #[serde(default)]
    pub validate_negotiate_without_session: bool,
    /// Control codes served on open files and directories. `None`: they get the statuses
    /// above, like any code the engine is not told to serve.
    #[serde(default)]
    pub files: Option<FileIoctlPersona>,
    /// Answer to `FSCTL_QUERY_NETWORK_INTERFACE_INFO`: one interface, with the address the
    /// client reached.
    #[serde(default)]
    pub network_interface: Option<NetworkInterfacePersona>,
    /// What `FSCTL_VALIDATE_NEGOTIATE_INFO` answers to requests it cannot check, the
    /// connection staying open. Absent: the connection ends.
    #[serde(default)]
    pub validate_negotiate_errors: Option<ValidateNegotiateErrors>,
}

/// Control codes served on open files.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIoctlPersona {
    /// `FSCTL_CREATE_OR_GET_OBJECT_ID`: the device number that begins an object id (the file's
    /// index follows it). The birth volume is `VolumePersona::object_id`.
    #[serde(default)]
    pub object_id_device: Option<u64>,
    /// `FSCTL_SET_SPARSE` sets and clears the sparse attribute.
    #[serde(default)]
    pub sparse: bool,
    /// `FSCTL_QUERY_ALLOCATED_RANGES`: a file is one allocated range.
    #[serde(default)]
    pub allocated_ranges: bool,
    /// `FSCTL_SET_ZERO_DATA`.
    #[serde(default)]
    pub zero_data: bool,
    /// `FSCTL_GET_COMPRESSION`: nothing is compressed.
    #[serde(default)]
    pub compression: bool,
    /// `FSCTL_SET_COMPRESSION`: "no compression" is accepted, any other format refused as
    /// not supported.
    #[serde(default)]
    pub set_compression: bool,
    /// `FSCTL_SET`, `GET` and `DELETE_REPARSE_POINT` on a file keep the data a client gives.
    /// Nothing follows it.
    #[serde(default)]
    pub reparse_points: bool,
    /// The object id, resume key and compression of a named pipe are answered too, with the
    /// volume object id given here.
    #[serde(default)]
    pub on_pipes: Option<HexBytes>,
    /// `FSCTL_SRV_REQUEST_RESUME_KEY` and `FSCTL_SRV_COPYCHUNK` (`_WRITE`), with their limits.
    #[serde(default)]
    pub copy_chunk: Option<CopyChunkPersona>,
    /// `FSCTL_QUERY_ALLOCATED_RANGES` on a directory, or from a negative offset, finds no
    /// ranges. Without it both are invalid.
    #[serde(default)]
    pub ranges_answer_empty: bool,
    /// `FSCTL_SET_REPARSE_POINT`, `FSCTL_DELETE_REPARSE_POINT` and `FSCTL_SET_COMPRESSION`
    /// look at the access of the open before what they are given.
    #[serde(default)]
    pub access_checked_first: bool,
    /// The status of `FSCTL_SET_SPARSE` on a share that refuses writes. Absent: as other
    /// writes.
    #[serde(default)]
    pub read_only_sparse_status: Option<u32>,
}

/// Limits of a server-side copy, told to a client that goes over them.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyChunkPersona {
    pub max_chunks: u32,
    pub max_chunk_bytes: u32,
    pub max_total_bytes: u32,
}

/// The interface `FSCTL_QUERY_NETWORK_INTERFACE_INFO` lists.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkInterfacePersona {
    pub interface_index: u32,
    pub capability: u32,
    /// Bits per second.
    pub link_speed: u64,
}

/// Answer to `FSCTL_VALIDATE_NEGOTIATE_INFO`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValidateNegotiatePolicy {
    /// Validate and answer; disconnect on mismatch.
    Respond,
    /// Fail with `status`.
    Status { status: u32 },
    /// Close the connection.
    Disconnect,
}

/// Status of one control code.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoctlStatus {
    pub ctl_code: u32,
    /// On an open file, and wherever no other field says otherwise.
    pub status: u32,
    /// On an open directory.
    #[serde(default)]
    pub directory: Option<u32>,
    /// On a named pipe.
    #[serde(default)]
    pub pipe: Option<u32>,
    /// A code that names no file, sent with the all-ones `FileId`.
    #[serde(default)]
    pub no_file: Option<u32>,
    /// Without input, on an open the other fields do not speak of.
    #[serde(default)]
    pub no_input: Option<u32>,
    /// An output buffer smaller than this gets `short_status`, before the code is served.
    #[serde(default)]
    pub min_output: u32,
    #[serde(default)]
    pub short_status: Option<u32>,
}

/// Credit granting.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreditPersona {
    /// Credits granted by a `NEGOTIATE` response.
    pub negotiate_grant: u16,
    /// Lowest grant of any other response.
    pub min_grant: u16,
    /// Highest grant of a single response.
    pub max_grant: u16,
    /// Highest number of credits the client may hold.
    pub max_outstanding: u32,
    /// How each response's grant is computed.
    #[serde(default)]
    pub scheme: CreditScheme,
    /// Close the connection on a request whose `MessageId` was not granted or was already used.
    #[serde(default)]
    pub enforce_sequence_window: bool,
}

/// Credit grant computation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreditScheme {
    /// The requested number, clamped to `[min_grant, max_grant]` and to the window.
    #[default]
    Clamped,
    /// `max(charge, 1) + (max(requested, 1) - 1)`, limited by the window (`max_outstanding`).
    /// `NEGOTIATE` grants only the charge; so does a `SESSION_SETUP` that does not succeed when
    /// `session_setup_extra_only_on_success` is set; the final response of an asynchronous
    /// operation grants nothing.
    ChargePlusRequested {
        session_setup_extra_only_on_success: bool,
    },
}

/// Allocation of an identifier: `start + n * step`, OR-ed with random bits under `random_mask`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdScheme {
    pub start: u64,
    pub step: u64,
    #[serde(default)]
    pub random_mask: u64,
}

impl IdScheme {
    /// The `n`th identifier with `random` applied under the mask.
    pub fn nth(&self, n: u64, random: u64) -> u64 {
        self.start.wrapping_add(n.wrapping_mul(self.step)) | (random & self.random_mask)
    }
}

/// NT status codes, one per failure condition.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusTable {
    /// Rejected credential.
    pub logon_failure: u32,
    /// Malformed or out-of-sequence security token.
    pub auth_malformed: u32,
    /// Request on a session that does not exist.
    pub user_session_deleted: u32,
    /// Request on a tree that does not exist.
    pub network_name_deleted: u32,
    /// Request on a file id that does not exist.
    pub file_closed: u32,
    /// Unknown share in a tree connect.
    pub bad_network_name: u32,
    /// Access refused (share, file or unsigned request when signing is required).
    pub access_denied: u32,
    /// Malformed request or invalid field.
    pub invalid_parameter: u32,
    /// Command or class not served.
    pub not_supported: u32,
    pub invalid_device_request: u32,
    pub invalid_info_class: u32,
    pub info_length_mismatch: u32,
    pub buffer_too_small: u32,
    pub object_name_not_found: u32,
    pub object_path_not_found: u32,
    pub object_name_invalid: u32,
    pub object_path_syntax_bad: u32,
    pub object_name_collision: u32,
    pub not_a_directory: u32,
    pub file_is_a_directory: u32,
    pub directory_not_empty: u32,
    pub end_of_file: u32,
    pub no_such_file: u32,
    pub no_more_files: u32,
    /// Write, create, delete or rename refused on a read-only share.
    pub write_refused: u32,
    /// Filesystem out of space or over its configured size.
    pub disk_full: u32,
    /// Read on a pipe with nothing to return.
    pub pipe_empty: u32,
    /// `ACCESS_SYSTEM_SECURITY` requested.
    pub privilege_not_held: u32,
    /// Too many sessions, trees or opens.
    pub insufficient_resources: u32,
    /// Session binding or other unsupported session setup.
    pub request_not_accepted: u32,
    /// No common dialect.
    pub no_common_dialect: u32,
    /// Lock request outside the file.
    pub lock_not_granted: u32,
    /// Oplock break acknowledgement for an oplock that was never granted.
    pub invalid_oplock_protocol: u32,
    /// Internal filesystem failure.
    pub unexpected_io_error: u32,
    /// 3.1.1 negotiate whose pre-authentication hash algorithms are all unknown (default
    /// `invalid_parameter`).
    #[serde(default)]
    pub no_preauth_hash_overlap: Option<u32>,
    /// Unknown SMB2 command (default `not_supported`).
    #[serde(default)]
    pub unknown_command: Option<u32>,
    /// `CREATE` of an empty name on a pipe share (default `object_name_not_found`).
    #[serde(default)]
    pub empty_pipe_name: Option<u32>,
    /// Lease break acknowledgement for a lease that is not breaking (default
    /// `invalid_oplock_protocol`).
    #[serde(default)]
    pub lease_not_breaking: Option<u32>,
    /// `CREATE` of a file that is marked for deletion and still open. With it set, a file
    /// marked for deletion goes when its last open closes, and `QUERY_INFO` says it is pending
    /// on every open; without it, it goes when the open that marked it closes.
    #[serde(default)]
    pub delete_pending: Option<u32>,
    /// Final status of a pending pipe `READ` whose open is closed (default `pipe_empty`).
    #[serde(default)]
    pub pending_read_closed: Option<u32>,
    /// An open that another open of the file does not share with, or an open, delete or
    /// rename that needs what another open does not share. Share modes are enforced only
    /// when this is set.
    #[serde(default)]
    pub sharing_violation: Option<u32>,
    /// A `LOCK` range that runs past the end of the 64-bit offsets. With it set, the
    /// parameters of a `LOCK` are checked at all (MS-SMB2 3.3.5.14: no element, or flags
    /// that are not allowed, answer `invalid_parameter`), also when ranges are not kept
    /// (no `files.byte_range_locks`, which needs this status).
    #[serde(default)]
    pub invalid_lock_range: Option<u32>,
    /// `QUERY_DIRECTORY` with an empty search pattern (default: it matches everything).
    #[serde(default)]
    pub empty_search_pattern: Option<u32>,
    /// `CREATE` with `FILE_OPEN_BY_FILE_ID` (default: the option is ignored).
    #[serde(default)]
    pub open_by_file_id: Option<u32>,
}

/// Bounds on memory and time per connection.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmbLimits {
    /// Largest transport frame accepted, bytes.
    pub max_frame_bytes: u32,
    /// Connection closed after this many seconds without a complete frame.
    pub idle_timeout_secs: u64,
    /// Connection closed after this many seconds in total.
    pub max_connection_secs: u64,
    /// Connection closed after this many SMB requests.
    pub max_requests: u64,
    /// Largest number of messages in a compound frame, at most [`MAX_COMPOUND`].
    pub max_compound: u32,
    pub max_sessions: u32,
    pub max_trees: u32,
    pub max_opens: u32,
    /// Largest number of legs of one authentication.
    pub max_auth_legs: u32,
    /// Largest number of entries kept for one directory enumeration.
    pub max_directory_entries: u32,
    /// Largest number of bytes buffered on one named pipe, each direction.
    pub max_pipe_buffer: u32,
    /// Largest number of bytes of raw protocol material copied into one event.
    pub max_event_bytes: u32,
    /// Largest number of change-notify requests kept pending.
    pub max_pending_notifies: u32,
    /// Largest number of pipe reads kept pending (see `rpc.empty_read_wait_ms`).
    #[serde(default = "default_max_pending_reads")]
    pub max_pending_reads: u32,
    /// Longest a reply is held, in milliseconds, until the other connections of its caching
    /// scope have written the oplock and lease breaks the request caused. A connection that
    /// does not take one up in this time is not waited for again until it takes one up.
    #[serde(default = "default_break_delivery_ms")]
    pub break_delivery_ms: u32,
    /// Largest number of `CREATE`s of a connection waiting for a break to be acknowledged
    /// (see `files.oplocks.ack_timeout_ms`); further ones do not wait.
    #[serde(default = "default_max_waiting_creates")]
    pub max_waiting_creates: u32,
    /// Disconnected durable opens a [`crate::CachingScope`] keeps; a further one makes the
    /// oldest go.
    #[serde(default = "default_max_durable_opens")]
    pub max_durable_opens: u32,
    /// Files whose extended attributes or security descriptor the server keeps.
    #[serde(default = "default_max_kept_files")]
    pub max_kept_files: u32,
    /// Records queued on one watched handle before its changes count as lost.
    #[serde(default = "default_max_notify_records")]
    pub max_notify_records: u32,
    /// Bytes of names queued on one watched handle before its changes count as lost.
    #[serde(default = "default_max_notify_bytes_per_watch")]
    pub max_notify_bytes_per_watch: u32,
    /// The same on all watched handles of a connection together: a handle whose next record
    /// does not fit loses its changes.
    #[serde(default = "default_max_notify_bytes")]
    pub max_notify_bytes: u32,
    /// Bytes of changes that other requests and connections have reported and a connection
    /// has not taken up yet; over it, all its watches have lost changes.
    #[serde(default = "default_max_notify_bytes")]
    pub max_notify_backlog_bytes: u32,
    /// Most bytes of a file that one `FSCTL_SET_ZERO_DATA` overwrites with zeros (the part of
    /// the range past the end of the file does not count). Above it the request is answered
    /// `status.insufficient_resources`.
    #[serde(default = "default_max_zero_bytes")]
    pub max_zero_bytes: u64,
    /// Byte-range locks one connection may hold, 40 bytes each. The ranges of a request are
    /// compared with those held on the file, so a request that fills the limit costs about
    /// half its square in comparisons, with the lock table of the scope held.
    #[serde(default = "default_max_byte_range_locks")]
    pub max_byte_range_locks: u32,
    /// `LOCK` requests one connection may have waiting.
    #[serde(default = "default_max_pending_locks")]
    pub max_pending_locks: u32,
}

fn default_break_delivery_ms() -> u32 {
    500
}

fn default_max_pending_reads() -> u32 {
    64
}

fn default_max_waiting_creates() -> u32 {
    32
}

fn default_max_durable_opens() -> u32 {
    128
}

fn default_max_kept_files() -> u32 {
    1024
}

fn default_max_notify_records() -> u32 {
    1024
}

fn default_max_notify_bytes_per_watch() -> u32 {
    256 * 1024
}

fn default_max_notify_bytes() -> u32 {
    4 * 1024 * 1024
}

fn default_max_zero_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_max_byte_range_locks() -> u32 {
    8192
}

fn default_max_pending_locks() -> u32 {
    32
}

/// A persona that cannot be served.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid SMB persona: {0}")]
pub struct PersonaError(pub String);

/// Largest `limits.max_compound` a persona may set.
pub const MAX_COMPOUND: u32 = 512;

/// Dialects this engine implements.
pub const SUPPORTED_DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];

/// Dialect revision of the SMB1-to-SMB2 upgrade answer.
pub const DIALECT_WILDCARD: u16 = 0x02FF;

impl SmbPersona {
    /// Checks the persona for values the engine cannot serve.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let err = |m: String| Err(PersonaError(m));
        if self.negotiate.dialects.is_empty() {
            return err("no dialect".into());
        }
        for d in &self.negotiate.dialects {
            if d.dialect != DIALECT_WILDCARD && !SUPPORTED_DIALECTS.contains(&d.dialect) {
                return err(format!("unsupported dialect {:#06x}", d.dialect));
            }
            if d.max_read_size == 0 || d.max_write_size == 0 || d.max_transact_size == 0 {
                return err(format!("zero size limit for dialect {:#06x}", d.dialect));
            }
        }
        if self.smb1.upgrade_wildcard && self.dialect(DIALECT_WILDCARD).is_none() {
            return err("smb1.upgrade_wildcard needs a 0x02ff dialect entry".into());
        }
        if self.smb1.upgrade_2002 && self.dialect(0x0202).is_none() {
            return err("smb1.upgrade_2002 needs a 0x0202 dialect entry".into());
        }
        if let Smb1Fallback::Legacy(l) = &self.smb1.fallback
            && let Some(f) = &l.files
        {
            if l.tree.is_none() {
                return err("smb1 legacy files needs tree".into());
            }
            let aligned = |a: u8| matches!(a, 1 | 2 | 4 | 8);
            if !aligned(f.find_entry_alignment)
                || !aligned(f.read_data_alignment)
                || !aligned(f.transaction_alignment)
            {
                return err("smb1 legacy files alignments must be 1, 2, 4 or 8".into());
            }
            if f.max_search_entries == 0 || f.max_searches == 0 {
                return err("smb1 legacy files search limits must be positive".into());
            }
        }
        if let Some(t) = &self.files.directory_temporary_name
            && (t.pid_min > t.pid_max || !t.template.contains("{name}") || t.template.len() > 256)
        {
            return err("directory_temporary_name needs {name} and pid_min <= pid_max".into());
        }
        for c in &self.negotiate.contexts {
            match c {
                ContextRule::PreauthIntegrity {
                    hash_algorithms,
                    salt_length,
                } => {
                    if hash_algorithms.iter().any(|a| *a != 0x0001) || hash_algorithms.is_empty() {
                        return err("only SHA-512 (1) pre-authentication integrity".into());
                    }
                    if *salt_length > 1024 {
                        return err("pre-authentication salt longer than 1024".into());
                    }
                }
                ContextRule::Signing { algorithms, .. } if algorithms.iter().any(|a| *a > 2) => {
                    return err(
                        "only HMAC-SHA256 (0), AES-CMAC (1) and AES-GMAC (2) signing".into(),
                    );
                }
                _ => {}
            }
        }
        let mut names = HashSet::new();
        for s in &self.shares {
            if s.name.is_empty() || s.name.contains(['\\', '/']) {
                return err(format!("invalid share name {:?}", s.name));
            }
            if !names.insert(s.name.to_uppercase()) {
                return err(format!("duplicate share {:?}", s.name));
            }
            if s.kind == ShareKind::Disk && s.volume.is_none() {
                return err(format!("disk share {:?} without volume", s.name));
            }
            if let Some(v) = &s.volume
                && !v.object_id.0.is_empty()
                && v.object_id.0.len() != 64
            {
                return err(format!("share {:?}: object_id must be 64 bytes", s.name));
            }
        }
        if let Some(h) = &self.homes
            && (h.guest_name.is_empty() || h.guest_name.contains(['\\', '/']))
        {
            return err("invalid homes guest_name".into());
        }
        if let Some(o) = &self.files.oplocks {
            if !matches!(o.max_level, 0 | 1 | 8 | 9) {
                return err(format!("oplock max_level {:#04x}", o.max_level));
            }
            if o.file_lease_states & !0x7 != 0 || o.directory_lease_states & !0x3 != 0 {
                return err("lease states outside read, handle and write caching".into());
            }
        }
        if let Some(a) = &self.files.alternate_name
            && !(1..=6).contains(&a.prefix_chars)
        {
            return err("files.alternate_name.prefix_chars must be 1 to 6".into());
        }
        if self.files.byte_range_locks.is_some() && self.status.invalid_lock_range.is_none() {
            return err("files.byte_range_locks needs status.invalid_lock_range".into());
        }
        if let Some(d) = &self.rpc.directory {
            if d.account_domain.sid.is_none() || d.builtin_domain.sid.is_none() {
                return err("directory account and builtin domains need a SID".into());
            }
            if d.enum_page == 0 || d.max_handles == 0 {
                return err("directory enum_page and max_handles must be positive".into());
            }
            if d.account_domain
                .sid
                .as_ref()
                .is_some_and(|s| s.sub_authorities.len() >= 15)
            {
                return err("directory account domain SID has no room for a RID".into());
            }
        }
        for p in &self.pipes {
            if matches!(p.service, PipeService::Lsarpc | PipeService::Samr)
                && self.rpc.directory.is_none()
            {
                return err(format!("pipe {:?} needs rpc.directory", p.name));
            }
            for c in &p.transcript {
                if c.interface >= p.interfaces.len() {
                    return err(format!(
                        "pipe {:?}: transcript interface out of range",
                        p.name
                    ));
                }
                let fits = |b: &HexBytes, offs: &[usize]| {
                    offs.iter()
                        .all(|o| o.checked_add(20).is_some_and(|e| e <= b.0.len()))
                };
                if !fits(&c.request, &c.request_handles) || !fits(&c.response, &c.response_handles)
                {
                    return err(format!("pipe {:?}: handle offset past the stub", p.name));
                }
            }
        }
        for scheme in [
            self.session.session_id,
            self.tree.tree_id,
            self.files.persistent_id,
            self.files.volatile_id,
        ] {
            if scheme.step == 0 && scheme.random_mask == 0 {
                return err("identifier scheme with zero step and no randomness".into());
            }
        }
        let l = &self.limits;
        if l.max_frame_bytes < 1024 || l.max_compound == 0 || l.max_auth_legs == 0 {
            return err("limits too small".into());
        }
        // The response frame keeps room for this many error responses.
        if l.max_compound > MAX_COMPOUND {
            return err(format!("limits.max_compound above {MAX_COMPOUND}"));
        }
        if self.credits.max_grant == 0 || self.credits.max_outstanding == 0 {
            return err("credit grant of zero".into());
        }
        if self.rpc.max_xmit_frag < 64 || self.rpc.max_recv_frag < 64 {
            return err("RPC fragment sizes below 64".into());
        }
        Ok(())
    }

    /// The dialect entry for `dialect`.
    pub fn dialect(&self, dialect: u16) -> Option<&DialectPersona> {
        self.negotiate
            .dialects
            .iter()
            .find(|d| d.dialect == dialect)
    }

    /// The share named `name` (case-insensitive).
    pub fn share(&self, name: &str) -> Option<(usize, &SharePersona)> {
        self.shares.iter().enumerate().find(|(_, s)| {
            s.name.eq_ignore_ascii_case(name) || s.name.to_uppercase() == name.to_uppercase()
        })
    }

    /// The pipe named `name` (case-insensitive).
    pub fn pipe(&self, name: &str) -> Option<(usize, &PipePersona)> {
        self.pipes
            .iter()
            .enumerate()
            .find(|(_, p)| p.name.to_uppercase() == name.to_uppercase())
    }
}
