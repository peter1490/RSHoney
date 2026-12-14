//! The SMB persona: every wire-visible choice the engine makes, as data.
//!
//! Nothing in here has a product default (rule R1). A persona is loaded from a profile compiled
//! from captures, or — in tests only — from an `illustrative-*` fixture.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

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
    /// Answer as an SMB1 server for `NT LM 0.12`: negotiate and session setup, to expose the
    /// native OS strings; any other SMB1 command is refused with `unsupported_status`.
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
    /// `Action` field of a successful session setup for a guest session.
    pub guest_action: u16,
    /// Status for every SMB1 command beyond negotiate, session setup and logoff.
    pub unsupported_status: u32,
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
    /// `ShareFlags` of the tree connect response.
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
    /// `shi1005_flags` reported by `NetrShareGetInfo` level 1005.
    #[serde(default)]
    pub shi1005_flags: u32,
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
}

/// Create response fields of a named-pipe open.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeOpenInfo {
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub attributes: u32,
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
}

/// An RPC interface identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcInterface {
    pub uuid: Uuid,
    pub version_major: u16,
    pub version_minor: u16,
}

/// DCE/RPC over named pipes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcPersona {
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
    pub status: u32,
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
    /// Largest number of messages in a compound frame.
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
}

/// A persona that cannot be served.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid SMB persona: {0}")]
pub struct PersonaError(pub String);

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
                ContextRule::Signing { algorithms, .. } if algorithms.iter().any(|a| *a > 1) => {
                    return err("only HMAC-SHA256 (0) and AES-CMAC (1) signing".into());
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
