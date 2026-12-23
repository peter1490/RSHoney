//! Persona blocks for the commands of sorted sets, streams, bitmaps, HyperLogLog, the longer
//! list commands, blocking commands, `OBJECT`/`MEMORY`, `WATCH` and a read-only replica.
//!
//! Every block is optional. Without it the commands it covers are answered from recordings or
//! with the miss, as if the engine did not implement them. The texts are the persona's;
//! errors shared with other commands (syntax, wrong type, not an integer, no such key, arity)
//! come from `errors`.

use serde::{Deserialize, Serialize};

use crate::persona::ReplySpec;

/// The optional blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DataTypes {
    /// `ZADD` and the other sorted-set commands.
    pub sorted_sets: Option<SortedSetSpec>,
    /// `XADD`, `XREAD`, `XRANGE`, `XDEL`, `XTRIM`, `XLEN`.
    pub streams: Option<StreamSpec>,
    /// `SETBIT`, `GETBIT`, `BITCOUNT`, `BITPOS`, `BITOP`.
    pub bitmaps: Option<BitmapSpec>,
    /// `PFADD`, `PFCOUNT`, `PFMERGE`.
    pub hyperloglog: Option<HllSpec>,
    /// `LINSERT`, `LPOS`, `LSET`, `LREM`, `LTRIM`, `LMOVE`, `RPOPLPUSH`, `LMPOP`,
    /// `LPUSHX`, `RPUSHX`.
    pub lists: Option<ListSpec>,
    /// `BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH`, `BLMPOP`, `BZPOPMIN`, `BZPOPMAX`,
    /// `BZMPOP` and `XREAD BLOCK`. A block also needs the block of the type.
    pub blocking: Option<BlockingSpec>,
    /// `OBJECT` and `MEMORY USAGE` of keys the engine holds.
    pub object: Option<ObjectSpec>,
    /// `WATCH` aborts `EXEC` when a watched key changed.
    pub watch: Option<WatchSpec>,
    /// Writes are refused while `REPLICAOF` names a master.
    pub readonly: Option<ReadonlySpec>,
    /// `SPOP`, `SRANDMEMBER`, `SINTER`, `SUNION`, `SDIFF` and their `STORE` forms,
    /// `SINTERCARD`, `SMISMEMBER`, `SMOVE`.
    pub sets: Option<SetSpec>,
    /// `SETRANGE`, `GETRANGE`, `SUBSTR`, `COPY`, `TOUCH`, `EXPIRETIME`, `PEXPIRETIME`,
    /// `GETEX`.
    pub key_commands: Option<KeyCommandSpec>,
    /// `HSCAN`, `SSCAN`, `HRANDFIELD`, `HSTRLEN`.
    pub hash_commands: Option<HashCommandSpec>,
    /// The other core commands the engine computes: see [`CoreSpec`].
    pub core: Option<Box<CoreSpec>>,
}

/// Replies of the core commands the engine computes: `WAIT`, `WAITAOF`, `SWAPDB`, `MSETNX`,
/// `MSETEX`, `INCRBYFLOAT`, `HINCRBYFLOAT`, `DELEX`, `SET` with a condition, `LCS`, `SORT`,
/// the sorted-set combinations, `PUBSUB`, the `CLIENT` subcommands, `ACL GENPASS`, `DRYRUN`
/// and `CAT`, `COMMAND GETKEYS`, `SLOWLOG`, `LATENCY`, `MIGRATE`, `RESTORE`, the hash field
/// expiry and stream group commands on keys without them, simple scripts and function
/// libraries. Without the block they are answered from recordings or with the miss.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreSpec {
    // Replication and server.
    /// `REPLCONF` with an unknown option (`{arg}`).
    pub replconf_unknown: ReplySpec,
    /// A negative timeout.
    pub timeout_negative: ReplySpec,
    /// A timeout that is not an integer.
    pub timeout_invalid: ReplySpec,
    /// `WAITAOF` with `numlocal` above one.
    pub waitaof_range: ReplySpec,
    /// `WAITAOF` asking for the local disk without an append-only file.
    pub waitaof_local: ReplySpec,
    /// `REPLICAOF` of the master already set.
    pub already_master: ReplySpec,
    /// `SCRIPT FLUSH` with an unknown option.
    pub flush_option: ReplySpec,
    /// `SCRIPT KILL` and `FUNCTION KILL` with no script running.
    pub notbusy: ReplySpec,
    // Databases.
    /// `SWAPDB` with a first index that is no number.
    pub first_db_index: ReplySpec,
    /// `SWAPDB` with a second index that is no number.
    pub second_db_index: ReplySpec,
    // Numbers and expiry.
    /// An increment that overflows.
    pub incr_overflow: ReplySpec,
    /// `DECRBY` by the smallest integer.
    pub decr_overflow: ReplySpec,
    /// A count that must be positive.
    pub positive: ReplySpec,
    /// `INCRBYFLOAT` to infinity.
    pub nan_inf: ReplySpec,
    /// `HINCRBYFLOAT` by infinity.
    pub hash_nan_inf: ReplySpec,
    /// A value or increment that is no number.
    pub not_float: ReplySpec,
    /// A hash field that is no number.
    pub hash_not_float: ReplySpec,
    /// `EXPIRE` with `NX` and another option.
    pub expire_options: ReplySpec,
    /// `EXPIRE` with `GT` and `LT`.
    pub gt_lt_options: ReplySpec,
    // Strings.
    /// A digest that is not 16 hexadecimal characters.
    pub digest_format: ReplySpec,
    /// `DELEX` with a condition on a key that is no string.
    pub delex_type: ReplySpec,
    /// `DELEX` with an unknown condition.
    pub delex_condition: ReplySpec,
    /// `LCS` on a key that is no string.
    pub lcs_type: ReplySpec,
    /// `LCS` with `LEN` and `IDX`.
    pub lcs_both: ReplySpec,
    /// `MSETEX` with a key count that is no positive number.
    pub msetex_numkeys: ReplySpec,
    /// `MSETEX` with fewer pairs than its key count.
    pub msetex_pairs: ReplySpec,
    // Sorting and sorted sets.
    /// `SORT` of elements that are no numbers, without `ALPHA`.
    pub sort_not_double: ReplySpec,
    /// A key count below one (`{command}`).
    pub needs_key: ReplySpec,
    /// A weight that is no number.
    pub weight_not_float: ReplySpec,
    /// A negative `LIMIT`.
    pub limit_negative: ReplySpec,
    // Clients.
    /// `CLIENT KILL ID` with no positive number.
    pub client_id_positive: ReplySpec,
    /// An unknown client type (`{arg}`).
    pub client_type_unknown: ReplySpec,
    /// `CLIENT KILL USER` of a user that does not exist (`{arg}`).
    pub client_no_user: ReplySpec,
    /// `CLIENT LIST ID` with no number.
    pub client_invalid_id: ReplySpec,
    /// `CLIENT KILL MAXAGE` with no number.
    pub client_maxage: ReplySpec,
    /// `CLIENT SETINFO` with spaces or newlines (`{arg}`).
    pub client_info_chars: ReplySpec,
    /// `CLIENT PAUSE` with an unknown mode.
    pub pause_mode: ReplySpec,
    /// `CLIENT UNBLOCK` with an unknown reason.
    pub unblock_reason: ReplySpec,
    /// What a command unblocked with `ERROR` answers.
    pub unblocked: ReplySpec,
    /// `CLIENT TRACKING REDIRECT` to a client that does not exist.
    pub tracking_redirect: ReplySpec,
    /// `PREFIX` without `BCAST`.
    pub tracking_prefix: ReplySpec,
    /// `OPTIN` with `OPTOUT`.
    pub tracking_optin_optout: ReplySpec,
    /// `OPTIN` or `OPTOUT` with `BCAST`.
    pub tracking_bcast_opt: ReplySpec,
    /// A change of the tracking mode while tracking.
    pub tracking_switch: ReplySpec,
    /// `CLIENT CACHING` without `OPTIN` or `OPTOUT` tracking.
    pub caching_mode: ReplySpec,
    /// `CLIENT CACHING YES` without `OPTIN`.
    pub caching_yes: ReplySpec,
    /// `CLIENT CACHING NO` without `OPTOUT`.
    pub caching_no: ReplySpec,
    // ACL and command introspection.
    /// `ACL GENPASS` with bits out of range.
    pub genpass_bits: ReplySpec,
    /// `ACL CAT` of an unknown category (`{arg}`).
    pub unknown_category: ReplySpec,
    /// `ACL DRYRUN` for a user that does not exist (`{arg}`).
    pub dryrun_user: ReplySpec,
    /// `ACL DRYRUN` of a command that does not exist (`{arg}`).
    pub dryrun_command: ReplySpec,
    /// `ACL DRYRUN` of a command the user may not run (`{arg}` user, `{arg2}` command).
    pub dryrun_no_command: ReplySpec,
    /// `ACL DRYRUN` on a key the user may not access (`{arg}` user, `{arg2}` key).
    pub dryrun_no_key: ReplySpec,
    /// `COMMAND GETKEYS` of a command that does not exist.
    pub getkeys_command: ReplySpec,
    /// `COMMAND GETKEYS` with the wrong number of arguments.
    pub getkeys_arity: ReplySpec,
    /// `COMMAND GETKEYS` of a command without keys.
    pub getkeys_none: ReplySpec,
    /// `SLOWLOG GET` with a count below -1.
    pub slowlog_count: ReplySpec,
    /// A subcommand with more arguments than it reads (`{arg}` the subcommand as sent).
    pub subcommand_arity: ReplySpec,
    /// `XRANGE` with an exclusive start past every id.
    pub invalid_start_interval: ReplySpec,
    /// `XRANGE` with an exclusive end before every id.
    pub invalid_end_interval: ReplySpec,
    /// `LATENCY GRAPH` of an event without samples (`{arg}`).
    pub latency_no_samples: ReplySpec,
    // MIGRATE, RESTORE and hash fields.
    /// `MIGRATE` to a server that does not answer (the decoy never connects).
    pub migrate_unreachable: ReplySpec,
    /// `MIGRATE` to the server itself.
    pub migrate_self: ReplySpec,
    /// `MIGRATE` of keys that do not exist.
    pub migrate_nokey: ReplySpec,
    /// `RESTORE` or `FUNCTION RESTORE` of a payload that does not check.
    pub restore_payload: ReplySpec,
    /// `RESTORE` with a negative time to live.
    pub restore_ttl: ReplySpec,
    /// `RESTORE` onto an existing key.
    pub restore_busykey: ReplySpec,
    /// `FIELDS` with another number of fields.
    pub fields_mismatch: ReplySpec,
    /// `FIELDS` with no positive number.
    pub fields_positive: ReplySpec,
    /// No `FIELDS` where it must be.
    pub fields_missing: ReplySpec,
    // Stream consumer groups on keys that hold none.
    /// `XGROUP` on a key that does not exist.
    pub xgroup_needs_key: ReplySpec,
    /// `XPENDING`, `XCLAIM` and `XAUTOCLAIM` without the group (`{arg}` key, `{arg2}` group).
    pub nogroup: ReplySpec,
    /// `XREADGROUP` without the group.
    pub nogroup_read: ReplySpec,
    // Scripting and functions.
    /// A script that reads a global the sandbox does not have (`{arg}` global, `{arg2}` script SHA-1).
    pub script_global: ReplySpec,
    /// A script that calls a field the sandbox does not have (`{arg}`, `{arg2}`).
    pub script_field: ReplySpec,
    /// `redis.call` of an unknown command (`{arg2}`).
    pub script_unknown_command: ReplySpec,
    /// `redis.pcall` of an unknown command.
    pub script_unknown_command_pcall: ReplySpec,
    /// `redis.call` without arguments (`{arg2}`).
    pub script_no_arguments: ReplySpec,
    /// `redis.call` with the wrong number of arguments (`{arg2}`).
    pub script_wrong_arguments: ReplySpec,
    /// A command scripts may not run (`{arg2}`).
    pub script_not_allowed: ReplySpec,
    /// A write from a read-only script (`{arg2}`).
    pub script_write_ro: ReplySpec,
    /// `FCALL_RO` of a function that may write.
    pub function_write_ro: ReplySpec,
    /// A key count of a function call that is no number.
    pub bad_numkeys: ReplySpec,
    /// `FUNCTION LOAD` of an existing library (`{arg}`).
    pub library_exists: ReplySpec,
    /// `FUNCTION LOAD` of an existing function (`{arg}`).
    pub function_exists: ReplySpec,
    /// A library that registers no function.
    pub no_functions: ReplySpec,
    /// A library without the shebang line.
    pub library_no_metadata: ReplySpec,
    /// A shebang line without `name=`.
    pub library_no_name: ReplySpec,
    /// An engine that does not exist (`{arg}`).
    pub library_engine: ReplySpec,
    /// A library name with other characters.
    pub library_name_chars: ReplySpec,
    /// `FUNCTION DELETE` of an unknown library.
    pub library_not_found: ReplySpec,
    /// `FCALL` of an unknown function.
    pub function_not_found: ReplySpec,
}

/// `BITFIELD` errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitfieldSpec {
    /// A type that is not `i1`..`i64` or `u1`..`u63`.
    pub bad_type: ReplySpec,
    /// `OVERFLOW` with an unknown behaviour.
    pub bad_overflow: ReplySpec,
    /// A write subcommand in `BITFIELD_RO`.
    pub read_only: ReplySpec,
}

/// Errors of the set commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSpec {
    /// `SPOP` with a count that is not a non-negative integer.
    pub pop_count: ReplySpec,
    /// `SRANDMEMBER` with a count the server cannot negate.
    pub count_range: ReplySpec,
    /// `SINTERCARD` with `numkeys` below one.
    pub numkeys_zero: ReplySpec,
    /// `SINTERCARD LIMIT` below zero or not a number.
    pub limit_negative: ReplySpec,
}

/// Errors of the string and key commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCommandSpec {
    /// `SETRANGE` at a negative offset.
    pub offset_out_of_range: ReplySpec,
    /// `SETRANGE` past the largest string.
    pub too_long: ReplySpec,
    /// `COPY` of a key onto itself.
    pub same_object: ReplySpec,
}

/// Errors of the hash and set iteration commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashCommandSpec {
    /// `NOVALUES` on a scan other than `HSCAN`.
    pub novalues: ReplySpec,
    /// `HRANDFIELD` with a count the server cannot negate.
    pub count_range: ReplySpec,
}

/// Sorted-set errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortedSetSpec {
    /// `ZADD` with both `NX` and `XX`.
    pub xx_nx: ReplySpec,
    /// `ZADD` with two of `GT`, `LT`, `NX`.
    pub gt_lt_nx: ReplySpec,
    /// `ZADD INCR` with more than one pair.
    pub incr_single: ReplySpec,
    /// A score that is not a number.
    pub not_float: ReplySpec,
    /// `ZRANGE LIMIT` without `BYSCORE` or `BYLEX`.
    pub limit_without_by: ReplySpec,
    /// `WITHSCORES` with `BYLEX`.
    pub bylex_withscores: ReplySpec,
    /// A score range that is not a number.
    pub score_range: ReplySpec,
    /// A lexicographic range that does not start with `[`, `(`, `-` or `+`.
    pub lex_range: ReplySpec,
    /// A negative count.
    pub negative_count: ReplySpec,
    /// An increment whose result is not a number.
    pub nan: ReplySpec,
    /// `ZMPOP` with `numkeys` below one.
    pub numkeys_zero: ReplySpec,
    /// `ZMPOP` with a `COUNT` that is not positive.
    pub count_zero: ReplySpec,
}

/// Stream errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSpec {
    /// `XADD` with an ID not above the last one.
    pub id_too_small: ReplySpec,
    /// `XADD` with ID `0-0`.
    pub id_zero: ReplySpec,
    /// An ID that does not parse.
    pub id_invalid: ReplySpec,
    /// `XADD *` after the last possible ID.
    pub exhausted: ReplySpec,
    /// `XREAD` with stream keys and IDs that do not pair up.
    pub unbalanced: ReplySpec,
    /// `MAXLEN` below zero.
    pub maxlen_negative: ReplySpec,
    /// `LIMIT` without `~`.
    pub limit_without_approx: ReplySpec,
}

/// Bitmap errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitmapSpec {
    /// A bit offset that is not an integer or out of range.
    pub bad_offset: ReplySpec,
    /// A bit value other than 0 or 1.
    pub bad_bit: ReplySpec,
    /// `BITPOS` with another bit than 0 or 1.
    pub bad_bit_argument: ReplySpec,
    /// `BITOP NOT` with more than one source.
    pub not_one_source: ReplySpec,
    /// `BITOP` `DIFF`, `DIFF1` or `ANDOR` with fewer than two sources (`{arg}`: the
    /// operation in upper case).
    pub too_few_sources: ReplySpec,
    /// `BITFIELD` and `BITFIELD_RO`; without it they are not answered.
    #[serde(default)]
    pub bitfield: Option<BitfieldSpec>,
}

/// HyperLogLog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HllSpec {
    /// A value that is not a HyperLogLog.
    pub not_hll: ReplySpec,
    /// A HyperLogLog header over registers that do not add up.
    pub corrupted: ReplySpec,
    /// Configuration parameter bounding the sparse representation.
    pub sparse_max_bytes: String,
}

/// Errors of the longer list commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSpec {
    /// `LSET` outside the list.
    pub index_out_of_range: ReplySpec,
    /// `LPOS RANK 0`.
    pub rank_zero: ReplySpec,
    /// `LPOS COUNT` below zero.
    pub count_negative: ReplySpec,
    /// `LPOS MAXLEN` below zero.
    pub maxlen_negative: ReplySpec,
    /// `LMPOP` with `numkeys` below one.
    pub numkeys_zero: ReplySpec,
    /// `LMPOP` with a `COUNT` that is not positive.
    pub count_zero: ReplySpec,
}

/// Timeout errors of blocking commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockingSpec {
    /// A negative timeout.
    pub timeout_negative: ReplySpec,
    /// A timeout in seconds that is not a number.
    pub timeout_invalid: ReplySpec,
    /// A timeout too large to hold.
    pub timeout_out_of_range: ReplySpec,
    /// An `XREAD BLOCK` timeout that is not an integer.
    pub xread_timeout_invalid: ReplySpec,
}

/// `OBJECT` and `MEMORY USAGE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectSpec {
    /// `OBJECT FREQ` without an LFU policy.
    pub freq_unavailable: ReplySpec,
    /// Encoding names.
    pub encodings: EncodingNames,
    /// Longest value of an `embstr` string.
    pub embstr_max_value: usize,
    /// Longest key and value together of an `embstr` string.
    pub embstr_max_total: usize,
    /// How `MEMORY USAGE` of a key is computed.
    pub memory: MemoryModel,
}

/// The names `OBJECT ENCODING` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodingNames {
    /// Integer string.
    pub int: String,
    /// Short string.
    pub embstr: String,
    /// Long or modified string.
    pub raw: String,
    /// Small hash, list, set and sorted set.
    pub listpack: String,
    /// Set of integers.
    pub intset: String,
    /// Large hash or set.
    pub hashtable: String,
    /// Large list.
    pub quicklist: String,
    /// Large sorted set.
    pub sorted: String,
    /// Stream.
    pub stream: String,
}

/// `MEMORY USAGE` of a key: an overhead for the key, then the bytes of the value's encoding,
/// rounded to the allocator's size classes where the value is its own allocation. Values of
/// encodings the model does not cover (hash table, large list, large sorted set, stream) are
/// answered from recordings or with the miss.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryModel {
    /// Bytes besides the value and the key.
    pub overhead: u64,
    /// Added for a long key: `[length, bytes]` tiers in ascending order of length, of which
    /// the last one the key reaches counts.
    pub key_tiers: Vec<(usize, u64)>,
    /// Added when the key expires.
    pub ttl: u64,
    /// Bytes of an `embstr` allocation besides the key and value.
    pub embstr: u64,
    /// Added to a single-node quicklist's listpack.
    pub quicklist: u64,
    /// Allocator size classes, ascending; beyond the last, sizes stay as they are.
    pub size_classes: Vec<u64>,
    /// A sparse HyperLogLog is held in an allocation that doubled each time it was outgrown.
    /// Without it the string is counted as allocated to its length.
    #[serde(default)]
    pub sparse_hll_doubles: bool,
}

/// `WATCH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSpec {
    /// `WATCH` inside `MULTI`.
    pub inside_multi: ReplySpec,
}

/// A replica that refuses writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadonlySpec {
    /// A write while `REPLICAOF` names a master.
    pub error: ReplySpec,
    /// `WAIT` while a replica. Optional.
    #[serde(default)]
    pub wait: Option<ReplySpec>,
}

impl ObjectSpec {
    /// `bytes` rounded up to a size class.
    pub(crate) fn class(&self, bytes: u64) -> u64 {
        self.memory
            .size_classes
            .iter()
            .copied()
            .find(|&c| c >= bytes)
            .unwrap_or(bytes)
    }
}
