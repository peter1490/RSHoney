//! Persona blocks for the commands of sorted sets, streams, bitmaps, HyperLogLog, the longer
//! list commands, blocking commands, `OBJECT`/`MEMORY`, `WATCH` and a read-only replica.
//!
//! Every block is optional. Without it the commands it covers are answered from recordings or
//! with the miss, as if the engine did not implement them. The texts are the persona's;
//! errors shared with other commands (syntax, wrong type, not an integer, no such key, arity)
//! come from `errors`.

use std::collections::BTreeMap;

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
    /// `GEOADD`, `GEOPOS`, `GEODIST`, `GEOHASH`, `GEOSEARCH`, `GEOSEARCHSTORE` and the
    /// `GEORADIUS` commands.
    pub geo: Option<Box<GeoSpec>>,
    /// Scripts that are compiled and run, and the refusals of those that are not: see
    /// [`LuaSpec`]. Needs `core`. Without it only scripts of one statement are answered.
    pub lua: Option<Box<LuaSpec>>,
    /// The slow log. Optional: `SLOWLOG` answers its recorded replies.
    #[serde(default)]
    pub slowlog: Option<Box<SlowlogSpec>>,
    /// The arguments of `LOLWUT`. Optional: only its recorded replies. Needs `core`.
    #[serde(default)]
    pub lolwut: Option<Box<LolwutSpec>>,
}

/// `LOLWUT [VERSION n [argument…]]`: what each version draws.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LolwutSpec {
    /// A version or a size that is not an integer.
    pub not_integer: ReplySpec,
    /// A version that draws nothing.
    pub other: ReplySpec,
    /// The version run when none is named.
    pub default_version: i64,
    /// The versions that draw.
    pub versions: Vec<LolwutVersion>,
}

/// One drawing version of `LOLWUT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LolwutVersion {
    /// The number after `VERSION`.
    pub version: i64,
    /// The arguments after it are sizes (integers), which the engine does not draw: with
    /// any, the miss. Otherwise they are ignored. Optional, default false.
    #[serde(default)]
    pub sizes: bool,
    /// Outputs the server was seen to give; each call answers one of them at random. The
    /// server draws its own, so a client that collects enough of them sees them repeat.
    pub outputs: Vec<String>,
}

/// The sandbox scripts run in, and every text it answers with. In the templates, `{name}`
/// stands for the value of that name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaSpec {
    /// `redis.REDIS_VERSION`.
    pub version: String,
    /// The globals of a script. A function has no `KEYS` and `ARGV`.
    pub globals: Vec<String>,
    /// The fields of the globals that are tables, by name.
    pub libraries: std::collections::BTreeMap<String, Vec<String>>,
    /// The order in which `next` and `pairs` walk the tables of the sandbox, by table name
    /// (`_G`: the globals). Optional: walking a table without an order is the miss.
    #[serde(default)]
    pub walk_order: std::collections::BTreeMap<String, Vec<String>>,
    /// The members of libraries that are texts, by `library.member`.
    #[serde(default)]
    pub constants: std::collections::BTreeMap<String, String>,
    /// The fields of `redis`, the only global, while a library loads.
    pub load_redis: Vec<String>,
    /// The flags of a function and of a script's first line.
    pub flags: Vec<String>,
    /// The name of an `EVAL` script in positions.
    pub script_chunk: String,
    /// The name of a library in positions.
    pub function_chunk: String,
    /// A message with where it arose: `{chunk}`, `{line}`, `{message}`.
    pub position: String,
    /// The reply of an error nothing caught: `{error}`, `{name}` (the digest or the
    /// function), `{chunk}`, `{line}`.
    pub raised: String,
    /// An error that is a value and not a table: `{message}`.
    pub prefixed: String,
    /// An error that is a table without a text.
    pub unknown_error: String,
    /// A script that does not compile: `{line}`, `{message}`.
    pub compile_script: String,
    /// A library that does not compile: `{line}`, `{message}`.
    pub compile_function: String,
    /// A library that fails while it loads: `{error}`.
    pub load_error: String,
    /// A library that runs too long while it loads.
    pub load_timeout: String,
    /// What a script's first line is refused with.
    pub shebang: LuaShebangSpec,
    /// Why a script does not compile.
    pub compile: LuaCompileSpec,
    /// The errors of a running script.
    pub runtime: LuaRuntimeSpec,
    /// The errors of the `redis` functions.
    pub server: LuaServerSpec,
    /// The errors of `redis.register_function`.
    pub register: LuaRegisterSpec,
    /// The integer a script's reply makes of a number that is no 64-bit integer (the
    /// conversion of the reference's processor). Optional: such a script is a miss.
    #[serde(default)]
    pub out_of_range_integer: Option<i64>,
    /// What the library functions say. Optional: a function that needs a text the persona
    /// lacks is a miss.
    #[serde(default)]
    pub functions: Option<LuaLibrarySpec>,
}

/// What the library functions of the sandbox answer and refuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaLibrarySpec {
    /// `tostring` of a table, a function or `cjson.null`: `{type}`.
    pub opaque: String,
    /// The 48 bits of the generator of `math.random` when the server starts. It is one for
    /// every script of the server.
    pub random_state: u64,
    /// An empty interval of `math.random`.
    pub empty_interval: String,
    /// `math.random` with more than two arguments.
    pub random_arguments: String,
    /// `tostring()`.
    pub value_expected: String,
    /// `setmetatable` with a second argument that is neither a table nor `nil`.
    pub metatable_type: String,
    /// `setmetatable` over a metatable that has `__metatable`.
    pub protected_metatable: String,
    /// `collectgarbage` with an option it does not know: `{option}`.
    pub invalid_option: String,
    /// `table.setn`.
    pub setn: String,
    /// `cjson`.
    pub json: LuaJsonSpec,
    /// `cmsgpack`.
    pub msgpack: LuaMsgpackSpec,
    /// `struct`.
    pub structure: LuaStructSpec,
}

/// The errors of `cjson`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaJsonSpec {
    /// `encode` or `decode` with another number of arguments than one.
    pub arguments: String,
    /// An array with too few of its places taken.
    pub sparse: String,
    /// A key that is neither text nor number: `{type}`.
    pub key: String,
    /// A value that has no form: `{type}`.
    pub value: String,
    /// An infinity or a NaN.
    pub number: String,
    /// Tables nested deeper than `max_depth`: `{depth}`.
    pub depth: String,
    /// Deepest nesting of `encode` and `decode`.
    pub max_depth: u32,
    /// A text that does not read: `{expected}`, `{found}`, `{at}`.
    pub parse: String,
    /// Too deep a text: `{depth}`, `{at}`.
    pub nested: String,
    /// A text of two or four bytes a character.
    pub encoding: String,
    /// What `{expected}` is.
    pub expected: LuaJsonExpected,
    /// What `{found}` is.
    pub found: LuaJsonFound,
}

/// What a JSON text should have held.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaJsonExpected {
    pub value: String,
    pub end: String,
    pub key: String,
    pub colon: String,
    pub object_next: String,
    pub array_next: String,
}

/// What a JSON text held instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaJsonFound {
    pub object_start: String,
    pub object_end: String,
    pub array_start: String,
    pub array_end: String,
    pub string: String,
    pub number: String,
    pub boolean: String,
    pub null: String,
    pub colon: String,
    pub comma: String,
    pub end: String,
    pub bad_token: String,
    pub bad_number: String,
    pub bad_escape: String,
    pub bad_unicode: String,
    pub unfinished_string: String,
}

/// The errors of `cmsgpack`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaMsgpackSpec {
    /// `pack` of nothing.
    pub empty: String,
    /// An object cut short.
    pub missing: String,
    /// A byte that starts no object.
    pub bad: String,
    /// Deepest table `pack` writes; one below it is written as `nil`.
    pub max_depth: u32,
    /// `unpack_one` or `unpack_limit` from beyond the input: `{offset}`, `{length}`.
    pub offset: String,
    /// A negative offset or limit: `{offset}`, `{length}`.
    pub request: String,
}

/// The errors of `struct`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaStructSpec {
    /// The data ends before the format does.
    pub short: String,
    /// `{option}`.
    pub option: String,
    /// `c0` with no number before it.
    pub size: String,
    /// `unpack` from before the data.
    pub offset: String,
    /// An integer of too many bytes: `{size}`, `{limit}`.
    pub integral: String,
    /// `{align}`.
    pub alignment: String,
    /// A string shorter than `c` asks for.
    pub string_short: String,
    /// `s` with no NUL in the data.
    pub unfinished: String,
    /// `size` of an option without one: `{option}`.
    pub unsized_option: String,
}

/// What `SCRIPT DEBUG`, `FUNCTION FLUSH` and `FUNCTION LIST` refuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptArgumentSpec {
    /// `SCRIPT DEBUG` with another mode.
    pub debug_mode: ReplySpec,
    /// `FUNCTION FLUSH` with another mode.
    pub flush_mode: ReplySpec,
    /// `FUNCTION FLUSH` with too many arguments (`{arg}`: the subcommand as sent).
    pub syntax: ReplySpec,
    /// `FUNCTION LIST` with a word it does not take (`{arg}`).
    pub unknown_argument: ReplySpec,
    /// `FUNCTION LIST LIBRARYNAME` with no name.
    pub library_name: ReplySpec,
    /// `FUNCTION RESTORE` with a policy that is none, read before the payload.
    pub restore_policy: ReplySpec,
}

/// Refusals of the `#!` line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaShebangSpec {
    /// No end of line.
    pub invalid: String,
    /// `{engine}`: the first word, when it is not `#!lua`.
    pub engine: String,
    /// `{flag}`.
    pub flag: String,
    /// `{option}`.
    pub option: String,
}

/// The messages of the parser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaCompileSpec {
    /// A message about a token: `{message}`, `{token}`.
    pub near: String,
    /// `{token}`.
    pub expected: String,
    /// `{token}`, `{open}`, `{line}`.
    pub expected_to_close: String,
    /// A token that starts nothing.
    pub unexpected_symbol: String,
    /// An expression used as a statement or assigned to.
    pub syntax: String,
    /// A parameter list.
    pub name_or_dots: String,
    /// A call whose `(` starts a line.
    pub ambiguous: String,
    /// `a:b` not followed by arguments.
    pub arguments: String,
    /// `break` outside a loop.
    pub no_loop: String,
    /// `...` in a function without it.
    pub vararg: String,
    /// `for name` followed by neither.
    pub equals_or_in: String,
    /// Too deeply nested.
    pub levels: String,
    /// `{limit}`.
    pub locals_main: String,
    /// `{limit}`, `{line}`.
    pub locals_function: String,
    /// A quoted string without its end.
    pub unfinished_string: String,
    /// A long string without its end.
    pub unfinished_long_string: String,
    /// A long comment without its end.
    pub unfinished_long_comment: String,
    /// A number that does not read.
    pub malformed_number: String,
    /// `\ddd` above 255.
    pub escape_too_large: String,
    /// `[=` without the second `[`.
    pub long_delimiter: String,
}

/// The messages of a running script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaRuntimeSpec {
    /// `{name}`.
    pub nonexistent_global: String,
    /// A write to a table of the sandbox.
    pub readonly: String,
    /// `{what}`: a `named_value` or a `value`.
    pub index: String,
    /// `{what}`.
    pub call: String,
    /// The handler of `xpcall` failed, or is no function. Optional: that is a miss without
    /// it.
    #[serde(default)]
    pub error_in_handling: Option<String>,
    /// `{what}`.
    pub arithmetic: String,
    /// `{what}`.
    pub concatenate: String,
    /// `{what}`.
    pub length: String,
    /// `{kind}`, `{name}`, `{type}`.
    pub named_value: String,
    /// `{type}`.
    pub value: String,
    /// `{type}`.
    pub compare_same: String,
    /// `{type}`, `{other}`.
    pub compare_mixed: String,
    /// `t[nil] = v`.
    pub nil_index: String,
    /// `t[0/0] = v`.
    pub nan_index: String,
    /// A `for` start that is not a number.
    pub for_initial: String,
    /// A `for` end that is not a number.
    pub for_limit: String,
    /// A `for` step that is not a number.
    pub for_step: String,
    /// `unpack` of more values than the stack holds.
    pub unpack_overflow: String,
    /// `{index}`, `{function}`, `{detail}`.
    pub bad_argument: String,
    /// `{expected}`, `{got}`.
    pub expected_got: String,
    /// What is got when an argument is missing.
    pub no_value: String,
    /// An argument out of range.
    pub invalid_value: String,
    /// `table.concat` of a value that is neither text nor number: `{type}`, `{index}`,
    /// `{function}`.
    pub concat_value: String,
    /// `assert` without a message.
    pub assertion: String,
    /// A method call that refuses its receiver: `{function}`, `{detail}`. Optional: the
    /// text of `bad_argument` with index 0.
    #[serde(default)]
    pub bad_self: Option<String>,
    /// `select` with a position before the first argument. Optional: the miss.
    #[serde(default)]
    pub select_range: Option<String>,
    /// `table.insert` with fewer than two or more than three arguments. Optional: the miss.
    #[serde(default)]
    pub insert_arguments: Option<String>,
    /// `string.format` with more flags than there are. Optional: the miss.
    #[serde(default)]
    pub format_flags: Option<String>,
    /// A pattern that does not read. Optional: the miss.
    #[serde(default)]
    pub patterns: Option<Box<LuaPatternSpec>>,
}

/// The errors of the string patterns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaPatternSpec {
    /// The pattern ends with `%`.
    pub ends_with_escape: String,
    /// A set without `]`.
    pub missing_bracket: String,
    /// More captures than are held.
    pub too_many_captures: String,
    /// `)` without a capture.
    pub invalid_capture: String,
    /// `%b` without its two characters.
    pub unbalanced: String,
    /// `%f` without a set.
    pub frontier: String,
    /// A reference to a capture there is not.
    pub capture_index: String,
    /// A capture that is not closed.
    pub unfinished: String,
}

/// The errors of the `redis` functions, whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaServerSpec {
    /// A command the server does not have.
    pub unknown_command: String,
    /// The wrong number of arguments.
    pub wrong_arguments: String,
    /// A command scripts may not run.
    pub not_allowed: String,
    /// A write from a read-only script.
    pub write_read_only: String,
    /// `redis.call()`.
    pub no_arguments: String,
    /// An argument that is neither text nor number.
    pub bad_argument_type: String,
    /// `redis.log` with a level out of range.
    pub log_level: String,
    /// `redis.log` with fewer than two arguments.
    pub log_arguments: String,
    /// `redis.sha1hex` with another number than one.
    pub sha1_arguments: String,
    /// `redis.error_reply` and `status_reply` of anything but one text.
    pub reply_type: String,
    /// `redis.setresp` of another version than 2 and 3.
    pub resp_version: String,
    /// `redis.set_repl` with another number of arguments than one. Optional: accepted.
    #[serde(default)]
    pub repl_arguments: Option<String>,
    /// `redis.set_repl` of flags there are not. Optional: accepted.
    #[serde(default)]
    pub repl_flags: Option<String>,
    /// `redis.acl_check_cmd` of a command the server does not have. Optional: the miss.
    #[serde(default)]
    pub acl_check_command: Option<String>,
    /// `redis.acl_check_cmd` with the wrong number of arguments for the command. Optional:
    /// the miss.
    #[serde(default)]
    pub acl_check_arguments: Option<String>,
}

/// The errors of `redis.register_function`, whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaRegisterSpec {
    /// No or more than two arguments.
    pub wrong_count: String,
    /// One argument that is not a table.
    pub single_not_table: String,
    /// A second argument that is not a function.
    pub second_not_function: String,
    /// A table without `callback`.
    pub no_callback: String,
    /// A table without `function_name`.
    pub no_name: String,
    /// A key the table does not take.
    pub unknown_argument: String,
    /// A name with other characters than letters, digits and `_`.
    pub bad_name: String,
    /// A flag that does not exist.
    pub unknown_flag: String,
    /// `flags` that is not a table.
    pub flags_not_table: String,
}

/// Geospatial errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoSpec {
    /// A position outside the accepted longitudes and latitudes (`{longitude}`,
    /// `{latitude}`, six decimals).
    pub invalid_position: ReplySpec,
    /// A coordinate that is not a number.
    pub not_float: ReplySpec,
    /// A radius that is not a number.
    pub radius_not_number: ReplySpec,
    /// A box width that is not a number.
    pub width_not_number: ReplySpec,
    /// A box height that is not a number.
    pub height_not_number: ReplySpec,
    /// A negative radius.
    pub negative_radius: ReplySpec,
    /// A negative width or height.
    pub negative_box: ReplySpec,
    /// A unit that is not `m`, `km`, `ft` or `mi`.
    pub unit: ReplySpec,
    /// The member a search starts from is not in the set.
    pub no_member: ReplySpec,
    /// `COUNT` that is not positive.
    pub count_zero: ReplySpec,
    /// `ANY` without `COUNT`.
    pub any_without_count: ReplySpec,
    /// `GEOSEARCH` without exactly one of `FROMMEMBER` and `FROMLONLAT` (`{command}`, as
    /// the client spelled it).
    pub from_exactly_one: ReplySpec,
    /// `GEOSEARCH` without exactly one of `BYRADIUS` and `BYBOX` (`{command}`, as the
    /// client spelled it).
    pub by_exactly_one: ReplySpec,
    /// `WITHCOORD`, `WITHDIST` or `WITHHASH` with `STORE` in `GEORADIUS`.
    pub store_with: ReplySpec,
    /// The same in `GEOSEARCHSTORE`.
    pub searchstore_with: ReplySpec,
}

/// What `DUMP` writes and how `RESTORE` refuses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpSpec {
    /// RDB version of the payload's footer; `RESTORE` takes this one and older ones.
    pub rdb_version: u16,
    /// A payload that checks and does not load.
    pub bad_data: ReplySpec,
    /// A negative `IDLETIME`.
    pub invalid_idletime: ReplySpec,
    /// A `FREQ` outside 0 to 255.
    pub invalid_freq: ReplySpec,
    /// A time to live past the largest time (`{command}`).
    pub invalid_expire: ReplySpec,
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
    /// Refusals of other arguments of `SCRIPT` and `FUNCTION`. Optional: the miss.
    #[serde(default)]
    pub script_arguments: Option<Box<ScriptArgumentSpec>>,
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
    /// `CLIENT KILL MAXAGE` with a number that is not positive. Optional: `client_maxage`.
    #[serde(default)]
    pub client_maxage_positive: Option<ReplySpec>,
    /// `REPLCONF rdb-only` or `rdb-channel` with a number other than 0 and 1. Optional.
    #[serde(default)]
    pub replconf_flag_range: Option<ReplySpec>,
    /// `REPLCONF rdb-filter-only` with something else than `functions` (`{arg}`).
    /// Optional.
    #[serde(default)]
    pub replconf_filter: Option<ReplySpec>,
    /// `HINCRBY` of a field that is not an integer. Optional: the not-integer error.
    #[serde(default)]
    pub hash_not_integer: Option<ReplySpec>,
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
    /// `ACL DRYRUN` on a channel the user may not access (`{arg}` user, `{arg2}` channel).
    /// Optional: the miss.
    #[serde(default)]
    pub dryrun_no_channel: Option<ReplySpec>,
    /// `COMMAND GETKEYS` of a command that does not exist.
    pub getkeys_command: ReplySpec,
    /// `COMMAND GETKEYS` with the wrong number of arguments.
    pub getkeys_arity: ReplySpec,
    /// `EXPIRE` and its forms with an option the server does not know (`{arg}`). Optional:
    /// the syntax error.
    #[serde(default)]
    pub expire_unsupported: Option<ReplySpec>,
    /// `COMMAND GETKEYS` of a command without keys.
    pub getkeys_none: ReplySpec,
    /// `COMMAND GETKEYS` of a command line none of whose keys can be read. Optional:
    /// `getkeys_none`.
    #[serde(default)]
    pub getkeys_invalid: Option<ReplySpec>,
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
    /// `DUMP` payloads. Optional: without it no value is serialised or loaded.
    #[serde(default)]
    pub dump: Option<Box<DumpSpec>>,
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
    /// `FUNCTION RESTORE`, and more shebang lines `FUNCTION LOAD` refuses. Optional:
    /// without it neither is answered.
    #[serde(default)]
    pub function_libraries: Option<Box<FunctionTexts>>,
    /// `FCALL` of an unknown function.
    pub function_not_found: ReplySpec,
}

/// Errors of `FUNCTION RESTORE` and of shebang lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionTexts {
    /// A shebang line that does not end or cannot be split into words.
    pub invalid_metadata: ReplySpec,
    /// A word of the shebang line other than `name=` (`{arg}`).
    pub unknown_metadata: ReplySpec,
    /// `name=` given twice.
    pub name_twice: ReplySpec,
    /// `FUNCTION RESTORE APPEND` of a library that is loaded (`{arg}`).
    pub restore_exists: ReplySpec,
    /// A payload that holds something else than libraries.
    pub not_function: ReplySpec,
    /// A payload of libraries in the format before the release of functions.
    pub pre_ga: ReplySpec,
    /// A library of a payload that cannot be read.
    pub bad_payload: ReplySpec,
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
    /// Expiry of hash fields. Optional: without it only the forms that set no time are
    /// answered.
    #[serde(default)]
    pub expiry: Option<Box<HashExpirySpec>>,
}

/// The texts and the limit of `HEXPIRE` and its relatives, `HSETEX` and `HGETEX`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashExpirySpec {
    /// Latest time a field can expire, Unix milliseconds.
    pub max_time_ms: u64,
    /// A negative time.
    pub negative_time: ReplySpec,
    /// A time past `max_time_ms` (`{command}`).
    pub invalid_time: ReplySpec,
    /// `HEXPIRE` with no positive number of fields.
    pub num_fields: ReplySpec,
    /// `HSETEX` and `HGETEX` with no positive number of fields.
    pub invalid_fields: ReplySpec,
    /// Fewer arguments than the fields named.
    pub field_count: ReplySpec,
    /// `HEXPIRE` with nothing but the number after `FIELDS`.
    pub requires_fields: ReplySpec,
    /// `FIELDS` twice.
    pub fields_twice: ReplySpec,
    /// `HEXPIRE` without `FIELDS`.
    pub fields_absent: ReplySpec,
    /// An argument that is no option (`{arg}`).
    pub unknown_argument: ReplySpec,
    /// Two different `HEXPIRE` conditions that exclude each other.
    pub conditions: ReplySpec,
    /// Two expiry options of `HGETEX`.
    pub getex_options: ReplySpec,
    /// Two expiry options of `HSETEX`.
    pub setex_options: ReplySpec,
    /// Two `FNX` or `FXX` of `HSETEX`.
    pub setex_conditions: ReplySpec,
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
    /// `LIMIT` below zero. Optional; absent: the not-an-integer reply.
    #[serde(default)]
    pub limit_negative: Option<ReplySpec>,
    /// `MAXLEN` or `MINID` a second time. Optional; absent: the syntax error.
    #[serde(default)]
    pub maxlen_and_minid: Option<ReplySpec>,
    /// A `LIMIT` above zero with no `MAXLEN` or `MINID`. Optional; absent: the syntax error.
    #[serde(default)]
    pub limit_without_strategy: Option<ReplySpec>,
    /// `XTRIM` with no `MAXLEN` or `MINID`. Optional; absent: the syntax error.
    #[serde(default)]
    pub trim_required: Option<ReplySpec>,
    /// Consumer groups and the commands around them. Optional; absent: streams keep no
    /// groups and `XGROUP`, `XINFO`, `XREADGROUP` and the others are not answered on a
    /// stream.
    #[serde(default)]
    pub groups: Option<Box<GroupSpec>>,
}

/// One field of an `XINFO` reply, in the order the persona lists them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InfoField {
    /// A value the engine computes, named as the reply names it.
    Computed(String),
    /// A value taken from the configuration parameter `config`.
    Config {
        /// The field name.
        name: String,
        /// The parameter.
        config: String,
    },
    /// A constant.
    Fixed {
        /// The field name.
        name: String,
        /// The value.
        value: ReplySpec,
    },
}

/// The fields of the `XINFO` replies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfoSpec {
    /// `XINFO STREAM`.
    pub stream: Vec<InfoField>,
    /// `XINFO STREAM ... FULL`.
    pub full: Vec<InfoField>,
    /// `XINFO GROUPS`.
    pub group: Vec<InfoField>,
    /// A group of `FULL`.
    pub full_group: Vec<InfoField>,
    /// `XINFO CONSUMERS`.
    pub consumer: Vec<InfoField>,
    /// A consumer of `FULL`.
    pub full_consumer: Vec<InfoField>,
}

/// Stream consumer groups: the texts of their commands and the shape of `XINFO`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    /// The fields of `XINFO` replies.
    pub info: InfoSpec,
    /// `XGROUP HELP`.
    pub xgroup_help: ReplySpec,
    /// `XINFO HELP`.
    pub xinfo_help: ReplySpec,
    /// `XGROUP CREATE` of a group that exists.
    pub busygroup: ReplySpec,
    /// `XGROUP` on a key that does not exist.
    pub needs_key: ReplySpec,
    /// `XPENDING`, `XCLAIM` and `XAUTOCLAIM` without the group (`{arg}` key, `{arg2}` group).
    pub nogroup: ReplySpec,
    /// `XREADGROUP` without the key or group (`{arg}` key, `{arg2}` group).
    pub nogroup_read: ReplySpec,
    /// `XGROUP` and `XINFO CONSUMERS` without the group (`{arg}` group, `{arg2}` key).
    pub nogroup_for_key: ReplySpec,
    /// An option or argument count `XGROUP` or `XINFO` does not take (`{arg}` the subcommand
    /// as sent).
    pub subcommand_syntax: ReplySpec,
    /// `ENTRIESREAD` below -1.
    pub entries_read_value: ReplySpec,
    /// `XREADGROUP` without `GROUP`.
    pub missing_group: ReplySpec,
    /// `XREADGROUP` with keys and IDs that do not pair up.
    pub unbalanced: ReplySpec,
    /// `XREADGROUP` with `$`.
    pub dollar_meaningless: ReplySpec,
    /// `XREADGROUP` with `+`.
    pub plus_meaningless: ReplySpec,
    /// `>` in `XREAD`.
    pub gt_outside_group: ReplySpec,
    /// `GROUP` in `XREAD`.
    pub group_outside_xreadgroup: ReplySpec,
    /// `NOACK` in `XREAD`.
    pub noack_outside_xreadgroup: ReplySpec,
    /// `CLAIM` in `XREAD`.
    pub claim_outside_xreadgroup: ReplySpec,
    /// `CLAIM` with a value that is no integer.
    pub claim_not_integer: ReplySpec,
    /// `CLAIM` with a negative value.
    pub claim_negative: ReplySpec,
    /// `XCLAIM` with a `min-idle-time` that is no integer.
    pub xclaim_min_idle: ReplySpec,
    /// An `XCLAIM` option that is not one (`{arg}`).
    pub xclaim_option: ReplySpec,
    /// `XCLAIM IDLE` with a value that is no integer.
    pub xclaim_idle: ReplySpec,
    /// `XCLAIM TIME` with a value that is no integer.
    pub xclaim_time: ReplySpec,
    /// `XCLAIM RETRYCOUNT` with a value that is no integer.
    pub xclaim_retrycount: ReplySpec,
    /// `XAUTOCLAIM` with a `min-idle-time` that is no integer.
    pub xautoclaim_min_idle: ReplySpec,
    /// `XAUTOCLAIM COUNT` out of range.
    pub xautoclaim_count: ReplySpec,
    /// `XSETID` below the last entry.
    pub xsetid_below_top: ReplySpec,
    /// `XSETID` below the `MAXDELETEDID` it gives.
    pub xsetid_below_given: ReplySpec,
    /// `XSETID` below the largest deleted identifier.
    pub xsetid_below_deleted: ReplySpec,
    /// `XSETID ENTRIESADDED` below the length.
    pub xsetid_entries_length: ReplySpec,
    /// `XSETID ENTRIESADDED` below zero.
    pub xsetid_entries_negative: ReplySpec,
    /// `XDELEX` and `XACKDEL`: `numids` other than the number of identifiers.
    pub numids_mismatch: ReplySpec,
    /// `XDELEX` and `XACKDEL`: `numids` that is no positive number.
    pub numids_positive: ReplySpec,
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
    /// `OBJECT IDLETIME` under an LFU policy. Optional: the idle time is answered.
    #[serde(default)]
    pub idle_unavailable: Option<ReplySpec>,
    /// Encoding names.
    pub encodings: EncodingNames,
    /// Longest value of an `embstr` string.
    pub embstr_max_value: usize,
    /// Longest key and value together of an `embstr` string.
    pub embstr_max_total: usize,
    /// How `MEMORY USAGE` of a key is computed.
    pub memory: MemoryModel,
    /// `MEMORY STATS`. Optional: the miss.
    #[serde(default)]
    pub stats: Option<MemoryStatsSpec>,
}

/// `MEMORY STATS`: its fields in order, and what the tables of a database take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStatsSpec {
    /// `[name, reply]` in order. What the server works out from the others is computed:
    /// `dataset.bytes`, `dataset.percentage`, `peak.percentage`, `overhead.total`,
    /// `overhead.db.hashtable.lut`, `keys.count` and `keys.bytes-per-key` (their replies
    /// here are not read).
    pub fields: Vec<(String, ReplySpec)>,
    /// The entries `db.N` of the databases that hold keys stand before this field.
    pub databases_before: String,
    /// Fields that are doubles. The server holds them in single precision: a reply here
    /// that is text is read as such a number and written in full.
    pub doubles: Vec<String>,
    /// The names of a database's entries: its table of keys, of expiring keys, and of
    /// blessed keys (always empty).
    pub table_names: [String; 3],
    /// Bytes of a table with no entry.
    pub empty_table: u64,
    /// Bytes of the table of keys beside its slots and entries.
    pub keys_table: u64,
    /// Bytes of one entry of the table of keys.
    pub per_key: u64,
    /// The same for the table of expiring keys.
    pub expires_table: u64,
    /// Bytes of one expiring key.
    pub per_expiry: u64,
    /// Bytes of one slot.
    pub slot_bytes: u64,
    /// Slots of the smallest table; a larger one has the next power of two above its
    /// entries.
    pub min_slots: u64,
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
    /// Compact hash that keeps a time beside each field. Optional: `listpack`.
    #[serde(default)]
    pub listpackex: Option<String>,
}

/// `MEMORY USAGE` of a key: an overhead for the key, then the bytes of the value's encoding,
/// rounded to the allocator's size classes where the value is its own allocation. Values of
/// encodings the model does not cover (large sorted set, and those whose optional part below
/// is absent) are answered from recordings or with the miss.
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
    /// Bytes of a compact hash that keeps a time beside each field, besides the listpack.
    /// Optional: its `MEMORY USAGE` is not answered without it.
    #[serde(default)]
    pub listpackex: Option<u64>,
    /// Hashes and sets held in hash tables.
    #[serde(default)]
    pub hashtable: Option<HashtableMemory>,
    /// Large sorted sets, held in a tree. Optional: their `MEMORY USAGE` is not answered
    /// without it.
    #[serde(default)]
    pub btree: Option<BtreeMemory>,
    /// Lists of one or more nodes. Optional: `quicklist` covers a single packed node.
    #[serde(default)]
    pub quicklist_nodes: Option<QuicklistMemory>,
    /// Streams.
    #[serde(default)]
    pub stream: Option<StreamMemory>,
    /// A string changed in place keeps room to grow: twice what it needs, at most this much
    /// more. Optional: it is counted as allocated to its length.
    #[serde(default)]
    pub string_preallocation_max: Option<u64>,
}

/// The parts of a hash table besides the fields and members themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashtableMemory {
    /// The table's own allocations.
    pub overhead: u64,
    /// Bytes of one bucket; there is a power of two of them, at least `min_buckets`.
    pub bucket: u64,
    /// Fewest buckets.
    pub min_buckets: u64,
    /// Bytes of an entry besides its strings.
    pub entry: u64,
    /// Bytes of the pointer to a value held apart from its field.
    pub pointer: u64,
    /// A field and value longer than this together hold the value apart.
    pub embed_max: u64,
    /// What a field that expires adds to an entry holding both together, which stays so
    /// while the sum is within `embed_max`. Optional: `MEMORY USAGE` of a hash with field
    /// expiry is not answered without it and `ttl_apart`.
    #[serde(default)]
    pub ttl_embedded: Option<u64>,
    /// What a field that expires adds to an entry that holds the value apart.
    #[serde(default)]
    pub ttl_apart: Option<u64>,
}

/// A sorted set held in a tree of packed leaves beside a hash table of its members. Fitted to
/// members added one by one in score order: a tree of one leaf is exact for all but a few
/// counts, a larger one for leaves of one member length. Other histories leave a real tree
/// emptier or fuller, and a table that is being rehashed is not counted twice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtreeMemory {
    /// Bytes of a bucket of the table; there is a power of two of them.
    pub bucket: u64,
    /// Members a bucket holds.
    pub bucket_entries: u64,
    /// Fewest buckets.
    pub min_buckets: u64,
    /// Bytes of a member in a leaf besides the member.
    pub entry: u64,
    /// A member of so many bytes or more is allocated by itself.
    pub apart_from: u64,
    /// Bytes of a leaf that such a member takes.
    pub apart_entry: u64,
    /// Most bytes of a leaf.
    pub leaf_bytes: u64,
    /// Most members of a leaf.
    pub leaf_entries: u64,
    /// Bytes of a full leaf besides its members.
    pub leaf_header: u64,
    /// The only leaf of a tree is allocated as it fills. Its need is its members, one byte
    /// per `growth_group` of them and `growth_header`; when that no longer fits, the next
    /// allocation has `growth_spare` bytes to spare.
    pub growth_group: u64,
    /// See `growth_group`.
    pub growth_header: u64,
    /// See `growth_group`.
    pub growth_spare: u64,
    /// One leaf of several is a size class above the others when theirs, under so many
    /// bytes, has less than `special_slack` to spare.
    pub special_under: u64,
    /// See `special_under`.
    pub special_slack: u64,
    /// Bytes of a tree of one leaf besides the leaf and the table.
    pub single: u64,
    /// Bytes of a tree of more leaves besides the table, the leaves after the first and the
    /// nodes above them.
    pub several: u64,
    /// `[leaves, bytes]`: from so many leaves on, the nodes above them take so many bytes.
    pub inner: Vec<(u64, u64)>,
    /// Leaves for which the last step of `inner` is one `inner_bytes` more.
    pub inner_leaves: u64,
    /// See `inner_leaves`.
    pub inner_bytes: u64,
    /// The nodes are listed in an array that doubles, past so many of them.
    pub pointers_from: u64,
    /// Bytes of a place in that array.
    pub pointer: u64,
}

/// The parts of a list of nodes besides what the nodes hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicklistMemory {
    /// The list.
    pub list: u64,
    /// Each node.
    pub node: u64,
}

/// The parts of a stream besides the listpacks of its nodes. Exact for a stream of one node
/// without groups; the others depend on the shape of the server's radix trees and are
/// typical values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamMemory {
    /// The stream.
    pub base: u64,
    /// The second node.
    pub second_node: u64,
    /// Each node after the second.
    pub node: u64,
    /// The first consumer group, besides its name padded to 8 bytes.
    pub first_group: u64,
    /// Each further group, besides its name padded to 8 bytes.
    pub group: u64,
    /// The first consumer of a group, besides its name and its padded tree node.
    pub first_consumer: u64,
    /// Each further consumer, likewise.
    pub consumer: u64,
    /// The first pending entry of a group.
    pub first_pending: u64,
    /// Each further pending entry.
    pub pending: u64,
}

/// The slow log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlowlogSpec {
    /// Shortest and longest time a command takes, in microseconds; the decoy's commands are
    /// not timed, each is given one of these.
    pub duration_us: [u64; 2],
    /// Other ranges for the commands named (lower case).
    #[serde(default)]
    pub command_duration_us: BTreeMap<String, [u64; 2]>,
    /// Stands for the arguments left out (`{count}`).
    pub more_args: String,
    /// Follows a cut argument (`{count}` bytes left out).
    pub more_bytes: String,
    /// Stands for a secret argument.
    pub redacted: String,
    /// `CONFIG SET` parameters whose values are secret.
    pub sensitive_config: Vec<String>,
    /// `ACL` subcommands whose arguments are all secret.
    pub sensitive_acl: Vec<String>,
    /// Each entry ends with the number of arguments and the CPU time.
    #[serde(default)]
    pub extended: bool,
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
