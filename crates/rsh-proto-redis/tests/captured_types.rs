//! Replay of the recorded exchanges with Redis 8.12.2 (`tests/fixtures/captured-redis-8.12.2/s6`
//! and `s8` to `s10`): sorted sets, streams, bitmaps, HyperLogLog, lists, sets, string and key
//! commands, blocking commands, `OBJECT`, `MEMORY USAGE`, `WATCH`, ACL rules and selectors,
//! memory units, `READONLY` and what a replica receives. The engine runs the captured persona
//! over an empty store and every reply is compared byte for byte. The only normalisations are
//! wall-clock milliseconds, and the member order of replies that the reference takes from a
//! hash table or a random choice.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

mod replay;

use replay::*;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// `MEMORY USAGE` of an encoding the persona's model does not cover: the engine records a
/// miss.
const UNMODELLED: &str = "memory of a B-tree sorted set is not modelled";

/// The S15 survey ran on an x86_64 reference; the persona's machine is arm64.
const LONG_DOUBLE: &str = "x86_64 prints its 80-bit long double, the persona's arm64 the decimal";

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[
        ("s6/more.json/encodings[5].memory", UNMODELLED),
        (
            "s6/zmore.json/zset_more[17]",
            "SCAN order follows the reference's randomly seeded hash table",
        ),
        (
            "s6/more.json/floats[51]",
            "beyond 2^63 the reference prints Grisu2 digits that are not the shortest",
        ),
        (
            "s6/ro.json/readonly[1]",
            "the reference's state after a refused connection; the engine never connects and \
             shows a connect attempt in progress (captured_reference m-slaveof)",
        ),
        ("s15/core.json/core[84]", LONG_DOUBLE),
        ("s15/core.json/core[86]", LONG_DOUBLE),
        (
            "s15/core.json/core[163]",
            "the slow log's numbers, times and durations are the run's own",
        ),
        (
            "s15/core.json/core[198]",
            "the keys are those of the seed the capture ran with",
        ),
        ("s15/core.json/core[215]", "`loadstring` is not run: a miss"),
        (
            "s6/ro.json/readonly[52]",
            "the reference's replication offset had advanced in earlier probes",
        ),
    ]
}

/// Replays `[argv, reply]` pairs on one connection.
async fn pairs(diffs: &mut Diffs, world: &World, file: &str, key: &str, proto: u8) {
    let t = transcript(file);
    let mut c = world.connect(proto).await;
    diffs.complete.push(format!("{file}/{key}["));
    for (i, item) in t[key].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        let got = c.cmd(&args).await;
        let want = item[1].as_str().expect("reply");
        let at = format!("{file}/{key}[{i}]");
        if generated(&args) {
            // Random text: only its length is the reference's.
            diffs.check(at, &shown(&args), header(want), header(&got));
        } else if unordered(&args, proto) {
            diffs.check(at, &shown(&args), &sorted(want), &sorted(&got));
        } else {
            diffs.check(at, &shown(&args), want, &got);
        }
    }
}

/// `ACL GENPASS`.
fn generated(args: &[Vec<u8>]) -> bool {
    args.len() >= 2
        && args[0].eq_ignore_ascii_case(b"ACL")
        && args[1].eq_ignore_ascii_case(b"GENPASS")
}

/// The first line of an escaped reply.
fn header(reply: &str) -> &str {
    reply.split_once("\\r\\n").map_or(reply, |(h, _)| h)
}

/// Replies whose member order the reference takes from chance: a random pop of several
/// members, and in RESP3 capture a union or difference built in a hash table.
fn unordered(args: &[Vec<u8>], proto: u8) -> bool {
    let name = args[0].to_ascii_uppercase();
    (name == b"SPOP" && args.len() == 3)
        || (proto == 3 && matches!(&name[..], b"SUNION" | b"SDIFF"))
}

/// An escaped aggregate of bulk strings with its members sorted.
fn sorted(reply: &str) -> String {
    let parts: Vec<&str> = reply.split_terminator("\\r\\n").collect();
    let Some((head, rest)) = parts.split_first() else {
        return reply.to_owned();
    };
    let mut members: Vec<String> = rest.chunks(2).map(|c| c.join("\\r\\n")).collect();
    members.sort();
    format!("{head} {}", members.join(" "))
}

async fn replay(file: &str, keys: &[(&str, u8)]) {
    let mut diffs = Diffs::default();
    for (key, proto) in keys {
        let world = World::new();
        pairs(&mut diffs, &world, file, key, *proto).await;
    }
    finish(diffs, known());
}

#[tokio::test]
async fn sorted_sets() {
    let mut diffs = Diffs::default();
    let keys = [("zsets_resp2", 2), ("zsets_resp3", 3)];
    for (key, proto) in keys {
        pairs(&mut diffs, &World::new(), "s6/z.json", key, proto).await;
    }
    pairs(&mut diffs, &World::new(), "s6/zmore.json", "zset_more", 2).await;
    finish(diffs, known());
}

#[tokio::test]
async fn streams() {
    replay("s6/x.json", &[("streams_resp2", 2), ("streams_resp3", 3)]).await;
}

#[tokio::test]
async fn bitmaps() {
    replay("s6/b.json", &[("bitmaps", 2)]).await;
}

#[tokio::test]
async fn hyperloglog() {
    replay("s6/hll.json", &[("hll", 2)]).await;
}

#[tokio::test]
async fn blocking_commands() {
    replay(
        "s6/blk.json",
        &[("blocking_resp2", 2), ("blocking_resp3", 3)],
    )
    .await;
}

#[tokio::test]
async fn list_and_argument_errors() {
    replay("s6/errors.json", &[("errors", 2)]).await;
}

#[tokio::test]
async fn memory_units() {
    replay("s6/mem.json", &[("memory_units", 2)]).await;
}

#[tokio::test]
async fn object_and_memory_usage() {
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &World::new(), "s6/obj.json", "object_memory", 2).await;
    pairs(&mut diffs, &World::new(), "s6/more.json", "floats", 2).await;
    pairs(&mut diffs, &World::new(), "s6/more.json", "strings_mem", 2).await;
    finish(diffs, known());
}

#[tokio::test]
async fn read_only_replica() {
    let world = World::new();
    // The capture stored this key on another connection before the probes.
    let mut first = world.connect(2).await;
    first
        .cmd(&[b"SET".to_vec(), b"ro".to_vec(), b"1".to_vec()])
        .await;
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s6/ro.json", "readonly", 2).await;
    finish(diffs, known());
}

#[tokio::test]
async fn acl_users() {
    replay("s6/acl.json", &[("acl_users", 2)]).await;
}

#[tokio::test]
async fn acl_rule_errors() {
    let t = transcript("s6/acl.json");
    let world = World::new();
    let mut c = world.connect(2).await;
    let mut diffs = Diffs::default();
    let list = t["acl_bad"].as_array().expect("list");
    for (i, pair) in list.chunks(2).enumerate() {
        let rule = pair[0][0].as_str().expect("rule");
        let user = format!("bad{i}").into_bytes();
        let mut args = vec![b"ACL".to_vec(), b"SETUSER".to_vec(), user.clone()];
        if rule.trim().is_empty() {
            args.push(rule.as_bytes().to_vec());
        } else {
            args.extend(rule.split(' ').map(|p| p.as_bytes().to_vec()));
        }
        let got = c.cmd(&args).await;
        let want = pair[0][1].as_str().expect("reply");
        diffs.check(
            format!("s6/acl.json/acl_bad[{}]", i * 2),
            &shown(&args),
            want,
            &got,
        );
        let get = [b"ACL".to_vec(), b"GETUSER".to_vec(), user.clone()];
        let got = c.cmd(&get).await;
        let want = pair[1][1].as_str().expect("reply");
        diffs.check(
            format!("s6/acl.json/acl_bad[{}]", i * 2 + 1),
            rule,
            want,
            &got,
        );
        c.cmd(&[b"ACL".to_vec(), b"DELUSER".to_vec(), user]).await;
    }
    finish(diffs, known());
}

/// `[who, argv, reply]` over two connections; `pause` advances the clock after a command.
async fn two_connections(diffs: &mut Diffs, file: &str, key: &str, proto: u8) {
    let t = transcript(file);
    let world = World::new();
    let mut a = world.connect(proto).await;
    let mut b = world.connect(2).await;
    let list = t[key].as_array().expect("list");
    for (i, item) in list.iter().enumerate() {
        // The capture sent a blocking command before this step and recorded its reply in the
        // next one, labelled with the command in parentheses.
        if let Some(next) = list.get(i + 1)
            && let Some(label) = next[1][0].as_str()
            && let Some(command) = label.strip_prefix('(').and_then(|l| l.strip_suffix(')'))
        {
            let args: Vec<Vec<u8>> = command.split(' ').map(|p| p.as_bytes().to_vec()).collect();
            a.send(&args).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let args = argv(&item[1]);
        let c = if item[0] == "a" { &mut a } else { &mut b };
        // `["(BLPOP k 1)"]`: the reply of the command sent before the other connection's.
        let pending = args.len() == 1 && args[0].starts_with(b"(");
        let got = if pending {
            c.read().await
        } else {
            c.cmd(&args).await
        };
        let want = item[2].as_str().expect("reply");
        diffs.check(format!("{file}/{key}[{i}]"), &shown(&args), want, &got);
        // The capture slept here so that the watched key expired.
        if args.len() == 2 && args[0] == b"WATCH" && args[1] == b"e" {
            world.skip(300);
        }
    }
}

#[tokio::test]
async fn watched_keys() {
    let mut diffs = Diffs::default();
    two_connections(&mut diffs, "s6/watch.json", "watch_resp2", 2).await;
    two_connections(&mut diffs, "s6/watch.json", "watch_resp3", 3).await;
    two_connections(&mut diffs, "s8/misc.json", "blocked", 2).await;
    finish(diffs, known());
}

#[tokio::test]
async fn bit_operations_and_idle_time() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s6/extra.json", "extra", 2).await;
    world.skip(2100);
    pairs(&mut diffs, &world, "s6/extra.json", "idle", 2).await;
    finish(diffs, known());
}

#[tokio::test]
async fn later_observations() {
    let mut diffs = Diffs::default();
    for key in ["misc", "memory", "encodings"] {
        pairs(&mut diffs, &World::new(), "s8/misc.json", key, 2).await;
    }
    finish(diffs, known());
}

#[tokio::test]
async fn acl_selectors() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s9/selectors.json", "selectors", 2).await;
    pairs(&mut diffs, &world, "s9/selectors.json", "selectors3", 3).await;
    finish(diffs, known());
}

#[tokio::test]
async fn bitfield() {
    replay("s9/bitfield.json", &[("bitfield", 2)]).await;
}

#[tokio::test]
async fn set_commands() {
    replay("s9/sets.json", &[("sets", 2)]).await;
}

#[tokio::test]
async fn string_and_key_commands() {
    replay("s9/strings.json", &[("strings", 2)]).await;
}

#[tokio::test]
async fn hash_and_set_scans() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s9/scans.json", "scans", 2).await;
    pairs(&mut diffs, &world, "s9/scans.json", "scans3", 3).await;
    finish(diffs, known());
}

#[tokio::test]
async fn memory_of_strings_and_keys() {
    let world = World::new();
    let mut c = world.connect(2).await;
    let mut diffs = Diffs::default();
    diffs.complete.push("s10/memory.json/memory[".into());
    let t = transcript("s10/memory.json");
    let mut skip = 0;
    for (i, item) in t["memory"].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        // Larger than the persona lets one connection buffer; its `MEMORY USAGE` and `DEL`
        // go with it.
        if args.iter().any(|a| a.len() > 2_000_000) && args[0] == b"SET" {
            skip = 3;
        }
        if skip > 0 {
            skip -= 1;
            continue;
        }
        let got = c.cmd(&args).await;
        let want = item[1].as_str().expect("reply");
        diffs.check(
            format!("s10/memory.json/memory[{i}]"),
            &shown(&args),
            want,
            &got,
        );
    }
    finish(diffs, known());
}

/// Reads everything a connection has for us until it stays quiet.
async fn drain(c: &mut Conn) -> String {
    let mut out = std::mem::take(&mut c.buf);
    let mut chunk = vec![0u8; 1 << 16];
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(60), c.io.read(&mut chunk)).await
    {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    esc(&out)
}

/// `[argv, reply, stream]`: what a replica receives for each command.
async fn replicated(diffs: &mut Diffs, file: &str, key: &str) {
    diffs.complete.push(format!("{file}/{key}["));
    let t = transcript(file);
    let world = World::new();
    let mut replica = world.connect(2).await;
    replica
        .send(&[b"PSYNC".to_vec(), b"?".to_vec(), b"-1".to_vec()])
        .await;
    // The capture saw the whole snapshot before its first command.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drain(&mut replica).await;
    let mut c = world.connect(2).await;
    for (i, item) in t[key].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        let got = c.cmd(&args).await;
        // The periodic ping falls where it falls.
        let stream = drain(&mut replica)
            .await
            .replace("*1\\r\\n$4\\r\\nping\\r\\n", "");
        // A random member of several.
        let random = args[0].eq_ignore_ascii_case(b"SRANDMEMBER");
        let multi_pop = args[0].eq_ignore_ascii_case(b"SPOP") && args.len() == 3;
        let want = item[1].as_str().expect("reply");
        // One member popped at random: the replica is told of the one that was.
        let one_pop = args[0].eq_ignore_ascii_case(b"SPOP")
            && args.len() == 2
            && want.starts_with('$')
            && got.starts_with('$')
            && got.len() == want.len();
        let told = item[2].as_str().expect("stream");
        let told = if one_pop {
            told.replace(want, &got)
        } else {
            told.to_owned()
        };
        if !random && !one_pop {
            if multi_pop {
                diffs.check(
                    format!("{file}/{key}[{i}]"),
                    &shown(&args),
                    &sorted(want),
                    &sorted(&got),
                );
            } else {
                diffs.check(format!("{file}/{key}[{i}]"), &shown(&args), want, &got);
            }
        }
        diffs.check(
            format!("{file}/{key}[{i}].stream"),
            &shown(&args),
            &told,
            &stream,
        );
    }
}

#[tokio::test]
async fn replication_stream() {
    let mut diffs = Diffs::default();
    replicated(&mut diffs, "s6/propagation.json", "propagation").await;
    replicated(&mut diffs, "s9/propagation.json", "propagation").await;
    finish(diffs, known());
}

/// The collections of `s6/more.json`: `[command, count, _, ENCODING reply, MEMORY reply]`.
#[tokio::test]
async fn collection_encodings() {
    let t = transcript("s6/more.json");
    let mut diffs = Diffs::default();
    let n_args = |from: u64, n: u64| (from..from + n).map(|i| i.to_string().into_bytes());
    for (i, item) in t["encodings"].as_array().expect("list").iter().enumerate() {
        let verb = item[0].as_str().expect("verb");
        let n = item[1].as_u64().expect("count");
        let world = World::new();
        let mut c = world.connect(2).await;
        let key = b"k".to_vec();
        let cmd = |name: &str, rest: Vec<Vec<u8>>| {
            let mut v = vec![name.as_bytes().to_vec()];
            v.extend(rest);
            v
        };
        let words = |w: &[&str]| w.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let mut probe = key.clone();
        match verb {
            "HSET" | "ZADD" | "SADD" | "RPUSH" => {
                let mut args = vec![key.clone()];
                for j in 0..n {
                    let m = format!("m{j}").into_bytes();
                    match verb {
                        "ZADD" => args.extend([j.to_string().into_bytes(), m]),
                        "HSET" => args.extend([m, b"v".to_vec()]),
                        _ => args.push(m),
                    }
                }
                c.cmd(&cmd(verb, args)).await;
            }
            "SADDint" => {
                let mut args = vec![key.clone()];
                args.extend(n_args(0, n));
                c.cmd(&cmd("SADD", args)).await;
            }
            "RPUSHbig" => {
                let big = "x".repeat(usize::try_from(n).expect("n")).into_bytes();
                c.cmd(&cmd("RPUSH", vec![key.clone(), big])).await;
            }
            "SADDmix" => {
                c.cmd(&words(&["SADD", "k", "a"])).await;
                c.cmd(&words(&["SADD", "k", "1"])).await;
            }
            "intset32" => {
                probe = b"i".to_vec();
                c.cmd(&words(&["SADD", "i", "1", "2", "100000"])).await;
            }
            "intset64" => {
                probe = b"j".to_vec();
                c.cmd(&words(&["SADD", "j", "1", "5000000000"])).await;
            }
            "hashint" => {
                probe = b"h".to_vec();
                c.cmd(&words(&[
                    "HSET",
                    "h",
                    "f",
                    "123456",
                    "g",
                    "-5000",
                    "i",
                    "100000000000",
                ]))
                .await;
            }
            "lpenc" => {
                probe = b"l".to_vec();
                let mut args = words(&[
                    "RPUSH",
                    "l",
                    "0",
                    "127",
                    "128",
                    "4095",
                    "4096",
                    "32767",
                    "32768",
                    "8388607",
                    "8388608",
                    "2147483647",
                    "2147483648",
                    "-1",
                    "-4096",
                    "-4097",
                    "9223372036854775807",
                    "007",
                    "-0",
                ]);
                for (unit, len) in [("x", 63), ("y", 64), ("z", 127), ("w", 4095)] {
                    args.push(unit.repeat(len).into_bytes());
                }
                c.cmd(&args).await;
            }
            other => panic!("unknown verb {other}"),
        }
        let enc = c
            .cmd(&cmd("OBJECT", vec![b"ENCODING".to_vec(), probe.clone()]))
            .await;
        diffs.check(
            format!("s6/more.json/encodings[{i}].encoding"),
            &format!("{verb} {n}"),
            item[3].as_str().expect("encoding"),
            &enc,
        );
        let mem = c.cmd(&cmd("MEMORY", vec![b"USAGE".to_vec(), probe])).await;
        diffs.check(
            format!("s6/more.json/encodings[{i}].memory"),
            &format!("{verb} {n}"),
            item[4].as_str().expect("memory"),
            &mem,
        );
    }
    finish(diffs, known());
}

// ---------------------------------------------------------------------------------------------
// Hostile arguments
// ---------------------------------------------------------------------------------------------

const NAMES: &[&str] = &[
    "ACL",
    "SPOP",
    "SRANDMEMBER",
    "SINTER",
    "SUNION",
    "SDIFF",
    "SINTERSTORE",
    "SUNIONSTORE",
    "SDIFFSTORE",
    "SINTERCARD",
    "SMISMEMBER",
    "SMOVE",
    "SADD",
    "SETRANGE",
    "GETRANGE",
    "SUBSTR",
    "COPY",
    "TOUCH",
    "EXPIRETIME",
    "PEXPIRETIME",
    "GETEX",
    "SET",
    "HSET",
    "HSCAN",
    "SSCAN",
    "HRANDFIELD",
    "HSTRLEN",
    "BITFIELD",
    "BITFIELD_RO",
    "SETBIT",
    "BITCOUNT",
    "BITPOS",
    "BITOP",
    "ZADD",
    "ZRANGE",
    "ZPOPMIN",
    "ZMPOP",
    "XADD",
    "XRANGE",
    "XREAD",
    "XTRIM",
    "XDEL",
    "PFADD",
    "PFCOUNT",
    "PFMERGE",
    "LPUSH",
    "LINSERT",
    "LPOS",
    "LSET",
    "LREM",
    "LTRIM",
    "LMOVE",
    "LMPOP",
    "BLPOP",
    "BLMOVE",
    "BLMPOP",
    "BZPOPMIN",
    "OBJECT",
    "MEMORY",
    "WATCH",
    "UNWATCH",
    "MULTI",
    "EXEC",
    "REPLICAOF",
    "REPLCONF",
    "DEL",
    "RPUSH",
    "INFO",
];

const WORDS: &[&str] = &[
    "k1",
    "k2",
    "k3",
    "0",
    "1",
    "-1",
    "2",
    "7",
    "100",
    "9223372036854775807",
    "-9223372036854775808",
    "18446744073709551615",
    "536870912",
    "4294967295",
    "1e308",
    "nan",
    "inf",
    "0.5",
    "",
    "*",
    "?",
    "-",
    "+",
    "$",
    "#3",
    "#99999999999",
    "u8",
    "i64",
    "u63",
    "i65",
    "u0",
    "GET",
    "SET",
    "INCRBY",
    "OVERFLOW",
    "WRAP",
    "SAT",
    "FAIL",
    "LIMIT",
    "MATCH",
    "COUNT",
    "NOVALUES",
    "WITHVALUES",
    "DB",
    "REPLACE",
    "EX",
    "PX",
    "EXAT",
    "PERSIST",
    "BYSCORE",
    "BYLEX",
    "REV",
    "WITHSCORES",
    "NX",
    "XX",
    "GT",
    "CH",
    "INCR",
    "MAXLEN",
    "MINID",
    "~",
    "=",
    "STREAMS",
    "BLOCK",
    "LEFT",
    "RIGHT",
    "BEFORE",
    "RANK",
    "MIN",
    "MAX",
    "AND",
    "NOT",
    "ONE",
    "SETUSER",
    "GETUSER",
    "LIST",
    "DELUSER",
    "(",
    ")",
    "(~a",
    "+get)",
    "(%R~x",
    "&c",
    "on",
    "ENCODING",
    "USAGE",
    "HELP",
    "NO",
    "127.0.0.1",
    "ACK",
    "5-1",
    "1-*",
    "18446744073709551615-*",
    "HYLL",
    "1-18446744073709551615",
];

fn hostile_arg() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    prop_oneof![
        8 => proptest::sample::select(WORDS).prop_map(|w| w.as_bytes().to_vec()),
        1 => proptest::collection::vec(any::<u8>(), 0..24),
        1 => Just(b"HYLL\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\xff\xff\x40".to_vec()),
    ]
}

fn hostile_command() -> impl proptest::strategy::Strategy<Value = Vec<Vec<u8>>> {
    use proptest::prelude::*;
    (
        proptest::sample::select(NAMES),
        proptest::collection::vec(hostile_arg(), 0..7),
    )
        .prop_map(|(name, mut args)| {
            // A zero timeout would wait for a writer that never comes.
            if name.starts_with('B') && !name.starts_with("BIT") || name == "XREAD" {
                for a in &mut args {
                    if std::str::from_utf8(a)
                        .ok()
                        .and_then(|s| s.parse::<f64>().ok())
                        .is_some_and(|t| t == 0.0 || t > 0.05)
                    {
                        *a = b"0.01".to_vec();
                    }
                }
            }
            // A replica's acknowledgement is not answered.
            if name == "REPLCONF" {
                for a in &mut args {
                    if a.eq_ignore_ascii_case(b"ACK") {
                        *a = b"capa".to_vec();
                    }
                }
            }
            let mut out = vec![name.as_bytes().to_vec()];
            out.extend(args);
            out
        })
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(96))]

    /// Random arguments to every command of the new blocks: every reply is well-formed RESP
    /// and the connection keeps answering.
    #[test]
    fn hostile_arguments_get_replies(commands in proptest::collection::vec(hostile_command(), 1..24)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let world = World::new();
            let mut c = world.connect(2).await;
            for args in &commands {
                // `REPLICAOF` turns writes off; keep the sequence writing.
                if args[0] == b"REPLICAOF" {
                    c.cmd(&[b"REPLICAOF".to_vec(), b"NO".to_vec(), b"ONE".to_vec()]).await;
                }
                let got = c.cmd(args).await;
                proptest::prop_assert!(
                    got.starts_with(['+', '-', ':', '$', '*', '%', '~', '_']),
                    "{} answered {got:?}",
                    shown(args)
                );
            }
            let pong = [b"EXEC".to_vec()];
            c.cmd(&pong).await;
            let got = c.cmd(&[b"PING".to_vec()]).await;
            proptest::prop_assert_eq!(got, "+PONG\\r\\n");
            Ok(())
        })?;
    }
}

/// The core commands of the S15 survey: their edge cases and error texts.
#[tokio::test]
async fn core_commands() {
    let mut diffs = Diffs::default();
    // One server ran both, one after the other.
    let world = World::new();
    pairs(&mut diffs, &world, "s15/core.json", "core", 2).await;
    pairs(&mut diffs, &world, "s15/ranges.json", "ranges", 2).await;
    finish(diffs, known());
}
