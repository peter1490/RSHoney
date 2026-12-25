//! A script that would run for ever does not take the decoy with it: the worker of the runtime
//! stays free for the other connections, and the deadline on the clock of the environment ends
//! the script when the budget does not.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_proto_redis::{RedisHandler, RedisPersona, serve_connection};

/// The captured persona with a budget no script exhausts, so the clock alone ends one.
fn persona(max_script_ms: u64) -> Arc<RedisPersona> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
    );
    let text = std::fs::read_to_string(path).expect("persona");
    let mut persona = RedisPersona::from_yaml(&text).expect("persona");
    persona.limits.max_script_steps = u64::MAX;
    persona.limits.max_script_ms = max_script_ms;
    Arc::new(persona)
}

/// A connection served with the clock of the machine.
fn join(h: &Harness, persona: &Arc<RedisPersona>) -> (Client, Server) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let services: Arc<dyn RedisHandler> = h.services.clone();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let task = tokio::spawn(serve_connection(
        b,
        peer("192.0.2.1"),
        Arc::clone(persona),
        services,
        env,
    ));
    (Client::new(a), task)
}

const FOR_EVER: [&str; 3] = ["EVAL", "while true do end", "0"];

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_running_script_keeps_no_other_connection_waiting() {
    let h = harness();
    let p = persona(2_000);
    let (mut a, _a) = join(&h, &p);
    let (mut b, _b) = join(&h, &p);
    assert_eq!(s(&b.call(&["PING"]).await), "+PONG\r\n");
    let started = Instant::now();
    a.put(&FOR_EVER).await;
    // The script is running by now: it has two seconds to go.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(s(&b.call(&["PING"]).await), "+PONG\r\n");
    let answered = started.elapsed();
    assert!(answered < Duration::from_millis(1_500), "{answered:?}");
    // The script ends at its deadline, as a miss.
    assert_eq!(s(&a.raw().await), "-ERR syntax error\r\n");
    assert!(started.elapsed() >= Duration::from_millis(1_900));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scripts_of_a_transaction_share_their_time() {
    let h = harness();
    let p = persona(250);
    let (mut a, _a) = join(&h, &p);
    assert_eq!(s(&a.call(&["MULTI"]).await), "+OK\r\n");
    for _ in 0..40 {
        assert_eq!(s(&a.call(&FOR_EVER).await), "+QUEUED\r\n");
    }
    let started = Instant::now();
    let reply = s(&a.call(&["EXEC"]).await);
    // Forty deadlines of their own would take ten seconds; the shared one is one second.
    let took = started.elapsed();
    assert!(took < Duration::from_secs(6), "{took:?}");
    assert_eq!(
        reply,
        format!("*40\r\n{}", "-ERR syntax error\r\n".repeat(40))
    );
    // A script after the transaction has its own time again.
    assert_eq!(
        s(&a.call(&[
            "EVAL",
            "local n = 0 for i = 1, 3000 do n = n + i end return n",
            "0"
        ])
        .await),
        ":4501500\r\n"
    );
}

/// Every way a script can call itself, through the library functions and metamethods too,
/// ends at the bound on nesting: the process stays, and so does the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_that_calls_itself_ends_at_the_nesting_bound() {
    let h = harness();
    let p = persona(10_000);
    let (mut a, _a) = join(&h, &p);
    let parens = format!(
        "local function f() return {}f(){} end return f()",
        "(".repeat(150),
        ")".repeat(150)
    );
    for script in [
        "local t = setmetatable({}, {__tostring = tostring}) return tostring(t)",
        "local t = setmetatable({}, {__call = pcall}) return t()",
        "local t = setmetatable({}, {__call = pcall, __index = pcall}) return t.x",
        "local t = setmetatable({}, {__call = pcall, __newindex = pcall}) t.x = 1",
        "local t = setmetatable({}, {__call = tostring, __tostring = tostring}) return t()",
        "local function f() local t = setmetatable({}, {__tostring = f}) return tostring(t) end return f()",
        "local function c() local t = {2, 1} table.sort(t, c) return true end c()",
        "local function f() return string.gsub('a', 'a', f) end return f()",
        "local function f() table.foreach({1}, f) end f()",
        "local t = setmetatable({}, {__index = function(t, k) return t[k] end}) return t.x",
        "local function f() local ok, v = pcall(f) if not ok then error(v, 0) end return v end return f()",
        "local function f() return 1 + f() end return f()",
        "local function f() return {{{{{{f()}}}}}} end return f()",
        &parens,
    ] {
        let reply = s(&a.call(&["EVAL", script, "0"]).await);
        assert!(reply.starts_with('-'), "{script}: {reply}");
        assert_eq!(s(&a.call(&["PING"]).await), "+PONG\r\n", "{script}");
    }
    // Recursion as deep as scripts write it answers, as the reference does.
    let deep = "local function f(n) if n == 0 then return 0 end return 1 + f(n - 1) end \
                return f(100)";
    assert_eq!(s(&a.call(&["EVAL", deep, "0"]).await), ":100\r\n");
}
