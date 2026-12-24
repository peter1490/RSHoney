//! The cost of hostile input, counted in bytes allocated: numbers that do not depend on the
//! load of the machine. One test only, so that nothing else is counted with it.

// The counting allocator needs `unsafe`; it is test code.
#![allow(unsafe_code)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo};
use rsh_proto_telnet::{NullObserver, TelnetServices, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Counting;

static ALLOCATED: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call is handed to the system allocator with the arguments it came with.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(size as u64, Ordering::Relaxed);
        LIVE.fetch_add(size as u64, Ordering::Relaxed);
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A megabyte in reads of 64 KiB, the most a persona may ask for.
const INPUT: usize = 1 << 20;
const READ: usize = 1 << 16;

/// What a client floods the server with.
struct Flood {
    what: &'static str,
    persona: &'static str,
    logged_in: bool,
    /// Repeated to fill each read, which `end` closes.
    unit: &'static [u8],
    end: &'static [u8],
}

/// Serves a flood and returns what that allocated.
async fn allocated(flood: &Flood) -> u64 {
    let Flood {
        persona,
        logged_in,
        unit,
        end,
        ..
    } = *flood;
    let mut p = captured(persona);
    p.limits.read_buffer = READ;
    p.limits.max_input_bytes = 2 * INPUT as u64;
    let mut chunk: Vec<u8> = unit
        .iter()
        .copied()
        .cycle()
        .take((READ - end.len()) / unit.len() * unit.len())
        .collect();
    chunk.extend_from_slice(end);
    let mut h = start(p);
    refuse_until(&mut h.client, b"login: ").await;
    if logged_in {
        h.client.send(b"admin\r").await;
        h.client.read_until(b"Password: ").await;
        h.client.send(b"hunter2\r").await;
        h.client.read_until(b"$ ").await;
    }
    let before = ALLOCATED.load(Ordering::Relaxed);
    let (mut rd, mut wr) = tokio::io::split(h.client.io);
    let reader = tokio::spawn(async move {
        let mut sink = [0u8; 4096];
        while rd.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    });
    for _ in 0..INPUT / READ {
        if wr.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
    drop(wr);
    let summary = h.task.await.expect("joins").expect("ok");
    let _ = reader.await;
    let used = ALLOCATED.load(Ordering::Relaxed) - before;
    assert!(
        summary.bytes_in >= (INPUT - READ) as u64,
        "only {} bytes were taken ({:?})",
        summary.bytes_in,
        summary.end_reason
    );
    used
}

/// Notes what is allocated when it is asked about a password.
#[derive(Default)]
struct Measure(AtomicU64);

impl AuthPolicy for Measure {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        self.0
            .store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
        Box::pin(async { AuthDecision::Reject })
    }

    fn known_password(&self, _s: &str, _u: &str, _d: Option<&str>) -> Option<String> {
        None
    }
}

/// A read full of line ends behind a password: all are counted, and what is kept of them
/// while the password is judged is bounded by what can be reported, not by their number.
async fn lines_behind_a_password() {
    let mut p = captured("captured-inetutils-telnetd-2.6");
    p.limits.read_buffer = READ;
    let policy = Arc::new(Measure::default());
    let services = TelnetServices::new()
        .with_observer(Arc::new(NullObserver))
        .with_auth_policy(policy.clone());
    let (client, server) = tokio::io::duplex(READ);
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(p),
        Arc::new(services),
        Arc::new(TokioEnv::new()),
    ));
    let mut client = Client {
        io: client,
        buf: Vec::new(),
    };
    refuse_until(&mut client, b"login: ").await;
    client.send(b"admin\r").await;
    client.read_until(b"Password: ").await;
    let mut flood = b"x\r".to_vec();
    flood.resize(READ, b'\r');
    let before = LIVE.load(Ordering::Relaxed);
    client.send(&flood).await;
    client.read_until(b"login: ").await;
    drop(client);
    let summary = task.await.expect("joins").expect("ok");
    let held = policy.0.load(Ordering::Relaxed).saturating_sub(before);
    println!("lines behind a password: {} KiB held", held >> 10);
    assert!(held < 2 << 20, "{} KiB held", held >> 10);
    assert!(
        summary.lines as usize >= READ - 2,
        "{} lines",
        summary.lines
    );
}

/// A read can hold as many stops of the terminal as bytes: what is left behind one is not
/// copied for it, and a signal key behind thousands of lines is looked for once.
#[tokio::test(start_paused = true)]
async fn a_read_full_of_stops_is_taken_in_linear_work() {
    let inetutils = "captured-inetutils-telnetd-2.6";
    let busybox = "captured-busybox-telnetd-1.37.0";
    let flood = |what, persona, logged_in, unit, end| Flood {
        what,
        persona,
        logged_in,
        unit,
        end,
    };
    for f in [
        flood("signal keys at login", inetutils, false, b"\x1a", b""),
        flood("held end-of-files", busybox, false, b"a\x04", b""),
        flood(
            "lines ahead of a signal key",
            inetutils,
            false,
            b"a\r",
            b"\x1a",
        ),
        flood("signal keys in the session", inetutils, true, b"\x1a", b""),
    ] {
        let used = allocated(&f).await;
        println!("{}: {} KiB allocated", f.what, used >> 10);
        assert!(used < 512 << 20, "{}: {} MiB allocated", f.what, used >> 20);
    }
    lines_behind_a_password().await;
}
