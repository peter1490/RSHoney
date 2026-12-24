//! The timing measurement of `rsh-lab measure` against servers on the loopback: what it does
//! with requests that get no answer, where it times the two sides, and what it makes of the
//! decoy's own path. The servers are stand-ins (UNVERIFIED — not captured from a reference
//! system), and one test times the real replica.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rsh_base::{Env, SystemEnv};
use rsh_lab::corpus::{Probe, RecvSpec, Step, TransportKind, Until};
use rsh_lab::replica::{self, CALIBRATION_DELAY, FirstAnswer, pad};
use rsh_lab::runner::gate::timed_sides;
use rsh_lab::runner::gate::timing::{
    self, Paced, Rounds, TimingOptions, TimingReport, TimingVerdict, classes_of,
};
use rsh_lab::target::TargetDef;
use rsh_profile::{
    Bundle, CheckState, DecoyConfig, LoadOptions, MemoryStateStore, Runtime, RuntimeDeps,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn target(addr: SocketAddr) -> TargetDef {
    serde_yaml_ng::from_str(&format!(
        "ref: illustrative\nvariant: a\nhost: www.illustrative.test\n\
         services:\n  http: {{ host: \"127.0.0.1\", port: {} }}\n",
        addr.port()
    ))
    .expect("target")
}

/// A probe of one class: one request, one answer, `wait_ms` at most.
fn probe(class: &str, wait_ms: u64) -> Probe {
    Probe {
        id: format!("illustrative.{class}"),
        description: None,
        tags: vec![format!("class:{class}")],
        transport: TransportKind::Tcp,
        service: "http".into(),
        steps: vec![
            Step::SendBytes(b"GET / HTTP/1.1\r\nHost: www.illustrative.test\r\n\r\n".to_vec()),
            Step::Recv(RecvSpec {
                until: Until::Idle,
                idle_ms: 20,
                timeout_ms: wait_ms,
                ..RecvSpec::default()
            }),
        ],
        file: PathBuf::new(),
        fresh_server: false,
    }
}

fn classes(names: &[&str], wait_ms: u64) -> Vec<(String, Vec<Probe>)> {
    names
        .iter()
        .map(|n| ((*n).to_owned(), vec![probe(n, wait_ms)]))
        .collect()
}

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

/// What a stand-in does with its `i`-th connection.
#[derive(Clone, Copy)]
enum Act {
    Answer,
    /// Never a byte, and the connection stays.
    Stall,
    /// The connection ends without a byte.
    Close,
}

async fn server(act: fn(u64) -> Act) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let count = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let i = count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = conn.read(&mut request).await;
                match act(i) {
                    Act::Answer => {
                        let _ = conn.write_all(ANSWER).await;
                    }
                    Act::Stall => tokio::time::sleep(Duration::from_secs(60)).await,
                    Act::Close => {}
                }
            });
        }
    });
    addr
}

fn options(samples: usize) -> TimingOptions {
    TimingOptions {
        samples,
        warmup: 0,
        ..TimingOptions::default()
    }
}

async fn rounds_between(
    classes: &[(String, Vec<Probe>)],
    reference: SocketAddr,
    decoy: SocketAddr,
    opts: &TimingOptions,
) -> Rounds {
    let (reference, decoy) = (target(reference), target(decoy));
    let (rounds, _) = timing::measure(classes, &reference, &decoy, None, opts, env()).await;
    rounds
}

/// The verdict of a decoy that leaves one request in five unanswered, against a reference that
/// answers every one.
async fn lossy(act: fn(u64) -> Act) -> TimingReport {
    let classes = classes(&["root", "static"], 300);
    let opts = options(40);
    let reference = server(|_| Act::Answer).await;
    let decoy = server(act).await;
    let rounds = rounds_between(&classes, reference, decoy, &opts).await;
    timing::judge(&rounds, None, &opts)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decoy_that_leaves_requests_unanswered_is_never_a_pass() {
    fn stalls(i: u64) -> Act {
        if i.is_multiple_of(5) {
            Act::Stall
        } else {
            Act::Answer
        }
    }
    fn closes(i: u64) -> Act {
        if i.is_multiple_of(5) {
            Act::Close
        } else {
            Act::Answer
        }
    }
    for (what, did, act) in [
        ("stall", "the decoy sent nothing", stalls as fn(u64) -> Act),
        (
            "close",
            "the decoy ended the connection without an answer",
            closes,
        ),
    ] {
        // 40 rounds of each class leave about 32 answered samples: more than the 20 a
        // verdict needs, so that dropping the unanswered ones would pass.
        let t = lossy(act).await;
        assert_eq!(t.verdict, TimingVerdict::Failed, "{what}: {}", t.reason);
        assert!(t.reason.contains(did), "{what}: {}", t.reason);
        assert_eq!(t.record().state, CheckState::Failed, "{what}");
        let lost: u32 = t.classes.iter().map(|c| c.unanswered.decoy).sum();
        assert_eq!(lost, 16, "{what}: every fifth of 80: {t:#?}");
        assert!(
            t.classes
                .iter()
                .all(|c| c.unanswered.reference == 0 && c.unanswered.control == 0),
            "{what}"
        );
        assert!(t.classes.iter().all(|c| c.samples >= 20), "{what}: {t:#?}");
    }
}

/// A delaying hop: what is sent through it arrives `by()` later.
async fn delayed(to: SocketAddr, by: impl Fn() -> Duration + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let by = by();
            tokio::spawn(async move {
                let Ok(mut server) = TcpStream::connect(to).await else {
                    return;
                };
                let mut request = [0u8; 2048];
                let Ok(n) = client.read(&mut request).await else {
                    return;
                };
                pad(Instant::now(), by).await;
                let sent = request.get(..n).unwrap_or_default();
                if server.write_all(sent).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    addr
}

/// The product's time for its `i`-th answer: `base_ms` and up to `spread_ms` more.
fn product(i: u64, base_ms: u64, spread_ms: u64) -> Duration {
    Duration::from_micros(base_ms * 1000 + (i.wrapping_mul(7919) % (spread_ms * 1000)))
}

/// A server that answers its `i`-th request after `after(i)`.
async fn paced(after: impl Fn(u64) -> Duration + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut count = 0u64;
        while let Ok((mut conn, _)) = listener.accept().await {
            count += 1;
            let target = after(count);
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = conn.read(&mut request).await;
                pad(Instant::now(), target).await;
                let _ = conn.write_all(ANSWER).await;
            });
        }
    });
    addr
}

/// A decoy that behaves as the replica does: it asks a latency of its own for every answer and
/// takes the floor it is given off it, and in calibration mode it answers after
/// [`CALIBRATION_DELAY`].
#[derive(Default)]
struct StandIn {
    calibrating: AtomicBool,
    floor_us: AtomicU64,
    answered: Mutex<Vec<FirstAnswer>>,
    /// The floor has been given: the warm-up rounds are over.
    floor_given: Arc<AtomicBool>,
}

impl Paced for StandIn {
    fn calibration_mode(&self, on: bool) {
        self.calibrating.store(on, Ordering::SeqCst);
    }

    fn pad_less_by(&self, floor: Duration) {
        let us = u64::try_from(floor.as_micros()).expect("floor");
        self.floor_us.store(us, Ordering::SeqCst);
        self.floor_given.store(true, Ordering::SeqCst);
    }

    fn answered_since(&self) -> Vec<FirstAnswer> {
        std::mem::take(&mut self.answered.lock().expect("lock"))
    }
}

impl StandIn {
    /// Serves: the `i`-th answer that is no calibration answer, to `request`, is due after
    /// `latency(i, request)`.
    async fn serve(
        self: &Arc<Self>,
        latency: impl Fn(u64, &[u8]) -> Duration + Send + Sync + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (decoy, latency) = (self.clone(), Arc::new(latency));
        tokio::spawn(async move {
            let mut count = 0u64;
            while let Ok((mut conn, _)) = listener.accept().await {
                let calibrating = decoy.calibrating.load(Ordering::SeqCst);
                if !calibrating {
                    count += 1;
                }
                let (decoy, latency) = (decoy.clone(), latency.clone());
                tokio::spawn(async move {
                    let mut request = [0u8; 2048];
                    let n = conn.read(&mut request).await.unwrap_or(0);
                    let start = Instant::now();
                    let wait = if calibrating {
                        CALIBRATION_DELAY
                    } else {
                        let due = latency(count, request.get(..n).unwrap_or_default());
                        let floor = decoy.floor_us.load(Ordering::SeqCst);
                        let delay_us = u64::try_from(due.as_micros()).expect("due");
                        decoy.answered.lock().expect("lock").push(FirstAnswer {
                            delay_us,
                            floor_us: floor,
                            route: "stand-in".into(),
                        });
                        due.saturating_sub(Duration::from_micros(floor))
                    };
                    pad(start, wait).await;
                    let _ = conn.write_all(ANSWER).await;
                });
            }
        });
        addr
    }
}

/// Measures and judges a decoy against a reference as the gate does: the decoy at the target
/// `timed_sides` gives for `path` (its way in).
async fn measured(
    classes: &[(String, Vec<Probe>)],
    reference: SocketAddr,
    path: SocketAddr,
    decoy: &StandIn,
    opts: &TimingOptions,
) -> TimingReport {
    let (reference, path) = timed_sides(&target(reference), path, None);
    let (rounds, seen) =
        timing::measure(classes, &reference, &path, Some(decoy), opts, env()).await;
    timing::judge(&rounds, seen.as_ref(), opts)
}

/// An ideal decoy, as fast as the product, behind a path of 4 ms, measured against the
/// reference, or against it behind `hop` more.
async fn measured_ideal(hop: Option<Duration>) -> TimingReport {
    // A round asks the reference twice and the decoy once: both get the delay of the round,
    // so that the three sets of samples differ by what the paths add and by nothing else.
    // The delays spread so wide that some milliseconds of noise from a loaded machine are no
    // difference the test can see.
    let mut reference = paced(|k| product(k.div_ceil(2), 10, 80)).await;
    let decoy = Arc::new(StandIn::default());
    let own = decoy.serve(|i, _| product(i, 10, 80)).await;
    let path = delayed(own, || Duration::from_millis(4)).await;
    if let Some(by) = hop {
        reference = delayed(reference, move || by).await;
    }
    let opts = TimingOptions {
        // What the test can see in delays spread this wide.
        shift_us: 30_000,
        ..options(100)
    };
    let classes = classes(&["root"], 2000);
    measured(&classes, reference, path, &decoy, &opts).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ideal_decoy_passes_and_a_hop_on_the_references_side_counts_against_it() {
    // Never a failure. A loaded machine can make a run too noisy to judge, which is a refusal:
    // one of three runs must pass.
    let mut t = measured_ideal(None).await;
    for _ in 0..2 {
        assert_ne!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        if t.verdict == TimingVerdict::Passed {
            break;
        }
        t = measured_ideal(None).await;
    }
    assert_eq!(t.verdict, TimingVerdict::Passed, "{}", t.reason);
    let c = &t.classes[0];
    assert_eq!((c.samples, c.paced, c.unpadded), (100, 100, 0), "{c:?}");
    assert!(
        c.reference_median_us.abs_diff(c.decoy_median_us) < 15_000,
        "{c:?}"
    );
    let path = t.path.expect("path");
    assert!(path.floor_us >= 3000, "the path costs 4 ms: {path:?}");
    // Why nothing may be added on the reference's side: the floor takes the whole path of the
    // decoy out, so what the reference gains, the decoy is judged to lack.
    let t = measured_ideal(Some(Duration::from_millis(45))).await;
    assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
    let c = &t.classes[0];
    assert!(c.reference_median_us > c.decoy_median_us + 30_000, "{c:?}");
}

/// An ideal decoy behind a path that costs 1 ms, and 20 ms more while `busy` says so, which it
/// does once `busy_after` happens. The product answers in 40 to 60 ms.
async fn measured_behind_a_busy_path(busy_after_warm_up: bool) -> TimingReport {
    let decoy = Arc::new(StandIn::default());
    // Before the warm-up rounds are over, or with the first request the reference serves: what
    // is asked of the decoy's path back to back, with no one else being served, is cheap.
    let asked = Arc::new(AtomicBool::new(false));
    let busy = match busy_after_warm_up {
        true => decoy.floor_given.clone(),
        false => asked.clone(),
    };
    let reference = paced(move |k| {
        asked.store(true, Ordering::SeqCst);
        product(k.div_ceil(2), 40, 20)
    })
    .await;
    let own = decoy.serve(|i, _| product(i, 40, 20)).await;
    let path = delayed(own, move || {
        Duration::from_millis(if busy.load(Ordering::SeqCst) { 21 } else { 1 })
    })
    .await;
    let opts = TimingOptions {
        shift_us: 12_000,
        ..options(60)
    };
    measured(&classes(&["root"], 2000), reference, path, &decoy, &opts).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_floor_is_what_the_path_costs_among_the_samples() {
    // A path that costs more while the reference is being asked than for requests sent back to
    // back before the rounds. A floor taken that way would show the ideal decoy 20 ms slow. On
    // a loaded machine the noise of the two paths can still refuse a verdict.
    let t = measured_behind_a_busy_path(false).await;
    assert_ne!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
    let c = &t.classes[0];
    assert!(
        c.reference_median_us.abs_diff(c.decoy_median_us) < 10_000,
        "{c:?}"
    );
    let path = t.path.expect("path");
    assert!(path.floor_us >= 19_000, "{path:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_that_changes_after_the_warm_up_rounds_refuses() {
    let t = measured_behind_a_busy_path(true).await;
    assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
    assert!(
        t.reason.contains("floor of the decoy's path was"),
        "{}",
        t.reason
    );
    let path = t.path.expect("path");
    assert!(
        path.floor_us < 15_000 && path.rounds_us >= 19_000,
        "{path:?}"
    );
    assert_eq!(t.record().state, CheckState::NotMeasured);
}

/// The product answered in 2 ms when the bundle was made and answers in 22 ms now, on a slow
/// machine; the decoy's `root` is compiled 15 ms too slow, and its path costs 21 ms, more than
/// anything the bundle asks. What it does then is the path's, whatever the bundle says.
#[tokio::test(flavor = "multi_thread")]
async fn a_floor_above_the_latency_asked_for_is_never_a_pass() {
    let reference = paced(|_| Duration::from_millis(2)).await;
    let reference = delayed(reference, || Duration::from_millis(20)).await;
    let decoy = Arc::new(StandIn::default());
    let own = decoy
        .serve(|_, request| {
            let slower = request.starts_with(b"GET / ");
            Duration::from_millis(if slower { 17 } else { 2 })
        })
        .await;
    let path = delayed(own, || Duration::from_millis(21)).await;
    let mut wanted = classes(&["root", "static"], 2000);
    if let Some(Step::SendBytes(b)) = wanted[1].1[0].steps.first_mut() {
        *b = b"GET /a.css HTTP/1.1\r\nHost: www.illustrative.test\r\n\r\n".to_vec();
    }
    let opts = TimingOptions {
        shift_us: 12_000,
        ..options(40)
    };
    let t = measured(&wanted, reference, path, &decoy, &opts).await;
    assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
    assert!(t.reason.contains("be padded"), "{}", t.reason);
    for c in &t.classes {
        assert_eq!((c.paced, c.unpadded), (40, 40), "{c:?}");
    }
}

/// A bundle with one page that the product answers in 40 ms.
fn replica_runtime() -> Runtime {
    const PROFILE: &str = r#"# UNVERIFIED — not captured from a reference system
format: rsh-profile/1
id: illustrative-timing
product: { vendor: Illustrative, name: Timing, version: "0", build: "0" }
source: { reference: none, captured: "2026-01-01", corpus: [] }
latency: { default: page, classes: { page: { fixed_us: 40000 } } }
fidelity_gate:
  tool_parity: 0
  byte_parity: 0
  detector_hits: 0
  consistency_contradictions: 0
"#;
    const ROUTES: &str = r#"# UNVERIFIED — not captured from a reference system
routes:
  - id: page
    match: { exact: { method: GET, target: / } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "0"]]
      connection: close
"#;
    let files: BTreeMap<String, Bytes> = [("profile.yaml", PROFILE), ("routes/r.yaml", ROUTES)]
        .iter()
        .map(|(p, c)| ((*p).to_string(), Bytes::from_static(c.as_bytes())))
        .collect();
    let options = LoadOptions {
        require_manifest: false,
        ..LoadOptions::default()
    };
    let bundle = Bundle::from_files(files, &options).expect("bundle");
    let env = env();
    let store = Arc::new(MemoryStateStore::new(env.clone(), 100));
    let config = DecoyConfig {
        decoy_id: "illustrative".into(),
        facts: Default::default(),
        enabled_packs: Vec::new(),
        state_ttls: Default::default(),
    };
    Runtime::new(Arc::new(bundle), config, RuntimeDeps::new(env, store)).expect("runtime")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_replica_is_given_the_floor_of_its_path_and_says_what_it_padded() {
    let env = env();
    let replica = replica::start(
        Arc::new(replica_runtime()),
        rsh_http::ConnPolicy::default(),
        "illustrative",
        env.clone(),
        None,
    )
    .await
    .expect("replica");
    let reference = server(|_| Act::Answer).await;
    let (reference, decoy) = timed_sides(&target(reference), replica.addr(), None);
    assert_eq!(decoy.services["http"].port, replica.addr().port());
    let classes = classes(&["root"], 2000);
    let opts = options(20);
    let (rounds, seen) =
        timing::measure(&classes, &reference, &decoy, Some(&replica), &opts, env).await;
    let seen = seen.expect("path");
    let floor = seen.floor_us.expect("floor");
    // Every calibration request of the warm-up and of the rounds was answered by the replica.
    assert_eq!((seen.rounds_us.len(), seen.lost), (20, 0), "{seen:?}");
    assert_eq!(replica.floor(), Duration::from_micros(floor));
    // Calibration answers ask no latency; every answer of the route does, 40 ms of it.
    assert_eq!(seen.padding["root"].answers, 20, "{seen:?}");
    assert_eq!(seen.padding["root"].unpadded, 0, "{seen:?}");
    let t = timing::judge(&rounds, Some(&seen), &opts);
    // The stand-in reference answers at once, so the decoy is some 40 ms slower.
    assert!(t.classes[0].decoy_median_us >= 20_000, "{:?}", t.classes[0]);
    assert_ne!(t.verdict, TimingVerdict::Passed, "{}", t.reason);
}

/// The gate times the reference where its captures were taken and the decoy at its own ports:
/// a connection to either target is the measurer's own, with no relay of this process between.
#[tokio::test]
async fn both_sides_are_timed_with_no_hop_of_their_own() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let own = server(|_| Act::Answer).await;
    let mut named = target(addr);
    named.host = Some("www.illustrative.test".into());
    let (reference, decoy) = timed_sides(&named, own, None);
    assert_eq!(reference, named);
    assert_eq!(decoy.services["http"].port, own.port());
    assert_eq!(decoy.host, named.host);
    assert!(!decoy.services.contains_key("https"));
    let service = &reference.services["http"];
    let conn = TcpStream::connect((service.host.as_str(), service.port))
        .await
        .expect("connect");
    let (_, from) = listener.accept().await.expect("accept");
    assert_eq!(from, conn.local_addr().expect("local"));
}

#[test]
fn a_probe_waits_five_seconds_for_its_first_byte() {
    // Whatever a probe of the sets says, timing waits as long for every arm.
    let found = classes_of(&[probe("root", 100)], &TimingOptions::default());
    let wait = found[0].1[0].steps.iter().find_map(|s| match s {
        Step::Recv(r) => Some(r.timeout_ms),
        _ => None,
    });
    assert_eq!(wait, Some(5000));
}

#[test]
fn a_pass_for_a_coarser_shift_is_incomplete() {
    let answered = |us| timing::Exchange::Answered(us);
    let rounds: Rounds = [(
        "root".to_owned(),
        (0..40)
            .map(|i| {
                let us = 900 + (i * 37) % 200;
                timing::Round {
                    reference: answered(us),
                    control: answered(us + 3),
                    decoy: answered(us + 1),
                }
            })
            .collect(),
    )]
    .into();
    let judged = |shift_us| {
        timing::judge(
            &rounds,
            None,
            &TimingOptions {
                shift_us,
                ..TimingOptions::default()
            },
        )
    };
    for (shift, state) in [
        (500, CheckState::Passed),
        (1000, CheckState::Passed),
        (1001, CheckState::Incomplete),
        (1_000_000, CheckState::Incomplete),
    ] {
        let t = judged(shift);
        assert_eq!(t.verdict, TimingVerdict::Passed, "{shift}: {}", t.reason);
        let r = t.record();
        assert_eq!(r.state, state, "{shift}: {}", r.detail);
        if state == CheckState::Incomplete {
            assert!(r.detail.contains("asks for 1000"), "{}", r.detail);
        }
    }
}
