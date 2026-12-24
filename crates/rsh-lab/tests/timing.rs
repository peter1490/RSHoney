//! The timing measurement of `rsh-lab measure` against servers on the loopback: what it does
//! with requests that get no answer, and where it times the reference. The servers are
//! stand-ins (UNVERIFIED — not captured from a reference system).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rsh_base::{Env, SystemEnv};
use rsh_lab::corpus::{Probe, RecvSpec, Step, TransportKind, Until};
use rsh_lab::replica::{CALIBRATION_DELAY, pad};
use rsh_lab::runner::gate::timed_sides;
use rsh_lab::runner::gate::timing::{
    self, Rounds, TimingOptions, TimingReport, TimingVerdict, classes_of,
};
use rsh_lab::target::TargetDef;
use rsh_profile::CheckState;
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
    timing::measure(classes, &target(reference), &target(decoy), opts, env()).await
}

/// The verdict of a decoy that leaves one request in five unanswered, against a reference that
/// answers every one.
async fn lossy(act: fn(u64) -> Act) -> TimingReport {
    let classes = classes(&["root", "static"], 300);
    let opts = options(40);
    let reference = server(|_| Act::Answer).await;
    let decoy = server(act).await;
    let rounds = rounds_between(&classes, reference, decoy, &opts).await;
    timing::judge(&rounds, &opts)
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

/// A delaying hop: what is sent through it arrives `by` later.
async fn delayed(to: SocketAddr, by: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut server) = TcpStream::connect(to).await else {
                    return;
                };
                let mut request = [0u8; 2048];
                let Ok(n) = client.read(&mut request).await else {
                    return;
                };
                tokio::time::sleep(by).await;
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

/// The product's time for its `i`-th answer: 10 to 50 ms. So wide a spread that a
/// millisecond or two of noise from this machine are no difference the test can see.
fn product(i: u64) -> Duration {
    Duration::from_micros(10_000 + (i.wrapping_mul(7919) % 40_000))
}

/// A server that answers its `i`-th request after `after(i)` and, while `calibrating` is set,
/// after [`CALIBRATION_DELAY`] (which does not count).
async fn paced(
    calibrating: Arc<AtomicBool>,
    after: impl Fn(u64) -> Duration + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut count = 0u64;
        while let Ok((mut conn, _)) = listener.accept().await {
            let target = if calibrating.load(Ordering::SeqCst) {
                CALIBRATION_DELAY
            } else {
                count += 1;
                after(count)
            };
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

/// An ideal decoy, as fast as the product once the floor of its path is taken off, as the
/// replica is, behind a path of 4 ms and measured as the gate measures: the floor through its
/// path, then the rounds against the reference at the address `timed_sides` gives, or behind
/// `hop` more on the reference's side.
async fn measured_ideal(hop: Option<Duration>) -> TimingReport {
    // A round asks the reference twice and the decoy once: both get the delay of the round,
    // so that the three sets of samples differ by what the paths add and by nothing else.
    let reference = paced(Arc::default(), |k| product(k.div_ceil(2))).await;
    let calibrating = Arc::new(AtomicBool::new(false));
    let floor_us = Arc::new(AtomicU64::new(0));
    let floor = floor_us.clone();
    let decoy = paced(calibrating.clone(), move |i| {
        product(i).saturating_sub(Duration::from_micros(floor.load(Ordering::SeqCst)))
    })
    .await;
    let path = delayed(decoy, Duration::from_millis(4)).await;
    let (mut reference, path) = timed_sides(&target(reference), &target(path));
    calibrating.store(true, Ordering::SeqCst);
    let floor = timing::path_floor(&path, "http", CALIBRATION_DELAY, 64, env())
        .await
        .expect("calibration");
    calibrating.store(false, Ordering::SeqCst);
    assert!(
        floor >= Duration::from_millis(3),
        "the path costs 4 ms: {floor:?}"
    );
    floor_us.store(
        u64::try_from(floor.as_micros()).expect("floor"),
        Ordering::SeqCst,
    );
    if let Some(by) = hop {
        let port = reference.services["http"].port;
        let via = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port);
        reference = target(delayed(via, by).await);
    }
    let opts = TimingOptions {
        // What the test can see in delays spread this wide.
        shift_us: 12_000,
        ..options(200)
    };
    let classes = classes(&["root"], 2000);
    let rounds = timing::measure(&classes, &reference, &path, &opts, env()).await;
    timing::judge(&rounds, &opts)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ideal_decoy_passes_and_a_hop_on_the_references_side_counts_against_it() {
    let t = measured_ideal(None).await;
    assert_eq!(t.verdict, TimingVerdict::Passed, "{}", t.reason);
    let c = &t.classes[0];
    assert_eq!(c.samples, 200, "{c:?}");
    assert!(
        c.reference_median_us.abs_diff(c.decoy_median_us) < 7000,
        "{c:?}"
    );
    // Why nothing may be added on the reference's side: the floor takes the whole path of the
    // decoy out, so what the reference gains, the decoy is judged to lack.
    let t = measured_ideal(Some(Duration::from_millis(20))).await;
    assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
    let c = &t.classes[0];
    assert!(c.reference_median_us > c.decoy_median_us + 12_000, "{c:?}");
}

/// The gate times the reference where its captures were taken: a connection to the target it
/// measures the reference at is the measurer's own, with no relay of this process between.
#[tokio::test]
async fn the_reference_is_timed_with_no_hop_of_its_own() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let gateway = server(|_| Act::Answer).await;
    let (reference, decoy) = timed_sides(&target(addr), &target(gateway));
    assert_eq!(decoy.services["http"].port, gateway.port());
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
