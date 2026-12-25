//! Replays the conversations recorded against real servers (`tests/fixtures/captured-*`): the
//! client bytes of each transcript are sent to the engine in the captured order and with the
//! captured pauses, and the engine's output is compared byte for byte with what the real server
//! sent. Waits of the server longer than 800 ms (failure delays, time limits) must be the
//! server's, within a tolerance. Time is tokio's paused clock, so the pauses cost nothing.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use common::{TokioEnv, credentials, password, show};
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_proto_telnet::{
    BackendContext, BackendExit, BackendInput, BackendIo, EventLog, SessionBackend, TelnetEvent,
    TelnetPersona, TelnetServices, serve_connection,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// One recorded event: `d` is `c` (client), `s` (server) or `x` (a note of the recorder).
#[derive(Deserialize)]
struct Event {
    /// Milliseconds since the recorder connected.
    t: f64,
    d: String,
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    ctl: Option<String>,
}

#[derive(Deserialize)]
struct Transcript {
    id: String,
    events: Vec<Event>,
}

/// The two accounts the lab references have.
struct LabAccounts;

impl AuthPolicy for LabAccounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let pw = match &c.secret {
            CapturedSecret::Plaintext { password } => password.as_str(),
            _ => "",
        };
        let ok = matches!(
            (c.username.as_deref(), pw),
            (Some("jsmith"), "Northwind2026!") | (Some("mlopez"), "Welcome123")
        );
        let principal = c.username.clone().unwrap_or_default();
        Box::pin(async move {
            if ok {
                AuthDecision::Accept { principal }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, _u: &str, _d: Option<&str>) -> Option<String> {
        None
    }
}

/// What the login shell of the captured account wrote: its prompt, on `exit` the bytes its
/// terminal carried before it closed, and the output of the one other command replayed.
#[derive(Clone)]
struct LabShell {
    prompt: Bytes,
    goodbye: Bytes,
}

impl SessionBackend for LabShell {
    fn run(&self, ctx: BackendContext, mut io: BackendIo) -> BoxFuture<'static, BackendExit> {
        let mut shell = self.clone();
        // Without a terminal type the reference's shell set no window title before its prompt.
        if ctx.terminal_type.is_none()
            && let Some(at) = shell.prompt.iter().position(|b| *b == 0x07)
        {
            shell.prompt = shell.prompt.slice(at + 1..);
        }
        Box::pin(async move {
            let _ = io.output.send(shell.prompt.clone()).await;
            while let Some(input) = io.input.recv().await {
                if matches!(&input, BackendInput::Line(l) if l.as_ref() == b"exit") {
                    if !shell.goodbye.is_empty() {
                        let _ = io.output.send(shell.goodbye.clone()).await;
                    }
                    return BackendExit::Closed;
                }
                if matches!(&input, BackendInput::Line(l) if l.as_ref() == b"id") {
                    let who = b"uid=1000(jsmith) gid=1000(jsmith) groups=1000(jsmith)\n";
                    let _ = io.output.send(Bytes::from_static(who)).await;
                    let _ = io.output.send(shell.prompt.clone()).await;
                }
                if matches!(&input, BackendInput::Line(l) if l.as_ref() == br"printf 'a\tb\n'") {
                    let _ = io.output.send(Bytes::from_static(b"a\tb\n")).await;
                    let _ = io.output.send(shell.prompt.clone()).await;
                }
            }
            BackendExit::Closed
        })
    }
}

struct Reference {
    dir: &'static str,
    shell: LabShell,
    /// Transcripts whose outcome on the real server depends on a race; see PROVENANCE.md.
    races: &'static [&'static str],
    /// Transcripts of which only the number of bytes the server sent is compared: several
    /// reprints of a long line in one read, where the kernel's echo buffer had written part
    /// of the typed line before it overflowed. See PROVENANCE.md.
    lengths_only: &'static [&'static str],
    /// Transcripts in which the engine may send something before the client bytes that the
    /// real server sent after them: the two crossed on the wire. See PROVENANCE.md.
    early: &'static [&'static str],
    /// The range the real server drew its failure delay from, in ms (PAM adds +-50%).
    jitter: Option<(f64, f64)>,
}

fn inetutils() -> Reference {
    Reference {
        dir: "captured-inetutils-telnetd-2.6",
        // Typeahead sent with the first answers is echoed before or after the first prompt,
        // as `telnetd` and `login` happen to run; `blind0` recorded the other order.
        races: &["blind0"],
        lengths_only: &["reprint-ring-four"],
        // The real server's banner waited in the kernel for the client's ACK (Nagle), which
        // came with the client's next bytes.
        // Ncrack closed on `Login incorrect`, before `login` wrote its next prompt.
        early: &["rtt20", "n-iac-nul", "ncrack-wrong"],
        jitter: Some((900.0, 3100.0)),
        shell: LabShell {
            prompt: Bytes::from_static(
                b"\x1b[?2004h\x1b]0;jsmith@nwt-term01: ~\x07jsmith@nwt-term01:~$ ",
            ),
            goodbye: Bytes::from_static(b"\x1b[?2004l\rlogout\r\n"),
        },
    }
}

fn busybox() -> Reference {
    Reference {
        dir: "captured-busybox-telnetd-1.37.0",
        // Input sent before the server's opening reaches the terminal either before or after
        // BusyBox login flushes it. `data-only` recorded the input being used, `early-data`
        // recorded it being thrown away; the engine uses it.
        // A signal key behind a name line: `telnetd` wrote the echo of the line, or the
        // flush took it first. These two recorded the echo, `sig-name-*-2` the flush; the
        // engine always flushes.
        races: &["early-data", "sig-name-susp", "sig-name-intr"],
        lengths_only: &["reprint-ring-four"],
        // BusyBox login took 26 ms to write its first prompt on that connection.
        early: &["delay-intr-text"],
        jitter: None,
        shell: LabShell {
            prompt: Bytes::from_static(b"~ $ "),
            goodbye: Bytes::new(),
        },
    }
}

fn read(path: &str) -> String {
    let path = format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn persona_of(r: &Reference) -> TelnetPersona {
    let p: TelnetPersona =
        serde_yaml_ng::from_str(&read(&format!("{}/persona.yaml", r.dir))).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

fn transcripts(r: &Reference, file: &str) -> Vec<Transcript> {
    serde_json::from_str(&read(&format!("{}/{file}", r.dir))).expect("transcripts parse")
}

/// A wait of the real server of more than 800 ms has to be the engine's too.
///
/// Time is virtual: what is compared is the delay the engine imposes.
fn check_wait(
    r: &Reference,
    t: &Transcript,
    n: usize,
    real: f64,
    since: tokio::time::Instant,
) -> Result<(), String> {
    if real <= 800.0 {
        return Ok(());
    }
    let engine = since.elapsed().as_secs_f64() * 1000.0;
    let (lo, hi) = match r.jitter {
        Some((lo, hi)) if (lo..=hi).contains(&real) => (lo, hi),
        _ => {
            let slack = (real * 0.02).max(150.0);
            (real - slack, real + slack)
        }
    };
    if (lo..=hi).contains(&engine) {
        Ok(())
    } else {
        Err(format!(
            "{}: wait before event {n}: real {real:.0} ms, engine {engine:.0} ms",
            t.id
        ))
    }
}

/// Below this pause since the previous event, a client byte and server bytes may cross.
const CROSSING_MS: f64 = 5.0;

/// Every write of the engine, with its (virtual) time.
type Writes = Arc<Mutex<Vec<(tokio::time::Instant, Vec<u8>)>>>;

/// The engine's end of the connection, noting what each write carried.
struct Logged {
    inner: DuplexStream,
    writes: Writes,
}

impl AsyncRead for Logged {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Logged {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            let sent = buf[..n].to_vec();
            let now = tokio::time::Instant::now();
            self.writes.lock().expect("lock").push((now, sent));
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Sends a transcript to the engine and compares. `Err` describes the first difference.
async fn replay(r: &Reference, t: &Transcript) -> Result<Vec<TelnetEvent>, String> {
    replay_logged(r, t, &Writes::default()).await
}

async fn replay_logged(
    r: &Reference,
    t: &Transcript,
    writes: &Writes,
) -> Result<Vec<TelnetEvent>, String> {
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = Logged {
        inner: server,
        writes: writes.clone(),
    };
    let (mut rd, mut wr) = tokio::io::split(client);
    let log = EventLog::new(100_000);
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(LabAccounts))
        .with_backend(Arc::new(r.shell.clone()));
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona_of(r)),
        Arc::new(services),
        Arc::new(TokioEnv::new()),
    ));
    let mut got: Vec<u8> = Vec::new();
    let mut want: Vec<u8> = Vec::new();
    let mut ended = false;
    let mut client_left = false;
    // The captured time and the engine's time of the previous event.
    let (mut prev_t, mut prev_at) = (0.0f64, tokio::time::Instant::now());
    let fail = |what: &str, n: usize, want: &[u8], got: &[u8]| {
        let at = want
            .iter()
            .zip(got)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| want.len().min(got.len()));
        let from = at.saturating_sub(40);
        format!(
            "{}: {what} (event {n}, first difference at byte {at})\n  real  : {}\n  engine: {}",
            t.id,
            show(&want[from.min(want.len())..want.len().min(at + 80)]),
            show(&got[from.min(got.len())..got.len().min(at + 80)]),
        )
    };
    for (n, e) in t.events.iter().enumerate() {
        let bytes = e
            .hex
            .as_ref()
            .map(|h| hex::decode(h).expect("hex in transcript"));
        match e.d.as_str() {
            "s" => {
                if e.ctl.as_deref() == Some("fin") {
                    let mut tmp = [0u8; 4096];
                    match tokio::time::timeout(Duration::from_secs(600), rd.read(&mut tmp)).await {
                        Ok(Ok(0)) => {}
                        // The client had left before the server wrote this.
                        Ok(Ok(_)) if r.early.contains(&t.id.as_str()) => {}
                        Ok(Ok(k)) => {
                            got.extend_from_slice(&tmp[..k]);
                            return Err(fail("output before the close", n, &want, &got));
                        }
                        Ok(Err(e)) => return Err(format!("{}: read: {e}", t.id)),
                        Err(_) => return Err(fail("the engine did not close", n, &want, &got)),
                    }
                    check_wait(r, t, n, e.t - prev_t, prev_at)?;
                    (prev_t, prev_at) = (e.t, tokio::time::Instant::now());
                    ended = true;
                    continue;
                }
                let Some(b) = bytes else { continue };
                want.extend_from_slice(&b);
                while got.len() < want.len() {
                    let mut tmp = vec![0u8; want.len() - got.len()];
                    match tokio::time::timeout(Duration::from_secs(600), rd.read(&mut tmp)).await {
                        Ok(Ok(0)) => return Err(fail("closed early", n, &want, &got)),
                        Ok(Ok(k)) => got.extend_from_slice(&tmp[..k]),
                        Ok(Err(e)) => return Err(format!("{}: read: {e}", t.id)),
                        Err(_) => return Err(fail("output missing", n, &want, &got)),
                    }
                }
                if got.get(..want.len()) != Some(&want[..])
                    && !r.lengths_only.contains(&t.id.as_str())
                {
                    return Err(fail("different output", n, &want, &got));
                }
                // The time to the first byte is not compared: it varied between 2 ms and 1 s
                // from connection to connection on the same server.
                if want.len() > b.len() {
                    check_wait(r, t, n, e.t - prev_t, prev_at)?;
                }
                (prev_t, prev_at) = (e.t, tokio::time::Instant::now());
            }
            "c" => {
                let pause = (e.t - prev_t).max(0.0);
                tokio::time::sleep(Duration::from_micros((pause * 1000.0) as u64)).await;
                (prev_t, prev_at) = (e.t, tokio::time::Instant::now());
                // What the real server had not sent when the client spoke, the engine has not
                // either. A client that spoke at once may have crossed with the server.
                if pause >= CROSSING_MS
                    && !want.is_empty()
                    && !ended
                    && !r.lengths_only.contains(&t.id.as_str())
                {
                    let mut early = [0u8; 4096];
                    let read = tokio::time::timeout(Duration::ZERO, rd.read(&mut early)).await;
                    if let Ok(Ok(k)) = read {
                        got.extend_from_slice(&early[..k]);
                    }
                    if got.len() > want.len() && !r.early.contains(&t.id.as_str()) {
                        return Err(fail("output sent too early", n, &want, &got));
                    }
                }
                match e.ctl.as_deref() {
                    // Urgent data is ordinary data to both servers and to the engine.
                    None | Some("oob") => {
                        if let Some(b) = bytes {
                            // A server that has already closed refuses the write, as in the lab.
                            let _ = wr.write_all(&b).await;
                            // Lets the engine take the bytes before the next ones are written,
                            // as separate segments on the wire.
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                    Some("shutdown") => {
                        let _ = wr.shutdown().await;
                    }
                    Some("close" | "rst") => {
                        client_left = true;
                        let _ = wr.shutdown().await;
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }
    if !ended && !client_left {
        let mut tmp = [0u8; 4096];
        match tokio::time::timeout(Duration::from_millis(900), rd.read(&mut tmp)).await {
            Ok(Ok(k)) if k > 0 => {
                got.extend_from_slice(&tmp[..k]);
                return Err(fail(
                    "output the server never sent",
                    t.events.len(),
                    &want,
                    &got,
                ));
            }
            Ok(Ok(_)) => {
                return Err(fail(
                    "closed, the server did not",
                    t.events.len(),
                    &want,
                    &got,
                ));
            }
            Ok(Err(e)) => return Err(format!("{}: read: {e}", t.id)),
            Err(_) => {}
        }
    }
    drop((rd, wr));
    tokio::time::timeout(Duration::from_secs(7200), task)
        .await
        .map_err(|_| format!("{}: the engine does not end", t.id))?
        .map_err(|e| format!("{}: {e}", t.id))?
        .map_err(|e| format!("{}: {e}", t.id))?;
    Ok(log.events())
}

async fn replay_file(r: &Reference, file: &str) -> usize {
    let all = transcripts(r, file);
    let mut failures = Vec::new();
    for t in all.iter().filter(|t| !r.races.contains(&t.id.as_str())) {
        if let Err(e) = replay(r, t).await {
            failures.push(e);
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} transcripts of {}/{file} differ:\n{}",
        failures.len(),
        all.len(),
        r.dir,
        failures.join("\n")
    );
    all.len()
}

#[tokio::test(start_paused = true)]
async fn inetutils_conversations_replay_byte_for_byte() {
    let n = replay_file(&inetutils(), "transcripts.json").await;
    assert!(n >= 90, "only {n} transcripts");
}

#[tokio::test(start_paused = true)]
async fn busybox_conversations_replay_byte_for_byte() {
    let n = replay_file(&busybox(), "transcripts.json").await;
    assert!(n >= 40, "only {n} transcripts");
}

/// The other outcome of the `early-data` race: what the engine does with the same bytes.
#[tokio::test(start_paused = true)]
async fn busybox_uses_input_sent_before_its_opening() {
    let r = busybox();
    let all = transcripts(&r, "transcripts.json");
    let t = all.iter().find(|t| t.id == "data-only").expect("data-only");
    let events = replay(&r, t).await.unwrap_or_else(|e| panic!("{e}"));
    assert!(events.iter().any(|e| matches!(
        &e.kind,
        rsh_proto_telnet::TelnetEventKind::Line { edited, .. } if edited.as_slice() == b"jsmith"
    )));
}

/// Behaviour the first set did not reach: the login program's start against the client's
/// speed, refused options, input typed ahead, long lines, `LINEMODE` and the time limit
/// (`lab/refs/inetutils-telnetd-2.6/followups_*.py`).
#[tokio::test(start_paused = true)]
async fn inetutils_follow_up_conversations_replay() {
    assert_eq!(replay_file(&inetutils(), "followups.json").await, 123);
}

#[tokio::test(start_paused = true)]
async fn busybox_follow_up_conversations_replay() {
    assert_eq!(replay_file(&busybox(), "followups.json").await, 57);
}

/// What `nmap -sV -sC` sent to each reference, as a relay in front of it recorded it.
#[tokio::test(start_paused = true)]
async fn nmap_service_scans_replay() {
    assert_eq!(replay_file(&inetutils(), "nmap.json").await, 9);
    assert_eq!(replay_file(&busybox(), "nmap.json").await, 3);
}

#[tokio::test(start_paused = true)]
async fn real_telnet_client_sessions_replay() {
    // One session with a client that waits for the server (not on port 23), and two with a
    // client that speaks first (port 23, without and with `-8`); then one session of
    // THC-Hydra and two of Ncrack.
    let n = replay_file(&inetutils(), "real-client.json").await;
    assert_eq!(n, 6);
    let n = replay_file(&busybox(), "real-client.json").await;
    assert_eq!(n, 3);
}

/// THC-Hydra reads a segment only as far as its first subnegotiation, so the answer to its
/// unasked `LINEMODE` and what `telnetd` asks once `login` runs must leave apart, as they do
/// on the reference, also when the client's answers arrived together. The banner leaves in a
/// write of its own.
#[tokio::test(start_paused = true)]
async fn what_login_asks_leaves_apart_from_the_linemode_answer() {
    let r = inetutils();
    let mut t = transcripts(&r, "real-client.json")
        .into_iter()
        .find(|t| t.id == "hydra-good")
        .expect("the Hydra session");
    // Everything Hydra had said before the second question arrives in one read.
    let offers = t
        .events
        .iter()
        .position(|e| e.hex.as_deref().is_some_and(|h| h.starts_with("fffb03")))
        .expect("WILL SGA");
    let later = t.events.split_off(offers);
    let (answers, mut events): (Vec<Event>, Vec<Event>) =
        t.events.into_iter().partition(|e| e.d == "c");
    let at_once = Event {
        t: answers[0].t,
        d: "c".into(),
        hex: Some(answers.iter().filter_map(|e| e.hex.clone()).collect()),
        ctl: None,
    };
    // Behind the server's opening.
    events.insert(1, at_once);
    events.extend(later);
    t.events = events;
    let writes = Writes::default();
    replay_logged(&r, &t, &writes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let writes = writes.lock().expect("lock");
    let at = |needle: &[u8]| {
        writes
            .iter()
            .position(|(_, w)| w.windows(needle.len()).any(|x| x == needle))
            .unwrap_or_else(|| panic!("never written: {}", show(needle)))
    };
    let (linemode, offers) = (at(b"\xff\xfa\x22\x01\x10"), at(b"\xff\xfb\x03"));
    assert!(linemode < offers, "one write");
    let apart = writes[offers].0 - writes[linemode].0;
    assert!(apart >= Duration::from_millis(1), "{apart:?} apart");
    let banner = &writes[at(b"Linux ")].1;
    assert!(
        banner.starts_with(b"\r\nLinux ") && banner.ends_with(b"\r\n\r\n"),
        "{}",
        show(banner)
    );
}

/// BusyBox `telnetd` negotiates and `login` writes the prompt: two segments about 1 ms apart
/// on the reference. THC-Hydra, given both in one read, misses the prompt and waits 6 s.
#[tokio::test(start_paused = true)]
async fn the_busybox_prompt_leaves_apart_from_the_negotiation() {
    let r = busybox();
    let t = transcripts(&r, "transcripts.json")
        .into_iter()
        .find(|t| t.id == "good")
        .expect("good");
    let writes = Writes::default();
    replay_logged(&r, &t, &writes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let writes = writes.lock().expect("lock");
    let (opening, prompt) = (&writes[0], &writes[1]);
    assert!(
        opening.1.starts_with(b"\xff\xfd\x01") && !opening.1.ends_with(b"login: "),
        "{}",
        show(&opening.1)
    );
    assert!(prompt.1.ends_with(b"login: "), "{}", show(&prompt.1));
    let apart = prompt.0 - opening.0;
    assert!(apart >= Duration::from_millis(1), "{apart:?} apart");
}

async fn events_of(r: &Reference, id: &str) -> Vec<TelnetEvent> {
    events_in(r, "transcripts.json", id).await
}

async fn events_in(r: &Reference, file: &str, id: &str) -> Vec<TelnetEvent> {
    let all = transcripts(r, file);
    let t = all
        .iter()
        .find(|t| t.id == id)
        .unwrap_or_else(|| panic!("no transcript {id}"));
    replay(r, t).await.unwrap_or_else(|e| panic!("{e}"))
}

fn attempts(events: &[TelnetEvent]) -> Vec<(Option<String>, String, bool)> {
    credentials(events)
        .iter()
        .map(|(c, d)| {
            (
                c.username.clone(),
                password(c),
                matches!(d, AuthDecision::Accept { .. }),
            )
        })
        .collect()
}

/// A real server flushes typed-ahead input; the honeypot still records the password in it.
#[tokio::test(start_paused = true)]
async fn pipelined_passwords_are_captured_and_not_accepted() {
    for r in [inetutils(), busybox()] {
        let events = events_of(&r, "pipelined").await;
        assert_eq!(
            attempts(&events),
            vec![(Some("jsmith".into()), "Northwind2026!".into(), false)],
            "{}",
            r.dir
        );
    }
}

#[tokio::test(start_paused = true)]
async fn attempts_are_captured_with_their_names() {
    let r = inetutils();
    let events = events_of(&r, "five-failures").await;
    let got = attempts(&events);
    assert_eq!(got.len(), 5);
    assert!(
        got.iter()
            .enumerate()
            .all(|(i, a)| *a == (Some("jsmith".into()), format!("wrong{i}"), false))
    );
    let events = events_of(&busybox(), "three-failures").await;
    assert_eq!(attempts(&events).len(), 3);
    let events = events_of(&r, "good").await;
    assert_eq!(
        attempts(&events),
        vec![(Some("jsmith".into()), "Northwind2026!".into(), true)]
    );
}

/// What a signal key or the terminal's flush throws away never logs anyone in, and is still
/// recorded.
#[tokio::test(start_paused = true)]
async fn flushed_input_is_recorded_and_not_accepted() {
    let jsmith = |accepted| {
        (
            Some("jsmith".to_string()),
            "Northwind2026!".to_string(),
            accepted,
        )
    };
    // The password ahead of `^C`, then the same one alone.
    let events = events_in(&inetutils(), "followups.json", "sig-pw-intr").await;
    assert_eq!(attempts(&events), vec![jsmith(false), jsmith(true)]);
    let events = events_in(&busybox(), "followups.json", "sig-pw-intr").await;
    assert_eq!(attempts(&events), vec![jsmith(false)]);
    // Name and password ahead of `^C`: both are recorded as what they were.
    let events = events_in(&inetutils(), "followups.json", "sig-two-lines").await;
    assert_eq!(
        attempts(&events),
        vec![(Some("root".into()), "Northwind2026!".into(), false)]
    );
    // A command behind a right password is not another login.
    let events = events_in(&inetutils(), "followups.json", "pwcmd-same-0").await;
    assert_eq!(attempts(&events), vec![jsmith(true)]);
    // What stood behind a wrong password is kept, followed through the script.
    let events = events_in(&inetutils(), "followups.json", "typed-silent-lines").await;
    assert_eq!(
        attempts(&events),
        vec![
            (Some("jsmith".into()), "wrong".into(), false),
            (Some("abc".into()), "xyz".into(), false),
        ]
    );
}

/// inetutils `telnetd` ignores a window size for an option that is off (`stty size` printed
/// `0 0` on the reference when `NAWS` had been refused), BusyBox takes it regardless (`43 132`).
#[tokio::test(start_paused = true)]
async fn a_refused_window_size_reaches_the_shell_as_on_the_reference() {
    for (r, want) in [(inetutils(), None), (busybox(), Some((132, 43)))] {
        let backend = common::shell();
        let (client, server) = tokio::io::duplex(1 << 16);
        let services = TelnetServices::new()
            .with_auth_policy(Arc::new(LabAccounts))
            .with_backend(Arc::new(backend.clone()));
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona_of(&r)),
            Arc::new(services),
            Arc::new(TokioEnv::new()),
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
        });
        // Every option the servers ask for is answered; NAWS with WONT.
        for part in [
            &b"\xff\xfe\x26\xff\xfc\x26\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x24"[..],
            b"\xff\xfc\x1f\xff\xfc\x01\xff\xfd\x03",
            b"\xff\xfa\x1f\x00\x84\x00\x2b\xff\xf0",
            b"jsmith\r",
            b"Northwind2026!\r",
        ] {
            wr.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let _ = wr.shutdown().await;
        task.await.unwrap().unwrap();
        reader.await.unwrap();
        let contexts = backend.contexts.lock().unwrap().clone();
        assert_eq!(contexts.len(), 1, "{}", r.dir);
        assert_eq!(contexts[0].window, want, "{}", r.dir);
    }
}
