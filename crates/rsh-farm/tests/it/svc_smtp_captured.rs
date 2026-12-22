//! The Postfix 3.10.13 capture served by the farm.
//!
//! The catalogue loads the captured engine persona of `rsh-proto-smtp`
//! (`tests/fixtures/captured-postfix-3.10.13`) and the captured Postfix TLS persona
//! (`profiles/tls/postfix/3.10.13`), both read in place. The node serves them on a decoy
//! through the real session pipeline (frontend, recorder, STARTTLS on the farm's TLS stack),
//! and the engine's parity runner replays the 188 quick scenarios over TCP. Reply bytes,
//! grouping and how each step ends must equal the reference's; arrival times are not compared.
//! One exception is documented on [`GATEWAY_HIDES_RESET`].
#![cfg(feature = "svc-mail")]

#[path = "../../../rsh-proto-smtp/tests/parity/scenario.rs"]
mod scenario;
#[path = "../../../rsh-proto-smtp/tests/parity/tls.rs"]
mod tls;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rsh_base::{BoxedIo, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use scenario::{
    End, POSTFIX_VARIABLES, Scenario, ScenarioFile, Transcript, TranscriptFile, compare, normalise,
};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::common::*;

/// Surface port of the SMTP decoy.
const SMTP: u16 = 25;
/// Scenarios replayed at once (below the node's limit of sessions per source).
const PARALLEL: usize = 32;
/// Lines of more than twice 4096 bytes: the engine's parity test explains why the last reply
/// of these may be missing from the reference's recording.
const LAST_PIECE_MAY_BE_LOST: [&str; 2] = ["long-line-rset-8193", "long-line-rset-9000"];
/// Scenarios where the server's delayed `421 too many errors` is sent while the client's next
/// command is already on its way: closing with that command unread resets the connection. The
/// reference was recorded through a `socat` gateway, which turns its server's reset into a
/// plain close, so an end of stream there may be a reset here.
const GATEWAY_HIDES_RESET: [&str; 3] = ["junk-noop", "junk-mixed", "junk-after-noop-etrn"];

/// The reference's own address: an address literal of it is one of the server's own
/// (`addr-literals`). The farm's server has the decoy's address, which stands for it both ways.
const REFERENCE_LITERAL: &str = "[10.231.8.10]";

fn decoy_literal() -> String {
    format!("[{}]", IpAddr::from(DECOY_IP))
}

fn captured(name: &str) -> String {
    let path = crate_dir()
        .join("../rsh-proto-smtp/tests/fixtures/captured-postfix-3.10.13")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn configure(c: &mut NodeConfig) {
    let fx = crate_dir().join("tests/fixtures/svc-mail");
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-mail-01.yaml");
    }
    cat.tls_personas.insert(
        "captured-postfix-3.10.13".into(),
        crate_dir().join("../../profiles/tls/postfix/3.10.13/persona.yaml"),
    );
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "smtp",
        "illustrative-gateway",
        fx.join("illustrative-smtp-captured-service.yaml"),
    );
    put(
        "smtp-persona",
        "captured-postfix-3.10.13",
        crate_dir().join("../rsh-proto-smtp/tests/fixtures/captured-postfix-3.10.13/persona.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            let surface = Surface {
                port: SMTP,
                transport: Transport::Tcp,
                protocol: "smtp".into(),
                tls: None,
            };
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![surface])]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// After many errors Postfix sends a multi-line reply one line a second, and the deadline of
/// the step that reads it then falls on one line or the next (as in the engine's parity test).
fn cut_alike(a: &mut Transcript, b: &mut Transcript) {
    for (x, y) in a.reads.iter_mut().zip(&mut b.reads) {
        if x.end == End::Timeout
            && y.end == End::Timeout
            && x.lines.len().abs_diff(y.lines.len()) == 1
        {
            let n = x.lines.len().min(y.lines.len());
            x.lines.truncate(n);
            y.lines.truncate(n);
        }
    }
}

/// Takes the last reply line off `c`'s last step where that gives what `r` recorded there.
fn drop_lost_piece(r: &Transcript, c: &mut Transcript) {
    if !LAST_PIECE_MAY_BE_LOST.contains(&c.id.as_str()) {
        return;
    }
    let (Some(theirs), Some(ours)) = (r.reads.last(), c.reads.last_mut()) else {
        return;
    };
    let mut lines = ours.lines.clone();
    if let Some(last) = lines.last_mut() {
        if last.count > 1 {
            last.count -= 1;
        } else {
            lines.pop();
        }
    }
    if lines == theirs.lines {
        ours.lines = lines;
    }
}

/// Ignores a reset where the gateway would have hidden one (see [`GATEWAY_HIDES_RESET`]).
fn hide_reset(r: &Transcript, c: &mut Transcript) {
    if !GATEWAY_HIDES_RESET.contains(&c.id.as_str()) {
        return;
    }
    for (theirs, ours) in r.reads.iter().zip(&mut c.reads) {
        if theirs.end == End::Eof && ours.end == End::Reset {
            ours.end = End::Eof;
        }
    }
}

fn without_arrival_times(mut t: Transcript) -> Transcript {
    for r in &mut t.reads {
        for l in &mut r.lines {
            l.at_ms = None;
        }
    }
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_postfix_reference_scenarios() {
    let file: ScenarioFile = serde_json::from_str(&captured("scenarios.json"))
        .unwrap_or_else(|e| panic!("scenarios: {e}"));
    let recorded: TranscriptFile = serde_json::from_str(&captured("transcripts.json"))
        .unwrap_or_else(|e| panic!("transcripts: {e}"));
    let mut scenarios: Vec<Scenario> = file.scenarios.into_iter().filter(|s| !s.slow).collect();
    assert!(scenarios.len() > 180, "{}", scenarios.len());
    // The farm is on the loopback: less time is needed to see that nothing more follows.
    for step in scenarios.iter_mut().flat_map(|s| &mut s.steps) {
        if step.read.is_some() && step.grace_ms.is_none() {
            step.grace_ms = Some(150);
        }
    }
    let decoy = decoy_literal();
    for text in scenarios
        .iter_mut()
        .flat_map(|s| &mut s.steps)
        .filter_map(|step| step.send.as_mut())
    {
        *text = text.replace(REFERENCE_LITERAL, &decoy);
    }
    let mut farm = farm().await;
    let addr = farm.addr(DECOY_IP, SMTP);
    let client = Arc::new(tls::ObservingClient::new("mail.northwind-trading.example"));
    let gate = Arc::new(Semaphore::new(PARALLEL));
    let mut runs = JoinSet::new();
    for sc in scenarios {
        let (client, gate) = (client.clone(), gate.clone());
        runs.spawn(async move {
            let _turn = gate.acquire_owned().await;
            let sock = TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", sc.id));
            let _ = sock.set_nodelay(true);
            let t = scenario::run(&sc, Box::new(sock) as BoxedIo, client.as_ref()).await;
            without_arrival_times(normalise(t, POSTFIX_VARIABLES))
        });
    }
    let mut different = Vec::new();
    while let Some(done) = runs.join_next().await {
        let mut ours = done.unwrap_or_else(|e| panic!("{e}"));
        let Some(theirs) = recorded.transcripts.iter().find(|r| r.id == ours.id) else {
            panic!("{}: not in the reference capture", ours.id);
        };
        for line in ours.reads.iter_mut().flat_map(|r| &mut r.lines) {
            line.text = line.text.replace(&decoy, REFERENCE_LITERAL);
        }
        let mut theirs = without_arrival_times(theirs.clone());
        cut_alike(&mut theirs, &mut ours);
        drop_lost_piece(&theirs, &mut ours);
        hide_reset(&theirs, &mut ours);
        different.extend(compare(&theirs, &ours));
    }
    different.sort();
    assert!(
        different.is_empty(),
        "{} differences from Postfix 3.10.13:\n{}",
        different.len(),
        different.join("\n")
    );
    assert_events_valid(&farm.event_values());
    farm.stop().await;
}
