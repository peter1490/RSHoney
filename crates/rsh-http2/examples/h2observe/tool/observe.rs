//! Runs probes against a server, several times each, and normalises events so that two
//! observations can be compared.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::client::run_script;
use super::model::{Event, FrameRec, Observation, ProbeRecord, TOOL};
use super::probes::{Probe, probes};

/// Probes running at once (each on its own connection).
const PARALLEL: usize = 6;
/// Close times that differ by no more than this are the same.
pub const CLOSE_TOLERANCE_S: u64 = 2;

/// Probes whose counts depend on how the server's reads happen to fall, or on how much the
/// sockets on the way hold: only which kinds of frame came, their order where they are
/// listed, and how the connection ended are compared.
pub const COARSE: [&str; 5] = [
    "flood-rapid-reset",
    "flood-rapid-reset-1001",
    "burst-large-200",
    "download-ping",
    "download-cancel",
];
/// Probes that open and reset streams in one write: how many of the responses still carried
/// their DATA depends on how far the server had got when it read the reset, so that count is
/// ignored.
pub const RACING: [&str; 4] = [
    "burst-reset-240",
    "burst-reset-300",
    "burst-reset-200-twice",
    "burst-reset-300-thrice",
];

/// Index of the first dynamic table entry (RFC 7541 §2.3.3).
const FIRST_DYNAMIC: u32 = 62;
/// Static table index of `date`.
const DATE: u32 = 33;

/// A frame with what changes from run to run replaced: dates and header block bytes (they
/// hold the date). `record` is replaced by whether the frame starts in another TLS record
/// than the frame before it (0 or 1).
fn plain(mut f: FrameRec, new_record: u32) -> FrameRec {
    f.block = None;
    f.after_s = None;
    f.record = new_record;
    if let Some(fields) = &mut f.fields {
        let has_date = fields.iter().any(|x| x.name == "date");
        for x in fields.iter_mut() {
            // Which dynamic entry is referred to depends on whether the dates before it
            // fell in the same second.
            if x.index.is_some_and(|i| i >= FIRST_DYNAMIC) {
                x.index = Some(FIRST_DYNAMIC);
            }
            if x.name == "date" {
                x.value = "<date>".into();
                // A server that indexes dates sends the second one of a second as a
                // reference to the entry made by the first.
                let from_table = x.repr == "indexed" && x.index == Some(FIRST_DYNAMIC);
                if from_table || (x.repr == "incremental_indexing" && x.index == Some(DATE)) {
                    x.repr = "incremental_indexing".into();
                    x.index = Some(DATE);
                    x.huff_value = false;
                }
            }
        }
        // The length of a block with a date depends on the date's bytes.
        if has_date {
            f.length = 0;
        }
    }
    f
}

/// Replaces the multipart boundary of a response, in its `content-type` and its body, by a
/// placeholder.
fn hide_boundary(f: &mut FrameRec, boundary: &mut Option<String>) {
    use base64::Engine as _;
    if let Some(fields) = &mut f.fields {
        for x in fields.iter_mut().filter(|x| x.name == "content-type") {
            if let Some((start, value)) = x.value.split_once("boundary=")
                && !value.is_empty()
            {
                *boundary = Some(value.to_owned());
                x.value = format!("{start}boundary=<boundary>");
            }
        }
    }
    let engine = base64::engine::general_purpose::STANDARD;
    if let (Some(b), Some(body)) = (boundary.as_deref(), f.body.as_deref())
        && let Ok(bytes) = engine.decode(body)
    {
        let text = String::from_utf8_lossy(&bytes);
        if text.contains(b) {
            f.body = Some(engine.encode(text.replace(b, "<boundary>")));
            f.sha256 = None;
        }
    }
}

/// `events` in the form two runs are compared in:
///
/// * dates, header block bytes and times are removed (times are compared apart);
/// * of TLS records only the grouping is kept, and not between the server preface and the
///   first frame after it (whether the two share a write depends on when the client's bytes
///   arrive);
/// * between two client actions, frames of two or more streams are ordered by stream (their
///   interleaving depends on when the server's socket drains).
pub fn normalise(events: &[Event]) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    let mut previous: Option<u32> = None;
    // The multipart boundary of the last response, a counter or random token.
    let mut boundary: Option<String> = None;
    // Still within the server preface; the next frame after it has no grouping.
    let mut in_preface = true;
    let mut segment = 0usize;
    let flush = |out: &mut Vec<Event>, from: usize| {
        let streams: std::collections::BTreeSet<u32> = out[from..]
            .iter()
            .filter_map(|e| match e {
                Event::Frame(f) if f.stream != 0 => Some(f.stream),
                _ => None,
            })
            .collect();
        if streams.len() < 2 {
            return;
        }
        for e in &mut out[from..] {
            if let Event::Frame(f) = e {
                f.record = 0;
            }
        }
        out[from..].sort_by_key(|e| match e {
            Event::Frame(f) => f.stream,
            _ => u32::MAX,
        });
    };
    for e in events {
        match e {
            Event::Frame(f) => {
                let preface = in_preface
                    && ((f.kind == "SETTINGS" && f.flags & 1 == 0) || f.kind == "WINDOW_UPDATE");
                let mut new_record = u32::from(previous != Some(f.record));
                if in_preface && !preface {
                    in_preface = false;
                    new_record = 0;
                }
                previous = Some(f.record);
                let mut f = plain((**f).clone(), new_record);
                hide_boundary(&mut f, &mut boundary);
                // The digest stands for the payload, which a stored observation may not
                // hold ([`Observation::trim`]).
                if f.sha256.is_some() {
                    f.body = None;
                }
                out.push(Event::Frame(Box::new(f)));
            }
            Event::Sent { .. } => {
                flush(&mut out, segment);
                out.push(e.clone());
                segment = out.len();
            }
            Event::Closed {
                how, close_notify, ..
            } => {
                flush(&mut out, segment);
                out.push(Event::Closed {
                    how: how.clone(),
                    close_notify: *close_notify,
                    after_s: None,
                });
                segment = out.len();
            }
            _ => {
                flush(&mut out, segment);
                out.push(e.clone());
                segment = out.len();
            }
        }
    }
    flush(&mut out, segment);
    out
}

/// [`normalise`] for the probe `id` (see [`COARSE`]).
pub fn normalise_for(id: &str, events: &[Event]) -> Vec<Event> {
    let mut out = normalise(events);
    for e in &mut out {
        if let Event::Count { frame, count, .. } = e
            && (COARSE.contains(&id) || (RACING.contains(&id) && frame == "DATA"))
        {
            *count = 0;
        }
    }
    out
}

/// The close time of a run, if it has one.
pub fn close_after(events: &[Event]) -> Option<u64> {
    events.iter().find_map(|e| match e {
        Event::Closed { after_s, .. } => *after_s,
        _ => None,
    })
}

/// The arrival times of the frames of a slow run.
pub fn frame_times(events: &[Event]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Frame(f) => f.after_s,
            _ => None,
        })
        .collect()
}

/// Whether two sets of times agree within [`CLOSE_TOLERANCE_S`].
pub fn times_agree(a: &[u64], b: &[u64]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.abs_diff(*y) <= CLOSE_TOLERANCE_S)
}

/// Whether two runs of the probe `id` show the same behaviour.
pub fn same(id: &str, a: &[Event], b: &[Event]) -> bool {
    normalise_for(id, a) == normalise_for(id, b)
        && times_agree(&frame_times(a), &frame_times(b))
        && match (close_after(a), close_after(b)) {
            (Some(x), Some(y)) => x.abs_diff(y) <= CLOSE_TOLERANCE_S,
            (x, y) => x.is_some() == y.is_some(),
        }
}

/// Runs each probe `runs` times. The most common outcome (the first of them on a tie) is
/// `events`; the others are kept as `variants`.
pub async fn observe_probes(
    addr: SocketAddr,
    authority: &str,
    list: Vec<Probe>,
    runs: u32,
) -> Observation {
    let limit = Arc::new(Semaphore::new(PARALLEL));
    let slow_limit = Arc::new(Semaphore::new(64));
    let mut set = JoinSet::new();
    for (i, probe) in list.into_iter().enumerate() {
        let limit = if probe.slow {
            slow_limit.clone()
        } else {
            limit.clone()
        };
        let authority = authority.to_string();
        set.spawn(async move {
            let mut seen: Vec<(Vec<Event>, u32)> = Vec::new();
            for _ in 0..runs.max(1) {
                let Ok(_permit) = limit.acquire().await else {
                    break;
                };
                let events =
                    run_script(addr, &authority, &probe.script, probe.compact, probe.slow).await;
                match seen.iter_mut().find(|(e, _)| same(&probe.id, e, &events)) {
                    Some((_, n)) => *n += 1,
                    None => seen.push((events, 1)),
                }
            }
            seen.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            let mut seen = seen.into_iter();
            let (events, matching) = seen.next().unwrap_or_default();
            let record = ProbeRecord {
                id: probe.id,
                what: probe.what,
                slow: probe.slow,
                compact: probe.compact,
                script: probe.script,
                events,
                runs,
                matching,
                variants: seen.map(|(e, _)| e).collect(),
            };
            (i, record)
        });
    }
    let mut records: Vec<(usize, ProbeRecord)> = Vec::new();
    while let Some(r) = set.join_next().await {
        records.push(r.expect("probe task"));
    }
    records.sort_by_key(|(i, _)| *i);
    Observation {
        tool: TOOL.into(),
        authority: authority.into(),
        probes: records.into_iter().map(|(_, r)| r).collect(),
    }
}

/// All probes against `addr`, or those named in `only`.
pub async fn observe(addr: SocketAddr, authority: &str, only: &[String], runs: u32) -> Observation {
    let list = probes(authority)
        .into_iter()
        .filter(|p| only.is_empty() || only.contains(&p.id))
        .collect();
    observe_probes(addr, authority, list, runs).await
}
