//! The probes that look past a ClientHello's first answer: what follows an alert, what an
//! alert of the client draws, what a record of unknown type draws after the server's flight,
//! JARM's ten hellos, ticket key names, and how long a server waits for a handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use rsh_base::Env;
use rsh_fingerprint::jarm::{
    JarmAnswer, MAX_ANSWER_BYTES, STANDARD_PROBES, build_probe, jarm_from_answers, probe_answer,
};
use serde::{Deserialize, Serialize};

use super::full::{Client, Ticket};
use super::wire::{self, Exchange, Reply, Waits, vec16};
use super::{
    Answer, LEGACY_SUITES, ObserveOptions, Prober, TLS13_SUITES, TlsObservation, key_share,
};
use crate::error::LabError;

/// Times a probe is repeated when the server's closing may have thrown its alert away.
pub(super) const LOST_ALERT_RETRIES: usize = 5;
/// A group no server takes (RFC 8701), for a key share that is not listed.
const GREASE_GROUP: u16 = 0x0a0a;
/// Alerts a client can send after the server's flight: a certificate it does not accept, a
/// handshake it gives up on, and a plain close.
const CLIENT_ALERTS: &[u8] = &[0, 40, 42, 43, 44, 45, 46, 48, 49, 50, 80, 90];
/// Records of one ticket key name, to tell it from chance agreement.
const NAME_SAMPLES: usize = 2;
/// The shortest common start of tickets that is taken to be a name.
const MIN_NAME: usize = 8;
/// Longest common start recorded (a persona takes no longer name).
const MAX_NAME: usize = 32;
/// Padding of the hello given a byte at a time, so that it cannot complete while waiting.
const PADDING: usize = 4000;
/// Bytes of the hello sent at once by the client that then says nothing more.
const PARTIAL: usize = 16;
/// Between the bytes of the client that trickles its hello.
const DRIP: Duration = Duration::from_secs(1);
/// How far apart two waits may be and still be the same behaviour: whole seconds are recorded,
/// and a server's timer and ours start at slightly different moments.
const TIME_JITTER_S: u64 = 2;

/// ECDHE suites among the code points the observer asks about.
pub(super) fn is_ecdhe(suite: u16) -> bool {
    matches!(suite, 0xc000..=0xc0ff | 0xcca8 | 0xcca9)
        && !is_static_rsa(suite)
        && !is_dhe(suite)
        // ECDH_anon: a key exchange without a signature.
        && !matches!(suite, 0xc015..=0xc019)
}

/// Static-RSA suites among the code points the observer asks about.
pub(super) fn is_static_rsa(suite: u16) -> bool {
    matches!(
        suite,
        0x0004
            | 0x0005
            | 0x000a
            | 0x002f
            | 0x0035
            | 0x003c
            | 0x003d
            | 0x0041
            | 0x0084
            | 0x0096
            | 0x009c
            | 0x009d
            | 0x00ba
            | 0x00c0
            | 0xc050
            | 0xc051
            | 0xc09c
            | 0xc09d
            | 0xc0a0
            | 0xc0a1
    )
}

fn is_dhe(suite: u16) -> bool {
    matches!(
        suite,
        0xc052 | 0xc053 | 0xc09e | 0xc09f | 0xc0a2 | 0xc0a3 | 0xccaa
    )
}

/// Records the clear text after the alert of `x` under `name`, if there is any.
pub(super) fn note_trailer(trailers: &mut IndexMap<String, String>, name: &str, x: &Exchange) {
    if let Some(text) = wire::trailer(x) {
        trailers.insert(name.to_owned(), text);
    }
}

/// Whether a server is seen to tell a request from other bytes that are not TLS: the other
/// bytes draw a line of text and no HTTP page, or nothing where a request draws an answer.
pub(super) fn tells_requests_apart(garbage: Option<&Reply>, request: Option<&Reply>) -> bool {
    match garbage {
        Some(Reply::Other { start, .. }) => !start.starts_with("HTTP/"),
        Some(Reply::Closed) => matches!(request, Some(Reply::Other { .. })),
        _ => false,
    }
}

/// A TLS 1.3 hello with a share for a group it does not list, before and after one it does.
pub(super) async fn key_shares(
    p: &Prober,
    reactions: &mut IndexMap<String, Reply>,
    trailers: &mut IndexMap<String, String>,
) -> Result<(), LabError> {
    let Some(listed) = key_share(0x001d) else {
        return Ok(());
    };
    let mut unlisted = GREASE_GROUP.to_be_bytes().to_vec();
    unlisted.extend_from_slice(&vec16(&[0]));
    for (name, shares) in [
        ("unlisted_key_share", [&unlisted, &listed]),
        ("unlisted_key_share_after", [&listed, &unlisted]),
    ] {
        let mut h = p.tls13(TLS13_SUITES, &[0x001d], None);
        let list: Vec<u8> = shares.iter().flat_map(|s| s.iter().copied()).collect();
        h.set(51, vec16(&list));
        let a = p.send(&h).await?;
        note_trailer(trailers, name, &a.x);
        reactions.insert(name.to_owned(), a.reply);
    }
    Ok(())
}

/// Sends `second` after the server's TLS 1.2 flight and reads what follows.
pub(super) async fn after(p: &Prober, second: &[u8]) -> Result<Option<Answer>, LabError> {
    let first = p.legacy(0x0303, LEGACY_SUITES).record(p.env.as_ref());
    let Some(x) = wire::exchange_after(p.addr, &first, second, p.waits).await? else {
        return Ok(None);
    };
    let flight = wire::flight(&x.data);
    let reply = wire::reply(&x);
    Ok(Some(Answer { x, flight, reply }))
}

/// A record of unknown type, and alerts of the client, after the server's flight.
pub(super) async fn after_flight(
    p: &Prober,
    reactions: &mut IndexMap<String, Reply>,
    trailers: &mut IndexMap<String, String>,
    peer_alerts: &mut IndexMap<String, Reply>,
) -> Result<(), LabError> {
    if let Some(a) = after(p, &wire::record(99, 0x0303, &[0u8; 8])).await? {
        note_trailer(trailers, "unknown_record_type", &a.x);
        reactions.insert("unknown_record_type".to_owned(), a.reply);
    }
    for &description in CLIENT_ALERTS {
        // close_notify and no_renegotiation are warnings.
        let level = if matches!(description, 0 | 100) { 1 } else { 2 };
        let alert = wire::record(wire::ALERT, 0x0303, &[level, description]);
        if let Some(a) = after(p, &alert).await? {
            peer_alerts.insert(description.to_string(), a.reply);
        }
    }
    Ok(())
}

/// The answers to JARM's ten hellos.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarmSeen {
    /// The 62-character JARM.
    pub hash: String,
    /// Each hello's answer (`cipher|version|alpn|extensions`; `|||` for no ServerHello).
    pub answers: Vec<String>,
}

pub(super) async fn jarm(p: &Prober) -> Result<JarmSeen, LabError> {
    let hellos: Vec<Vec<u8>> = {
        let mut rng: &dyn Env = p.env.as_ref();
        STANDARD_PROBES
            .iter()
            .map(|spec| build_probe(spec, &p.sni, &mut rng))
            .collect()
    };
    let mut answers = Vec::with_capacity(hellos.len());
    for hello in hellos {
        let x = wire::exchange(p.addr, &hello, p.waits).await?;
        answers.push(if x.data.is_empty() && !x.closed {
            JarmAnswer::Timeout
        } else {
            let mut bytes = x.data;
            bytes.truncate(MAX_ANSWER_BYTES);
            JarmAnswer::Data { bytes }
        });
    }
    Ok(JarmSeen {
        hash: jarm_from_answers(&answers).hash,
        answers: answers.iter().map(probe_answer).collect(),
    })
}

/// How many bytes the tickets in `first` and those of further handshakes all begin with.
pub(super) async fn key_name_len(
    addr: SocketAddr,
    opts: &ObserveOptions,
    env: Arc<dyn Env>,
    waits: Waits,
    alpn: &[&str],
    first: &[(u16, Ticket)],
) -> Result<Option<u8>, LabError> {
    // A TLS 1.2 ticket is encrypted state in every server that sends one; a TLS 1.3 one may
    // be the name of a stored session, so it is asked only without a TLS 1.2 ticket.
    let Some((version, ticket)) = first.iter().min_by_key(|(v, _)| *v).map(|(v, t)| (*v, *t))
    else {
        return Ok(None);
    };
    let name = if version >= 0x0304 { "1.3" } else { "1.2" };
    let length = |t: &Ticket| usize::from(t.len).min(t.head.len());
    let mut common = length(&ticket);
    for _ in 0..NAME_SAMPLES {
        let client = Client::new(&[name], alpn, false)?;
        let Some(h) = client
            .handshake(addr, &opts.sni, env.clone(), waits)
            .await?
        else {
            return Ok(None);
        };
        let Some(other) = h.tickets.first() else {
            return Ok(None);
        };
        let same = ticket
            .head
            .iter()
            .zip(other.head.iter())
            .take(length(other))
            .take_while(|(a, b)| a == b)
            .count();
        common = common.min(same);
    }
    Ok(u8::try_from(common.min(MAX_NAME))
        .ok()
        .filter(|_| common >= MIN_NAME))
}

/// What one client that does not finish its handshake saw.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patience {
    /// Seconds until the server closed. `None`: still open after `waited_s`.
    pub closed_after_s: Option<u64>,
    /// What the server sent meanwhile or in closing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Reply>,
}

/// How long a server waits for a handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    /// The longest the observer waited, seconds.
    pub waited_s: u64,
    /// A client that sends nothing.
    pub silent: Patience,
    /// A client that sends the first bytes of a hello and then nothing.
    pub partial: Patience,
    /// A client that sends a hello a byte a second and does not finish it.
    pub trickle: Patience,
}

pub(super) async fn timeouts(p: &Prober, wait: Duration) -> Result<Timeouts, LabError> {
    let mut h = p.legacy(0x0303, LEGACY_SUITES);
    h.extensions.push((21, vec![0; PADDING]));
    let hello = h.record(p.env.as_ref());
    let start = hello.get(..PARTIAL).unwrap_or_default();
    let (addr, waits) = (p.addr, p.waits);
    let (silent, partial, trickle) = tokio::join!(
        wire::patience(addr, &[], &[], DRIP, wait, waits),
        wire::patience(addr, start, &[], DRIP, wait, waits),
        wire::patience(addr, &[], &hello, DRIP, wait, waits),
    );
    let seen = |w: wire::Waited| Patience {
        closed_after_s: w
            .closed_after
            .map(|d| u64::try_from(d.as_millis().saturating_add(500) / 1000).unwrap_or(u64::MAX)),
        answer: (!w.answer.data.is_empty()).then(|| wire::reply(&w.answer)),
    };
    Ok(Timeouts {
        waited_s: wait.as_secs(),
        silent: seen(silent?),
        partial: seen(partial?),
        trickle: seen(trickle?),
    })
}

/// Makes waits of `candidate` that are within the jitter of `reference`'s equal to them.
pub(super) fn align_timeouts(reference: &TlsObservation, candidate: &mut TlsObservation) {
    let (Some(a), Some(b)) = (&reference.timeouts, &mut candidate.timeouts) else {
        return;
    };
    for (want, got) in [
        (&a.silent, &mut b.silent),
        (&a.partial, &mut b.partial),
        (&a.trickle, &mut b.trickle),
    ] {
        if let (Some(x), Some(y)) = (want.closed_after_s, got.closed_after_s)
            && x.abs_diff(y) <= TIME_JITTER_S
        {
            got.closed_after_s = Some(x);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code point asked about is of one kind: ECDHE suites are what reads curves and
    /// signature schemes from a ServerKeyExchange.
    #[test]
    fn suite_kinds_do_not_overlap() {
        for &s in LEGACY_SUITES {
            let kinds = [is_ecdhe(s), is_static_rsa(s), is_dhe(s)];
            assert!(kinds.iter().filter(|k| **k).count() <= 1, "{s:04x}");
            let info = rsh_tls::codes::CipherSuite(s).to_string();
            if info.starts_with("TLS_ECDHE_") {
                assert!(is_ecdhe(s), "{info}");
            }
            if info.starts_with("TLS_RSA_") {
                assert!(is_static_rsa(s), "{info}");
            }
            if info.starts_with("TLS_DHE_") {
                assert!(!is_ecdhe(s) && !is_static_rsa(s), "{info}");
            }
        }
    }

    #[test]
    fn waits_within_the_jitter_are_one_wait() {
        let observation = |silent: u64, trickle: Option<u64>| {
            let patience = |s: Option<u64>| Patience {
                closed_after_s: s,
                answer: None,
            };
            let text = std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../profiles/tls/nginx/1.30.9/observation.json"
            ))
            .unwrap();
            let mut o: TlsObservation = serde_json::from_str(&text).unwrap();
            o.timeouts = Some(Timeouts {
                waited_s: 100,
                silent: patience(Some(silent)),
                partial: patience(Some(60)),
                trickle: patience(trickle),
            });
            o
        };
        let reference = observation(60, None);
        for (silent, trickle, differs) in [
            (60, None, false),
            (62, None, false),
            (58, None, false),
            (63, None, true),
            (60, Some(99), true),
        ] {
            let mut got = observation(silent, trickle);
            align_timeouts(&reference, &mut got);
            assert_eq!(
                got.timeouts != reference.timeouts,
                differs,
                "{silent} {trickle:?}"
            );
        }
    }
}
