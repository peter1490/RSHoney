//! Sends the captured client datagrams to a fresh responder and pairs its datagrams with the
//! ones the reference sent.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::AuthDecision;
use rsh_proto_ike::persona::CookieDemand;
use rsh_proto_ike::responder::StateSizes;
use rsh_proto_ike::{Action, IkeEvent, IkePersona};

use crate::support::{Harness, TestAuth, config, fixture_text};
use crate::transcript::{Head, Scenario, Step, head, payloads, shape};

/// The persona as it is shipped.
pub fn captured_persona() -> IkePersona {
    let p: IkePersona =
        serde_yaml_ng::from_str(&fixture_text("captured-strongswan-6.0.1/persona.yaml"))
            .expect("persona parses");
    p.validate().expect("persona valid");
    p
}

/// The persona as the lab instance behind `target` is configured.
pub fn persona_for(target: &str) -> IkePersona {
    let mut p = captured_persona();
    match target {
        // The survey instances run with `dos_protection = no`.
        "10.231.24.11" | "10.231.24.12" => {
            p.block_half_open_per_source = None;
            let cookies = &mut p.ikev2.as_mut().expect("ikev2").cookies;
            cookies.demand = CookieDemand::Never;
            cookies.per_source_at_least = None;
        }
        _ => {}
    }
    // The instance without an aggressive-mode connection.
    if target == "10.231.24.12" {
        let v1 = p.ikev1.as_mut().expect("ikev1");
        v1.aggressive_psk
            .as_mut()
            .expect("aggressive psk")
            .per_identity
            .clear();
    }
    p
}

pub const CLIENT_IP: &str = "10.231.24.50";

pub fn harness(persona: IkePersona, seed: u64) -> Harness {
    Harness::with(persona, config(), seed, Arc::new(TestAuth::default()))
}

/// One datagram of the engine.
pub struct Out {
    pub t_ms: f64,
    pub bytes: Vec<u8>,
}

/// The engine under replay: a clock in scenario milliseconds and its queue of datagrams.
pub struct Engine {
    pub h: Harness,
    started: Duration,
    pub out: std::collections::VecDeque<Out>,
    pub lenient: bool,
    /// Events a driver has taken from the responder's observer, for later assertions.
    pub events: Vec<IkeEvent>,
}

impl Engine {
    pub fn new(persona: IkePersona, seed: u64) -> Self {
        Self::around(harness(persona, seed))
    }

    /// As [`Engine::new`], with room for `burst` datagrams at once from one source and as many
    /// decryptions. The default operator limits are not a behaviour of any reference system.
    pub fn bursting(persona: IkePersona, seed: u64, burst: u32) -> Self {
        let mut config = config();
        config.limits.source_rate.burst = burst;
        config.limits.expensive_rate.burst = burst.saturating_add(64);
        let auth = Arc::new(TestAuth::default());
        Self::around(Harness::with(persona, config, seed, auth))
    }

    fn around(h: Harness) -> Self {
        let started = h.now();
        Self {
            h,
            started,
            out: std::collections::VecDeque::new(),
            lenient: false,
            events: Vec::new(),
        }
    }

    fn now_ms(&self) -> f64 {
        (self.h.now() - self.started).as_secs_f64() * 1000.0
    }

    /// A request for a policy decision is left unanswered only where `lenient` says so: a
    /// replayed capture never needs one, a changed datagram can still carry the right key.
    fn push(&mut self, actions: Vec<Action>) {
        let t_ms = self.now_ms();
        for a in actions {
            match a {
                Action::Send(d) => self.out.push_back(Out {
                    t_ms,
                    bytes: d.bytes,
                }),
                Action::Authorize(r) if self.lenient => {
                    let now = self.h.now();
                    let more = self.h.r.auth_decided(now, r.ticket, &AuthDecision::Reject);
                    self.push(more);
                }
                Action::Authorize(r) => panic!("the captured persona needs no policy: {r:?}"),
            }
        }
    }

    /// Lets time pass up to `t_ms`, firing every timer on the way at its own time.
    pub fn until(&mut self, t_ms: f64) {
        let target = self.started + Duration::from_secs_f64(t_ms.max(0.0) / 1000.0);
        loop {
            let now = self.h.now();
            let next = self.h.r.next_timeout();
            match next {
                Some(d) if d <= target => {
                    let step = d.saturating_sub(now);
                    let actions = self.h.advance(step);
                    self.push(actions);
                }
                _ => {
                    let actions = self.h.advance(target.saturating_sub(now));
                    self.push(actions);
                    return;
                }
            }
        }
    }

    pub fn send(&mut self, step: &Step, target: &str, sport: u16, bytes: &[u8]) {
        let peer = format!("{CLIENT_IP}:{sport}");
        let local = format!("{target}:{}", step.port);
        let actions = self.h.send(&peer, &local, bytes);
        self.push(actions);
    }
}

/// What the client's later datagrams have to carry that only this run of the responder knows.
#[derive(Default)]
pub struct Learned {
    /// Captured responder SPI to the engine's.
    spis: Vec<([u8; 8], [u8; 8])>,
    /// Captured cookie to the engine's.
    cookies: Vec<(Vec<u8>, Vec<u8>)>,
}

fn cookie_of(d: &[u8]) -> Option<Vec<u8>> {
    let h = head(d)?;
    if h.version != 0x20 {
        return None;
    }
    payloads(h.next, d.get(28..)?)
        .into_iter()
        .find(|(t, _, b)| *t == 41 && b.get(2..4) == Some(&[0x40, 0x06]))
        .and_then(|(_, _, b)| b.get(4..).map(<[u8]>::to_vec))
}

impl Learned {
    pub fn learn(&mut self, captured: &[u8], engine: &[u8]) {
        if let (Some(c), Some(e)) = (head(captured), head(engine))
            && c.r_spi != [0; 8]
            && e.r_spi != [0; 8]
        {
            self.spis.push((c.r_spi, e.r_spi));
        }
        if let (Some(c), Some(e)) = (cookie_of(captured), cookie_of(engine)) {
            self.cookies.push((c, e));
        }
    }

    /// The cookie the client would have sent to this responder: the same variation (nothing,
    /// bytes changed, cut short, extended) of the cookie this responder gave.
    fn translate(&self, sent: &[u8]) -> Option<Vec<u8>> {
        for (c, e) in self.cookies.iter().rev() {
            if sent == c.as_slice() {
                return Some(e.clone());
            }
        }
        for (c, e) in self.cookies.iter().rev() {
            if sent.len() >= 4 && sent.len() < c.len() && c.starts_with(sent) {
                return Some(e[..sent.len()].to_vec());
            }
            if sent.len() > c.len() && sent.starts_with(c) {
                return Some([e.as_slice(), &sent[c.len()..]].concat());
            }
            let differ = sent.iter().zip(c).filter(|(a, b)| a != b).count();
            if sent.len() == c.len() && differ <= 4 {
                return Some(
                    sent.iter()
                        .zip(c)
                        .zip(e)
                        .map(|((s, c), e)| e ^ s ^ c)
                        .collect(),
                );
            }
        }
        None
    }

    /// The captured client datagram, addressed to this responder. `marker` is the length of
    /// the non-ESP marker before the IKE header.
    pub fn rewrite(&self, wire: &[u8], marker: usize) -> Vec<u8> {
        let (front, ike) = wire.split_at(marker.min(wire.len()));
        let rewritten = self.rewrite_ike(ike);
        [front, rewritten.as_slice()].concat()
    }

    fn rewrite_ike(&self, d: &[u8]) -> Vec<u8> {
        let mut d = d.to_vec();
        let Some(h) = head(&d) else {
            return d;
        };
        if let Some((_, e)) = self.spis.iter().rev().find(|(c, _)| *c == h.r_spi) {
            d[8..16].copy_from_slice(e);
        }
        if h.version != 0x20 || h.next == 46 {
            return d;
        }
        // Find the cookie notification and replace its data, keeping the lengths honest.
        let mut next = h.next;
        let mut at = 28;
        while next != 0 && at + 4 <= d.len() {
            let len = usize::from(u16::from_be_bytes([d[at + 2], d[at + 3]]));
            if len < 4 || at + len > d.len() {
                break;
            }
            if next == 41 && len >= 8 && d[at + 6..at + 8] == [0x40, 0x06] {
                if let Some(new) = self.translate(&d[at + 8..at + len]) {
                    let new_len = u16::try_from(8 + new.len()).expect("cookie length");
                    let old_total = d.len();
                    d.splice(at + 8..at + len, new);
                    d[at + 2..at + 4].copy_from_slice(&new_len.to_be_bytes());
                    if usize::try_from(h.length) == Ok(old_total) {
                        let total = u32::try_from(d.len()).expect("length");
                        d[24..28].copy_from_slice(&total.to_be_bytes());
                    }
                }
                break;
            }
            next = d[at];
            at += len;
        }
        d
    }
}

/// Sends the client's datagrams of `s` in order, the `at`-th of them changed by `change` once
/// the SPIs and cookie of this run are in, then lets two minutes pass. Returns the state the
/// responder is left with.
pub fn feed_changed(
    s: &Scenario,
    seed: u64,
    at: usize,
    change: impl Fn(Vec<u8>) -> Vec<u8>,
) -> StateSizes {
    let mut engine = Engine::new(persona_for(&s.target), seed);
    engine.lenient = true;
    let mut learned = Learned::default();
    let sends = s.steps.iter().filter(|x| x.send).count().max(1);
    let mut sent = 0;
    for step in &s.steps {
        engine.until(step.t_ms);
        if step.send {
            let marker = if step.port == 4500 && step.bytes.starts_with(&[0; 4]) {
                4
            } else {
                0
            };
            let mut bytes = learned.rewrite(&step.bytes, marker);
            if sent == at % sends {
                bytes = change(bytes);
            }
            sent += 1;
            engine.send(
                step,
                &s.target,
                40_000 + u16::from(step.port == 4500),
                &bytes,
            );
        } else if let Some(got) = engine.out.pop_front() {
            let skip = if step.port == 4500 { 4 } else { 0 };
            if let (Some(c), Some(e)) = (step.bytes.get(skip..), got.bytes.get(skip..)) {
                learned.learn(c, e);
            }
        }
    }
    engine.until(s.steps.last().map_or(0.0, |x| x.t_ms) + 120_000.0);
    engine.h.r.state_sizes()
}

/// Captured and engine times may differ by this much: the capture's clock ran in the client.
const JITTER_MS: f64 = 100.0;

/// Replays a scenario whose client datagrams need nothing but the SPIs and cookies of this
/// run, and returns what differs.
pub fn replay(s: &Scenario, seed: u64) -> Vec<String> {
    replay_on(&mut Engine::new(persona_for(&s.target), seed), s, 0.0)
}

/// As [`replay`] on a responder that has seen other scenarios, whose clock is at `from_ms`.
pub fn replay_on(engine: &mut Engine, s: &Scenario, from_ms: f64) -> Vec<String> {
    let mut learned = Learned::default();
    let mut problems = Vec::new();
    let mut requests: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut sends = 0u16;
    for (i, step) in s.steps.iter().enumerate() {
        let t_ms = from_ms + step.t_ms;
        let name = format!(
            "{}/{} step {i} ({:.0} ms {})",
            s.group, s.id, step.t_ms, step.note
        );
        if step.send {
            engine.until(t_ms);
            let marker = if step.port == 4500 && step.bytes.starts_with(&[0; 4]) {
                4
            } else {
                0
            };
            let bytes = learned.rewrite(&step.bytes, marker);
            // One socket per destination port, except where the scenario opens another.
            let sport = if step.note.contains("another port") {
                40_002
            } else {
                40_000 + u16::from(step.port == 4500)
            };
            sends += 1;
            requests.push((step.bytes.clone(), bytes.clone()));
            engine.send(step, &s.target, sport, &bytes);
            continue;
        }
        engine.until(t_ms + JITTER_MS);
        let Some(got) = engine.out.pop_front() else {
            problems.push(format!("{name}: the engine sent nothing"));
            continue;
        };
        if (got.t_ms - t_ms).abs() > JITTER_MS {
            problems.push(format!(
                "{name}: sent at {:.0} ms, the reference at {t_ms:.0} ms",
                got.t_ms
            ));
        }
        // The request this answers: the last one with the same initiator SPI.
        let skip_of = |port: u16| if port == 4500 { 4 } else { 0 };
        let spi = head(&step.bytes[skip_of(step.port)..]).map(|h: Head| h.i_spi);
        let (captured_q, engine_q) = requests
            .iter()
            .rev()
            .find(|(c, _)| head(&c[skip_of(step.port)..]).map(|h| h.i_spi) == spi)
            .or_else(|| requests.last())
            .expect("a reply follows a request");
        // Behind the NAT-T port every datagram carries the non-ESP marker.
        let skip = if step.port == 4500 { 4 } else { 0 };
        if got.bytes.get(..skip) != step.bytes.get(..skip) {
            problems.push(format!("{name}: non-ESP marker differs"));
            continue;
        }
        let want = shape(&step.bytes[skip..], &captured_q[skip..]);
        let have = shape(&got.bytes[skip..], &engine_q[skip..]);
        if want != have {
            problems.push(format!(
                "{name}:\n  reference {want:?}\n  engine    {have:?}"
            ));
        }
        learned.learn(&step.bytes[skip..], &got.bytes[skip..]);
    }
    assert!(sends > 0, "{}/{} sends nothing", s.group, s.id);
    let end = s.steps.last().map_or(0.0, |x| x.t_ms);
    engine.until(from_ms + end + 2.0 * JITTER_MS);
    for extra in engine.out.drain(..) {
        problems.push(format!(
            "{}/{}: the engine sent {} more bytes at {:.0} ms: {:?}",
            s.group,
            s.id,
            extra.bytes.len(),
            extra.t_ms,
            head(&extra.bytes)
        ));
    }
    problems
}
