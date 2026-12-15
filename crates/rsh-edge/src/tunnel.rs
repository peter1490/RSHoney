//! One WireGuard tunnel, driven sans-IO on top of boringtun's `noise::Tunn`.
//!
//! boringtun provides the protocol: Noise IK handshake, transport encryption, replay window,
//! cookies, rekey after 120 s, session expiry after 180 s, keepalives. This wrapper adds what
//! RSHoney needs around it:
//!
//! * **direction** — the sensor end ([`Role::Initiator`]) always initiates; a handshake
//!   initiation arriving at a sensor is dropped before boringtun sees it, and every
//!   handshake initiation boringtun would emit at the hub end ([`Role::Responder`]) is
//!   suppressed. The hub therefore never sends a single byte to an address that has not just
//!   completed (or is completing) an authenticated handshake with a known key;
//! * **no hidden queue** — boringtun queues up to 256 packets when asked to send without a
//!   session and flushes them later; that would delay attacker packets by an unbounded time.
//!   The wrapper only calls `encapsulate` when a session is up and reports
//!   [`SendError::NotUp`] otherwise, so queueing policy stays with the caller;
//! * **state and liveness** — [`TunnelState`] with explicit transitions, a liveness timeout
//!   on authenticated receive, and reconnection with bounded, jittered back-off for the
//!   initiator;
//! * **counters**, and panic-free buffer handling (boringtun panics when its output buffer is
//!   too small; sizes are checked first).
//!
//! Time: boringtun reads its own monotonic clock internally (it cannot take
//! [`rsh_base::Env`]); the wrapper's own timers (liveness, retry) use the `now` the caller
//! passes, which comes from `Env::monotonic`.

use std::net::SocketAddr;
use std::time::Duration;

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use serde::{Deserialize, Serialize};

use crate::keys::{PrivateKey, PublicKey};

/// Bytes boringtun adds to every transport packet (16-byte header, 16-byte tag; no padding).
pub const WG_DATA_OVERHEAD: usize = 32;
/// Largest inner packet the wrapper accepts (an IP packet cannot be longer).
pub const MAX_INNER: usize = 65_535;
/// Size of the scratch buffer the caller provides.
pub const SCRATCH_LEN: usize = MAX_INNER + WG_DATA_OVERHEAD + 64;

const MSG_HANDSHAKE_INIT: u32 = 1;
const MSG_HANDSHAKE_RESP: u32 = 2;
const MSG_COOKIE: u32 = 3;
const MSG_DATA: u32 = 4;

/// Which end of the tunnel this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Sensor: initiates, never accepts an initiation.
    Initiator,
    /// Hub: answers, never initiates.
    Responder,
}

/// Observable state of a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    /// Nothing attempted yet.
    Idle,
    /// Initiator: handshake sent, no response yet.
    Handshaking,
    /// A session is established and authenticated traffic arrived recently.
    Up,
    /// The session expired or the peer went silent; the initiator retries.
    Down,
}

/// Tunnel counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCounters {
    pub datagrams_out: u64,
    pub datagrams_in: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub handshakes_sent: u64,
    pub handshakes_completed: u64,
    /// Datagrams that failed authentication (bad MAC, tag, key, index, timestamp).
    pub auth_failures: u64,
    /// Datagrams refused by the replay window (duplicate or too old counter).
    pub replays: u64,
    /// Handshake initiations received by an initiator (dropped).
    pub unexpected_handshakes: u64,
    /// Handshake initiations boringtun wanted to send from a responder (suppressed).
    pub suppressed_initiations: u64,
    /// Handshakes refused because the rate limiter reported load.
    pub under_load: u64,
}

/// Timing options of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionOptions {
    /// Initiator: persistent keepalive interval (seconds), `None` for none.
    pub persistent_keepalive: Option<u16>,
    /// Up → Down when no authenticated datagram arrived for this long.
    pub dead_after: Duration,
    /// Initiator: first reconnection delay after the tunnel goes down.
    pub retry_min: Duration,
    /// Initiator: longest reconnection delay.
    pub retry_max: Duration,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            persistent_keepalive: Some(10),
            dead_after: Duration::from_secs(35),
            retry_min: Duration::from_secs(1),
            retry_max: Duration::from_secs(30),
        }
    }
}

/// Output of a session step: borrowed bytes the caller acts on immediately.
#[derive(Debug)]
pub enum Emit<'a> {
    /// Send this datagram to the peer.
    Network(&'a [u8]),
    /// A decrypted inner packet from the peer.
    Packet(&'a [u8]),
}

/// Why a packet could not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    #[error("tunnel is not up")]
    NotUp,
    #[error("packet of {0} bytes is larger than the tunnel accepts")]
    TooLarge(usize),
    #[error("scratch buffer smaller than SCRATCH_LEN")]
    Scratch,
    #[error("tunnel library error")]
    Library,
}

/// What happened to an incoming datagram.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// The datagram authenticated (handshake or transport data): the sender's address is the
    /// peer's current endpoint (WireGuard roaming).
    pub authenticated: bool,
    /// Inner packets delivered.
    pub packets: usize,
    /// The state changed because of this datagram.
    pub changed: Option<TunnelState>,
}

fn msg_type(datagram: &[u8]) -> Option<u32> {
    datagram.first_chunk::<4>().map(|b| u32::from_le_bytes(*b))
}

/// One WireGuard tunnel.
pub struct TunnelSession {
    tunn: Tunn,
    role: Role,
    state: TunnelState,
    opts: SessionOptions,
    last_auth_rx: Option<Duration>,
    retry_at: Option<Duration>,
    retry_delay: Duration,
    counters: TunnelCounters,
}

impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSession")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl TunnelSession {
    /// A session between `local` and `peer`. `index` (24 bits) prefixes the session indices
    /// this end allocates, so that a hub can route transport datagrams by `receiver >> 8`.
    pub fn new(
        role: Role,
        local: &PrivateKey,
        peer: &PublicKey,
        preshared: Option<[u8; 32]>,
        index: u32,
        opts: SessionOptions,
    ) -> Self {
        let keepalive = match role {
            Role::Initiator => opts.persistent_keepalive,
            Role::Responder => None,
        };
        let tunn = Tunn::new(
            local.to_static_secret(),
            peer.to_x25519(),
            preshared,
            keepalive,
            index & 0x00ff_ffff,
            None,
        );
        Self {
            tunn,
            role,
            state: TunnelState::Idle,
            opts,
            last_auth_rx: None,
            retry_at: None,
            retry_delay: opts.retry_min,
            counters: TunnelCounters::default(),
        }
    }

    /// Current state.
    pub fn state(&self) -> TunnelState {
        self.state
    }

    /// Role of this end.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Counters.
    pub fn counters(&self) -> &TunnelCounters {
        &self.counters
    }

    /// Time of the last authenticated datagram.
    pub fn last_authenticated(&self) -> Option<Duration> {
        self.last_auth_rx
    }

    /// Largest inner packet this session can encapsulate into `scratch`.
    pub fn max_inner(scratch: &[u8]) -> usize {
        scratch
            .len()
            .saturating_sub(WG_DATA_OVERHEAD)
            .min(MAX_INNER)
    }

    fn set_state(&mut self, s: TunnelState) -> Option<TunnelState> {
        if self.state == s {
            None
        } else {
            self.state = s;
            Some(s)
        }
    }

    /// Initiator: starts a handshake (no-op for a responder or when one is in flight).
    /// `force` sends a fresh initiation even if one is in progress (used for rekey on demand
    /// and recovery after the peer went silent).
    pub fn connect(
        &mut self,
        force: bool,
        scratch: &mut [u8],
        emit: &mut dyn FnMut(Emit<'_>),
    ) -> Option<TunnelState> {
        if self.role != Role::Initiator || scratch.len() < SCRATCH_LEN {
            return None;
        }
        match self.tunn.format_handshake_initiation(scratch, force) {
            TunnResult::WriteToNetwork(d) => {
                self.counters.handshakes_sent += 1;
                self.counters.datagrams_out += 1;
                emit(Emit::Network(d));
                if self.state != TunnelState::Up {
                    return self.set_state(TunnelState::Handshaking);
                }
                None
            }
            _ => None,
        }
    }

    /// Encrypts `packet` for the peer. Only when the tunnel is up; never queues.
    pub fn encapsulate(
        &mut self,
        packet: &[u8],
        scratch: &mut [u8],
        emit: &mut dyn FnMut(Emit<'_>),
    ) -> Result<(), SendError> {
        if self.state != TunnelState::Up {
            return Err(SendError::NotUp);
        }
        if scratch.len() < SCRATCH_LEN {
            return Err(SendError::Scratch);
        }
        if packet.len() > Self::max_inner(scratch) {
            return Err(SendError::TooLarge(packet.len()));
        }
        let role = self.role;
        match self.tunn.encapsulate(packet, scratch) {
            TunnResult::WriteToNetwork(d) => {
                if role == Role::Responder && msg_type(d) == Some(MSG_HANDSHAKE_INIT) {
                    // boringtun had no session and wants to initiate: the hub never does.
                    self.counters.suppressed_initiations += 1;
                    return Err(SendError::NotUp);
                }
                if msg_type(d) == Some(MSG_HANDSHAKE_INIT) {
                    // Initiator without a session: the packet went to boringtun's queue.
                    self.counters.handshakes_sent += 1;
                    self.counters.datagrams_out += 1;
                    emit(Emit::Network(d));
                    return Err(SendError::NotUp);
                }
                self.counters.datagrams_out += 1;
                self.counters.packets_out += 1;
                self.counters.bytes_out += packet.len() as u64;
                emit(Emit::Network(d));
                Ok(())
            }
            TunnResult::Done => Err(SendError::NotUp),
            _ => Err(SendError::Library),
        }
    }

    /// Processes one datagram from the peer at monotonic time `now`.
    pub fn decapsulate(
        &mut self,
        now: Duration,
        datagram: &[u8],
        scratch: &mut [u8],
        emit: &mut dyn FnMut(Emit<'_>),
    ) -> Received {
        let mut out = Received::default();
        if scratch.len() < SCRATCH_LEN || datagram.len() > scratch.len() {
            self.counters.auth_failures += 1;
            return out;
        }
        self.counters.datagrams_in += 1;
        let kind = msg_type(datagram);
        if self.role == Role::Initiator && kind == Some(MSG_HANDSHAKE_INIT) {
            self.counters.unexpected_handshakes += 1;
            return out;
        }
        if self.role == Role::Responder && matches!(kind, Some(MSG_HANDSHAKE_RESP | MSG_COOKIE)) {
            // The hub never initiates, so it never expects a response or a cookie.
            self.counters.auth_failures += 1;
            return out;
        }
        let role = self.role;
        let mut first = true;
        loop {
            let input: &[u8] = if first { datagram } else { &[] };
            let result = self.tunn.decapsulate(None, input, scratch);
            match result {
                TunnResult::Done => {
                    if first && matches!(kind, Some(MSG_DATA | MSG_COOKIE)) {
                        out.authenticated = true;
                    }
                    break;
                }
                TunnResult::WriteToNetwork(d) => {
                    if first {
                        out.authenticated = true;
                        if kind == Some(MSG_HANDSHAKE_RESP) || kind == Some(MSG_HANDSHAKE_INIT) {
                            self.counters.handshakes_completed += 1;
                        }
                    }
                    if role == Role::Responder && msg_type(d) == Some(MSG_HANDSHAKE_INIT) {
                        self.counters.suppressed_initiations += 1;
                    } else {
                        self.counters.datagrams_out += 1;
                        emit(Emit::Network(d));
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    out.authenticated = true;
                    out.packets += 1;
                    self.counters.packets_in += 1;
                    self.counters.bytes_in += p.len() as u64;
                    emit(Emit::Packet(p));
                }
                TunnResult::Err(e) => {
                    if first {
                        match e {
                            WireGuardError::DuplicateCounter | WireGuardError::InvalidCounter => {
                                self.counters.replays += 1;
                            }
                            WireGuardError::UnderLoad => self.counters.under_load += 1,
                            _ => self.counters.auth_failures += 1,
                        }
                    }
                    break;
                }
            }
            first = false;
        }
        if out.authenticated {
            self.last_auth_rx = Some(now);
            let becomes_up = match role {
                // A response completes our handshake; any authenticated data confirms it.
                Role::Initiator => {
                    kind == Some(MSG_HANDSHAKE_RESP) || self.state == TunnelState::Up
                }
                // Up only once the initiator proved it holds the new keys (first data).
                Role::Responder => kind == Some(MSG_DATA) || self.state == TunnelState::Up,
            };
            if becomes_up {
                self.retry_delay = self.opts.retry_min;
                self.retry_at = None;
                out.changed = self.set_state(TunnelState::Up);
            }
        }
        out
    }

    /// Drives timers at monotonic time `now`: keepalives, rekey, retransmission, expiry,
    /// liveness, reconnection. `jitter` (0..=1000, per mille) spreads reconnection attempts.
    pub fn tick(
        &mut self,
        now: Duration,
        jitter: u16,
        scratch: &mut [u8],
        emit: &mut dyn FnMut(Emit<'_>),
    ) -> Option<TunnelState> {
        if scratch.len() < SCRATCH_LEN {
            return None;
        }
        let mut changed = None;
        let role = self.role;
        match self.tunn.update_timers(scratch) {
            TunnResult::WriteToNetwork(d) => {
                if role == Role::Responder && msg_type(d) == Some(MSG_HANDSHAKE_INIT) {
                    self.counters.suppressed_initiations += 1;
                } else {
                    if msg_type(d) == Some(MSG_HANDSHAKE_INIT) {
                        self.counters.handshakes_sent += 1;
                    }
                    self.counters.datagrams_out += 1;
                    emit(Emit::Network(d));
                }
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                if matches!(self.state, TunnelState::Up | TunnelState::Handshaking) {
                    changed = self.go_down(now, jitter);
                }
            }
            _ => {}
        }
        if self.state == TunnelState::Up
            && self
                .last_auth_rx
                .is_none_or(|t| now.saturating_sub(t) > self.opts.dead_after)
        {
            changed = self.go_down(now, jitter);
        }
        if role == Role::Initiator
            && matches!(self.state, TunnelState::Down | TunnelState::Idle)
            && self.retry_at.is_none_or(|t| now >= t)
        {
            let force = self.state == TunnelState::Down;
            // A loss of the tunnel in this same tick is the transition worth reporting.
            let connecting = self.connect(force, scratch, emit);
            changed = changed.or(connecting);
            // Next attempt only if this one does not complete in time.
            self.retry_at = Some(now.saturating_add(self.retry_delay));
        }
        changed
    }

    fn go_down(&mut self, now: Duration, jitter: u16) -> Option<TunnelState> {
        if self.state == TunnelState::Up {
            // A tunnel that was working is retried at once; back-off applies to failures.
            self.retry_at = Some(now);
        } else {
            let base = self.retry_delay;
            let extra = base.mul_f64(f64::from(jitter.min(1000)) / 1000.0);
            self.retry_at = Some(now.saturating_add(base / 2).saturating_add(extra / 2));
            self.retry_delay = base.saturating_mul(2).min(self.opts.retry_max);
        }
        self.set_state(TunnelState::Down)
    }

    /// Hub: forget the session (revocation). The peer can no longer pass traffic.
    pub fn close(&mut self) {
        self.state = TunnelState::Down;
        self.last_auth_rx = None;
        self.retry_at = None;
    }
}

/// Reads the receiver index of a transport, response or cookie datagram (the hub routes on
/// `receiver >> 8`). `None` for an initiation or garbage.
pub fn receiver_index(datagram: &[u8]) -> Option<u32> {
    match msg_type(datagram)? {
        MSG_DATA | MSG_COOKIE => datagram
            .get(4..8)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes),
        MSG_HANDSHAKE_RESP => datagram
            .get(8..12)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes),
        _ => None,
    }
}

/// True when `datagram` is shaped like a handshake initiation (type 1, 148 bytes).
pub fn is_handshake_initiation(datagram: &[u8]) -> bool {
    msg_type(datagram) == Some(MSG_HANDSHAKE_INIT) && datagram.len() == 148
}

/// Peer address bookkeeping helper: returns `Some(old)` when `from` differs from `current`.
pub fn roamed(current: &mut Option<SocketAddr>, from: SocketAddr) -> Option<Option<SocketAddr>> {
    if *current == Some(from) {
        None
    } else {
        let old = current.replace(from);
        Some(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testpkt::v4;

    fn pair() -> (TunnelSession, TunnelSession) {
        let env = rsh_base::TestEnv::default();
        let sk = PrivateKey::generate(&env);
        let hk = PrivateKey::generate(&env);
        let s = TunnelSession::new(
            Role::Initiator,
            &sk,
            &hk.public_key(),
            None,
            1,
            SessionOptions::default(),
        );
        let h = TunnelSession::new(
            Role::Responder,
            &hk,
            &sk.public_key(),
            None,
            2,
            SessionOptions::default(),
        );
        (s, h)
    }

    fn collect(f: impl FnOnce(&mut dyn FnMut(Emit<'_>))) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut net = Vec::new();
        let mut pk = Vec::new();
        f(&mut |e| match e {
            Emit::Network(d) => net.push(d.to_vec()),
            Emit::Packet(p) => pk.push(p.to_vec()),
        });
        (net, pk)
    }

    #[test]
    fn handshake_states_and_direction() {
        let (mut s, mut h) = pair();
        let mut scratch = vec![0u8; SCRATCH_LEN];
        let now = Duration::from_secs(1);
        assert_eq!(s.state(), TunnelState::Idle);
        let (init, _) = collect(|e| {
            s.tick(now, 0, &mut scratch, e);
        });
        assert_eq!(init.len(), 1);
        assert!(is_handshake_initiation(&init[0]));
        assert_eq!(s.state(), TunnelState::Handshaking);
        // The hub cannot send before the handshake.
        let p = v4(
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            17,
            64,
            1,
            0,
            &[1, 2, 3],
        );
        assert_eq!(
            collect(|e| assert_eq!(h.encapsulate(&p, &mut scratch, e), Err(SendError::NotUp)))
                .0
                .len(),
            0
        );
        let (resp, _) = collect(|e| {
            h.decapsulate(now, &init[0], &mut scratch, e);
        });
        assert_eq!(resp.len(), 1);
        assert_eq!(
            h.state(),
            TunnelState::Idle,
            "hub waits for key confirmation"
        );
        // A sensor drops an initiation (the hub never initiates; this one is a replayed copy).
        let (nothing, _) = collect(|e| {
            s.decapsulate(now, &init[0], &mut scratch, e);
        });
        assert!(nothing.is_empty());
        assert_eq!(s.counters().unexpected_handshakes, 1);
        let (keepalive, _) = collect(|e| {
            let r = s.decapsulate(now, &resp[0], &mut scratch, e);
            assert_eq!(r.changed, Some(TunnelState::Up));
        });
        assert_eq!(keepalive.len(), 1);
        let r = h.decapsulate(now, &keepalive[0], &mut scratch, &mut |_| {});
        assert!(r.authenticated);
        assert_eq!(h.state(), TunnelState::Up);
        // Data both ways, byte-identical.
        let (d, _) = collect(|e| s.encapsulate(&p, &mut scratch, e).expect("sends"));
        let (_, got) = collect(|e| {
            h.decapsulate(now, &d[0], &mut scratch, e);
        });
        assert_eq!(got, vec![p.clone()]);
        // Replay of the same datagram is refused.
        let (_, again) = collect(|e| {
            h.decapsulate(now, &d[0], &mut scratch, e);
        });
        assert!(again.is_empty());
        assert_eq!(h.counters().replays, 1);
    }

    #[test]
    fn liveness_timeout_and_reconnect() {
        let (mut s, mut h) = pair();
        let mut scratch = vec![0u8; SCRATCH_LEN];
        let t0 = Duration::from_secs(1);
        let (init, _) = collect(|e| {
            s.tick(t0, 0, &mut scratch, e);
        });
        let (resp, _) = collect(|e| {
            h.decapsulate(t0, &init[0], &mut scratch, e);
        });
        s.decapsulate(t0, &resp[0], &mut scratch, &mut |_| {});
        assert_eq!(s.state(), TunnelState::Up);
        let late = t0 + Duration::from_secs(36);
        let (out, _) = collect(|e| {
            // The loss is what gets reported...
            assert_eq!(s.tick(late, 0, &mut scratch, e), Some(TunnelState::Down));
        });
        // ...and the session immediately re-initiated.
        assert_eq!(s.state(), TunnelState::Handshaking);
        assert!(out.iter().any(|d| is_handshake_initiation(d)));
    }

    #[test]
    fn garbage_never_panics() {
        let (mut s, mut h) = pair();
        let mut scratch = vec![0u8; SCRATCH_LEN];
        for len in [0usize, 1, 3, 4, 16, 31, 32, 92, 148, 2000] {
            let mut d = vec![0u8; len];
            for t in 0u8..6 {
                if let Some(b) = d.first_mut() {
                    *b = t;
                }
                s.decapsulate(Duration::ZERO, &d, &mut scratch, &mut |_| {});
                h.decapsulate(Duration::ZERO, &d, &mut scratch, &mut |_| {});
            }
        }
        // Small scratch buffers are refused, never a panic inside boringtun.
        let mut small = vec![0u8; 10];
        assert_eq!(
            h.encapsulate(&[0u8; 100], &mut small, &mut |_| {}),
            Err(SendError::NotUp)
        );
        assert!(receiver_index(&[4, 0, 0, 0, 1, 2, 3, 4]).is_some());
        assert!(receiver_index(&[1, 0, 0, 0]).is_none());
    }
}
