//! Shared test helpers: the delivery-semantics suite run against every backend, a NATS
//! container harness, and a fault-injecting publisher.
#![allow(dead_code)]

pub mod docker;
pub mod suite;

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rsh_bus::{BusError, BusEvent, BusObserver, OutboundMessage, PublishAck, Publisher};

/// Records every event.
#[derive(Default)]
pub struct Recorder {
    pub events: Mutex<Vec<BusEvent>>,
}

impl BusObserver for Recorder {
    fn on_event(&self, event: &BusEvent) {
        self.events.lock().push(event.clone());
    }
}

impl Recorder {
    pub fn count(&self, f: impl Fn(&BusEvent) -> bool) -> usize {
        self.events.lock().iter().filter(|e| f(e)).count()
    }
}

/// Behaviour of a [`Flaky`] publisher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Up = 0,
    Down = 1,
    Hang = 2,
}

/// Wraps a publisher and fails or hangs on command.
pub struct Flaky<P> {
    pub inner: P,
    mode: AtomicU8,
    pub calls: AtomicU64,
}

impl<P> Flaky<P> {
    pub fn new(inner: P, mode: Mode) -> Self {
        Self {
            inner,
            mode: AtomicU8::new(mode as u8),
            calls: AtomicU64::new(0),
        }
    }
    pub fn set(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::SeqCst);
    }
    fn mode(&self) -> Mode {
        match self.mode.load(Ordering::SeqCst) {
            0 => Mode::Up,
            1 => Mode::Down,
            _ => Mode::Hang,
        }
    }
}

#[async_trait]
impl<P: Publisher> Publisher for Flaky<P> {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match self.mode() {
            Mode::Up => self.inner.publish(msg).await,
            Mode::Down => Err(BusError::Disconnected),
            Mode::Hang => {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Err(BusError::Timeout("hang".into()))
            }
        }
    }

    fn is_connected(&self) -> bool {
        self.mode() == Mode::Up
    }
}

/// Polls `cond` every 10 ms until it holds or `timeout` elapses.
pub async fn wait_for(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
