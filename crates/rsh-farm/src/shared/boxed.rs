//! Events built on the heap.
//!
//! [`Event`] is large (about 14 KiB). A debug build keeps one stack slot for every temporary
//! of every branch, so a function that builds events by value in a `match` of forty arms has
//! a frame of megabytes: the SMB telemetry overflowed a 2 MiB tokio worker that way. A
//! service therefore holds a `Box<Event>` and builds it with these functions, which are never
//! inlined: the large temporaries live in their frames and are released on return.

use rsh_base::BoxFuture;
use rsh_core::event::{Event, Payload};

use crate::events::Emitter;

/// The event `build` makes, on the heap.
#[inline(never)]
pub fn boxed(build: impl FnOnce() -> Event) -> Box<Event> {
    Box::new(build())
}

/// [`Emitter::event`] on the heap.
#[inline(never)]
pub fn event(emitter: &Emitter, payload: Payload) -> Box<Event> {
    Box::new(emitter.event(payload))
}

/// [`Emitter::transaction_event`] on the heap.
#[inline(never)]
pub fn transaction_event(emitter: &Emitter, payload: Payload) -> Box<Event> {
    Box::new(emitter.transaction_event(payload))
}

/// [`Emitter::emit`] of a boxed event.
#[inline(never)]
pub fn emit(emitter: &Emitter, event: Box<Event>) -> BoxFuture<'_, ()> {
    emitter.emit(*event)
}
