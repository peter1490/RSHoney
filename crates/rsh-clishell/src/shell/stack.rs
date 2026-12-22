//! How much of the thread's stack an execution is using, so that recursion can be refused
//! before it overflows. A count of nested calls does not bound it alone: the frames of the
//! interpreters differ, and one of them (`awk`) can recurse at the bottom of another.
//!
//! The mark is taken again each time the execution is polled, so it holds on whichever
//! thread runs it.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

thread_local! {
    static BASE: Cell<usize> = const { Cell::new(0) };
}

/// The address of the stack's top, near enough.
#[inline(never)]
fn mark() -> usize {
    let here = 0u8;
    std::ptr::from_ref(std::hint::black_box(&here)).addr()
}

/// Bytes of stack used since the current poll of the execution began; 0 outside one.
pub(super) fn used() -> usize {
    match BASE.with(Cell::get) {
        0 => 0,
        base => base.saturating_sub(mark()),
    }
}

/// An execution whose stack use [`used`] reports.
pub(super) struct Measured<F>(pub F);

impl<F: Future + Unpin> Future for Measured<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let outer = BASE.with(|b| b.replace(mark()));
        let r = Pin::new(&mut self.0).poll(cx);
        BASE.with(|b| b.set(outer));
        r
    }
}
