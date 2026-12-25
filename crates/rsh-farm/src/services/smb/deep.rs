//! Shares whose trees are too deep for a worker thread's stack.
//!
//! `rsh-vfs` walks a directory tree by recursion, so how deep a client may build one is
//! bounded by the stack of the thread that reads, copies or frees it. A persona that takes
//! paths as long as the captured server does reaches 2 049 levels, about 1.7 MiB of stack in
//! an unoptimised build, where a worker thread has 2 MiB for everything. Overflowing it ends
//! the whole node, so the sessions of such a decoy run on threads of their own with
//! [`STACK`] bytes each, and its filesystems are freed on one.

use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::OnceLock;

use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

/// Stack of the threads that work on deep trees.
pub const STACK: usize = 8 << 20;

/// The runtime the sessions of deep shares run on, started by the first build that needs it
/// and kept for the life of the process.
pub fn runtime() -> Result<&'static Runtime, String> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let threads = std::thread::available_parallelism()
                .map_or(2, NonZeroUsize::get)
                .clamp(2, 8);
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(threads)
                .thread_name("smb-deep")
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start the threads of deep shares: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Aborts the task when the caller gives up on it.
struct Aborted<T>(JoinHandle<T>);

impl<T> Drop for Aborted<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `session` on `runtime`; it ends with the returned future. `None` if the runtime
/// dropped it, which it does only when the process goes down.
pub async fn run<F>(runtime: &Runtime, session: F) -> Option<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut task = Aborted(runtime.spawn(session));
    match (&mut task.0).await {
        Ok(output) => Some(output),
        Err(e) => match e.try_into_panic() {
            // The caller sees a panic as if the session had run in its own task.
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(_) => None,
        },
    }
}

/// Drops `value` on a thread with a deep stack, and waits until that is done.
pub fn free<T: Send + 'static>(value: T) {
    let thread = std::thread::Builder::new()
        .name("smb-free".into())
        .stack_size(STACK)
        .spawn(move || drop(value));
    match thread {
        Ok(t) => {
            if t.join().is_err() {
                tracing::error!("freeing a deep share panicked");
            }
        }
        Err(e) => tracing::error!(error = %e, "no thread to free a deep share on"),
    }
}
