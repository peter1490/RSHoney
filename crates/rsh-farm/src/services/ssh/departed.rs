//! Command lines whose client leaves while they run. Without a terminal the reference finishes
//! what it was given, so such a command line goes on, told that nobody is there, and the
//! connection waits for it before it saves what it did. With a terminal it is hung up: stopped.
//!
//! What runs on is bounded by the command line's own budgets (work, commands, fetches) and by
//! the time the descriptor gives it (`capture.client_gone_ms`).

use std::future::Future;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::shell::RunEnd;

/// How a command line that may outlive its client learns that it has, and for how long it
/// may go on from then.
#[derive(Clone, Debug)]
pub struct Gone {
    /// Reads true once the client has left.
    pub left: watch::Receiver<bool>,
    /// The time the command line has from then.
    pub within: Duration,
}

impl Gone {
    /// Resolves when the client has been gone for [`Gone::within`].
    pub(crate) async fn overstayed(gone: Option<Gone>) {
        let Some(Gone { mut left, within }) = gone else {
            return std::future::pending().await;
        };
        // A sender dropped without the signal says nothing.
        let told = left.wait_for(|gone| *gone).await.is_ok();
        if !told {
            return std::future::pending().await;
        }
        tokio::time::sleep(within).await;
    }
}

type Line = JoinHandle<Result<RunEnd, String>>;

/// The command lines of one connection that went on after their channel. Dropping it stops
/// them.
#[derive(Debug, Default)]
pub struct Departed(Mutex<Vec<Line>>);

/// The task of one command line while its channel waits for it.
struct Watched<'a> {
    task: Option<Line>,
    gone: watch::Sender<bool>,
    outlives: bool,
    departed: &'a Departed,
}

impl Drop for Watched<'_> {
    fn drop(&mut self) {
        let Some(task) = self.task.take() else {
            return;
        };
        if self.outlives {
            self.gone.send_replace(true);
            let mut running = self.departed.0.lock();
            running.retain(|t| !t.is_finished());
            running.push(task);
        } else {
            task.abort();
        }
    }
}

impl Departed {
    /// Runs the command line `line` builds on a task of its own and waits for it: the command
    /// line runs at the bottom of a long chain of futures and starts there on a fresh stack.
    ///
    /// Dropping the returned future says that the channel is gone. With `within` (no
    /// terminal) the command line is then told and goes on for that long at most; without, it
    /// is aborted.
    pub async fn run<F>(
        &self,
        within: Option<Duration>,
        line: impl FnOnce(Option<Gone>) -> F,
    ) -> Result<RunEnd, String>
    where
        F: Future<Output = Result<RunEnd, String>> + Send + 'static,
    {
        let (gone, left) = watch::channel(false);
        let task = tokio::spawn(line(within.map(|within| Gone { left, within })));
        let mut watched = Watched {
            task: Some(task),
            gone,
            outlives: within.is_some(),
            departed: self,
        };
        let Some(task) = watched.task.as_mut() else {
            return Err("the command line did not start".to_owned());
        };
        let end = task.await;
        watched.task = None;
        end.map_err(|e| {
            if e.is_panic() {
                "the command line panicked".to_owned()
            } else {
                "the command line was aborted".to_owned()
            }
        })?
    }

    /// Waits for the command lines still running, for `within` at most in all, then stops
    /// what is left. Call once no channel is waiting for one.
    pub async fn finish(&self, within: Duration) {
        let running = std::mem::take(&mut *self.0.lock());
        let deadline = Instant::now() + within;
        for mut task in running {
            let ended = match tokio::time::timeout_at(deadline, &mut task).await {
                Ok(ended) => ended,
                Err(_) => {
                    task.abort();
                    task.await
                }
            };
            if ended.is_err_and(|e| e.is_panic()) {
                tracing::error!("a command line panicked after its client had left");
            }
        }
    }
}

impl Drop for Departed {
    fn drop(&mut self) {
        for task in self.0.get_mut().drain(..) {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A command line that records whether it ran to its end, after `work` of waiting it
    /// cannot skip.
    fn line(
        done: Arc<AtomicBool>,
        work: Duration,
    ) -> impl FnOnce(Option<Gone>) -> futures::future::BoxFuture<'static, Result<RunEnd, String>>
    {
        move |gone| {
            Box::pin(async move {
                tokio::select! {
                    () = tokio::time::sleep(work) => done.store(true, Ordering::Release),
                    () = Gone::overstayed(gone) => return Ok(RunEnd::Cancelled),
                }
                Ok(RunEnd::Done(Some(0)))
            })
        }
    }

    /// Starts a command line and drops the wait for it, as the engine does with a channel
    /// whose client left.
    async fn leave(
        departed: &Departed,
        within: Option<Duration>,
        work: Duration,
    ) -> Arc<AtomicBool> {
        let done = Arc::new(AtomicBool::new(false));
        let run = departed.run(within, line(done.clone(), work));
        let waited = tokio::time::timeout(Duration::from_millis(100), run).await;
        assert!(waited.is_err(), "still running when the channel goes");
        done
    }

    #[tokio::test(start_paused = true)]
    async fn what_outlives_its_client_ends_and_is_waited_for() {
        let departed = Departed::default();
        let second = Duration::from_secs(1);
        let runs_on = leave(&departed, Some(Duration::from_secs(5)), second).await;
        let hung_up = leave(&departed, None, second).await;
        let too_long = leave(&departed, Some(second), Duration::from_secs(3600)).await;
        departed.finish(Duration::from_secs(10)).await;
        assert!(runs_on.load(Ordering::Acquire), "it went on to its end");
        assert!(!hung_up.load(Ordering::Acquire), "a terminal hangs up");
        assert!(!too_long.load(Ordering::Acquire), "cut after its time");
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_connection_waits_no_longer_than_its_bound() {
        let departed = Departed::default();
        let hour = Duration::from_secs(3600);
        let done = leave(&departed, Some(hour), hour).await;
        let before = Instant::now();
        departed.finish(Duration::from_secs(2)).await;
        assert_eq!(before.elapsed(), Duration::from_secs(2));
        tokio::time::sleep(hour * 2).await;
        assert!(!done.load(Ordering::Acquire), "stopped, not left running");
    }

    #[tokio::test]
    async fn a_line_that_ends_while_waited_for_gives_its_result() {
        let departed = Departed::default();
        let done = Arc::new(AtomicBool::new(false));
        let end = departed
            .run(None, line(done.clone(), Duration::from_millis(1)))
            .await;
        assert_eq!(end, Ok(RunEnd::Done(Some(0))));
        assert!(departed.0.lock().is_empty());
    }
}
