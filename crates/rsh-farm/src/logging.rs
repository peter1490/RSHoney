//! The binary's log setup: JSON on stderr, filtered by `RUST_LOG` (default `info`), with some
//! targets capped whatever the configured level.
//!
//! The NATS client (`async_nats`) logs every message it reads, raw payload included, at trace
//! level, and the node's payloads carry captured credentials before the pipeline seals them.
//! [`CAPPED_LOG_TARGETS`] caps such targets at a level that never shows a frame. The cap is a
//! second, global filter: `RUST_LOG=async_nats=trace` or a more specific directive such as
//! `RUST_LOG=async_nats::connection=trace` cannot lift it.

use tracing::{Level, Metadata};
use tracing_subscriber::filter::{EnvFilter, FilterFn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

/// Targets capped whatever the configured level, with their most verbose allowed level.
/// `async_nats` traces every received message with its payload.
pub const CAPPED_LOG_TARGETS: &[(&str, Level)] = &[("async_nats", Level::INFO)];

/// Whether `meta` passes the caps of [`CAPPED_LOG_TARGETS`].
pub fn within_caps(meta: &Metadata<'_>) -> bool {
    let target = meta.target();
    for (capped, max) in CAPPED_LOG_TARGETS {
        let inside = target
            .strip_prefix(capped)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"));
        if inside {
            // `Level` orders verbosity: TRACE is the greatest.
            return *meta.level() <= *max;
        }
    }
    true
}

/// The global filter enforcing [`CAPPED_LOG_TARGETS`].
pub fn caps() -> FilterFn<fn(&Metadata<'_>) -> bool> {
    tracing_subscriber::filter::filter_fn(within_caps as fn(&Metadata<'_>) -> bool)
}

/// The level filter: `spec` (an `EnvFilter` directive string such as `RUST_LOG`), else `info`.
pub fn level_filter(spec: Option<&str>) -> EnvFilter {
    spec.and_then(|s| EnvFilter::try_new(s).ok())
        .unwrap_or_else(|| EnvFilter::new("info"))
}

/// The subscriber the binary installs: JSON lines to `writer`, `spec` as the level filter,
/// then the caps.
pub fn subscriber<W>(spec: Option<&str>, writer: W) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    tracing_subscriber::registry()
        .with(level_filter(spec))
        .with(caps())
        .with(tracing_subscriber::fmt::layer().json().with_writer(writer))
}

/// Installs [`subscriber`] with `RUST_LOG` on stderr (no-op when one is already installed).
pub fn init() {
    let spec = std::env::var("RUST_LOG").ok();
    let _ = tracing::subscriber::set_global_default(subscriber(spec.as_deref(), std::io::stderr));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(b);
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logged(spec: &str) -> String {
        let buf = Buf::default();
        let w = buf.clone();
        let sub = subscriber(Some(spec), move || w.clone());
        tracing::subscriber::with_default(sub, || {
            tracing::trace!(target: "async_nats::connection", op = "MSG payload: hunter2", "read operation completed");
            tracing::debug!(target: "async_nats", frame = "PUB hunter2", "sent");
            tracing::info!(target: "async_nats", "connected");
            tracing::trace!(target: "async_natsx", "not the capped crate");
            tracing::trace!(target: "rsh_farm::node", "farm trace line");
        });
        let bytes = buf.0.lock().map(|g| g.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn the_bus_client_never_logs_frames_even_at_trace() {
        for spec in [
            "trace",
            "async_nats=trace,trace",
            "async_nats::connection=trace,trace",
        ] {
            let text = logged(spec);
            assert!(!text.contains("hunter2"), "{spec}: {text}");
            assert!(text.contains("connected"), "{spec}: {text}");
            assert!(text.contains("farm trace line"), "{spec}: {text}");
            assert!(text.contains("not the capped crate"), "{spec}: {text}");
        }
    }

    #[test]
    fn the_default_level_is_info() {
        let buf = Buf::default();
        let w = buf.clone();
        let sub = subscriber(None, move || w.clone());
        tracing::subscriber::with_default(sub, || {
            tracing::debug!(target: "rsh_farm::node", "hidden debug");
            tracing::info!(target: "rsh_farm::node", "shown info");
        });
        let text = String::from_utf8_lossy(&buf.0.lock().map(|g| g.clone()).unwrap_or_default())
            .into_owned();
        assert!(text.contains("shown info"), "{text}");
        assert!(!text.contains("hidden debug"), "{text}");
    }
}
