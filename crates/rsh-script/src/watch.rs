//! Hot reload: a directory of modules polled for changes.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::LoadError;
use crate::host::ScriptHost;
use crate::module::{ModuleInfo, ModuleSet};

/// What a [`DirWatcher`] did last.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchStatus {
    /// Successful installs since the watcher started (the first one included).
    pub reloads: u64,
    /// Why the last attempt failed, if it did; the previous set then stays active.
    pub last_error: Option<String>,
    /// The modules of the last successful install.
    pub modules: Vec<ModuleInfo>,
}

/// Polls a module directory ([`ModuleSet::from_dir`]) and installs it again, all or nothing,
/// when its `*.wasm` or `*.wasm.sig` files change (name, size or modification time), once the
/// change has held for one polling interval (a file still being written is not loaded).
/// A directory that fails to load leaves the previous set active and is retried when it
/// changes again. Stops when dropped, or when the host is dropped.
pub struct DirWatcher {
    stop: Arc<AtomicBool>,
    status: Arc<Mutex<WatchStatus>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for DirWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirWatcher")
            .field("status", &*self.status.lock())
            .finish_non_exhaustive()
    }
}

impl DirWatcher {
    /// The current status.
    pub fn status(&self) -> WatchStatus {
        self.status.lock().clone()
    }

    /// Stops polling and waits for the polling thread to end.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take()
            && t.join().is_err()
        {
            tracing::warn!("module directory watcher ended abnormally");
        }
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Name, size and modification time of the files a reload reads.
type Fingerprint = Vec<(OsString, u64, Option<SystemTime>)>;

fn fingerprint(dir: &Path) -> std::io::Result<Fingerprint> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let relevant = {
            let n = name.to_string_lossy();
            n.ends_with(".wasm") || n.ends_with(".wasm.sig")
        };
        if !relevant {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        out.push((name, meta.len(), meta.modified().ok()));
    }
    out.sort();
    Ok(out)
}

/// Sleeps `total` in short slices; `false` when asked to stop meanwhile.
fn pause(total: Duration, stop: &AtomicBool) -> bool {
    const SLICE: Duration = Duration::from_millis(50);
    let mut left = total;
    while !left.is_zero() {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let step = left.min(SLICE);
        std::thread::sleep(step);
        left = left.saturating_sub(step);
    }
    !stop.load(Ordering::Relaxed)
}

impl ScriptHost {
    /// Installs the modules of `dir` now, then keeps them in step with the directory
    /// ([`DirWatcher`]), polling every `interval` (at least 50 ms). The directory is operator
    /// configuration, never derived from attacker input. Fails when the first install does.
    pub fn watch_dir(
        self: &Arc<Self>,
        dir: impl Into<PathBuf>,
        interval: Duration,
    ) -> Result<DirWatcher, LoadError> {
        let dir = dir.into();
        let interval = interval.max(Duration::from_millis(50));
        let io = |e: std::io::Error| LoadError::Io {
            path: dir.display().to_string(),
            message: e.to_string(),
        };
        let initial = fingerprint(&dir).map_err(io)?;
        let max = self.config().max_module_bytes;
        let modules = self.install(ModuleSet::from_dir(&dir, max)?)?;
        let status = Arc::new(Mutex::new(WatchStatus {
            reloads: 1,
            last_error: None,
            modules,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let host = Arc::downgrade(self);
        let thread = {
            let status = Arc::clone(&status);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("rsh-script-watch".into())
                .spawn(move || poll(&host, &dir, interval, initial, &status, &stop))
                .map_err(|e| LoadError::Config {
                    message: format!("cannot start the watcher thread: {e}"),
                })?
        };
        Ok(DirWatcher {
            stop,
            status,
            thread: Some(thread),
        })
    }
}

fn poll(
    host: &Weak<ScriptHost>,
    dir: &Path,
    interval: Duration,
    mut installed: Fingerprint,
    status: &Mutex<WatchStatus>,
    stop: &AtomicBool,
) {
    let mut pending: Option<Fingerprint> = None;
    while pause(interval, stop) {
        let Some(host) = host.upgrade() else {
            break;
        };
        let current = match fingerprint(dir) {
            Ok(f) => f,
            Err(e) => {
                status.lock().last_error = Some(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        if current == installed {
            pending = None;
            continue;
        }
        if pending.as_ref() != Some(&current) {
            pending = Some(current);
            continue;
        }
        pending = None;
        let max = host.config().max_module_bytes;
        let result = ModuleSet::from_dir(dir, max).and_then(|set| host.install(set));
        let mut st = status.lock();
        match result {
            Ok(modules) => {
                tracing::info!(dir = %dir.display(), modules = modules.len(), "handler modules reloaded");
                st.reloads = st.reloads.saturating_add(1);
                st.last_error = None;
                st.modules = modules;
            }
            Err(e) => {
                tracing::warn!(dir = %dir.display(), error = %e, "handler module reload refused");
                st.last_error = Some(e.to_string());
            }
        }
        installed = current;
    }
}
