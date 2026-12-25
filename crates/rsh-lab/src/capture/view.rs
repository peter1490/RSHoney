//! Captures loaded for analysis and comparison: runs with their bytes and their context.

use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use crate::capture::model::{Condition, CorpusRef, Dir, Manifest, ProbeRun};
use crate::capture::store::Capture;
use crate::error::LabError;
use crate::target::TargetDef;

/// Context shared by all runs of one capture.
#[derive(Clone, Debug)]
pub struct CaptureMeta {
    pub dir: PathBuf,
    pub probes: Vec<crate::capture::model::ProbeInfo>,
    pub id: String,
    pub condition: Condition,
    pub target: Arc<TargetDef>,
    pub corpus: CorpusRef,
    /// When the capture was taken (RFC 3339), as its manifest says.
    pub created_at: String,
    /// What Docker said the reference was running.
    pub running: Option<crate::reference::RunningImage>,
}

/// A probe run with its application-layer bytes.
#[derive(Clone, Debug)]
pub struct RunView {
    /// Index in [`Captures::meta`].
    pub capture: usize,
    pub run: ProbeRun,
    pub tx: Vec<u8>,
    pub rx: Vec<u8>,
}

fn range(r: Option<[u64; 2]>, len: usize) -> Range<usize> {
    match r {
        Some([a, b]) => {
            let a = usize::try_from(a).unwrap_or(usize::MAX).min(len);
            let b = usize::try_from(b).unwrap_or(usize::MAX).min(len).max(a);
            a..b
        }
        None => 0..0,
    }
}

impl RunView {
    /// Bytes received by step `index` (empty when the step is not a recv).
    pub fn step_rx(&self, index: usize) -> &[u8] {
        let r = self.step_rx_range(index);
        self.rx.get(r).unwrap_or(&[])
    }

    /// Range of the rx stream that belongs to step `index`.
    pub fn step_rx_range(&self, index: usize) -> Range<usize> {
        range(self.run.step(index).and_then(|s| s.rx), self.rx.len())
    }

    /// Bytes written by steps before `index`.
    pub fn tx_before(&self, index: usize) -> &[u8] {
        let end = self
            .run
            .steps
            .iter()
            .filter(|s| s.index < index)
            .filter_map(|s| s.tx)
            .map(|[_, b]| usize::try_from(b).unwrap_or(usize::MAX))
            .max()
            .unwrap_or(0)
            .min(self.tx.len());
        self.tx.get(..end).unwrap_or(&[])
    }

    /// Bytes received by recv steps before `index`.
    pub fn rx_before(&self, index: usize) -> &[u8] {
        let start = self.step_rx_range(index).start;
        self.rx.get(..start).unwrap_or(&[])
    }

    /// Wall-clock time (Unix seconds) at which the response of step `index` started arriving,
    /// or the step end when nothing arrived.
    pub fn response_unix(&self, index: usize) -> f64 {
        let base = self.run.started_unix_ms as f64 / 1000.0;
        let r = self.step_rx_range(index);
        let start = u64::try_from(r.start).unwrap_or(u64::MAX);
        let t_us = self
            .run
            .events
            .iter()
            .find(|e| e.dir == Dir::Rx && e.off.saturating_add(e.len) > start)
            .map(|e| e.t_us)
            .or_else(|| self.run.step(index).map(|s| s.t_end_us))
            .unwrap_or(0);
        base + t_us as f64 / 1e6
    }

    /// When the client began to send the connection's first request (Unix seconds), if the
    /// response of step `index` answers it: nothing but interim responses came before.
    pub fn first_request_unix(&self, index: usize) -> Option<f64> {
        let before = self.rx.get(..self.step_rx_range(index).start)?;
        let interim = before.starts_with(b"HTTP/1.1 1") && before.ends_with(b"\r\n\r\n");
        if !(before.is_empty() || interim) {
            return None;
        }
        let t_us = self
            .run
            .events
            .iter()
            .find(|e| e.dir == Dir::Tx)
            .map(|e| e.t_us)?;
        Some(self.run.started_unix_ms as f64 / 1000.0 + t_us as f64 / 1e6)
    }

    /// Datagram (read chunk) boundaries inside step `index`, relative to the step's bytes.
    pub fn chunk_ranges(&self, index: usize) -> Vec<Range<usize>> {
        let r = self.step_rx_range(index);
        let mut out = Vec::new();
        for e in self.run.events.iter().filter(|e| e.dir == Dir::Rx) {
            let a = usize::try_from(e.off).unwrap_or(usize::MAX);
            let b = a.saturating_add(usize::try_from(e.len).unwrap_or(usize::MAX));
            let a = a.max(r.start);
            let b = b.min(r.end);
            if a < b {
                out.push(a - r.start..b - r.start);
            }
        }
        out
    }

    /// Local IP address of the run, if known.
    pub fn client_ip(&self) -> Option<String> {
        let c = self.run.client.as_deref()?;
        let addr: std::net::SocketAddr = c.parse().ok()?;
        Some(addr.ip().to_string())
    }

    /// Local port of the run, if known.
    pub fn client_port(&self) -> Option<String> {
        let c = self.run.client.as_deref()?;
        let addr: std::net::SocketAddr = c.parse().ok()?;
        Some(addr.port().to_string())
    }

    /// IP address connected to, if known.
    pub fn target_ip(&self) -> Option<String> {
        let a = self.run.target.addr.as_deref()?;
        let addr: std::net::SocketAddr = a.parse().ok()?;
        Some(addr.ip().to_string())
    }
}

/// Several captures of the same corpus.
#[derive(Clone, Debug, Default)]
pub struct Captures {
    pub meta: Vec<CaptureMeta>,
    pub runs: Vec<RunView>,
}

impl Captures {
    /// Loads capture directories. All must have run the same corpus (same set and hash).
    pub fn load(dirs: &[PathBuf]) -> Result<Self, LabError> {
        let mut out = Captures::default();
        for d in dirs {
            let cap = Capture::load(d)?;
            out.add(cap)?;
        }
        Ok(out)
    }

    /// Adds one loaded capture.
    pub fn add(&mut self, cap: Capture) -> Result<(), LabError> {
        let Manifest {
            capture_id,
            condition,
            target,
            corpus,
            probes,
            created_at,
            running,
            ..
        } = cap.manifest.clone();
        if let Some(first) = self.meta.first()
            && (first.corpus.set != corpus.set || first.corpus.sha256 != corpus.sha256)
        {
            return Err(LabError::Capture(format!(
                "capture {capture_id} ran corpus {}@{} ({}), expected {}@{} ({})",
                corpus.set,
                corpus.version,
                corpus.sha256.get(..12).unwrap_or(""),
                first.corpus.set,
                first.corpus.version,
                first.corpus.sha256.get(..12).unwrap_or("")
            )));
        }
        let idx = self.meta.len();
        self.meta.push(CaptureMeta {
            dir: cap.dir.clone(),
            probes,
            id: capture_id,
            condition,
            target: Arc::new(target),
            corpus,
            created_at,
            running,
        });
        for run in &cap.runs {
            let tx = cap.blob(&run.tx)?;
            let rx = cap.blob(&run.rx)?;
            self.runs.push(RunView {
                capture: idx,
                run: run.clone(),
                tx,
                rx,
            });
        }
        Ok(())
    }

    /// Runs of `probe`, in capture order then execution order.
    pub fn runs_of(&self, probe: &str) -> Vec<&RunView> {
        let mut v: Vec<&RunView> = self.runs.iter().filter(|r| r.run.probe == probe).collect();
        v.sort_by_key(|r| (r.capture, r.run.seq));
        v
    }

    /// Manifest information about a probe, from the first capture that ran it.
    pub fn probe_info(&self, id: &str) -> Option<&crate::capture::model::ProbeInfo> {
        self.meta
            .iter()
            .flat_map(|m| m.probes.iter())
            .find(|p| p.id == id)
    }

    /// Probe ids in first-seen order.
    pub fn probe_ids(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for r in &self.runs {
            if seen.insert(r.run.probe.clone()) {
                out.push(r.run.probe.clone());
            }
        }
        out
    }
}
