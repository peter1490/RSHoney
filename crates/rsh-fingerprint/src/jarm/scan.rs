//! The active JARM scanner. Lab use only: it connects to the address it is given (a lab
//! reference or one of our own decoys); it never resolves names and never derives a
//! destination from captured attacker input.

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::hash::{Jarm, JarmAnswer, MAX_ANSWER_BYTES, jarm_from_answers, probe_answer};
use super::probes::{STANDARD_PROBES, build_probe};
use crate::fingerprint::{Fingerprint, FingerprintKind};

/// Where to scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarmTarget {
    /// Address to connect to (already resolved by the caller).
    pub addr: SocketAddr,
    /// Name sent as SNI. The reference sends the host argument as given, an IP literal
    /// included; `None` sends the IP address text, as the reference does when given an IP.
    pub sni: Option<String>,
}

/// Scanner bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarmScanOptions {
    /// Connect timeout per probe. The reference uses one 20 s socket timeout for everything.
    pub connect_timeout: Duration,
    /// Timeout for the answer to arrive.
    pub read_timeout: Duration,
    /// Bytes kept per answer (the reference reads 1484).
    pub max_answer_bytes: usize,
}

impl Default for JarmScanOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(20),
            read_timeout: Duration::from_secs(20),
            max_answer_bytes: MAX_ANSWER_BYTES,
        }
    }
}

/// One probe's record in a scan report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarmProbeRecord {
    /// Reference probe name.
    pub probe: String,
    /// What came back.
    pub answer: JarmAnswer,
    /// The per-probe answer string (`cipher|version|alpn|extensions`).
    pub answer_string: String,
}

/// Result of a scan: the hash plus everything needed to recompute it offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarmScan {
    /// Target scanned.
    pub target: JarmTarget,
    /// Raw string and fuzzy hash.
    pub jarm: Jarm,
    /// Per-probe records, in probe order. Shorter than ten if the scan stopped at a timeout.
    pub probes: Vec<JarmProbeRecord>,
}

impl JarmScan {
    /// The scan as a uniform [`Fingerprint`] (details: `probes` with per-probe answer strings).
    pub fn fingerprint(&self) -> Fingerprint {
        let answers: Vec<String> = self
            .probes
            .iter()
            .map(|p| p.answer_string.clone())
            .collect();
        Fingerprint::new(
            FingerprintKind::Jarm,
            self.jarm.hash.clone(),
            Some(self.jarm.raw.clone()),
        )
        .with_detail("target", self.target.addr.to_string())
        .with_detail("answers", answers)
    }
}

/// Reads one answer: until the first TLS record is complete, `max` bytes, EOF, or timeout.
///
/// The reference performs a single `recv(1484)`; continuing until the first record is
/// complete only differs when the server's first record arrives split across segments.
async fn read_answer(
    stream: &mut TcpStream,
    max: usize,
    read_timeout: Duration,
) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::with_capacity(max.min(4096));
    let mut chunk = vec![0u8; max.clamp(1, 4096)];
    // `Instant + Duration` panics on overflow; a huge configured timeout means "a day".
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(read_timeout)
        .unwrap_or_else(|| now + Duration::from_secs(86_400));
    loop {
        let want = max.saturating_sub(buf.len());
        if want == 0 {
            break;
        }
        let n = want.min(chunk.len());
        let slot = chunk.get_mut(..n).unwrap_or(&mut []);
        match tokio::time::timeout_at(deadline, stream.read(slot)).await {
            Err(_) => {
                return if buf.is_empty() { Err(()) } else { Ok(buf) };
            }
            Ok(Err(_)) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(slot.get(..n).unwrap_or(&[])),
        }
        if let [_, _, _, hi, lo, ..] = buf.as_slice() {
            let record_end = 5usize.saturating_add(usize::from(u16::from_be_bytes([*hi, *lo])));
            if buf.len() >= record_end {
                break;
            }
        }
    }
    buf.truncate(max);
    Ok(buf)
}

async fn run_probe(target: &SocketAddr, probe: &[u8], opts: &JarmScanOptions) -> JarmAnswer {
    let mut stream = match timeout(opts.connect_timeout, TcpStream::connect(target)).await {
        Err(_) => return JarmAnswer::Timeout,
        Ok(Err(_)) => return JarmAnswer::Failed,
        Ok(Ok(s)) => s,
    };
    match timeout(opts.read_timeout, stream.write_all(probe)).await {
        Err(_) => return JarmAnswer::Timeout,
        Ok(Err(_)) => return JarmAnswer::Failed,
        Ok(Ok(())) => {}
    }
    let answer = match read_answer(&mut stream, opts.max_answer_bytes, opts.read_timeout).await {
        Ok(bytes) => JarmAnswer::Data { bytes },
        Err(()) => JarmAnswer::Timeout,
    };
    let _ = stream.shutdown().await;
    answer
}

/// Sends the ten JARM probes to `target`, one connection each, in order, and computes the
/// JARM. Randomness (client random, session id, key share, GREASE) comes from `env`.
///
/// As in the reference, the scan stops at the first timeout and the fingerprint is then all
/// zeros; connection failures only blank the probe concerned.
pub async fn scan(
    target: &JarmTarget,
    opts: &JarmScanOptions,
    env: &dyn rsh_base::Env,
) -> JarmScan {
    let sni = target
        .sni
        .clone()
        .unwrap_or_else(|| target.addr.ip().to_string());
    let mut answers = Vec::with_capacity(STANDARD_PROBES.len());
    let mut probes = Vec::with_capacity(STANDARD_PROBES.len());
    let mut rng = env;
    for spec in &STANDARD_PROBES {
        let bytes = build_probe(spec, &sni, &mut rng);
        let answer = run_probe(&target.addr, &bytes, opts).await;
        let outcome = match &answer {
            JarmAnswer::Data { .. } => "data",
            JarmAnswer::Timeout => "timeout",
            JarmAnswer::Failed => "failed",
        };
        tracing::debug!(probe = spec.name, outcome, "jarm probe");
        let timed_out = matches!(answer, JarmAnswer::Timeout);
        probes.push(JarmProbeRecord {
            probe: spec.name.to_owned(),
            answer_string: probe_answer(&answer),
            answer: answer.clone(),
        });
        answers.push(answer);
        if timed_out {
            break;
        }
    }
    JarmScan {
        target: target.clone(),
        jarm: jarm_from_answers(&answers),
        probes,
    }
}
