//! Generic catch-all: optionally sends a banner, then records whatever the client sends
//! (IRC registration, raw command-and-control beacons, unknown binary protocols).

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxedIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::events::{Answer, FakeNetEvent, Protocol};
use crate::server::{ConnState, Shared};
use crate::sinks::ArtifactKind;

/// Bytes of the client's first data reported as a `ClientBanner` event.
const BANNER_EVENT_BYTES: usize = 512;

/// Records the stream. `initial` holds bytes already consumed by the sniffer.
pub(crate) async fn serve(
    shared: &Shared,
    st: &mut ConnState,
    mut io: BoxedIo,
    initial: Vec<u8>,
    protocol: Protocol,
    banner: Option<Bytes>,
    label: Option<&str>,
) {
    let limits = &shared.cfg.limits;
    let idle = Duration::from_millis(limits.idle_timeout_ms);
    let mut notes = Vec::new();
    if let Some(b) = banner.as_ref().filter(|b| !b.is_empty()) {
        if io.write_all(b).await.is_ok() && io.flush().await.is_ok() {
            notes.push("banner sent".to_owned());
        } else {
            notes.push("banner write failed".to_owned());
        }
    }
    let keep = limits.max_record_bytes;
    let mut kept: Vec<u8> = initial;
    kept.truncate(keep);
    let mut total: u64 = kept.len() as u64;
    let mut chunk = vec![0u8; 8 * 1024];
    loop {
        let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
        match tokio::time::timeout_at(deadline, io.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                total = total.saturating_add(n as u64);
                let room = keep.saturating_sub(kept.len());
                if room > 0 {
                    let take = n.min(room);
                    kept.extend_from_slice(chunk.get(..take).unwrap_or_default());
                }
            }
            Ok(Err(e)) => {
                notes.push(format!("read error: {e}"));
                break;
            }
            Err(_) => {
                notes.push("idle or connection timeout".to_owned());
                break;
            }
        }
    }
    let _ = io.shutdown().await;
    if !kept.is_empty() {
        shared.emit(FakeNetEvent::ClientBanner {
            ctx: st.ctx_now(shared),
            protocol,
            bytes: kept.iter().take(BANNER_EVENT_BYTES).copied().collect(),
        });
        shared
            .store(
                st,
                Bytes::from(kept.clone()),
                ArtifactKind::StreamCapture {
                    protocol: label.unwrap_or(protocol.as_str()).to_owned(),
                },
            )
            .await;
    }
    let mut summary = shared.summarize(&kept, total);
    summary.truncated = total > kept.len() as u64;
    let mut v = shared.verdict(
        st,
        protocol,
        format!(
            "{} {} bytes to port {}",
            label.unwrap_or(protocol.as_str()),
            total,
            st.ctx.destination_port
        ),
        Answer::Recorded,
    );
    v.payload = (total > 0).then_some(summary);
    v.notes = notes;
    shared.emit(FakeNetEvent::Verdict(v));
}
