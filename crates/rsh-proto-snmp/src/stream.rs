//! SNMP over TCP (RFC 3430): BER messages back to back on a stream, answered by the same
//! agent as the datagrams.
//!
//! The caller accepts the connection and hands the stream over; the crate never binds or
//! listens. The agent is shared with the datagram path behind a mutex that is never held
//! across an await.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{ConnInfo, Env, Io};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::agent::SnmpAgent;

/// Why a stream connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamEnd {
    /// The client closed its side.
    ClientClosed,
    /// No complete message within `safety.stream.idle_secs`.
    Idle,
    /// `safety.stream.max_connection_secs` elapsed.
    Lifetime,
    /// `safety.stream.max_messages` reached.
    MessageLimit,
    /// A message larger than `limits.max_request_size` was announced.
    Oversized,
    /// The bytes do not start a BER SEQUENCE with a definite length.
    Unframeable,
    /// The agent is unusable (a previous holder of its lock panicked).
    AgentUnavailable,
    /// The client stopped reading: an answer could not be written within
    /// `safety.stream.idle_secs`.
    WriteStalled,
}

/// What one stream connection did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StreamSummary {
    /// Peer of the connection.
    pub peer: SocketAddr,
    /// Complete messages read.
    pub messages: u64,
    /// Answers written.
    pub responses: u64,
    /// Bytes read.
    pub bytes_in: u64,
    /// Bytes written.
    pub bytes_out: u64,
    /// Why it ended.
    pub end: StreamEnd,
    /// The first bytes of a message that could not be framed (at most 64).
    pub unframed: Vec<u8>,
}

/// A stream connection failure.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    /// Reading or writing failed.
    #[error("stream i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// Length of the BER SEQUENCE at the start of `buf`: `Ok(None)` until the header is
/// complete, `Err(end)` when it is not a definite-length SEQUENCE or exceeds `max`.
pub fn frame_len(buf: &[u8], max: usize) -> Result<Option<usize>, StreamEnd> {
    frame_len_with(buf, max, false, 4)
}

/// [`frame_len`]; with `wait`, nothing is judged before two octets have arrived, and an
/// indefinite length or one of more than `max_octets` length octets is awaited for ever
/// (`safety.stream.wait_on_unfinished_header`).
fn frame_len_with(
    buf: &[u8],
    max: usize,
    wait: bool,
    max_octets: usize,
) -> Result<Option<usize>, StreamEnd> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if wait && (buf.len() < 2 || (first == 0x30 && buf.get(1) == Some(&0x80))) {
        // An unfinished header still counts against the bound.
        return if buf.len() > max {
            Err(StreamEnd::Oversized)
        } else {
            Ok(None)
        };
    }
    if first != 0x30 {
        return Err(StreamEnd::Unframeable);
    }
    let Some(&l0) = buf.get(1) else {
        return Ok(None);
    };
    let (header, content) = if l0 < 0x80 {
        (2usize, usize::from(l0))
    } else {
        let n = usize::from(l0 & 0x7f);
        if n > max_octets && wait {
            return if buf.len() > max {
                Err(StreamEnd::Oversized)
            } else {
                Ok(None)
            };
        }
        if n == 0 || n > max_octets {
            return Err(StreamEnd::Unframeable);
        }
        let Some(octets) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        let mut v = 0usize;
        for b in octets {
            v = v.checked_mul(256).ok_or(StreamEnd::Oversized)? | usize::from(*b);
        }
        (2 + n, v)
    };
    let total = header.checked_add(content).ok_or(StreamEnd::Oversized)?;
    if total > max {
        return Err(StreamEnd::Oversized);
    }
    Ok((buf.len() >= total).then_some(total))
}

/// Serves one SNMP-over-TCP connection with `agent` until the client closes or a bound of
/// `safety.stream` is reached.
pub async fn serve_connection(
    mut io: impl Io,
    conn: ConnInfo,
    agent: Arc<Mutex<SnmpAgent>>,
    env: Arc<dyn Env>,
) -> Result<StreamSummary, StreamError> {
    let (bounds, max) = match agent.lock() {
        Ok(a) => {
            let p = a.persona();
            let s = p.safety.stream;
            (s, s.max_request_size.unwrap_or(p.limits.max_request_size))
        }
        Err(_) => {
            return Ok(StreamSummary {
                peer: conn.peer,
                messages: 0,
                responses: 0,
                bytes_in: 0,
                bytes_out: 0,
                end: StreamEnd::AgentUnavailable,
                unframed: Vec::new(),
            });
        }
    };
    let mut s = StreamSummary {
        peer: conn.peer,
        messages: 0,
        responses: 0,
        bytes_in: 0,
        bytes_out: 0,
        end: StreamEnd::ClientClosed,
        unframed: Vec::new(),
    };
    let started = env.monotonic();
    let lifetime = Duration::from_secs(bounds.max_connection_secs);
    let idle = Duration::from_secs(bounds.idle_secs);
    let max_delay = Duration::from_millis(bounds.max_delay_ms);
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 4096];
    loop {
        let octets = usize::from(bounds.max_length_octets.unwrap_or(4));
        match frame_len_with(&buf, max, bounds.wait_on_unfinished_header, octets) {
            Err(end) => {
                s.end = end;
                s.unframed = buf.iter().take(64).copied().collect();
                break;
            }
            Ok(Some(n)) => {
                let msg: Vec<u8> = buf.drain(..n.min(buf.len())).collect();
                s.messages = s.messages.saturating_add(1);
                let answer = match agent.lock() {
                    Ok(mut a) => {
                        let now = env.monotonic();
                        a.handle_stream_message(now, conn.peer, conn.local, &msg)
                    }
                    Err(_) => {
                        s.end = StreamEnd::AgentUnavailable;
                        break;
                    }
                };
                let (out, delay) = answer;
                if !delay.is_zero() {
                    tokio::time::sleep(delay.min(max_delay)).await;
                }
                // A client that does not read is bounded like one that does not send.
                let mut stalled = false;
                for t in out {
                    let remaining =
                        lifetime.saturating_sub(env.monotonic().saturating_sub(started));
                    let wait = idle.min(remaining);
                    let write = async {
                        io.write_all(&t.payload).await?;
                        io.flush().await
                    };
                    match tokio::time::timeout(wait, write).await {
                        Ok(r) => r?,
                        Err(_) => {
                            s.end = if wait < idle {
                                StreamEnd::Lifetime
                            } else {
                                StreamEnd::WriteStalled
                            };
                            stalled = true;
                            break;
                        }
                    }
                    s.responses = s.responses.saturating_add(1);
                    s.bytes_out = s.bytes_out.saturating_add(t.payload.len() as u64);
                }
                if stalled {
                    // Closing politely would wait on the same client: drop the stream.
                    return Ok(s);
                }
                if s.messages >= bounds.max_messages {
                    s.end = StreamEnd::MessageLimit;
                    break;
                }
                continue;
            }
            Ok(None) => {}
        }
        let remaining = lifetime.saturating_sub(env.monotonic().saturating_sub(started));
        if remaining.is_zero() {
            s.end = StreamEnd::Lifetime;
            break;
        }
        let wait = idle.min(remaining);
        match tokio::time::timeout(wait, io.read(&mut tmp)).await {
            Err(_) => {
                s.end = if wait < idle {
                    StreamEnd::Lifetime
                } else {
                    StreamEnd::Idle
                };
                break;
            }
            Ok(Ok(0)) => {
                s.end = StreamEnd::ClientClosed;
                break;
            }
            Ok(Ok(n)) => {
                s.bytes_in = s.bytes_in.saturating_add(n as u64);
                buf.extend_from_slice(tmp.get(..n).unwrap_or_default());
            }
            Ok(Err(e)) => return Err(StreamError::Io(e)),
        }
    }
    let _ = tokio::time::timeout(idle, io.shutdown()).await;
    Ok(s)
}
