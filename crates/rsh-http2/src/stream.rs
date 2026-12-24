//! Requests handed to the handler before their body: the body as it arrives
//! ([`RequestBodyStream`]) and a progressive response ([`ResponseWriter`]), for CONNECT
//! tunnels (RFC 8441 extended CONNECT included) and uploads.
//!
//! Memory stays bounded by flow control: body bytes are credited back to the client only
//! when the handler takes them, and response bytes a handler queues are limited by
//! `limits.max_queued_response_bytes` per stream.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{Semaphore, mpsc};

use crate::frame::ErrorCode;
use crate::hpack::DecodedField;
use crate::persona::PushPromiseSpec;
use crate::types::{H2Request, ResponseField};

/// Messages from handler-side objects to the connection engine.
pub(crate) enum Ctl {
    /// The handler has begun to read the body of stream `sid`.
    Reading {
        sid: u32,
    },
    /// The handler took `n` body bytes of stream `sid`.
    Consumed {
        sid: u32,
        n: usize,
    },
    Headers {
        sid: u32,
        status: Option<u16>,
        fields: Vec<ResponseField>,
        end_stream: bool,
    },
    Data {
        sid: u32,
        chunk: Bytes,
        end_stream: bool,
        /// Budget permits to give back once the chunk is written.
        permits: u32,
    },
    Reset {
        sid: u32,
        code: ErrorCode,
    },
    Promise {
        sid: u32,
        spec: PushPromiseSpec,
    },
}

/// One part of a streamed request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyChunk {
    /// The payload of one DATA frame (padding removed). When the handler falls behind,
    /// several payloads are joined into one part.
    Data(Bytes),
    /// The trailer fields, in wire order.
    Trailers(Vec<DecodedField>),
    /// END_STREAM: the client finished sending.
    End,
}

/// What [`RequestBodyStream::collect`] gathered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedBody {
    /// The bytes kept (at most the limit given).
    pub data: Bytes,
    pub trailers: Vec<DecodedField>,
    /// Every body byte received, kept or not.
    pub received: u64,
    /// Bytes past the limit were dropped.
    pub truncated: bool,
    /// The client ended the stream (`false`: reset, or the connection ended first).
    pub complete: bool,
}

/// The body of a request handed over before it arrived.
pub struct RequestBodyStream {
    sid: u32,
    rx: mpsc::UnboundedReceiver<BodyChunk>,
    ctl: mpsc::UnboundedSender<Ctl>,
    limit: usize,
    /// The engine has been told the body is being read.
    reading: bool,
}

impl RequestBodyStream {
    pub(crate) fn new(
        sid: u32,
        rx: mpsc::UnboundedReceiver<BodyChunk>,
        ctl: mpsc::UnboundedSender<Ctl>,
        limit: usize,
    ) -> Self {
        Self {
            sid,
            rx,
            ctl,
            limit,
            reading: false,
        }
    }

    /// The stream this body belongs to.
    pub fn stream_id(&self) -> u32 {
        self.sid
    }

    /// The persona's `limits.max_request_body_bytes`, the default for [`Self::collect`].
    pub fn collect_limit(&self) -> usize {
        self.limit
    }

    /// The next part of the body. `None` once the stream ended without END_STREAM (client
    /// reset, connection closed) or after [`BodyChunk::End`].
    pub async fn next(&mut self) -> Option<BodyChunk> {
        if !self.reading {
            self.reading = true;
            let _ = self.ctl.send(Ctl::Reading { sid: self.sid });
        }
        let chunk = self.rx.recv().await?;
        if let BodyChunk::Data(d) = &chunk
            && !d.is_empty()
        {
            // The engine credits these bytes back to the client.
            let _ = self.ctl.send(Ctl::Consumed {
                sid: self.sid,
                n: d.len(),
            });
        }
        Some(chunk)
    }

    /// Reads the whole body, keeping at most `max` bytes.
    pub async fn collect(mut self, max: usize) -> CollectedBody {
        let mut data = bytes::BytesMut::new();
        let mut out = CollectedBody::default();
        while let Some(chunk) = self.next().await {
            match chunk {
                BodyChunk::Data(d) => {
                    out.received = out.received.saturating_add(d.len() as u64);
                    let room = max.saturating_sub(data.len());
                    let keep = room.min(d.len());
                    data.extend_from_slice(d.get(..keep).unwrap_or_default());
                    if keep < d.len() {
                        out.truncated = true;
                    }
                }
                BodyChunk::Trailers(t) => out.trailers = t,
                BodyChunk::End => {
                    out.complete = true;
                    break;
                }
            }
        }
        out.data = data.freeze();
        out
    }
}

/// The stream or the connection has ended; nothing more can be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the stream or the connection has ended")]
pub struct WriterClosed;

/// Writes a response progressively. Frames follow the persona (HPACK, name case, pseudo
/// placement, DATA size and padding, flow control, flush boundaries); what the writer
/// decides is only what is sent and when.
pub struct ResponseWriter {
    sid: u32,
    ctl: mpsc::UnboundedSender<Ctl>,
    budget: Arc<Semaphore>,
    max: u32,
}

impl ResponseWriter {
    pub(crate) fn new(
        sid: u32,
        ctl: mpsc::UnboundedSender<Ctl>,
        budget: Arc<Semaphore>,
        max: u32,
    ) -> Self {
        Self {
            sid,
            ctl,
            budget,
            max,
        }
    }

    /// The stream this writer answers.
    pub fn stream_id(&self) -> u32 {
        self.sid
    }

    fn send(&self, msg: Ctl) -> Result<(), WriterClosed> {
        if self.budget.is_closed() {
            return Err(WriterClosed);
        }
        self.ctl.send(msg).map_err(|_| WriterClosed)
    }

    /// The response HEADERS: `:status`, then `headers` in order.
    pub fn headers(
        &self,
        status: u16,
        headers: Vec<ResponseField>,
        end_stream: bool,
    ) -> Result<(), WriterClosed> {
        self.send(Ctl::Headers {
            sid: self.sid,
            status: Some(status),
            fields: headers,
            end_stream,
        })
    }

    /// Body bytes. Waits while `limits.max_queued_response_bytes` of this stream are queued
    /// and not yet written (the client's flow-control window decides when they are). An
    /// empty `data` with `end_stream` ends the stream with an empty DATA frame.
    pub async fn data(&self, data: Bytes, end_stream: bool) -> Result<(), WriterClosed> {
        if data.is_empty() {
            return self.send(Ctl::Data {
                sid: self.sid,
                chunk: data,
                end_stream,
                permits: 0,
            });
        }
        let mut rest = data;
        let step = usize::try_from(self.max.max(1)).unwrap_or(usize::MAX);
        while !rest.is_empty() {
            let n = rest.len().min(step);
            let chunk = rest.split_to(n);
            let permits = u32::try_from(n).unwrap_or(u32::MAX);
            self.budget
                .acquire_many(permits)
                .await
                .map_err(|_| WriterClosed)?
                .forget();
            self.send(Ctl::Data {
                sid: self.sid,
                chunk,
                end_stream: end_stream && rest.is_empty(),
                permits,
            })?;
        }
        Ok(())
    }

    /// Trailer fields; they end the stream.
    pub fn trailers(&self, fields: Vec<ResponseField>) -> Result<(), WriterClosed> {
        self.send(Ctl::Headers {
            sid: self.sid,
            status: None,
            fields,
            end_stream: true,
        })
    }

    /// PUSH_PROMISE on this stream, after what was queued before: call it before
    /// [`Self::headers`] to promise ahead of the response. The conditions and limits of
    /// [`Response::promises`](crate::Response::promises) apply.
    pub fn promise(&self, promise: PushPromiseSpec) -> Result<(), WriterClosed> {
        self.send(Ctl::Promise {
            sid: self.sid,
            spec: promise,
        })
    }

    /// RST_STREAM with `code`, after what was queued before.
    pub fn reset(&self, code: ErrorCode) -> Result<(), WriterClosed> {
        self.send(Ctl::Reset {
            sid: self.sid,
            code,
        })
    }
}

/// A request handed over before its body, with its body and its response writer.
pub struct StreamingRequest {
    /// The request; `body` is empty and `meta.body_streamed` is set.
    pub request: H2Request,
    pub body: RequestBodyStream,
    pub writer: ResponseWriter,
}
