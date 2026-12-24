//! The connection engine: one task per connection, a single loop that reads frames, runs
//! handler futures, writes responses as flow control and persona delays allow, and applies
//! the persona's reaction to every violation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use futures::FutureExt as _;
use futures::future::{AbortHandle, Aborted, abortable};
use futures::stream::{FuturesUnordered, StreamExt};
use rsh_base::{CapturedCredential, CapturedSecret, ConnInfo, Env, Io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;

use crate::frame::{
    self, ErrorCode, FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_WINDOW, PREFACE,
    PrioritySpec, SettingEntry, SettingId, flags, kind,
};
use crate::hpack::{DecodeError, DecodedField, Decoder, EncField, Encoder, FieldRepresentation};
use crate::http1::{self, Sniff};
use crate::persona::{
    ClientGoawayReaction, EmptyBodyPolicy, EndStreamPlacement, FlushPolicy, H2Persona,
    Http1Reaction, LastStreamPolicy, LocalSettings, NameCase, PrefaceFrame, PrefaceTiming,
    PriorityMode, PriorityShare, PseudoPlacement, PushPlacement, PushPromiseSpec, RateLimit,
    Reaction, ReadBuffers, RequestChecks, RfcDefault, Scheduling, Violation, WindowUpdatePolicy,
};
use crate::stream::{BodyChunk, Ctl, RequestBodyStream, ResponseWriter, StreamingRequest};
use crate::types::{
    AppliedReaction, BodyFraming, ClientFingerprint, CloseReason, EntryMode, GoawayInfo, H2Error,
    H2Event, H2Handler, H2Request, H2Summary, PriorityFrameInfo, Response, ResponseField,
    ResponsePlan, StreamEnd, StreamMeta,
};

const READ_CHUNK: usize = 16 * 1024;
/// Most input gathered before it is processed when new streams are counted by batch.
const BATCH_BYTES: usize = 256 * 1024;
/// The plaintext of a full TLS record.
const TLS_RECORD: usize = 16 * 1024;
/// Parts of a streamed request body that wait for the handler one by one. What arrives
/// beyond them is joined into one: a part of its own costs some 70 bytes besides what it
/// holds, and a DATA frame may hold one byte.
const QUEUED_BODY_PARTS: u32 = 32;
/// Messages of the handler tasks taken between two parts of a large response.
const CTL_PER_WRITE: usize = 256;
/// Largest stream identifier (31 bits).
const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// Serves one HTTP/2 connection on `io` until it ends.
///
/// The engine never binds or listens. `conn.tls` decides whether cleartext rules apply.
/// Time is read from `env`; waiting (delays, timeouts) uses the tokio timer.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<H2Persona>,
    handler: Arc<dyn H2Handler>,
    env: Arc<dyn Env>,
) -> Result<H2Summary, H2Error> {
    persona.validate().map_err(H2Error::InvalidPersona)?;
    let engine = Engine::new(Arc::new(conn), persona, handler, env);
    Ok(engine.run(io).await)
}

type HandlerFuture = Pin<Box<dyn Future<Output = Result<(u32, ResponsePlan), Aborted>> + Send>>;

fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

/// Sliding-window event counter backed by `Env::monotonic`.
#[derive(Default)]
struct Window {
    start: Duration,
    count: u32,
}

impl Window {
    /// Counts one event; true when the limit is exceeded.
    fn hit(&mut self, now: Duration, limit: RateLimit) -> bool {
        if self.count == 0 || now.saturating_sub(self.start) > ms(limit.window_ms) {
            self.start = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.count > limit.max
    }
}

#[derive(Default)]
struct Rates {
    rapid_reset: Window,
    settings: Window,
    ping: Window,
    priority: Window,
    window_update: Window,
    empty: Window,
    reset: Window,
    /// The client's RST_STREAMs on streams already closed (`limits.reset_flood`).
    late_reset: Window,
}

impl Stream {
    /// Keeps `data` for the handler of a streamed body. False when the handler has given
    /// the body up.
    fn queue_body(&mut self, data: &[u8]) -> bool {
        let Some(tx) = &self.body_tx else {
            return false;
        };
        if self.queued_parts < QUEUED_BODY_PARTS {
            // A copy of its own: a slice would keep the whole read buffer while the part
            // waits for the handler.
            let sent = tx
                .send(BodyChunk::Data(Bytes::copy_from_slice(data)))
                .is_ok();
            self.queued_parts += u32::from(sent);
            sent
        } else if tx.is_closed() {
            false
        } else {
            self.joined.extend_from_slice(data);
            true
        }
    }

    /// Sends what was joined behind the queued parts, if anything.
    fn send_joined(&mut self) {
        if let Some(tx) = &self.body_tx
            && !self.joined.is_empty()
            && tx
                .send(BodyChunk::Data(self.joined.split().freeze()))
                .is_ok()
        {
            self.queued_parts = self.queued_parts.saturating_add(1);
        }
    }
}

struct Stream {
    /// The client may still send on the stream.
    remote_open: bool,
    /// The server may still send on the stream.
    local_open: bool,
    dispatched: bool,
    /// The engine answered it (`respond` reaction): its fields go out in the order given.
    refused: bool,
    recv_window: i64,
    recv_unacked: u64,
    send_window: i64,
    fields: Vec<DecodedField>,
    body: BytesMut,
    trailers: Vec<DecodedField>,
    meta: StreamMeta,
    anomalies: Vec<crate::persona::Violation>,
    content_length: Option<u64>,
    body_limit_hit: bool,
    abort: Option<AbortHandle>,
    /// Streamed request: where body parts go.
    body_tx: Option<mpsc::UnboundedSender<BodyChunk>>,
    /// Streamed body parts sent and not yet taken by the handler.
    queued_parts: u32,
    /// Streamed body bytes that wait for one of them to be taken.
    joined: BytesMut,
    /// Streamed body bytes delivered and not yet taken by the handler.
    outstanding: u64,
    /// Response bytes a streaming handler may still queue.
    budget: Option<Arc<Semaphore>>,
    /// Current RFC 7540 priority (HEADERS block, then PRIORITY frames).
    priority: Option<PrioritySpec>,
    /// RFC 9218 urgency (3 when unsignalled).
    urgency: u8,
    /// RFC 9218 incremental flag (false when unsignalled).
    incremental: bool,
    /// What a promised request copies from this request (persona `push`).
    push_source: Option<PushSource>,
    /// Promises planned for this stream (bounded by `push.max_per_response`).
    promised: u32,
    /// The receive window has been opened fully (`flow_control.stream: maximum_on_read`).
    window_opened: bool,
    /// Header list size of its blocks, counted against `limits.max_held_header_list_size`.
    held_headers: u64,
    /// Body bytes kept for its request, counted against `limits.max_held_body_bytes`.
    held_body: u64,
}

/// The parts of a request that its promised requests reuse.
struct PushSource {
    method: Bytes,
    path: Bytes,
    scheme: Bytes,
    authority: Bytes,
    copied: Vec<OutField>,
}

struct PendingBlock {
    stream_id: u32,
    block: BytesMut,
    end_stream: bool,
    priority: Option<PrioritySpec>,
    padded: bool,
    flags: u8,
    frames: u32,
}

#[derive(Clone)]
struct OutField {
    name: Bytes,
    value: Bytes,
    sensitive: bool,
}

enum Step {
    Sleep(Duration),
    Headers {
        fields: Vec<OutField>,
        end_stream: bool,
    },
    Data {
        chunk: Bytes,
        end_stream: bool,
        /// Writer budget released once the chunk is written.
        release: u32,
    },
    Rst(ErrorCode),
    Goaway(ErrorCode, String),
    /// GOAWAY for a violation found in the request this stream answers.
    GoawayFor(ErrorCode, Violation),
    Close,
    /// A PUSH_PROMISE on this stream; the promised stream id is chosen when it is written.
    PushPromise {
        fields: Vec<OutField>,
        method: String,
        path: String,
    },
}

#[derive(Default)]
struct Job {
    steps: VecDeque<Step>,
    wake_at: Option<Instant>,
    stall_since: Option<Instant>,
    /// Virtual finishing time under `priority_share: proportional`.
    pass: u64,
    /// Body bytes held in read buffers (`data.read_buffers`).
    chain: Option<Chain>,
    /// Its next step is DATA that found no window: nothing to do until a window or the
    /// client's frame size changes ([`Engine::unblock`]).
    blocked: bool,
}

/// Position of a response in its read buffers.
#[derive(Clone, Copy)]
struct Chain {
    buffer: u64,
    count: u64,
    /// Body bytes written.
    offset: u64,
    /// Body offset up to which data is held.
    end: u64,
    /// A closed window stopped the response: more buffers were filled meanwhile.
    refill: bool,
}

impl Chain {
    fn new(b: ReadBuffers) -> Self {
        Self {
            buffer: u64::from(b.buffer.max(1)),
            count: u64::from(b.count.max(1)),
            offset: 0,
            end: 0,
            refill: true,
        }
    }

    /// Most bytes the next DATA frame may carry.
    fn limit(&mut self) -> usize {
        if self.refill || self.offset >= self.end {
            self.end = (self.offset / self.buffer)
                .saturating_add(self.count)
                .saturating_mul(self.buffer);
            self.refill = false;
        }
        usize::try_from(self.end.saturating_sub(self.offset)).unwrap_or(usize::MAX)
    }
}

enum StepResult {
    Wrote,
    Blocked,
    Finished,
    /// The output holds `limits.max_output_buffer_bytes`: the next frame waits for a write.
    Full,
}

enum DataOutcome {
    Done,
    Partial(Bytes),
    Blocked(Bytes),
}

enum TimedKind {
    PingAck([u8; 8]),
    SettingsAck,
}

struct Timed {
    due: Instant,
    seq: u64,
    kind: TimedKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Continue { deliver: bool },
    StreamReset,
    Closed,
}

impl Outcome {
    fn proceed(self) -> bool {
        matches!(self, Outcome::Continue { .. })
    }
}

enum Resolved {
    Goaway(ErrorCode, String, Option<ErrorCode>),
    Rst(u32, ErrorCode),
    Close,
    /// Refuse the streams that follow.
    RefuseStreams,
    Ignore,
    Deliver,
    /// Answer the request of this stream with the persona's response.
    Respond(u32, Box<Refusal>),
}

/// The response of a `respond` reaction.
struct Refusal {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    /// GOAWAY with this code once the response is written.
    goaway: Option<ErrorCode>,
}

enum ReadResult {
    Data,
    Eof,
    Timeout,
    Error(String),
}

#[derive(Default)]
struct FpBuilder {
    fp: ClientFingerprint,
    have_settings: bool,
    done: bool,
}

struct Engine {
    persona: Arc<H2Persona>,
    handler: Arc<dyn H2Handler>,
    env: Arc<dyn Env>,
    conn: Arc<ConnInfo>,
    local: LocalSettings,
    is_tls: bool,

    rbuf: BytesMut,
    out: BytesMut,

    peer_max_frame: u32,
    peer_initial_window: u32,
    /// The client's SETTINGS_ENABLE_PUSH (1 until it says otherwise).
    peer_enable_push: bool,
    /// The client's SETTINGS_MAX_CONCURRENT_STREAMS (unlimited until it says otherwise).
    peer_max_concurrent: u32,
    /// Next promised stream identifier.
    next_push_id: u32,
    /// RFC 9218 `(urgency, incremental)` signalled for streams the client has not opened yet
    /// (bounded by `limits.max_concurrent_streams`, open streams included).
    early_priorities: BTreeMap<u32, (u8, bool)>,
    /// Promises planned on this connection (bounded by `push.max_per_connection`).
    pushes_planned: u32,
    /// Virtual time of the proportional scheduler.
    vtime: u64,

    send_conn_window: i64,
    recv_conn_window: i64,
    recv_conn_unacked: u64,

    decoder: Decoder,
    encoder: Encoder,

    streams: BTreeMap<u32, Stream>,
    recently_reset: VecDeque<u32>,
    last_client_stream: u32,
    highest_accepted: u32,
    pending_block: Option<PendingBlock>,

    jobs: BTreeMap<u32, Job>,
    handlers: FuturesUnordered<HandlerFuture>,
    timed: Vec<Timed>,
    timed_seq: u64,

    expect_preface: bool,
    preface_deadline: Option<Instant>,
    preface_sent: bool,
    first_frame_seen: bool,
    peer_eof: bool,
    draining: bool,
    drain_reason: CloseReason,
    stop: Option<CloseReason>,
    linger: bool,
    /// Drop the transport without shutting it down (`errors.abrupt_close`).
    abrupt: bool,
    write_failed: bool,

    rates: Rates,
    buffered_body: u64,
    /// Sums of `Stream::held_headers` and `Stream::held_body`.
    held_headers: u64,
    held_body: u64,

    fp: FpBuilder,
    settings_count: u32,
    unknown_count: u32,
    /// RST_STREAMs on closed streams and GOAWAYs reported, each kind bounded by
    /// `limits.max_telemetry_items`: any number of either frame is legal to send.
    late_resets_reported: u32,
    goaways_reported: u32,
    summary: H2Summary,

    started: Instant,
    last_input: Instant,

    /// Handler-side objects (body streams, response writers) talk to the engine here.
    ctl_tx: mpsc::UnboundedSender<Ctl>,
    ctl_rx: mpsc::UnboundedReceiver<Ctl>,
    /// When our SETTINGS must have been acknowledged.
    settings_ack_deadline: Option<Instant>,
    /// Offsets in `out` where a transport write ends (`data.flush`).
    boundaries: Vec<usize>,
    /// Per violation kind: `Anomaly` events emitted, and occurrences not emitted.
    anomaly_counts: BTreeMap<Violation, (u32, u32)>,
    /// Highest stream opened by an acceptable HEADERS frame (`last_stream: highest_opened`).
    last_opened: u32,
    /// When the last stream was closed: the idle time starts no earlier.
    last_stream_closed: Instant,
    /// When the header block still open was begun.
    block_started: Option<Instant>,
    /// Streams refused for the concurrency limit.
    refused: u32,
    /// Every further stream is refused (`refuse_streams`).
    refusing: bool,
    /// New streams taken since the input last ran dry (`limits.max_new_streams_per_batch`).
    batch_streams: u32,
    /// The input read last had nothing more behind it: the next read starts a batch.
    batch_done: bool,
    /// The next response HEADERS end a write (`preface.split_early_response`).
    split_response: bool,
    /// A read error met while gathering a batch, to act on once the batch is processed.
    input_error: Option<String>,
    /// The request being judged has, after the empty pseudo-header, a field with a
    /// literal name that is not added to the dynamic table.
    later_literal_names: bool,
    /// The GOAWAY to send when the responses under way are done (`reply_when_idle`).
    goaway_when_drained: Option<(ErrorCode, String)>,
    /// A GOAWAY that ends the connection has been written: PINGs and SETTINGS of what is
    /// still being read are not answered.
    closing: bool,
    /// Bytes at the start of `out` that a connection error does not drop: the server's
    /// preface (and the 101 of an h2c upgrade).
    protected: usize,
    /// The client reset a stream whose response was not all written
    /// (`errors.abrupt_close_when_held`).
    response_abandoned: bool,
    /// A response ended in the output since the last write boundary.
    response_ended_in_write: bool,
    /// A response had more to write than `limits.max_output_buffer_bytes` takes.
    output_cut: bool,
    /// The stream whose turn it was then, under `scheduling: round_robin`.
    resume_at: Option<u32>,
    /// Highest client stream handed to the handler or answered by the engine.
    last_answered: u32,
    /// Stream of the HEADERS frame whose header has arrived and whose payload has not
    /// (`timeouts.header_block_from_frame_header`).
    partial_headers: Option<u32>,
    /// Stream reset because its header block took too long: the block is decoded when it
    /// ends, and dropped.
    timed_out_block: Option<u32>,
    /// Type of the frame being processed, for `errors.overrides`.
    current_frame: Option<u8>,
    /// Identifier of the SETTINGS parameter being processed.
    current_setting: Option<u16>,
}

impl Engine {
    fn new(
        conn: Arc<ConnInfo>,
        persona: Arc<H2Persona>,
        handler: Arc<dyn H2Handler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let local = persona.local_settings();
        let now = Instant::now();
        let decoder_max = local.header_table_size.max(4096) as usize;
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        Self {
            ctl_tx,
            ctl_rx,
            settings_ack_deadline: None,
            boundaries: Vec::new(),
            anomaly_counts: BTreeMap::new(),
            last_opened: 0,
            last_stream_closed: now,
            block_started: None,
            refused: 0,
            refusing: false,
            protected: 0,
            response_abandoned: false,
            response_ended_in_write: false,
            output_cut: false,
            resume_at: None,
            last_answered: 0,
            partial_headers: None,
            timed_out_block: None,
            current_frame: None,
            current_setting: None,
            encoder: Encoder::new(persona.hpack.clone()),
            decoder: {
                let mut d = Decoder::for_connection(decoder_max);
                d.set_leniency(
                    persona.decoder.allow_long_huffman_padding,
                    persona.decoder.allow_late_size_update,
                );
                d
            },
            is_tls: conn.tls.is_some(),
            local,
            rbuf: BytesMut::new(),
            out: BytesMut::new(),
            peer_max_frame: frame::DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window: frame::DEFAULT_INITIAL_WINDOW,
            peer_enable_push: true,
            peer_max_concurrent: u32::MAX,
            next_push_id: 2,
            pushes_planned: 0,
            early_priorities: BTreeMap::new(),
            vtime: 0,
            send_conn_window: i64::from(frame::DEFAULT_INITIAL_WINDOW),
            recv_conn_window: i64::from(frame::DEFAULT_INITIAL_WINDOW),
            recv_conn_unacked: 0,
            streams: BTreeMap::new(),
            recently_reset: VecDeque::new(),
            last_client_stream: 0,
            highest_accepted: 0,
            pending_block: None,
            jobs: BTreeMap::new(),
            handlers: FuturesUnordered::new(),
            timed: Vec::new(),
            timed_seq: 0,
            expect_preface: false,
            preface_deadline: None,
            preface_sent: false,
            first_frame_seen: false,
            peer_eof: false,
            draining: false,
            drain_reason: CloseReason::Handler,
            stop: None,
            linger: false,
            abrupt: false,
            write_failed: false,
            rates: Rates::default(),
            buffered_body: 0,
            held_headers: 0,
            held_body: 0,
            batch_streams: 0,
            batch_done: true,
            split_response: false,
            input_error: None,
            later_literal_names: false,
            goaway_when_drained: None,
            closing: false,
            fp: FpBuilder::default(),
            settings_count: 0,
            unknown_count: 0,
            late_resets_reported: 0,
            goaways_reported: 0,
            summary: H2Summary::default(),
            started: now,
            last_input: now,
            persona,
            handler,
            env,
            conn,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Top level
    // -----------------------------------------------------------------------------------------

    async fn run<T: Io>(mut self, io: T) -> H2Summary {
        let (mut rd, mut wr) = tokio::io::split(io);
        let mut tmp = vec![0u8; READ_CHUNK].into_boxed_slice();
        if self.persona.preface.timing == PrefaceTiming::OnConnect {
            self.send_preface();
        }
        let h2 = self.entry(&mut rd, &mut wr, &mut tmp).await;
        if h2 {
            self.main_loop(&mut rd, &mut wr, &mut tmp).await;
        }
        self.finish(&mut rd, &mut wr, &mut tmp).await
    }

    async fn main_loop<R, W>(&mut self, rd: &mut R, wr: &mut W, tmp: &mut [u8])
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            let now = Instant::now();
            if self.stop.is_none() {
                self.fire_timed(now);
                self.pump(now);
                if (self.draining || self.peer_eof) && !self.has_work() {
                    if let Some((code, debug)) = self.goaway_when_drained.take() {
                        // In a write of its own, after the last response.
                        self.end_write();
                        self.send_goaway(code, debug.as_bytes());
                        self.linger = true;
                    }
                    let reason = if self.draining {
                        self.drain_reason.clone()
                    } else {
                        CloseReason::PeerClosed
                    };
                    self.stop_with(reason);
                }
            }
            self.track_peak();
            if !self.flush(wr).await || self.stop.is_some() {
                return;
            }
            // Input that is always ready can keep the timer below from being polled.
            tokio::task::coop::consume_budget().await;
            if now >= self.started + ms(self.persona.timeouts.lifetime_ms) {
                self.on_timer(now);
                if self.stop.is_some() {
                    continue;
                }
            }
            let reading = !self.peer_eof && !self.uploads_full();
            if std::mem::take(&mut self.output_cut) {
                // More of the responses is ready: it follows before anything is waited for.
                if self.persona.data.read_while_writing {
                    self.between_writes(rd, tmp, reading).await;
                }
                continue;
            }
            let deadline = self.next_deadline(now);
            let has_handlers = !self.handlers.is_empty();
            tokio::select! {
                r = rd.read(tmp), if reading => self.on_read(r, rd, tmp),
                Some(res) = self.handlers.next(), if has_handlers => {
                    if let Ok((sid, plan)) = res {
                        self.on_plan(sid, plan);
                    }
                }
                Some(msg) = self.ctl_rx.recv() => {
                    self.on_ctl(msg);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    self.on_timer(Instant::now());
                }
            }
        }
    }

    fn on_read<R: AsyncRead + Unpin>(
        &mut self,
        read: std::io::Result<usize>,
        rd: &mut R,
        tmp: &mut [u8],
    ) {
        match read {
            Ok(0) => {
                self.peer_eof = true;
                self.current_frame = None;
                if let Some(code) = self.persona.goaway.on_peer_close
                    && self.first_frame_seen
                {
                    self.send_goaway(code, b"");
                    self.drain_reason = CloseReason::PeerClosed;
                }
            }
            Ok(n) => {
                self.summary.bytes_received += n as u64;
                self.rbuf
                    .extend_from_slice(tmp.get(..n).unwrap_or_default());
                self.last_input = Instant::now();
                // What came with the preface has had its answers written.
                self.split_response = false;
                self.process_batch(rd, tmp);
                if let Some(message) = self.input_error.take() {
                    self.stop_with(CloseReason::IoError { message });
                }
            }
            Err(e) => self.stop_with(CloseReason::IoError {
                message: e.to_string(),
            }),
        }
    }

    /// Between two parts of a large response (`data.read_while_writing`): takes what the
    /// client has sent, what the handlers have answered and the timers that are due,
    /// without waiting for any of it.
    async fn between_writes<R: AsyncRead + Unpin>(
        &mut self,
        rd: &mut R,
        tmp: &mut [u8],
        reading: bool,
    ) {
        // Writes that never wait would otherwise hide that input has arrived.
        tokio::task::yield_now().await;
        if reading
            && self.stop.is_none()
            && let Some(read) = tokio::task::unconstrained(rd.read(tmp)).now_or_never()
        {
            self.on_read(read, rd, tmp);
        }
        while self.stop.is_none()
            && let Some(Some(res)) = self.handlers.next().now_or_never()
        {
            if let Ok((sid, plan)) = res {
                self.on_plan(sid, plan);
            }
        }
        for _ in 0..CTL_PER_WRITE {
            if self.stop.is_some() {
                return;
            }
            let Ok(msg) = self.ctl_rx.try_recv() else {
                break;
            };
            self.on_ctl(msg);
        }
        let now = Instant::now();
        if self.stop.is_none() && self.next_deadline(now) <= now {
            self.on_timer(now);
        }
    }

    /// Processes the input read, together with what the client has already sent behind it
    /// where streams are counted per batch.
    fn process_batch<R: AsyncRead + Unpin>(&mut self, rd: &mut R, tmp: &mut [u8]) {
        if self.batch_done {
            self.batch_streams = 0;
        }
        self.batch_done =
            self.persona.limits.max_new_streams_per_batch.is_none() || self.gather_input(rd, tmp);
        self.process_input();
    }

    /// Adds to the input what the client has already sent, without waiting. True when
    /// nothing more is ready, false when [`BATCH_BYTES`] stopped the gathering.
    fn gather_input<R: AsyncRead + Unpin>(&mut self, rd: &mut R, tmp: &mut [u8]) -> bool {
        while self.rbuf.len() < BATCH_BYTES {
            // Unconstrained: a spent cooperative budget would look like no input.
            match tokio::task::unconstrained(rd.read(tmp)).now_or_never() {
                Some(Ok(n)) if n > 0 => {
                    self.summary.bytes_received += n as u64;
                    self.rbuf
                        .extend_from_slice(tmp.get(..n).unwrap_or_default());
                }
                Some(Err(e)) => {
                    self.input_error = Some(e.to_string());
                    return true;
                }
                // Nothing yet, or the end, which the next read sees again.
                _ => return true,
            }
        }
        false
    }

    /// Under `maximum_on_read` the client is not held back by a stream window, so reading
    /// pauses while this much of the request bodies waits for the handlers.
    fn uploads_full(&self) -> bool {
        self.persona.flow_control.stream == WindowUpdatePolicy::MaximumOnRead
            && self.streams.values().map(|s| s.outstanding).sum::<u64>()
                >= u64::from(self.persona.limits.max_request_body_bytes)
    }

    async fn finish<R, W>(mut self, rd: &mut R, wr: &mut W, tmp: &mut [u8]) -> H2Summary
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let _ = self.flush(wr).await;
        if self.linger && !self.write_failed && !self.peer_eof {
            let until = Instant::now() + ms(self.persona.goaway.linger_ms);
            loop {
                tokio::select! {
                    r = rd.read(tmp) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => self.summary.bytes_received += n as u64,
                    },
                    _ = tokio::time::sleep_until(until) => break,
                }
                if Instant::now() >= until {
                    break;
                }
                tokio::task::coop::consume_budget().await;
            }
        }
        let quiet_close = !self.persona.goaway.shutdown_on_peer_close
            && self.stop == Some(CloseReason::PeerClosed);
        if !self.write_failed && !quiet_close && !self.abrupt {
            let _ = tokio::time::timeout(ms(self.persona.timeouts.write_ms), wr.shutdown()).await;
        }
        for (_, s) in std::mem::take(&mut self.streams) {
            if let Some(a) = s.abort {
                a.abort();
            }
        }
        if !self.fp.done && self.fp.have_settings {
            self.fp.done = true;
            let fp = self.fp.fp.clone();
            self.emit(H2Event::ClientFingerprint(fp.clone()));
            self.summary.fingerprint = Some(fp);
        }
        for (violation, (_, count)) in std::mem::take(&mut self.anomaly_counts) {
            if count > 0 {
                self.emit(H2Event::AnomaliesSuppressed { violation, count });
            }
        }
        if let Some(reason) = self.stop.take() {
            self.summary.close = reason;
        }
        self.summary
    }

    // -----------------------------------------------------------------------------------------
    // Entry: client preface, HTTP/1 detection, h2c upgrade
    // -----------------------------------------------------------------------------------------

    async fn read_more<R: AsyncRead + Unpin>(
        &mut self,
        rd: &mut R,
        tmp: &mut [u8],
        deadline: Instant,
    ) -> ReadResult {
        // The timer is only looked at when a read has to wait: input that is always ready must
        // not get past the deadline, nor keep other tasks waiting.
        tokio::task::coop::consume_budget().await;
        if Instant::now() >= deadline {
            return ReadResult::Timeout;
        }
        match tokio::time::timeout_at(deadline, rd.read(tmp)).await {
            Err(_) => ReadResult::Timeout,
            Ok(Ok(0)) => ReadResult::Eof,
            Ok(Ok(n)) => {
                self.summary.bytes_received += n as u64;
                self.rbuf
                    .extend_from_slice(tmp.get(..n).unwrap_or_default());
                self.last_input = Instant::now();
                ReadResult::Data
            }
            Ok(Err(e)) => ReadResult::Error(e.to_string()),
        }
    }

    /// Returns true when the connection continues as HTTP/2.
    async fn entry<R, W>(&mut self, rd: &mut R, wr: &mut W, tmp: &mut [u8]) -> bool
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let preface_allowed = self.is_tls || self.persona.cleartext.prior_knowledge;
        if self.persona.preface.join_pending_input
            && let Some(Ok(n)) = rd.read(tmp).now_or_never()
            && n > 0
        {
            self.summary.bytes_received += n as u64;
            self.rbuf
                .extend_from_slice(tmp.get(..n).unwrap_or_default());
            self.last_input = Instant::now();
        }
        // With the client preface already here, the answers to what follows it are
        // written together with ours.
        let joined = preface_allowed && matches!(http1::sniff(&self.rbuf), Sniff::Preface);
        if !joined && !self.flush(wr).await {
            return false;
        }
        let deadline = self.started + ms(self.persona.timeouts.preface_ms);
        loop {
            let n = self.rbuf.len().min(PREFACE.len());
            let sniffed = if self.is_tls
                && self.persona.preface.reject_mismatch
                && self.rbuf.get(..n) != PREFACE.get(..n)
            {
                Sniff::Garbage
            } else {
                http1::sniff(&self.rbuf)
            };
            match sniffed {
                Sniff::Preface if preface_allowed => {
                    self.rbuf.advance(PREFACE.len());
                    self.set_mode(if self.is_tls {
                        EntryMode::Tls
                    } else {
                        EntryMode::PriorKnowledge
                    });
                    if self.persona.preface.timing == PrefaceTiming::AfterClientPreface {
                        self.send_preface();
                    }
                    // Holds for the requests read so far, with the preface.
                    self.split_response = self.persona.preface.split_early_response;
                    self.process_batch(rd, tmp);
                    if let Some(message) = self.input_error.take() {
                        self.stop_with(CloseReason::IoError { message });
                    }
                    return self.stop.is_none();
                }
                Sniff::Preface | Sniff::Http1 => {
                    return self.http1(rd, tmp, deadline).await;
                }
                Sniff::Garbage => {
                    self.set_mode(EntryMode::BadPreface);
                    self.violation(
                        Violation::BadPreface,
                        None,
                        "bytes are neither a client preface nor HTTP/1".into(),
                        true,
                    );
                    return false;
                }
                Sniff::Undecided => match self.read_more(rd, tmp, deadline).await {
                    ReadResult::Data => {}
                    ReadResult::Eof => {
                        self.stop_with(CloseReason::PeerClosed);
                        return false;
                    }
                    ReadResult::Timeout => {
                        self.violation(
                            Violation::PrefaceTimeout,
                            None,
                            "no client preface".into(),
                            true,
                        );
                        return false;
                    }
                    ReadResult::Error(message) => {
                        self.stop_with(CloseReason::IoError { message });
                        return false;
                    }
                },
            }
        }
    }

    async fn http1<R>(&mut self, rd: &mut R, tmp: &mut [u8], deadline: Instant) -> bool
    where
        R: AsyncRead + Unpin,
    {
        let max_head = self.persona.limits.max_http1_head_bytes as usize;
        let mut complete = false;
        let mut found = None;
        let mut searched = 0;
        loop {
            // The empty line may have begun in what was searched before.
            found = found.or_else(|| http1::head_end_from(&self.rbuf, searched));
            searched = self.rbuf.len().saturating_sub(2);
            if found.is_some_and(|e| e <= max_head) {
                complete = true;
                break;
            }
            if self.rbuf.len() >= max_head {
                break;
            }
            match self.read_more(rd, tmp, deadline).await {
                ReadResult::Data => {}
                ReadResult::Eof => break,
                ReadResult::Timeout => {
                    self.set_mode(EntryMode::Http1Rejected);
                    self.violation(
                        Violation::PrefaceTimeout,
                        None,
                        "incomplete HTTP/1 request head".into(),
                        true,
                    );
                    return false;
                }
                ReadResult::Error(message) => {
                    self.stop_with(CloseReason::IoError { message });
                    return false;
                }
            }
        }
        let end = found
            .filter(|_| complete)
            .unwrap_or_else(|| self.rbuf.len().min(max_head));
        let raw = self.rbuf.split_to(end).freeze();
        let head = http1::parse_head(raw);
        let upgrade = if complete && !self.is_tls {
            self.persona
                .cleartext
                .h2c_upgrade
                .clone()
                .zip(http1::h2c_upgrade(&head))
        } else {
            None
        };
        self.emit(H2Event::Http1Request {
            raw_head: head.raw.clone(),
            method: head.method.clone(),
            target: head.target.clone(),
            version: head.version.clone(),
            upgrade_h2c: upgrade.is_some(),
        });
        if let Some((policy, up)) = upgrade
            && up.content_length <= u64::from(self.persona.limits.max_request_body_bytes)
        {
            let cl = usize::try_from(up.content_length).unwrap_or(usize::MAX);
            while self.rbuf.len() < cl {
                match self.read_more(rd, tmp, deadline).await {
                    ReadResult::Data => {}
                    ReadResult::Eof => {
                        self.stop_with(CloseReason::PeerClosed);
                        return false;
                    }
                    ReadResult::Timeout => {
                        self.violation(
                            Violation::PrefaceTimeout,
                            None,
                            "incomplete h2c upgrade body".into(),
                            true,
                        );
                        return false;
                    }
                    ReadResult::Error(message) => {
                        self.stop_with(CloseReason::IoError { message });
                        return false;
                    }
                }
            }
            let body = self.rbuf.split_to(cl).freeze();
            self.out.extend_from_slice(policy.response.as_bytes());
            self.protected = self.out.len();
            self.set_mode(EntryMode::H2cUpgrade);
            self.start_upgraded(&head, up.settings, body);
            return self.stop.is_none();
        }
        self.set_mode(EntryMode::Http1Rejected);
        match self.persona.http1_on_h2_endpoint.clone() {
            Http1Reaction::Close => {}
            Http1Reaction::Respond { raw } => {
                self.out.extend_from_slice(raw.as_bytes());
                self.linger = true;
            }
            Http1Reaction::Goaway { code, debug } => {
                self.send_goaway(code, debug.as_bytes());
                self.linger = true;
            }
        }
        self.stop_with(CloseReason::Http1Rejected);
        false
    }

    fn start_upgraded(
        &mut self,
        head: &http1::Http1Head,
        settings: Vec<SettingEntry>,
        body: Bytes,
    ) {
        if self.persona.preface.timing == PrefaceTiming::OnConnect {
            self.send_preface();
        }
        // The client's settings arrive in HTTP2-Settings; the 101 acknowledges them.
        self.fp.have_settings = true;
        self.fp.fp.settings_via_upgrade = true;
        self.fp.fp.settings = settings.iter().take(self.tel()).copied().collect();
        self.settings_count = 1;
        self.emit(H2Event::ClientSettings {
            index: 0,
            params: settings.clone(),
        });
        self.apply_settings(&settings);
        let static_field = |name: &'static str, value: Bytes| DecodedField {
            name: Bytes::from_static(name.as_bytes()),
            value,
            representation: crate::hpack::FieldRepresentation::WithoutIndexing,
            index: None,
            huffman_name: false,
            huffman_value: false,
        };
        let mut fields = vec![
            static_field(":method", head.method.clone()),
            static_field(":scheme", Bytes::from_static(b"http")),
        ];
        if let Some(host) = head.values("host").next() {
            fields.push(static_field(":authority", host.clone()));
        }
        fields.push(static_field(":path", head.target.clone()));
        for (n, v) in &head.headers {
            fields.push(DecodedField {
                name: n.clone(),
                value: v.clone(),
                representation: crate::hpack::FieldRepresentation::WithoutIndexing,
                index: None,
                huffman_name: false,
                huffman_value: false,
            });
        }
        let mut s = self.new_stream();
        s.remote_open = false;
        s.meta.upgraded = true;
        s.meta.body_bytes_received = body.len() as u64;
        s.meta.end_stream_on_headers = body.is_empty();
        s.fields = fields;
        self.buffered_body += body.len() as u64;
        s.body = BytesMut::from(&body[..]);
        self.streams.insert(1, s);
        self.last_client_stream = 1;
        self.highest_accepted = 1;
        self.summary.streams_opened = 1;
        self.expect_preface = true;
        self.preface_deadline = Some(Instant::now() + ms(self.persona.timeouts.preface_ms));
        self.dispatch(1);
    }

    // -----------------------------------------------------------------------------------------
    // Output helpers
    // -----------------------------------------------------------------------------------------

    fn send_preface(&mut self) {
        if self.preface_sent {
            return;
        }
        self.preface_sent = true;
        let p = Arc::clone(&self.persona);
        frame::encode_settings(&mut self.out, false, &p.preface.settings);
        self.summary.frames_sent += 1;
        if let Some(t) = p.timeouts.settings_ack_ms {
            self.settings_ack_deadline = Some(Instant::now() + ms(t));
        }
        for f in &p.preface.then {
            match f {
                PrefaceFrame::WindowUpdate { increment } => {
                    frame::encode_window_update(&mut self.out, 0, *increment);
                    self.recv_conn_window = self
                        .recv_conn_window
                        .saturating_add(i64::from(*increment & MAX_WINDOW))
                        .min(i64::from(MAX_WINDOW));
                }
                PrefaceFrame::Ping { opaque } => {
                    frame::encode_ping(&mut self.out, false, *opaque);
                }
            }
            self.summary.frames_sent += 1;
        }
        self.protected = self.out.len();
    }

    /// Drops the frames queued and not yet written, the server preface apart
    /// (`errors.discard_queued_frames`).
    fn discard_queued(&mut self) {
        let from = self.protected.min(self.out.len());
        // The engine encoded these itself: whole frames only.
        let mut rest = self.out.get(from..).unwrap_or_default();
        let mut dropped = 0u64;
        while let Some(h) = FrameHeader::parse(rest) {
            let Some(after) = rest.get(FRAME_HEADER_LEN.saturating_add(h.length as usize)..) else {
                break;
            };
            rest = after;
            dropped += 1;
        }
        self.summary.frames_sent = self.summary.frames_sent.saturating_sub(dropped);
        self.out.truncate(from);
        self.boundaries.retain(|&b| b <= from);
    }

    fn send_goaway(&mut self, code: ErrorCode, debug: &[u8]) {
        if self.summary.goaway_sent.is_some() {
            return;
        }
        if !self.preface_sent {
            self.send_preface();
        }
        let policy = match self.persona.goaway.shutdown_last_stream {
            Some(p) if code == ErrorCode::NO_ERROR => p,
            _ => self.persona.goaway.last_stream,
        };
        let last = match policy {
            LastStreamPolicy::HighestAnswered => self.last_answered,
            LastStreamPolicy::HighestProcessed => self.highest_accepted,
            LastStreamPolicy::HighestSeen => self.last_client_stream,
            LastStreamPolicy::HighestOpened | LastStreamPolicy::HighestWithinLimit => {
                self.last_opened
            }
            LastStreamPolicy::Zero => 0,
        };
        frame::encode_goaway(&mut self.out, last, code, debug, self.peer_max_frame);
        self.summary.frames_sent += 1;
        let room = (self.peer_max_frame as usize).saturating_sub(8);
        self.summary.goaway_sent = Some(GoawayInfo {
            last_stream_id: last,
            code,
            debug: Bytes::copy_from_slice(debug.get(..room.min(debug.len())).unwrap_or_default()),
        });
        self.draining = true;
    }

    fn reset_stream(&mut self, sid: u32, code: ErrorCode) {
        frame::encode_rst_stream(&mut self.out, sid, code);
        self.summary.frames_sent += 1;
        self.boundary(false);
        self.summary.server_resets += 1;
        self.drop_stream(sid);
        self.recently_reset.push_back(sid);
        while self.recently_reset.len() > self.persona.limits.max_concurrent_streams as usize {
            self.recently_reset.pop_front();
        }
        let now = self.env.monotonic();
        if self.rates.reset.hit(now, self.persona.limits.reset_flood) {
            self.violation(
                Violation::ResetFlood,
                None,
                "too many streams reset by the server".into(),
                false,
            );
        }
    }

    fn drop_stream(&mut self, sid: u32) {
        if let Some(s) = self.streams.remove(&sid) {
            if self.keeps_tree() {
                // §5.3.4: what depended on a closed stream depends on its parent.
                let parent = s.priority.map_or(0, |p| p.dependency);
                for p in self
                    .streams
                    .values_mut()
                    .filter_map(|s| s.priority.as_mut())
                {
                    if p.dependency == sid {
                        p.dependency = parent;
                    }
                }
            }
            self.buffered_body = self.buffered_body.saturating_sub(s.body.len() as u64);
            self.held_headers = self.held_headers.saturating_sub(s.held_headers);
            self.held_body = self.held_body.saturating_sub(s.held_body);
            if let Some(a) = s.abort {
                a.abort();
            }
            if let Some(b) = &s.budget {
                b.close();
            }
            if s.outstanding > 0 {
                // Bytes the handler will never take still count against the connection
                // window: give them back.
                self.buffered_body = self.buffered_body.saturating_sub(s.outstanding);
                self.recv_conn_unacked = self.recv_conn_unacked.saturating_add(s.outstanding);
                self.credit_connection();
            }
        }
        self.jobs.remove(&sid);
        self.last_stream_closed = Instant::now();
    }

    /// Ends a transport write here.
    fn end_write(&mut self) {
        self.response_ended_in_write = false;
        if self.boundaries.last() != Some(&self.out.len()) {
            self.boundaries.push(self.out.len());
        }
    }

    /// Ends a transport write here when `data.flush` asks for it after this kind of frame.
    fn boundary(&mut self, headers: bool) {
        let mark = match self.persona.data.flush {
            FlushPolicy::Batch => false,
            FlushPolicy::AfterHeaders => headers,
            FlushPolicy::PerFrame => true,
        } || (headers && std::mem::take(&mut self.split_response));
        if mark && self.boundaries.last() != Some(&self.out.len()) {
            self.boundaries.push(self.out.len());
        }
    }

    fn queue_timed(&mut self, kind: TimedKind, delay_ms: u64, flood: Violation) {
        if delay_ms == 0 {
            self.write_timed(kind);
            return;
        }
        if self.timed.len() >= self.persona.limits.max_pending_control_frames as usize {
            self.violation(flood, None, "too many pending control frames".into(), false);
            return;
        }
        self.timed_seq += 1;
        self.timed.push(Timed {
            due: Instant::now() + ms(delay_ms),
            seq: self.timed_seq,
            kind,
        });
    }

    fn write_timed(&mut self, kind: TimedKind) {
        if self.closing {
            return;
        }
        match kind {
            TimedKind::PingAck(opaque) => frame::encode_ping(&mut self.out, true, opaque),
            TimedKind::SettingsAck => frame::encode_settings(&mut self.out, true, &[]),
        }
        self.summary.frames_sent += 1;
    }

    fn fire_timed(&mut self, now: Instant) {
        if self.timed.is_empty() {
            return;
        }
        self.timed.sort_by_key(|t| (t.due, t.seq));
        let due = self.timed.iter().take_while(|t| t.due <= now).count();
        let fired: Vec<Timed> = self.timed.drain(..due).collect();
        for t in fired {
            self.write_timed(t.kind);
        }
    }

    async fn flush<W: AsyncWrite + Unpin>(&mut self, wr: &mut W) -> bool {
        if self.out.is_empty() {
            return true;
        }
        if self.write_failed {
            self.out.clear();
            self.boundaries.clear();
            return false;
        }
        let keep = if self.output_cut && self.stop.is_none() {
            self.record_remainder()
        } else {
            0
        };
        let end = self.out.len().saturating_sub(keep);
        // Where the frames that may still be dropped start in what stays.
        let mut frame = self.protected;
        while keep > 0 && frame < end {
            let Some(h) = self.out.get(frame..).and_then(FrameHeader::parse) else {
                break;
            };
            frame = frame.saturating_add(FRAME_HEADER_LEN + h.length as usize);
        }
        let data = self.out.split_to(end).freeze();
        self.protected = frame.saturating_sub(end);
        self.response_ended_in_write &= keep > 0;
        let cuts = std::mem::take(&mut self.boundaries);
        self.summary.bytes_sent += data.len() as u64;
        let write = async {
            let mut start = 0usize;
            for end in cuts.iter().copied().chain(std::iter::once(data.len())) {
                let end = end.min(data.len());
                if end > start {
                    let mut rest = data.get(start..end).unwrap_or_default();
                    while !rest.is_empty() {
                        // Lets the limit and other tasks run however small the writes are.
                        tokio::task::coop::consume_budget().await;
                        let n = wr.write(rest).await?;
                        if n == 0 {
                            return Err(std::io::ErrorKind::WriteZero.into());
                        }
                        rest = rest.get(n..).unwrap_or_default();
                    }
                    wr.flush().await?;
                    start = end;
                }
            }
            Ok::<(), std::io::Error>(())
        };
        match tokio::time::timeout(ms(self.persona.timeouts.write_ms), write).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                self.write_failed = true;
                self.stop_with(CloseReason::IoError {
                    message: e.to_string(),
                });
                false
            }
            Err(_) => {
                self.write_failed = true;
                self.stop_with(CloseReason::WriteTimeout);
                false
            }
        }
    }

    /// The bytes at the end of the output that stay for the next write when a response
    /// goes on in it. What leaves then ends where a TLS record of one large write would,
    /// so the records are those of one write.
    fn record_remainder(&self) -> usize {
        let from = self.boundaries.last().copied().unwrap_or(0);
        let rest = self.out.len().saturating_sub(from) % TLS_RECORD;
        if rest < self.out.len() { rest } else { 0 }
    }

    /// The output holds `limits.max_output_buffer_bytes` or more.
    fn output_full(&self) -> bool {
        self.out.len() >= self.persona.limits.max_output_buffer_bytes as usize
    }

    // -----------------------------------------------------------------------------------------
    // State helpers
    // -----------------------------------------------------------------------------------------

    fn tel(&self) -> usize {
        self.persona.limits.max_telemetry_items as usize
    }

    fn emit(&self, event: H2Event) {
        self.handler.on_event(&self.conn, &event);
    }

    fn set_mode(&mut self, mode: EntryMode) {
        self.summary.mode = mode;
        self.emit(H2Event::Entry { mode });
    }

    fn stop_with(&mut self, reason: CloseReason) {
        if self.stop.is_none() {
            self.stop = Some(reason);
        }
    }

    fn has_work(&self) -> bool {
        !self.handlers.is_empty() || !self.jobs.is_empty() || !self.timed.is_empty()
    }

    fn track_peak(&mut self) {
        let pending = self.pending_block.as_ref().map_or(0, |p| p.block.len());
        let total = (self.rbuf.len() + pending + self.out.len()) as u64 + self.buffered_body;
        self.summary.peak_buffered_bytes = self.summary.peak_buffered_bytes.max(total);
    }

    fn new_stream(&self) -> Stream {
        // Until the client acknowledges our SETTINGS it may use the default window.
        let recv = self
            .local
            .initial_window_size
            .max(frame::DEFAULT_INITIAL_WINDOW);
        Stream {
            remote_open: true,
            local_open: true,
            dispatched: false,
            refused: false,
            recv_window: i64::from(recv),
            recv_unacked: 0,
            send_window: i64::from(self.peer_initial_window),
            fields: Vec::new(),
            body: BytesMut::new(),
            trailers: Vec::new(),
            meta: StreamMeta::default(),
            anomalies: Vec::new(),
            content_length: None,
            body_limit_hit: false,
            abort: None,
            body_tx: None,
            queued_parts: 0,
            joined: BytesMut::new(),
            outstanding: 0,
            budget: None,
            priority: None,
            urgency: 3,
            incremental: false,
            push_source: None,
            promised: 0,
            window_opened: false,
            held_headers: 0,
            held_body: 0,
        }
    }

    /// No frame has opened or reserved `sid` yet.
    fn is_idle(&self, sid: u32) -> bool {
        if sid.is_multiple_of(2) {
            sid >= self.next_push_id
        } else {
            sid > self.last_client_stream
        }
    }

    fn next_deadline(&self, now: Instant) -> Instant {
        let t = &self.persona.timeouts;
        let mut d = self.started + ms(t.lifetime_ms);
        if let Some(p) = self.preface_deadline.filter(|_| self.expect_preface) {
            d = d.min(p);
        }
        if let Some(s) = self.settings_ack_deadline {
            d = d.min(s);
        }
        if let Some(at) = self.idle_deadline() {
            d = d.min(at);
        }
        if let (Some(started), Some(limit)) = (self.block_started, t.header_block_ms) {
            d = d.min(started + ms(limit));
        }
        for x in &self.timed {
            d = d.min(x.due);
        }
        for j in self.jobs.values() {
            if let Some(w) = j.wake_at {
                d = d.min(w);
            }
            if let Some(s) = j.stall_since {
                d = d.min(self.stalled_since(s) + ms(t.send_stall_ms));
            }
        }
        d.max(now)
    }

    /// The time a response blocked since `since` is counted from.
    fn stalled_since(&self, since: Instant) -> Instant {
        if self.persona.timeouts.send_stall_resets_on_input {
            since.max(self.last_input)
        } else {
            since
        }
    }

    /// When the connection counts as idle too long; `None` while something is under way.
    fn idle_deadline(&self) -> Option<Instant> {
        let t = &self.persona.timeouts;
        // A header block with a time limit of its own holds the idle timer off.
        if self.has_work()
            || self.peer_eof
            || (self.block_started.is_some() && t.header_block_ms.is_some())
        {
            return None;
        }
        let limit = if self.summary.streams_opened > 0 || self.last_opened > 0 {
            t.idle_after_request_ms.unwrap_or(t.idle_ms)
        } else {
            t.idle_ms
        };
        let incomplete = self.incomplete();
        let from = if t.idle_resets_on_input || incomplete {
            self.last_input.max(self.last_stream_closed)
        } else {
            self.last_stream_closed
        };
        Some(from + ms(limit))
    }

    /// A frame or a header block is half received, or the client's SETTINGS have not come.
    fn incomplete(&self) -> bool {
        !self.rbuf.is_empty() || !self.first_frame_seen || self.pending_block.is_some()
    }

    fn on_timer(&mut self, now: Instant) {
        let t = self.persona.timeouts;
        if now >= self.started + ms(t.lifetime_ms) {
            self.violation(
                Violation::LifetimeExceeded,
                None,
                "connection lifetime reached".into(),
                true,
            );
            return;
        }
        if self.expect_preface && self.preface_deadline.is_some_and(|p| now >= p) {
            self.violation(
                Violation::PrefaceTimeout,
                None,
                "no client preface".into(),
                true,
            );
            return;
        }
        if self.settings_ack_deadline.is_some_and(|s| now >= s) {
            self.settings_ack_deadline = None;
            let o = self.violation(
                Violation::SettingsTimeout,
                None,
                "SETTINGS not acknowledged".into(),
                false,
            );
            if !o.proceed() {
                return;
            }
        }
        if let (Some(started), Some(limit)) = (self.block_started, t.header_block_ms)
            && now >= started + ms(limit)
        {
            self.block_started = None;
            let sid = self
                .pending_block
                .as_ref()
                .map(|p| p.stream_id)
                .or(self.partial_headers);
            let o = self.violation(
                Violation::HeaderBlockTimeout,
                sid,
                "header block not finished".into(),
                false,
            );
            if o == Outcome::StreamReset
                && let Some(sid) = sid
            {
                // The block is still decoded when it ends; the stream is gone.
                self.last_client_stream = self.last_client_stream.max(sid);
                self.timed_out_block = Some(sid);
            }
            if !o.proceed() && self.stop.is_some() {
                return;
            }
        }
        if self.idle_deadline().is_some_and(|at| now >= at) {
            let incomplete = self.incomplete();
            // The type of the half-received frame, for `errors.overrides`.
            self.current_frame = FrameHeader::parse(&self.rbuf).map(|h| h.kind);
            let v = if incomplete && self.listed(Violation::IncompleteFrameTimeout) {
                Violation::IncompleteFrameTimeout
            } else {
                Violation::IdleTimeout
            };
            self.violation(v, None, "idle connection".into(), true);
            return;
        }
        let stalled: Vec<u32> = self
            .jobs
            .iter()
            .filter(|(_, j)| {
                j.stall_since
                    .is_some_and(|s| now >= self.stalled_since(s) + ms(t.send_stall_ms))
            })
            .map(|(sid, _)| *sid)
            .collect();
        for sid in stalled {
            if self.stop.is_some() {
                return;
            }
            let o = self.violation(
                Violation::SendStall,
                Some(sid),
                "response blocked by flow control".into(),
                false,
            );
            if o.proceed()
                && let Some(j) = self.jobs.get_mut(&sid)
            {
                j.stall_since = Some(now);
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Violations
    // -----------------------------------------------------------------------------------------

    /// Whether the persona lets a request with `v` through.
    fn lets_through(&self, v: Violation) -> bool {
        matches!(
            self.persona.errors.reactions.get(&v),
            Some(Reaction::Deliver | Reaction::Ignore)
        )
    }

    /// Whether the persona names a reaction for `v`.
    fn listed(&self, v: Violation) -> bool {
        self.persona.errors.reactions.contains_key(&v)
            || self
                .persona
                .errors
                .overrides
                .iter()
                .any(|o| o.violation == v)
    }

    fn resolve_explicit(r: &Reaction, stream: Option<u32>) -> Option<Resolved> {
        Some(match r {
            Reaction::Rfc => return None,
            Reaction::Goaway {
                code,
                debug,
                followed_by,
            } => Resolved::Goaway(*code, debug.clone(), *followed_by),
            Reaction::RstStream { code } => match stream {
                Some(s) => Resolved::Rst(s, *code),
                None => Resolved::Goaway(*code, String::new(), None),
            },
            Reaction::Close => Resolved::Close,
            Reaction::RefuseStreams => Resolved::RefuseStreams,
            Reaction::Ignore => Resolved::Ignore,
            Reaction::Deliver => Resolved::Deliver,
            // Applies only to a request not yet handed over ([`Engine::resolve`]).
            Reaction::Respond { .. } => return None,
        })
    }

    fn resolve(&self, v: Violation, stream: Option<u32>) -> Resolved {
        let configured = self
            .persona
            .errors
            .overrides
            .iter()
            .find(|o| {
                o.violation == v
                    && o.frame.is_none_or(|f| self.current_frame == Some(f))
                    && o.setting.is_none_or(|s| self.current_setting == Some(s))
            })
            .map(|o| &o.reaction)
            .or_else(|| self.persona.errors.reactions.get(&v))
            .cloned()
            .unwrap_or(Reaction::Rfc);
        if let Reaction::Respond {
            status,
            headers,
            body,
            goaway_on_later_literal_names,
        } = &configured
            && v.is_request_level()
            && let Some(sid) = stream
            && self.streams.get(&sid).is_some_and(|s| !s.dispatched)
        {
            return Resolved::Respond(
                sid,
                Box::new(Refusal {
                    status: *status,
                    headers: headers.clone(),
                    body: body.clone(),
                    goaway: goaway_on_later_literal_names.filter(|_| self.later_literal_names),
                }),
            );
        }
        if let Some(r) = Self::resolve_explicit(&configured, stream) {
            return r;
        }
        match v.rfc_default() {
            RfcDefault::Connection(c) => Resolved::Goaway(c, String::new(), None),
            RfcDefault::Stream(c) | RfcDefault::Either(c) => match stream {
                Some(s) => Resolved::Rst(s, c),
                None => Resolved::Goaway(c, String::new(), None),
            },
            RfcDefault::Ignore => Resolved::Ignore,
            RfcDefault::Unspecified => {
                Self::resolve_explicit(&self.persona.errors.fallback, stream)
                    .unwrap_or(Resolved::Close)
            }
        }
    }

    /// Records a violation that the server is known to pass over in silence.
    fn ignored(&mut self, v: Violation, sid: u32, detail: &str) {
        self.summary.violations_total = self.summary.violations_total.saturating_add(1);
        if self.summary.violations.len() < self.tel() {
            self.summary.violations.push(v);
        }
        self.emit_anomaly(v, Some(sid), detail.into(), AppliedReaction::Ignore);
    }

    /// Applies the persona's reaction to `v`. `fatal` means the connection cannot continue
    /// whatever the reaction (HPACK state lost, framing lost, timeouts).
    fn violation(
        &mut self,
        v: Violation,
        stream: Option<u32>,
        detail: String,
        fatal: bool,
    ) -> Outcome {
        self.summary.violations_total = self.summary.violations_total.saturating_add(1);
        if self.summary.violations.len() < self.tel() {
            self.summary.violations.push(v);
        }
        let resolved = self.resolve(v, stream);
        let errors = &self.persona.errors;
        if matches!(resolved, Resolved::Goaway(..) | Resolved::Close)
            && ((errors.abrupt_close.contains(&v) && !self.streams.is_empty())
                || (errors.abrupt_close_when_held && self.holds_response()))
        {
            self.abrupt = true;
            // Input left unread would turn the close into a reset.
            self.linger = true;
        }
        let (applied, outcome) = match resolved {
            Resolved::Goaway(code, debug, followed_by) => {
                let first = self.summary.goaway_sent.is_none();
                if first && self.persona.errors.discard_queued_frames {
                    self.discard_queued();
                } else if first
                    && self.response_ended_in_write
                    && self.persona.errors.goaway_apart_from_response
                {
                    self.end_write();
                }
                self.send_goaway(code, debug.as_bytes());
                if first && let Some(second) = followed_by {
                    // From another part of the server: in a write of its own.
                    self.end_write();
                    frame::encode_goaway(&mut self.out, 0, second, &[], self.peer_max_frame);
                    self.summary.frames_sent += 1;
                }
                self.linger = true;
                self.stop_with(CloseReason::Violation { violation: v });
                (AppliedReaction::Goaway { code, debug }, Outcome::Closed)
            }
            Resolved::Rst(sid, code) => {
                let applied = AppliedReaction::RstStream {
                    stream_id: sid,
                    code,
                };
                self.emit_anomaly(v, stream, detail, applied);
                self.reset_stream(sid, code);
                if fatal {
                    self.stop_with(CloseReason::Violation { violation: v });
                    return Outcome::Closed;
                }
                return Outcome::StreamReset;
            }
            Resolved::Respond(sid, refusal) => {
                let applied = AppliedReaction::Respond {
                    stream_id: sid,
                    status: refusal.status,
                };
                self.emit_anomaly(v, stream, detail, applied);
                self.refuse(sid, v, *refusal);
                return Outcome::StreamReset;
            }
            Resolved::Close => {
                self.stop_with(CloseReason::Violation { violation: v });
                (AppliedReaction::Close, Outcome::Closed)
            }
            Resolved::RefuseStreams => {
                self.refusing = true;
                if fatal {
                    self.stop_with(CloseReason::Violation { violation: v });
                    (AppliedReaction::Ignore, Outcome::Closed)
                } else {
                    (
                        AppliedReaction::Ignore,
                        Outcome::Continue { deliver: false },
                    )
                }
            }
            Resolved::Ignore if fatal => {
                self.stop_with(CloseReason::Violation { violation: v });
                (AppliedReaction::Ignore, Outcome::Closed)
            }
            Resolved::Deliver if fatal => {
                self.stop_with(CloseReason::Violation { violation: v });
                (AppliedReaction::Deliver, Outcome::Closed)
            }
            Resolved::Ignore => (
                AppliedReaction::Ignore,
                Outcome::Continue { deliver: false },
            ),
            Resolved::Deliver => (
                AppliedReaction::Deliver,
                Outcome::Continue { deliver: true },
            ),
        };
        self.emit_anomaly(v, stream, detail, applied);
        outcome
    }

    /// A response waits for flow-control window, or the client reset one that was not all
    /// written.
    fn holds_response(&self) -> bool {
        self.response_abandoned || self.jobs.values().any(|j| j.stall_since.is_some())
    }

    /// Answers the request of `sid` with `r`; the handler never sees it.
    fn refuse(&mut self, sid: u32, v: Violation, r: Refusal) {
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        s.dispatched = true;
        s.refused = true;
        s.content_length = None;
        self.last_answered = self.last_answered.max(sid);
        let fields = std::mem::take(&mut s.fields);
        let held = std::mem::take(&mut s.body);
        self.buffered_body = self.buffered_body.saturating_sub(held.len() as u64);
        let head = fields
            .iter()
            .any(|f| f.name.as_ref() == b":method" && f.value.as_ref() == b"HEAD");
        self.extract_credentials(sid, &fields);
        let authority = fields
            .iter()
            .find(|f| f.name.as_ref() == b":authority")
            .map(|f| f.value.clone())
            .unwrap_or_default();
        self.emit(H2Event::RequestRefused {
            stream_id: sid,
            violation: v,
            status: r.status,
            fields,
        });
        let date = crate::date::imf_fixdate(self.env.now());
        let mut body = r.body;
        if body.contains("{authority_") {
            let (host, port) = virtual_host(&authority);
            // The host last: it is the client's and is not looked at again.
            body = body
                .replace("{authority_port}", &port)
                .replace("{authority_host}", &host);
        }
        let length = body.len().to_string();
        let mut response = Response::new(r.status);
        for (name, value) in r.headers {
            response = response.header(
                name,
                value
                    .replace("{date}", &date)
                    .replace("{body_length}", &length),
            );
        }
        if !head {
            response = response.body(body);
        }
        self.on_plan(sid, ResponsePlan::Respond(response));
        if let Some(code) = r.goaway
            && let Some(job) = self.jobs.get_mut(&sid)
        {
            job.blocked = false;
            job.steps.push_back(Step::GoawayFor(code, v));
        }
    }

    /// Emits an `Anomaly` event unless this kind already reached
    /// `limits.max_anomaly_events_per_kind` (then it is counted for `AnomaliesSuppressed`).
    fn emit_anomaly(
        &mut self,
        v: Violation,
        stream: Option<u32>,
        detail: String,
        reaction: AppliedReaction,
    ) {
        let max = self.persona.limits.max_anomaly_events_per_kind;
        let c = self.anomaly_counts.entry(v).or_insert((0, 0));
        if c.0 >= max {
            c.1 = c.1.saturating_add(1);
            return;
        }
        c.0 = c.0.saturating_add(1);
        self.emit(H2Event::Anomaly {
            violation: v,
            stream_id: stream,
            detail,
            reaction,
        });
    }

    // -----------------------------------------------------------------------------------------
    // Input
    // -----------------------------------------------------------------------------------------

    fn process_input(&mut self) {
        loop {
            if self.stop.is_some() {
                return;
            }
            if self.expect_preface {
                let n = self.rbuf.len().min(PREFACE.len());
                if self.rbuf.get(..n) != PREFACE.get(..n) {
                    self.violation(
                        Violation::BadPreface,
                        None,
                        "client preface mismatch after upgrade".into(),
                        true,
                    );
                    return;
                }
                if n < PREFACE.len() {
                    return;
                }
                self.rbuf.advance(PREFACE.len());
                self.expect_preface = false;
                if self.persona.preface.timing == PrefaceTiming::AfterClientPreface {
                    self.send_preface();
                }
                continue;
            }
            let Some(h) = FrameHeader::parse(&self.rbuf) else {
                return;
            };
            if h.length > self.local.max_frame_size {
                self.violation(
                    Violation::FrameTooLarge,
                    (h.stream_id != 0).then_some(h.stream_id),
                    format!("{} frame of {} bytes", frame::kind_name(h.kind), h.length),
                    true,
                );
                return;
            }
            let total = FRAME_HEADER_LEN + h.length as usize;
            if self.rbuf.len() < total {
                self.on_partial_frame(h);
                return;
            }
            self.partial_headers = None;
            let mut bytes = self.rbuf.split_to(total);
            bytes.advance(FRAME_HEADER_LEN);
            self.summary.frames_received += 1;
            self.on_frame(h, bytes.freeze());
            if self.persona.data.respond_inline && self.stop.is_none() {
                // What the handler answers without waiting is written before the next
                // frame is looked at. (The main loop polls the rest with its own waker.)
                while let Some(Some(res)) = self.handlers.next().now_or_never() {
                    if let Ok((sid, plan)) = res {
                        self.on_plan(sid, plan);
                    }
                }
                self.pump(Instant::now());
            }
        }
    }

    /// The header of a frame has arrived and its payload has not.
    fn on_partial_frame(&mut self, h: FrameHeader) {
        let t = &self.persona.timeouts;
        if h.kind != kind::HEADERS
            || !t.header_block_from_frame_header
            || t.header_block_ms.is_none()
            || self.pending_block.is_some()
            || self.partial_headers == Some(h.stream_id)
        {
            return;
        }
        self.partial_headers = Some(h.stream_id);
        self.block_started = Some(Instant::now());
        // The server has opened the stream on the frame header.
        self.note_opened(h.stream_id);
    }

    /// Counts `sid` for `last_stream: highest_opened` when a HEADERS frame may open it.
    fn note_opened(&mut self, sid: u32) {
        let over_limit = self.persona.goaway.last_stream == LastStreamPolicy::HighestWithinLimit
            && self.open_client_streams() >= self.persona.limits.max_concurrent_streams as usize;
        if sid % 2 == 1 && sid > self.last_client_stream && !over_limit {
            self.last_opened = self.last_opened.max(sid);
        }
    }

    fn on_frame(&mut self, h: FrameHeader, payload: Bytes) {
        if h.reserved
            && !self
                .violation(
                    Violation::ReservedBitSet,
                    None,
                    "reserved stream-identifier bit set".into(),
                    false,
                )
                .proceed()
        {
            return;
        }
        if !self.fp.done && self.fp.fp.frames_before_request.len() < self.tel() {
            self.fp.fp.frames_before_request.push(h.kind);
        }
        self.current_frame = Some(h.kind);
        self.current_setting = None;
        if !self.first_frame_seen {
            self.first_frame_seen = true;
            if h.kind != kind::SETTINGS {
                let o = self.violation(
                    Violation::FirstFrameNotSettings,
                    None,
                    format!("first frame is {}", frame::kind_name(h.kind)),
                    false,
                );
                if !o.proceed() {
                    return;
                }
                self.send_preface();
            } else if h.flags & flags::ACK != 0
                && self.listed(Violation::SettingsAckFirst)
                && !self
                    .violation(
                        Violation::SettingsAckFirst,
                        None,
                        "first frame is a SETTINGS acknowledgement".into(),
                        false,
                    )
                    .proceed()
            {
                return;
            }
        }
        if let Some(p) = &self.pending_block
            && (h.kind != kind::CONTINUATION || h.stream_id != p.stream_id)
        {
            self.violation(
                Violation::ContinuationExpected,
                None,
                format!("{} while a header block is open", frame::kind_name(h.kind)),
                true,
            );
            return;
        }
        let frame = match frame::decode_payload(&h, payload) {
            Ok(f) => f,
            Err(e) => {
                let stream = (h.stream_id != 0).then_some(h.stream_id);
                let v = match e {
                    FrameError::StreamIdRequired => Violation::StreamIdRequired,
                    FrameError::StreamIdForbidden => Violation::StreamIdForbidden,
                    FrameError::BadLength if h.kind == kind::PRIORITY => {
                        Violation::InvalidPriorityFrame
                    }
                    FrameError::BadLength => Violation::InvalidFrameLength,
                    FrameError::BadPadding => Violation::InvalidPadding,
                };
                let carries_block = matches!(
                    h.kind,
                    kind::HEADERS | kind::CONTINUATION | kind::PUSH_PROMISE
                );
                self.violation(
                    v,
                    stream,
                    format!("{} frame: {e:?}", frame::kind_name(h.kind)),
                    carries_block,
                );
                return;
            }
        };
        match frame {
            Frame::Settings { ack, params } => self.on_settings(ack, params),
            Frame::Ping { ack, opaque } => self.on_ping(ack, opaque),
            Frame::Goaway {
                last_stream_id,
                code,
                debug,
            } => self.on_goaway(last_stream_id, code, debug),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.on_window_update(stream_id, increment),
            Frame::RstStream { stream_id, code } => self.on_rst_stream(stream_id, code),
            Frame::Priority { stream_id, spec } => self.on_priority(stream_id, spec),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority,
                fragment,
                pad_len,
            } => self.on_headers(
                h.flags,
                stream_id,
                end_stream,
                end_headers,
                priority,
                fragment,
                pad_len.is_some(),
            ),
            Frame::Continuation {
                end_headers,
                fragment,
                ..
            } => self.on_continuation(end_headers, fragment),
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_len,
                ..
            } => self.on_data(stream_id, end_stream, data, flow_len),
            Frame::PushPromise { stream_id, .. } => {
                self.violation(
                    Violation::PushPromiseReceived,
                    Some(stream_id),
                    "PUSH_PROMISE from a client".into(),
                    true,
                );
            }
            Frame::Unknown {
                kind,
                stream_id,
                payload,
                ..
            } if kind == PRIORITY_UPDATE && self.persona.data.priority == PriorityMode::Rfc9218 => {
                if stream_id == 0 {
                    self.on_priority_update(&payload);
                } else {
                    self.violation(
                        Violation::StreamIdForbidden,
                        None,
                        format!("PRIORITY_UPDATE on stream {stream_id}"),
                        false,
                    );
                }
            }
            Frame::Unknown {
                kind,
                flags,
                stream_id,
                payload,
            } => {
                if self.unknown_count < self.persona.limits.max_telemetry_items {
                    self.unknown_count += 1;
                    self.emit(H2Event::UnknownFrame {
                        kind,
                        flags,
                        stream_id,
                        length: payload.len() as u32,
                    });
                }
                self.violation(
                    Violation::UnknownFrameType,
                    (stream_id != 0).then_some(stream_id),
                    format!("frame type 0x{kind:02x}"),
                    false,
                );
            }
        }
    }

    fn on_settings(&mut self, ack: bool, params: Vec<SettingEntry>) {
        if ack {
            if self.preface_sent {
                self.settings_ack_deadline = None;
            }
            return;
        }
        let now = self.env.monotonic();
        if self
            .rates
            .settings
            .hit(now, self.persona.limits.settings_flood)
        {
            self.violation(
                Violation::SettingsFlood,
                None,
                "SETTINGS flood".into(),
                false,
            );
            return;
        }
        let index = self.settings_count;
        self.settings_count = self.settings_count.saturating_add(1);
        if (index as usize) < self.tel() {
            self.emit(H2Event::ClientSettings {
                index,
                params: params.iter().take(self.tel()).copied().collect(),
            });
        }
        if !self.fp.have_settings {
            self.fp.have_settings = true;
            self.fp.fp.settings = params.iter().take(self.tel()).copied().collect();
        }
        if !self.apply_settings(&params) {
            return;
        }
        let ack_policy = self.persona.settings_ack;
        let need_preface =
            !self.preface_sent && self.persona.preface.timing == PrefaceTiming::AfterClientSettings;
        if need_preface && !ack_policy.before_server_preface {
            self.send_preface();
        }
        if ack_policy.send {
            self.queue_timed(
                TimedKind::SettingsAck,
                ack_policy.delay_ms,
                Violation::SettingsFlood,
            );
        }
        if need_preface && ack_policy.before_server_preface {
            self.send_preface();
        }
    }

    /// Applies peer settings in order. False when the connection is closing.
    fn apply_settings(&mut self, params: &[SettingEntry]) -> bool {
        // A stream window or the frame size changed.
        let mut resized = false;
        for e in params {
            let v = e.value;
            // For `errors.overrides`.
            self.current_setting = Some(e.id.0);
            match e.id {
                SettingId::HEADER_TABLE_SIZE => self.encoder.set_peer_table_size(v),
                SettingId::ENABLE_PUSH if v <= 1 => self.peer_enable_push = v == 1,
                SettingId::MAX_CONCURRENT_STREAMS => self.peer_max_concurrent = v,
                SettingId::ENABLE_PUSH
                | SettingId::ENABLE_CONNECT_PROTOCOL
                | SettingId::NO_RFC7540_PRIORITIES
                    if v > 1 =>
                {
                    if !self
                        .violation(
                            Violation::InvalidSettingValue,
                            None,
                            format!("{} = {v}", e.id),
                            false,
                        )
                        .proceed()
                    {
                        return false;
                    }
                }
                SettingId::INITIAL_WINDOW_SIZE => {
                    if v > MAX_WINDOW {
                        if !self
                            .violation(
                                Violation::InitialWindowTooLarge,
                                None,
                                format!("INITIAL_WINDOW_SIZE = {v}"),
                                false,
                            )
                            .proceed()
                        {
                            return false;
                        }
                        continue;
                    }
                    let delta = i64::from(v) - i64::from(self.peer_initial_window);
                    self.peer_initial_window = v;
                    resized |= delta != 0;
                    let mut overflow = false;
                    for s in self.streams.values_mut() {
                        s.send_window += delta;
                        if s.send_window > i64::from(MAX_WINDOW) {
                            overflow = true;
                            s.send_window = i64::from(MAX_WINDOW);
                        }
                    }
                    if overflow
                        && !self
                            .violation(
                                Violation::WindowOverflow,
                                None,
                                "INITIAL_WINDOW_SIZE change overflows a stream window".into(),
                                false,
                            )
                            .proceed()
                    {
                        return false;
                    }
                }
                SettingId::MAX_FRAME_SIZE => {
                    if !(frame::DEFAULT_MAX_FRAME_SIZE..=frame::MAX_MAX_FRAME_SIZE).contains(&v) {
                        if !self
                            .violation(
                                Violation::InvalidSettingValue,
                                None,
                                format!("MAX_FRAME_SIZE = {v}"),
                                false,
                            )
                            .proceed()
                        {
                            return false;
                        }
                    } else {
                        resized |= self.peer_max_frame != v;
                        self.peer_max_frame = v;
                    }
                }
                _ => {}
            }
        }
        // Once, however many entries the frame holds.
        if resized {
            self.unblock();
        }
        true
    }

    fn on_ping(&mut self, ack: bool, opaque: [u8; 8]) {
        if ack {
            return;
        }
        let now = self.env.monotonic();
        if self.rates.ping.hit(now, self.persona.limits.ping_flood) {
            self.violation(Violation::PingFlood, None, "PING flood".into(), false);
            return;
        }
        let p = self.persona.ping;
        if p.respond {
            self.queue_timed(TimedKind::PingAck(opaque), p.delay_ms, Violation::PingFlood);
        }
    }

    fn on_goaway(&mut self, last_stream_id: u32, code: ErrorCode, debug: Bytes) {
        let cap = self.persona.limits.max_header_block_bytes as usize;
        let debug = debug.slice(..debug.len().min(cap));
        self.summary.goaway_received = Some(GoawayInfo {
            last_stream_id,
            code,
            debug: debug.clone(),
        });
        self.summary.client_goaways = self.summary.client_goaways.saturating_add(1);
        if self.goaways_reported < self.persona.limits.max_telemetry_items {
            self.goaways_reported += 1;
            self.emit(H2Event::ClientGoaway {
                last_stream_id,
                code,
                debug,
            });
        }
        match self.persona.goaway.on_client_goaway.clone() {
            ClientGoawayReaction::Close => self.stop_with(CloseReason::ClientGoaway),
            ClientGoawayReaction::FinishStreams => {
                self.draining = true;
                self.drain_reason = CloseReason::ClientGoaway;
            }
            ClientGoawayReaction::Reply { code, debug } => {
                self.send_goaway(code, debug.as_bytes());
                self.linger = true;
                self.drain_reason = CloseReason::ClientGoaway;
            }
            ClientGoawayReaction::Ignore => {}
            ClientGoawayReaction::ReplyWhenIdle { code, debug } => {
                // Responses under way are finished first; requests with none are dropped.
                let unanswered: Vec<u32> = self
                    .streams
                    .keys()
                    .copied()
                    .filter(|sid| !self.jobs.contains_key(sid))
                    .collect();
                if self.streams.is_empty() {
                    self.send_goaway(code, debug.as_bytes());
                    self.closing = true;
                    self.linger = true;
                    self.drain_reason = CloseReason::ClientGoaway;
                } else if unanswered.len() == self.streams.len() {
                    if self.persona.errors.discard_queued_frames {
                        self.discard_queued();
                    }
                    self.stop_with(CloseReason::ClientGoaway);
                } else {
                    for sid in unanswered {
                        self.drop_stream(sid);
                    }
                    self.draining = true;
                    self.drain_reason = CloseReason::ClientGoaway;
                    self.goaway_when_drained = Some((code, debug));
                }
            }
        }
    }

    fn on_window_update(&mut self, sid: u32, inc: u32) {
        let now = self.env.monotonic();
        if self
            .rates
            .window_update
            .hit(now, self.persona.limits.window_update_flood)
        {
            self.violation(
                Violation::WindowUpdateFlood,
                None,
                "WINDOW_UPDATE flood".into(),
                false,
            );
            return;
        }
        if sid == 0 {
            if !self.fp.done && self.fp.fp.window_update.is_none() {
                self.fp.fp.window_update = Some(inc);
            }
            if inc == 0 {
                self.violation(
                    Violation::ZeroWindowIncrement,
                    None,
                    "connection WINDOW_UPDATE of 0".into(),
                    false,
                );
                return;
            }
            self.send_conn_window += i64::from(inc);
            self.unblock();
            if self.send_conn_window > i64::from(MAX_WINDOW) {
                self.send_conn_window = i64::from(MAX_WINDOW);
                self.violation(
                    Violation::WindowOverflow,
                    None,
                    "connection window above 2^31-1".into(),
                    false,
                );
            }
            return;
        }
        if inc == 0 {
            let closed = !self.streams.contains_key(&sid) && !self.is_idle(sid);
            let v = if closed && self.listed(Violation::ZeroIncrementOnClosedStream) {
                Violation::ZeroIncrementOnClosedStream
            } else {
                Violation::ZeroWindowIncrement
            };
            self.violation(v, Some(sid), "stream WINDOW_UPDATE of 0".into(), false);
            return;
        }
        if let Some(s) = self.streams.get_mut(&sid) {
            s.send_window += i64::from(inc);
            if let Some(j) = self.jobs.get_mut(&sid) {
                j.blocked = false;
            }
            if s.send_window > i64::from(MAX_WINDOW) {
                s.send_window = i64::from(MAX_WINDOW);
                self.violation(
                    Violation::WindowOverflow,
                    Some(sid),
                    "stream window above 2^31-1".into(),
                    false,
                );
            }
        } else if self.is_idle(sid) {
            self.violation(
                Violation::FrameOnIdleStream,
                Some(sid),
                "WINDOW_UPDATE on an idle stream".into(),
                false,
            );
        }
    }

    fn on_rst_stream(&mut self, sid: u32, code: ErrorCode) {
        if self.is_idle(sid) {
            self.violation(
                Violation::FrameOnIdleStream,
                Some(sid),
                "RST_STREAM on an idle stream".into(),
                false,
            );
            return;
        }
        self.summary.client_resets += 1;
        let open = self.streams.contains_key(&sid);
        if !open {
            // Legal when it crosses the end of the stream, so only the rate is a violation.
            let now = self.env.monotonic();
            if self.persona.limits.rapid_reset_counts_closed_streams
                && sid % 2 == 1
                && !self.recently_reset.contains(&sid)
                && self
                    .persona
                    .limits
                    .rapid_reset
                    .is_some_and(|limit| self.rates.rapid_reset.hit(now, limit))
            {
                self.violation(
                    Violation::RapidReset,
                    None,
                    "streams reset by the client in rapid succession".into(),
                    false,
                );
                return;
            }
            if self
                .rates
                .late_reset
                .hit(now, self.persona.limits.reset_flood)
            {
                self.violation(
                    Violation::ResetFlood,
                    None,
                    "too many resets of closed streams".into(),
                    false,
                );
                return;
            }
            if self.late_resets_reported >= self.persona.limits.max_telemetry_items {
                return;
            }
            self.late_resets_reported += 1;
        }
        self.emit(H2Event::StreamReset {
            stream_id: sid,
            code,
        });
        if open {
            self.response_abandoned |= self
                .jobs
                .get(&sid)
                .is_some_and(|j| j.steps.iter().any(|s| matches!(s, Step::Data { .. })));
            self.drop_stream(sid);
            // A cancelled push is not a client-opened stream: no rapid-reset accounting.
            if sid.is_multiple_of(2) {
                return;
            }
            let now = self.env.monotonic();
            if self
                .persona
                .limits
                .rapid_reset
                .is_some_and(|limit| self.rates.rapid_reset.hit(now, limit))
            {
                self.violation(
                    Violation::RapidReset,
                    None,
                    "streams reset by the client in rapid succession".into(),
                    false,
                );
            }
        }
    }

    fn on_priority(&mut self, sid: u32, spec: PrioritySpec) {
        let now = self.env.monotonic();
        let mut limit = self.persona.limits.priority_flood;
        limit.max = limit.max.saturating_add(
            self.persona
                .limits
                .priority_flood_per_stream
                .saturating_mul(self.summary.streams_opened),
        );
        if self.rates.priority.hit(now, limit) {
            self.violation(
                Violation::PriorityFlood,
                None,
                "PRIORITY flood".into(),
                false,
            );
            return;
        }
        if spec.dependency == sid {
            self.violation(
                Violation::SelfDependency,
                Some(sid),
                "stream depends on itself".into(),
                false,
            );
            return;
        }
        if !self.fp.done && self.fp.fp.priorities.len() < self.tel() {
            self.fp.fp.priorities.push(PriorityFrameInfo {
                stream_id: sid,
                spec,
            });
        }
        self.set_dependency(sid, spec);
    }

    /// Whether the RFC 7540 dependency tree decides bandwidth shares (and is kept as §5.3
    /// describes it); otherwise each stream just holds what the client last sent.
    fn keeps_tree(&self) -> bool {
        self.persona.data.priority == PriorityMode::Rfc7540
            && self.persona.data.priority_share == PriorityShare::Proportional
    }

    /// The parent of an open stream in the dependency tree (0: the root).
    fn parent_of(&self, sid: u32) -> u32 {
        self.streams
            .get(&sid)
            .and_then(|s| s.priority)
            .map_or(0, |p| p.dependency)
    }

    /// Makes `sid` depend on `spec.dependency`. Only streams the engine holds are in the tree.
    fn set_dependency(&mut self, sid: u32, spec: PrioritySpec) {
        if !self.streams.contains_key(&sid) {
            return;
        }
        if self.keeps_tree() {
            // §5.3.3: a new parent that depends on `sid` first takes `sid`'s old place.
            let old = self.parent_of(sid);
            let mut cur = spec.dependency;
            for _ in 0..self.streams.len() {
                cur = self.parent_of(cur);
                if cur == sid {
                    if let Some(p) = self
                        .streams
                        .get_mut(&spec.dependency)
                        .and_then(|s| s.priority.as_mut())
                    {
                        p.dependency = old;
                    }
                    break;
                }
            }
            // §5.3.1: an exclusive dependency adopts the parent's other children.
            if spec.exclusive {
                for (&id, s) in self.streams.iter_mut() {
                    let parent = s.priority.map_or(0, |p| p.dependency);
                    if id != sid && parent == spec.dependency {
                        let weight = s.priority.map_or(15, |p| p.weight);
                        s.priority = Some(PrioritySpec {
                            exclusive: false,
                            dependency: sid,
                            weight,
                        });
                    }
                }
            }
        }
        if let Some(s) = self.streams.get_mut(&sid) {
            s.priority = Some(spec);
        }
    }

    /// RFC 9218 PRIORITY_UPDATE: prioritized stream (31 bits), then a priority field value.
    fn on_priority_update(&mut self, payload: &[u8]) {
        let now = self.env.monotonic();
        if self
            .rates
            .priority
            .hit(now, self.persona.limits.priority_flood)
        {
            self.violation(
                Violation::PriorityFlood,
                None,
                "PRIORITY_UPDATE flood".into(),
                false,
            );
            return;
        }
        let Some(id) = payload.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()) else {
            self.violation(
                Violation::InvalidFrameLength,
                None,
                "PRIORITY_UPDATE shorter than 4 bytes".into(),
                false,
            );
            return;
        };
        let sid = u32::from_be_bytes(id) & 0x7fff_ffff;
        if sid == 0 {
            self.violation(
                Violation::StreamIdRequired,
                None,
                "PRIORITY_UPDATE for stream 0".into(),
                false,
            );
            return;
        }
        // The frame carries the whole set: an absent parameter takes its default (RFC 9218 §7).
        let value = payload.get(4..).unwrap_or_default();
        let signal = (
            urgency(value).unwrap_or(3),
            incremental(value).unwrap_or(false),
        );
        if let Some(s) = self.streams.get_mut(&sid) {
            (s.urgency, s.incremental) = signal;
            return;
        }
        if !self.is_idle(sid) {
            return; // The stream is over.
        }
        if sid.is_multiple_of(2) {
            self.violation(
                Violation::FrameOnIdleStream,
                None,
                format!("PRIORITY_UPDATE for push stream {sid}, not yet promised"),
                false,
            );
            return;
        }
        let open = self.streams.keys().filter(|k| *k % 2 == 1).count();
        // RFC 9218 §7.1 counts against the advertised setting. Without one any number is
        // allowed, and the engine's own limit applies; either way the memory is bounded.
        let limits = &self.persona.limits;
        let own = limits.max_concurrent_streams;
        let cap = self
            .persona
            .preface
            .settings
            .iter()
            .rev()
            .find(|e| e.id == SettingId::MAX_CONCURRENT_STREAMS)
            .map_or(own, |e| e.value)
            .min(limits.max_streams_per_connection.max(own)) as usize;
        if !self.early_priorities.contains_key(&sid)
            && open.saturating_add(self.early_priorities.len()) >= cap
        {
            self.violation(
                Violation::FrameOnIdleStream,
                None,
                format!("PRIORITY_UPDATE for more idle streams than {cap} allows"),
                false,
            );
            return;
        }
        self.early_priorities.insert(sid, signal);
    }

    fn empty_frame(&mut self) -> bool {
        let now = self.env.monotonic();
        if self
            .rates
            .empty
            .hit(now, self.persona.limits.empty_frame_flood)
        {
            return self
                .violation(
                    Violation::EmptyFrameFlood,
                    None,
                    "empty frame flood".into(),
                    false,
                )
                .proceed();
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn on_headers(
        &mut self,
        flags: u8,
        sid: u32,
        end_stream: bool,
        end_headers: bool,
        priority: Option<PrioritySpec>,
        fragment: Bytes,
        padded: bool,
    ) {
        if fragment.is_empty() && !end_headers && !self.empty_frame() {
            return;
        }
        if fragment.is_empty()
            && !end_headers
            && self.listed(Violation::EmptyHeadersFragment)
            && !self
                .violation(
                    Violation::EmptyHeadersFragment,
                    Some(sid),
                    "HEADERS with no fragment and no END_HEADERS".into(),
                    false,
                )
                .proceed()
        {
            return;
        }
        if fragment.len() > self.persona.limits.max_header_block_bytes as usize {
            self.violation(
                Violation::HeaderBlockTooLarge,
                Some(sid),
                format!("header block fragment of {} bytes", fragment.len()),
                true,
            );
            return;
        }
        if fragment.is_empty()
            && end_headers
            && self.listed(Violation::EmptyHeaderBlock)
            && !self
                .violation(
                    Violation::EmptyHeaderBlock,
                    Some(sid),
                    "HEADERS with no header block".into(),
                    false,
                )
                .proceed()
        {
            return;
        }
        if priority.is_none_or(|p| p.dependency != sid) {
            self.note_opened(sid);
        }
        if end_headers {
            self.block_started = None;
        } else if self.timed_out_block != Some(sid) {
            // Running since the frame header where the persona starts it there.
            self.block_started.get_or_insert_with(Instant::now);
        }
        self.pending_block = Some(PendingBlock {
            stream_id: sid,
            block: BytesMut::from(&fragment[..]),
            end_stream,
            priority,
            padded,
            flags,
            frames: 1,
        });
        if end_headers {
            self.complete_block();
        }
    }

    fn on_continuation(&mut self, end_headers: bool, fragment: Bytes) {
        let max_frames = self.persona.limits.max_continuation_frames;
        let max_bytes = self.persona.limits.max_header_block_bytes as usize;
        let Some(p) = self.pending_block.as_mut() else {
            self.violation(
                Violation::UnexpectedContinuation,
                None,
                "CONTINUATION without an open header block".into(),
                true,
            );
            return;
        };
        p.frames = p.frames.saturating_add(1);
        let sid = p.stream_id;
        if p.frames - 1 > max_frames {
            self.violation(
                Violation::ContinuationFlood,
                Some(sid),
                "too many CONTINUATION frames".into(),
                true,
            );
            return;
        }
        if p.block.len() + fragment.len() > max_bytes {
            self.violation(
                Violation::HeaderBlockTooLarge,
                Some(sid),
                "header block too large".into(),
                true,
            );
            return;
        }
        p.block.extend_from_slice(&fragment);
        if fragment.is_empty() && !end_headers && !self.empty_frame() {
            return;
        }
        if end_headers {
            self.complete_block();
        }
    }

    fn complete_block(&mut self) {
        let Some(p) = self.pending_block.take() else {
            return;
        };
        self.block_started = None;
        let block = p.block.freeze();
        let decoded = match self
            .decoder
            .decode(&block, u64::from(self.persona.limits.max_header_list_size))
        {
            Ok(d) => d,
            Err(e) => {
                let v = match e {
                    DecodeError::Truncated if self.listed(Violation::HeaderBlockTruncated) => {
                        Violation::HeaderBlockTruncated
                    }
                    _ => Violation::CompressionError,
                };
                self.violation(v, Some(p.stream_id), e.to_string(), true);
                return;
            }
        };
        let sid = p.stream_id;
        if self.timed_out_block == Some(sid) {
            // The stream was reset while the block was still arriving.
            self.timed_out_block = None;
            return;
        }
        if let Some(s) = self.streams.get(&sid) {
            if !s.remote_open {
                let v = if self.listed(Violation::HeadersAfterEndStream) {
                    Violation::HeadersAfterEndStream
                } else {
                    Violation::StreamClosed
                };
                self.violation(
                    v,
                    Some(sid),
                    "HEADERS on a half-closed stream".into(),
                    false,
                );
                return;
            }
            // Trailers.
            if self.listed(Violation::RequestTrailers)
                && !self
                    .violation(
                        Violation::RequestTrailers,
                        Some(sid),
                        "a second header block".into(),
                        false,
                    )
                    .proceed()
            {
                return;
            }
            if !p.end_stream
                && !self
                    .violation(
                        Violation::InvalidTrailers,
                        Some(sid),
                        "trailers without END_STREAM".into(),
                        false,
                    )
                    .proceed()
            {
                return;
            }
            if decoded.fields.iter().any(|f| f.name.first() == Some(&b':')) {
                match self.violation(
                    Violation::InvalidTrailers,
                    Some(sid),
                    "pseudo-header in trailers".into(),
                    false,
                ) {
                    Outcome::Continue { deliver } => {
                        if deliver && let Some(s) = self.streams.get_mut(&sid) {
                            s.anomalies.push(Violation::InvalidTrailers);
                        }
                    }
                    _ => return,
                }
            }
            if !self.hold_headers(sid, decoded.list_size, false) {
                return;
            }
            if let Some(s) = self.streams.get_mut(&sid) {
                s.send_joined();
                match &s.body_tx {
                    Some(tx) => {
                        let _ = tx.send(BodyChunk::Trailers(decoded.fields));
                    }
                    None => s.trailers = decoded.fields,
                }
                if p.end_stream {
                    s.remote_open = false;
                }
            }
            if p.end_stream {
                self.request_complete(sid);
            }
            return;
        }
        if sid % 2 == 0 {
            self.violation(
                Violation::EvenStreamId,
                Some(sid),
                "client opened an even stream".into(),
                false,
            );
            return;
        }
        if sid <= self.last_client_stream {
            if self.recently_reset.contains(&sid) {
                if self.listed(Violation::HeadersAfterReset) {
                    self.violation(
                        Violation::HeadersAfterReset,
                        Some(sid),
                        "HEADERS on a stream the server reset".into(),
                        false,
                    );
                }
                return;
            }
            self.violation(
                Violation::StreamIdRegression,
                Some(sid),
                format!("stream {sid} after {}", self.last_client_stream),
                false,
            );
            return;
        }
        self.last_client_stream = sid;
        if self.draining {
            return;
        }
        self.summary.streams_opened = self.summary.streams_opened.saturating_add(1);
        if self.summary.streams_opened > self.persona.limits.max_streams_per_connection {
            self.violation(
                Violation::StreamsPerConnectionExceeded,
                Some(sid),
                "stream budget of the connection used".into(),
                false,
            );
            return;
        }
        // Pushed (even) streams count against the client's limit, not ours.
        let open = self.open_client_streams();
        if self.refusing || open >= self.persona.limits.max_concurrent_streams as usize {
            if self.count_refused() {
                self.violation(
                    Violation::ConcurrentStreamsExceeded,
                    Some(sid),
                    format!("{open} streams open"),
                    false,
                );
            }
            return;
        }
        if let Some(max) = self.persona.limits.max_new_streams_per_batch {
            if self.batch_streams >= max {
                if self.count_refused() {
                    self.violation(
                        Violation::NewStreamsExceeded,
                        Some(sid),
                        format!("more than {max} new streams at once"),
                        false,
                    );
                }
                return;
            }
            self.batch_streams += 1;
        }
        if let Some(pr) = p.priority
            && pr.dependency == sid
        {
            self.violation(
                Violation::SelfDependency,
                Some(sid),
                "stream depends on itself".into(),
                false,
            );
            return;
        }
        let mut s = self.new_stream();
        s.meta = StreamMeta {
            priority: p.priority,
            headers_flags: p.flags,
            header_frames: p.frames,
            header_block_len: block.len() as u32,
            header_list_size: decoded.list_size,
            headers_truncated: decoded.truncated,
            padded: p.padded,
            end_stream_on_headers: p.end_stream,
            ..StreamMeta::default()
        };
        if !self.fp.done {
            self.fingerprint_first_request(p.flags, p.priority, &decoded.fields, &block);
        }
        self.current_frame = Some(kind::HEADERS);
        let listed = |v| self.listed(v);
        let rules = Refinements {
            connect_protocol: self
                .persona
                .connect
                .check_protocol
                .then_some(self.local.connect_protocol),
            checks: self.persona.request_checks,
            empty_name: self.listed(Violation::EmptyHeaderName),
            value_whitespace: self.listed(Violation::HeaderValueWhitespace),
            connect: self.listed(Violation::ConnectRequest),
            connect_authority_form: listed(Violation::ConnectAuthorityForm),
            connect_target: listed(Violation::ConnectWithTarget),
            connect_partial: listed(Violation::ConnectWithPartialTarget),
            malformed_scheme: listed(Violation::MalformedScheme),
            single_fields: if listed(Violation::DuplicateSingleField) {
                &self.persona.single_value_fields
            } else {
                &[]
            },
            empty_pseudo: self.listed(Violation::EmptyPseudoHeader),
        };
        // Where each problem found at one field was first found.
        let mut found_at = Vec::new();
        let (mut problems, content_length) =
            validate_request_with(&decoded.fields, rules, &mut found_at);
        self.check_sizes(&decoded.fields, &mut problems);
        if rules.empty_pseudo
            && let Some(at) = decoded.fields.iter().position(|f| {
                matches!(
                    &f.name[..],
                    b":method" | b":scheme" | b":authority" | b":path"
                ) && f.value.is_empty()
            })
        {
            // A server that has it stops at that field.
            problems.insert(
                0,
                (
                    Violation::EmptyPseudoHeader,
                    "an empty pseudo-header".into(),
                ),
            );
            found_at.push((Violation::EmptyPseudoHeader, at));
        }
        // The first field at fault (what is only let through does not stop a server).
        self.later_literal_names = found_at
            .iter()
            .filter(|(v, _)| !self.lets_through(*v))
            .map(|&(_, at)| at)
            .min()
            .is_some_and(|at| {
                // An empty value that was written out: a field taken whole from the table
                // (the static table holds `host` with no value) does not have this effect.
                decoded.fields.get(at).is_some_and(|f| {
                    f.value.is_empty() && f.representation != FieldRepresentation::Indexed
                }) && decoded.fields.iter().skip(at.saturating_add(1)).any(|f| {
                    f.index.is_none()
                        && matches!(
                            f.representation,
                            FieldRepresentation::WithoutIndexing
                                | FieldRepresentation::NeverIndexed
                        )
                })
            });
        if self.persona.data.priority == PriorityMode::Rfc9218 {
            let values = || {
                decoded
                    .fields
                    .iter()
                    .filter(|f| f.name.as_ref() == b"priority")
            };
            if let Some(u) = values().filter_map(|f| urgency(&f.value)).next_back() {
                s.urgency = u;
            }
            if let Some(i) = values().filter_map(|f| incremental(&f.value)).next_back() {
                s.incremental = i;
            }
            // A PRIORITY_UPDATE that came first wins over the field; those for lower ids are
            // for streams that can no longer open.
            if let Some(signal) = self.early_priorities.remove(&sid) {
                (s.urgency, s.incremental) = signal;
            }
            self.early_priorities.retain(|&k, _| k > sid);
        }
        if decoded.truncated {
            problems.push((
                Violation::HeaderListTooLarge,
                format!("header list of {} bytes", decoded.list_size),
            ));
        }
        s.content_length = content_length;
        s.fields = decoded.fields;
        self.highest_accepted = sid;
        self.streams.insert(sid, s);
        if let Some(spec) = p.priority {
            self.set_dependency(sid, spec);
        }
        if self.persona.goaway.after_streams == Some(self.summary.streams_opened) {
            self.send_goaway(ErrorCode::NO_ERROR, b"");
            self.drain_reason = CloseReason::Violation {
                violation: Violation::StreamsPerConnectionExceeded,
            };
        }
        // Without this, a request answered below would not know it has ended.
        if p.end_stream
            && !problems.is_empty()
            && let Some(s) = self.streams.get_mut(&sid)
        {
            s.remote_open = false;
        }
        for (v, detail) in problems {
            match self.violation(v, Some(sid), detail, false) {
                Outcome::Continue { deliver } => {
                    if deliver && let Some(s) = self.streams.get_mut(&sid) {
                        s.anomalies.push(v);
                    }
                }
                Outcome::StreamReset | Outcome::Closed => return,
            }
        }
        // Before the handler is told of the request.
        if !self.hold_headers(sid, decoded.list_size, true) {
            return;
        }
        if p.end_stream {
            if let Some(s) = self.streams.get_mut(&sid) {
                s.remote_open = false;
            }
            self.request_complete(sid);
        } else if let Some(preview) = self.streams.get(&sid).map(|s| H2Request {
            stream_id: sid,
            fields: s.fields.clone(),
            body: Bytes::new(),
            trailers: Vec::new(),
            meta: s.meta.clone(),
            anomalies: s.anomalies.clone(),
        }) && self.handler.stream_request(&self.conn, &preview)
        {
            self.dispatch_streaming(sid);
        }
    }

    /// Counts a stream about to be refused against `limits.max_refused_streams`. False
    /// when the limit was used up, and the connection has had its reaction.
    fn count_refused(&mut self) -> bool {
        let Some(max) = self.persona.limits.max_refused_streams else {
            return true;
        };
        if self.refused >= max {
            self.violation(
                Violation::RefusedStreamsExceeded,
                None,
                format!("{} streams refused", self.refused),
                false,
            );
            return false;
        }
        self.refused = self.refused.saturating_add(1);
        true
    }

    /// Counts a header block of list size `size` that `sid` is about to keep against
    /// `limits.max_held_header_list_size`; `new` when it is the block that opens the stream.
    /// False when the connection may not hold it, and it has had its reaction.
    fn hold_headers(&mut self, sid: u32, size: u64, new: bool) -> bool {
        // What is beyond the list size was not kept.
        let size = size.min(u64::from(self.persona.limits.max_header_list_size));
        let after = self.held_headers.saturating_add(size);
        // Alone, a block is bounded by the list size: one request at a time is never refused.
        if self.held_headers > 0 && after > u64::from(self.persona.limits.max_held_header_list_size)
        {
            let v = Violation::HeldHeadersExceeded;
            if new && !self.lets_through(v) {
                // The handler will not see the request.
                if let Some(s) = self.streams.get(&sid) {
                    self.extract_credentials(sid, &s.fields);
                }
                if !self.count_refused() {
                    self.drop_stream(sid);
                    return false;
                }
            }
            let detail = format!("{after} bytes of header lists held");
            if !self.violation(v, Some(sid), detail, false).proceed() {
                return false;
            }
        }
        if let Some(s) = self.streams.get_mut(&sid) {
            s.held_headers = s.held_headers.saturating_add(size);
            self.held_headers = self.held_headers.saturating_add(size);
        }
        true
    }

    /// The request-size limits that are not the header list size.
    fn check_sizes(&self, fields: &[DecodedField], problems: &mut Vec<(Violation, String)>) {
        let l = &self.persona.limits;
        let regular = || {
            fields
                .iter()
                .filter(|f| f.name.first() != Some(&b':'))
                .count()
        };
        // The harder limits first: a server that has them stops there.
        if let Some(max) = l.max_header_field_bytes_hard
            && fields
                .iter()
                .any(|f| f.name.len() > max as usize || f.value.len() > max as usize)
        {
            problems.insert(
                0,
                (
                    Violation::HeaderFieldExcessive,
                    format!("a field name or value above {max} bytes"),
                ),
            );
        }
        if let Some(max) = l.max_header_fields_hard
            && regular() > max as usize
        {
            problems.insert(
                0,
                (
                    Violation::HeaderFieldsExcessive,
                    format!("{} header fields", regular()),
                ),
            );
        }
        if let Some(max) = l.max_path_bytes
            && fields
                .iter()
                .any(|f| f.name.as_ref() == b":path" && f.value.len() > max as usize)
        {
            problems.push((Violation::PathTooLong, format!("a path above {max} bytes")));
        }
        if let Some(max) = l.max_header_line_bytes
            && fields.iter().any(|f| {
                f.name.first() != Some(&b':') && f.name.len() + f.value.len() + 2 > max as usize
            })
        {
            problems.push((
                Violation::HeaderFieldTooLarge,
                format!("a header field above {max} bytes"),
            ));
        }
        if let Some(max) = l.max_header_field_bytes
            && fields
                .iter()
                .any(|f| f.name.len() > max as usize || f.value.len() > max as usize)
        {
            problems.push((
                Violation::HeaderFieldTooLarge,
                format!("a field name or value above {max} bytes"),
            ));
        }
        if let Some(max) = l.max_header_bytes {
            let sum: u64 = fields
                .iter()
                .map(|f| (f.name.len() + f.value.len()) as u64)
                .sum();
            if sum > u64::from(max) {
                problems.push((
                    Violation::HeaderListTooLarge,
                    format!("{sum} bytes of names and values"),
                ));
            }
        }
        if let Some(max) = l.max_header_fields
            && regular() > max as usize
        {
            problems.push((
                Violation::TooManyHeaderFields,
                format!("{} header fields", regular()),
            ));
        }
    }

    fn fingerprint_first_request(
        &mut self,
        flags: u8,
        priority: Option<PrioritySpec>,
        fields: &[DecodedField],
        block: &Bytes,
    ) {
        let tel = self.tel();
        let fp = &mut self.fp.fp;
        fp.first_headers_flags = Some(flags);
        fp.first_headers_priority = priority;
        for f in fields.iter().take(tel) {
            let name = String::from_utf8_lossy(&f.name).into_owned();
            if f.name.first() == Some(&b':') {
                fp.pseudo_order.push(name);
            } else {
                fp.header_order.push(name);
            }
            fp.representations.push(f.representation);
            fp.huffman_values.push(f.huffman_value);
        }
        fp.first_header_block = block.clone();
        self.fp.done = true;
        let fp = self.fp.fp.clone();
        self.emit(H2Event::ClientFingerprint(fp.clone()));
        self.summary.fingerprint = Some(fp);
    }

    fn on_data(&mut self, sid: u32, end_stream: bool, data: Bytes, flow_len: u32) {
        let flow = i64::from(flow_len);
        if flow > self.recv_conn_window
            && !self
                .violation(
                    Violation::FlowControlViolation,
                    None,
                    format!(
                        "{flow_len} bytes over a connection window of {}",
                        self.recv_conn_window
                    ),
                    false,
                )
                .proceed()
        {
            return;
        }
        self.recv_conn_window -= flow;
        self.recv_conn_unacked += u64::from(flow_len);
        if flow_len == 0 && !end_stream && !self.empty_frame() {
            return;
        }
        let state = self.streams.get(&sid).map(|s| s.remote_open);
        match state {
            None => {
                self.credit_connection();
                if sid > self.last_client_stream {
                    self.violation(
                        Violation::FrameOnIdleStream,
                        Some(sid),
                        "DATA on an idle stream".into(),
                        false,
                    );
                } else if !self.recently_reset.contains(&sid) {
                    self.violation(
                        Violation::StreamClosed,
                        Some(sid),
                        "DATA on a closed stream".into(),
                        false,
                    );
                }
                return;
            }
            Some(false) => {
                self.credit_connection();
                // Only DATA frames of the request count: `ignore_data_after_body`.
                if self.persona.errors.ignore_data_after_body
                    && self
                        .streams
                        .get(&sid)
                        .is_some_and(|s| s.meta.data_frames > 0)
                {
                    self.ignored(Violation::DataAfterEndStream, sid, "DATA after the body");
                    return;
                }
                let v = if self.listed(Violation::DataAfterEndStream) {
                    Violation::DataAfterEndStream
                } else {
                    Violation::StreamClosed
                };
                self.violation(v, Some(sid), "DATA after END_STREAM".into(), false);
                return;
            }
            Some(true) => {}
        }
        let window = self.streams.get(&sid).map_or(0, |s| s.recv_window);
        if flow > window
            && !self
                .violation(
                    Violation::FlowControlViolation,
                    Some(sid),
                    format!("{flow_len} bytes over a stream window of {window}"),
                    false,
                )
                .proceed()
        {
            self.credit_connection();
            return;
        }
        let max_body = self.persona.limits.max_request_body_bytes as usize;
        // What the bodies of all streams may still take together.
        let spare =
            u64::from(self.persona.limits.max_held_body_bytes).saturating_sub(self.held_body);
        let spare = usize::try_from(spare).unwrap_or(usize::MAX);
        let mut exceeded_cl = false;
        let mut hit_limit = false;
        // Streamed body bytes are credited when the handler takes them, not now.
        let mut deferred = 0u64;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.recv_window -= flow;
            s.meta.data_frames = s.meta.data_frames.saturating_add(1);
            s.meta.body_bytes_received =
                s.meta.body_bytes_received.saturating_add(data.len() as u64);
            exceeded_cl = s
                .content_length
                .is_some_and(|cl| s.meta.body_bytes_received > cl);
            if s.body_tx.is_some() {
                if !data.is_empty() && s.queue_body(&data) {
                    deferred = data.len() as u64;
                    s.outstanding = s.outstanding.saturating_add(deferred);
                    self.buffered_body += deferred;
                }
            } else if !s.dispatched {
                let room = max_body.saturating_sub(s.body.len());
                let keep = room.min(data.len()).min(spare);
                s.body
                    .extend_from_slice(data.get(..keep).unwrap_or_default());
                self.buffered_body += keep as u64;
                s.held_body += keep as u64;
                self.held_body += keep as u64;
                if keep < data.len() {
                    s.meta.body_truncated = true;
                    // The stream's own limit, not the connection's share.
                    if s.meta.body_bytes_received > max_body as u64 && !s.body_limit_hit {
                        s.body_limit_hit = true;
                        hit_limit = true;
                    }
                }
            }
            s.recv_unacked += u64::from(flow_len).saturating_sub(deferred);
            if end_stream {
                s.remote_open = false;
            }
        }
        self.recv_conn_unacked = self.recv_conn_unacked.saturating_sub(deferred);
        if exceeded_cl {
            match self.violation(
                Violation::ContentLengthMismatch,
                Some(sid),
                "DATA beyond content-length".into(),
                false,
            ) {
                Outcome::Continue { deliver } => {
                    if deliver && let Some(s) = self.streams.get_mut(&sid) {
                        s.content_length = None;
                        s.anomalies.push(Violation::ContentLengthMismatch);
                    } else if let Some(s) = self.streams.get_mut(&sid) {
                        s.content_length = None;
                    }
                }
                _ => {
                    self.credit_connection();
                    return;
                }
            }
        }
        if hit_limit {
            match self.violation(
                Violation::RequestBodyTooLarge,
                Some(sid),
                format!("request body above {max_body} bytes"),
                false,
            ) {
                Outcome::Continue { deliver: true } => {
                    if let Some(s) = self.streams.get_mut(&sid) {
                        s.anomalies.push(Violation::RequestBodyTooLarge);
                    }
                    self.dispatch(sid);
                }
                Outcome::Continue { deliver: false } => {}
                _ => {
                    self.credit_connection();
                    return;
                }
            }
        }
        self.credit_connection();
        if end_stream {
            self.request_complete(sid);
        } else {
            self.credit_stream(sid);
        }
    }

    fn credit_connection(&mut self) {
        let unacked = self.recv_conn_unacked;
        let send = match self.persona.flow_control.connection {
            // For streams only; the persona is refused with it.
            WindowUpdatePolicy::Never | WindowUpdatePolicy::MaximumOnRead => false,
            WindowUpdatePolicy::EveryFrame => unacked > 0,
            WindowUpdatePolicy::Threshold { bytes } => unacked >= u64::from(bytes.max(1)),
        };
        if send {
            let inc = u32::try_from(unacked).unwrap_or(MAX_WINDOW).min(MAX_WINDOW);
            frame::encode_window_update(&mut self.out, 0, inc);
            self.summary.frames_sent += 1;
            self.recv_conn_window =
                (self.recv_conn_window + i64::from(inc)).min(i64::from(MAX_WINDOW));
            self.recv_conn_unacked = 0;
        }
    }

    fn credit_stream(&mut self, sid: u32) {
        let policy = self.persona.flow_control.stream;
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        if !s.remote_open {
            return;
        }
        // A buffered request (the engine reads it) gets its one update only when the
        // client would run short.
        if policy == WindowUpdatePolicy::MaximumOnRead {
            if !s.dispatched && s.recv_window < i64::from(self.local.initial_window_size) / 2 {
                self.open_stream_window(sid);
            }
            return;
        }
        let unacked = s.recv_unacked;
        let send = match policy {
            WindowUpdatePolicy::Never | WindowUpdatePolicy::MaximumOnRead => false,
            WindowUpdatePolicy::EveryFrame => unacked > 0,
            WindowUpdatePolicy::Threshold { bytes } => unacked >= u64::from(bytes.max(1)),
        };
        if send {
            let inc = u32::try_from(unacked).unwrap_or(MAX_WINDOW).min(MAX_WINDOW);
            s.recv_window = (s.recv_window + i64::from(inc)).min(i64::from(MAX_WINDOW));
            s.recv_unacked = 0;
            frame::encode_window_update(&mut self.out, sid, inc);
            self.summary.frames_sent += 1;
        }
    }

    /// `maximum_on_read`: the request body of `sid` is being read for the first time.
    fn open_stream_window(&mut self, sid: u32) {
        if self.persona.flow_control.stream != WindowUpdatePolicy::MaximumOnRead {
            return;
        }
        let increment = MAX_WINDOW.saturating_sub(self.local.initial_window_size);
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        if !s.remote_open || s.window_opened || increment == 0 {
            return;
        }
        s.window_opened = true;
        s.recv_window = (s.recv_window + i64::from(increment)).min(i64::from(MAX_WINDOW));
        frame::encode_window_update(&mut self.out, sid, increment);
        self.summary.frames_sent += 1;
    }

    /// The client finished sending the request: check its length and dispatch it.
    fn request_complete(&mut self, sid: u32) {
        let mismatch = self.streams.get(&sid).and_then(|s| {
            s.content_length
                .filter(|&cl| cl != s.meta.body_bytes_received)
                .map(|cl| (cl, s.meta.body_bytes_received))
        });
        if let Some((cl, got)) = mismatch {
            match self.violation(
                Violation::ContentLengthMismatch,
                Some(sid),
                format!("content-length {cl}, body {got}"),
                false,
            ) {
                Outcome::Continue { deliver } => {
                    if deliver && let Some(s) = self.streams.get_mut(&sid) {
                        s.anomalies.push(Violation::ContentLengthMismatch);
                    }
                }
                _ => return,
            }
        }
        if let Some(s) = self.streams.get_mut(&sid) {
            s.send_joined();
            if let Some(tx) = s.body_tx.take() {
                let _ = tx.send(BodyChunk::End);
            }
        }
        let dispatched = self.streams.get(&sid).is_none_or(|s| s.dispatched);
        if !dispatched {
            self.dispatch(sid);
        } else {
            self.maybe_close_stream(sid);
        }
    }

    fn dispatch(&mut self, sid: u32) {
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        if s.dispatched {
            return;
        }
        s.dispatched = true;
        self.last_answered = self.last_answered.max(sid);
        let source = push_source(self.persona.push.as_ref(), &s.fields);
        s.push_source = source;
        let body = std::mem::take(&mut s.body).freeze();
        let req = H2Request {
            stream_id: sid,
            fields: std::mem::take(&mut s.fields),
            body,
            trailers: std::mem::take(&mut s.trailers),
            meta: s.meta.clone(),
            anomalies: s.anomalies.clone(),
        };
        self.buffered_body = self.buffered_body.saturating_sub(req.body.len() as u64);
        self.extract_credentials(sid, &req.fields);
        self.summary.requests = self.summary.requests.saturating_add(1);
        let handler = Arc::clone(&self.handler);
        let conn = Arc::clone(&self.conn);
        let (fut, abort) = abortable(async move {
            let plan = handler.handle(&conn, req).await;
            (sid, plan)
        });
        if let Some(s) = self.streams.get_mut(&sid) {
            s.abort = Some(abort);
        }
        self.handlers.push(Box::pin(fut));
    }

    /// Hands a request over before its body ([`H2Handler::stream_request`]).
    fn dispatch_streaming(&mut self, sid: u32) {
        let limits = self.persona.limits;
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        if s.dispatched {
            return;
        }
        s.dispatched = true;
        s.meta.body_streamed = true;
        self.last_answered = self.last_answered.max(sid);
        let source = push_source(self.persona.push.as_ref(), &s.fields);
        s.push_source = source;
        let (tx, rx) = mpsc::unbounded_channel();
        s.body_tx = Some(tx);
        let max_queued = limits.max_queued_response_bytes.max(1);
        let budget = Arc::new(Semaphore::new(max_queued as usize));
        s.budget = Some(Arc::clone(&budget));
        let req = H2Request {
            stream_id: sid,
            fields: std::mem::take(&mut s.fields),
            body: Bytes::new(),
            trailers: Vec::new(),
            meta: s.meta.clone(),
            anomalies: s.anomalies.clone(),
        };
        self.extract_credentials(sid, &req.fields);
        self.summary.requests = self.summary.requests.saturating_add(1);
        let stream = StreamingRequest {
            request: req,
            body: RequestBodyStream::new(
                sid,
                rx,
                self.ctl_tx.clone(),
                limits.max_request_body_bytes as usize,
            ),
            writer: ResponseWriter::new(sid, self.ctl_tx.clone(), budget, max_queued),
        };
        let handler = Arc::clone(&self.handler);
        let conn = Arc::clone(&self.conn);
        let (fut, abort) = abortable(async move {
            let plan = handler.handle_stream(&conn, stream).await;
            (sid, plan)
        });
        if let Some(s) = self.streams.get_mut(&sid) {
            s.abort = Some(abort);
        }
        self.handlers.push(Box::pin(fut));
    }

    /// A message from a body stream or a response writer.
    fn on_ctl(&mut self, msg: Ctl) {
        match msg {
            Ctl::Reading { sid } => self.open_stream_window(sid),
            Ctl::Consumed { sid, n } => {
                let n = n as u64;
                let Some(s) = self.streams.get_mut(&sid) else {
                    // Credited when the stream was dropped.
                    return;
                };
                s.queued_parts = s.queued_parts.saturating_sub(1);
                s.send_joined();
                let n = n.min(s.outstanding);
                s.outstanding -= n;
                s.recv_unacked = s.recv_unacked.saturating_add(n);
                self.buffered_body = self.buffered_body.saturating_sub(n);
                self.recv_conn_unacked = self.recv_conn_unacked.saturating_add(n);
                self.credit_connection();
                self.credit_stream(sid);
            }
            Ctl::Headers {
                sid,
                status,
                fields,
                end_stream,
            } => {
                if !self.streams.get(&sid).is_some_and(|s| s.local_open) {
                    return;
                }
                let fields = self.out_fields(status, &fields, true);
                self.jobs
                    .entry(sid)
                    .or_default()
                    .steps
                    .push_back(Step::Headers { fields, end_stream });
            }
            Ctl::Data {
                sid,
                chunk,
                end_stream,
                permits,
            } => {
                if !self.streams.get(&sid).is_some_and(|s| s.local_open) {
                    // Nothing will be written: give the budget back.
                    if let Some(b) = self.streams.get(&sid).and_then(|s| s.budget.as_ref()) {
                        b.add_permits(permits as usize);
                    }
                    return;
                }
                let size = self.persona.data.max_frame_size as usize;
                let mut pieces = split_body(&chunk, &BodyFraming::PolicyDefault, size);
                if pieces.is_empty() {
                    pieces.push(Bytes::new());
                }
                let n = pieces.len();
                let job = self.jobs.entry(sid).or_default();
                for (i, piece) in pieces.into_iter().enumerate() {
                    let last = i + 1 == n;
                    job.steps.push_back(Step::Data {
                        chunk: piece,
                        end_stream: end_stream && last,
                        release: if last { permits } else { 0 },
                    });
                }
            }
            Ctl::Reset { sid, code } => {
                if !self.streams.contains_key(&sid) {
                    return;
                }
                self.jobs
                    .entry(sid)
                    .or_default()
                    .steps
                    .push_back(Step::Rst(code));
            }
            Ctl::Promise { sid, spec } => {
                if !self.streams.get(&sid).is_some_and(|s| s.local_open) {
                    return;
                }
                for step in self.promise_steps(sid, &[&spec]) {
                    self.jobs.entry(sid).or_default().steps.push_back(step);
                }
            }
        }
    }

    /// Reports the Basic credentials of one request: each field once however often it is
    /// repeated (a table reference of one byte repeats it), and no more than
    /// `limits.max_telemetry_items` of them.
    fn extract_credentials(&self, sid: u32, fields: &[DecodedField]) {
        let mut last: Option<&DecodedField> = None;
        let mut reported = 0;
        for f in fields {
            if !(f.name.eq_ignore_ascii_case(b"authorization")
                || f.name.eq_ignore_ascii_case(b"proxy-authorization"))
            {
                continue;
            }
            if reported >= self.tel() {
                break;
            }
            if last.is_some_and(|l| l.name == f.name && l.value == f.value) {
                continue;
            }
            last = Some(f);
            let v = f.value.trim_ascii();
            let Some(scheme) = v.get(..6) else {
                continue;
            };
            if !scheme.eq_ignore_ascii_case(b"basic ") {
                continue;
            }
            let mut b64 = v.get(6..).unwrap_or_default().trim_ascii();
            while let Some(rest) = b64.strip_suffix(b"=") {
                b64 = rest;
            }
            let Ok(raw) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64) else {
                continue;
            };
            let (user, pass) = match raw.iter().position(|&b| b == b':') {
                Some(i) => {
                    let (u, rest) = raw.split_at(i);
                    (u, rest.get(1..).unwrap_or_default())
                }
                None => (&raw[..], &[][..]),
            };
            let secret = match std::str::from_utf8(pass) {
                Ok(p) => CapturedSecret::Plaintext {
                    password: p.to_owned(),
                },
                Err(_) => CapturedSecret::PlaintextBytes {
                    password: pass.to_vec(),
                },
            };
            reported += 1;
            self.emit(H2Event::Credential {
                stream_id: sid,
                credential: CapturedCredential {
                    mechanism: "basic".into(),
                    username: Some(String::from_utf8_lossy(user).into_owned()),
                    domain: None,
                    workstation: None,
                    secret,
                },
            });
        }
    }

    // -----------------------------------------------------------------------------------------
    // Responses
    // -----------------------------------------------------------------------------------------

    fn on_plan(&mut self, sid: u32, plan: ResponsePlan) {
        // What the handler wrote before returning goes first.
        while let Ok(msg) = self.ctl_rx.try_recv() {
            self.on_ctl(msg);
        }
        let Some(s) = self.streams.get_mut(&sid) else {
            return;
        };
        s.abort = None;
        // The handler has returned: the request is no longer held for it.
        self.held_headers = self
            .held_headers
            .saturating_sub(std::mem::take(&mut s.held_headers));
        self.held_body = self
            .held_body
            .saturating_sub(std::mem::take(&mut s.held_body));
        let ordered = !s.refused;
        let mut job = Job::default();
        let sleep = |job: &mut Job, d: u64| {
            if d > 0 {
                job.steps.push_back(Step::Sleep(ms(d)));
            }
        };
        match plan {
            ResponsePlan::Respond(r) => {
                let promises = self.plan_pushes(sid, &r);
                self.plan_response(&mut job, r, ordered);
                self.place_pushes(&mut job, promises);
            }
            ResponsePlan::Reset { code, delay_ms } => {
                sleep(&mut job, delay_ms);
                job.steps.push_back(Step::Rst(code));
            }
            ResponsePlan::Goaway {
                code,
                debug,
                delay_ms,
            } => {
                sleep(&mut job, delay_ms);
                job.steps.push_back(Step::Goaway(code, debug));
            }
            ResponsePlan::Close { delay_ms } => {
                sleep(&mut job, delay_ms);
                job.steps.push_back(Step::Close);
            }
            ResponsePlan::NoResponse => {
                // A streaming handler may have finished the response with its writer.
                self.maybe_close_stream(sid);
                return;
            }
        }
        match self.jobs.get_mut(&sid) {
            Some(existing) => existing.steps.extend(job.steps),
            None => {
                self.jobs.insert(sid, job);
            }
        }
    }

    /// Streams of the client's numbering that are not closed.
    fn open_client_streams(&self) -> usize {
        self.streams.keys().filter(|k| *k % 2 == 1).count()
    }

    /// The fields of a header block; `ordered` applies `response_headers.last_fields`.
    fn out_fields(
        &self,
        status: Option<u16>,
        fields: &[ResponseField],
        ordered: bool,
    ) -> Vec<OutField> {
        let rules = &self.persona.response_headers;
        let mut out: Vec<OutField> = fields
            .iter()
            .map(|f| OutField {
                name: match rules.name_case {
                    NameCase::Lowercase => Bytes::from(f.name.to_ascii_lowercase()),
                    NameCase::Preserve => f.name.clone(),
                },
                value: f.value.clone(),
                sensitive: f.sensitive,
            })
            .collect();
        if let Some(status) = status {
            // Stable: every field not named keeps its place, the named ones follow in the
            // persona's order.
            let last_fields: &[String] = if ordered { &rules.last_fields } else { &[] };
            out.sort_by_key(|f| {
                last_fields
                    .iter()
                    .position(|n| n.as_bytes() == &f.name[..])
                    .map_or(0, |i| i.saturating_add(1))
            });
            let st = OutField {
                name: Bytes::from_static(b":status"),
                value: Bytes::from(status.to_string()),
                sensitive: false,
            };
            match rules.pseudo_placement {
                PseudoPlacement::First => out.insert(0, st),
                PseudoPlacement::Last => out.push(st),
            }
        }
        out
    }

    fn plan_response(&self, job: &mut Job, r: Response, ordered: bool) {
        let d = self.persona.data;
        let ends = matches!(r.end, StreamEnd::EndStream);
        let has_trailers = !r.trailers.is_empty();
        if r.delay_ms > 0 {
            job.steps.push_back(Step::Sleep(ms(r.delay_ms)));
        }
        let headers = self.out_fields(Some(r.status), &r.headers, ordered);
        if r.body.is_empty() && !has_trailers {
            match d.empty_body {
                EmptyBodyPolicy::EndStreamOnHeaders => {
                    job.steps.push_back(Step::Headers {
                        fields: headers,
                        end_stream: ends,
                    });
                }
                EmptyBodyPolicy::EmptyDataFrame => {
                    job.steps.push_back(Step::Headers {
                        fields: headers,
                        end_stream: false,
                    });
                    if ends {
                        job.steps.push_back(Step::Data {
                            chunk: Bytes::new(),
                            end_stream: true,
                            release: 0,
                        });
                    }
                }
            }
        } else {
            job.steps.push_back(Step::Headers {
                fields: headers,
                end_stream: false,
            });
            let chunks = match d.read_buffers {
                // Frames are cut as they are written.
                Some(b) if matches!(r.framing, BodyFraming::PolicyDefault) => {
                    job.chain = Some(Chain::new(b));
                    vec![r.body.clone()]
                }
                None if d.cut_as_written && matches!(r.framing, BodyFraming::PolicyDefault) => {
                    // One buffer as large as any body: only the frame size and the window
                    // bound a frame.
                    job.chain = Some(Chain::new(ReadBuffers {
                        buffer: u32::MAX,
                        count: 1,
                    }));
                    vec![r.body.clone()]
                }
                _ => split_body(&r.body, &r.framing, d.max_frame_size as usize),
            };
            let n = chunks.len();
            let separate = d.end_stream == EndStreamPlacement::SeparateEmptyFrame;
            for (i, chunk) in chunks.into_iter().enumerate() {
                if r.data_delay_ms > 0 {
                    job.steps.push_back(Step::Sleep(ms(r.data_delay_ms)));
                }
                let last = i + 1 == n;
                job.steps.push_back(Step::Data {
                    chunk,
                    end_stream: last && ends && !has_trailers && !separate,
                    release: 0,
                });
            }
            if ends && !has_trailers && (separate || n == 0) {
                job.steps.push_back(Step::Data {
                    chunk: Bytes::new(),
                    end_stream: true,
                    release: 0,
                });
            }
            if has_trailers {
                if r.trailers_delay_ms > 0 {
                    job.steps.push_back(Step::Sleep(ms(r.trailers_delay_ms)));
                }
                job.steps.push_back(Step::Headers {
                    fields: self.out_fields(None, &r.trailers, false),
                    end_stream: ends,
                });
            }
        }
        match r.end {
            StreamEnd::EndStream | StreamEnd::KeepOpen => {}
            StreamEnd::Reset { code } => job.steps.push_back(Step::Rst(code)),
            StreamEnd::Goaway { code, debug } => job.steps.push_back(Step::Goaway(code, debug)),
            StreamEnd::Close => job.steps.push_back(Step::Close),
        }
    }

    /// The connection window, a stream window or the frame size changed: the responses
    /// that found no window try again, those whose windows are both open. A DATA frame
    /// needs both, so the others still have nothing to do.
    fn unblock(&mut self) {
        if self.send_conn_window <= 0 {
            return;
        }
        for (sid, j) in &mut self.jobs {
            if j.blocked && self.streams.get(sid).is_some_and(|s| s.send_window > 0) {
                j.blocked = false;
            }
        }
    }

    fn pump(&mut self, now: Instant) {
        // Responses that all wait, for a window or for their time, cost one look and not a
        // turn each: this runs after every frame where `data.respond_inline` is set.
        let waits = |j: &Job| j.blocked || j.wake_at.is_some_and(|w| now < w);
        if !self.preface_sent || self.jobs.is_empty() {
            return;
        }
        if self.output_full() {
            self.output_cut = true;
            return;
        }
        if self.jobs.values().all(waits) {
            return;
        }
        if self.persona.data.priority_share == PriorityShare::Proportional
            && self.persona.data.priority != PriorityMode::Ignore
        {
            self.pump_shared(now);
            return;
        }
        let mut ids = self.job_order();
        match self.persona.data.scheduling {
            Scheduling::RoundRobin => {
                if let Some(next) = self.resume_at.take()
                    && let Some(i) = ids.iter().position(|&sid| sid == next)
                {
                    ids.rotate_left(i);
                }
                loop {
                    let mut progress = false;
                    for &sid in &ids {
                        if self.stop.is_some() {
                            return;
                        }
                        match self.step_job(sid, now) {
                            StepResult::Wrote => progress = true,
                            StepResult::Full => {
                                self.resume_at = Some(sid);
                                return;
                            }
                            StepResult::Blocked | StepResult::Finished => {}
                        }
                    }
                    if !progress {
                        break;
                    }
                }
            }
            Scheduling::Sequential => {
                for sid in ids {
                    loop {
                        if self.stop.is_some() {
                            return;
                        }
                        match self.step_job(sid, now) {
                            StepResult::Wrote => {}
                            StepResult::Full => return,
                            StepResult::Blocked | StepResult::Finished => break,
                        }
                    }
                }
            }
        }
    }

    /// `priority_share: proportional`: one frame at a time to the eligible stream with the
    /// smallest virtual time, which then advances by the bytes written over the weight.
    fn pump_shared(&mut self, now: Instant) {
        let mut blocked: BTreeSet<u32> = BTreeSet::new();
        loop {
            if self.stop.is_some() {
                return;
            }
            let ready: Vec<u32> = self
                .jobs
                .keys()
                .copied()
                .filter(|sid| !blocked.contains(sid))
                .collect();
            let Some((sid, weight)) = self.pick_shared(&ready) else {
                return;
            };
            let start = self.jobs.get(&sid).map_or(0, |j| j.pass).max(self.vtime);
            self.vtime = start;
            let before = self.out.len();
            match self.step_job(sid, now) {
                StepResult::Wrote => {
                    let cost = (self.out.len().saturating_sub(before).max(1)) as u64;
                    let advance = cost.saturating_mul(256) / weight.max(1);
                    if let Some(j) = self.jobs.get_mut(&sid) {
                        j.pass = start.saturating_add(advance);
                    }
                }
                StepResult::Blocked => {
                    blocked.insert(sid);
                }
                StepResult::Full => return,
                StepResult::Finished => {}
            }
        }
    }

    /// The stream `pump_shared` serves next among `ready`, and its weight (1..=256).
    fn pick_shared(&self, ready: &[u32]) -> Option<(u32, u64)> {
        let pass = |sid: &u32| self.jobs.get(sid).map_or(0, |j| j.pass).max(self.vtime);
        let set: BTreeSet<u32> = ready.iter().copied().collect();
        match self.persona.data.priority {
            PriorityMode::Rfc7540 => {
                let eligible: Vec<u32> = ready
                    .iter()
                    .copied()
                    .filter(|&sid| !self.has_ready_ancestor(sid, &set))
                    .collect();
                // A dependency cycle leaves nobody eligible: serve the ready streams.
                let pool = if eligible.is_empty() {
                    ready
                } else {
                    &eligible
                };
                let sid = pool.iter().copied().min_by_key(|sid| (pass(sid), *sid))?;
                let weight = self
                    .streams
                    .get(&sid)
                    .and_then(|s| s.priority)
                    .map_or(16, |p| u64::from(p.weight) + 1);
                Some((sid, weight))
            }
            PriorityMode::Rfc9218 | PriorityMode::Ignore => {
                let urg = |sid: &u32| self.streams.get(sid).map_or(3, |s| s.urgency);
                let inc = |sid: &u32| self.streams.get(sid).is_some_and(|s| s.incremental);
                let lowest = ready.iter().map(urg).min()?;
                let group = ready.iter().copied().filter(|sid| urg(sid) == lowest);
                let first_sequential = group.clone().filter(|sid| !inc(sid)).min();
                let sid = group
                    .filter(|sid| inc(sid) || Some(*sid) == first_sequential)
                    .min_by_key(|sid| (pass(sid), *sid))?;
                Some((sid, 256))
            }
        }
    }

    /// Whether an RFC 7540 ancestor of `sid` (bounded walk) is in `ready`.
    fn has_ready_ancestor(&self, sid: u32, ready: &BTreeSet<u32>) -> bool {
        const MAX_DEPTH: u32 = 64;
        let mut cur = sid;
        for _ in 0..MAX_DEPTH {
            let Some(dep) = self
                .streams
                .get(&cur)
                .and_then(|s| s.priority)
                .map(|p| p.dependency)
                .filter(|&d| d != 0 && d != cur)
            else {
                return false;
            };
            if dep == sid {
                return false;
            }
            if ready.contains(&dep) {
                return true;
            }
            cur = dep;
        }
        false
    }

    /// The PUSH_PROMISE steps for the response `r` on `sid`: the promises of the first
    /// matching push rule of the persona, then those of the response.
    fn plan_pushes(&mut self, sid: u32, r: &Response) -> Vec<Step> {
        let persona = Arc::clone(&self.persona);
        let Some(push) = persona.push.as_ref() else {
            return Vec::new();
        };
        let Some(src) = self.streams.get(&sid).and_then(|s| s.push_source.as_ref()) else {
            return Vec::new();
        };
        let path_matches = |pattern: &str| match pattern.strip_suffix('*') {
            Some(prefix) => src.path.starts_with(prefix.as_bytes()),
            None => src.path.as_ref() == pattern.as_bytes(),
        };
        let rule = push.rules.iter().find(|rule| {
            src.method.as_ref() == rule.method.as_bytes()
                && path_matches(&rule.path)
                && if rule.statuses.is_empty() {
                    r.status == 200
                } else {
                    rule.statuses.contains(&r.status)
                }
        });
        let specs: Vec<&PushPromiseSpec> = rule
            .map(|rule| rule.promises.as_slice())
            .unwrap_or_default()
            .iter()
            .chain(&r.promises)
            .collect();
        self.promise_steps(sid, &specs)
    }

    /// The steps promising `specs` on `sid`, within what the client and the limits allow.
    fn promise_steps(&mut self, sid: u32, specs: &[&PushPromiseSpec]) -> Vec<Step> {
        let Some(push) = self.persona.push.as_ref() else {
            return Vec::new();
        };
        if sid.is_multiple_of(2)
            || !self.peer_enable_push
            || self.draining
            || self.summary.goaway_sent.is_some()
            || self.summary.goaway_received.is_some()
        {
            return Vec::new();
        }
        let Some(stream) = self.streams.get(&sid) else {
            return Vec::new();
        };
        let Some(src) = stream.push_source.as_ref() else {
            return Vec::new();
        };
        let room = push
            .max_per_connection
            .saturating_sub(self.pushes_planned)
            .min(push.max_per_response.saturating_sub(stream.promised)) as usize;
        let mut steps = Vec::new();
        for p in specs.iter().filter(|p| p.check().is_ok()).take(room) {
            let mut fields = Vec::with_capacity(4 + src.copied.len() + p.headers.len());
            for name in &push.pseudo_order {
                let value = match name.as_str() {
                    ":method" => Bytes::from(p.method.clone()),
                    ":scheme" => src.scheme.clone(),
                    ":authority" => src.authority.clone(),
                    _ => Bytes::from(p.path.clone()),
                };
                fields.push(OutField {
                    name: Bytes::from(name.clone()),
                    value,
                    sensitive: false,
                });
            }
            fields.extend(src.copied.iter().cloned());
            fields.extend(p.headers.iter().map(|f| OutField {
                name: Bytes::from(f.name.clone()),
                value: Bytes::from(f.value.clone()),
                sensitive: false,
            }));
            steps.push(Step::PushPromise {
                fields,
                method: p.method.clone(),
                path: p.path.clone(),
            });
        }
        let n = u32::try_from(steps.len()).unwrap_or(u32::MAX);
        self.pushes_planned = self.pushes_planned.saturating_add(n);
        if let Some(s) = self.streams.get_mut(&sid) {
            s.promised = s.promised.saturating_add(n);
        }
        steps
    }

    /// Puts the PUSH_PROMISE steps around the response HEADERS per `push.placement`.
    fn place_pushes(&self, job: &mut Job, promises: Vec<Step>) {
        let Some(push) = self.persona.push.as_ref() else {
            return;
        };
        if promises.is_empty() {
            return;
        }
        let Some((at, ends)) = job.steps.iter().enumerate().find_map(|(i, st)| match st {
            Step::Headers { end_stream, .. } => Some((i, *end_stream)),
            _ => None,
        }) else {
            return;
        };
        let at = match push.placement {
            PushPlacement::AfterHeaders if !ends => at.saturating_add(1),
            _ => at,
        };
        for (k, step) in promises.into_iter().enumerate() {
            job.steps.insert(at.saturating_add(k), step);
        }
    }

    /// Writes a PUSH_PROMISE on `sid` when push is still allowed, opens the promised stream
    /// and hands its request to the handler.
    fn write_push_promise(&mut self, sid: u32, fields: &[OutField], method: String, path: String) {
        let Some(push) = self.persona.push.as_ref() else {
            return;
        };
        let (urgency, incremental) = (push.urgency, push.incremental);
        let pushed_open = self.streams.keys().filter(|k| *k % 2 == 0).count();
        let cap = (self.peer_max_concurrent as usize)
            .min(self.persona.limits.max_concurrent_streams as usize);
        let allowed = self.peer_enable_push
            && !self.draining
            && self.summary.goaway_sent.is_none()
            && self.summary.goaway_received.is_none()
            && self.streams.get(&sid).is_some_and(|s| s.local_open)
            && pushed_open < cap
            && self.next_push_id <= MAX_STREAM_ID;
        if !allowed {
            return;
        }
        let promised = self.next_push_id;
        self.next_push_id = self.next_push_id.saturating_add(2);
        let enc: Vec<EncField<'_>> = fields
            .iter()
            .map(|f| EncField {
                name: &f.name,
                value: &f.value,
                sensitive: f.sensitive,
            })
            .collect();
        let mut block = BytesMut::new();
        self.encoder.encode(&enc, &mut block);
        let max_fragment = (self.persona.response_headers.max_fragment_size)
            .min(self.peer_max_frame)
            .max(5) as usize;
        let frames = frame::encode_push_promise(&mut self.out, sid, promised, &block, max_fragment);
        self.summary.frames_sent += frames as u64;
        self.summary.pushes_promised = self.summary.pushes_promised.saturating_add(1);
        self.boundary(true);
        self.emit(H2Event::PushPromised {
            stream_id: sid,
            promised_stream_id: promised,
            method,
            path,
        });
        let mut s = self.new_stream();
        s.remote_open = false;
        s.dispatched = true;
        s.priority = Some(PrioritySpec {
            exclusive: false,
            dependency: sid,
            weight: 15,
        });
        s.urgency = urgency;
        s.incremental = incremental;
        s.meta = StreamMeta {
            header_frames: u32::try_from(frames).unwrap_or(u32::MAX),
            header_block_len: u32::try_from(block.len()).unwrap_or(u32::MAX),
            end_stream_on_headers: true,
            pushed_from: Some(sid),
            ..StreamMeta::default()
        };
        let req = H2Request {
            stream_id: promised,
            fields: fields
                .iter()
                .map(|f| DecodedField {
                    name: f.name.clone(),
                    value: f.value.clone(),
                    representation: FieldRepresentation::WithoutIndexing,
                    index: None,
                    huffman_name: false,
                    huffman_value: false,
                })
                .collect(),
            body: Bytes::new(),
            trailers: Vec::new(),
            meta: s.meta.clone(),
            anomalies: Vec::new(),
        };
        self.streams.insert(promised, s);
        let handler = Arc::clone(&self.handler);
        let conn = Arc::clone(&self.conn);
        let (fut, abort) = abortable(async move {
            let plan = handler.handle(&conn, req).await;
            (promised, plan)
        });
        if let Some(s) = self.streams.get_mut(&promised) {
            s.abort = Some(abort);
        }
        self.handlers.push(Box::pin(fut));
    }

    /// Streams with a job, in the order `data.priority` serves them.
    fn job_order(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.jobs.keys().copied().collect();
        match self.persona.data.priority {
            PriorityMode::Ignore => {}
            PriorityMode::Rfc9218 => {
                ids.sort_by_key(|sid| (self.streams.get(sid).map_or(3, |s| s.urgency), *sid));
            }
            PriorityMode::Rfc7540 => {
                ids.sort_by_key(|sid| {
                    let (depth, weight) = self.dependency_rank(*sid);
                    (depth, std::cmp::Reverse(weight), *sid)
                });
            }
        }
        ids
    }

    /// Depth of `sid` in the RFC 7540 dependency tree of open streams (bounded walk) and its
    /// weight (wire value; 15, weight 16, when unsignalled).
    fn dependency_rank(&self, sid: u32) -> (u32, u8) {
        const MAX_DEPTH: u32 = 64;
        let weight = self
            .streams
            .get(&sid)
            .and_then(|s| s.priority)
            .map_or(15, |p| p.weight);
        let mut depth = 0u32;
        let mut cur = sid;
        while depth < MAX_DEPTH {
            let Some(dep) = self
                .streams
                .get(&cur)
                .and_then(|s| s.priority)
                .map(|p| p.dependency)
                .filter(|&d| d != 0 && d != cur && self.streams.contains_key(&d))
            else {
                break;
            };
            depth += 1;
            cur = dep;
        }
        (depth, weight)
    }

    /// Runs `sid`'s job up to and including one frame-producing step.
    fn step_job(&mut self, sid: u32, now: Instant) -> StepResult {
        loop {
            let Some(job) = self.jobs.get_mut(&sid) else {
                return StepResult::Finished;
            };
            if job.blocked {
                return StepResult::Blocked;
            }
            if let Some(w) = job.wake_at {
                if now < w {
                    return StepResult::Blocked;
                }
                job.wake_at = None;
            }
            if self.out.len() >= self.persona.limits.max_output_buffer_bytes as usize
                && matches!(
                    job.steps.front(),
                    Some(Step::Headers { .. } | Step::Data { .. } | Step::PushPromise { .. })
                )
            {
                self.output_cut = true;
                return StepResult::Full;
            }
            let Some(step) = job.steps.pop_front() else {
                self.jobs.remove(&sid);
                self.maybe_close_stream(sid);
                return StepResult::Finished;
            };
            match step {
                Step::Sleep(d) => {
                    job.wake_at = Some(now + d);
                }
                Step::Headers { fields, end_stream } => {
                    self.write_headers(sid, &fields, end_stream);
                    return StepResult::Wrote;
                }
                Step::Data {
                    chunk,
                    end_stream,
                    release,
                } => {
                    let (limit, length) = match job.chain.as_mut() {
                        Some(c) => (
                            c.limit().min(self.persona.data.max_frame_size as usize),
                            chunk.len(),
                        ),
                        None => (usize::MAX, chunk.len()),
                    };
                    let outcome = self.write_data(sid, chunk, end_stream, limit);
                    let mut drained = false;
                    if let Some(c) = self.jobs.get_mut(&sid).and_then(|j| j.chain.as_mut()) {
                        match &outcome {
                            DataOutcome::Done => c.offset += length as u64,
                            DataOutcome::Partial(rest) => {
                                c.offset += (length - rest.len()) as u64;
                                drained = c.offset >= c.end;
                            }
                            DataOutcome::Blocked(_) => c.refill = true,
                        }
                    }
                    if drained {
                        // The buffers are written out before the next are filled.
                        self.end_write();
                    }
                    match outcome {
                        DataOutcome::Done => {
                            if let Some(j) = self.jobs.get_mut(&sid) {
                                j.stall_since = None;
                            }
                            if release > 0
                                && let Some(b) =
                                    self.streams.get(&sid).and_then(|s| s.budget.as_ref())
                            {
                                b.add_permits(release as usize);
                            }
                        }
                        DataOutcome::Partial(rest) => {
                            if let Some(j) = self.jobs.get_mut(&sid) {
                                j.stall_since = None;
                                j.steps.push_front(Step::Data {
                                    chunk: rest,
                                    end_stream,
                                    release,
                                });
                            }
                        }
                        DataOutcome::Blocked(chunk) => {
                            let mut goaway = None;
                            if let Some(j) = self.jobs.get_mut(&sid) {
                                j.blocked = true;
                                j.stall_since.get_or_insert(now);
                                j.steps.push_front(Step::Data {
                                    chunk,
                                    end_stream,
                                    release,
                                });
                                goaway = j
                                    .steps
                                    .iter()
                                    .position(|s| matches!(s, Step::GoawayFor(..)))
                                    .and_then(|i| j.steps.remove(i));
                            }
                            // The server does not wait for the window to say it is done
                            // with the connection.
                            if let Some(Step::GoawayFor(code, violation)) = goaway {
                                self.end_write();
                                self.send_goaway(code, b"");
                                self.linger = true;
                                self.abrupt |= self.persona.errors.abrupt_close_when_held;
                                self.stop_with(CloseReason::Violation { violation });
                                return StepResult::Wrote;
                            }
                            return StepResult::Blocked;
                        }
                    }
                    return StepResult::Wrote;
                }
                Step::Rst(code) => {
                    self.jobs.remove(&sid);
                    self.reset_stream(sid, code);
                    return StepResult::Wrote;
                }
                Step::Goaway(code, debug) => {
                    self.send_goaway(code, debug.as_bytes());
                    self.drain_reason = CloseReason::Handler;
                    return StepResult::Wrote;
                }
                Step::GoawayFor(code, violation) => {
                    // In a write of its own, after the response.
                    self.end_write();
                    self.send_goaway(code, b"");
                    self.closing = true;
                    self.linger = true;
                    self.drain_reason = CloseReason::Violation { violation };
                    return StepResult::Wrote;
                }
                Step::Close => {
                    self.jobs.remove(&sid);
                    self.stop_with(CloseReason::Handler);
                    return StepResult::Finished;
                }
                Step::PushPromise {
                    fields,
                    method,
                    path,
                } => {
                    self.write_push_promise(sid, &fields, method, path);
                    return StepResult::Wrote;
                }
            }
        }
    }

    fn maybe_close_stream(&mut self, sid: u32) {
        if let Some(code) = self.persona.data.reset_unfinished_request
            && !self.jobs.contains_key(&sid)
            && self.streams.get(&sid).is_some_and(|s| {
                !s.local_open && s.remote_open && s.dispatched && s.abort.is_none()
            })
        {
            // In a write of its own, after the response, unless the persona joins them.
            if !self.persona.data.reset_joins_response {
                self.end_write();
            }
            frame::encode_rst_stream(&mut self.out, sid, code);
            self.summary.frames_sent += 1;
            self.summary.server_resets += 1;
            self.drop_stream(sid);
            self.recently_reset.push_back(sid);
            while self.recently_reset.len() > self.persona.limits.max_concurrent_streams as usize {
                self.recently_reset.pop_front();
            }
            return;
        }
        let done = self
            .streams
            .get(&sid)
            .is_some_and(|s| !s.local_open && !s.remote_open && s.dispatched && s.abort.is_none());
        if done && !self.jobs.contains_key(&sid) {
            self.drop_stream(sid);
        }
    }

    fn write_headers(&mut self, sid: u32, fields: &[OutField], end_stream: bool) {
        let enc: Vec<EncField<'_>> = fields
            .iter()
            .map(|f| EncField {
                name: &f.name,
                value: &f.value,
                sensitive: f.sensitive,
            })
            .collect();
        let mut block = BytesMut::new();
        self.encoder.encode(&enc, &mut block);
        let max_fragment = (self.persona.response_headers.max_fragment_size)
            .min(self.peer_max_frame)
            .max(1) as usize;
        frame::encode_header_block(&mut self.out, sid, &block, end_stream, max_fragment);
        self.summary.frames_sent += block.len().div_ceil(max_fragment).max(1) as u64;
        self.boundary(true);
        self.response_ended_in_write |= end_stream;
        if end_stream && let Some(s) = self.streams.get_mut(&sid) {
            s.local_open = false;
        }
    }

    /// Writes the next DATA frame of `chunk`, of at most `limit` body bytes.
    fn write_data(
        &mut self,
        sid: u32,
        chunk: Bytes,
        end_stream: bool,
        limit: usize,
    ) -> DataOutcome {
        let pad = self.persona.data.padding;
        let overhead: usize = if pad > 0 { 1 + usize::from(pad) } else { 0 };
        let stream_window = self.streams.get(&sid).map_or(0, |s| s.send_window);
        let window = usize::try_from(self.send_conn_window.min(stream_window).max(0)).unwrap_or(0);
        let max_payload = (self.peer_max_frame as usize)
            .saturating_sub(overhead)
            .max(1);
        let n = if chunk.is_empty() {
            if window < overhead {
                return DataOutcome::Blocked(chunk);
            }
            0
        } else {
            let avail = window.saturating_sub(overhead);
            let full = chunk.len().min(max_payload).min(limit.max(1));
            let n = full.min(avail);
            if n == 0 || (n < full && !self.persona.data.split_to_window) {
                return DataOutcome::Blocked(chunk);
            }
            n
        };
        let last = n == chunk.len();
        frame::encode_data(
            &mut self.out,
            sid,
            chunk.get(..n).unwrap_or_default(),
            end_stream && last,
            pad,
        );
        self.summary.frames_sent += 1;
        self.boundary(false);
        self.response_ended_in_write |= end_stream && last;
        let used = (n + overhead) as i64;
        self.send_conn_window -= used;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.send_window -= used;
            if end_stream && last {
                s.local_open = false;
            }
        }
        if last {
            DataOutcome::Done
        } else {
            DataOutcome::Partial(chunk.slice(n..))
        }
    }
}

/// Cuts a body into planned DATA payloads.
fn split_body(body: &Bytes, framing: &BodyFraming, default: usize) -> Vec<Bytes> {
    let default = default.max(1);
    let mut out = Vec::new();
    let mut pos = 0usize;
    if let BodyFraming::Sizes(sizes) = framing {
        for &sz in sizes {
            let end = pos.saturating_add(sz as usize).min(body.len());
            out.push(body.slice(pos..end));
            pos = end;
            if pos >= body.len() {
                break;
            }
        }
    }
    while pos < body.len() {
        let end = pos.saturating_add(default).min(body.len());
        out.push(body.slice(pos..end));
        pos = end;
    }
    out
}

/// Frame type of RFC 9218 PRIORITY_UPDATE.
const PRIORITY_UPDATE: u8 = 0x10;

/// The urgency (`u=0`..`u=7`) of an RFC 9218 priority field value, if it has one.
fn urgency(value: &[u8]) -> Option<u8> {
    value
        .split(|&b| b == b',')
        .filter_map(|member| {
            let m = member.split(|&b| b == b';').next().unwrap_or_default();
            let v = m.trim_ascii().strip_prefix(b"u=")?;
            match v {
                [d @ b'0'..=b'7'] => Some(d.saturating_sub(b'0')),
                _ => None,
            }
        })
        .next_back()
}

/// The incremental flag (`i`, `i=?1`, `i=?0`) of an RFC 9218 priority field value, if it
/// has one.
fn incremental(value: &[u8]) -> Option<bool> {
    value
        .split(|&b| b == b',')
        .filter_map(|member| {
            let m = member.split(|&b| b == b';').next().unwrap_or_default();
            match m.trim_ascii() {
                b"i" | b"i=?1" => Some(true),
                b"i=?0" => Some(false),
                _ => None,
            }
        })
        .next_back()
}

/// What promised requests copy from a request, when the persona pushes.
fn push_source(
    push: Option<&crate::persona::PushPolicy>,
    fields: &[DecodedField],
) -> Option<PushSource> {
    let push = push?;
    let get = |name: &[u8]| {
        fields
            .iter()
            .find(|f| f.name.as_ref() == name)
            .map(|f| f.value.clone())
    };
    let authority = get(b":authority").or_else(|| get(b"host"))?;
    let copied = push
        .copy_headers
        .iter()
        .filter_map(|name| {
            fields
                .iter()
                .find(|f| f.name.as_ref() == name.as_bytes())
                .map(|f| OutField {
                    name: f.name.clone(),
                    value: f.value.clone(),
                    sensitive: false,
                })
        })
        .collect();
    Some(PushSource {
        method: get(b":method")?,
        path: get(b":path")?,
        scheme: get(b":scheme")?,
        authority,
        copied,
    })
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl RequestChecks {
    /// Whether a regular field name may hold `byte` (uppercase letters are judged apart).
    fn name_holds(&self, byte: u8) -> bool {
        match &self.name_bytes {
            None => is_tchar(byte),
            Some(set) => byte.is_ascii_uppercase() || set.contains(byte),
        }
    }
}

/// Checks a request header list against RFC 9113 §8. Returns the problems found (each kind
/// once) and the declared content length.
#[cfg(test)]
fn validate_request(fields: &[DecodedField]) -> (Vec<(Violation, String)>, Option<u64>) {
    validate_request_with(fields, Refinements::default(), &mut Vec::new())
}

/// What [`validate_request_with`] checks beyond RFC 9113 §8.
#[derive(Clone, Copy, Default)]
struct Refinements<'a> {
    /// `Some(advertised)` when `:protocol` is checked against RFC 8441.
    connect_protocol: Option<bool>,
    checks: RequestChecks,
    /// The persona tells empty names, outer white space and CONNECT apart.
    empty_name: bool,
    value_whitespace: bool,
    connect: bool,
    /// The persona judges these forms of CONNECT apart from `connect`.
    connect_authority_form: bool,
    connect_target: bool,
    connect_partial: bool,
    malformed_scheme: bool,
    /// Names a second field of which is refused.
    single_fields: &'a [String],
    empty_pseudo: bool,
}

/// [`validate_request`] with the persona's refinements; `:protocol` is allowed on CONNECT
/// only, and only once advertised, when `connect_protocol` is checked.
fn validate_request_with(
    fields: &[DecodedField],
    rules: Refinements<'_>,
    found_at: &mut Vec<(Violation, usize)>,
) -> (Vec<(Violation, String)>, Option<u64>) {
    let connect_protocol = rules.connect_protocol;
    let checks = rules.checks;
    let unsafe_byte = |b: &u8| *b <= b' ' || *b == 0x7f;
    let mut problems: Vec<(Violation, String)> = Vec::new();
    let mut add = |v: Violation, d: String| {
        if !problems.iter().any(|(x, _)| *x == v) {
            problems.push((v, d));
        }
    };
    let mut at = |v: Violation, index: usize| {
        if !found_at.iter().any(|(x, _)| *x == v) {
            found_at.push((v, index));
        }
    };
    let mut seen_regular = false;
    let mut pseudo: Vec<&[u8]> = Vec::new();
    let mut singles: Vec<&[u8]> = Vec::new();
    let mut content_length: Option<u64> = None;
    for (index, f) in fields.iter().enumerate() {
        let name = &f.name[..];
        let lossy = || String::from_utf8_lossy(name).into_owned();
        if let Some(rest) = name.strip_prefix(b":") {
            if seen_regular {
                add(Violation::PseudoHeaderAfterRegular, lossy());
            }
            if matches!(
                rest,
                b"method" | b"scheme" | b"authority" | b"path" | b"protocol"
            ) {
                // Each name once, so that the lists stay as short as the names are few.
                if pseudo.contains(&name) {
                    add(Violation::DuplicatePseudoHeader, lossy());
                    at(Violation::DuplicatePseudoHeader, index);
                } else {
                    pseudo.push(name);
                }
            } else {
                add(Violation::UnknownPseudoHeader, lossy());
                at(Violation::UnknownPseudoHeader, index);
            }
        } else {
            seen_regular = true;
            let wrong_name = if name.is_empty() && rules.empty_name {
                Some(Violation::EmptyHeaderName)
            } else if name.is_empty() || !name.iter().all(|&b| rules.checks.name_holds(b)) {
                Some(Violation::InvalidHeaderName)
            } else if name.iter().any(u8::is_ascii_uppercase) {
                Some(Violation::UppercaseHeaderName)
            } else {
                None
            };
            if let Some(v) = wrong_name {
                add(v, lossy());
                at(v, index);
            }
            if rules.single_fields.iter().any(|s| s.as_bytes() == name) {
                if singles.contains(&name) {
                    add(Violation::DuplicateSingleField, lossy());
                    at(Violation::DuplicateSingleField, index);
                } else {
                    singles.push(name);
                }
            }
            let lower = name.to_ascii_lowercase();
            match &lower[..] {
                b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
                | b"upgrade" => add(Violation::ConnectionSpecificHeader, lossy()),
                b"te" if &f.value[..] != b"trailers" => {
                    add(Violation::ConnectionSpecificHeader, lossy());
                }
                b"content-length" => {
                    match std::str::from_utf8(&f.value)
                        .ok()
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        Some(n) if content_length.is_none_or(|c| c == n) => {
                            content_length = Some(n);
                        }
                        _ => add(Violation::InvalidHeaderValue, lossy()),
                    }
                }
                _ => {}
            }
        }
        let v = &f.value[..];
        let outer_space = v.first().is_some_and(|b| matches!(b, b' ' | b'\t'))
            || v.last().is_some_and(|b| matches!(b, b' ' | b'\t'));
        let control = |b: u8| (b < b' ' && b != b'\t') || b == 0x7f;
        if v.iter()
            .any(|&b| matches!(b, 0 | b'\r' | b'\n') || (checks.value_no_controls && control(b)))
        {
            add(Violation::InvalidHeaderValue, lossy());
            at(Violation::InvalidHeaderValue, index);
        } else if outer_space {
            let v = if rules.value_whitespace {
                Violation::HeaderValueWhitespace
            } else {
                Violation::InvalidHeaderValue
            };
            add(v, lossy());
        }
    }
    let has = |n: &[u8]| pseudo.contains(&n);
    let field = |n: &[u8]| fields.iter().find(|f| f.name == n).map(|f| f.value.clone());
    if let Some(advertised) = connect_protocol
        && has(b":protocol")
    {
        let connect = field(b":method").is_some_and(|m| &m[..] == b"CONNECT");
        if !connect || !advertised {
            add(
                Violation::ProtocolNotEnabled,
                if connect {
                    ":protocol without SETTINGS_ENABLE_CONNECT_PROTOCOL".into()
                } else {
                    ":protocol on a request that is not CONNECT".into()
                },
            );
        }
    }
    let method = field(b":method");
    let is_connect = method.as_deref() == Some(b"CONNECT".as_slice());
    let position = |n: &[u8]| fields.iter().position(|f| f.name == n);
    if method.as_ref().is_some_and(|m| {
        (checks.method_uppercase
            && (m.is_empty()
                || !m
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || matches!(b, b'_' | b'-'))))
            || (checks.method_token && (m.is_empty() || !m.iter().all(|&b| http1::is_tchar(b))))
    }) {
        add(Violation::InvalidMethod, ":method".into());
        if let Some(i) = position(b":method") {
            at(Violation::InvalidMethod, i);
        }
    }
    let asterisk = checks.options_asterisk
        && method.as_deref() == Some(b"OPTIONS".as_slice())
        && field(b":path").as_deref() == Some(b"*".as_slice());
    let not_origin_form =
        |p: &Bytes| !p.is_empty() && (p.first() != Some(&b'/') || p.iter().any(unsafe_byte));
    // A CONNECT with :scheme and :path is judged as a request for that path by a server
    // that parses it before it looks at the method.
    let parsed_connect =
        checks.connect_path_parsed && is_connect && has(b":scheme") && !has(b":protocol");
    let wrong_path = if is_connect {
        parsed_connect
            && field(b":path")
                .is_some_and(|p| !p.is_empty() && (not_origin_form(&p) || !uri_path_parses(&p)))
    } else {
        checks.path_origin_form && !asterisk && field(b":path").is_some_and(|p| not_origin_form(&p))
    };
    if wrong_path {
        add(Violation::InvalidPath, ":path".into());
        if let Some(i) = position(b":path") {
            at(Violation::InvalidPath, i);
        }
    }
    let authority = field(b":authority");
    let host = field(b"host");
    if checks.require_authority && !is_connect && authority.is_none() && host.is_none() {
        add(Violation::MissingAuthority, "no :authority or host".into());
    }
    let wrong_byte = |a: &Bytes| {
        (checks.authority_token && a.iter().any(unsafe_byte))
            || (checks.authority_no_userinfo && a.contains(&b'@'))
    };
    if authority.as_ref().is_some_and(wrong_byte) {
        add(Violation::InvalidAuthority, "authority".into());
        if let Some(i) = position(b":authority") {
            at(Violation::InvalidAuthority, i);
        }
    }
    if host
        .as_ref()
        .is_some_and(|h| wrong_byte(h) || (checks.authority_token && h.is_empty()))
    {
        add(Violation::InvalidAuthority, "host".into());
        if let Some(i) = position(b"host") {
            at(Violation::InvalidAuthority, i);
        }
    }
    let scheme = field(b":scheme");
    let malformed = rules.malformed_scheme
        && !is_connect
        && scheme
            .as_deref()
            .is_some_and(|s| !s.is_empty() && !is_scheme(s));
    let wrong_scheme = if malformed {
        Some(Violation::MalformedScheme)
    } else {
        (checks.scheme_http_or_https
            && !is_connect
            && scheme.is_some_and(|s| {
                !s.eq_ignore_ascii_case(b"http") && !s.eq_ignore_ascii_case(b"https")
            }))
        .then_some(Violation::InvalidScheme)
    };
    if let Some(v) = wrong_scheme {
        add(v, ":scheme".into());
        if let Some(i) = position(b":scheme") {
            at(v, i);
        }
    }
    if checks.host_matches_authority
        && let (Some(a), Some(h)) = (&authority, &host)
        && !a.eq_ignore_ascii_case(h)
    {
        add(
            Violation::HostMismatch,
            "host differs from :authority".into(),
        );
        if let Some(i) = position(b"host") {
            at(Violation::HostMismatch, i);
        }
    }
    match field(b":method") {
        None => add(Violation::MissingPseudoHeader, ":method".into()),
        Some(m) if &m[..] == b"CONNECT" && !has(b":protocol") => {
            if !has(b":authority") {
                add(Violation::MissingPseudoHeader, ":authority".into());
            }
        }
        Some(_) => {
            if !has(b":scheme") {
                add(Violation::MissingPseudoHeader, ":scheme".into());
            }
            if field(b":path").is_none_or(|p| p.is_empty()) {
                add(Violation::MissingPseudoHeader, ":path".into());
            }
        }
    }
    // Last: a server refuses what is wrong with the fields before it looks at the method.
    if is_connect && rules.connect_any() {
        let form = if has(b":protocol") {
            Violation::ConnectRequest
        } else {
            match (has(b":scheme"), has(b":path")) {
                (true, true) if rules.connect_target => Violation::ConnectWithTarget,
                (true, false) | (false, true) if rules.connect_partial => {
                    Violation::ConnectWithPartialTarget
                }
                (false, false)
                    if rules.connect_authority_form
                        && field(b":authority").is_some_and(|a| authority_form(&a).is_some()) =>
                {
                    Violation::ConnectAuthorityForm
                }
                _ => Violation::ConnectRequest,
            }
        };
        if form != Violation::ConnectRequest || rules.connect {
            add(form, "CONNECT".into());
        }
    }
    (problems, content_length)
}

impl Refinements<'_> {
    /// Whether the persona judges any form of CONNECT.
    fn connect_any(&self) -> bool {
        self.connect || self.connect_authority_form || self.connect_target || self.connect_partial
    }
}

/// Whether the path of `target`, up to a query or fragment, reads as one: each `%` starts
/// two hexadecimal digits other than `00`, and no `..` segment leads above the root once
/// the escapes are decoded. Linear in the length of `target`.
fn uri_path_parses(target: &[u8]) -> bool {
    let end = target
        .iter()
        .position(|&b| matches!(b, b'?' | b'#'))
        .unwrap_or(target.len());
    let digit = |b: Option<&u8>| b.and_then(|&b| char::from(b).to_digit(16));
    let mut bytes = target.iter().take(end);
    // Segments are read as the bytes come, so nothing is allocated.
    let (mut depth, mut dots, mut other) = (0usize, 0usize, false);
    loop {
        let next = match bytes.next() {
            Some(b'%') => {
                let (Some(high), Some(low)) = (digit(bytes.next()), digit(bytes.next())) else {
                    return false;
                };
                match high * 16 + low {
                    0 => return false,
                    b if b == u32::from(b'/') => Some(b'/'),
                    b if b == u32::from(b'.') => Some(b'.'),
                    _ => Some(b'x'),
                }
            }
            b => b.copied(),
        };
        match next {
            Some(b'.') => dots = dots.saturating_add(1),
            Some(b'/') | None => {
                match (other, dots) {
                    (false, 0 | 1) => {}
                    (false, 2) => match depth.checked_sub(1) {
                        Some(d) => depth = d,
                        None => return false,
                    },
                    _ => depth = depth.saturating_add(1),
                }
                (dots, other) = (0, false);
                if next.is_none() {
                    return true;
                }
            }
            Some(_) => other = true,
        }
    }
}

/// A URI scheme: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` (RFC 3986 §3.1).
fn is_scheme(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_alphabetic)
        && s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The host and port of an `:authority` as a server names its virtual host: the host
/// lowercased, without a trailing dot or IPv6 brackets, HTML-escaped; the port as a
/// number, 0 where it is not one and empty where there is none.
fn virtual_host(authority: &[u8]) -> (String, String) {
    let (host, port) = match authority.iter().rposition(|&b| b == b':') {
        Some(at) => {
            let (host, port) = authority.split_at(at);
            if port.contains(&b']') {
                (authority, None)
            } else {
                (host, port.get(1..))
            }
        }
        None => (authority, None),
    };
    let host = host
        .strip_prefix(b"[")
        .and_then(|h| h.strip_suffix(b"]"))
        .unwrap_or(host);
    let host = host.strip_suffix(b".").unwrap_or(host);
    let host = host.get(..MAX_AUTHORITY_HOST).unwrap_or(host);
    let mut escaped = String::new();
    for c in String::from_utf8_lossy(host).chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            c => escaped.push(c.to_ascii_lowercase()),
        }
    }
    let port = port.map_or_else(String::new, |p| {
        std::str::from_utf8(p)
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(0)
            .to_string()
    });
    (escaped, port)
}

/// Longest host taken as that of a `host:port` authority (a DNS name has at most 253).
const MAX_AUTHORITY_HOST: usize = 255;

/// The host and port digits of a `host:port` authority; `None` when it is not one. The
/// host of `[...]:port` is what the brackets hold.
fn authority_form(authority: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = authority.iter().rposition(|&b| b == b':')?;
    let (host, port) = authority.split_at(colon);
    let port = port.get(1..)?;
    let host = match host.strip_prefix(b"[") {
        Some(inner) => inner.strip_suffix(b"]")?,
        None if host.contains(&b':') => return None,
        None => host,
    };
    (host.len() <= MAX_AUTHORITY_HOST && !port.is_empty() && port.iter().all(u8::is_ascii_digit))
        .then_some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::FieldRepresentation;

    fn f(n: &str, v: &str) -> DecodedField {
        DecodedField {
            name: Bytes::copy_from_slice(n.as_bytes()),
            value: Bytes::copy_from_slice(v.as_bytes()),
            representation: FieldRepresentation::Indexed,
            index: None,
            huffman_name: false,
            huffman_value: false,
        }
    }

    fn kinds(fields: &[DecodedField]) -> Vec<Violation> {
        validate_request(fields)
            .0
            .into_iter()
            .map(|(v, _)| v)
            .collect()
    }

    #[test]
    fn request_validation() {
        let ok = [
            f(":method", "GET"),
            f(":scheme", "https"),
            f(":path", "/"),
            f(":authority", "a"),
            f("accept", "*/*"),
        ];
        assert!(kinds(&ok).is_empty());
        let bad = [
            f(":method", "GET"),
            f("accept", "*/*"),
            f(":path", "/"),
            f(":path", "/x"),
            f(":foo", "x"),
            f("Accept", "x"),
            f("connection", "close"),
            f("te", "gzip"),
            f("x", " lead"),
        ];
        let k = kinds(&bad);
        for v in [
            Violation::PseudoHeaderAfterRegular,
            Violation::DuplicatePseudoHeader,
            Violation::UnknownPseudoHeader,
            Violation::UppercaseHeaderName,
            Violation::ConnectionSpecificHeader,
            Violation::InvalidHeaderValue,
            Violation::MissingPseudoHeader,
        ] {
            assert!(k.contains(&v), "{v:?} missing from {k:?}");
        }
        let connect = [f(":method", "CONNECT"), f(":authority", "h:443")];
        assert!(kinds(&connect).is_empty());
        let (_, cl) = validate_request(&[
            f(":method", "POST"),
            f(":scheme", "http"),
            f(":path", "/"),
            f("content-length", "12"),
        ]);
        assert_eq!(cl, Some(12));
        let k = kinds(&[
            f(":method", "POST"),
            f(":scheme", "http"),
            f(":path", "/"),
            f("content-length", "1"),
            f("content-length", "2"),
        ]);
        assert_eq!(k, vec![Violation::InvalidHeaderValue]);
    }

    /// The cost of repeated fields is that of reading them, not the product of how often
    /// each of two names comes.
    #[test]
    fn repeated_fields_cost_no_more_than_their_number() {
        const EACH: usize = 40_000;
        let single = ["host".to_string(), "expect".to_string()];
        let rules = Refinements {
            single_fields: &single,
            ..Refinements::default()
        };
        let mut fields = Vec::with_capacity(4 * EACH);
        for (name, value) in [
            (":method", "GET"),
            (":path", "/"),
            ("host", "a"),
            ("expect", "b"),
        ] {
            fields.extend(std::iter::repeat_n(f(name, value), EACH));
        }
        let started = std::time::Instant::now();
        let (problems, _) = validate_request_with(&fields, rules, &mut Vec::new());
        let took = started.elapsed();
        let found: Vec<Violation> = problems.iter().map(|(v, _)| *v).collect();
        for v in [
            Violation::DuplicatePseudoHeader,
            Violation::DuplicateSingleField,
        ] {
            assert!(found.contains(&v), "{v:?} missing from {found:?}");
        }
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    /// The same judgement the long way round: decode, then walk the segments.
    fn parses_by_hand(target: &[u8]) -> bool {
        let path = target
            .split(|&b| matches!(b, b'?' | b'#'))
            .next()
            .unwrap_or_default();
        let mut decoded = Vec::new();
        let mut rest = path;
        while let Some((&b, after)) = rest.split_first() {
            rest = after;
            if b != b'%' {
                decoded.push(b);
                continue;
            }
            let Some((hex, after)) = rest.split_at_checked(2) else {
                return false;
            };
            rest = after;
            let digits = std::str::from_utf8(hex).ok();
            match digits.filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit())) {
                Some(h) => match u8::from_str_radix(h, 16) {
                    Ok(0) | Err(_) => return false,
                    Ok(b) => decoded.push(b),
                },
                None => return false,
            }
        }
        let mut depth = 0i64;
        for segment in decoded.split(|&b| b == b'/') {
            match segment {
                b"" | b"." => {}
                b".." => depth -= 1,
                _ => depth += 1,
            }
            if depth < 0 {
                return false;
            }
        }
        true
    }

    proptest::proptest! {
        #[test]
        fn connect_paths_of_any_bytes(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
            pieces in proptest::collection::vec(
                proptest::sample::select(vec![
                    "/", ".", "..", "%", "2e", "2E", "2f", "00", "a", "?", "#", "%2", "%%",
                ]),
                0..24,
            ),
        ) {
            proptest::prop_assert_eq!(uri_path_parses(&bytes), parses_by_hand(&bytes));
            let target = pieces.concat();
            proptest::prop_assert_eq!(
                uri_path_parses(target.as_bytes()),
                parses_by_hand(target.as_bytes()),
                "{}",
                target
            );
        }
    }

    #[test]
    fn body_splitting() {
        let body = Bytes::from_static(b"abcdefghij");
        let sizes = |v: Vec<Bytes>| v.iter().map(Bytes::len).collect::<Vec<_>>();
        assert_eq!(
            sizes(split_body(&body, &BodyFraming::PolicyDefault, 4)),
            vec![4, 4, 2]
        );
        assert_eq!(
            sizes(split_body(&body, &BodyFraming::Sizes(vec![1, 0, 2]), 4)),
            vec![1, 0, 2, 4, 3]
        );
        assert_eq!(
            sizes(split_body(&body, &BodyFraming::Sizes(vec![20, 5]), 4)),
            vec![10]
        );
        assert!(split_body(&Bytes::new(), &BodyFraming::PolicyDefault, 4).is_empty());
    }

    /// RFC 9218 §4: a value out of range or of another type counts as absent.
    #[test]
    fn priority_field_values() {
        for (value, expected) in [
            ("u=0", Some(0)),
            ("i, u=7", Some(7)),
            ("u=1;x, u=4", Some(4)),
            ("u=8", None),
            ("u=10", None),
            ("u", None),
        ] {
            assert_eq!(urgency(value.as_bytes()), expected, "{value}");
        }
        for (value, expected) in [
            ("u=1, i", Some(true)),
            ("i=?1", Some(true)),
            ("i, i=?0", Some(false)),
            ("i=1", None),
        ] {
            assert_eq!(incremental(value.as_bytes()), expected, "{value}");
        }
    }

    #[test]
    fn rate_window() {
        let mut w = Window::default();
        let lim = RateLimit {
            max: 2,
            window_ms: 1000,
        };
        assert!(!w.hit(Duration::from_millis(0), lim));
        assert!(!w.hit(Duration::from_millis(10), lim));
        assert!(w.hit(Duration::from_millis(20), lim));
        assert!(!w.hit(Duration::from_millis(2000), lim));
    }
}
