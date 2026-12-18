/**
 * Server-sent event streams: the operations the contract marks `x-rsh-stream` (today only
 * `streamSessions`, the live feed). `EventSource` cannot send the bearer token, so the transports
 * read the body with `fetch` (HTTP) or an in-memory stream (mock) through the same bounded,
 * incremental parser defined here.
 *
 * Layers, bottom up:
 *
 * - `createSseParser`: the WHATWG `text/event-stream` line format, incremental (frames split
 *   anywhere across chunks), with a cap on the length of a line and on the size of an event. A
 *   frame over a cap is dropped and counted, never buffered without bound.
 * - `decodeStreamFrame`: JSON payloads parsed with `JSON.parse` (never evaluated) and narrowed
 *   field by field to the contract's types; anything else is counted as malformed.
 * - `Transport.stream(id, args, sink)`: one connection (request rules of the transport: base path,
 *   bearer token in memory, `redirect: manual`, `no-referrer`, problem documents as `ApiError`,
 *   401 reported as session expiry). Resolves when the server ends the stream.
 * - `openStream(transport, id, options)`: reconnects with capped exponential backoff and jitter
 *   (from an injectable random source), stops on abort, on 401 and on refusals a retry cannot fix,
 *   and reports `lagged` (events the API dropped) and `too_many_streams` to the caller.
 * - `useApiStream` (`hooks.ts`): the React hook over `openStream`, closed on unmount.
 */

import { type CallArgs, type OperationId, type OPERATIONS } from './contract';
import { ApiError } from './errors';
import type {
  AttackStage,
  LiveEvent,
  LiveKind,
  ResponseSource,
  SessionSummary,
  Severity,
  SourceClass,
} from './schemas';

// --- Operations and events ---------------------------------------------------------------

/** Operations answered with `text/event-stream` (`x-rsh-stream`). */
export type StreamOperationId = {
  [I in OperationId]: (typeof OPERATIONS)[I]['stream'] extends true ? I : never;
}[OperationId];

/**
 * `event: lagged`: events the API dropped because this client read too slowly
 * (`crates/rsh-api/src/modules/live`). The contract names it but does not publish its schema yet.
 */
export interface StreamLagged {
  /** Events dropped since the previous `lagged` event. */
  dropped: number;
}

/** Named events of each stream operation, with their payload type. */
export interface StreamEventMap {
  streamSessions: { session: LiveEvent };
}

/** One decoded, validated event of a stream operation. */
export type StreamEvent<I extends StreamOperationId> = {
  [E in keyof StreamEventMap[I]]: { event: E; data: StreamEventMap[I][E] };
}[keyof StreamEventMap[I]];

/** Arguments of a stream: those of the operation, without the abort signal (the helper owns it). */
export type StreamArgs<I extends StreamOperationId> = Omit<CallArgs<I>, 'signal'>;

// --- Parser ------------------------------------------------------------------------------

/** One complete server-sent event, before decoding. */
export interface SseFrame {
  /** `event:` field (`message` when absent). */
  event: string;
  /** `data:` lines joined with `\n`. */
  data: string;
  /** Last `id:` seen, if any. */
  id: string | null;
}

export interface SseLimits {
  /** Longest line kept, in characters. A longer line is skipped and drops its event. */
  maxLineLength: number;
  /** Largest `data` of one event, in characters. A larger event is dropped. */
  maxEventSize: number;
}

export const DEFAULT_SSE_LIMITS: Readonly<SseLimits> = {
  maxLineLength: 256 * 1024,
  maxEventSize: 1024 * 1024,
};

export interface SseParserCallbacks {
  onFrame(frame: SseFrame): void;
  /** A comment line (`: …`), which the API sends to keep the connection alive. */
  onComment?(): void;
  /** An event dropped because a line or the event went over its limit. */
  onMalformed?(reason: string): void;
}

export interface SseParser {
  /** Feeds decoded text; frames may be split anywhere across calls. */
  push(text: string): void;
  /** End of the body: an unterminated event is discarded (WHATWG). */
  end(): void;
}

/**
 * Incremental `text/event-stream` parser. Lines end with CRLF, LF or CR (a CR at the end of one
 * chunk and an LF at the start of the next are one line end). Memory is bounded by the limits:
 * the current line and the current event's data, nothing else.
 */
export function createSseParser(
  callbacks: SseParserCallbacks,
  limits: Partial<SseLimits> = {},
): SseParser {
  const maxLine = Math.max(1, limits.maxLineLength ?? DEFAULT_SSE_LIMITS.maxLineLength);
  const maxEvent = Math.max(1, limits.maxEventSize ?? DEFAULT_SSE_LIMITS.maxEventSize);
  let started = false;
  let partial = '';
  let discarding = false;
  let skipLF = false;
  let eventType = '';
  let data: string[] = [];
  let dataLines = 0;
  let dataSize = 0;
  let poisoned: string | null = null;
  let lastId: string | null = null;

  const reset = () => {
    eventType = '';
    data = [];
    dataLines = 0;
    dataSize = 0;
    poisoned = null;
  };

  const dispatch = () => {
    if (poisoned !== null) callbacks.onMalformed?.(poisoned);
    else if (dataLines > 0)
      callbacks.onFrame({ event: eventType || 'message', data: data.join('\n'), id: lastId });
    reset();
  };

  const field = (line: string) => {
    if (line === '') return dispatch();
    if (line.charCodeAt(0) === 0x3a) return callbacks.onComment?.();
    const colon = line.indexOf(':');
    const name = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.charCodeAt(0) === 0x20) value = value.slice(1);
    switch (name) {
      case 'event':
        eventType = value;
        break;
      case 'data':
        dataLines += 1;
        dataSize += value.length + 1;
        if (dataSize > maxEvent) {
          poisoned ??= 'event over the size limit';
          data = [];
        } else if (poisoned === null) data.push(value);
        break;
      case 'id':
        if (!value.includes('\0')) lastId = value;
        break;
      default:
        // `retry` and unknown fields: the reconnect delay is the console's decision.
        break;
    }
  };

  const append = (piece: string) => {
    if (discarding || piece === '') return;
    if (partial.length + piece.length > maxLine) {
      discarding = true;
      partial = '';
      return;
    }
    partial += piece;
  };

  const endLine = () => {
    if (discarding) {
      discarding = false;
      poisoned ??= 'line over the length limit';
      return;
    }
    const line = partial;
    partial = '';
    field(line);
  };

  const terminator = /[\r\n]/g;

  return {
    push(text) {
      let s = text;
      if (!started) {
        if (s.length === 0) return;
        started = true;
        if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
      }
      let i = 0;
      if (skipLF && s.length > 0) {
        skipLF = false;
        if (s.charCodeAt(0) === 0x0a) i = 1;
      }
      while (i < s.length) {
        terminator.lastIndex = i;
        const m = terminator.exec(s);
        if (!m) {
          append(s.slice(i));
          break;
        }
        const at = m.index;
        append(s.slice(i, at));
        endLine();
        if (s.charCodeAt(at) === 0x0d) {
          if (at + 1 >= s.length) {
            skipLF = true;
            i = at + 1;
          } else i = s.charCodeAt(at + 1) === 0x0a ? at + 2 : at + 1;
        } else i = at + 1;
      }
    },
    end() {
      // An event without its blank line is incomplete: discarded, and counted if it was bad.
      if (poisoned !== null || discarding) callbacks.onMalformed?.(poisoned ?? 'unterminated line');
      partial = '';
      discarding = false;
      skipLF = false;
      reset();
    },
  };
}

// --- Payloads ----------------------------------------------------------------------------

type Check = (value: unknown) => boolean;

const text =
  (max: number, pattern?: RegExp): Check =>
  (v) =>
    typeof v === 'string' && v.length <= max && (!pattern || pattern.test(v));
const nonEmpty =
  (max: number): Check =>
  (v) =>
    typeof v === 'string' && v.length > 0 && v.length <= max;
const timestamp: Check = (v) =>
  typeof v === 'string' && v.length <= 64 && Number.isFinite(Date.parse(v));
const count: Check = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const port: Check = (v) => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 65_535;
const oneOf =
  <T extends string>(values: Record<T, true>): Check =>
  (v) =>
    typeof v === 'string' && Object.prototype.hasOwnProperty.call(values, v);
const list =
  (item: Check, max: number): Check =>
  (v) =>
    Array.isArray(v) && v.length <= max && v.every(item);

// Exhaustive by type: a value added to the contract is a compile error here.
const SEVERITY: Record<Severity, true> = {
  informational: true,
  low: true,
  medium: true,
  high: true,
  critical: true,
};
const STAGE: Record<AttackStage, true> = {
  check: true,
  trigger: true,
  payload_delivery: true,
  execution: true,
  interactive: true,
};
const RESPONSE_SOURCE: Record<ResponseSource, true> = {
  replica: true,
  twin: true,
  dressed_twin: true,
  degraded: true,
  synthetic: true,
};
const SOURCE_CLASS: Record<SourceClass, true> = {
  research_scanner: true,
  own_tooling: true,
  commodity_bot: true,
  exploit_sprayer: true,
  hands_on_operator: true,
  targeted: true,
};
const LIVE_KIND: Record<LiveKind, true> = {
  session_started: true,
  session_updated: true,
  session_ended: true,
};

interface FieldRule {
  check: Check;
  required?: boolean;
}

/** Copies the known fields that pass their check; null when a field is wrong or missing. */
function narrow<T>(value: unknown, rules: { [K in keyof T]-?: FieldRule }): T | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, rule] of Object.entries(rules) as [string, FieldRule][]) {
    const v = Object.prototype.hasOwnProperty.call(source, key) ? source[key] : undefined;
    if (v === undefined || v === null) {
      if (rule.required) return null;
      if (v === null) out[key] = null;
      continue;
    }
    if (!rule.check(v)) return null;
    out[key] = Array.isArray(v) ? [...(v as unknown[])] : v;
  }
  return out as T;
}

const SESSION_RULES: { [K in keyof SessionSummary]-?: FieldRule } = {
  actor_id: { check: text(128) },
  capture_sha256: { check: text(64, /^[0-9a-f]{64}$/) },
  credential_count: { check: count, required: true },
  decoy_id: { check: text(256) },
  destination_port: { check: port },
  ended_at: { check: timestamp },
  id: { check: nonEmpty(128), required: true },
  max_stage: { check: oneOf(STAGE) },
  profile: { check: text(512) },
  protocol: { check: text(64) },
  response_sources: { check: list(oneOf(RESPONSE_SOURCE), 16) },
  sensor_id: { check: text(256) },
  severity: { check: oneOf(SEVERITY) },
  source_class: { check: oneOf(SOURCE_CLASS) },
  source_ip: { check: text(64) },
  started_at: { check: timestamp, required: true },
  transaction_count: { check: count, required: true },
  vulns: { check: list(text(128), 256) },
};

/** A `LiveEvent` narrowed to its contract fields, or null. */
export function narrowLiveEvent(value: unknown): LiveEvent | null {
  const outer = narrow<{ kind: LiveKind; at: string; session: unknown }>(value, {
    kind: { check: oneOf(LIVE_KIND), required: true },
    at: { check: timestamp, required: true },
    session: { check: (v) => typeof v === 'object' && v !== null, required: true },
  });
  if (!outer) return null;
  const session = narrow<SessionSummary>(outer.session, SESSION_RULES);
  return session ? { kind: outer.kind, at: outer.at, session } : null;
}

/** A `Lagged` payload narrowed, or null. */
export function narrowLagged(value: unknown): StreamLagged | null {
  return narrow<StreamLagged>(value, { dropped: { check: count, required: true } });
}

type Decoders<I extends StreamOperationId> = {
  [E in keyof StreamEventMap[I]]: (value: unknown) => StreamEventMap[I][E] | null;
};

const DECODERS: { [I in StreamOperationId]: Decoders<I> } = {
  streamSessions: { session: narrowLiveEvent },
};

/** What a frame means once decoded. */
export type DecodedFrame<I extends StreamOperationId> =
  | { kind: 'event'; event: StreamEvent<I> }
  | { kind: 'lagged'; dropped: number }
  /** The API ends the stream because the caller's credential expired. */
  | { kind: 'expired' }
  /** An event name the console does not use (kept forward compatible). */
  | { kind: 'ignored'; event: string }
  | { kind: 'malformed'; event: string; reason: string };

function parseJson(data: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(data) as unknown };
  } catch {
    return { ok: false };
  }
}

/** Decodes and validates one frame of a stream operation. Never throws. */
export function decodeStreamFrame<I extends StreamOperationId>(
  id: I,
  frame: SseFrame,
): DecodedFrame<I> {
  const event = frame.event.slice(0, 64);
  if (event === 'expired') return { kind: 'expired' };
  const decoders = DECODERS[id] as Record<string, ((v: unknown) => unknown) | undefined>;
  const decode =
    event === 'lagged'
      ? narrowLagged
      : Object.prototype.hasOwnProperty.call(decoders, event)
        ? decoders[event]
        : undefined;
  if (!decode) return { kind: 'ignored', event };
  const json = parseJson(frame.data);
  if (!json.ok) return { kind: 'malformed', event, reason: 'not JSON' };
  const value = decode(json.value);
  if (value === null || value === undefined)
    return { kind: 'malformed', event, reason: 'does not match the contract' };
  if (event === 'lagged') return { kind: 'lagged', dropped: (value as StreamLagged).dropped };
  return { kind: 'event', event: { event, data: value } as StreamEvent<I> };
}

// --- Reading a body ----------------------------------------------------------------------

/** What a transport reports while it reads one stream connection. */
export interface StreamSink {
  /** The API accepted the stream (200, `text/event-stream`). */
  onOpen?(): void;
  /** One complete frame, not decoded yet. */
  onFrame(frame: SseFrame): void;
  /** A keep-alive comment. */
  onComment?(): void;
  /** A frame the parser dropped (line or event over its limit). */
  onMalformed?(reason: string): void;
}

export function abortError(): DOMException {
  return new DOMException('The operation was aborted.', 'AbortError');
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

/**
 * Reads an event-stream body to its end through the bounded parser. Resolves when the body ends;
 * rejects with `AbortError` when `signal` aborts (the body is cancelled) and with an `ApiError`
 * (`network`) when the connection breaks.
 */
export async function readEventStream(
  body: ReadableStream<Uint8Array>,
  sink: StreamSink,
  options: { signal?: AbortSignal; limits?: Partial<SseLimits>; operationId: string },
): Promise<void> {
  const { signal } = options;
  const parser = createSseParser(
    {
      onFrame: (f) => sink.onFrame(f),
      onComment: () => sink.onComment?.(),
      onMalformed: (r) => sink.onMalformed?.(r),
    },
    options.limits,
  );
  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  const onAbort = () => void reader.cancel().catch(() => undefined);
  if (signal?.aborted) {
    onAbort();
    throw abortError();
  }
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    for (;;) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try {
        chunk = await reader.read();
      } catch {
        if (signal?.aborted) throw abortError();
        throw new ApiError({
          status: 0,
          code: 'network',
          title: 'The stream was interrupted',
          detail: 'The connection to the API broke while reading the stream.',
          operationId: options.operationId,
        });
      }
      if (signal?.aborted) throw abortError();
      if (chunk.done) break;
      parser.push(decoder.decode(chunk.value, { stream: true }));
    }
    parser.push(decoder.decode());
    parser.end();
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}

// --- Reconnecting controller -------------------------------------------------------------

export type StreamStatus =
  /** Not started (no arguments yet, or disabled). */
  | 'idle'
  /** Opening a connection. */
  | 'connecting'
  /** Receiving events. */
  | 'open'
  /** Waiting `retryInMs` before the next attempt (see `error`). */
  | 'retrying'
  /** Stopped for good: closed, or refused in a way a retry cannot fix (see `error`). */
  | 'stopped';

export interface StreamState {
  status: StreamStatus;
  /** Why the last connection ended badly, if it did. */
  error: ApiError | null;
  /** Delay before the next attempt, while `retrying`. */
  retryInMs: number | null;
  /** Consecutive attempts that failed. */
  failures: number;
  /** Connections opened since the start. */
  connections: number;
  /** Events the API dropped because the console read too slowly (sum of `lagged`). */
  lagged: number;
  /** Frames the console dropped: malformed, over a limit or outside the contract. */
  malformed: number;
}

export const IDLE_STREAM: Readonly<StreamState> = {
  status: 'idle',
  error: null,
  retryInMs: null,
  failures: 0,
  connections: 0,
  lagged: 0,
  malformed: 0,
};

/** Timers used for backoff and the idle watchdog (injectable for tests). */
export interface StreamTimers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

const REAL_TIMERS: StreamTimers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export interface StreamBackoff {
  /** First delay, ms (default 1 000). */
  initialMs: number;
  /** Cap, ms (default 30 000). */
  maxMs: number;
}

export const DEFAULT_STREAM_BACKOFF: Readonly<StreamBackoff> = { initialMs: 1_000, maxMs: 30_000 };

export interface OpenStreamOptions<I extends StreamOperationId> {
  args?: StreamArgs<I>;
  /** Each decoded, validated event, in order. */
  onEvent(event: StreamEvent<I>): void;
  /** The API dropped `dropped` events for this client (`event: lagged`). */
  onLagged?(dropped: number): void;
  /** Every change of the stream's state. Not called after `close()`. */
  onState?(state: StreamState): void;
  /** Jitter source in [0, 1) (default `Math.random`; never used for anything else). */
  random?: () => number;
  timers?: StreamTimers;
  backoff?: Partial<StreamBackoff>;
  /**
   * Reconnect when nothing (not even a keep-alive comment) arrived for this long, ms (default
   * 90 000; 0 disables). Guards against connections a proxy left half open.
   */
  idleTimeoutMs?: number;
  limits?: Partial<SseLimits>;
}

/** Delay before attempt `failures` (0 based): capped exponential, with half of it jittered. */
export function backoffDelay(
  failures: number,
  random: () => number,
  backoff: Partial<StreamBackoff> = {},
): number {
  const initial = Math.max(0, backoff.initialMs ?? DEFAULT_STREAM_BACKOFF.initialMs);
  const cap = Math.max(initial, backoff.maxMs ?? DEFAULT_STREAM_BACKOFF.maxMs);
  const base = Math.min(cap, initial * 2 ** Math.min(Math.max(0, failures), 30));
  const r = random();
  const jitter = Number.isFinite(r) ? Math.min(Math.max(r, 0), 0.999_999) : 0.5;
  return Math.round(base / 2 + (base / 2) * jitter);
}

/** Whether a failed connection is worth another attempt. */
function retryable(err: ApiError): boolean {
  if (err.status === 401) return false;
  if (err.code === 'too_many_streams') return true;
  return err.isTransient || err.status === 500;
}

export interface StreamHandle {
  /** Stops the stream for good: aborts the connection and cancels any pending retry. */
  close(): void;
}

/**
 * Opens a stream and keeps it open: reconnects after the server closes it, after a network
 * failure, a 5xx, 429 (`rate_limited`, `too_many_streams`, honouring `Retry-After`) or the
 * idle watchdog; stops on 401 (the transport reported the expiry), 400, 403 and other refusals.
 * After `event: expired` it reconnects at once: with a refreshed credential the stream goes on,
 * without one the API answers 401 and the session-expiry flow takes over.
 */
export function openStream<I extends StreamOperationId>(
  transport: {
    stream?: (
      id: I,
      args: CallArgs<I>,
      sink: StreamSink,
      limits?: Partial<SseLimits>,
    ) => Promise<void>;
  },
  id: I,
  options: OpenStreamOptions<I>,
): StreamHandle {
  const timers = options.timers ?? REAL_TIMERS;
  const random = options.random ?? Math.random;
  const idleMs = options.idleTimeoutMs ?? 90_000;
  let state: StreamState = { ...IDLE_STREAM };
  let closed = false;
  let abort: AbortController | null = null;
  let retryTimer: unknown = null;
  let idleTimer: unknown = null;

  const set = (patch: Partial<StreamState>) => {
    state = { ...state, ...patch };
    if (!closed) options.onState?.(state);
  };
  const clearIdle = () => {
    if (idleTimer !== null) timers.clear(idleTimer);
    idleTimer = null;
  };

  const schedule = (delay: number, error: ApiError | null) => {
    set({ status: 'retrying', error, retryInMs: delay, failures: state.failures + 1 });
    retryTimer = timers.set(() => {
      retryTimer = null;
      connect();
    }, delay);
  };

  const connect = () => {
    if (closed) return;
    const stream = transport.stream;
    if (!stream) {
      set({
        status: 'stopped',
        retryInMs: null,
        error: new ApiError({
          status: 501,
          code: 'not_implemented',
          title: 'Streams are not available',
          detail: 'This transport does not read server-sent events.',
          operationId: id,
        }),
      });
      return;
    }
    const controller = new AbortController();
    abort = controller;
    let idleFired = false;
    let expired = false;
    const armIdle = () => {
      clearIdle();
      if (idleMs > 0)
        idleTimer = timers.set(() => {
          idleFired = true;
          controller.abort();
        }, idleMs);
    };
    set({ status: 'connecting', retryInMs: null });
    const args = { ...(options.args ?? {}), signal: controller.signal } as CallArgs<I>;
    const sink: StreamSink = {
      onOpen: () => {
        if (closed) return;
        armIdle();
        set({ status: 'open', error: null, failures: 0, connections: state.connections + 1 });
      },
      onFrame: (frame) => {
        if (closed) return;
        armIdle();
        const decoded = decodeStreamFrame(id, frame);
        switch (decoded.kind) {
          case 'event':
            options.onEvent(decoded.event);
            break;
          case 'lagged':
            set({ lagged: state.lagged + decoded.dropped });
            options.onLagged?.(decoded.dropped);
            break;
          case 'expired':
            expired = true;
            break;
          case 'malformed':
            set({ malformed: state.malformed + 1 });
            break;
          case 'ignored':
            break;
        }
      },
      onComment: () => {
        if (!closed) armIdle();
      },
      onMalformed: () => {
        if (!closed) set({ malformed: state.malformed + 1 });
      },
    };
    stream(id, args, sink, options.limits).then(
      () => {
        clearIdle();
        if (closed) return;
        if (expired && state.failures === 0) return schedule(0, null);
        schedule(backoffDelay(state.failures, random, options.backoff), null);
      },
      (err: unknown) => {
        clearIdle();
        if (closed) return;
        if (idleFired) {
          const error = new ApiError({
            status: 0,
            code: 'network',
            title: 'The stream went quiet',
            detail: 'Nothing arrived for too long; reconnecting.',
            operationId: id,
          });
          return schedule(backoffDelay(state.failures, random, options.backoff), error);
        }
        if (isAbortError(err)) return set({ status: 'stopped', retryInMs: null });
        const error =
          err instanceof ApiError
            ? err
            : new ApiError({
                status: 0,
                code: 'unexpected_response',
                title: 'The stream failed',
                detail: err instanceof Error ? err.message.slice(0, 300) : null,
                operationId: id,
              });
        if (!retryable(error)) return set({ status: 'stopped', error, retryInMs: null });
        const delay = backoffDelay(state.failures, random, options.backoff);
        const wait =
          error.retryAfterSeconds !== null
            ? Math.max(delay, Math.min(300_000, error.retryAfterSeconds * 1000))
            : delay;
        schedule(wait, error);
      },
    );
  };

  connect();
  return {
    close() {
      if (closed) return;
      closed = true;
      clearIdle();
      if (retryTimer !== null) timers.clear(retryTimer);
      retryTimer = null;
      abort?.abort();
    },
  };
}
