import { act, render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CallArgs } from './contract';
import { ApiError } from './errors';
import { useApiStream } from './hooks';
import { createHttpTransport } from './http/httpTransport';
import { createManualClock } from './mock/clock';
import { HOSTILE } from './mock/hostile';
import { defineMock, problem, type MockPrincipal, type MockStreamOut } from './mock/kit';
import { createMockTransportFrom, type MockModule } from './mock/mockTransport';
import { createWorld } from './mock/world';
import type { LiveEvent } from './schemas';
import {
  backoffDelay,
  createSseParser,
  decodeStreamFrame,
  openStream,
  type SseFrame,
  type SseLimits,
  type StreamEvent,
  type StreamSink,
  type StreamState,
  type StreamTimers,
} from './stream';
import { TransportProvider } from './TransportProvider';

const NOW = Date.UTC(2026, 11, 14, 12, 0, 0);

function liveEvent(n: number, extra: Record<string, unknown> = {}): LiveEvent {
  return {
    kind: n === 0 ? 'session_started' : 'session_updated',
    at: new Date(NOW + n * 1000).toISOString(),
    session: {
      id: `ses_${String(n).padStart(26, '0')}`,
      started_at: new Date(NOW).toISOString(),
      credential_count: 0,
      transaction_count: n,
      source_ip: '203.0.113.7',
      severity: 'high',
      ...extra,
    },
  };
}

function frame(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

function parseAll(chunks: readonly string[], limits?: Partial<SseLimits>) {
  const frames: SseFrame[] = [];
  const malformed: string[] = [];
  let comments = 0;
  const p = createSseParser(
    {
      onFrame: (f) => frames.push(f),
      onComment: () => (comments += 1),
      onMalformed: (r) => malformed.push(r),
    },
    limits,
  );
  for (const c of chunks) p.push(c);
  p.end();
  return { frames, malformed, comments };
}

function manualTimers() {
  const clock = createManualClock();
  const timers: StreamTimers & { delays: number[] } = {
    delays: [],
    set: (fn, ms) => {
      timers.delays.push(ms);
      return clock.setTimeout(fn, ms);
    },
    clear: (h) => clock.clearTimeout(h),
  };
  return { clock, timers };
}

const flush = () => new Promise<void>((r) => setTimeout(r, 0));

afterEach(() => {
  vi.restoreAllMocks();
});

describe('server-sent event parser', () => {
  const text =
    '﻿: keep-alive\n' +
    'event: session\ndata: {"a":1}\n\n' +
    'event: lagged\r\ndata: {"dropped":3}\r\n\r\n' +
    'data: line one\rdata:line two\r\r' +
    'id: 7\nevent: session\ndata: {"b":\ndata: 2}\n\n';

  it('parses every line ending, comments, the BOM and multi-line data', () => {
    const { frames, comments, malformed } = parseAll([text]);
    expect(comments).toBe(1);
    expect(malformed).toEqual([]);
    expect(frames).toEqual([
      { event: 'session', data: '{"a":1}', id: null },
      { event: 'lagged', data: '{"dropped":3}', id: null },
      { event: 'message', data: 'line one\nline two', id: null },
      { event: 'session', data: '{"b":\n2}', id: '7' },
    ]);
  });

  it('gives the same frames however the bytes are split', () => {
    const whole = parseAll([text]).frames;
    // Every single split point, CR/LF pairs included.
    for (let i = 0; i <= text.length; i += 1)
      expect(parseAll([text.slice(0, i), text.slice(i)]).frames).toEqual(whole);
    // One character at a time.
    expect(parseAll([...text]).frames).toEqual(whole);
  });

  it('drops an event with a line over the limit, counts it and goes on', () => {
    const long = 'x'.repeat(5000);
    const { frames, malformed } = parseAll(
      [`event: session\ndata: ${long}`, `${long}\n\n`, frame('session', { ok: true })],
      { maxLineLength: 1024 },
    );
    expect(malformed).toEqual(['line over the length limit']);
    expect(frames).toEqual([{ event: 'session', data: '{"ok":true}', id: null }]);
  });

  it('drops an event over the size limit, even when its lines are short', () => {
    const lines = Array.from({ length: 200 }, () => 'data: 0123456789\n').join('');
    const { frames, malformed } = parseAll([lines, '\n', frame('session', 1)], {
      maxEventSize: 1000,
    });
    expect(malformed).toEqual(['event over the size limit']);
    expect(frames.map((f) => f.data)).toEqual(['1']);
  });

  it('discards an unterminated event at the end and ignores NUL ids and unknown fields', () => {
    const { frames, malformed } = parseAll([
      'id: a\u0000b\nretry: 1\nbogus: 1\nevent: session\ndata: 1\n\n',
      'event: session\ndata: 2',
    ]);
    expect(frames).toEqual([{ event: 'session', data: '1', id: null }]);
    expect(malformed).toEqual([]);
  });

  it('keeps memory bounded on a body without any line end', () => {
    const p = createSseParser({ onFrame: () => undefined }, { maxLineLength: 64 });
    for (let i = 0; i < 1000; i += 1) p.push('y'.repeat(1024));
    const malformed: string[] = [];
    const q = createSseParser(
      { onFrame: () => undefined, onMalformed: (r) => malformed.push(r) },
      { maxLineLength: 64 },
    );
    q.push('z'.repeat(10_000));
    q.end();
    expect(malformed).toEqual(['unterminated line']);
  });
});

describe('frame decoding', () => {
  it('narrows a live event to its contract fields', () => {
    const ev = liveEvent(1, { html: '<b>x</b>', vulns: ['CVE-2026-0001'] });
    const raw = JSON.stringify({ ...ev, extra: 1, session: { ...ev.session, __proto__x: 1 } });
    const d = decodeStreamFrame('streamSessions', { event: 'session', data: raw, id: null });
    expect(d.kind).toBe('event');
    if (d.kind !== 'event') return;
    expect(d.event.data).toEqual({
      kind: 'session_updated',
      at: ev.at,
      session: {
        id: ev.session.id,
        started_at: ev.session.started_at,
        credential_count: 0,
        transaction_count: 1,
        source_ip: '203.0.113.7',
        severity: 'high',
        vulns: ['CVE-2026-0001'],
      },
    });
    expect(Object.getPrototypeOf(d.event.data.session)).toBe(Object.prototype);
  });

  it('keeps hostile strings as plain data', () => {
    const ev = liveEvent(2, { profile: HOSTILE.markup, decoy_id: HOSTILE.bidiFileName });
    const d = decodeStreamFrame('streamSessions', {
      event: 'session',
      data: JSON.stringify(ev),
      id: null,
    });
    expect(d.kind === 'event' && d.event.data.session.profile).toBe(HOSTILE.markup);
  });

  it('counts what is not JSON or not the contract as malformed', () => {
    const bad = [
      'not json',
      '{"kind":"session_started"}',
      JSON.stringify({ ...liveEvent(1), kind: 'exploded' }),
      JSON.stringify({ ...liveEvent(1), session: { ...liveEvent(1).session, id: 42 } }),
      JSON.stringify({ ...liveEvent(1), session: { ...liveEvent(1).session, severity: 'urgent' } }),
      JSON.stringify({
        ...liveEvent(1),
        session: { ...liveEvent(1).session, credential_count: -1 },
      }),
      JSON.stringify({ ...liveEvent(1), at: 'yesterday' }),
      '[]',
      'null',
    ];
    for (const data of bad)
      expect(decodeStreamFrame('streamSessions', { event: 'session', data, id: null }).kind).toBe(
        'malformed',
      );
    expect(
      decodeStreamFrame('streamSessions', { event: 'lagged', data: '{"dropped":-2}', id: null })
        .kind,
    ).toBe('malformed');
  });

  it('decodes lagged and expired, and ignores unknown events', () => {
    expect(
      decodeStreamFrame('streamSessions', { event: 'lagged', data: '{"dropped":12}', id: null }),
    ).toEqual({ kind: 'lagged', dropped: 12 });
    expect(decodeStreamFrame('streamSessions', { event: 'expired', data: '{}', id: null })).toEqual(
      { kind: 'expired' },
    );
    expect(
      decodeStreamFrame('streamSessions', { event: 'message', data: '{}', id: null }).kind,
    ).toBe('ignored');
  });
});

function sseResponse(chunks: readonly string[], init: ResponseInit = {}): Response {
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      for (const chunk of chunks) c.enqueue(encoder.encode(chunk));
      c.close();
    },
  });
  return new Response(body, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream' },
    ...init,
  });
}

function collect() {
  const frames: SseFrame[] = [];
  const sink: StreamSink & { opened: number } = {
    opened: 0,
    onOpen: () => (sink.opened += 1),
    onFrame: (f) => frames.push(f),
  };
  return { frames, sink };
}

describe('HTTP transport: stream()', () => {
  it('follows the request rules and delivers frames split across chunks', async () => {
    const fetch = vi.fn<typeof globalThis.fetch>(async () =>
      sseResponse(['event: sess', 'ion\ndata: {"x"', ':1}\n', '\n: ping\n']),
    );
    const t = createHttpTransport({ base: '/rsh', fetch, getAccessToken: () => 'tok-1' });
    const { frames, sink } = collect();
    await t.stream?.('streamSessions', { query: { q: 'severity:high' } }, sink);
    expect(frames).toEqual([{ event: 'session', data: '{"x":1}', id: null }]);
    expect(sink.opened).toBe(1);
    const [url, init] = fetch.mock.calls[0] ?? [];
    expect(url).toBe('/rsh/api/v1/live/sessions?q=severity%3Ahigh');
    expect(init).toMatchObject({
      method: 'GET',
      redirect: 'manual',
      referrerPolicy: 'no-referrer',
      headers: {
        Accept: 'text/event-stream, application/problem+json',
        Authorization: 'Bearer tok-1',
      },
    });
  });

  it('maps problems, reports 401 as session expiry and refuses another media type', async () => {
    const onUnauthenticated = vi.fn();
    const problemResponse = (status: number, code: string, headers: Record<string, string> = {}) =>
      new Response(JSON.stringify({ status, code, title: code }), {
        status,
        headers: { 'Content-Type': 'application/problem+json', ...headers },
      });
    const answers = [
      problemResponse(401, 'token_expired'),
      problemResponse(429, 'too_many_streams', { 'Retry-After': '7' }),
      new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }),
    ];
    const t = createHttpTransport({
      base: '',
      fetch: async () => answers.shift() ?? new Response(null, { status: 500 }),
      onUnauthenticated,
    });
    const { sink } = collect();
    await expect(t.stream?.('streamSessions', {}, sink)).rejects.toMatchObject({
      status: 401,
      code: 'token_expired',
    });
    expect(onUnauthenticated).toHaveBeenCalledTimes(1);
    await expect(t.stream?.('streamSessions', {}, sink)).rejects.toMatchObject({
      code: 'too_many_streams',
      retryAfterSeconds: 7,
    });
    await expect(t.stream?.('streamSessions', {}, sink)).rejects.toMatchObject({
      code: 'contract_violation',
    });
    expect(sink.opened).toBe(0);
  });

  it('stops reading when aborted', async () => {
    const controller = new AbortController();
    let pull: ReadableStreamDefaultController<Uint8Array> | null = null;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        pull = c;
        c.enqueue(new TextEncoder().encode(frame('session', 1)));
      },
    });
    const t = createHttpTransport({
      base: '',
      fetch: async () =>
        new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }),
    });
    const { frames, sink } = collect();
    const done = t.stream?.('streamSessions', { signal: controller.signal }, sink);
    await vi.waitFor(() => expect(frames).toHaveLength(1));
    controller.abort();
    await expect(done).rejects.toMatchObject({ name: 'AbortError' });
    expect(pull).not.toBeNull();
  });
});

type Attempt = (args: CallArgs<'streamSessions'>, sink: StreamSink) => Promise<void>;

function scripted(attempts: Attempt[]) {
  const calls: CallArgs<'streamSessions'>[] = [];
  return {
    calls,
    stream: vi.fn(
      async (_id: 'streamSessions', args: CallArgs<'streamSessions'>, sink: StreamSink) => {
        calls.push(args);
        const next = attempts.shift();
        if (!next) return new Promise<void>(() => undefined);
        return next(args, sink);
      },
    ),
  };
}

const network = () => Promise.reject(new ApiError({ status: 0, code: 'network', title: 'down' }));

function track() {
  const states: StreamState[] = [];
  const events: StreamEvent<'streamSessions'>[] = [];
  const last = () => states.at(-1);
  return { states, events, last };
}

describe('openStream: reconnects, backoff and stops', () => {
  it('backs off exponentially with jitter from the injected source, capped', () => {
    const r0 = () => 0;
    const r1 = () => 0.999_999;
    expect([0, 1, 2, 3].map((n) => backoffDelay(n, r0))).toEqual([500, 1000, 2000, 4000]);
    expect([0, 1, 2].map((n) => backoffDelay(n, r1))).toEqual([1000, 2000, 4000]);
    expect(backoffDelay(20, r1)).toBe(30_000);
    expect(backoffDelay(20, r0)).toBe(15_000);
    expect(backoffDelay(1, () => Number.NaN)).toBe(1500);
  });

  it('retries after network failures and server closes, and resets after a success', async () => {
    const { clock, timers } = manualTimers();
    const t = scripted([
      network,
      network,
      async (_a, sink) => {
        sink.onOpen?.();
        sink.onFrame({ event: 'session', data: JSON.stringify(liveEvent(0)), id: null });
      },
    ]);
    const s = track();
    const handle = openStream(t, 'streamSessions', {
      args: { query: { q: 'severity:high' } },
      random: () => 0,
      timers,
      idleTimeoutMs: 0,
      onEvent: (e) => s.events.push(e),
      onState: (st) => s.states.push(st),
    });
    await flush();
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 500, failures: 1 });
    expect(s.last()?.error?.code).toBe('network');
    clock.advance(500);
    await flush();
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 1000, failures: 2 });
    clock.advance(1000);
    await flush();
    expect(s.events.map((e) => e.data.session.id)).toEqual([liveEvent(0).session.id]);
    // The server closed after a success: the next delay starts over.
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 500, connections: 1 });
    expect(t.calls.every((a) => a.query?.q === 'severity:high' && a.signal)).toBe(true);
    handle.close();
    expect(clock.pending()).toBe(0);
  });

  it('honours Retry-After on too_many_streams and surfaces the error', async () => {
    const { timers } = manualTimers();
    const t = scripted([
      () =>
        Promise.reject(
          new ApiError({ status: 429, code: 'too_many_streams', title: 'x', retryAfterSeconds: 9 }),
        ),
    ]);
    const s = track();
    openStream(t, 'streamSessions', {
      timers,
      random: () => 0,
      onEvent: () => undefined,
      onState: (st) => s.states.push(st),
    });
    await flush();
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 9000 });
    expect(s.last()?.error?.code).toBe('too_many_streams');
  });

  it('stops on 401, on a bad filter and on a refusal, without retrying', async () => {
    for (const error of [
      new ApiError({ status: 401, code: 'unauthenticated', title: 'x' }),
      new ApiError({ status: 400, code: 'invalid_filter', title: 'x' }),
      new ApiError({ status: 403, code: 'forbidden', title: 'x' }),
    ]) {
      const { clock, timers } = manualTimers();
      const t = scripted([() => Promise.reject(error)]);
      const s = track();
      openStream(t, 'streamSessions', {
        timers,
        onEvent: () => undefined,
        onState: (st) => s.states.push(st),
      });
      await flush();
      expect(s.last()).toMatchObject({ status: 'stopped', error });
      expect(clock.pending()).toBe(0);
      expect(t.stream).toHaveBeenCalledTimes(1);
    }
  });

  it('reconnects at once after `expired`, counts lagged and malformed frames', async () => {
    const { timers } = manualTimers();
    const lagged: number[] = [];
    const t = scripted([
      async (_a, sink) => {
        sink.onOpen?.();
        sink.onFrame({ event: 'lagged', data: '{"dropped":5}', id: null });
        sink.onFrame({ event: 'session', data: '{oops', id: null });
        sink.onMalformed?.('line over the length limit');
        sink.onFrame({ event: 'expired', data: '{}', id: null });
      },
    ]);
    const s = track();
    openStream(t, 'streamSessions', {
      timers,
      onEvent: () => undefined,
      onLagged: (n) => lagged.push(n),
      onState: (st) => s.states.push(st),
    });
    await flush();
    expect(lagged).toEqual([5]);
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 0, lagged: 5, malformed: 2 });
  });

  it('aborts the connection on close and reconnects when the stream goes quiet', async () => {
    const { clock, timers } = manualTimers();
    const signals: AbortSignal[] = [];
    const hang: Attempt = (args, sink) =>
      new Promise((_resolve, reject) => {
        if (args.signal) signals.push(args.signal);
        sink.onOpen?.();
        args.signal?.addEventListener('abort', () =>
          reject(new DOMException('aborted', 'AbortError')),
        );
      });
    const t = scripted([hang, hang]);
    const s = track();
    const handle = openStream(t, 'streamSessions', {
      timers,
      random: () => 0,
      idleTimeoutMs: 60_000,
      onEvent: () => undefined,
      onState: (st) => s.states.push(st),
    });
    await flush();
    clock.advance(60_000);
    await flush();
    expect(s.last()).toMatchObject({ status: 'retrying', retryInMs: 500 });
    clock.advance(500);
    await flush();
    expect(s.last()?.status).toBe('open');
    handle.close();
    await flush();
    expect(signals.map((x) => x.aborted)).toEqual([true, true]);
    expect(clock.pending()).toBe(0);
    expect(s.last()?.status).toBe('open'); // nothing reported after close
  });

  it('reports a transport without streams as stopped', () => {
    const s = track();
    openStream({}, 'streamSessions', {
      onEvent: () => undefined,
      onState: (st) => s.states.push(st),
    });
    expect(s.last()).toMatchObject({ status: 'stopped' });
    expect(s.last()?.error?.code).toBe('not_implemented');
  });
});

// --- Mock transport ----------------------------------------------------------------------

const principal: MockPrincipal = {
  id: 'user:test',
  displayName: 'Test',
  email: 'test@corp.example',
  roles: ['analyst'],
  grants: [],
};

function mockWith(
  script: (out: MockStreamOut, q: string | null | undefined) => void,
  options: { who?: () => MockPrincipal | null; report?: (m: string) => void } = {},
) {
  const clock = createManualClock();
  const live: MockModule = {
    id: 'live',
    apiModules: ['live'],
    factory: defineMock(() => ({
      handlers: {},
      streams: {
        streamSessions: (req, _ctx, out) => {
          if (req.query.q === 'nope:1') problem('invalid_filter', 'unknown field');
          script(out, req.query.q);
        },
      },
    })),
  };
  const onUnauthenticated = vi.fn();
  const transport = createMockTransportFrom({
    world: createWorld({ seed: 3, now: NOW, sessions: 5 }),
    modules: [live],
    principal: options.who ?? (() => principal),
    streamClock: clock,
    onUnauthenticated,
    report: options.report ?? ((m) => expect.fail(m)),
  });
  return { transport, clock, onUnauthenticated };
}

/** Emits one event per second, forever. */
const ticker = (out: MockStreamOut) => {
  let n = 0;
  const tick = () => {
    out.event('session', liveEvent(n));
    n += 1;
    out.after(1000, tick);
  };
  tick();
};

describe('mock transport: stream()', () => {
  it('emits on its clock and gives the same events as HTTP for the same bytes', async () => {
    const { transport, clock } = mockWith(ticker);
    const s = track();
    const handle = openStream(transport, 'streamSessions', {
      onEvent: (e) => s.events.push(e),
      onState: (st) => s.states.push(st),
      idleTimeoutMs: 0,
    });
    await vi.waitFor(() => expect(s.events).toHaveLength(1));
    clock.advance(3000);
    await vi.waitFor(() => expect(s.events).toHaveLength(4));
    expect(s.events.map((e) => e.data.at)).toEqual([0, 1, 2, 3].map((n) => liveEvent(n).at));

    const http = createHttpTransport({
      base: '',
      fetch: async () => sseResponse([0, 1, 2, 3].map((n) => frame('session', liveEvent(n)))),
    });
    const viaHttp: StreamEvent<'streamSessions'>[] = [];
    const h2 = openStream(http, 'streamSessions', {
      onEvent: (e) => viaHttp.push(e),
      idleTimeoutMs: 0,
    });
    await vi.waitFor(() => expect(viaHttp).toHaveLength(4));
    expect(viaHttp).toEqual(s.events);
    handle.close();
    h2.close();
    await vi.waitFor(() => expect(transport.openStreams()).toBe(0));
  });

  it('applies the API checks: sign-in, filter, too_many_streams', async () => {
    const signedOut = mockWith(ticker, { who: () => null });
    const { sink } = collect();
    await expect(signedOut.transport.stream?.('streamSessions', {}, sink)).rejects.toMatchObject({
      status: 401,
    });
    expect(signedOut.onUnauthenticated).toHaveBeenCalledTimes(1);

    const { transport } = mockWith(ticker);
    await expect(
      transport.stream?.('streamSessions', { query: { q: 'nope:1' } }, sink),
    ).rejects.toMatchObject({ status: 400, code: 'invalid_filter' });

    const aborts = Array.from({ length: 4 }, () => new AbortController());
    const open = aborts.map((a) =>
      transport.stream?.('streamSessions', { signal: a.signal }, collect().sink),
    );
    await vi.waitFor(() => expect(transport.openStreams()).toBe(4));
    await expect(transport.stream?.('streamSessions', {}, sink)).rejects.toMatchObject({
      status: 429,
      code: 'too_many_streams',
      retryAfterSeconds: 5,
    });
    for (const a of aborts) a.abort();
    await Promise.allSettled(open);
    expect(transport.openStreams()).toBe(0);
  });

  it('ends the stream with `expired` when the credential goes; the reconnect gets 401', async () => {
    let signedIn = true;
    const { transport, clock, onUnauthenticated } = mockWith(ticker, {
      who: () => (signedIn ? principal : null),
    });
    const s = track();
    openStream(transport, 'streamSessions', {
      onEvent: (e) => s.events.push(e),
      onState: (st) => s.states.push(st),
      idleTimeoutMs: 0,
      timers: { set: (fn, ms) => clock.setTimeout(fn, ms), clear: (h) => clock.clearTimeout(h) },
    });
    await vi.waitFor(() => expect(s.events).toHaveLength(1));
    signedIn = false;
    clock.advance(1000);
    await vi.waitFor(() => expect(s.last()?.status).toBe('retrying'));
    expect(s.last()?.retryInMs).toBe(0);
    clock.advance(0);
    await vi.waitFor(() => expect(s.last()?.status).toBe('stopped'));
    expect(s.last()?.error?.status).toBe(401);
    expect(onUnauthenticated).toHaveBeenCalledTimes(1);
    expect(s.events).toHaveLength(1);
    expect(transport.openStreams()).toBe(0);
  });

  it('reads hostile and split raw frames through the same bounded parser', async () => {
    const { transport } = mockWith((out) => {
      out.raw('event: sess');
      out.raw(`ion\ndata: ${JSON.stringify(liveEvent(1, { profile: HOSTILE.markup }))}\r`);
      out.raw('\n\r\nevent: session\ndata: {"kind":"nope"}\n\n');
      out.raw(`data: ${'x'.repeat(2048)}\n\n`);
      out.comment('ping');
      out.event('lagged', { dropped: 2 });
      out.close();
    });
    const s = track();
    const handle = openStream(transport, 'streamSessions', {
      onEvent: (e) => s.events.push(e),
      onState: (st) => s.states.push(st),
      limits: { maxLineLength: 1024 },
      idleTimeoutMs: 0,
    });
    await vi.waitFor(() => expect(s.last()?.status).toBe('retrying'));
    handle.close();
    expect(s.events.map((e) => e.data.session.profile)).toEqual([HOSTILE.markup]);
    expect(s.last()).toMatchObject({ malformed: 2, lagged: 2 });
  });

  it('reports a handler event that breaks the contract', async () => {
    const report = vi.fn();
    const { transport } = mockWith(
      (out) => {
        out.event('session', { kind: 'session_started' });
        out.close();
      },
      { report },
    );
    await transport.stream?.('streamSessions', {}, collect().sink);
    expect(report).toHaveBeenCalledWith(expect.stringMatching(/does not match the contract/));
  });
});

describe('useApiStream', () => {
  function Feed({ q, onEvent }: { q: string | null; onEvent: (id: string) => void }) {
    const s = useApiStream('streamSessions', q === null ? null : { query: { q } }, {
      onEvent: (e) => onEvent(e.data.session.id),
      idleTimeoutMs: 0,
    });
    return <p>{`${s.status}:${s.connections}`}</p>;
  }

  it('connects, delivers events, reconnects on new arguments and closes on unmount', async () => {
    const queries: (string | null | undefined)[] = [];
    const { transport, clock } = mockWith((out, q) => {
      queries.push(q);
      ticker(out);
    });
    const seen: string[] = [];
    const ui = (q: string | null) => (
      <TransportProvider transport={transport}>
        <Feed q={q} onEvent={(id) => seen.push(id)} />
      </TransportProvider>
    );
    const view = render(ui(null));
    expect(view.container.textContent).toBe('idle:0');
    view.rerender(ui('severity:high'));
    await vi.waitFor(() => expect(view.container.textContent).toBe('open:1'));
    await act(async () => clock.advance(2000));
    await vi.waitFor(() => expect(seen).toHaveLength(3));
    view.rerender(ui('severity:critical'));
    await vi.waitFor(() => expect(queries).toEqual(['severity:high', 'severity:critical']));
    await vi.waitFor(() => expect(transport.openStreams()).toBe(1));
    view.unmount();
    await vi.waitFor(() => expect(transport.openStreams()).toBe(0));
  });
});
