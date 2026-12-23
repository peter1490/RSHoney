/**
 * HTTP implementation of the transport: one `fetch` per call, built from the generated
 * operations table.
 *
 * - URL: `base` + the contract's path template (parameters encoded) + query string.
 * - Credentials: same-origin cookies are sent (`credentials: 'same-origin'`), and the bearer
 *   access token, when the sign-in adapter holds one in memory, goes in `Authorization`. The
 *   contract authenticates with bearer tokens only and defines no cookie session, hence no CSRF
 *   token; bodies are always `application/json`, which a cross-site form cannot send.
 * - Errors: problem documents become `ApiError`; 401 also calls `onUnauthenticated` (session
 *   expired); a redirect (an authenticating proxy sending the browser to its sign-in page) is
 *   treated as 401 rather than followed.
 * - Never retries: retrying is the query layer's decision, and mutations are never retried.
 * - A read that does not answer in time fails (`timeout`), so that a page never keeps showing an
 *   old answer as the current one while a request hangs. Writes are not cut off: how they ended
 *   would not be known, and some take long by design.
 */

import {
  buildPath,
  buildQuery,
  operation,
  type ApiResult,
  type CallArgs,
  type OperationId,
} from '../contract';
import { ANSWER_TIMEOUT_MS, ApiError, errorFromResponse, isChange } from '../errors';
import {
  readEventStream,
  type SseLimits,
  type StreamOperationId,
  type StreamSink,
} from '../stream';
import type { CallRest, FileResult, Transport } from '../transport';

export interface HttpTransportOptions {
  /**
   * Prefix put before the contract's paths (which start with `/api/v1` or `/healthz`): empty for
   * the same origin, or a same-origin path prefix such as `/rsh`. Never another origin.
   */
  base: string;
  fetch?: typeof fetch;
  /** The bearer token held in memory by the sign-in adapter, if any (refreshed when due). */
  getAccessToken?: () => string | null | Promise<string | null>;
  /** Called on every 401 (and on a redirect to a sign-in page). */
  onUnauthenticated?: (error: ApiError) => void;
  now?: () => number;
  /** How long a read may take, answer included, ms (default `ANSWER_TIMEOUT_MS`). */
  readTimeoutMs?: number;
}

/** `run`, failing with a `timeout` error (and aborting its request) after `ms`. */
async function withDeadline<T>(
  id: OperationId,
  ms: number,
  outer: AbortSignal | undefined,
  run: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const abort = () => controller.abort(outer?.reason);
  if (outer?.aborted) abort();
  else outer?.addEventListener('abort', abort, { once: true });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(
        new ApiError({
          status: 0,
          code: 'timeout',
          title: 'The API did not answer in time',
          detail: `No answer after ${Math.round(ms / 1000)} seconds.`,
          operationId: id,
        }),
      );
      controller.abort();
    }, ms);
  });
  try {
    return await Promise.race([run(controller.signal), late]);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener('abort', abort);
  }
}

/** Validates the configured base: same origin only. */
export function normaliseBase(base: string): string {
  const b = base.trim().replace(/\/+$/, '');
  if (b === '') return '';
  if (!b.startsWith('/') || b.startsWith('//') || /[?#\\]/.test(b))
    throw new Error('The API base must be a same-origin path such as "/rsh" (or empty)');
  return b;
}

const ACCEPT_JSON = 'application/json, application/problem+json';

export function createHttpTransport(options: HttpTransportOptions): Transport {
  const base = normaliseBase(options.base);
  const doFetch =
    options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const now = options.now ?? (() => Date.now());
  const readTimeout = options.readTimeoutMs ?? ANSWER_TIMEOUT_MS;

  async function send(
    id: OperationId,
    args: Partial<CallArgs<OperationId>> | undefined,
    accept: string,
    extraQuery?: Record<string, string>,
  ): Promise<Response> {
    const meta = operation(id);
    const a = (args ?? {}) as {
      path?: Record<string, unknown>;
      query?: Record<string, unknown>;
      body?: unknown;
      ifMatch?: string;
      ifNoneMatch?: string;
      signal?: AbortSignal;
    };
    const url =
      base + buildPath(meta.path, a.path) + buildQuery({ ...(a.query ?? {}), ...extraQuery });
    const headers: Record<string, string> = { Accept: accept };
    const token = (await options.getAccessToken?.()) ?? null;
    if (token) headers.Authorization = `Bearer ${token}`;
    if (a.ifMatch !== undefined && meta.ifMatch) headers['If-Match'] = a.ifMatch;
    if (a.ifNoneMatch !== undefined && meta.ifNoneMatch) headers['If-None-Match'] = a.ifNoneMatch;
    let body: string | null = null;
    if (a.body !== undefined && meta.body !== 'none') {
      const type = meta.bodyMediaType ?? 'application/json';
      headers['Content-Type'] = type;
      // A text body (CSV) is sent as it is; everything else is a JSON document.
      body = type.startsWith('text/') ? String(a.body) : JSON.stringify(a.body);
    }
    let res: Response;
    try {
      res = await doFetch(url, {
        method: meta.method,
        headers,
        body,
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'manual',
        referrerPolicy: 'no-referrer',
        signal: a.signal,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') throw err;
      if (a.signal?.aborted) throw err;
      throw new ApiError({
        status: 0,
        code: 'network',
        title: 'The API could not be reached',
        // Sending a change again when its answer was lost can make it twice.
        detail: isChange(id) ? 'Check the connection.' : 'Check the connection and retry.',
        operationId: id,
      });
    }
    if (res.type === 'opaqueredirect' || [301, 302, 303, 307, 308].includes(res.status)) {
      const error = new ApiError({
        status: 401,
        code: 'unauthenticated',
        title: 'Your session has ended',
        detail: 'Sign in again to continue.',
        operationId: id,
      });
      options.onUnauthenticated?.(error);
      throw error;
    }
    const declared = String(res.status) in meta.success;
    if (!declared) {
      if (res.status >= 200 && res.status < 400) {
        throw new ApiError({
          status: res.status,
          code: 'contract_violation',
          title: 'Unexpected answer',
          detail: `${id} answered ${res.status}, which the contract does not declare.`,
          operationId: id,
        });
      }
      let problem: unknown = null;
      const ctype = res.headers.get('Content-Type') ?? '';
      if (/json/i.test(ctype)) {
        try {
          problem = await res.json();
        } catch {
          problem = null;
        }
      }
      const error = errorFromResponse({
        status: res.status,
        body: problem,
        operationId: id,
        retryAfterHeader: res.headers.get('Retry-After'),
        requestIdHeader: res.headers.get('X-Request-Id'),
        now: now(),
      });
      if (error.status === 401) options.onUnauthenticated?.(error);
      throw error;
    }
    return res;
  }

  async function call<I extends OperationId>(id: I, ...rest: CallRest<I>): Promise<ApiResult<I>> {
    const meta = operation(id);
    if (meta.stream)
      throw new Error(`${id} is a stream (server-sent events); call() does not read streams`);
    const args = rest[0] as Partial<CallArgs<OperationId>> | undefined;
    const file = Object.values(meta.success).includes('blob');
    if (meta.method !== 'GET' || file) return answer(id, args);
    const caller = (args as { signal?: AbortSignal } | undefined)?.signal;
    return withDeadline(id, readTimeout, caller, (signal) =>
      answer(id, { ...args, signal } as Partial<CallArgs<OperationId>>),
    );
  }

  async function answer<I extends OperationId>(
    id: I,
    args: Partial<CallArgs<OperationId>> | undefined,
  ): Promise<ApiResult<I>> {
    const meta = operation(id);
    const kind = Object.values(meta.success).includes('blob')
      ? 'application/octet-stream, application/problem+json'
      : ACCEPT_JSON;
    const res = await send(id, args, kind);
    const media = meta.success[String(res.status)];
    let body: unknown;
    if (media === 'json') {
      try {
        body = await res.json();
      } catch {
        throw new ApiError({
          status: res.status,
          code: 'contract_violation',
          title: 'Unexpected answer',
          detail: `${id} did not answer JSON.`,
          operationId: id,
        });
      }
    } else if (media === 'blob') {
      body = await res.blob();
    } else {
      body = undefined;
    }
    return { status: res.status, body, etag: res.headers.get('ETag') } as ApiResult<I>;
  }

  async function fetchFile<I extends OperationId>(
    id: I,
    args: CallArgs<I>,
    accept: 'application/octet-stream' | 'text/csv' | 'application/x-ndjson',
  ): Promise<FileResult> {
    const meta = operation(id);
    const extra: Record<string, string> = {};
    if (accept !== 'application/octet-stream') {
      if (!meta.list) throw new Error(`${id} is not a list operation; it has no export`);
      extra.format = accept === 'text/csv' ? 'csv' : 'jsonl';
    } else if (!Object.values(meta.success).includes('blob')) {
      throw new Error(`${id} is not a download operation`);
    }
    const res = await send(
      id,
      args as Partial<CallArgs<OperationId>>,
      `${accept}, application/problem+json`,
      extra,
    );
    return {
      status: res.status,
      blob: await res.blob(),
      contentType: res.headers.get('Content-Type'),
    };
  }

  async function stream<I extends StreamOperationId>(
    id: I,
    args: CallArgs<I>,
    sink: StreamSink,
    limits?: Partial<SseLimits>,
  ): Promise<void> {
    const meta = operation(id);
    if (!meta.stream) throw new Error(`${id} is not a stream operation`);
    const a = args as Partial<CallArgs<OperationId>>;
    const res = await send(id, a, 'text/event-stream, application/problem+json');
    const ctype = res.headers.get('Content-Type') ?? '';
    if (!/^text\/event-stream\b/i.test(ctype.trim()) || !res.body) {
      void res.body?.cancel().catch(() => undefined);
      throw new ApiError({
        status: res.status,
        code: 'contract_violation',
        title: 'Unexpected answer',
        detail: `${id} did not answer text/event-stream.`,
        operationId: id,
      });
    }
    sink.onOpen?.();
    await readEventStream(res.body, sink, { signal: a.signal, limits, operationId: id });
  }

  return { kind: 'http', call, fetchFile, stream } as Transport;
}
