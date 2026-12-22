/**
 * TanStack Query helpers over the transport. Module `data.ts` files build their hooks from these
 * four, so caching, keys, retries and invalidation behave the same everywhere:
 *
 * - `useApiQuery(id, args)`       a read; resolves with the body.
 * - `useApiResource(id, args)`    a read of an editable resource; resolves with body + ETag.
 * - `useApiInfiniteList(id, args)` a list with cursor paging (`rows`, `total`, `fetchNextPage`).
 * - `useApiMutation(id)`          a change; never retried; invalidates its module on success.
 * - `useSecretMutation(id)`       a reveal or one-time secret; memory only, cleared on navigation.
 * - `useApiStream(id, args, { onEvent })` a server-sent event stream, reconnected, closed on unmount.
 *
 * Query keys are `['rsh', <api module>, <operation id>, { path, query }]`, so a module's data is
 * invalidated with `invalidateModule(queryClient, 'sessions')`.
 */

import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from '@tanstack/react-query';
import { useCallback, useEffect, useEffectEvent, useMemo, useState } from 'react';
import { useLocation } from 'react-router';
import {
  operation,
  type ApiModule,
  type ApiResult,
  type ArgsOptional,
  type CallArgs,
  type ListItem,
  type ListOperationId,
  type OperationId,
  type SuccessBody,
} from './contract';
import { ApiError } from './errors';
import { isSecretOperation, type SecretOperationId } from './secrets';
import {
  IDLE_STREAM,
  openStream,
  type OpenStreamOptions,
  type StreamArgs,
  type StreamEvent,
  type StreamOperationId,
  type StreamState,
} from './stream';
import type { CallRest, Transport } from './transport';
import { useTransport } from './TransportProvider';

export const QUERY_ROOT = 'rsh';

type KeyArgs = { path: unknown; query: unknown };

function keyArgs(args: unknown): KeyArgs {
  const a = (args ?? {}) as { path?: unknown; query?: Record<string, unknown> };
  let query: Record<string, unknown> | null = null;
  if (a.query) {
    query = {};
    for (const [k, v] of Object.entries(a.query)) if (v !== undefined && v !== null) query[k] = v;
    if (Object.keys(query).length === 0) query = null;
  }
  return { path: a.path ?? null, query };
}

/** Stable query key of a read: operation id and its path and query arguments. */
export function apiQueryKey<I extends OperationId>(id: I, args?: CallArgs<I> | null) {
  return [QUERY_ROOT, operation(id).module, id, keyArgs(args)] as const;
}

/** Prefix of every query of an API module. */
export function moduleQueryKey(module: ApiModule) {
  return [QUERY_ROOT, module] as const;
}

/** Invalidates (refetches) every cached read of the given API modules. */
export function invalidateModules(qc: QueryClient, modules: readonly ApiModule[]): Promise<void> {
  return Promise.all(
    modules.map((m) => qc.invalidateQueries({ queryKey: moduleQueryKey(m) })),
  ).then(() => undefined);
}

export function useInvalidateModules(): (modules: readonly ApiModule[]) => Promise<void> {
  const qc = useQueryClient();
  return useCallback((modules) => invalidateModules(qc, modules), [qc]);
}

function assertReadable(id: OperationId) {
  const meta = operation(id);
  if (isSecretOperation(id))
    throw new Error(`${id} returns a secret: use useSecretMutation, never the query cache`);
  if (meta.method !== 'GET') throw new Error(`${id} is a ${meta.method}: use useApiMutation`);
  if (meta.stream) throw new Error(`${id} is a stream; queries do not read streams`);
}

function callWith<I extends OperationId>(
  transport: Transport,
  id: I,
  args: CallArgs<I> | undefined,
  signal?: AbortSignal,
): Promise<ApiResult<I>> {
  const full = { ...(args ?? {}), ...(signal ? { signal } : {}) } as CallArgs<I>;
  return transport.call(id, ...([full] as CallRest<I>));
}

export type ApiQueryOptions<I extends OperationId, TData> = Omit<
  UseQueryOptions<ApiResult<I>, ApiError, TData>,
  'queryKey' | 'queryFn' | 'select'
> & {
  /** Keeps the previous result while new arguments load (lists, time ranges). */
  keepPrevious?: boolean;
};

type ReadArgs<I extends OperationId> =
  ArgsOptional<I> extends true ? CallArgs<I> | undefined | null : CallArgs<I> | null;

/**
 * A read. `args` of `null` disables the query (e.g. until a parameter is known). Resolves with
 * the body; use `useApiResource` when you need the entity tag.
 */
export function useApiQuery<I extends OperationId>(
  id: I,
  args: ReadArgs<I>,
  options: ApiQueryOptions<I, SuccessBody<I>> = {},
) {
  assertReadable(id);
  const transport = useTransport();
  const { keepPrevious, enabled = true, ...rest } = options;
  return useQuery<ApiResult<I>, ApiError, SuccessBody<I>>({
    queryKey: apiQueryKey(id, args),
    queryFn: ({ signal }) => callWith(transport, id, args ?? undefined, signal),
    select: selectBody,
    ...(keepPrevious ? { placeholderData: keepPreviousData } : {}),
    ...rest,
    enabled: args !== null && enabled !== false,
  });
}

function selectBody<I extends OperationId>(result: ApiResult<I>): SuccessBody<I> {
  return result.body as SuccessBody<I>;
}

/** A read of an editable resource: the result carries `etag`, to send back as `ifMatch`. */
export function useApiResource<I extends OperationId>(
  id: I,
  args: ReadArgs<I>,
  options: ApiQueryOptions<I, ApiResult<I>> = {},
) {
  assertReadable(id);
  const transport = useTransport();
  const { keepPrevious, enabled = true, ...rest } = options;
  return useQuery<ApiResult<I>, ApiError, ApiResult<I>>({
    queryKey: apiQueryKey(id, args),
    queryFn: ({ signal }) => callWith(transport, id, args ?? undefined, signal),
    ...(keepPrevious ? { placeholderData: keepPreviousData } : {}),
    ...rest,
    enabled: args !== null && enabled !== false,
  });
}

export interface InfiniteListOptions {
  /** Page size, 1–500 (the API's default is 50). */
  limit?: number;
  enabled?: boolean;
  staleTime?: number;
  /** Read the loaded pages again this often, for a list that changes under the reader. */
  refetchInterval?: number;
}

/**
 * A list with cursor paging. Pages are fetched with the opaque `next_cursor` of the previous one
 * (cursors are bound to the query, so changing `q` or `sort` starts over). `rows` concatenates the
 * pages; `total` is the API's count when it gives one.
 */
export function useApiInfiniteList<I extends ListOperationId>(
  id: I,
  args: ReadArgs<I>,
  options: InfiniteListOptions = {},
) {
  assertReadable(id);
  const transport = useTransport();
  const { limit, enabled = true, staleTime, refetchInterval } = options;
  const query = useInfiniteQuery({
    queryKey: [...apiQueryKey(id, args), 'pages', limit ?? null] as const,
    queryFn: async ({ pageParam, signal }) => {
      const a = (args ?? {}) as { query?: Record<string, unknown> };
      const full = {
        ...(args ?? {}),
        query: { ...(a.query ?? {}), cursor: pageParam ?? undefined, limit },
      } as unknown as CallArgs<I>;
      const result = await callWith(transport, id, full, signal);
      return result.body as SuccessBody<I> & {
        items: ListItem<I>[];
        next_cursor?: string | null;
        total?: number | null;
      };
    },
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: args !== null && enabled,
    ...(staleTime !== undefined ? { staleTime } : {}),
    ...(refetchInterval !== undefined ? { refetchInterval } : {}),
  });
  const pages = query.data?.pages;
  const rows = useMemo<ListItem<I>[]>(() => (pages ?? []).flatMap((p) => p.items), [pages]);
  const total = pages?.[0]?.total ?? null;
  return { ...query, rows, total };
}

// `void` (not `undefined`) lets `mutate()` be called without arguments when none are required.
type MutationVars<I extends OperationId> =
  ArgsOptional<I> extends true
    ? // eslint-disable-next-line @typescript-eslint/no-invalid-void-type
      CallArgs<I> | void
    : CallArgs<I>;

export type ApiMutationOptions<I extends OperationId> = Omit<
  UseMutationOptions<ApiResult<I>, ApiError, MutationVars<I>>,
  'mutationFn' | 'retry' | 'retryDelay'
> & {
  /**
   * API modules whose cached reads are refetched after success. Defaults to the operation's own
   * module; `[]` refetches nothing.
   */
  invalidates?: readonly ApiModule[];
};

/**
 * A change (POST, PUT, PATCH, DELETE). Never retried automatically, whatever it does: a
 * destructive or outward-facing call happens once per user action. On success the operation's
 * module (or `invalidates`) is refetched.
 */
export function useApiMutation<I extends OperationId>(id: I, options: ApiMutationOptions<I> = {}) {
  const meta = operation(id);
  if (meta.method === 'GET') throw new Error(`${id} is a read: use useApiQuery`);
  if (isSecretOperation(id)) throw new Error(`${id} returns a secret: use useSecretMutation`);
  const transport = useTransport();
  const qc = useQueryClient();
  const { invalidates, onSuccess, ...rest } = options;
  return useMutation<ApiResult<I>, ApiError, MutationVars<I>>({
    ...rest,
    mutationFn: (vars) => callWith(transport, id, (vars ?? undefined) as CallArgs<I> | undefined),
    retry: false,
    onSuccess: async (data, vars, onMutateResult, context) => {
      await invalidateModules(qc, invalidates ?? [meta.module]);
      await onSuccess?.(data, vars, onMutateResult, context);
    },
  });
}

/**
 * Reveal-style and one-time secrets. The answer is held in this component's state only: it is
 * never written to the query cache or the mutation cache (the mutation is reset as soon as it
 * resolves), and it is dropped when the location changes or the component unmounts.
 */
export function useSecretMutation<I extends SecretOperationId>(id: I) {
  const transport = useTransport();
  const location = useLocation();
  const [state, setState] = useState<{ at: string; result: ApiResult<I> | null }>({
    at: location.key,
    result: null,
  });
  if (state.at !== location.key) setState({ at: location.key, result: null });
  const mutation = useMutation<ApiResult<I>, ApiError, CallArgs<I>>({
    mutationFn: (vars) => callWith(transport, id, vars),
    retry: false,
    gcTime: 0,
  });
  const { mutateAsync, reset } = mutation;
  const at = location.key;
  const reveal = useCallback(
    async (vars: CallArgs<I>) => {
      const result = await mutateAsync(vars);
      reset();
      setState({ at, result });
      return result;
    },
    [mutateAsync, reset, at],
  );
  const clear = useCallback(() => setState((s) => ({ at: s.at, result: null })), []);
  return {
    reveal,
    clear,
    result: state.at === location.key ? state.result : null,
    isPending: mutation.isPending,
    error: mutation.error,
  };
}

/** True when the API accepted the request for later processing (202 records). */
export function isAccepted(result: { status: number }): boolean {
  return result.status === 202;
}

/** The entity tag carried inside a row (`etag` or `meta.etag`), for changes from a list. */
export function etagOf(row: unknown): string | null {
  if (typeof row !== 'object' || row === null) return null;
  const r = row as { etag?: unknown; meta?: { etag?: unknown } };
  if (typeof r.etag === 'string') return r.etag;
  if (typeof r.meta?.etag === 'string') return r.meta.etag;
  return null;
}

/** Retry policy of reads: transient failures only, at most twice, honouring `Retry-After`. */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= 2) return false;
  return error instanceof ApiError ? error.isTransient : false;
}

export function queryRetryDelay(failureCount: number, error: unknown): number {
  if (error instanceof ApiError && error.retryAfterSeconds !== null)
    return Math.min(30_000, error.retryAfterSeconds * 1000);
  return Math.min(8_000, 500 * 2 ** failureCount);
}

/** Delivery in batches: back-pressure between the stream and the page that renders it. */
export interface StreamBatching {
  /** Longest wait before queued events are delivered, ms (default 250). */
  intervalMs?: number;
  /**
   * Most events waiting for delivery (default 2 000). When the page cannot keep up, the oldest
   * waiting events are dropped and counted (`skipped`), so memory stays bounded.
   */
  maxQueued?: number;
}

export interface ApiStreamOptions<I extends StreamOperationId> extends Pick<
  OpenStreamOptions<I>,
  'random' | 'timers' | 'backoff' | 'idleTimeoutMs' | 'limits'
> {
  /**
   * Each decoded, validated event, in order, as it arrives. Always the latest callback (no
   * reconnect). Give `onBatch` instead when the page renders many events per second.
   */
  onEvent?: (event: StreamEvent<I>) => void;
  /**
   * Events in arrival order, delivered at most every `batching.intervalMs`, with the number of
   * events dropped from the bounded queue since the previous batch. One render per batch, not
   * per event.
   */
  onBatch?: (events: StreamEvent<I>[], skipped: number) => void;
  batching?: StreamBatching;
  /** The API dropped events for this client (`event: lagged`). */
  onLagged?: (dropped: number) => void;
  /** `false` closes the stream (default true). */
  enabled?: boolean;
}

export const DEFAULT_STREAM_BATCHING: Readonly<Required<StreamBatching>> = {
  intervalMs: 250,
  maxQueued: 2_000,
};

/** What `useApiStream` reports: the stream's state, the console's own drops, and `restart()`. */
export type ApiStreamState = StreamState & {
  /** Events the console dropped because the page read them too slowly (batch queue full). */
  skipped: number;
  restart: () => void;
};

/**
 * A server-sent event stream (`x-rsh-stream` operations). Connects when `args` is not null and
 * `enabled` is true, reconnects with capped backoff and jitter, and closes on unmount or when the
 * arguments change. Events go to `onEvent`, or in bounded batches to `onBatch` (never into the
 * query cache); the result is the stream's state (`status`, `error`, `lagged`, `malformed`,
 * `skipped`…) and `restart()`, which opens it again after it stopped (for example after
 * `too_many_streams`).
 */
export function useApiStream<I extends StreamOperationId>(
  id: I,
  args: StreamArgs<I> | null,
  options: ApiStreamOptions<I>,
): ApiStreamState {
  const transport = useTransport();
  const [state, setState] = useState<{ key: string | null; value: StreamState }>({
    key: null,
    value: IDLE_STREAM,
  });
  const [skipped, setSkipped] = useState<{ key: string | null; count: number }>({
    key: null,
    count: 0,
  });
  const [generation, setGeneration] = useState(0);
  const key =
    args === null || options.enabled === false
      ? null
      : `${generation}:${JSON.stringify(keyArgs(args))}`;
  const deliver = useEffectEvent((event: StreamEvent<I>) => options.onEvent?.(event));
  const deliverBatch = useEffectEvent((events: StreamEvent<I>[], dropped: number) =>
    options.onBatch?.(events, dropped),
  );
  const lagged = useEffectEvent((dropped: number) => options.onLagged?.(dropped));
  const settings = useEffectEvent(() => ({
    random: options.random,
    timers: options.timers,
    backoff: options.backoff,
    idleTimeoutMs: options.idleTimeoutMs,
    limits: options.limits,
    batched: options.onBatch !== undefined,
    intervalMs: Math.max(0, options.batching?.intervalMs ?? DEFAULT_STREAM_BATCHING.intervalMs),
    maxQueued: Math.max(1, options.batching?.maxQueued ?? DEFAULT_STREAM_BATCHING.maxQueued),
  }));
  useEffect(() => {
    if (key === null) return;
    const parsed = JSON.parse(key.slice(key.indexOf(':') + 1)) as KeyArgs;
    const streamArgs = {
      ...(parsed.path ? { path: parsed.path } : {}),
      ...(parsed.query ? { query: parsed.query } : {}),
    } as StreamArgs<I>;
    const { batched, intervalMs, maxQueued, ...open } = settings();
    const timers = open.timers ?? {
      set: (fn: () => void, ms: number) => setTimeout(fn, ms),
      clear: (h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>),
    };
    // The batch queue: bounded; the oldest waiting events go first when the page falls behind.
    let queue: StreamEvent<I>[] = [];
    let dropped = 0;
    let flushTimer: unknown = null;
    const flush = () => {
      flushTimer = null;
      if (queue.length === 0 && dropped === 0) return;
      if (queue.length > maxQueued) {
        dropped += queue.length - maxQueued;
        queue = queue.slice(queue.length - maxQueued);
      }
      const events = queue;
      const lost = dropped;
      queue = [];
      dropped = 0;
      if (lost > 0) setSkipped((s) => ({ key, count: (s.key === key ? s.count : 0) + lost }));
      deliverBatch(events, lost);
    };
    const handle = openStream(transport, id, {
      ...open,
      args: streamArgs,
      onEvent: (event) => {
        if (!batched) return deliver(event);
        queue.push(event);
        // Trimmed in steps (amortised), never above twice the bound.
        if (queue.length >= maxQueued * 2) {
          const over = queue.length - maxQueued;
          queue = queue.slice(over);
          dropped += over;
        }
        flushTimer ??= timers.set(flush, intervalMs);
      },
      onLagged: (n) => lagged(n),
      onState: (value) => setState({ key, value }),
    });
    return () => {
      handle.close();
      if (flushTimer !== null) timers.clear(flushTimer);
      flushTimer = null;
      queue = [];
    };
  }, [transport, id, key]);
  const restart = useCallback(() => setGeneration((g) => g + 1), []);
  const value = key !== null && state.key === key ? state.value : IDLE_STREAM;
  return { ...value, skipped: key !== null && skipped.key === key ? skipped.count : 0, restart };
}
