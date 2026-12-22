/**
 * The mock transport: the same `Transport` interface as HTTP, answered in memory by handlers
 * that modules contribute (`src/modules/<id>/mock.ts`), keyed by operation id.
 *
 * It behaves like the API at its edges, so pages meet the same failures in development as in
 * production, and it cannot drift from the contract:
 *
 * - access from the operation's declared `x-rsh-access`: 401 without a signed-in person, 403
 *   `forbidden` or `grant_required` from the caller's `whoAmI` permissions;
 * - path and query parameters validated against their schemas (400 `invalid_parameter`), a
 *   missing `If-Match` refused (428), bodies validated (400 `invalid_json`, 422
 *   `validation_failed` with the field);
 * - every answer validated against the operation's response schema, and its status checked
 *   against the declared ones (a handler bug becomes a `contract_violation` error, logged);
 * - an operation without a handler answers `not_mocked` (501), which pages show as unavailable.
 *
 * Development and tests only: production builds never include this file (see
 * `build/productionGuard.ts`).
 */

import { createRng } from '@/lib/random';
import { decideAccess, permissionModes } from '../access';
import {
  isOperationId,
  operation,
  OPERATIONS,
  type ApiModule,
  type ApiResult,
  type CallArgs,
  type OperationId,
  type OperationMeta,
} from '../contract';
import { ApiError, errorFromResponse } from '../errors';
import { ERROR_TITLES } from '../generated/meta';
import type { FieldCatalog, WhoAmI } from '../schemas';
import {
  abortError as streamAbortError,
  decodeStreamFrame,
  readEventStream,
  type SseLimits,
  type StreamOperationId,
  type StreamSink,
} from '../stream';
import type { CallRest, FileResult, Transport } from '../transport';
import { capabilityList, missingCapability, missingFor, type MockCapability } from './capabilities';
import { REAL_STREAM_CLOCK, type MockStreamClock } from './clock';
import {
  MockProblem,
  type MockContext,
  type MockFault,
  type MockHandler,
  type MockPrincipal,
  type MockRequest,
  type MockStreamHandler,
  type MockStreamOut,
  type ModuleMockFactory,
} from './kit';
import { createObjectStore } from './objects';
import { typedId } from './world';
import { createContractValidator, type ContractValidator } from './validator';
import type { World } from './world';

/** Present in every bundle that contains the mock; a production build containing it fails. */
export const MOCK_TRANSPORT_MARKER = '__RSH_MOCK_TRANSPORT_INCLUDED__';

export interface MockModule {
  /** Console module id (folder name), or `core` for the system operations. */
  id: string;
  /** API modules (contract tags) whose operations this mock may answer. */
  apiModules: readonly ApiModule[];
  factory: ModuleMockFactory;
}

export interface MockTransportOptions {
  world: World;
  modules: readonly MockModule[];
  /** The signed-in person (the development identity), or null. Read on every call. */
  principal: () => MockPrincipal | null;
  /** Simulated latency, milliseconds (0 in tests). */
  latencyMs?: number;
  /** Validate requests and responses against the contract (default true). */
  validate?: boolean;
  /** Called on every 401 (session expired). */
  onUnauthenticated?: (error: ApiError) => void;
  /** Where contract violations are reported (default `console.error`). */
  report?: (message: string) => void;
  /** Clock of stream handlers (default: real timers; tests pass `createManualClock()`). */
  streamClock?: MockStreamClock;
  /** Open streams allowed per person before `too_many_streams` (default 4, as the API caps). */
  maxStreamsPerPrincipal?: number;
  /** Capabilities the mocked server does not have: their calls answer `not_configured`. */
  unconfigured?: readonly MockCapability[];
  /** What goes wrong inside the mocked server (`MockFault`). */
  faults?: readonly MockFault[];
}

export interface MockTransport extends Transport {
  readonly kind: 'mock';
  readonly marker: string;
  readonly world: World;
  /** Operations with a handler. */
  readonly handled: ReadonlySet<OperationId>;
  /** Stream operations with a stream handler (served by `stream()`, not `call()`). */
  readonly streamed: ReadonlySet<OperationId>;
  /** Streams open now. */
  openStreams(): number;
  /** Which module answers each handled operation. */
  readonly owners: ReadonlyMap<OperationId, string>;
  /** Field catalogs contributed by module mocks (served by `getListFields`). */
  readonly catalogs: ReadonlyMap<string, FieldCatalog>;
}

const HOUR = 3_600_000;

/** What `whoAmI` answers for the development identity. */
export function whoAmIFor(principal: MockPrincipal, now: number): WhoAmI {
  const modes = permissionModes(principal.roles);
  return {
    id: principal.id,
    kind: 'user',
    display_name: principal.displayName,
    email: principal.email,
    roles: [...principal.roles],
    permissions: modes,
    grants: principal.grants
      .filter((p) => modes.some((m) => m.permission === p && m.mode === 'named_grant'))
      .map((permission) => ({
        id: typedId(createRng(`grant:${principal.id}:${permission}`), 'grt'),
        permission,
        principal: principal.id,
        reason: 'Development sign-in',
        created_at: new Date(now - HOUR).toISOString(),
        created_by: 'dev-approver',
        expires_at: new Date(now + 8 * HOUR).toISOString(),
      })),
    expires_at: new Date(now + 8 * HOUR).toISOString(),
  };
}

function abortError(): DOMException {
  return new DOMException('The operation was aborted.', 'AbortError');
}

function delay(ms: number, signal: AbortSignal | undefined): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortError());
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(abortError());
      },
      { once: true },
    );
  });
}

function clean(values: Record<string, unknown> | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values ?? {})) if (v !== undefined && v !== null) out[k] = v;
  return out;
}

/** What crossing the wire does to a value: `undefined` fields dropped, dates as strings… */
function roundTrip<T>(value: T): T {
  return value === undefined ? value : (JSON.parse(JSON.stringify(value)) as T);
}

type AnyArgs = Partial<CallArgs<OperationId>> & {
  path?: Record<string, unknown>;
  query?: Record<string, unknown>;
  body?: unknown;
};

export function createMockTransportFrom(options: MockTransportOptions): MockTransport {
  const { world } = options;
  const now = world.now;
  const validate = options.validate ?? true;
  const report = options.report ?? ((m: string) => console.error(m));
  const validator: ContractValidator | null = validate ? createContractValidator() : null;
  const catalogs = new Map<string, FieldCatalog>();
  const unconfigured = new Set(options.unconfigured ?? []);
  const ctx: MockContext = {
    now,
    seed: world.seed,
    world,
    rng: (label) => createRng(`${world.seed}:${label}`),
    catalogs: () => catalogs,
    objects: createObjectStore(),
    hasCapability: (name) => !unconfigured.has(name),
    requireFor: (id, variant) => {
      const missing = missingFor(unconfigured, id, variant);
      if (missing)
        throw new MockProblem('not_configured', missing.detail, {
          capability: missing.capability,
        });
    },
    hasFault: (fault) => options.faults?.includes(fault) ?? false,
    executors: new Map(),
  };

  const handlers = new Map<OperationId, MockHandler<OperationId>>();
  const streamHandlers = new Map<OperationId, MockStreamHandler<OperationId>>();
  const owners = new Map<OperationId, string>();
  const claim = (m: MockModule, id: string): OperationId => {
    if (!isOperationId(id))
      throw new Error(
        `modules/${m.id}/mock.ts answers "${id}", which the contract does not define`,
      );
    const meta = OPERATIONS[id] as OperationMeta;
    if (!m.apiModules.includes(meta.module))
      throw new Error(
        `modules/${m.id}/mock.ts answers ${id}, an operation of the "${meta.module}" API module; ` +
          `it may only answer operations of: ${m.apiModules.join(', ') || '(none)'}`,
      );
    const owner = owners.get(id);
    if (owner) throw new Error(`${id} is answered by both ${owner} and ${m.id}`);
    owners.set(id, m.id);
    return id;
  };
  for (const m of options.modules) {
    const mock = m.factory(ctx);
    for (const [id, handler] of Object.entries(mock.handlers)) {
      if (!handler) continue;
      handlers.set(claim(m, id), handler as MockHandler<OperationId>);
    }
    for (const [id, handler] of Object.entries(mock.streams ?? {})) {
      if (!handler) continue;
      const op = claim(m, id);
      if (!(OPERATIONS[op] as OperationMeta).stream)
        throw new Error(`modules/${m.id}/mock.ts streams ${id}, which is not a stream operation`);
      streamHandlers.set(op, handler as MockStreamHandler<OperationId>);
    }
    for (const [id, catalog] of Object.entries(mock.catalogs ?? {})) {
      if (!catalog) continue;
      if (catalog.operation_id !== id)
        throw new Error(`modules/${m.id}/mock.ts: catalog of ${id} names ${catalog.operation_id}`);
      catalogs.set(id, catalog);
    }
  }
  // The list is the mock's own: it is what says which calls it refuses.
  if (!handlers.has('listCapabilities'))
    handlers.set('listCapabilities', (() => ({
      status: 200,
      body: capabilityList(unconfigured),
    })) as unknown as MockHandler<OperationId>);

  function toApiError(id: OperationId, meta: OperationMeta, p: MockProblem): ApiError {
    if (!meta.errors.includes(p.status)) {
      const message = `mock: ${id} answered ${p.status} ${p.code}, a status the contract does not declare for it`;
      report(message);
      return new ApiError({
        status: 0,
        code: 'contract_violation',
        title: 'The mock broke the contract',
        detail: message,
        operationId: id,
      });
    }
    return errorFromResponse({
      status: p.status,
      body: {
        type: `urn:rshoney:problem:${p.code}`,
        title: ERROR_TITLES[p.code],
        status: p.status,
        code: p.code,
        detail: p.detail,
        errors: p.errors,
        module: meta.module,
        retry_after_seconds: p.retryAfterSeconds,
        approval_id: p.approvalId,
        required_permission: p.requiredPermission,
        capability: p.capability,
      },
      operationId: id,
      retryAfterHeader: null,
      requestIdHeader: null,
      now,
    });
  }

  function violation(id: OperationId, message: string): ApiError {
    report(`mock: ${id}: ${message}`);
    return new ApiError({
      status: 0,
      code: 'contract_violation',
      title: 'The mock answer does not match the contract',
      detail: message.slice(0, 1500),
      operationId: id,
    });
  }

  /** The API's checks before any handler: sign-in, parameters, access, If-Match, body. */
  function admit(
    id: OperationId,
    args: AnyArgs,
    extraQuery: Record<string, unknown>,
  ): { meta: OperationMeta; req: MockRequest<OperationId> } {
    const meta = operation(id);
    const principal = options.principal();
    if (meta.access.kind !== 'public' && !principal)
      throw new MockProblem('unauthenticated', 'Sign in to continue.');

    const path = clean(args.path);
    const query = { ...clean(args.query), ...extraQuery };
    if (validator) {
      const problems = [
        ...validator.params(id, 'path', path),
        ...validator.params(id, 'query', query),
      ];
      if (problems.length > 0)
        throw new MockProblem(
          'invalid_parameter',
          `${problems[0]?.field}: ${problems[0]?.message}`,
          {
            errors: problems,
          },
        );
    }
    if (meta.access.kind !== 'public' && principal) {
      const decision = decideAccess(whoAmIFor(principal, now), meta.access, now);
      if (!decision.allowed)
        throw new MockProblem(
          decision.needsGrant ? 'grant_required' : 'forbidden',
          decision.reason,
          {
            ...(decision.permission ? { requiredPermission: decision.permission } : {}),
          },
        );
    }
    if (meta.ifMatch && (args.ifMatch === undefined || args.ifMatch === ''))
      throw new MockProblem('precondition_required', 'send `If-Match` with the entity tag read');

    const body = meta.body === 'none' ? undefined : roundTrip(args.body);
    if (meta.body === 'required' && body === undefined)
      throw new MockProblem('invalid_json', 'a JSON body is required');
    if (validator && body !== undefined) {
      const problems = validator.body(id, body);
      if (problems.length > 0)
        throw new MockProblem(
          'validation_failed',
          `${problems[0]?.field || 'body'}: ${problems[0]?.message}`,
          { errors: problems },
        );
    }

    const req = {
      id,
      path,
      query,
      body,
      ifMatch: args.ifMatch ?? null,
      principal,
    } as unknown as MockRequest<OperationId>;
    return { meta, req };
  }

  function notMocked(id: OperationId, meta: OperationMeta): ApiError {
    return new ApiError({
      status: 501,
      code: 'not_mocked',
      title: 'Not available in the mock yet',
      detail: `${id} (${meta.module}) has no mock handler. Add one in the module's mock.ts.`,
      operationId: id,
      module: meta.module,
    });
  }

  async function answer(
    id: OperationId,
    args: AnyArgs,
    extraQuery: Record<string, unknown>,
  ): Promise<{ meta: OperationMeta; reply: Awaited<ReturnType<MockHandler<OperationId>>> }> {
    const { meta, req } = admit(id, args, extraQuery);
    const missing = missingCapability(unconfigured, id, args);
    if (missing)
      throw new MockProblem('not_configured', missing.detail, { capability: missing.capability });
    const handler = handlers.get(id);
    if (!handler) throw notMocked(id, meta);
    const reply = await handler(req, ctx);
    return { meta, reply };
  }

  function asApiError(id: OperationId, err: unknown): ApiError {
    return err instanceof MockProblem
      ? toApiError(id, operation(id), err)
      : err instanceof ApiError
        ? err
        : violation(id, `the handler threw: ${err instanceof Error ? err.message : String(err)}`);
  }

  const clock = options.streamClock ?? REAL_STREAM_CLOCK;
  const maxStreams = options.maxStreamsPerPrincipal ?? 4;
  const openByPrincipal = new Map<string, number>();
  let openTotal = 0;
  const encoder = new TextEncoder();

  /** Serves a stream handler as `text/event-stream` bytes, read back by the shared parser. */
  async function stream<I extends StreamOperationId>(
    id: I,
    args: CallArgs<I>,
    sink: StreamSink,
    limits?: Partial<SseLimits>,
  ): Promise<void> {
    const a = (args ?? {}) as AnyArgs;
    const signal = a.signal;
    await delay(options.latencyMs ?? 0, signal);
    let handler: MockStreamHandler<OperationId>;
    let req: MockRequest<OperationId>;
    let who: string;
    try {
      const meta = operation(id);
      if (!meta.stream) throw new Error(`${id} is not a stream operation`);
      const admitted = admit(id, a, {});
      req = admitted.req;
      const found = streamHandlers.get(id);
      if (!found) throw notMocked(id, meta);
      handler = found;
      who = req.principal?.id ?? 'anonymous';
      if ((openByPrincipal.get(who) ?? 0) >= maxStreams)
        throw new MockProblem('too_many_streams', `at most ${maxStreams} open streams per person`, {
          retryAfterSeconds: 5,
        });
    } catch (err) {
      if (err instanceof Error && !(err instanceof MockProblem) && !(err instanceof ApiError))
        throw err;
      const error = asApiError(id, err);
      if (error.status === 401) options.onUnauthenticated?.(error);
      throw error;
    }

    openByPrincipal.set(who, (openByPrincipal.get(who) ?? 0) + 1);
    openTotal += 1;
    let open = true;
    let virtual = 0;
    const pending = new Set<unknown>();
    let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        controller = c;
      },
      cancel() {
        finish(false);
      },
    });
    const write = (text: string) => {
      if (open) controller?.enqueue(encoder.encode(text));
    };
    function finish(closeBody: boolean) {
      if (!open) return;
      open = false;
      for (const h of pending) clock.clearTimeout(h);
      pending.clear();
      openByPrincipal.set(who, Math.max(0, (openByPrincipal.get(who) ?? 1) - 1));
      openTotal = Math.max(0, openTotal - 1);
      if (closeBody) controller?.close();
    }
    const out: MockStreamOut = {
      event(name, data) {
        if (!open) return;
        // The API ends a stream when the credential expires: `event: expired`, then the end.
        if (options.principal() === null) {
          write('event: expired\ndata: {}\n\n');
          finish(true);
          return;
        }
        const json = JSON.stringify(data) ?? 'null';
        const decoded = decodeStreamFrame(id, { event: name, data: json, id: null });
        if (decoded.kind === 'malformed' || decoded.kind === 'ignored')
          report(`mock: ${id}: event "${name}" does not match the contract (${decoded.kind})`);
        write(`event: ${name.replace(/[\r\n]/g, '')}\ndata: ${json}\n\n`);
      },
      comment(text = '') {
        write(`: ${text.replace(/[\r\n]/g, ' ')}\n`);
      },
      raw(text) {
        write(text);
      },
      close() {
        finish(true);
      },
      after(ms, fn) {
        if (!open) return () => undefined;
        const at = virtual + Math.max(0, ms);
        const handle = clock.setTimeout(() => {
          pending.delete(handle);
          if (!open) return;
          virtual = at;
          fn();
        }, ms);
        pending.add(handle);
        return () => {
          pending.delete(handle);
          clock.clearTimeout(handle);
        };
      },
      elapsed: () => virtual,
      get open() {
        return open;
      },
    };
    try {
      handler(req, ctx, out);
    } catch (err) {
      finish(false);
      const error = asApiError(id, err);
      if (error.status === 401) options.onUnauthenticated?.(error);
      throw error;
    }
    if (signal?.aborted) {
      finish(false);
      throw streamAbortError();
    }
    sink.onOpen?.();
    try {
      await readEventStream(body, sink, { signal, limits, operationId: id });
    } finally {
      finish(false);
    }
  }

  async function run<T>(
    id: OperationId,
    args: AnyArgs,
    extraQuery: Record<string, unknown>,
    finish: (meta: OperationMeta, reply: Awaited<ReturnType<MockHandler<OperationId>>>) => T,
  ): Promise<T> {
    await delay(options.latencyMs ?? 0, args.signal);
    let result: T;
    try {
      const { meta, reply } = await answer(id, args, extraQuery);
      result = finish(meta, reply);
    } catch (err) {
      const error =
        err instanceof MockProblem
          ? toApiError(id, operation(id), err)
          : err instanceof ApiError
            ? err
            : violation(
                id,
                `the handler threw: ${err instanceof Error ? err.message : String(err)}`,
              );
      if (error.status === 401) options.onUnauthenticated?.(error);
      throw error;
    }
    if (args.signal?.aborted) throw abortError();
    return result;
  }

  const transport: MockTransport = {
    kind: 'mock',
    marker: MOCK_TRANSPORT_MARKER,
    world,
    handled: new Set(handlers.keys()),
    streamed: new Set(streamHandlers.keys()),
    openStreams: () => openTotal,
    owners,
    catalogs,
    call<I extends OperationId>(id: I, ...rest: CallRest<I>): Promise<ApiResult<I>> {
      const args = (rest[0] ?? {}) as AnyArgs;
      return run(id, args, {}, (meta, answer) => {
        if ('file' in answer) throw violation(id, 'answered a file to a JSON call');
        const reply = answer as { status: number; body?: unknown; etag?: string };
        const media = meta.success[String(reply.status)];
        if (!media)
          throw violation(id, `answered ${reply.status}, which is not a declared success`);
        if (media === 'stream') throw violation(id, 'streams are not served by call()');
        const body = media === 'empty' ? undefined : roundTrip(reply.body);
        if (validator) {
          const problems = validator.response(id, reply.status, body);
          if (problems.length > 0)
            throw violation(
              id,
              `answer ${reply.status} does not match its schema: ${problems.join('; ')}`,
            );
        }
        return { status: reply.status, body, etag: reply.etag ?? null } as ApiResult<I>;
      });
    },
    fetchFile<I extends OperationId>(
      id: I,
      args: CallArgs<I>,
      accept: 'application/octet-stream' | 'text/csv' | 'application/x-ndjson',
    ): Promise<FileResult> {
      const meta = operation(id);
      const isExport = accept !== 'application/octet-stream';
      if (isExport && !meta.list)
        throw new Error(`${id} is not a list operation; it has no export`);
      if (!isExport && !Object.values(meta.success).includes('blob'))
        throw new Error(`${id} is not a download operation`);
      const extra = isExport ? { format: accept === 'text/csv' ? 'csv' : 'jsonl' } : {};
      return run(id, args as AnyArgs, extra, (_meta, reply) => {
        if (!('file' in reply)) throw violation(id, 'answered JSON where a file was asked');
        return { status: 200, blob: reply.file, contentType: reply.contentType };
      });
    },
    stream,
  };
  return transport;
}
