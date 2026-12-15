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
import type { CallRest, FileResult, Transport } from '../transport';
import {
  MockProblem,
  type MockContext,
  type MockHandler,
  type MockPrincipal,
  type MockRequest,
  type ModuleMockFactory,
} from './kit';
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
}

export interface MockTransport extends Transport {
  readonly kind: 'mock';
  readonly marker: string;
  readonly world: World;
  /** Operations with a handler. */
  readonly handled: ReadonlySet<OperationId>;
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
  const ctx: MockContext = {
    now,
    seed: world.seed,
    world,
    rng: (label) => createRng(`${world.seed}:${label}`),
    catalogs: () => catalogs,
  };

  const handlers = new Map<OperationId, MockHandler<OperationId>>();
  const owners = new Map<OperationId, string>();
  for (const m of options.modules) {
    const mock = m.factory(ctx);
    for (const [id, handler] of Object.entries(mock.handlers)) {
      if (!handler) continue;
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
      handlers.set(id, handler as MockHandler<OperationId>);
      owners.set(id, m.id);
    }
    for (const [id, catalog] of Object.entries(mock.catalogs ?? {})) {
      if (!catalog) continue;
      if (catalog.operation_id !== id)
        throw new Error(`modules/${m.id}/mock.ts: catalog of ${id} names ${catalog.operation_id}`);
      catalogs.set(id, catalog);
    }
  }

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

  async function answer(
    id: OperationId,
    args: AnyArgs,
    extraQuery: Record<string, unknown>,
  ): Promise<{ meta: OperationMeta; reply: Awaited<ReturnType<MockHandler<OperationId>>> }> {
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

    const handler = handlers.get(id);
    if (!handler)
      throw new ApiError({
        status: 501,
        code: 'not_mocked',
        title: 'Not available in the mock yet',
        detail: `${id} (${meta.module}) has no mock handler. Add one in the module's mock.ts.`,
        operationId: id,
        module: meta.module,
      });
    const req = {
      id,
      path,
      query,
      body,
      ifMatch: args.ifMatch ?? null,
      principal,
    } as unknown as MockRequest<OperationId>;
    const reply = await handler(req, ctx);
    return { meta, reply };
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
  };
  return transport;
}
