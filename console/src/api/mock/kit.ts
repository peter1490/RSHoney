/**
 * What a module's `mock.ts` uses to answer operations. A module mock is a factory:
 *
 *   export default defineMock((ctx) => ({
 *     handlers: {
 *       getThing: (req) => ({ status: 200, body: thing(req.path.id), etag: '"r1"' }),
 *       listThings: (req) => listPage(req, rows, THING_LIST),
 *     },
 *     catalogs: { listThings: THING_CATALOG },
 *   }));
 *
 * Handlers receive requests that already passed the contract's parameter, body, If-Match and
 * permission checks, and their answers are validated against the response schema. Throw
 * `problem(code, detail)` to answer an error the operation declares.
 *
 * Mock data rules: documentation address ranges only (192.0.2.0/24, 198.51.100.0/24,
 * 203.0.113.0/24, 2001:db8::/32), `.example` names, deterministic from `ctx.rng(label)`,
 * time from `ctx.now` (never the clock), no real product banner.
 */

import { csvEscape } from '@/lib/export';
import { compileQuery, parseQuery, type FieldValue, type QuerySchema } from '@/lib/query';
import { hashString, type Rng } from '@/lib/random';
import type {
  ListItem,
  ListOperationId,
  OperationId,
  PathParams,
  QueryParams,
  RequestBody,
  SuccessStatus,
} from '../contract';
import type { Operations } from '../generated/operations';
import type { StreamOperationId } from '../stream';
import type {
  AlertSessionCoverage,
  ApprovalKind,
  ErrorCode,
  FieldCatalog,
  FieldProblem,
  KillSwitch,
  Permission,
  Role,
} from '../schemas';
import type { MockCapability } from './capabilities';
import type { MockObjects } from './objects';
import type { World } from './world';

/** The signed-in person as the mock sees them (the dev sign-in identity). */
export interface MockPrincipal {
  id: string;
  displayName: string;
  email: string;
  roles: readonly Role[];
  /** Permissions held through an active named grant. */
  grants: readonly Permission[];
}

type Present<T> = [T] extends [never] ? Record<string, never> : T;

export interface MockRequest<I extends OperationId> {
  id: I;
  path: Present<PathParams<I>>;
  query: Partial<Present<QueryParams<I>>>;
  body: [RequestBody<I>] extends [never] ? undefined : RequestBody<I>;
  ifMatch: string | null;
  principal: MockPrincipal | null;
}

type Responses<I extends OperationId> = Operations[I]['responses'];

/** A file answer: list exports (`format=csv|jsonl`). */
export interface MockFileReply {
  file: Blob;
  contentType: string;
}

export type MockReply<I extends OperationId> =
  | {
      [S in SuccessStatus<I>]: { status: S; body: Responses<I>[S]; etag?: string };
    }[SuccessStatus<I>]
  | MockFileReply;

export type MockHandler<I extends OperationId> = (
  req: MockRequest<I>,
  ctx: MockContext,
) => MockReply<I> | Promise<MockReply<I>>;

export type MockHandlers = { [I in OperationId]?: MockHandler<I> };

/**
 * Something that goes wrong inside a mocked server that has the capability: `publication`, the
 * signer of kill lists and desired states cannot be reached, so writes are recorded and not
 * published; `publication_queue`, too many publications wait, so a change is published later;
 * `alert_config`, the alert engines refuse the console's configuration; `lists_unreadable`, the
 * workers cannot read part of the known-scanner and allow lists; `node_trouble`, farm-2 refuses
 * its kill list and its catalogue could not be built, farm-3 refuses its desired state and was
 * set to take development releases.
 */
export type MockFault =
  | 'publication'
  | 'publication_queue'
  | 'alert_config'
  | 'lists_unreadable'
  | 'node_trouble'
  /** The server reads its asset inventory from its configuration file: imports are refused. */
  | 'inventory_from_config'
  /** The stored audit log no longer continues at one record. */
  | 'audit_log_broken'
  /**
   * Not a fault: merge, split, pins and their undo are queued for the clustering engine in the
   * workers (202), as a server whose engine is not in its own process does.
   */
  | 'cluster_queue';

/**
 * What executing an approved request does to the objects it is about, registered by the module
 * that holds them and run by the approvals mock. It refuses with `problem()`, which leaves the
 * request failed, as the server's executors do.
 */
export type MockExecutor = (
  request: { id: string; object_id: string; change: Record<string, unknown> },
  executedBy: string,
) => void;

/**
 * Ends a running session as the server does, with a session kill switch. It refuses with
 * `problem()` when one is already engaged for the session. The switch carries
 * `publication_error` when no node was told.
 */
export type MockSessionEnder = (session: string, reason: string, by: string) => KillSwitch;

/** The legal holds of the mocked cases. */
export interface MockCaseHolds {
  /** The hold's revision, the millisecond it was set; null when the case has no hold. */
  revision(caseId: string): number | null;
  /** Lifts the hold; the caller has had it approved. */
  lift(caseId: string, by: string): void;
  /** Why the case keeps its evidence whatever one person says, when it does. */
  kept(caseId: string): 'on legal hold' | 'closed and inside its legal period' | null;
}

/** What the mocked alerts say of an alert whose list of sessions was cut. */
export interface MockAlertSessions {
  /** The alert's `sessions_total`. */
  total: number;
  /** What a case that refers to the alert keeps of them. */
  coverage: AlertSessionCoverage;
}

export interface MockContext {
  /** The mock's fixed "now", epoch milliseconds. Never read the clock. */
  now: number;
  seed: number;
  /** The shared generated world: decoys, actors, sessions and their transactions. */
  world: World;
  /** A generator whose sequence depends only on the seed and the label. */
  rng(label: string): Rng;
  /** Field catalogs every module mock contributed, by operation id (read at request time). */
  catalogs(): ReadonlyMap<string, FieldCatalog>;
  /**
   * The object store `downloadObject` serves (`./objects.ts`): register here every package or
   * file a module produces (evidence packages, report outputs, archives) under its digest.
   */
  objects: MockObjects;
  /**
   * Whether the server being mocked has a capability (`./capabilities.ts`): for what a read says
   * of it (`enforced`). The calls that need a missing one are refused before their handler.
   */
  hasCapability(name: MockCapability): boolean;
  /**
   * Refuses, as the server does, a call that needs a missing capability for a part only the
   * handler reads: the kind of the approval or administrative change being executed.
   */
  requireFor(id: OperationId, variant: string): void;
  /** Whether the server being mocked suffers this fault (a test says so). */
  hasFault(fault: MockFault): boolean;
  /** Executors of two-person requests (`MockExecutor`). */
  executors: Map<ApprovalKind, MockExecutor>;
  /** Set by the module that holds the kill switches: ending a session engages one. */
  endSession?: MockSessionEnder;
  /** Set by the module that holds the cases: their legal holds, for the two-person release. */
  caseHolds?: MockCaseHolds;
  /** Set by the module that holds the retention settings: `case_legal_days` in force. */
  caseLegalDays?: () => number;
  /** Set by the module that holds the alerts: null for one that lists all its sessions. */
  alertSessions?: (alertId: string) => MockAlertSessions | null;
}

/**
 * Where a stream handler writes (`ModuleMock.streams`). The mock transport serialises it as
 * `text/event-stream` and reads it back through the same parser as HTTP, so pages meet the same
 * frames in development as in production. Time only advances through `after()`, on the mock's
 * stream clock (real timers in development, a manual clock in tests).
 */
export interface MockStreamOut {
  /** Sends `event: <name>` with `data` as JSON. Checked against the console's decoder. */
  event(name: string, data: unknown): void;
  /** A keep-alive comment line. */
  comment(text?: string): void;
  /** Text written as is (tests of malformed or split frames). Never validated. */
  raw(text: string): void;
  /** Ends the stream; the client may reconnect. */
  close(): void;
  /** Runs `fn` after `ms` of the stream clock; returns a cancel function. Cancelled on close. */
  after(ms: number, fn: () => void): () => void;
  /** Virtual time since the stream opened: the sum of the delays it waited, ms. */
  elapsed(): number;
  /** Whether the stream is still open. */
  readonly open: boolean;
}

/**
 * Answers a stream operation. Called once per connection, after the same checks as other
 * handlers (sign-in, parameters, permission). Throw `problem()` to refuse the connection.
 */
export type MockStreamHandler<I extends OperationId> = (
  req: MockRequest<I>,
  ctx: MockContext,
  out: MockStreamOut,
) => void;

export type MockStreamHandlers = { [I in StreamOperationId]?: MockStreamHandler<I> };

export interface ModuleMock {
  handlers: MockHandlers;
  /** Field catalogs of the module's list operations (served by `getListFields`). */
  catalogs?: { [I in OperationId]?: FieldCatalog };
  /** Handlers of the module's stream operations (`x-rsh-stream`). */
  streams?: MockStreamHandlers;
}

export type ModuleMockFactory = (ctx: MockContext) => ModuleMock;

/** Declares a module mock (the default export of `src/modules/<id>/mock.ts`). */
export function defineMock(factory: ModuleMockFactory): ModuleMockFactory {
  return factory;
}

/** Status of each problem code, as the API maps them (crates/rsh-api/src/error.rs). */
export const PROBLEM_STATUS: Record<ErrorCode, number> = {
  bad_request: 400,
  invalid_json: 400,
  invalid_parameter: 400,
  invalid_filter: 400,
  invalid_sort: 400,
  invalid_cursor: 400,
  invalid_time_range: 400,
  validation_failed: 422,
  policy_violation: 422,
  unsupported_media_type: 415,
  payload_too_large: 413,
  headers_too_large: 431,
  uri_too_long: 414,
  unauthenticated: 401,
  invalid_token: 401,
  token_expired: 401,
  forbidden: 403,
  grant_required: 403,
  self_approval_forbidden: 403,
  human_required: 403,
  not_owner: 403,
  not_found: 404,
  method_not_allowed: 405,
  not_acceptable: 406,
  conflict: 409,
  already_exists: 409,
  in_use: 409,
  approval_required: 409,
  approval_not_pending: 409,
  approval_not_approved: 409,
  approval_expired: 409,
  approval_already_executed: 409,
  approval_stale: 409,
  precondition_failed: 412,
  precondition_required: 428,
  rate_limited: 429,
  too_many_streams: 429,
  internal: 500,
  audit_missing: 500,
  not_implemented: 501,
  not_configured: 501,
  unavailable: 503,
  audit_unavailable: 503,
  overloaded: 503,
  timeout: 503,
};

/** An error answer thrown by a handler (or by the mock's own checks). */
export class MockProblem extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly detail: string | null;
  readonly errors: readonly FieldProblem[];
  readonly retryAfterSeconds: number | null;
  readonly approvalId: string | null;
  readonly requiredPermission: Permission | null;
  readonly capability: string | null;
  constructor(
    code: ErrorCode,
    detail?: string | null,
    extra: {
      errors?: readonly FieldProblem[];
      retryAfterSeconds?: number;
      approvalId?: string;
      requiredPermission?: Permission;
      capability?: string;
    } = {},
  ) {
    super(detail ?? code);
    this.name = 'MockProblem';
    this.code = code;
    this.status = PROBLEM_STATUS[code];
    this.detail = detail ?? null;
    this.errors = extra.errors ?? [];
    this.retryAfterSeconds = extra.retryAfterSeconds ?? null;
    this.approvalId = extra.approvalId ?? null;
    this.requiredPermission = extra.requiredPermission ?? null;
    this.capability = extra.capability ?? null;
  }
}

/** Answers an error the operation declares (the mock refuses undeclared statuses). */
export function problem(
  code: ErrorCode,
  detail?: string,
  extra?: ConstructorParameters<typeof MockProblem>[2],
): never {
  throw new MockProblem(code, detail, extra);
}

// --- Identifiers and values ---------------------------------------------------------------

export { fakeSha256, iso, typedId } from './world';

/** A quoted entity tag for a revision. */
export function etagFor(id: string, revision: number): string {
  return `"${hashString(`${id}:${revision}`).toString(16)}-${revision}"`;
}

// --- Lists -------------------------------------------------------------------------------

export interface ListSpec<Row> {
  catalog: FieldCatalog;
  /** Value of each catalog field for a row (fields left out match nothing). */
  fields: Record<string, (row: Row) => FieldValue | readonly FieldValue[]>;
  /** Values searched by bare words. */
  freeText: (row: Row) => readonly string[];
  /** Identifier, the final sort key. */
  id: (row: Row) => string;
}

interface CursorState {
  o: number;
  f: number;
}

function encodeCursor(state: CursorState): string {
  return btoa(JSON.stringify(state)).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function decodeCursor(raw: string): CursorState | null {
  try {
    const b64 = raw.replace(/-/g, '+').replace(/_/g, '/');
    const v: unknown = JSON.parse(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4)));
    if (typeof v !== 'object' || v === null) return null;
    const { o, f } = v as Record<string, unknown>;
    return typeof o === 'number' && Number.isInteger(o) && o >= 0 && typeof f === 'number'
      ? { o, f }
      : null;
  } catch {
    return null;
  }
}

function compareValues(a: unknown, b: unknown): number {
  const av = Array.isArray(a) ? a[0] : a;
  const bv = Array.isArray(b) ? b[0] : b;
  if (av === bv) return 0;
  if (av === null || av === undefined) return 1;
  if (bv === null || bv === undefined) return -1;
  if (typeof av === 'number' && typeof bv === 'number') return av - bv;
  return String(av).localeCompare(String(bv));
}

/** Rank of ordered enumerations, so `sort=-severity` puts critical first as the API does. */
function rankOf(catalog: FieldCatalog, field: string, value: unknown): unknown {
  const def = catalog.fields.find((f) => f.name === field);
  if (def?.values && typeof value === 'string') {
    const i = def.values.indexOf(value);
    return i >= 0 ? i : value;
  }
  return value;
}

/**
 * Answers a list operation over in-memory rows the way the API does: `q` (filter grammar, typed
 * by the catalog), `from`/`to` on the catalog's time field, `sort` (at most 3 sortable keys, ties
 * by identifier), keyset-like `cursor` bound to the query, `limit` (default 50) and exports
 * (`format=csv|jsonl`, exported fields only, spreadsheet formulas neutralised).
 */
export function listPage<I extends ListOperationId>(
  req: MockRequest<I>,
  rows: readonly ListItem<I>[],
  spec: ListSpec<ListItem<I>>,
): MockReply<I> {
  const query = req.query as {
    q?: string | null;
    sort?: string | null;
    cursor?: string | null;
    limit?: number | null;
    from?: string | null;
    to?: string | null;
    format?: string | null;
  };
  const q = query.q ?? '';
  const parsed = parseQuery(
    q,
    spec.catalog.fields.map((f) => ({
      name: f.name,
      type: f.type,
      description: f.description,
      ...(f.values ? { values: f.values } : {}),
    })),
  );
  const errors = parsed.errors.filter((e) => e.severity === 'error');
  if (errors.length > 0)
    problem('invalid_filter', errors[0]?.message ?? 'invalid filter', {
      errors: errors.map((e) => ({
        location: 'query',
        field: 'q',
        message: e.message,
        start: e.start,
        end: e.end,
      })),
    });

  const schema: QuerySchema<ListItem<I>> = { fields: {}, freeText: spec.freeText };
  for (const f of spec.catalog.fields) {
    const get = spec.fields[f.name];
    schema.fields[f.name] = { type: f.type, get: get ?? (() => null) };
  }
  const predicate = compileQuery(parsed.ast, schema);

  const timeField = spec.catalog.time_field ?? null;
  const from = query.from ? Date.parse(query.from) : null;
  const to = query.to ? Date.parse(query.to) : null;
  if (from !== null && to !== null && from > to)
    problem('invalid_time_range', '`from` is after `to`');
  const timeOf = timeField ? spec.fields[timeField] : undefined;

  const sortRaw = query.sort ?? spec.catalog.default_sort;
  const keys = sortRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => ({ desc: s.startsWith('-'), field: s.replace(/^-/, '') }));
  if (keys.length > 3) problem('invalid_sort', 'at most 3 sort keys');
  for (const k of keys) {
    const def = spec.catalog.fields.find((f) => f.name === k.field);
    if (!def || !def.sortable || !spec.fields[k.field])
      problem('invalid_sort', `\`${k.field}\` is not a sortable field`, {
        errors: [{ location: 'query', field: 'sort', message: 'unknown or unsortable field' }],
      });
  }

  let matched = rows.filter((r) => {
    if (timeOf && (from !== null || to !== null)) {
      const v = timeOf(r);
      const t = typeof v === 'string' ? Date.parse(v) : typeof v === 'number' ? v : NaN;
      if (!Number.isFinite(t)) return false;
      if (from !== null && t < from) return false;
      if (to !== null && t >= to) return false;
    }
    return predicate(r);
  });
  matched = [...matched].sort((a, b) => {
    for (const k of keys) {
      const get = spec.fields[k.field];
      if (!get) continue;
      const c = compareValues(
        rankOf(spec.catalog, k.field, get(a)),
        rankOf(spec.catalog, k.field, get(b)),
      );
      if (c !== 0) return k.desc ? -c : c;
    }
    return spec.id(a).localeCompare(spec.id(b));
  });

  if (query.format === 'csv' || query.format === 'jsonl') {
    const exported = spec.catalog.fields.filter((f) => f.exported && spec.fields[f.name]);
    if (query.format === 'jsonl') {
      const text = matched.map((r) => JSON.stringify(r)).join('\n') + (matched.length ? '\n' : '');
      return { file: new Blob([text]), contentType: 'application/x-ndjson' };
    }
    const lines = [exported.map((f) => csvEscape(f.name)).join(',')];
    for (const r of matched)
      lines.push(
        exported
          .map((f) => {
            const v = spec.fields[f.name]?.(r);
            return csvEscape(Array.isArray(v) ? v.join('; ') : (v as string | number | null));
          })
          .join(','),
      );
    return { file: new Blob([lines.join('\r\n') + '\r\n']), contentType: 'text/csv' };
  }

  const fingerprint = hashString(JSON.stringify([q, sortRaw, query.from, query.to]));
  let offset = 0;
  if (query.cursor) {
    const c = decodeCursor(query.cursor);
    if (!c || c.f !== fingerprint)
      problem('invalid_cursor', 'the cursor is malformed or belongs to another query');
    offset = c.o;
  }
  const limit = query.limit ?? 50;
  if (limit < 1 || limit > 500)
    problem('invalid_parameter', 'limit: expects 1 to 500', {
      errors: [{ location: 'query', field: 'limit', message: 'expects 1 to 500' }],
    });
  const items = matched.slice(offset, offset + limit);
  const next =
    offset + limit < matched.length ? encodeCursor({ o: offset + limit, f: fingerprint }) : null;
  return {
    status: 200,
    body: { items, next_cursor: next, total: matched.length },
  } as unknown as MockReply<I>;
}

/** Refuses a change whose `If-Match` does not name the current revision (412), as the API does. */
export function checkIfMatch(req: { ifMatch: string | null }, current: string): void {
  if (req.ifMatch === null)
    problem('precondition_required', 'send `If-Match` with the entity tag of the revision read');
  if (req.ifMatch !== '*' && req.ifMatch !== current)
    problem('precondition_failed', 'the resource changed since it was read; reload it and retry');
}
