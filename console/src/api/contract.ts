/**
 * Type helpers over the generated contract. Everything here is derived from
 * `generated/operations.ts`; nothing is written by hand per operation.
 */

import { OPERATIONS, type OperationMeta, type Operations } from './generated/operations';

export type { ApiModule, OperationMeta, Operations } from './generated/operations';
export { OPERATIONS } from './generated/operations';

/** Every operation id of the contract. */
export type OperationId = keyof Operations;

type Op<I extends OperationId> = Operations[I];
type IsNever<T> = [T] extends [never] ? true : false;

/** Path parameters of an operation (`never` when it has none). */
export type PathParams<I extends OperationId> = Op<I>['path'];
/** Query parameters of an operation (`never` when it has none). */
export type QueryParams<I extends OperationId> = Op<I>['query'];
/** JSON body of an operation (`never` when it takes none). */
export type RequestBody<I extends OperationId> = Op<I>['body'];

/**
 * Arguments of `call(operationId, args)`. Only what the operation takes is allowed, and what it
 * requires is required: path parameters, required query parameters, a required body, and
 * `ifMatch` for operations that need `If-Match`.
 */
export type CallArgs<I extends OperationId> = (IsNever<Op<I>['path']> extends true
  ? { path?: undefined }
  : { path: Op<I>['path'] }) &
  (IsNever<Op<I>['query']> extends true
    ? { query?: undefined }
    : Op<I>['queryRequired'] extends true
      ? { query: Op<I>['query'] }
      : { query?: Op<I>['query'] }) &
  (IsNever<Op<I>['body']> extends true
    ? { body?: undefined }
    : Op<I>['bodyRequired'] extends true
      ? { body: Op<I>['body'] }
      : { body?: Op<I>['body'] }) &
  (Op<I>['ifMatch'] extends true
    ? {
        /** The entity tag of the revision being changed (from `ApiResult.etag`). */
        ifMatch: string;
      }
    : { ifMatch?: string }) & {
    /** Conditional read (operations that accept `If-None-Match`). */
    ifNoneMatch?: string;
    /** Aborts the request (TanStack Query passes one to every query function). */
    signal?: AbortSignal;
  };

/** Whether `call(id)` may be written without arguments. */
export type ArgsOptional<I extends OperationId> = object extends CallArgs<I> ? true : false;

type Responses<I extends OperationId> = Op<I>['responses'];
/** Success status codes of an operation. */
export type SuccessStatus<I extends OperationId> = keyof Responses<I> & number;
/** Body of any success response of an operation. */
export type SuccessBody<I extends OperationId> = Responses<I>[SuccessStatus<I>];

/**
 * What `call()` resolves with: the status, the decoded body and the entity tag. Discriminated by
 * `status` when an operation has several success responses (200 done, 202 accepted…).
 */
export type ApiResult<I extends OperationId> = {
  [S in SuccessStatus<I>]: {
    status: S;
    body: Responses<I>[S];
    /** `ETag` of the response, to send back as `ifMatch` when changing the resource. */
    etag: string | null;
  };
}[SuccessStatus<I>];

/** Rows of a list operation (`items` of its page). */
export type ListItem<I extends OperationId> =
  SuccessBody<I> extends { items: readonly (infer T)[] } ? T : never;

/** List operations: those whose page has `items` and `next_cursor`. */
export type ListOperationId = {
  [I in OperationId]: SuccessBody<I> extends { items: readonly unknown[]; next_cursor?: unknown }
    ? (typeof OPERATIONS)[I]['list'] extends true
      ? I
      : never
    : never;
}[OperationId];

/** Operations whose success response is a file (downloaded, never rendered). */
export type DownloadOperationId = {
  [I in OperationId]: SuccessBody<I> extends Blob ? I : never;
}[OperationId];

/** Runtime metadata of an operation. Throws for an id the contract does not define. */
export function operation(id: string): OperationMeta & { id: OperationId } {
  const meta = (OPERATIONS as Record<string, OperationMeta | undefined>)[id];
  if (!meta) throw new Error(`Unknown operation "${id}" (not in the contract)`);
  return { ...meta, id: id as OperationId };
}

export function isOperationId(id: string): id is OperationId {
  return Object.prototype.hasOwnProperty.call(OPERATIONS, id);
}

/** Every operation id, in contract order. */
export const OPERATION_IDS = Object.keys(OPERATIONS) as OperationId[];

/**
 * Fills a path template with encoded parameters. A missing or empty parameter is a programming
 * error (the types prevent it), reported before any request leaves.
 */
export function buildPath(template: string, params: Record<string, unknown> | undefined): string {
  return template.replace(/\{([^}]+)\}/g, (_m, name: string) => {
    const value = params?.[name];
    if (value === undefined || value === null || value === '')
      throw new Error(`Missing path parameter "${name}" for ${template}`);
    return encodeURIComponent(String(value));
  });
}

/** Serialises query parameters; `undefined` and `null` are left out, arrays repeat the key. */
export function buildQuery(query: Record<string, unknown> | undefined): string {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) for (const item of v) params.append(k, String(item));
    else params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : '';
}

/** Finds the operation and path parameters an API `href` (e.g. `/api/v1/objects/…`) stands for. */
export function resolveHref(
  href: string,
  method: OperationMeta['method'] = 'GET',
): { id: OperationId; path: Record<string, string>; query: Record<string, string> } | null {
  let url: URL;
  try {
    url = new URL(href, 'https://api.invalid');
  } catch {
    return null;
  }
  if (url.origin !== 'https://api.invalid') return null;
  for (const id of OPERATION_IDS) {
    const meta = OPERATIONS[id] as OperationMeta;
    if (meta.method !== method) continue;
    const names: string[] = [];
    const pattern = new RegExp(
      `^${meta.path
        .split(/(\{[^}]+\})/)
        .map((part) => {
          const m = /^\{([^}]+)\}$/.exec(part);
          if (m?.[1]) {
            names.push(m[1]);
            return '([^/]+)';
          }
          return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        })
        .join('')}$`,
    );
    const match = pattern.exec(url.pathname);
    if (!match) continue;
    const path: Record<string, string> = {};
    try {
      names.forEach((n, i) => (path[n] = decodeURIComponent(match[i + 1] ?? '')));
    } catch {
      return null;
    }
    return { id, path, query: Object.fromEntries(url.searchParams) };
  }
  return null;
}
