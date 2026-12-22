/**
 * Errors of the transport. Every failure reaches pages as an `ApiError`: problem documents of the
 * API (RFC 9457) are mapped field by field; network failures, an unmocked operation and a
 * contract violation get their own client codes.
 *
 * An `ApiError` never carries a request header, a token, a cookie or a response body other than
 * the problem document's curated fields, so it is safe to show and to log.
 */

import { OPERATIONS, type OperationMeta } from './generated/operations';
import type { ErrorCode, FieldProblem, Permission } from './schemas';

/** How long the console waits for an answer: above the API's own request timeout (30 s). */
export const ANSWER_TIMEOUT_MS = 35_000;

/** Codes produced by the console itself, not by the API. */
export type ClientErrorCode =
  /** The API could not be reached. */
  | 'network'
  /** The mock has no handler for this operation (development and tests only). */
  | 'not_mocked'
  /** The answer does not match the contract (wrong status or shape). */
  | 'contract_violation'
  /** A non-problem error status (proxy page, empty body…). */
  | 'unexpected_response';

export type ApiErrorCode = ErrorCode | ClientErrorCode;

export interface ApiErrorInit {
  status: number;
  code: ApiErrorCode;
  title: string;
  detail?: string | null;
  operationId?: string;
  fieldErrors?: readonly FieldProblem[];
  retryAfterSeconds?: number | null;
  requestId?: string | null;
  approvalId?: string | null;
  requiredPermission?: Permission | null;
  module?: string | null;
  capability?: string | null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode;
  readonly title: string;
  readonly detail: string | null;
  readonly operationId: string | null;
  /** Invalid values, by location and field (validation problems). */
  readonly fieldErrors: readonly FieldProblem[];
  /** Seconds to wait before retrying (429 and 503), from `Retry-After` or the problem. */
  readonly retryAfterSeconds: number | null;
  readonly requestId: string | null;
  /** Approval request to use (two-person flow), when the API names one. */
  readonly approvalId: string | null;
  /** Permission the route requires (403). */
  readonly requiredPermission: Permission | null;
  /** Module that owns an unimplemented operation. */
  readonly module: string | null;
  /** What the server has not configured (`not_configured`), such as `backups`. */
  readonly capability: string | null;

  constructor(init: ApiErrorInit) {
    super(init.detail || init.title);
    this.name = 'ApiError';
    this.status = init.status;
    this.code = init.code;
    this.title = init.title;
    this.detail = init.detail ?? null;
    this.operationId = init.operationId ?? null;
    this.fieldErrors = init.fieldErrors ?? [];
    this.retryAfterSeconds = init.retryAfterSeconds ?? null;
    this.requestId = init.requestId ?? null;
    this.approvalId = init.approvalId ?? null;
    this.requiredPermission = init.requiredPermission ?? null;
    this.module = init.module ?? null;
    this.capability = init.capability ?? null;
  }

  /** 401: the session is missing or expired. */
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }
  /** 403: the principal lacks the permission (or a named grant). */
  get isForbidden(): boolean {
    return this.status === 403;
  }
  get isNotFound(): boolean {
    return this.status === 404;
  }
  /** 412: someone changed the resource since it was read. Reload it, then retry. */
  get isPreconditionFailed(): boolean {
    return this.status === 412;
  }
  /** 428: the change was sent without `If-Match`. Read the resource to get its entity tag. */
  get isPreconditionRequired(): boolean {
    return this.status === 428;
  }
  /** 409 `approval_required`: file a two-person approval request instead. */
  get isApprovalRequired(): boolean {
    return this.code === 'approval_required';
  }
  get isRateLimited(): boolean {
    return this.status === 429;
  }
  /**
   * 501 `not_configured`: nothing on this server could do it, and nothing was done. The detail
   * says what is missing.
   */
  get isNotConfigured(): boolean {
    return this.code === 'not_configured';
  }
  /** Not available in this environment: unmocked or not implemented by the API. */
  get isUnavailable(): boolean {
    return this.code === 'not_mocked' || this.code === 'not_implemented';
  }
  /** Worth retrying later (network, 429, 502–504). Never used to retry a mutation. */
  get isTransient(): boolean {
    return (
      this.code === 'network' ||
      this.status === 429 ||
      this.status === 502 ||
      this.status === 503 ||
      this.status === 504
    );
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError;
}

/**
 * Whether a change that failed this way may nevertheless have been made: no answer (network,
 * time-out), a success that could not be read, or a failure after the server took the request.
 * A refusal (4xx), or a server that says it cannot do it at all, changed nothing.
 */
export function mayHaveBeenDone(error: unknown): boolean {
  if (!isApiError(error)) return true;
  if (error.isNotConfigured || error.isUnavailable) return false;
  return error.status < 300 || error.status >= 500;
}

/** POSTs that change nothing: when their answer is lost, only the answer is. */
const READING_POSTS: ReadonlySet<string> = new Set([
  'checkPersona',
  'revealCredentialSecret',
  'revealHoneytokenValue',
]);

/** Whether the operation changes something on the server. */
export function isChange(operationId: string): boolean {
  const meta = (OPERATIONS as Record<string, OperationMeta | undefined>)[operationId];
  return meta !== undefined && meta.method !== 'GET' && !READING_POSTS.has(operationId);
}

/**
 * A change that failed without telling whether it was made: what shows the failure says the
 * outcome is unknown, never that it failed or was refused.
 */
export function outcomeUnknown(error: unknown): boolean {
  return (
    isApiError(error) &&
    error.operationId !== null &&
    isChange(error.operationId) &&
    mayHaveBeenDone(error)
  );
}

/** What the API (or the transport) said of a failure, ended as a sentence. */
export function errorSentence(error: unknown): string {
  const said = isApiError(error)
    ? (error.detail ?? error.title)
    : error instanceof Error
      ? error.message
      : String(error);
  return `${said.replace(/[.\s]+$/, '')}.`;
}

/** The field errors of a refused change (`validation_failed`, `policy_violation`), in order. */
export function fieldProblemsOf(error: unknown): readonly FieldProblem[] {
  return isApiError(error) ? error.fieldErrors : [];
}

/** The first message the API gave for each field of a refused change (422), by field name. */
export function fieldErrorsOf(error: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of fieldProblemsOf(error)) out[f.field] ??= f.message;
  return out;
}

/** Parses `Retry-After` (delta-seconds or HTTP date) against `now`. */
export function parseRetryAfter(value: string | null, now: number): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    const n = Number(trimmed);
    return Number.isSafeInteger(n) ? n : null;
  }
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return null;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

const ERROR_CODES_BY_STATUS: Record<number, ErrorCode> = {
  400: 'bad_request',
  401: 'unauthenticated',
  403: 'forbidden',
  404: 'not_found',
  405: 'method_not_allowed',
  406: 'not_acceptable',
  409: 'conflict',
  412: 'precondition_failed',
  413: 'payload_too_large',
  414: 'uri_too_long',
  415: 'unsupported_media_type',
  422: 'validation_failed',
  428: 'precondition_required',
  429: 'rate_limited',
  431: 'headers_too_large',
  500: 'internal',
  501: 'not_implemented',
  503: 'unavailable',
};

function str(value: unknown, max = 2000): string | null {
  return typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null;
}

function fieldProblems(value: unknown): FieldProblem[] {
  if (!Array.isArray(value)) return [];
  const out: FieldProblem[] = [];
  for (const item of value.slice(0, 100)) {
    if (typeof item !== 'object' || item === null) continue;
    const v = item as Record<string, unknown>;
    const location = v.location;
    if (location !== 'body' && location !== 'query' && location !== 'path' && location !== 'header')
      continue;
    out.push({
      location,
      field: str(v.field, 256) ?? '',
      message: str(v.message, 500) ?? '',
      ...(typeof v.start === 'number' ? { start: v.start } : {}),
      ...(typeof v.end === 'number' ? { end: v.end } : {}),
    });
  }
  return out;
}

/**
 * Maps an error answer to an `ApiError`. `body` is the parsed problem document, or `null` when
 * the answer was not one. Only the problem's curated fields are kept.
 */
export function errorFromResponse(input: {
  status: number;
  body: unknown;
  operationId: string;
  retryAfterHeader: string | null;
  requestIdHeader: string | null;
  now: number;
}): ApiError {
  const { status, operationId, now } = input;
  const p =
    typeof input.body === 'object' && input.body !== null
      ? (input.body as Record<string, unknown>)
      : null;
  const code = (str(p?.code, 64) as ErrorCode | null) ?? null;
  const fallback = ERROR_CODES_BY_STATUS[status];
  const retryBody =
    typeof p?.retry_after_seconds === 'number' && Number.isFinite(p.retry_after_seconds)
      ? Math.max(0, Math.floor(p.retry_after_seconds))
      : null;
  return new ApiError({
    status,
    code: code ?? (p ? (fallback ?? 'unexpected_response') : 'unexpected_response'),
    title: str(p?.title, 300) ?? `The API answered ${status}`,
    detail: str(p?.detail),
    operationId,
    fieldErrors: fieldProblems(p?.errors),
    retryAfterSeconds: parseRetryAfter(input.retryAfterHeader, now) ?? retryBody,
    requestId: str(p?.request_id, 128) ?? str(input.requestIdHeader, 128),
    approvalId: str(p?.approval_id, 128),
    requiredPermission: (str(p?.required_permission, 64) as Permission | null) ?? null,
    module: str(p?.module, 64),
    capability: str(p?.capability, 64),
  });
}
