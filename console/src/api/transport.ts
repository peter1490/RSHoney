/**
 * The one way the console talks to the API: `transport.call(operationId, args)`, typed from the
 * contract. Two implementations exist: HTTP (`http/httpTransport.ts`) and the mock
 * (`mock/`, development and tests only). Pages do not call a transport directly; they use the
 * hooks in `hooks.ts`, which call `useTransport()`.
 */

import type { ApiResult, ArgsOptional, CallArgs, OperationId } from './contract';

/** A file answer (downloads and list exports). */
export interface FileResult {
  status: number;
  blob: Blob;
  /** Media type the server declared (for information; files are always saved as attachments). */
  contentType: string | null;
}

export type CallRest<I extends OperationId> =
  ArgsOptional<I> extends true ? [args?: CallArgs<I>] : [args: CallArgs<I>];

export interface Transport {
  /** `http` against the API, `mock` in development and tests. */
  readonly kind: 'http' | 'mock';
  /**
   * Calls an operation and decodes its success response. Throws `ApiError` for every failure
   * (problem documents, network, contract violations). Never retries.
   */
  call<I extends OperationId>(id: I, ...rest: CallRest<I>): Promise<ApiResult<I>>;
  /**
   * Fetches a file: a download operation (`application/octet-stream`) or a list export
   * (`format=csv|jsonl`). The caller saves it with `saveFile()`; it is never rendered.
   */
  fetchFile<I extends OperationId>(
    id: I,
    args: CallArgs<I>,
    accept: 'application/octet-stream' | 'text/csv' | 'application/x-ndjson',
  ): Promise<FileResult>;
}
