/**
 * The one way the console talks to the API: `transport.call(operationId, args)`, typed from the
 * contract. Two implementations exist: HTTP (`http/httpTransport.ts`) and the mock
 * (`mock/`, development and tests only). Pages do not call a transport directly; they use the
 * hooks in `hooks.ts`, which call `useTransport()`.
 */

import type { ApiResult, ArgsOptional, CallArgs, OperationId } from './contract';
import type { SseLimits, StreamOperationId, StreamSink } from './stream';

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
  /**
   * Reads one connection of a server-sent event stream (operations marked `x-rsh-stream`),
   * passing each frame to `sink` through the bounded parser of `stream.ts`. Resolves when the
   * server ends the stream; rejects with `ApiError` (problem documents, 401 reported as session
   * expiry, network) or `AbortError` when `args.signal` aborts. Never reconnects: `openStream` and
   * `useApiStream` do. Optional so that test doubles of the transport need not implement it.
   */
  stream?<I extends StreamOperationId>(
    id: I,
    args: CallArgs<I>,
    sink: StreamSink,
    limits?: Partial<SseLimits>,
  ): Promise<void>;
}
