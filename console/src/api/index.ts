/**
 * The console's data layer. Pages and module `data.ts` files import from here:
 *
 *   import { useApiQuery, useApiMutation, ApiError } from '@/api';
 *   import type { SessionSummary } from '@/api/schemas';
 */

export {
  ANSWER_TIMEOUT_MS,
  ApiError,
  errorSentence,
  fieldErrorsOf,
  fieldProblemsOf,
  isApiError,
  isChange,
  mayHaveBeenDone,
  outcomeUnknown,
  type ApiErrorCode,
} from './errors';
export {
  OPERATIONS,
  operation,
  resolveHref,
  type ApiModule,
  type ApiResult,
  type CallArgs,
  type ListItem,
  type ListOperationId,
  type OperationId,
  type SuccessBody,
} from './contract';
export {
  apiQueryKey,
  DEFAULT_STREAM_BATCHING,
  etagOf,
  invalidateModules,
  isAccepted,
  moduleQueryKey,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useApiStream,
  useInvalidateModules,
  useSecretMutation,
  type ApiMutationOptions,
  type ApiQueryOptions,
  type ApiStreamOptions,
  type ApiStreamState,
  type StreamBatching,
} from './hooks';
export {
  IDLE_STREAM,
  openStream,
  type StreamArgs,
  type StreamEvent,
  type StreamHandle,
  type StreamLagged,
  type StreamOperationId,
  type StreamState,
  type StreamStatus,
} from './stream';
export { useDownload, useDownloadHref, useExport } from './download';
export { rangeParams, sortParam } from './params';
export { SECRET_OPERATIONS, isSecretOperation, type SecretOperationId } from './secrets';
export { TransportProvider, useTransport } from './TransportProvider';
export {
  useForgetNotConfigured,
  useNotConfigured,
  useNotConfiguredStore,
  notConfiguredKey,
  type NotConfigured,
} from './notConfigured';
export type { FileResult, Transport } from './transport';
