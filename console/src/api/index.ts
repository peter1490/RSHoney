/**
 * The console's data layer. Pages and module `data.ts` files import from here:
 *
 *   import { useApiQuery, useApiMutation, ApiError } from '@/api';
 *   import type { SessionSummary } from '@/api/schemas';
 */

export { ApiError, isApiError, type ApiErrorCode } from './errors';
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
  etagOf,
  invalidateModules,
  isAccepted,
  moduleQueryKey,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useInvalidateModules,
  useSecretMutation,
  type ApiMutationOptions,
  type ApiQueryOptions,
} from './hooks';
export { useDownload, useDownloadHref, useExport } from './download';
export { rangeParams, sortParam } from './params';
export { SECRET_OPERATIONS, isSecretOperation, type SecretOperationId } from './secrets';
export { TransportProvider, useTransport } from './TransportProvider';
export type { FileResult, Transport } from './transport';
