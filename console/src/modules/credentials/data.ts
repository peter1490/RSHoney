/**
 * Credentials data: every operation of the `credentials` API module, typed from the contract.
 * Pages import these hooks and never call the transport themselves. Clear text comes only
 * through `useRevealSecret` (`useSecretMutation`): memory only, never cached, dropped on
 * navigation.
 */

import { useMemo } from 'react';
import {
  rangeParams,
  type ListOperationId,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useExport,
  useSecretMutation,
} from '@/api';
import type { FieldCatalog, ValidityCheckView } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page (the API accepts up to 500). */
export const CREDENTIAL_PAGE_SIZE = 100;

export type CredentialListId =
  | 'listCredentialAttempts'
  | 'listCredentialPatterns'
  | 'listDirectoryMatches'
  | 'listHoneyCredentials'
  | 'listValidityChecks';

type Range = { from: number; to: number };

/**
 * The search fields of a list operation, as the API describes them (`getListFields`). Any list
 * operation of the contract (the artifacts module reuses it).
 */
export function useListFields(operationId: ListOperationId) {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

export interface ListSearch {
  q: string;
  /** `field` or `-field` of the catalog's sortable fields. */
  sort?: string;
  /** On the catalog's time field; absent: every row whatever its time. */
  range?: Range;
}

function listQuery(s: ListSearch) {
  return { q: s.q || undefined, sort: s.sort, ...(s.range ? rangeParams(s.range) : {}) };
}

/** Credential attempts (secrets as keyed hashes only), paged by cursor. */
export function useAttemptSearch(search: ListSearch) {
  return useApiInfiniteList(
    'listCredentialAttempts',
    { query: listQuery(search) },
    { limit: CREDENTIAL_PAGE_SIZE },
  );
}

/** Spraying, brute force, stuffing, defaults, reuse and shared word lists. */
export function usePatternSearch(search: ListSearch) {
  return useApiInfiniteList(
    'listCredentialPatterns',
    { query: listQuery(search) },
    { limit: CREDENTIAL_PAGE_SIZE },
  );
}

/** Attempted names that exist in the corporate directory (names only, by keyed hash). */
export function useDirectoryMatchSearch(search: ListSearch) {
  return useApiInfiniteList(
    'listDirectoryMatches',
    { query: listQuery(search) },
    { limit: CREDENTIAL_PAGE_SIZE },
  );
}

/** Planted credentials and where they were used. Never carries the secret. */
export function useHoneySearch(search: ListSearch) {
  return useApiInfiniteList(
    'listHoneyCredentials',
    { query: listQuery(search) },
    { limit: CREDENTIAL_PAGE_SIZE },
  );
}

/**
 * Validity-check requests. They need the named grant (`credentials.cleartext`) and every read
 * is audited, so the page asks only when the caller holds the grant (`enabled`).
 */
export function useValiditySearch(search: ListSearch, enabled: boolean) {
  return useApiInfiniteList(
    'listValidityChecks',
    { query: listQuery(search) },
    { limit: CREDENTIAL_PAGE_SIZE, enabled },
  );
}

/** Exports every matching row of a list through the API (audited, exported fields only). */
export function useListExport() {
  const run = useExport();
  return (id: ListOperationId, search: ListSearch, format: 'csv' | 'jsonl', name: string) =>
    // Every list operation takes the same `q`, `sort`, `from` and `to` query parameters.
    run(id, { query: listQuery(search) } as Parameters<typeof run>[1], format, name);
}

/** One attempt (its secret as a keyed hash). */
export function useAttempt(id: string) {
  return useApiQuery('getCredentialAttempt', id ? { path: { id } } : null);
}

/**
 * Reveals the clear secret of an attempt under the caller's named grant. The API records the
 * grant and its reason before decrypting; the answer stays in the calling component.
 */
export function useRevealSecret() {
  return useSecretMutation('revealCredentialSecret');
}

/** Files a validity-check request (202). Refused while checks are off (decision D7). */
export function useRequestValidityCheck() {
  const m = useApiMutation('checkCredentialValidity');
  return {
    ...m,
    run: (attemptId: string, reason: string) =>
      m.mutateAsync({ path: { id: attemptId }, body: { reason } }),
  };
}

/** One validity-check request (named grant; every read audited). */
export function useValidityCheck(id: string, enabled: boolean) {
  return useApiQuery('getValidityCheck', id ? { path: { id } } : null, { enabled });
}

/** Approves a request as the second person; the check then runs once (`If-Match`). */
export function useApproveValidityCheck() {
  const m = useApiMutation('approveValidityCheck');
  return {
    ...m,
    run: (check: ValidityCheckView, comment: string | null) =>
      m.mutateAsync({ path: { id: check.id }, body: { comment }, ifMatch: check.etag }),
  };
}

/** Rejects a request as the second person (`If-Match`). */
export function useRejectValidityCheck() {
  const m = useApiMutation('rejectValidityCheck');
  return {
    ...m,
    run: (check: ValidityCheckView, comment: string | null) =>
      m.mutateAsync({ path: { id: check.id }, body: { comment }, ifMatch: check.etag }),
  };
}
