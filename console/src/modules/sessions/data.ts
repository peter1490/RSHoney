/**
 * Sessions data: every operation the sessions pages call, typed from the contract. Pages import
 * these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import {
  etagOf,
  rangeParams,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useDownloadHref,
  useExport,
} from '@/api';
import type {
  FieldCatalog,
  ReplayKind,
  SessionAction,
  SessionActionBody,
  SavedSearchView,
} from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the session search (the API accepts up to 500). */
export const SESSION_PAGE_SIZE = 100;

export interface SessionSearch {
  q: string;
  /** `field` or `-field`, comma separated, at most three keys (catalog's sortable fields). */
  sort?: string;
  range: { from: number; to: number };
}

/** The search fields of an operation, as the API describes them (`getListFields`). */
export function useListFields(operationId: 'searchSessions' | 'listSavedSearches') {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

export function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** Sessions matching a query, paged by cursor (`fetchNextPage`). */
export function useSessionSearch({ q, sort, range }: SessionSearch) {
  return useApiInfiniteList(
    'searchSessions',
    { query: { q: q || undefined, sort, ...rangeParams(range) } },
    { limit: SESSION_PAGE_SIZE },
  );
}

/** Exports every session matching the search through the API (audited, exported fields). */
export function useSessionExport() {
  const run = useExport();
  return (search: SessionSearch, format: 'csv' | 'jsonl') =>
    run(
      'searchSessions',
      { query: { q: search.q || undefined, sort: search.sort, ...rangeParams(search.range) } },
      format,
      'sessions',
    );
}

/** One session with its transactions and evidence links. */
export function useSession(id: string) {
  return useApiQuery('getSession', id ? { path: { id } } : null);
}

/** Replay frames of a session (attacker bytes as base64 data; never rendered as markup). */
export function useSessionReplay(id: string, kind: ReplayKind | null, enabled = true) {
  return useApiQuery(
    'getSessionReplay',
    id ? { path: { id }, query: { kind: kind ?? undefined, limit: 1000 } } : null,
    { enabled, staleTime: 5 * 60_000 },
  );
}

/**
 * Runs a session action. The API accepts it for processing (202): the result says whether it is
 * `done` or `queued` and names what it created. Never retried.
 */
export function useSessionAction(id: string) {
  const mutation = useApiMutation('runSessionAction');
  return {
    ...mutation,
    run: (action: SessionAction, body: SessionActionBody) =>
      mutation.mutateAsync({ path: { id, action }, body }),
  };
}

/** Downloads an evidence link: only the platform's recordings, through `downloadObject`. */
export function useEvidenceDownload() {
  return useDownloadHref();
}

/** Saved session searches visible to the caller (own and shared). */
export function useSavedSessionSearches() {
  return useApiQuery('listSavedSearches', {
    query: { q: 'operation_id:searchSessions', sort: 'name', limit: 200 },
  });
}

export function useCreateSavedSearch() {
  const mutation = useApiMutation('createSavedSearch');
  return (name: string, q: string, sort?: string) =>
    mutation.mutateAsync({ body: { name, q, operation_id: 'searchSessions', sort: sort ?? null } });
}

/** Deletes a saved search, sending the revision read (`If-Match`): a 412 means it changed. */
export function useDeleteSavedSearch() {
  const mutation = useApiMutation('deleteSavedSearch');
  return (view: SavedSearchView) =>
    mutation.mutateAsync({ path: { id: view.id }, ifMatch: etagOf(view) ?? view.meta.etag });
}
