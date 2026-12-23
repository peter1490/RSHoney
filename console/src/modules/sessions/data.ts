/**
 * Sessions data: every operation the sessions pages call, typed from the contract. Pages import
 * these hooks and never call the transport themselves.
 */

import { useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import {
  apiQueryKey,
  etagOf,
  operation,
  rangeParams,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useApiStream,
  useDownloadHref,
  useExport,
} from '@/api';
import { QUERY_ROOT } from '@/api/hooks';
import type {
  FieldCatalog,
  LiveEvent,
  ReplayKind,
  SessionAction,
  SessionActionBody,
  SavedSearchView,
} from '@/api/schemas';
import { quoteValue, type FieldDescriptor } from '@/lib/query';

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

/** Shortest interval between two refreshes of a followed session, ms. */
export const FOLLOW_REFRESH_MS = 3_000;

/**
 * Follows a session in progress (docs/05 §2.2): the live feed (`streamSessions`) filtered on the
 * session's identifier, delivered in batches; each batch refreshes the session and its replay at
 * most every `FOLLOW_REFRESH_MS`. `false` (an ended session) disconnects.
 */
export function useFollowSession(id: string, ongoing: boolean) {
  const qc = useQueryClient();
  const [last, setLast] = useState<LiveEvent | null>(null);
  const stream = useApiStream(
    'streamSessions',
    ongoing && id ? { query: { q: `id:${quoteValue(id)}` } } : null,
    {
      batching: { intervalMs: FOLLOW_REFRESH_MS, maxQueued: 50 },
      onBatch: (events) => {
        const latest = events.filter((e) => e.data.session.id === id).at(-1);
        if (!latest) return;
        setLast(latest.data);
        void qc.invalidateQueries({ queryKey: apiQueryKey('getSession', { path: { id } }) });
        // Partial key: this session's replay pages, whatever their kind and paging.
        void qc.invalidateQueries({
          queryKey: [
            QUERY_ROOT,
            operation('getSessionReplay').module,
            'getSessionReplay',
            { path: { id } },
          ],
        });
      },
    },
  );
  return { stream, last };
}

/** Most frames the API serves in one page of a replay; more is refused. */
const MAX_REPLAY_FRAMES = 500;

/** Replay frames of a session (attacker bytes as base64 data; never rendered as markup). */
export function useSessionReplay(id: string, kind: ReplayKind | null, enabled = true) {
  return useApiQuery(
    'getSessionReplay',
    id ? { path: { id }, query: { kind: kind ?? undefined, limit: MAX_REPLAY_FRAMES } } : null,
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

/** The audit-log filter of everything done to a session and its recording. */
export function custodyQuery(sessionId: string, digests: readonly string[]): string {
  return [sessionId, ...digests]
    .filter((v, i, all) => v && all.indexOf(v) === i)
    .map((v) => `object_id:${quoteValue(v)}`)
    .join(' OR ');
}

/**
 * The custody record of a session (`getSessionCustody`, an audited read): the recorder's sealed
 * manifest re-hashed by the API, the seal check, the manifest's position in its decoy's chain,
 * the recorded artifacts, and the audit trail of the session and its recording. `enabled`
 * false (another tab is open) skips the call.
 */
export function useSessionCustody(sessionId: string, enabled = true) {
  return useApiQuery('getSessionCustody', sessionId ? { path: { id: sessionId } } : null, {
    enabled,
    staleTime: 60_000,
  });
}

/**
 * Lab evidence of a session (`getSessionLabEvidence`, an audited read): what the reference
 * systems answered to its requests (bytes as base64 data, never rendered) and each lab replay.
 */
export function useSessionLabEvidence(sessionId: string, enabled = true) {
  return useApiQuery('getSessionLabEvidence', sessionId ? { path: { id: sessionId } } : null, {
    enabled,
    staleTime: 60_000,
  });
}

/** Whether a lab worker is connected and when it last called (`getLabPresence`). */
export function useLabPresence() {
  return useApiQuery('getLabPresence', undefined, { staleTime: 30_000 });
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

/** One saved search as it is now, with the tag a change of it sends. */
export function useSavedSearch(id: string) {
  return useApiResource('getSavedSearch', { path: { id } });
}

export function useReplaceSavedSearch() {
  return useApiMutation('replaceSavedSearch');
}

/** Deletes a saved search, sending the revision read (`If-Match`): a 412 means it changed. */
export function useDeleteSavedSearch() {
  const mutation = useApiMutation('deleteSavedSearch');
  return (view: SavedSearchView) =>
    mutation.mutateAsync({ path: { id: view.id }, ifMatch: etagOf(view) ?? view.meta.etag });
}
