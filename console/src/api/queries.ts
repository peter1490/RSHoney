/**
 * TanStack Query hooks over the API. Pages use these, never `api.*` directly, so caching, loading
 * and error states are uniform. Query keys are built by `queryKeys` so that invalidation is easy.
 */

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback } from 'react';
import { downloadFile } from '@/lib/export';
import { useApi } from './ApiProvider';
import type { SessionAction, SessionSearchParams, TimeWindow } from './types';

export const queryKeys = {
  overview: (w: TimeWindow) => ['overview', w.from, w.to] as const,
  searchFields: (dataset: string) => ['search-fields', dataset] as const,
  sessions: (p: SessionSearchParams) => ['sessions', p] as const,
  session: (id: string) => ['session', id] as const,
  object: (sha256: string) => ['object', sha256] as const,
  savedSearches: (scope: string) => ['saved-searches', scope] as const,
  globalSearch: (term: string) => ['global-search', term] as const,
  decoys: () => ['decoys'] as const,
  actors: () => ['actors'] as const,
  artifacts: () => ['artifacts'] as const,
  alerts: (w: TimeWindow) => ['alerts', w.from, w.to] as const,
  credentials: (w: TimeWindow) => ['credentials', w.from, w.to] as const,
  honeytokens: () => ['honeytokens'] as const,
  tokenTrips: (w: TimeWindow) => ['token-trips', w.from, w.to] as const,
};

export function useOverview(w: TimeWindow) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.overview(w),
    queryFn: () => api.getOverview(w),
    placeholderData: keepPreviousData,
  });
}

export function useSearchFields(dataset: 'sessions') {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.searchFields(dataset),
    queryFn: () => api.getSearchFields(dataset),
    staleTime: Infinity,
  });
}

export function useSessionSearch(params: SessionSearchParams) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.sessions(params),
    queryFn: () => api.searchSessions(params),
    placeholderData: keepPreviousData,
  });
}

export function useSession(id: string) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.session(id),
    queryFn: () => api.getSession(id),
    staleTime: 5 * 60_000,
  });
}

/** Raw bytes by hash. Objects are immutable, so they never go stale. */
export function useObject(sha256: string | null | undefined) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.object(sha256 ?? ''),
    queryFn: () => api.getObject(sha256 ?? ''),
    enabled: !!sha256,
    staleTime: Infinity,
    gcTime: 5 * 60_000,
  });
}

export function useSessionAction(sessionId: string) {
  const api = useApi();
  return useMutation({
    mutationFn: (action: SessionAction) => api.performSessionAction(sessionId, action),
  });
}

export function useSavedSearches(scope: string) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.savedSearches(scope),
    queryFn: () => api.listSavedSearches(scope),
  });
}

export function useCreateSavedSearch(scope: string) {
  const api = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { name: string; query: string }) =>
      api.createSavedSearch({ scope, ...input }),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.savedSearches(scope) }),
  });
}

export function useDeleteSavedSearch(scope: string) {
  const api = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.deleteSavedSearch(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.savedSearches(scope) }),
  });
}

export function useGlobalSearch(term: string) {
  const api = useApi();
  const t = term.trim();
  return useQuery({
    queryKey: queryKeys.globalSearch(t),
    queryFn: () => api.globalSearch(t),
    enabled: t.length >= 2,
    placeholderData: keepPreviousData,
  });
}

export function useDecoys() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.decoys(), queryFn: () => api.listDecoys() });
}

export function useActors() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.actors(), queryFn: () => api.listActors() });
}

export function useArtifacts() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.artifacts(), queryFn: () => api.listArtifacts() });
}

export function useAlerts(w: TimeWindow) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.alerts(w),
    queryFn: () => api.listAlerts(w),
    placeholderData: keepPreviousData,
  });
}

export function useCredentialAttempts(w: TimeWindow) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.credentials(w),
    queryFn: () => api.listCredentialAttempts(w),
    placeholderData: keepPreviousData,
  });
}

export function useHoneytokens() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.honeytokens(), queryFn: () => api.listHoneytokens() });
}

export function useTokenTrips(w: TimeWindow) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.tokenTrips(w),
    queryFn: () => api.listTokenTrips(w),
    placeholderData: keepPreviousData,
  });
}

/** Fetches an object (cached) and saves it as a file. */
export function useDownloadObject() {
  const api = useApi();
  const qc = useQueryClient();
  return useCallback(
    async (sha256: string, fileName: string, mimeType = 'application/octet-stream') => {
      const bytes = await qc.fetchQuery({
        queryKey: queryKeys.object(sha256),
        queryFn: () => api.getObject(sha256),
        staleTime: Infinity,
      });
      downloadFile(fileName, bytes, mimeType);
    },
    [api, qc],
  );
}
