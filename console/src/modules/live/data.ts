/**
 * Live data: every operation the live pages call, typed from the contract. Pages import these
 * hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import {
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useApiStream,
  type StreamEvent,
} from '@/api';
import type { Pin, PinView } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the pins list. */
export const PIN_PAGE_SIZE = 100;

/**
 * Fields of the live filter: the session search fields, without `event.*` (they do not apply to
 * the live feed, as `streamSessions` documents).
 */
export function useLiveFields() {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: 'searchSessions' } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(
    () =>
      (q.data?.fields ?? [])
        .filter((f) => !f.name.startsWith('event.'))
        .map((f) => ({
          name: f.name,
          type: f.type,
          description: f.description,
          ...(f.values ? { values: f.values } : {}),
        })),
    [q.data],
  );
  return { ...q, fields };
}

/** Search fields of the pins list. */
export function usePinFields() {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: 'listPins' } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(
    () =>
      (q.data?.fields ?? []).map((f) => ({
        name: f.name,
        type: f.type,
        description: f.description,
        ...(f.values ? { values: f.values } : {}),
      })),
    [q.data],
  );
  return { ...q, fields };
}

/**
 * The live feed (`streamSessions`): server-sent events filtered by `q`, reconnected by the
 * stream helper and delivered in bounded batches (`onBatch`, back-pressure). `null` disconnects.
 */
export function useLiveSessions(
  q: string | null,
  handlers: {
    onBatch: (events: StreamEvent<'streamSessions'>[], skipped: number) => void;
    onLagged?: (dropped: number) => void;
  },
) {
  return useApiStream(
    'streamSessions',
    q === null ? null : { query: { q: q || undefined } },
    handlers,
  );
}

/** The caller's pins, paged by cursor. */
export function usePins(q: string, sort?: string) {
  return useApiInfiniteList(
    'listPins',
    { query: { q: q || undefined, sort } },
    { limit: PIN_PAGE_SIZE },
  );
}

/** Every live pin of the caller (to mark pinned sessions and actors in the feed). */
export function usePinnedTargets() {
  const q = useApiQuery('listPins', { query: { limit: 500 } });
  const targets = useMemo(() => {
    const set = new Set<string>();
    for (const p of q.data?.items ?? []) set.add(`${p.spec.target}:${p.spec.target_id}`);
    return set;
  }, [q.data]);
  return { ...q, targets };
}

/** One pin with its entity tag. */
export function usePin(id: string | null) {
  return useApiResource('getPin', id ? { path: { id } } : null);
}

export function useCreatePin() {
  const m = useApiMutation('pinForNotification');
  return { ...m, create: (pin: Pin) => m.mutateAsync({ body: pin }) };
}

/** Replaces a pin, sending the revision read (`If-Match`): a 412 means it changed. */
export function useReplacePin() {
  const m = useApiMutation('replacePin');
  return {
    ...m,
    replace: (id: string, pin: Pin, etag: string) =>
      m.mutateAsync({ path: { id }, body: pin, ifMatch: etag }),
  };
}

export function useDeletePin() {
  const m = useApiMutation('deletePin');
  return {
    ...m,
    remove: (view: PinView) => m.mutateAsync({ path: { id: view.id }, ifMatch: view.meta.etag }),
  };
}
