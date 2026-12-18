/**
 * Actors data: every operation of the `actors` API module, typed from the contract. Pages import
 * these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import { rangeParams, useApiInfiniteList, useApiMutation, useApiQuery, useExport } from '@/api';
import type {
  ActorDetail,
  ActorOperation,
  FieldCatalog,
  MergeActors,
  PinSources,
  SplitActor,
  UpdateActor,
} from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the actor and campaign lists (the API accepts up to 500). */
export const ACTOR_PAGE_SIZE = 100;

type Range = { from: number; to: number };

/** The search fields of a list operation, as the API describes them (`getListFields`). */
export function useListFields(operationId: 'listActors' | 'listCampaigns') {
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

export interface ActorSearch {
  q: string;
  /** `field` or `-field` of the catalog's sortable fields. */
  sort?: string;
  /** On the catalog's time field (`last_seen`): actors active in the range. */
  range: Range;
  /** Also merged, split and retired actors. */
  includeRetired: boolean;
}

function actorQuery(s: ActorSearch) {
  return {
    q: s.q || undefined,
    sort: s.sort,
    include_retired: s.includeRetired || undefined,
    ...rangeParams(s.range),
  };
}

/** Actors matching a query, paged by cursor. */
export function useActorSearch(search: ActorSearch) {
  return useApiInfiniteList(
    'listActors',
    { query: actorQuery(search) },
    { limit: ACTOR_PAGE_SIZE },
  );
}

/** Exports every matching actor through the API (audited, exported fields). */
export function useActorExport() {
  const run = useExport();
  return (search: ActorSearch, format: 'csv' | 'jsonl') =>
    run('listActors', { query: actorQuery(search) }, format, 'actors');
}

/** The actor page. Its `etag` goes back in `If-Match` on every change. */
export function useActor(id: string) {
  return useApiQuery('getActor', id ? { path: { id } } : null);
}

/** Analyst operations that changed an actor, newest first. */
export function useActorOperations(id: string, enabled = true) {
  return useApiInfiniteList(
    'listActorOperations',
    id ? { path: { id }, query: { sort: '-at' } } : null,
    { limit: ACTOR_PAGE_SIZE, enabled },
  );
}

/** Names and/or annotates an actor (`If-Match`). Each change is one undoable operation. */
export function useUpdateActor() {
  const m = useApiMutation('updateActor');
  return {
    ...m,
    run: (actor: ActorDetail, body: UpdateActor) =>
      m.mutateAsync({ path: { id: actor.id }, body, ifMatch: actor.etag }),
  };
}

/** Merges other actors into this one (`If-Match` on the survivor). */
export function useMergeActors() {
  const m = useApiMutation('mergeActors');
  return {
    ...m,
    run: (survivor: ActorDetail, body: MergeActors) =>
      m.mutateAsync({ path: { id: survivor.id }, body, ifMatch: survivor.etag }),
  };
}

/** Moves a proper subset of the sources to a new actor (`If-Match`). */
export function useSplitActor() {
  const m = useApiMutation('splitActor');
  return {
    ...m,
    run: (actor: ActorDetail, body: SplitActor) =>
      m.mutateAsync({ path: { id: actor.id }, body, ifMatch: actor.etag }),
  };
}

/** Pins two sources together or apart (`If-Match`). */
export function usePinActorSources() {
  const m = useApiMutation('pinActorSources');
  return {
    ...m,
    run: (actor: ActorDetail, body: PinSources) =>
      m.mutateAsync({ path: { id: actor.id }, body, ifMatch: actor.etag }),
  };
}

/**
 * Undoes an operation by its identifier: a recorded analyst operation (`ActorOperation.id`), or
 * a request queued for the clustering engine (`ClusterOperation.id`: the contract's undo names
 * the request, and the workers resolve it to the engine's own operation, `engine_operation`).
 * Answers 200 (undone) or 202 (the undo is queued for the engine); 409 when it cannot be undone.
 */
export function useUndoActorOperation() {
  const m = useApiMutation('undoActorOperation');
  return {
    ...m,
    run: (op: ActorOperation['id'], reason: string) =>
      m.mutateAsync({ path: { op }, body: { reason } }),
  };
}

/** How often a page waiting for the clustering engine asks again, ms. */
export const CLUSTER_POLL_MS = 5_000;

/**
 * A request queued for the clustering engine (merge, split, pins and their undo) and what the
 * engine reported: asked again every `CLUSTER_POLL_MS` while it is `pending`.
 */
export function useClusterOperation(id: string | null) {
  return useApiQuery('getClusterOperation', id ? { path: { id } } : null, {
    refetchInterval: (query) =>
      query.state.data?.body.status === 'pending' ? CLUSTER_POLL_MS : false,
  });
}

export interface CampaignSearch {
  q: string;
  sort?: string;
  range: Range;
}

function campaignQuery(s: CampaignSearch) {
  return { q: s.q || undefined, sort: s.sort, ...rangeParams(s.range) };
}

/** Campaigns matching a query (on `last_seen` in the range), paged by cursor. */
export function useCampaignSearch(search: CampaignSearch) {
  return useApiInfiniteList(
    'listCampaigns',
    { query: campaignQuery(search) },
    { limit: ACTOR_PAGE_SIZE },
  );
}

export function useCampaignExport() {
  const run = useExport();
  return (search: CampaignSearch, format: 'csv' | 'jsonl') =>
    run('listCampaigns', { query: campaignQuery(search) }, format, 'campaigns');
}

export function useCampaign(id: string) {
  return useApiQuery('getCampaign', id ? { path: { id } } : null);
}
