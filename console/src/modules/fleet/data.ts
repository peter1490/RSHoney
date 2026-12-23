/**
 * Fleet data: every operation the fleet pages call, typed from the contract. Pages import these
 * hooks and never call the transport themselves.
 *
 * Reads of revisioned objects use `useApiResource` (body and entity tag); changes send the tag
 * read as `ifMatch`. Node credentials are issued through `useSecretMutation`: the token stays in
 * the component's memory, never in the query cache. `pullDesiredState` and `pullKillSwitches` are
 * called by nodes, never by the console.
 */

import { useMemo, useState } from 'react';
import {
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useSecretMutation,
} from '@/api';
import type { CallArgs } from '@/api/contract';
import type { FieldCatalog, KillSwitch } from '@/api/schemas';
import { useClock } from '@/app/time';
import { useAuth } from '@/auth';
import { refreshInterval } from '@/domain/killStanding';
import type { FieldDescriptor } from '@/lib/query';
import { quoteValue } from '@/lib/query';

/** Rows per page of the fleet lists (the API accepts up to 500). */
export const FLEET_PAGE_SIZE = 100;
/** Rows read at once for look-ups (personas in use, free addresses, sensor groups). */
export const LOOKUP_LIMIT = 500;

export interface ListSearch {
  q: string;
  /** `field` or `-field` (the catalog's sortable fields). */
  sort?: string;
}

const listArgs = ({ q, sort }: ListSearch) => ({ query: { q: q || undefined, sort } });

/** The search fields of a fleet list operation, as the API describes them (`getListFields`). */
export function useListFields(
  operationId:
    | 'listDecoys'
    | 'listSensors'
    | 'listFarmNodes'
    | 'listTwinPools'
    | 'listPersonas'
    | 'listProfileVersions'
    | 'listNodeCredentials'
    | 'listKillSwitches'
    | 'listCampaignTemplates'
    | 'listHoneypotTags',
) {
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

/** A query matching any of the values of a field (values quoted by the grammar's helper). */
export function anyOf(field: string, values: readonly string[]): string {
  if (values.length === 0) return '';
  const parts = values.map((v) => `${field}:${quoteValue(v)}`);
  return parts.length === 1 ? (parts[0] ?? '') : `(${parts.join(' OR ')})`;
}

/** Joins query parts with AND (empty parts dropped); a free-text part is parenthesised. */
export function allOf(parts: readonly string[]): string {
  const kept = parts.map((p) => p.trim()).filter(Boolean);
  if (kept.length <= 1) return kept[0] ?? '';
  return kept.map((p) => (/\sOR\s/i.test(p) ? `(${p})` : p)).join(' ');
}

// --- Decoys --------------------------------------------------------------------------------

export function useDecoys(search: ListSearch, enabled = true) {
  return useApiInfiniteList('listDecoys', listArgs(search), { limit: FLEET_PAGE_SIZE, enabled });
}

/** Every decoy up to the look-up limit (addresses and personas in use). */
export function useDecoyLookup(q?: string) {
  return useApiQuery('listDecoys', { query: { q: q || undefined, limit: LOOKUP_LIMIT } });
}

export function useDecoy(id: string) {
  return useApiResource('getDecoy', id ? { path: { id } } : null);
}

export function useCreateDecoy() {
  return useApiMutation('createDecoy');
}
export function useReplaceDecoy() {
  return useApiMutation('replaceDecoy');
}
export function useSetDecoyLifecycle() {
  return useApiMutation('setDecoyLifecycle');
}
export function useRotateDecoy() {
  return useApiMutation('rotateDecoy');
}
export function useDeleteDecoy() {
  return useApiMutation('deleteDecoy');
}

/** The organisation's own ranges that count as internal (`getInternalRanges`). */
export function useInternalRanges() {
  return useApiQuery('getInternalRanges', undefined);
}

// --- Health and desired state --------------------------------------------------------------

export function useFleetHealth() {
  return useApiQuery('getFleetHealth', undefined, { staleTime: 30_000 });
}

export function usePublishedDesiredState() {
  return useApiQuery('getPublishedDesiredState', undefined);
}

export function useDesiredStatePreview() {
  return useApiQuery('previewDesiredState', undefined);
}

export function usePublishDesiredState() {
  return useApiMutation('publishDesiredState');
}

/** Objects of a fleet list changed at or after `from` (the list's time field is `updated_at`). */
export function useChangedSince<
  I extends 'listDecoys' | 'listSensors' | 'listFarmNodes' | 'listTwinPools',
>(id: I, from: string | null) {
  return useApiQuery(
    id,
    // The four lists take the same query; TypeScript cannot see it through the generic.
    (from
      ? { query: { from, sort: '-updated_at', limit: LOOKUP_LIMIT } }
      : null) as CallArgs<I> | null,
  );
}

// --- Kill switches -------------------------------------------------------------------------

/** The history of switches, followed, so that it does not contradict what is read above it. */
export function useKillSwitches(search: ListSearch) {
  return useApiInfiniteList('listKillSwitches', listArgs(search), {
    limit: FLEET_PAGE_SIZE,
    refetchInterval: 30_000,
  });
}

/** How often a list of switches is read again: the most pressing of them decides. */
export function engagedInterval(items: readonly KillSwitch[], now: number): number {
  return Math.min(30_000, ...items.map((k) => refreshInterval(k, now)));
}

/** Whether the API holds more than it answered. */
export function isCut(list: {
  items: readonly unknown[];
  total?: number | null;
  next_cursor?: string | null;
}): boolean {
  return list.next_cursor != null || (list.total ?? 0) > list.items.length;
}

function useSwitchList(q: string) {
  const clock = useClock();
  return useApiQuery(
    'listKillSwitches',
    { query: { q, sort: '-engaged_at', limit: LOOKUP_LIMIT } },
    {
      staleTime: 0,
      // A tab left in the background stops polling: read again as soon as it is looked at.
      refetchOnWindowFocus: true,
      refetchInterval: (query) => engagedInterval(query.state.data?.body.items ?? [], clock()),
    },
  );
}

/**
 * Engaged switches other than session switches, newest first (a decoy page shows the ones
 * covering it). Session switches are never released: asked for together, they would push the
 * others out of the page read.
 */
export function useEngagedKillSwitches() {
  return useSwitchList('state:engaged -scope:session');
}

/** Engaged session switches, newest first: each is over 24 hours after it was engaged. */
export function useSessionKillSwitches() {
  return useSwitchList('state:engaged scope:session');
}

export function useKillSwitch(id: string) {
  const clock = useClock();
  return useApiQuery('getKillSwitch', id ? { path: { id } } : null, {
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchInterval: (query) => refreshInterval(query.state.data?.body, clock()),
  });
}

export function useEngageKillSwitch() {
  return useApiMutation('engageKillSwitch');
}

/**
 * What a farm node last said of its kill list, from the newest switch the API lists: every
 * switch carries each node's latest report. `null`: no switch exists, or it does not list the
 * node.
 */
export function useNodeKillStanding(name: string) {
  const q = useApiQuery(
    'listKillSwitches',
    { query: { sort: '-engaged_at', limit: 1 } },
    { staleTime: 0, refetchInterval: 30_000 },
  );
  const nodes = q.data?.items[0]?.nodes ?? [];
  return {
    ...q,
    standing: nodes.find((n) => n.node === `farm_node:${name}` && !n.leaving) ?? null,
  };
}

/** Leaves decoys paused when a switch is released. Only keeps more stopped: one person. */
export function useKeepPaused() {
  return useApiMutation('keepPausedOnRelease');
}

// --- Sensors, farm nodes, twin pools, credentials ------------------------------------------

export function useSensors(search: ListSearch) {
  return useApiInfiniteList('listSensors', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function useSensorLookup() {
  return useApiQuery('listSensors', { query: { limit: LOOKUP_LIMIT } });
}
export function useSensor(id: string) {
  return useApiResource('getSensor', id ? { path: { id } } : null);
}
export function useCreateSensor() {
  return useApiMutation('createSensor');
}
export function useReplaceSensor() {
  return useApiMutation('replaceSensor');
}
export function useDeleteSensor() {
  return useApiMutation('deleteSensor');
}
/** A sensor credential: the token is shown once and never cached. */
export function useIssueSensorCredential() {
  return useSecretMutation('issueSensorCredential');
}

export function useFarmNodes(search: ListSearch) {
  return useApiInfiniteList('listFarmNodes', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function useFarmNode(name: string) {
  return useApiResource('getFarmNode', name ? { path: { id: name } } : null);
}
export function useCreateFarmNode() {
  return useApiMutation('createFarmNode');
}
export function useReplaceFarmNode() {
  return useApiMutation('replaceFarmNode');
}
export function useDeleteFarmNode() {
  return useApiMutation('deleteFarmNode');
}
/** A farm-node credential: the token is shown once and never cached. */
export function useIssueFarmNodeCredential() {
  return useSecretMutation('issueFarmNodeCredential');
}

export function useTwinPools(search: ListSearch) {
  return useApiInfiniteList('listTwinPools', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function useTwinPoolLookup() {
  return useApiQuery('listTwinPools', { query: { limit: LOOKUP_LIMIT } });
}
export function useTwinPool(name: string) {
  return useApiResource('getTwinPool', name ? { path: { id: name } } : null);
}
export function useCreateTwinPool() {
  return useApiMutation('createTwinPool');
}
export function useReplaceTwinPool() {
  return useApiMutation('replaceTwinPool');
}
export function useDeleteTwinPool() {
  return useApiMutation('deleteTwinPool');
}

export function useNodeCredentials(search: ListSearch, enabled = true) {
  return useApiInfiniteList('listNodeCredentials', listArgs(search), {
    limit: FLEET_PAGE_SIZE,
    enabled,
  });
}
export function useRevokeNodeCredential() {
  return useApiMutation('revokeNodeCredential');
}
/** Rotation of a node credential: the new token is shown once and never cached. */
export function useRotateNodeCredential() {
  return useSecretMutation('rotateNodeCredential');
}

// --- Personas and profile versions ---------------------------------------------------------

export function usePersonas(search: ListSearch) {
  return useApiInfiniteList('listPersonas', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function usePersonaLookup() {
  return useApiQuery('listPersonas', { query: { limit: LOOKUP_LIMIT } });
}
export function usePersona(id: string) {
  return useApiResource('getPersona', id ? { path: { id } } : null);
}
export function useCreatePersona() {
  return useApiMutation('createPersona');
}
export function useReplacePersona() {
  return useApiMutation('replacePersona');
}
export function useDeletePersona() {
  return useApiMutation('deletePersona');
}
/** Runs the consistency checker (a POST that changes nothing: refetches nothing). */
export function useCheckPersona() {
  return useApiMutation('checkPersona', { invalidates: [] });
}

export function useProfileVersions(search: ListSearch) {
  return useApiInfiniteList('listProfileVersions', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function useProfileVersionLookup() {
  return useApiQuery('listProfileVersions', { query: { limit: LOOKUP_LIMIT } });
}
export function useProfileVersion(ref: string) {
  return useApiResource('getProfileVersion', ref ? { path: { id: ref } } : null);
}
export function useRegisterProfileVersion() {
  return useApiMutation('registerProfileVersion');
}
export function useReplaceProfileVersion() {
  return useApiMutation('replaceProfileVersion');
}
export function useDeleteProfileVersion() {
  return useApiMutation('deleteProfileVersion');
}
export function useUploadProfileBundle() {
  return useApiMutation('uploadProfileBundle');
}

// The fidelity scorecard (`getFidelityScorecard`) is read by `FidelityGate` in the
// investigation layer, shared with the approval page.

// --- Templates -----------------------------------------------------------------------------

export function useCampaignTemplates(search: ListSearch) {
  return useApiInfiniteList('listCampaignTemplates', listArgs(search), {
    limit: FLEET_PAGE_SIZE,
  });
}
/** One template with the entity tag a change of it sends back. */
export function useCampaignTemplate(name: string) {
  return useApiResource('getCampaignTemplate', name ? { path: { id: name } } : null);
}
export function useCreateCampaignTemplate() {
  return useApiMutation('createCampaignTemplate');
}
export function useReplaceCampaignTemplate() {
  return useApiMutation('replaceCampaignTemplate');
}
export function useDeleteCampaignTemplate() {
  return useApiMutation('deleteCampaignTemplate');
}
export function useApplyCampaignTemplate() {
  return useApiMutation('applyCampaignTemplate');
}

// --- Approvals (two-person changes) ---------------------------------------------------------

/** Approval requests about one object (decoy or kill switch), newest first. */
export function useApprovalsFor(objectId: string, enabled: boolean) {
  // Who may file or decide no two-person request is refused the list: it is not asked for.
  const allowed = useAuth().decideOperation('listApprovals').allowed;
  return useApiQuery(
    'listApprovals',
    objectId
      ? { query: { q: `object_id:${quoteValue(objectId)}`, sort: '-requested_at', limit: 20 } }
      : null,
    { enabled: enabled && allowed, retry: false },
  );
}

/** How far back the decoy page looks for the last degraded answer. */
export const DEGRADED_LOOKBACK_MS = 30 * 24 * 3600_000;

/**
 * The last session of a decoy that received a degraded answer (docs/05 W5: the session that
 * most likely identified it), over the last 30 days.
 */
export function useLastDegradedSession(decoyId: string, enabled: boolean) {
  const clock = useClock();
  // Fixed while the page is open, so that the query does not change under it; no end, so that a
  // read made later still sees what came since.
  const [from] = useState(() => new Date(clock() - DEGRADED_LOOKBACK_MS).toISOString());
  return useApiQuery(
    'searchSessions',
    decoyId
      ? {
          query: {
            q: `decoy:${quoteValue(decoyId)} AND event.rshoney.response.fidelity:degraded`,
            sort: '-started_at',
            limit: 1,
            from,
          },
        }
      : null,
    { enabled },
  );
}

// --- Honeypot tags -------------------------------------------------------------------------

export function useHoneypotTags(search: ListSearch) {
  return useApiInfiniteList('listHoneypotTags', listArgs(search), { limit: FLEET_PAGE_SIZE });
}
export function useRecordHoneypotTag() {
  return useApiMutation('recordHoneypotTag');
}
export function useImportHoneypotTags() {
  return useApiMutation('importHoneypotTags');
}
export function useClearHoneypotTag() {
  return useApiMutation('clearHoneypotTag');
}
