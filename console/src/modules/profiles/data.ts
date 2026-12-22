/**
 * Profile studio data: every operation the profiles pages call, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 *
 * Two reads belong to the fleet API module: `getProfileVersion` (the entity tag a promotion must
 * send) and `listDecoys` (the decoys bound to a profile, with the tag a vuln-pack change must
 * send). The profiles operations do not carry those tags.
 */

import { useMemo } from 'react';
import {
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useExport,
  useForgetNotConfigured,
  outcomeUnknown,
  useInvalidateModules,
  useSecretMutation,
} from '@/api';
import type { FieldCatalog, NewLabWorker, ProfileRef } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';
import { quoteValue } from '@/lib/query';

/** Rows per page of the studio lists (the API accepts up to 500). */
export const STUDIO_PAGE_SIZE = 100;

export interface ListArgs {
  q: string;
  sort?: string;
}

type StudioList = 'listProfiles' | 'listMisses' | 'listCorpora' | 'listLabJobs' | 'listLabWorkers';

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of a studio list, as the API describes them (`getListFields`). */
export function useStudioFields(operationId: StudioList) {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

/** A query matching any of the values of a field (values quoted with the grammar's helper). */
export function anyOf(field: string, values: Iterable<string>): string {
  return [...new Set(values)].map((v) => `${field}:${quoteValue(v)}`).join(' OR ');
}

/** Combines filters with AND; each part is parenthesised so an OR inside stays inside. */
export function allOf(...parts: (string | null | undefined)[]): string {
  const kept = parts.filter((p): p is string => !!p && p.trim() !== '');
  return kept.length <= 1 ? (kept[0] ?? '') : kept.map((p) => `(${p})`).join(' AND ');
}

/** Profiles with their versions, channels, signature and gate state (registry view). */
export function useProfiles({ q, sort }: ListArgs) {
  return useApiInfiniteList(
    'listProfiles',
    { query: { q: q || undefined, sort } },
    { limit: STUDIO_PAGE_SIZE },
  );
}

/** One profile's registry row (versions, decoys bound, open misses). */
export function useProfileSummary(name: string) {
  const q = useApiQuery(
    'listProfiles',
    name ? { query: { q: `name:${quoteValue(name)}`, limit: 1 } } : null,
  );
  return { ...q, profile: q.data?.items.find((p) => p.name === name) ?? null };
}

/** Fidelity scorecard of every version of a profile (or of one version). */
export function useScorecard(name: string) {
  return useApiQuery('getFidelityScorecard', name ? { path: { name } } : null);
}

export interface DiffArgs {
  version?: string;
  probe?: string;
  failedOnly: boolean;
}

/** Reference bytes beside decoy bytes, per probe (the lab's latest diff of a version). */
export function useProfileDiff(name: string, { version, probe, failedOnly }: DiffArgs) {
  return useApiQuery(
    'getProfileDiff',
    name
      ? {
          path: { name },
          query: {
            version: version || undefined,
            probe: probe || undefined,
            failed_only: failedOnly || undefined,
            limit: 500,
          },
        }
      : null,
    { keepPrevious: true },
  );
}

/** Probe corpora published by the lab. */
export function useCorpora({ q, sort }: ListArgs) {
  return useApiInfiniteList(
    'listCorpora',
    { query: { q: q || undefined, sort } },
    { limit: STUDIO_PAGE_SIZE },
  );
}

/** The miss queue: requests that had no exact answer. */
export function useMisses({ q, sort }: ListArgs) {
  return useApiInfiniteList(
    'listMisses',
    { query: { q: q || undefined, sort } },
    { limit: STUDIO_PAGE_SIZE },
  );
}

/**
 * One miss with its current entity tag. The API has no `getMiss`: the miss is read from the
 * queue by identifier, which also returns its `etag` for `closeMiss`.
 */
export function useMiss(id: string) {
  const q = useApiQuery(
    'listMisses',
    id ? { query: { q: `id:${quoteValue(id)}`, limit: 1 } } : null,
  );
  return { ...q, miss: q.data?.items.find((m) => m.id === id) ?? null };
}

/** Exports every miss matching the queue's query through the API (audited, exported fields). */
export function useMissExport() {
  const run = useExport();
  return (args: ListArgs, format: 'csv' | 'jsonl') =>
    run('listMisses', { query: { q: args.q || undefined, sort: args.sort } }, format, 'misses');
}

/** Queues a lab replay of a miss (202: the job and the miss after the change). Never retried. */
export function useReplayMiss() {
  return useApiMutation('replayMiss');
}

/** Closes a miss, sending the revision read (`If-Match`). */
export function useCloseMiss() {
  return useApiMutation('closeMiss');
}

/**
 * A registered profile version with its entity tag (fleet module). Read just before a promotion
 * so the request names the revision the gate result was shown for.
 */
export function useProfileVersion(key: ProfileRef | null) {
  return useApiResource('getProfileVersion', key ? { path: { id: key } } : null, {
    staleTime: 0,
  });
}

/** Promotes a version, requests a gate override (202) or executes one (second person). */
export function usePromote() {
  return useApiMutation('promoteProfileVersion', { invalidates: ['profiles', 'fleet'] });
}

/** Decoys bound to any of the given profile versions (fleet module), with their entity tags. */
export function useBoundDecoys(refs: readonly ProfileRef[]) {
  const q = refs.length > 0 ? anyOf('profile', refs) : '';
  return useApiQuery('listDecoys', q ? { query: { q, sort: 'name', limit: 200 } } : null);
}

/** Sets the vuln packs of a decoy's bindings (changes what the decoy answers). */
export function useSetVulnPacks() {
  return useApiMutation('setDecoyVulnPacks', { invalidates: ['profiles', 'fleet'] });
}

// --- Fidelity lab --------------------------------------------------------------------------

/** How often the lab's queue is read again: jobs move without the console being told. */
const LAB_REFRESH_MS = 15_000;

/** The lab's queue: open and finished jobs. */
export function useLabJobs({ q, sort }: ListArgs) {
  return useApiInfiniteList(
    'listLabJobs',
    { query: { q: q || undefined, sort } },
    { limit: STUDIO_PAGE_SIZE, refetchInterval: LAB_REFRESH_MS },
  );
}

/** One job, read from the queue by identifier. */
export function useLabJob(id: string) {
  const q = useApiQuery(
    'listLabJobs',
    id ? { query: { q: `id:${quoteValue(id)}`, limit: 1 } } : null,
    // As often as the list, so the open job never says less than its row.
    { refetchInterval: LAB_REFRESH_MS },
  );
  return { ...q, job: q.data?.items.find((j) => j.id === id) ?? null };
}

/** Ends a waiting or held job (204). What waited for it then says it was cancelled. */
export function useCancelLabJob() {
  return useApiMutation('cancelLabJob', { invalidates: ['profiles', 'sessions'] });
}

/** Asks the lab to score a version or check it for drift (202: a job that waits). */
export function useCreateMeasurement() {
  return useApiMutation('createProfileLabJob');
}

/** Removes a probe set, or one version of it (204). */
export function useDeleteCorpusSet() {
  return useApiMutation('deleteCorpusSet');
}

/** The lab workers' keys (`admin.manage`), newest first. */
export function useLabWorkers(enabled: boolean) {
  return useApiInfiniteList(
    'listLabWorkers',
    { query: { sort: '-created_at' } },
    { limit: STUDIO_PAGE_SIZE, enabled },
  );
}

/** What the server refuses while no worker key is valid. */
const NEEDS_A_WORKER = ['replayMiss', 'createProfileLabJob', 'runSessionAction:replay_in_lab'];

/** Creates a worker key. The token stays in the caller's memory only. */
export function useCreateLabWorker() {
  const m = useSecretMutation('createLabWorker');
  const invalidate = useInvalidateModules();
  const forget = useForgetNotConfigured();
  return {
    ...m,
    create: async (body: NewLabWorker) => {
      try {
        const r = await m.reveal({ body });
        // With a valid key the server takes lab jobs again: offer those actions again.
        forget(NEEDS_A_WORKER);
        void invalidate(['profiles']);
        return r;
      } catch (err) {
        // The answer was lost, not necessarily the key: read the table again to see it.
        if (outcomeUnknown(err)) void invalidate(['profiles']);
        throw err;
      }
    },
  };
}

/** Revokes a worker key (204). */
export function useRevokeLabWorker() {
  return useApiMutation('revokeLabWorker');
}
