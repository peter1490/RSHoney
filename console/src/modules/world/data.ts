/**
 * World builder data: every operation the world pages call, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import { useApiInfiniteList, useApiMutation, useApiQuery, useApiResource } from '@/api';
import type { FieldCatalog } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the world list (the API accepts up to 500). */
export const PAGE_SIZE = 100;

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of the world list, as the API describes them. */
export function useWorldFields() {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: 'listWorlds' } },
    { staleTime: Infinity },
  );
  const fields = useMemo(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

export function useWorlds({ q, sort }: { q: string; sort?: string }) {
  return useApiInfiniteList(
    'listWorlds',
    { query: { q: q || undefined, sort } },
    { limit: PAGE_SIZE },
  );
}

/** A world with its status (last check, content, personas) and its entity tag. */
export function useWorld(id: string) {
  return useApiResource('getWorld', id ? { path: { id } } : null);
}

export function useCreateWorld() {
  return useApiMutation('createWorld');
}

/** Replaces the definition, sending the tag read (`If-Match`). */
export function useReplaceWorld() {
  return useApiMutation('replaceWorld');
}

/** Runs the rules and the builder checker (recorded and audited; needs `data.read` only). */
export function useCheckWorld() {
  return useApiMutation('checkWorld');
}

/** Queues content generation (202: the job). */
export function useGenerateContent() {
  return useApiMutation('generateWorldContent');
}

/** A persona's fact sheet. Every read is audited: it is fetched once per visit. */
export function useFactSheet(id: string) {
  return useApiQuery('getPersonaFactSheet', id ? { path: { id } } : null, {
    staleTime: Infinity,
  });
}
