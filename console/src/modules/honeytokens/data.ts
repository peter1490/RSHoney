/**
 * Honeytokens data: every operation the honeytokens pages call, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 *
 * The token value comes from two operations only, `createHoneytoken` and `revealHoneytokenValue`,
 * and both go through `useSecretMutation`: the value lives in the calling component's memory,
 * never in the query or mutation cache, and is dropped on navigation.
 */

import { useMemo } from 'react';
import {
  rangeParams,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useExport,
  useSecretMutation,
} from '@/api';
import type { FieldCatalog } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';
import { quoteValue } from '@/lib/query';

/** Rows per page of the honeytoken lists (the API accepts up to 500). */
export const PAGE_SIZE = 100;

export interface ListArgs {
  q: string;
  sort?: string;
}

export interface TripArgs extends ListArgs {
  /** The console's time range (trips are bounded by it; tokens are not). */
  range?: { from: number; to: number };
}

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of a list, as the API describes them (`getListFields`). */
export function useListFields(operationId: 'listHoneytokens' | 'listTokenTrips') {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo(() => toDescriptors(q.data), [q.data]);
  /** Closed values of an enumeration field (`kind`, `state`…), as the API publishes them. */
  const valuesOf = (name: string): string[] =>
    q.data?.fields.find((f) => f.name === name)?.values ?? [];
  return { ...q, fields, valuesOf };
}

/** `field:value`, the value quoted with the grammar's helper. */
export function match(field: string, value: string): string {
  return `${field}:${quoteValue(value)}`;
}

/** Combines filters with AND; each part is parenthesised so an OR inside stays inside. */
export function allOf(...parts: (string | null | undefined)[]): string {
  const kept = parts.filter((p): p is string => !!p && p.trim() !== '');
  return kept.length <= 1 ? (kept[0] ?? '') : kept.map((p) => `(${p})`).join(' AND ');
}

/** Honeytokens (never with their value). */
export function useHoneytokens({ q, sort }: ListArgs) {
  return useApiInfiniteList(
    'listHoneytokens',
    { query: { q: q || undefined, sort } },
    { limit: PAGE_SIZE },
  );
}

/** Trips of every token, in the time range when one is given. */
export function useTrips({ q, sort, range }: TripArgs) {
  return useApiInfiniteList(
    'listTokenTrips',
    { query: { q: q || undefined, sort, ...(range ? rangeParams(range) : {}) } },
    { limit: PAGE_SIZE },
  );
}

/** Exports the trips matching a query through the API (audited, exported fields). */
export function useTripExport() {
  const run = useExport();
  return (args: TripArgs, format: 'csv' | 'jsonl') =>
    run(
      'listTokenTrips',
      {
        query: {
          q: args.q || undefined,
          sort: args.sort,
          ...(args.range ? rangeParams(args.range) : {}),
        },
      },
      format,
      'honeytoken-trips',
    );
}

/** What the minter can mint: the kinds offered at creation come from here, never hard-coded. */
export function useTokenDescriptors() {
  return useApiQuery('listTokenDescriptors', {}, { staleTime: Infinity });
}

/** One token with its placements and its entity tag (for `updateHoneytoken`). */
export function useHoneytoken(id: string) {
  return useApiResource('getHoneytoken', id ? { path: { id } } : null);
}

/** Every trip of one token, whatever the time range. */
export function useTokenTrips(id: string) {
  return useApiInfiniteList(
    'listTokenTrips',
    id ? { query: { q: match('token', id), sort: '-at' } } : null,
    { limit: PAGE_SIZE },
  );
}

/** The path of a token from where it was taken to where it was used. */
export function useTokenGraph(id: string) {
  return useApiQuery('getHoneytokenGraph', id ? { path: { id } } : null);
}

/** Edits name, description, campaign, tags or state, sending the tag read (`If-Match`). */
export function useUpdateHoneytoken() {
  return useApiMutation('updateHoneytoken');
}

/** Creates a token: the answer carries the value once (memory only). */
export function useCreateHoneytoken() {
  return useSecretMutation('createHoneytoken');
}

/** Reveals a value, with a reason the API audits before opening it (memory only). */
export function useRevealValue() {
  return useSecretMutation('revealHoneytokenValue');
}

/** Decoys a placement can name (fleet module, read only). */
export function useDecoyChoices(enabled: boolean) {
  return useApiQuery('listDecoys', enabled ? { query: { sort: 'name', limit: 200 } } : null, {
    staleTime: 60_000,
  });
}
