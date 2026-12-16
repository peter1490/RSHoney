/**
 * Sharing data: every operation of the `sharing` API module, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import { useApiInfiniteList, useApiMutation, useApiQuery, useDownload, useExport } from '@/api';
import type {
  Candidate,
  FieldCatalog,
  NewAllowEntry,
  NewDisclosure,
  NewFeed,
  TwoPersonDecision,
} from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

export const SHARING_PAGE_SIZE = 100;

type SharingList = 'listFeeds' | 'listFeedEntries' | 'listAllowEntries' | 'listDisclosures';

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of a sharing list, as the API describes them. */
export function useSharingFields(operationId: SharingList) {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

export interface ListSearch {
  q: string;
  sort?: string;
}

export function useFeeds({ q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listFeeds',
    { query: { q: q || undefined, sort } },
    { limit: SHARING_PAGE_SIZE },
  );
}

/** One feed with its entry count, delivery state and two-person request. */
export function useFeed(id: string) {
  return useApiQuery('getFeed', id ? { path: { id } } : null);
}

export function useFeedEntries(feedId: string, { q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listFeedEntries',
    feedId ? { path: { id: feedId }, query: { q: q || undefined, sort } } : null,
    { limit: SHARING_PAGE_SIZE },
  );
}

/** Exports every entry of a feed matching the filter through the API. */
export function useFeedEntriesExport() {
  const run = useExport();
  return (feedId: string, search: ListSearch, format: 'csv' | 'jsonl') =>
    run(
      'listFeedEntries',
      { path: { id: feedId }, query: { q: search.q || undefined, sort: search.sort } },
      format,
      `feed-${feedId}`,
    );
}

export function useCreateFeed() {
  const m = useApiMutation('createFeed');
  return { ...m, create: (body: NewFeed) => m.mutateAsync({ body }) };
}

/**
 * Publishes candidates: the API answers 200 with each candidate accepted, merged or refused with
 * its guard-rail reason (protected range, allow-list, evidence…). Never retried.
 */
export function useAddFeedEntries() {
  const m = useApiMutation('addFeedEntries');
  return {
    ...m,
    submit: (feedId: string, entries: Candidate[]) =>
      m.mutateAsync({ path: { id: feedId }, body: { entries } }),
  };
}

/** The second person's decision on publishing a feed outside, with the tag read (`If-Match`). */
export function useDecideFeed() {
  const m = useApiMutation('decideFeedPublication');
  return {
    ...m,
    decide: (feed: { id: string; etag: string }, body: TwoPersonDecision) =>
      m.mutateAsync({ path: { id: feed.id }, body, ifMatch: feed.etag }),
  };
}

export function useAllowEntries({ q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listAllowEntries',
    { query: { q: q || undefined, sort } },
    { limit: SHARING_PAGE_SIZE },
  );
}

export function useCreateAllowEntry() {
  const m = useApiMutation('createAllowEntry');
  return { ...m, create: (body: NewAllowEntry) => m.mutateAsync({ body }) };
}

export function useDisclosures({ q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listDisclosures',
    { query: { q: q || undefined, sort } },
    { limit: SHARING_PAGE_SIZE },
  );
}

export function useDisclosure(id: string) {
  return useApiQuery('getDisclosure', id ? { path: { id } } : null);
}

/** Builds a disclosure package and files its two-person request (nothing is sent yet). */
export function useCreateDisclosure() {
  const m = useApiMutation('createDisclosure');
  return { ...m, create: (body: NewDisclosure) => m.mutateAsync({ body }) };
}

/** The second person's decision on a disclosure, with the tag read (`If-Match`). */
export function useDecideDisclosure() {
  const m = useApiMutation('decideDisclosure');
  return {
    ...m,
    decide: (d: { id: string; etag: string }, body: TwoPersonDecision) =>
      m.mutateAsync({ path: { id: d.id }, body, ifMatch: d.etag }),
  };
}

/**
 * Summaries of the sessions behind indicators, read through `searchSessions` (`id:"…" OR …`), to
 * build the evidence of a submission: when each was seen, how far it went, which vulnerabilities.
 */
export function useEvidenceSessions(ids: readonly string[]) {
  const q = ids
    .slice(0, 100)
    .map((id) => `id:"${id}"`)
    .join(' OR ');
  return useApiQuery('searchSessions', q ? { query: { q, limit: 100 } } : null, {
    staleTime: 60_000,
  });
}

/** Downloads one file of a package by its digest, only through `downloadObject`. */
export function usePackageFileDownload() {
  const download = useDownload();
  return (sha256: string, fileName: string) =>
    download('downloadObject', { path: { sha256 } }, fileName);
}
