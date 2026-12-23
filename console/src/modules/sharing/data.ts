/**
 * Sharing data: every operation of the `sharing` API module, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import {
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useDownload,
  useExport,
  useInvalidateModules,
  useSecretMutation,
} from '@/api';
import type {
  AllowPatch,
  Candidate,
  EntryPatch,
  FeedPatch,
  FieldCatalog,
  NewAllowEntry,
  NewDisclosure,
  NewFeed,
  NewFeedKey,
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

/** Changes a feed with the tag read (`If-Match`). */
export function useUpdateFeed() {
  const m = useApiMutation('updateFeed');
  return {
    ...m,
    save: (feed: { id: string; etag: string }, body: FeedPatch) =>
      m.mutateAsync({ path: { id: feed.id }, body, ifMatch: feed.etag }),
  };
}

export function useDeleteFeed() {
  const m = useApiMutation('deleteFeed');
  return {
    ...m,
    remove: (feed: { id: string; etag: string }) =>
      m.mutateAsync({ path: { id: feed.id }, ifMatch: feed.etag }),
  };
}

/** One entry as it is now, with the tag a change of it sends. */
export function useFeedEntry(feedId: string, key: string | null) {
  return useApiResource(
    'getFeedEntry',
    key === null ? null : { path: { id: feedId }, query: { key } },
  );
}

export function useUpdateFeedEntry() {
  const m = useApiMutation('updateFeedEntry');
  return {
    ...m,
    save: (feedId: string, key: string, body: EntryPatch, etag: string) =>
      m.mutateAsync({ path: { id: feedId }, query: { key }, body, ifMatch: etag }),
  };
}

export function useWithdrawEntries() {
  const m = useApiMutation('withdrawFeedEntries');
  return {
    ...m,
    withdraw: (feedId: string, keys: string[], reason: string) =>
      m.mutateAsync({ path: { id: feedId }, body: { keys, reason } }),
  };
}

export function useFeedKeys(feedId: string, enabled: boolean) {
  return useApiInfiniteList(
    'listFeedKeys',
    { path: { id: feedId } },
    { limit: SHARING_PAGE_SIZE, enabled },
  );
}

/**
 * Creates a feed key. The token is shown once: it stays in the calling component's memory
 * (`useSecretMutation`), never in the query cache.
 */
export function useCreateFeedKey() {
  const m = useSecretMutation('createFeedKey');
  const invalidate = useInvalidateModules();
  return {
    ...m,
    create: async (feedId: string, body: NewFeedKey) => {
      const r = await m.reveal({ path: { id: feedId }, body });
      void invalidate(['sharing']);
      return r;
    },
  };
}

export function useRevokeFeedKey() {
  const m = useApiMutation('revokeFeedKey');
  return {
    ...m,
    revoke: (feedId: string, key: string) => m.mutateAsync({ path: { id: feedId, key } }),
  };
}

export function useUpdateAllowEntry() {
  const m = useApiMutation('updateAllowEntry');
  return {
    ...m,
    save: (entry: { id: string; etag: string }, body: AllowPatch) =>
      m.mutateAsync({ path: { id: entry.id }, body, ifMatch: entry.etag }),
  };
}

export function useDeleteAllowEntry() {
  const m = useApiMutation('deleteAllowEntry');
  return {
    ...m,
    remove: (entry: { id: string; etag: string }) =>
      m.mutateAsync({ path: { id: entry.id }, ifMatch: entry.etag }),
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

// --- What the workers cannot read ------------------------------------------------------------

/**
 * Why the workers hold values back from their feeds (`refused`, on every entry and feed). Read
 * from the lists as a whole and not from the rows on screen: those say nothing once a query
 * matches none or the last entry is removed. One row is enough; the feeds are read only when the
 * allow-list is empty.
 */
export function useListsRefusal(): string | null {
  const args = { query: { limit: 1 } };
  const live = { staleTime: 0, refetchInterval: 15_000 };
  const entries = useApiQuery('listAllowEntries', args, live);
  const feeds = useApiQuery('listFeeds', args, {
    ...live,
    enabled: entries.data?.items.length === 0,
  });
  return entries.data?.items[0]?.refused ?? feeds.data?.items[0]?.refused ?? null;
}
