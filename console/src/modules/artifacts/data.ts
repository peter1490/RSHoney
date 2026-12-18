/**
 * Artifacts data: every operation of the `artifacts` API module, typed from the contract. Pages
 * import these hooks and never call the transport themselves. Sample bytes never reach the
 * console: the only way out is the encrypted archive the API builds, downloaded as an attachment
 * through `downloadObject` (`useDownloadHref`).
 */

import {
  rangeParams,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useDownloadHref,
} from '@/api';
import type { ArchiveRequest, ArtifactWithAnalysis, ShareRequest } from '@/api/schemas';
import type { ListSearch } from '@/investigation';

/** Rows per page (the API accepts up to 500). */
export const ARTIFACT_PAGE_SIZE = 100;

/** Artifacts matching a search (metadata only), paged by cursor. */
export function useArtifactSearch(search: ListSearch) {
  return useApiInfiniteList(
    'listArtifacts',
    {
      query: {
        q: search.q || undefined,
        sort: search.sort,
        ...(search.range ? rangeParams(search.range) : {}),
      },
    },
    { limit: ARTIFACT_PAGE_SIZE },
  );
}

/** The artifact page: hashes, analysis, sandbox, sightings, archives and shares. */
export function useArtifact(sha256: string) {
  return useApiQuery('getArtifact', sha256 ? { path: { sha256 } } : null);
}

/** Builds an encrypted archive (audited with the reason before the vault is read; 202). */
export function useCreateArchive() {
  const m = useApiMutation('createArtifactArchive');
  return {
    ...m,
    run: (sha256: string, body: ArchiveRequest) => m.mutateAsync({ path: { sha256 }, body }),
  };
}

/**
 * The established CTI partners of the sharing configuration (`listShareDestinations`): the
 * identifier `shareArtifact` takes, the most restrictive marking each accepts, whether it
 * accepts samples, and whether a CTI connector is configured at all. Configuration only.
 */
export function useShareDestinations(enabled = true) {
  return useApiQuery('listShareDestinations', {}, { enabled, staleTime: 5 * 60_000 });
}

/** Shares the artifact with an established CTI partner (`If-Match` with the artifact's tag). */
export function useShareArtifact() {
  const m = useApiMutation('shareArtifact');
  return {
    ...m,
    run: (artifact: ArtifactWithAnalysis, body: ShareRequest) =>
      m.mutateAsync({ path: { sha256: artifact.sha256 }, body, ifMatch: artifact.etag }),
  };
}

/**
 * Saves an archive as an attachment. The file name comes from the digests, never from a name the
 * attacker chose.
 */
export function useArchiveDownload() {
  const download = useDownloadHref();
  return (archive: { href: string; sha256: string; archive_sha256: string }) =>
    download(
      archive.href,
      `${archive.sha256.slice(0, 16)}-${archive.archive_sha256.slice(0, 8)}.zip`,
    );
}
