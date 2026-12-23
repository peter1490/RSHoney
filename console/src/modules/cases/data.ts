/**
 * Cases data: every operation of the `cases` API module, typed from the contract. Pages import
 * these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import {
  mayHaveBeenDone,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useDownload,
  useExport,
  useInvalidateModules,
} from '@/api';
import type {
  AddCaseItem,
  CaseView,
  FieldCatalog,
  NewCase,
  NewEvidenceExport,
  UpdateCase,
} from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the cases list. */
export const CASE_PAGE_SIZE = 100;

export interface CaseSearch {
  q: string;
  sort?: string;
}

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of `listCases`, as the API describes them. */
export function useCaseFields() {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: 'listCases' } },
    { staleTime: Infinity },
  );
  const fields = useMemo(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

/** Cases matching a filter, paged by cursor. */
export function useCaseList({ q, sort }: CaseSearch) {
  return useApiInfiniteList(
    'listCases',
    { query: { q: q || undefined, sort } },
    { limit: CASE_PAGE_SIZE },
  );
}

/** Open cases, for "attach to an existing case" pickers. */
export function useOpenCases(enabled: boolean) {
  return useApiQuery(
    'listCases',
    { query: { q: 'NOT status:closed', sort: '-updated_at', limit: 50 } },
    { enabled },
  );
}

/** Exports every case matching the filter through the API (audited, exported fields). */
export function useCaseExport() {
  const run = useExport();
  return (search: CaseSearch, format: 'csv' | 'jsonl') =>
    run('listCases', { query: { q: search.q || undefined, sort: search.sort } }, format, 'cases');
}

/** One case with its items and timeline; the body carries its entity tag. */
export function useCase(id: string) {
  return useApiQuery('getCase', id ? { path: { id } } : null);
}

/**
 * For a change that failed although it may have been made (a 503 after the record was written,
 * no answer at all): the cases are read again, so the page shows what the server holds.
 */
function useReadCasesAgain() {
  const invalidate = useInvalidateModules();
  return (error: unknown) => {
    if (mayHaveBeenDone(error)) void invalidate(['cases']);
  };
}

export function useCreateCase() {
  const m = useApiMutation('createCase');
  return { ...m, create: (body: NewCase) => m.mutateAsync({ body }) };
}

/** Changes a case, sending the revision read (`If-Match`): a 412 means someone changed it. */
export function useUpdateCase() {
  const m = useApiMutation('updateCase', { onError: useReadCasesAgain() });
  return {
    ...m,
    update: (c: Pick<CaseView, 'id' | 'etag'>, body: UpdateCase) =>
      m.mutateAsync({ path: { id: c.id }, body, ifMatch: c.etag }),
  };
}

/** Attaches an alert, session, artifact, token trip or note (201 with the case's new tag). */
export function useAddCaseItem() {
  const m = useApiMutation('addCaseItem', { onError: useReadCasesAgain() });
  return {
    ...m,
    add: (caseId: string, body: AddCaseItem) => m.mutateAsync({ path: { id: caseId }, body }),
  };
}

/** Puts a case on legal hold, or marks the stored files of a held one again. */
export function useHoldCase() {
  const m = useApiMutation('holdCase');
  return {
    ...m,
    hold: (caseId: string, reason: string) =>
      m.mutateAsync({ path: { id: caseId }, body: { reason } }),
  };
}

/** Asks a second administrator to lift a hold (`admin.legal_hold_release`). */
export function useRequestHoldRelease() {
  const m = useApiMutation('requestAdminChange');
  return {
    ...m,
    run: (caseId: string, reason: string) =>
      m.mutateAsync({
        body: {
          change: { kind: 'legal_hold_release', case_id: caseId },
          reason,
          expires_at: null,
        },
      }),
  };
}

/** Starts an evidence export (202 record: job, manifest once packaged). */
export function useExportCaseEvidence() {
  const m = useApiMutation('exportCaseEvidence');
  return {
    ...m,
    start: (caseId: string, body: NewEvidenceExport) =>
      m.mutateAsync({ path: { id: caseId }, body }),
  };
}

/** Every export of a case, newest first (`evidence.download`). */
export function useCaseEvidenceExports(caseId: string, enabled: boolean) {
  return useApiInfiniteList(
    'listCaseEvidenceExports',
    { path: { id: caseId } },
    { limit: CASE_PAGE_SIZE, enabled },
  );
}

/** One evidence export with its manifest (an audited sensitive read: only when shown). */
export function useCaseEvidenceExport(caseId: string, exportId: string | null, enabled: boolean) {
  return useApiQuery(
    'getCaseEvidenceExport',
    exportId ? { path: { id: caseId, export_id: exportId } } : null,
    { enabled },
  );
}

/** Two-way synchronisation with the external case tool (202 with the remote state). */
export function useSyncCase() {
  const m = useApiMutation('syncCase');
  return { ...m, sync: (caseId: string) => m.mutateAsync({ path: { id: caseId } }) };
}

/** Downloads one file of a package by its digest, only through `downloadObject`. */
export function usePackageFileDownload() {
  const download = useDownload();
  return (sha256: string, fileName: string) =>
    download('downloadObject', { path: { sha256 } }, fileName);
}
