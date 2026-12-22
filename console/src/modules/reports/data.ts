/**
 * Reports data: every operation of the `reports` API module, typed from the contract. Pages
 * import these hooks and never call the transport themselves.
 */

import { useMemo } from 'react';
import { useApiInfiniteList, useApiMutation, useApiQuery, useDownload } from '@/api';
import type { FieldCatalog, NewReport, NewReportSchedule } from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

export const REPORTS_PAGE_SIZE = 100;
/** How often a page waiting for a rendering asks again, ms. */
export const RENDER_POLL_MS = 5_000;

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of a reports list, as the API describes them. */
export function useReportFields(operationId: 'listReports' | 'listReportSchedules') {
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

export function useReports({ q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listReports',
    { query: { q: q || undefined, sort } },
    { limit: REPORTS_PAGE_SIZE },
  );
}

/**
 * One report and the state of its rendering. While the job is queued or running the page asks
 * again every `RENDER_POLL_MS` (and on "Check again").
 */
export function useReport(id: string, poll: boolean) {
  return useApiQuery('getReport', id ? { path: { id } } : null, {
    refetchInterval: poll ? RENDER_POLL_MS : false,
  });
}

/** Requests a report: the API answers 202 with the report and its queued rendering job. */
export function useCreateReport() {
  const m = useApiMutation('createReport');
  return { ...m, create: (body: NewReport) => m.mutateAsync({ body }) };
}

export function useSchedules({ q, sort }: ListSearch) {
  return useApiInfiniteList(
    'listReportSchedules',
    { query: { q: q || undefined, sort } },
    { limit: REPORTS_PAGE_SIZE },
  );
}

export function useReplaceSchedule() {
  const m = useApiMutation('replaceReportSchedule');
  return {
    ...m,
    replace: (s: { id: string; etag: string }, body: NewReportSchedule) =>
      m.mutateAsync({ path: { id: s.id }, body, ifMatch: s.etag }),
  };
}

export function useDeleteSchedule() {
  const m = useApiMutation('deleteReportSchedule');
  return {
    ...m,
    remove: (s: { id: string; etag: string }) =>
      m.mutateAsync({ path: { id: s.id }, ifMatch: s.etag }),
  };
}

export function useCreateSchedule() {
  const m = useApiMutation('createReportSchedule');
  return { ...m, create: (body: NewReportSchedule) => m.mutateAsync({ body }) };
}

/**
 * Saves a rendered report by its digest through `downloadObject` (as an attachment, never opened
 * in the console): `ReportOutput.sha256` is the object the API serves at
 * `/api/v1/objects/{sha256}`, whatever the format (HTML, Markdown, JSON, PDF).
 */
export function useReportDownload() {
  const download = useDownload();
  return (sha256: string, fileName: string) =>
    download('downloadObject', { path: { sha256 } }, fileName);
}
