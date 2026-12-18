/**
 * Downloads and exports. Evidence (packet captures, key logs, encrypted sample archives,
 * evidence packages) leaves the API only through its download operations, fetched with the
 * session's credentials and saved as an attachment (`application/octet-stream`, sanitised name).
 * Nothing here opens, previews or renders a file, and no captured bytes held by a page (replay
 * frames) can be saved through it: `saveFile` is only reachable from `useDownload` and
 * `useExport`.
 */

import { useCallback } from 'react';
import { safeFileName } from '@/lib/export';
import {
  resolveHref,
  type CallArgs,
  type DownloadOperationId,
  type ListOperationId,
  type OperationId,
} from './contract';
import { useTransport } from './TransportProvider';

/** Saves a file as an attachment. Never navigates to it, never opens it. */
function saveFile(blob: Blob, fileName: string): void {
  const inert = new Blob([blob], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(inert);
  const a = document.createElement('a');
  a.href = url;
  a.download = safeFileName(fileName);
  a.rel = 'noopener noreferrer';
  a.style.display = 'none';
  document.body.appendChild(a);
  try {
    a.click();
  } finally {
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

/** Downloads the result of a download operation (e.g. `downloadObject`) and saves it. */
export function useDownload() {
  const transport = useTransport();
  return useCallback(
    async <I extends DownloadOperationId>(id: I, args: CallArgs<I>, fileName: string) => {
      const file = await transport.fetchFile(id, args, 'application/octet-stream');
      saveFile(file.blob, fileName);
    },
    [transport],
  );
}

/**
 * Downloads an API `href` (as found in evidence links and archive records) when it names a
 * download operation of the contract; anything else is refused.
 */
export function useDownloadHref() {
  const download = useDownload();
  return useCallback(
    async (href: string, fileName: string) => {
      const target = resolveHref(href);
      if (!target || target.id !== 'downloadObject')
        throw new Error('This link is not a download of the API');
      await download('downloadObject', { path: { sha256: target.path.sha256 ?? '' } }, fileName);
    },
    [download],
  );
}

/**
 * Exports every row of a list operation matching `args` through the API (`format=csv` or
 * `jsonl`): the export is audited server-side and uses the catalog's exported fields.
 */
export function useExport() {
  const transport = useTransport();
  return useCallback(
    async <I extends ListOperationId>(
      id: I,
      args: CallArgs<I>,
      format: 'csv' | 'jsonl',
      baseName: string,
    ) => {
      const a = args as { query?: Record<string, unknown> };
      const rest = { ...a, query: { ...(a.query ?? {}), cursor: undefined, limit: undefined } };
      const file = await transport.fetchFile(
        id as OperationId,
        rest as CallArgs<OperationId>,
        format === 'csv' ? 'text/csv' : 'application/x-ndjson',
      );
      saveFile(file.blob, `${baseName}.${format}`);
    },
    [transport],
  );
}
