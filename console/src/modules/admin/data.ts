/**
 * Administration data: every operation of the `admin` and `approvals` API modules the pages
 * call, typed from the contract. Pages import these hooks and never call the transport.
 */

import {
  rangeParams,
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useExport,
  mayHaveBeenDone,
  useInvalidateModules,
  useSecretMutation,
} from '@/api';
import type { OperationId } from '@/api/contract';
import { useAuth } from '@/auth';
import { quoteValue } from '@/lib/query';
import type {
  AdminChange,
  IntegrationSpec,
  Licence,
  NewApiKey,
  NewApproval,
  NewBackup,
  NewGrant,
  RebuildRollups,
  RetentionSettings,
} from '@/api/schemas';

/** Rows per page of the administration lists (the API accepts up to 500). */
export const ADMIN_PAGE_SIZE = 100;

export interface ListArgs {
  q?: string;
  sort?: string;
  range?: { from: number; to: number } | null;
}

const listQuery = ({ q, sort, range }: ListArgs) => ({
  q: q || undefined,
  sort: sort || undefined,
  ...(range ? rangeParams(range) : {}),
});

/**
 * The arguments of a list the caller's roles may read, otherwise null: it is not asked for (the
 * page says why, behind its `Gate`) rather than asked and refused.
 */
function useReadable<A>(operation: OperationId, args: A): A | null {
  return useAuth().decideOperation(operation).allowed ? args : null;
}

// --- Approvals (two-person changes) --------------------------------------------------------

export function useApprovals(args: ListArgs, enabled = true) {
  return useApiInfiniteList(
    'listApprovals',
    { query: listQuery(args) },
    { limit: ADMIN_PAGE_SIZE, enabled },
  );
}

export function useApproval(id: string) {
  return useApiQuery('getApproval', id ? { path: { id } } : null);
}

/**
 * A request read again now, whatever is cached, and followed until its execution has ended: for
 * when something else says that it moved on.
 */
export function useApprovalAgain(id: string) {
  return useApiQuery(
    'getApproval',
    { path: { id } },
    {
      refetchOnMount: 'always',
      refetchInterval: (query) => {
        const status = query.state.data?.body.effective_status;
        return status === 'executed' || status === 'failed' ? false : 5_000;
      },
    },
  );
}

export function useCreateApproval() {
  const m = useApiMutation('createApproval');
  return { ...m, run: (body: NewApproval) => m.mutateAsync({ body }) };
}

/** Approve, reject, cancel and execute one request. Each is one call per user action. */
export function useApprovalDecisions(id: string) {
  const approve = useApiMutation('approveApproval');
  const reject = useApiMutation('rejectApproval');
  const cancel = useApiMutation('cancelApproval');
  // A lifted legal hold changes a case, which belongs to another module's reads.
  const execute = useApiMutation('executeApproval', { invalidates: ['approvals', 'cases'] });
  return {
    pending: approve.isPending || reject.isPending || cancel.isPending || execute.isPending,
    approve: (comment?: string) =>
      approve.mutateAsync({ path: { id }, body: { comment: comment || null } }),
    reject: (comment: string) => reject.mutateAsync({ path: { id }, body: { comment } }),
    cancel: () => cancel.mutateAsync({ path: { id } }),
    execute: () => execute.mutateAsync({ path: { id } }),
  };
}

// --- Administrative changes ------------------------------------------------------------------

export function useAdminChanges(args: ListArgs, enabled = true) {
  return useApiInfiniteList(
    'listAdminChanges',
    { query: listQuery(args) },
    { limit: ADMIN_PAGE_SIZE, enabled },
  );
}

/** The case a legal hold release is about. */
export function useCaseOfChange(id: string) {
  return useApiQuery('getCase', id ? { path: { id } } : null);
}

export function useAdminChange(id: string) {
  return useApiQuery('getAdminChange', id ? { path: { id } } : null);
}

export function useRequestAdminChange() {
  const m = useApiMutation('requestAdminChange');
  return {
    ...m,
    run: (change: AdminChange, reason: string, expiresAt?: string | null) =>
      m.mutateAsync({ body: { change, reason, expires_at: expiresAt ?? null } }),
  };
}

export function useAdminChangeDecisions(id: string) {
  const approve = useApiMutation('approveAdminChange');
  const reject = useApiMutation('rejectAdminChange');
  const cancel = useApiMutation('cancelAdminChange');
  // A release changes a case, which belongs to another module's reads.
  const execute = useApiMutation('executeAdminChange', { invalidates: ['admin', 'cases'] });
  return {
    pending: approve.isPending || reject.isPending || cancel.isPending || execute.isPending,
    approve: (comment?: string) =>
      approve.mutateAsync({ path: { id }, body: { comment: comment || null } }),
    reject: (comment: string) => reject.mutateAsync({ path: { id }, body: { comment } }),
    cancel: () => cancel.mutateAsync({ path: { id } }),
    execute: () => execute.mutateAsync({ path: { id } }),
  };
}

// --- API keys ----------------------------------------------------------------------------------

export function useApiKeys(args: ListArgs) {
  const readable = useReadable('listApiKeys', { query: listQuery(args) });
  return useApiInfiniteList('listApiKeys', readable, { limit: ADMIN_PAGE_SIZE });
}

export function useApiKey(id: string) {
  return useApiQuery('getApiKey', id ? { path: { id } } : null);
}

/**
 * Creates a key. The answer carries the token, shown once: it stays in the calling component's
 * memory (`useSecretMutation`), never in the query cache, and is dropped on navigation.
 */
/**
 * Creates a key through `useSecretMutation`: the token stays in the calling component's memory.
 * The key list is refetched afterwards (a secret mutation invalidates nothing by itself).
 */
export function useCreateApiKey() {
  const m = useSecretMutation('createApiKey');
  const invalidate = useInvalidateModules();
  return {
    ...m,
    create: async (body: NewApiKey) => {
      const r = await m.reveal({ body });
      void invalidate(['admin']);
      return r;
    },
  };
}

export function useRevokeApiKey() {
  const m = useApiMutation('revokeApiKey');
  return {
    ...m,
    run: (id: string, etag: string) => m.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Audit log ---------------------------------------------------------------------------------

export function useAuditRecords(args: ListArgs, enabled = true) {
  return useApiInfiniteList(
    'listAuditRecords',
    { query: listQuery(args) },
    { limit: ADMIN_PAGE_SIZE, enabled },
  );
}

export function useAuditRecord(id: string) {
  return useApiQuery('getAuditRecord', id ? { path: { id } } : null);
}

/** Exports every matching audit record through the API (the export is itself audited). */
export function useAuditExport() {
  const run = useExport();
  return (args: ListArgs, format: 'csv' | 'jsonl') =>
    run('listAuditRecords', { query: listQuery(args) }, format, 'audit-log');
}

// --- Named grants ------------------------------------------------------------------------------

export function useGrants(args: ListArgs) {
  const readable = useReadable('listGrants', { query: listQuery(args) });
  return useApiInfiniteList('listGrants', readable, { limit: ADMIN_PAGE_SIZE });
}

export function useGrant(id: string) {
  return useApiQuery('getGrant', id ? { path: { id } } : null);
}

export function useCreateGrant() {
  const m = useApiMutation('createGrant');
  return { ...m, run: (body: NewGrant) => m.mutateAsync({ body }) };
}

export function useRevokeGrant() {
  const m = useApiMutation('revokeGrant');
  return {
    ...m,
    run: (id: string, etag: string) => m.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Integrations ------------------------------------------------------------------------------

export function useIntegrations(args: ListArgs) {
  const readable = useReadable('listIntegrations', { query: listQuery(args) });
  return useApiInfiniteList('listIntegrations', readable, { limit: ADMIN_PAGE_SIZE });
}

export function useIntegration(id: string) {
  return useApiQuery('getIntegration', id ? { path: { id } } : null);
}

export function useCreateIntegration() {
  const m = useApiMutation('createIntegration');
  return { ...m, run: (body: IntegrationSpec) => m.mutateAsync({ body }) };
}

/** Replaces an integration, sending the revision read (`If-Match`): a 412 means it changed. */
export function useReplaceIntegration() {
  const m = useApiMutation('replaceIntegration');
  return {
    ...m,
    run: (id: string, etag: string, body: IntegrationSpec) =>
      m.mutateAsync({ path: { id }, ifMatch: etag, body }),
  };
}

export function useDeleteIntegration() {
  const m = useApiMutation('deleteIntegration');
  return {
    ...m,
    run: (id: string, etag: string) => m.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

/** Sends the audit log to one destination again from its first record. */
export function useResetAuditForwarding() {
  const invalidate = useInvalidateModules();
  const m = useApiMutation('resetAuditForwarding', {
    // The reset may have been made although the answer was a failure: read the status again.
    onError: (error) => {
      if (mayHaveBeenDone(error)) void invalidate(['admin']);
    },
  });
  return {
    ...m,
    run: (id: string, reason: string, acceptBreakAt: number | null) =>
      m.mutateAsync({ path: { id }, body: { reason, accept_break_at: acceptBreakAt } }),
  };
}

/** The audit records of the resets of one destination: who accepted a break, when and why. */
export function useBreakRecords(id: string, enabled: boolean) {
  return useApiQuery(
    'listAuditRecords',
    {
      query: {
        q: `action:"integrations.audit_forwarding.reset" AND object_id:${quoteValue(id)}`,
        limit: 200,
      },
    },
    { enabled },
  );
}

// --- Retention and single sign-on ----------------------------------------------------------

export function useRetention(enabled = true) {
  return useApiQuery('getRetention', undefined, { enabled });
}

/** What a pass under `settings` would delete now; `null` asks nothing. Never from a cache. */
export function useRetentionPreview(settings: RetentionSettings | null) {
  return useApiQuery(
    'previewRetention',
    settings
      ? {
          query: {
            events_total_days: settings.events_total_days,
            // Absent keeps the one in force: the server cannot count "not set".
            internal_events_days: settings.internal_events_days ?? undefined,
            credentials_days: settings.credentials_days,
            captures_days: settings.captures_days,
            case_legal_days: settings.case_legal_days,
          },
        }
      : null,
    { staleTime: 0, gcTime: 0 },
  );
}

export function useReplaceRetention() {
  const m = useApiMutation('replaceRetention');
  return {
    ...m,
    run: (etag: string, body: RetentionSettings) => m.mutateAsync({ ifMatch: etag, body }),
  };
}

export function useSsoSettings(enabled = true) {
  return useApiQuery('getSsoSettings', undefined, { enabled });
}

// --- Licence register --------------------------------------------------------------------------

export function useLicences(args: ListArgs) {
  const readable = useReadable('listLicences', { query: listQuery(args) });
  return useApiInfiniteList('listLicences', readable, { limit: ADMIN_PAGE_SIZE });
}

export function useLicence(id: string) {
  return useApiQuery('getLicence', id ? { path: { id } } : null);
}

export function useAddLicence() {
  const m = useApiMutation('addLicence');
  return { ...m, run: (body: Licence) => m.mutateAsync({ body }) };
}

export function useReplaceLicence() {
  const m = useApiMutation('replaceLicence');
  return {
    ...m,
    run: (id: string, etag: string, body: Licence) =>
      m.mutateAsync({ path: { id }, ifMatch: etag, body }),
  };
}

export function useDeleteLicence() {
  const m = useApiMutation('deleteLicence');
  return {
    ...m,
    run: (id: string, etag: string) => m.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Backups -----------------------------------------------------------------------------------

export function useBackups(args: ListArgs) {
  const readable = useReadable('listBackups', { query: listQuery(args) });
  return useApiInfiniteList('listBackups', readable, { limit: ADMIN_PAGE_SIZE });
}

export function useBackup(id: string) {
  return useApiQuery('getBackup', id ? { path: { id } } : null);
}

/** Starts a backup: the API answers 202 with the record of the queued work. */
export function useStartBackup() {
  const m = useApiMutation('startBackup');
  return { ...m, run: (body: NewBackup) => m.mutateAsync({ body }) };
}

// --- Role matrix and maintenance ---------------------------------------------------------------

/** The role matrix as the server applies it. */
export function useRoleMatrix() {
  return useApiQuery('getRoleMatrix', {});
}

/** Quarantined events asked for in one page (the API answers no more pages). */
export const QUARANTINE_SHOWN = 100;

export function useQuarantines(code: string, enabled = true) {
  return useApiQuery(
    'listQuarantines',
    enabled ? { query: { code: code || undefined, limit: QUARANTINE_SHOWN } } : null,
    // Keeps the reason codes on screen while another reason loads.
    { keepPrevious: true },
  );
}

export function useRebuildRollups() {
  const m = useApiMutation('rebuildRollups');
  return { ...m, run: (body: RebuildRollups) => m.mutateAsync({ body }) };
}

export function useResealSecrets() {
  const m = useApiMutation('resealSecrets');
  return { ...m, run: () => m.mutateAsync({}) };
}
