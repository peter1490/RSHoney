/**
 * Detection & alerting data: every operation of the `detection` API module, typed from the
 * contract. Pages import these hooks and never call the transport themselves.
 *
 * Changes send the entity tag read (`If-Match`); a 412 means the object changed meanwhile.
 * Webhook secrets (`createWebhook`, `rotateWebhookSecret`) go through `useSecretMutation`: the
 * answer is held by the page only, never in the query cache.
 */

import { useMemo } from 'react';
import {
  useApiInfiniteList,
  useApiMutation,
  useApiQuery,
  useApiResource,
  useInvalidateModules,
  useSecretMutation,
} from '@/api';
import type { ListOperationId } from '@/api/contract';
import type * as S from '@/api/schemas';
import type { FieldDescriptor } from '@/lib/query';

/** Rows per page of the lists. */
export const PAGE_SIZE = 100;

/** Search fields of one list operation (for the query bar). */
export function useListFields(operationId: ListOperationId) {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(
    () =>
      (q.data?.fields ?? []).map((f) => ({
        name: f.name,
        type: f.type,
        description: f.description,
        ...(f.values ? { values: f.values } : {}),
      })),
    [q.data],
  );
  return { ...q, fields };
}

function listArgs(q: string, sort?: string) {
  return { query: { q: q || undefined, sort } };
}

// --- Alerts -------------------------------------------------------------------------------

export function useAlerts(q: string, sort?: string) {
  return useApiInfiniteList('listAlerts', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useAlert(id: string | null) {
  return useApiResource('getAlert', id ? { path: { id } } : null);
}

/** Acknowledge, assign, link to a case and close: each sends the alert's entity tag. */
export function useAlertActions() {
  const ack = useApiMutation('acknowledgeAlert');
  const assign = useApiMutation('assignAlert');
  const link = useApiMutation('linkAlertToCase');
  const close = useApiMutation('closeAlert');
  return {
    ack,
    assign,
    link,
    close,
    acknowledge: (a: S.AlertView) => ack.mutateAsync({ path: { id: a.id }, ifMatch: a.etag }),
    assignTo: (a: S.AlertView, assignee: string | null) =>
      assign.mutateAsync({ path: { id: a.id }, body: { assignee }, ifMatch: a.etag }),
    linkCase: (a: S.AlertView, caseId: string) =>
      link.mutateAsync({ path: { id: a.id }, body: { case_id: caseId }, ifMatch: a.etag }),
    closeAlert: (a: S.AlertView, body: S.Close) =>
      close.mutateAsync({ path: { id: a.id }, body, ifMatch: a.etag }),
  };
}

// --- Rules and jobs -----------------------------------------------------------------------

export function useAlertRules(q: string, sort?: string) {
  return useApiInfiniteList('listAlertRules', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useAlertRule(id: string | null) {
  return useApiResource('getAlertRule', id ? { path: { id } } : null);
}

export function useRuleMutations() {
  const create = useApiMutation('createAlertRule');
  const replace = useApiMutation('replaceAlertRule');
  const remove = useApiMutation('deleteAlertRule');
  const backtest = useApiMutation('backtestAlertRule');
  return {
    create,
    replace,
    remove,
    backtest,
    createRule: (rule: S.AlertRule) => create.mutateAsync({ body: rule }),
    replaceRule: (id: string, rule: S.AlertRule, etag: string) =>
      replace.mutateAsync({ path: { id }, body: rule, ifMatch: etag }),
    deleteRule: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
    backtestRule: (id: string, window: S.BacktestWindow) =>
      backtest.mutateAsync({ path: { id }, body: window }),
  };
}

/**
 * A detection job (back-test, draft test, export), read again every second while it runs. The
 * 202 record of the call that started it is shown until the first read answers.
 */
export function useDetectionJob(id: string | null) {
  return useApiQuery('getDetectionJob', id ? { path: { id } } : null, {
    refetchInterval: (query) => {
      const state = query.state.data?.body.state;
      return state === 'queued' || state === 'running' ? 1000 : false;
    },
  });
}

// --- Notification routes ------------------------------------------------------------------

export function useRoutes(q: string, sort?: string) {
  return useApiInfiniteList('listNotificationRoutes', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useRoute(id: string | null) {
  return useApiResource('getNotificationRoute', id ? { path: { id } } : null);
}

export function useRouteMutations() {
  const create = useApiMutation('createNotificationRoute');
  const replace = useApiMutation('replaceNotificationRoute');
  const remove = useApiMutation('deleteNotificationRoute');
  return {
    create,
    replace,
    remove,
    save: (spec: S.NotificationRoute, current: { id: string; etag: string } | null) =>
      current
        ? replace.mutateAsync({ path: { id: current.id }, body: spec, ifMatch: current.etag })
        : create.mutateAsync({ body: spec }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Webhooks -----------------------------------------------------------------------------

/** Webhooks are administrators' business: `enabled` is false for anyone else (no 403 noise). */
export function useWebhooks(q: string, sort?: string, enabled = true) {
  return useApiInfiniteList('listWebhooks', listArgs(q, sort), { limit: PAGE_SIZE, enabled });
}

/** The outbound queue and its dead letters (`admin.manage`). */
export function useDeliveries(q: string, sort?: string, enabled = true) {
  return useApiInfiniteList('listDeliveries', listArgs(q, sort), { limit: PAGE_SIZE, enabled });
}

export function useDeliveryMutations() {
  const retry = useApiMutation('retryDelivery');
  const discard = useApiMutation('discardDelivery');
  return { retry, discard };
}

export function useWebhook(id: string | null) {
  return useApiResource('getWebhook', id ? { path: { id } } : null);
}

export function useWebhookMutations() {
  const replace = useApiMutation('replaceWebhook');
  const remove = useApiMutation('deleteWebhook');
  const test = useApiMutation('testWebhook');
  return {
    replace,
    remove,
    test,
    replaceOne: (id: string, spec: S.WebhookSpec, etag: string) =>
      replace.mutateAsync({ path: { id }, body: spec, ifMatch: etag }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
    sendTest: (id: string) => test.mutateAsync({ path: { id } }),
  };
}

/**
 * Creating a webhook and rotating its secret answer the signing secret once. It is held by the
 * caller's component only; the webhook list is refetched without it.
 */
export function useWebhookSecrets() {
  const create = useSecretMutation('createWebhook');
  const rotate = useSecretMutation('rotateWebhookSecret');
  const invalidate = useInvalidateModules();
  return {
    create,
    rotate,
    createOne: async (spec: S.WebhookSpec) => {
      const r = await create.reveal({ body: spec });
      await invalidate(['detection']);
      return r;
    },
    rotateOne: async (id: string, etag: string) => {
      const r = await rotate.reveal({ path: { id }, ifMatch: etag });
      await invalidate(['detection']);
      return r;
    },
  };
}

// --- Suppressions, known scanners, maintenance windows ------------------------------------

export function useSuppressions(q: string, sort?: string) {
  return useApiInfiniteList('listSuppressions', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useSuppression(id: string | null) {
  return useApiResource('getSuppression', id ? { path: { id } } : null);
}

export function useSuppressionMutations() {
  const create = useApiMutation('createSuppression');
  const replace = useApiMutation('replaceSuppression');
  const remove = useApiMutation('deleteSuppression');
  return {
    create,
    replace,
    remove,
    save: (spec: S.Suppression, current: { id: string; etag: string } | null) =>
      current
        ? replace.mutateAsync({ path: { id: current.id }, body: spec, ifMatch: current.etag })
        : create.mutateAsync({ body: spec }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

export function useScanners(q: string, sort?: string) {
  return useApiInfiniteList('listKnownScanners', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useScanner(id: string | null) {
  return useApiResource('getKnownScanner', id ? { path: { id } } : null);
}

export function useScannerMutations() {
  const create = useApiMutation('addKnownScanner');
  const replace = useApiMutation('replaceKnownScanner');
  const remove = useApiMutation('deleteKnownScanner');
  return {
    create,
    replace,
    remove,
    save: (spec: S.KnownScanner, current: { id: string; etag: string } | null) =>
      current
        ? replace.mutateAsync({ path: { id: current.id }, body: spec, ifMatch: current.etag })
        : create.mutateAsync({ body: spec }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

export function useWindows(q: string, sort?: string) {
  return useApiInfiniteList('listMaintenanceWindows', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useWindow(id: string | null) {
  return useApiResource('getMaintenanceWindow', id ? { path: { id } } : null);
}

export function useWindowMutations() {
  const create = useApiMutation('createMaintenanceWindow');
  const replace = useApiMutation('replaceMaintenanceWindow');
  const remove = useApiMutation('deleteMaintenanceWindow');
  return {
    create,
    replace,
    remove,
    save: (spec: S.MaintenanceWindow, current: { id: string; etag: string } | null) =>
      current
        ? replace.mutateAsync({ path: { id: current.id }, body: spec, ifMatch: current.etag })
        : create.mutateAsync({ body: spec }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Rule drafts --------------------------------------------------------------------------

export function useDrafts(q: string, sort?: string) {
  return useApiInfiniteList('listRuleDrafts', listArgs(q, sort), { limit: PAGE_SIZE });
}

export function useDraft(id: string | null) {
  return useApiResource('getRuleDraft', id ? { path: { id } } : null);
}

export function useDraftMutations() {
  const create = useApiMutation('draftRule');
  const replace = useApiMutation('replaceRuleDraft');
  const remove = useApiMutation('deleteRuleDraft');
  const test = useApiMutation('testRuleDraft');
  const exp = useApiMutation('exportRuleDraft');
  return {
    create,
    replace,
    remove,
    test,
    exp,
    draft: (spec: S.DraftSpec) => create.mutateAsync({ body: spec }),
    replaceOne: (id: string, spec: S.DraftSpec, etag: string) =>
      replace.mutateAsync({ path: { id }, body: spec, ifMatch: etag }),
    deleteOne: (id: string, etag: string) => remove.mutateAsync({ path: { id }, ifMatch: etag }),
    testOne: (id: string, etag: string) => test.mutateAsync({ path: { id }, ifMatch: etag }),
    exportOne: (id: string, etag: string) => exp.mutateAsync({ path: { id }, ifMatch: etag }),
  };
}

// --- Context from other modules (read only) -----------------------------------------------

/** A session (for an alert's evidence and the W1 exposure call-out). */
export function useSessionDetail(id: string | null) {
  return useApiQuery('getSession', id ? { path: { id } } : null);
}

/** Our exposure to a vulnerability (`docs/05` W1), from the exploits module. */
export function useExposure(vuln: string | null) {
  return useApiQuery('getExposure', vuln ? { path: { vuln } } : null, { staleTime: 60_000 });
}

/** A decoy (its exposure class: an internal decoy makes the alert critical, W3). */
export function useDecoy(id: string | null) {
  return useApiQuery('getDecoy', id ? { path: { id } } : null, { staleTime: 60_000 });
}

// --- What the engines refuse ---------------------------------------------------------------

/** How often the refusal is read again: the engines take a change some time after it is made. */
const REFUSAL_REFRESH_MS = 15_000;

const oneRow = (enabled: boolean) => ({
  enabled,
  staleTime: 0,
  refetchInterval: REFUSAL_REFRESH_MS,
});

/**
 * Why the engines refuse what the console holds. Every record they load carries it, so it is read
 * from the configuration as a whole and not from the rows on screen: those say nothing once the
 * last one is deleted or a query matches none. One row is enough; the next kind is read only when
 * the ones before hold nothing. `null`: they take it, or no record is left to say.
 */
export function useConfigRefusal(): string | null {
  const args = { query: { limit: 1 } };
  const rules = useApiQuery('listAlertRules', args, oneRow(true));
  const routes = useApiQuery(
    'listNotificationRoutes',
    args,
    oneRow(rules.data?.items.length === 0),
  );
  const suppressions = useApiQuery(
    'listSuppressions',
    args,
    oneRow(routes.data?.items.length === 0),
  );
  const scanners = useApiQuery(
    'listKnownScanners',
    args,
    oneRow(suppressions.data?.items.length === 0),
  );
  const windows = useApiQuery(
    'listMaintenanceWindows',
    args,
    oneRow(scanners.data?.items.length === 0),
  );
  return (
    rules.data?.items[0]?.refused ??
    routes.data?.items[0]?.refused ??
    suppressions.data?.items[0]?.refused ??
    scanners.data?.items[0]?.refused ??
    windows.data?.items[0]?.refused ??
    null
  );
}
