/**
 * What the server said it has nothing configured for (501 `not_configured`: "nothing was done").
 * The API gives no list in advance, so the console learns each refusal from the answer that
 * carried it and keeps it for the life of the page: the action stays disabled, with the server's
 * own words, instead of being offered again. A reload asks the server again.
 *
 * Some operations refuse only for part of what they do (`watch` needs a notifier, `terminate`
 * does not), so a refusal is remembered for that variant only.
 */

import { createContext, useCallback, useContext, useSyncExternalStore } from 'react';
import type { OperationId } from './contract';
import { ApiError } from './errors';

export interface NotConfigured {
  /** Stable name of the missing capability (`backups`, `webhooks`…). */
  capability: string | null;
  /** What is missing, in the server's words. */
  detail: string;
}

type Args = {
  path?: Record<string, unknown>;
  body?: unknown;
};

const field = (value: unknown, name: string): string | undefined => {
  if (typeof value !== 'object' || value === null) return undefined;
  const v = (value as Record<string, unknown>)[name];
  return typeof v === 'string' ? v : undefined;
};

/** The part of a call that decides which capability it needs, per operation. */
const VARIANT: Partial<Record<OperationId, (args: Args) => string | undefined>> = {
  runSessionAction: (a) => field(a.path, 'action'),
  createApproval: (a) => field(a.body, 'kind'),
  requestAdminChange: (a) => field((a.body as { change?: unknown } | undefined)?.change, 'kind'),
  // The request's kind is not in an execution, so only that request is remembered.
  executeApproval: (a) => field(a.path, 'id'),
  executeAdminChange: (a) => field(a.path, 'id'),
  createIntegration: forwarding,
  replaceIntegration: forwarding,
  createReportSchedule: recipients,
  replaceReportSchedule: recipients,
};

function forwarding(a: Args): string | undefined {
  const body = a.body as { forward_audit?: unknown } | undefined;
  return body?.forward_audit === true ? 'forward_audit' : undefined;
}

function recipients(a: Args): string | undefined {
  const list = (a.body as { recipients?: unknown } | undefined)?.recipients;
  return Array.isArray(list) && list.length > 0 ? 'recipients' : undefined;
}

/** The key a refusal is kept under: the operation, and the variant when it matters. */
export function notConfiguredKey(id: OperationId, variant?: string): string {
  return variant ? `${id}:${variant}` : id;
}

export function notConfiguredKeyOf(id: OperationId, args: unknown): string {
  return notConfiguredKey(id, VARIANT[id]?.((args ?? {}) as Args));
}

export class NotConfiguredStore {
  private readonly entries = new Map<string, NotConfigured>();
  private readonly listeners = new Set<() => void>();

  get(key: string): NotConfigured | null {
    return this.entries.get(key) ?? null;
  }

  /** Keeps a `not_configured` failure; any other error is ignored. */
  record(id: OperationId, args: unknown, error: unknown): void {
    if (!(error instanceof ApiError) || !error.isNotConfigured) return;
    const key = notConfiguredKeyOf(id, args);
    const entry = { capability: error.capability, detail: error.detail ?? error.title };
    const old = this.entries.get(key);
    if (old && old.capability === entry.capability && old.detail === entry.detail) return;
    this.entries.set(key, entry);
    for (const l of this.listeners) l();
  }

  /** Drops refusals that a change made from here may have lifted: the server is asked again. */
  forget(keys: readonly string[]): void {
    let dropped = false;
    for (const key of keys) dropped = this.entries.delete(key) || dropped;
    if (dropped) for (const l of this.listeners) l();
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };
}

export const NotConfiguredContext = createContext<NotConfiguredStore | null>(null);

/**
 * What the server said it lacks for an operation (or one of its variants), when it has said so
 * in this page's life; null before that.
 */
export function useNotConfigured(id: OperationId, variant?: string): NotConfigured | null {
  const store = useContext(NotConfiguredContext);
  const key = notConfiguredKey(id, variant);
  const read = useCallback(() => store?.get(key) ?? null, [store, key]);
  const subscribe = useCallback(
    (listener: () => void) => store?.subscribe(listener) ?? (() => undefined),
    [store],
  );
  return useSyncExternalStore(subscribe, read);
}

/** Forgets remembered refusals (see `NotConfiguredStore.forget`). */
export function useForgetNotConfigured(): (keys: readonly string[]) => void {
  const store = useContext(NotConfiguredContext);
  return useCallback((keys) => store?.forget(keys), [store]);
}
