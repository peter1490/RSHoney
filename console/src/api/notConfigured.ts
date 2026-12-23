/**
 * What the server said it has nothing configured for (501 `not_configured`: "nothing was done").
 *
 * Two sources, one answer. `listCapabilities` names in advance the operations refused without
 * each capability (see `app/shell/useCapabilityList.ts`), and each `501` adds the refusal it
 * carried, which also covers what a configured capability still cannot do (no lab worker
 * registered). Either way the action stays disabled, with the server's own words, instead of
 * being offered.
 *
 * Some operations refuse only for part of what they do (`watch` needs a notifier, `terminate`
 * does not), so a refusal is kept for that variant only.
 */

import { createContext, useCallback, useContext, useSyncExternalStore } from 'react';
import type { OperationId } from './contract';
import { ApiError } from './errors';
import type { CapabilityList, RequestVariant } from './schemas';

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

/**
 * The variant a `listCapabilities` entry stands for, as the call sites name it: the value
 * (`watch`, `retention`, `admin.legal_hold_release`), or the field itself where the value only
 * says it is there (`forward_audit` = `true`, `recipients` = `non_empty`).
 */
export function listedVariant(v: RequestVariant): string {
  return v.value === 'true' || v.value === 'non_empty' ? v.field : v.value;
}

function sameEntries(a: Map<string, NotConfigured>, b: Map<string, NotConfigured>): boolean {
  if (a.size !== b.size) return false;
  for (const [key, x] of a) {
    const y = b.get(key);
    if (!y || y.capability !== x.capability || y.detail !== x.detail) return false;
  }
  return true;
}

export class NotConfiguredStore {
  /** Refusals answered to this page. */
  private readonly entries = new Map<string, NotConfigured>();
  /** What the server's capability list says is missing. */
  private listed = new Map<string, NotConfigured>();
  private readonly listeners = new Set<() => void>();
  private readonly readers = new Set<() => void>();

  get(key: string): NotConfigured | null {
    return this.entries.get(key) ?? this.listed.get(key) ?? null;
  }

  private changed(): void {
    for (const l of this.listeners) l();
  }

  private readListAgain(): void {
    for (const read of this.readers) read();
  }

  /** Keeps a `not_configured` failure; any other error is ignored. */
  record(id: OperationId, args: unknown, error: unknown): void {
    if (!(error instanceof ApiError) || !error.isNotConfigured) return;
    const key = notConfiguredKeyOf(id, args);
    const entry = { capability: error.capability, detail: error.detail ?? error.title };
    const old = this.entries.get(key);
    if (old && old.capability === entry.capability && old.detail === entry.detail) return;
    this.entries.set(key, entry);
    this.changed();
    // A refusal the list did not announce means the list may have changed too.
    this.readListAgain();
  }

  /** Takes the server's capability list; `null` when there is none to go by. */
  setList(list: CapabilityList | null): void {
    const next = new Map<string, NotConfigured>();
    for (const c of list?.capabilities ?? []) {
      if (c.configured) continue;
      for (const o of c.operations) {
        const variant = o.variant ? listedVariant(o.variant) : undefined;
        next.set(notConfiguredKey(o.operation_id as OperationId, variant), {
          capability: c.id,
          detail: c.detail,
        });
      }
    }
    if (sameEntries(this.listed, next)) return;
    this.listed = next;
    this.changed();
  }

  /**
   * Drops refusals that a change made from here may have lifted: the server is asked again. What
   * the list says is missing stays until the list, read again, says otherwise.
   */
  forget(keys: readonly string[]): void {
    let dropped = false;
    for (const key of keys) dropped = this.entries.delete(key) || dropped;
    if (dropped) this.changed();
    this.readListAgain();
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  /** Registers who reads the capability list again when it may have changed. */
  onReread(read: () => void): () => void {
    this.readers.add(read);
    return () => this.readers.delete(read);
  }
}

export const NotConfiguredContext = createContext<NotConfiguredStore | null>(null);

/**
 * What the server said it lacks for an operation (or one of its variants): in its capability
 * list, or in a `501` answered to this page. Null when it said neither.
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

/** The store itself, for who fills it from the capability list. */
export function useNotConfiguredStore(): NotConfiguredStore | null {
  return useContext(NotConfiguredContext);
}

/** Forgets remembered refusals (see `NotConfiguredStore.forget`). */
export function useForgetNotConfigured(): (keys: readonly string[]) => void {
  const store = useContext(NotConfiguredContext);
  return useCallback((keys) => store?.forget(keys), [store]);
}
