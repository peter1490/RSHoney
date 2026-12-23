/**
 * Changes sent and not answered. Reads are cut off by the transport after 35 s; a change is not,
 * because stopping to wait does not undo what was sent. So every change is timed here, at the one
 * place they all pass (`TransportProvider`), and one with no answer after `ANSWER_TIMEOUT_MS` is
 * said to be of unknown outcome (`OverdueNotice`), wherever it was started from and whatever
 * became of the form that started it. A form with a notice of its own claims its changes, so
 * they are not said twice.
 */

import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useSyncExternalStore,
  useState,
} from 'react';
import type { OperationId } from './contract';
import { ANSWER_TIMEOUT_MS } from './errors';

/** A change that has waited too long for its answer. */
export interface OverdueChange {
  key: number;
  operation: OperationId;
  /** The `action` path parameter, for operations that are several actions in one. */
  action: string | null;
}

/** What became of a change that was said to be overdue. */
export interface LateAnswer extends OverdueChange {
  ok: boolean;
  error?: unknown;
}

interface Sent {
  change: OverdueChange;
  timer: ReturnType<typeof setTimeout>;
  overdue: boolean;
  claim: number | null;
}

export interface OverdueState {
  /** Overdue changes nothing else is showing. */
  changes: readonly OverdueChange[];
  /** The dialog on top, or null: it is where a notice can be seen and read. */
  dialog: number | null;
}

const EMPTY: OverdueState = { changes: [], dialog: null };

export class OverdueStore {
  private readonly sent = new Map<number, Sent>();
  private readonly claims = new Map<number, ReadonlySet<OperationId>>();
  private dialogs: number[] = [];
  private readonly listeners = new Set<() => void>();
  private readonly late = new Set<(answer: LateAnswer) => void>();
  private state: OverdueState = EMPTY;
  private next = 1;

  /** A change left. Call the result once, with how it was answered. */
  begin(operation: OperationId, args: unknown): (ok: boolean, error?: unknown) => void {
    const key = this.next++;
    const action = (args as { path?: { action?: unknown } } | undefined)?.path?.action;
    const claim = [...this.claims].find(([, ops]) => ops.has(operation))?.[0] ?? null;
    const change = { key, operation, action: typeof action === 'string' ? action : null };
    const entry: Sent = {
      change,
      claim,
      overdue: false,
      timer: setTimeout(() => {
        entry.overdue = true;
        this.publish();
      }, ANSWER_TIMEOUT_MS),
    };
    this.sent.set(key, entry);
    return (ok, error) => {
      clearTimeout(entry.timer);
      this.sent.delete(key);
      if (!entry.overdue) return;
      this.publish();
      for (const tell of this.late) tell({ ...change, ok, error });
    };
  }

  /**
   * A form that shows its own notice for these operations: changes of theirs sent while the claim
   * holds are left to it. Released when the form goes away, so they are said here again.
   */
  claim(operations: readonly OperationId[]): () => void {
    const id = this.next++;
    this.claims.set(id, new Set(operations));
    return () => {
      this.claims.delete(id);
      this.publish();
    };
  }

  /** A modal dialog opened (the page behind it cannot be read or used). */
  dialogOpened(id: number): () => void {
    this.dialogs = [...this.dialogs, id];
    this.publish();
    return () => {
      this.dialogs = this.dialogs.filter((d) => d !== id);
      this.publish();
    };
  }

  newId(): number {
    return this.next++;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  /** Told of the answer of a change that had been said to be overdue. */
  onLateAnswer(tell: (answer: LateAnswer) => void): () => void {
    this.late.add(tell);
    return () => this.late.delete(tell);
  }

  snapshot = (): OverdueState => this.state;

  private publish() {
    const changes = [...this.sent.values()]
      .filter((s) => s.overdue && (s.claim === null || !this.claims.has(s.claim)))
      .map((s) => s.change);
    this.state = { changes, dialog: this.dialogs.at(-1) ?? null };
    for (const listener of this.listeners) listener();
  }
}

export const OverdueContext = createContext<OverdueStore | null>(null);

const never = () => () => undefined;
const nothing = () => EMPTY;

/** The overdue changes and the dialog on top. Empty outside the providers. */
export function useOverdueState(): OverdueState {
  const store = useContext(OverdueContext);
  return useSyncExternalStore(store?.subscribe ?? never, store?.snapshot ?? nothing);
}

/**
 * Registers a modal dialog while `open`; returns whether it is the one on top, so that a notice
 * is shown once, where it can be read.
 */
export function useModalOnTop(open: boolean): boolean {
  const store = useContext(OverdueContext);
  const [id] = useState(() => store?.newId() ?? 0);
  useEffect(() => (store && open ? store.dialogOpened(id) : undefined), [store, open, id]);
  return useOverdueState().dialog === id;
}

/**
 * What the two-person panel sends and says itself. Listed here and not in the panel: the panel
 * serves two kinds of request, and naming an operation there would count as calling it from both
 * pages (`scripts/coverage.mjs`).
 */
export const TWO_PERSON_CHANGES: readonly OperationId[] = [
  'approveApproval',
  'rejectApproval',
  'cancelApproval',
  'executeApproval',
  'approveAdminChange',
  'rejectAdminChange',
  'cancelAdminChange',
  'executeAdminChange',
];

/** This form says itself when `operations` it sends go unanswered. */
export function useOwnOverdueNotice(operations: readonly OperationId[]) {
  const store = useContext(OverdueContext);
  const key = operations.join(',');
  const list = useMemo(() => key.split(',') as OperationId[], [key]);
  useEffect(() => store?.claim(list), [store, list]);
}

/** Tells `tell` how a change that had been said to be overdue was answered. */
export function useLateAnswers(tell: (answer: LateAnswer) => void) {
  const store = useContext(OverdueContext);
  useEffect(() => store?.onLateAnswer(tell), [store, tell]);
}
