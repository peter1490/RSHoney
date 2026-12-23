import { Check, Play, Undo2, X } from 'lucide-react';
import { useState } from 'react';
import {
  ANSWER_TIMEOUT_MS,
  errorSentence,
  isApiError,
  mayHaveBeenDone,
  type NotConfigured as Missing,
} from '@/api';
import { TWO_PERSON_CHANGES, useOwnOverdueNotice } from '@/api/overdue';
import type { ApprovalStatus } from '@/api/schemas';
import type { Decision } from '@/auth';
import {
  Button,
  ConfirmDialog,
  describeError,
  Field,
  NotConfigured,
  Textarea,
  useToast,
} from '@/components';
import { useOverdue } from '@/lib/hooks/useOverdue';
import { APPROVAL_STATUS_LABEL, styles } from './ui';

export interface TwoPersonRequest {
  requested_by: string;
  decided_by?: string | null;
  /** The status now (expiry evaluated). */
  status: ApprovalStatus;
}

export interface TwoPersonActions {
  pending: boolean;
  approve: (comment?: string) => Promise<unknown>;
  reject: (comment: string) => Promise<unknown>;
  cancel: () => Promise<unknown>;
  execute: () => Promise<unknown>;
}

/**
 * Who may execute an approved request: the requester or the approver (approvals,
 * `crates/rsh-api/src/authz/approvals.rs`), or any administrator (administrative changes,
 * `crates/rsh-api/src/modules/admin/changes.rs`).
 */
export type ExecuteRule = 'requester_or_approver' | 'any';

function settled(status: ApprovalStatus): string {
  return status === 'expired'
    ? 'The request expired'
    : `Already ${APPROVAL_STATUS_LABEL[status].toLowerCase()}`;
}

/** Why each control is unavailable (empty when it is available). */
export function twoPersonReasons(
  r: TwoPersonRequest,
  me: string | null,
  permission: Decision,
  rule: ExecuteRule,
) {
  const mine = me !== null && me === r.requested_by;
  const decide = !permission.allowed
    ? permission.reason
    : mine
      ? 'You requested this change: a second person must decide it'
      : r.status !== 'pending'
        ? settled(r.status)
        : '';
  const cancel = !mine
    ? 'Only the requester can withdraw the request'
    : r.status !== 'pending' && r.status !== 'approved'
      ? settled(r.status)
      : '';
  const execute = !permission.allowed
    ? permission.reason
    : r.status === 'pending'
      ? 'Not approved yet: a second person must approve it first'
      : r.status !== 'approved'
        ? settled(r.status)
        : rule === 'requester_or_approver' && !mine && me !== r.decided_by
          ? 'Only the requester or the approver can execute it'
          : '';
  return { decide, cancel, execute };
}

type Pending = 'approve' | 'reject' | 'cancel' | 'execute' | null;

/** What the panel sends: it says itself when one of these has no answer. */

/**
 * Approve, reject (with a reason), withdraw and execute a two-person request. A control the
 * caller cannot use is disabled, with the reason as its title and written under the buttons; so
 * are all of them while one of them waits for its answer.
 */
export function TwoPersonPanel({
  request,
  me,
  permission,
  rule,
  actions,
  what,
  onChanged,
  unavailable,
  executedNote,
  conflictMayFollow = false,
}: {
  request: TwoPersonRequest;
  me: string | null;
  permission: Decision;
  rule: ExecuteRule;
  actions: TwoPersonActions;
  /** What the request changes, for the confirmation texts. */
  what: string;
  /** Called after every attempt (a failed execution changes the request too). */
  onChanged?: () => void;
  /** What the server said it lacks to execute this request, once it has refused. */
  unavailable?: Missing | null;
  /** Where to read what an execution did, when "executed" does not say it. */
  executedNote?: string;
  /** An execution can answer 409 after it changed something. */
  conflictMayFollow?: boolean;
}) {
  const toast = useToast();
  const [open, setOpen] = useState<Pending>(null);
  const [comment, setComment] = useState('');
  /** What was sent and has no answer yet. */
  const [sent, setSent] = useState<string | null>(null);
  const overdue = useOverdue(sent !== null, ANSWER_TIMEOUT_MS);
  useOwnOverdueNotice(TWO_PERSON_CHANGES);
  const waiting =
    sent === null
      ? ''
      : overdue
        ? `${sent}: no answer after ${ANSWER_TIMEOUT_MS / 1000} seconds. It may still take effect: read the state on this page again before doing anything else.`
        : `${sent} sent: nothing else can be done until it is answered.`;
  const reasons = twoPersonReasons(request, me, permission, rule);

  const run = async (label: string, done: string, call: () => Promise<unknown>) => {
    setOpen(null);
    setSent(label);
    const executing = label === 'Execution';
    try {
      await call();
      toast.show({
        title: done,
        tone: 'success',
        ...(executing && executedNote ? { description: executedNote } : {}),
      });
    } catch (err) {
      const stale = isApiError(err) && err.code === 'approval_stale';
      const unknown =
        mayHaveBeenDone(err) ||
        (executing && conflictMayFollow && isApiError(err) && err.code === 'conflict');
      toast.show({
        title: unknown ? `${label}: outcome unknown` : `${label} failed`,
        description: stale
          ? 'The object changed since the request, so it was not applied. File a new request.'
          : unknown
            ? `${errorSentence(err)} It may have been done: read the state on this page before trying again.`
            : describeError(err),
        tone: 'danger',
      });
    } finally {
      setSent(null);
      onChanged?.();
    }
  };

  const hints = [
    reasons.decide && `Approve or reject: ${reasons.decide}.`,
    reasons.execute && request.status === 'approved' && `Execute: ${reasons.execute}.`,
  ].filter(Boolean);

  return (
    <div className={styles.stack}>
      <div className={styles.row} role="group" aria-label="Decision">
        <Button
          variant="primary"
          icon={<Check size={14} aria-hidden="true" />}
          disabled={!!reasons.decide || actions.pending}
          title={reasons.decide || waiting || undefined}
          onClick={() => {
            setComment('');
            setOpen('approve');
          }}
        >
          Approve
        </Button>
        <Button
          variant="danger"
          icon={<X size={14} aria-hidden="true" />}
          disabled={!!reasons.decide || actions.pending}
          title={reasons.decide || waiting || undefined}
          onClick={() => setOpen('reject')}
        >
          Reject
        </Button>
        <Button
          icon={<Play size={14} aria-hidden="true" />}
          disabled={!!reasons.execute || !!unavailable || actions.pending}
          title={reasons.execute || unavailable?.detail || waiting || undefined}
          onClick={() => setOpen('execute')}
        >
          Execute
        </Button>
        <Button
          variant="ghost"
          icon={<Undo2 size={14} aria-hidden="true" />}
          disabled={!!reasons.cancel || actions.pending}
          title={reasons.cancel || waiting || undefined}
          onClick={() => setOpen('cancel')}
        >
          Withdraw
        </Button>
      </div>
      {unavailable && (
        <NotConfigured
          detail={unavailable.detail}
          capability={unavailable.capability}
          consequence="The approved change was not applied."
        />
      )}
      {waiting && (
        <p className={overdue ? styles.warning : styles.muted} role="status" aria-label="Waiting">
          {waiting}
        </p>
      )}
      {hints.length > 0 && (
        <p className={styles.muted} aria-label="Why controls are disabled">
          {hints.join(' ')}
        </p>
      )}

      {open === 'approve' && (
        <ConfirmDialog
          title="Approve this change?"
          description={`As the second person, you allow: ${what}. The requester or you then execute it before it expires.`}
          confirmLabel="Approve"
          tone="primary"
          onClose={() => setOpen(null)}
          onConfirm={() =>
            void run('Approval', 'Approved', () => actions.approve(comment.trim() || undefined))
          }
        >
          <Field label="Comment (optional, recorded in the audit log)">
            <Textarea
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              rows={2}
              maxLength={1000}
            />
          </Field>
        </ConfirmDialog>
      )}
      {open === 'reject' && (
        <ConfirmDialog
          title="Reject this change?"
          description={`The request to ${what} ends here. The requester sees your reason.`}
          confirmLabel="Reject"
          reason={{ label: 'Reason (recorded in the audit log)' }}
          onClose={() => setOpen(null)}
          onConfirm={(reason) => void run('Rejection', 'Rejected', () => actions.reject(reason))}
        />
      )}
      {open === 'cancel' && (
        <ConfirmDialog
          title="Withdraw your request?"
          description="Nobody can approve or execute it afterwards."
          confirmLabel="Withdraw"
          onClose={() => setOpen(null)}
          onConfirm={() => void run('Withdrawal', 'Withdrawn', () => actions.cancel())}
        />
      )}
      {open === 'execute' && (
        <ConfirmDialog
          title="Execute this change now?"
          description={`This applies the approved change: ${what}. It runs once; if the object changed since the request it fails and nothing is applied.`}
          confirmLabel="Execute"
          onClose={() => setOpen(null)}
          onConfirm={() => void run('Execution', 'Executed', () => actions.execute())}
        />
      )}
    </div>
  );
}
