import { useState } from 'react';
import { isApiError } from '@/api';
import type { TwoPerson, TwoPersonVerdict } from '@/api/schemas';
import { useAuth, type Decision } from '@/auth';
import { Button, Card, Dialog, Field, Textarea, describeError } from '@/components';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { Banner, fieldErrorsOf } from './ui';
import styles from './sharing.module.css';

export type RequestState = 'pending' | 'approved' | 'rejected' | 'expired';

/** Why the caller cannot decide now, or null. */
export function decideBlocked(
  approval: TwoPerson,
  state: RequestState,
  access: Decision,
  me: string | null,
): string | null {
  if (state !== 'pending') return 'This request is no longer pending';
  if (!access.allowed) return access.reason;
  if (me !== null && me === approval.requested_by)
    return 'You requested it: a different person must decide';
  return null;
}

/**
 * A two-person request carried by a feed or a disclosure: who asked, why, until when, and the
 * decision. A different person holding the permission approves or rejects it; the decision is
 * outward-facing, so it is confirmed in a dialog with an optional comment.
 */
export function TwoPersonPanel({
  approval,
  state,
  access,
  what,
  approveText,
  now,
  onDecide,
}: {
  approval: TwoPerson;
  state: RequestState;
  access: Decision;
  /** What is decided, for the dialog title ("publishing this feed outside"). */
  what: string;
  /** What approving does, in the dialog. */
  approveText: string;
  now: number;
  onDecide: (verdict: TwoPersonVerdict, comment: string | null) => Promise<void>;
}) {
  const { identity } = useAuth();
  const [verdict, setVerdict] = useState<TwoPersonVerdict | null>(null);
  const [comment, setComment] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const blocked = decideBlocked(approval, state, access, identity?.id ?? null);
  const errors = fieldErrorsOf(error);

  const open = (v: TwoPersonVerdict) => {
    setVerdict(v);
    setComment('');
    setError(null);
  };
  const submit = async () => {
    if (!verdict) return;
    setBusy(true);
    setError(null);
    try {
      await onDecide(verdict, comment.trim() || null);
      setVerdict(null);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Two-person approval"
      subtitle="Nothing leaves the organisation until a second person approves"
    >
      <dl className={styles.kv} aria-label="Approval request">
        <dt>Requested</dt>
        <dd>
          {formatTimestamp(approval.requested_at)} by {approval.requested_by}
        </dd>
        <dt>Reason</dt>
        <dd className={styles.note}>{approval.reason}</dd>
        <dt>Decide before</dt>
        <dd>
          {formatTimestamp(approval.expires_at)}{' '}
          <span className={styles.muted}>({formatRelative(approval.expires_at, now)})</span>
        </dd>
        {approval.verdict && (
          <>
            <dt>Decision</dt>
            <dd>
              {approval.verdict === 'approve' ? 'Approved' : 'Rejected'}
              {approval.decided_by ? ` by ${approval.decided_by}` : ''}
              {approval.decided_at ? `, ${formatTimestamp(approval.decided_at)}` : ''}
            </dd>
            {approval.comment && (
              <>
                <dt>Comment</dt>
                <dd className={styles.note}>{approval.comment}</dd>
              </>
            )}
          </>
        )}
        {state === 'expired' && (
          <>
            <dt>Decision</dt>
            <dd>Not decided in time: the request expired</dd>
          </>
        )}
      </dl>
      {state === 'pending' && (
        <div className={styles.actions}>
          <Button
            variant="primary"
            size="sm"
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => open('approve')}
          >
            Approve
          </Button>
          <Button
            variant="danger"
            size="sm"
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => open('reject')}
          >
            Reject
          </Button>
          {blocked && <span className={styles.muted}>{blocked}.</span>}
        </div>
      )}
      {verdict && (
        <Dialog
          open
          onClose={() => setVerdict(null)}
          title={verdict === 'approve' ? `Approve ${what}?` : `Reject ${what}?`}
          description={
            verdict === 'approve'
              ? approveText
              : 'Nothing is sent. The requester sees the rejection and your comment.'
          }
          size="sm"
          footer={
            <>
              <Button variant="ghost" onClick={() => setVerdict(null)}>
                Cancel
              </Button>
              <Button
                variant={verdict === 'approve' ? 'primary' : 'danger'}
                loading={busy}
                onClick={() => void submit()}
              >
                {verdict === 'approve' ? 'Approve' : 'Reject'}
              </Button>
            </>
          }
        >
          <form
            className={styles.form}
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            {error !== null && Object.keys(errors).length === 0 && (
              <Banner tone={isApiError(error) && error.isPreconditionFailed ? 'warning' : 'danger'}>
                {isApiError(error) && error.isPreconditionFailed
                  ? 'It changed since you loaded it and was reloaded: check it, then decide again.'
                  : describeError(error)}
              </Banner>
            )}
            <Field label="Comment (optional, recorded)" error={errors.comment}>
              <Textarea
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                rows={3}
                maxLength={1000}
              />
            </Field>
          </form>
        </Dialog>
      )}
    </Card>
  );
}
