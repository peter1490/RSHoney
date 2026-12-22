import { Check, X } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import { useNotConfigured } from '@/api';
import type { ValidityCheckView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useAuth, usePermission } from '@/auth';
import {
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
  Textarea,
  useOperation,
  NotConfiguredNotice,
} from '@/components';
import { EntityLink } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { CredentialsNav } from './CredentialsNav';
import { REFUSAL_LABEL, ResultText, STATUS_LABEL, STATUS_TONE } from './ValidityPage';
import { useApproveValidityCheck, useRejectValidityCheck, useValidityCheck } from './data';
import styles from './credentials.module.css';
import { paths } from '@/app/paths';

const MAX_COMMENT = 1000;

/** Why the caller cannot decide this request, or '' when they can. */
export function decisionBlocker(
  check: ValidityCheckView,
  allowed: boolean,
  permReason: string,
  callerId: string | null,
) {
  if (!allowed) return permReason || 'Needs a named grant for credentials.cleartext';
  if (check.effective_status !== 'pending')
    return `Only a pending request can be decided; this one is ${STATUS_LABEL[check.effective_status].toLowerCase()}`;
  if (callerId !== null && callerId === check.requested_by)
    return 'A second person decides: you filed this request';
  return '';
}

type Decision = 'approve' | 'reject';

/**
 * One validity-check request: who asked and why, its state as the API reports it, and the
 * second person's approve or reject. Approving runs the check once; a deployment without a
 * checker refuses and checks nothing, and the page says so instead of implying a result.
 */
export function ValidityCheckPage() {
  const { id = '' } = useParams();
  const { search } = useLocation();
  const perm = usePermission('credentials.cleartext');
  const { identity } = useAuth();
  const q = useValidityCheck(id, perm.allowed);
  const approve = useApproveValidityCheck();
  const unavailable = useNotConfigured('approveValidityCheck');
  const reject = useRejectValidityCheck();
  const op = useOperation(() => void q.refetch());
  const [decision, setDecision] = useState<Decision | null>(null);
  const [comment, setComment] = useState('');
  const to = (path: string) => withGlobalParams(path, search);
  const crumbs = [
    { label: 'Credentials', to: to(paths.credentials) },
    { label: 'Validity checks', to: to(paths.validityChecks) },
  ];

  const header = (title: string) => (
    <>
      <PageHeader title={title} breadcrumbs={[...crumbs, { label: id }]} />
      <CredentialsNav />
    </>
  );

  if (!perm.allowed)
    return (
      <Page>
        {header('Validity check')}
        <EmptyState
          title="Needs a named grant"
          description={`${perm.reason || 'Validity checks need a named grant for credentials.cleartext.'} Every read of a request is audited.`}
        />
      </Page>
    );
  if (q.isPending)
    return (
      <Page>
        <div aria-busy="true" aria-label="Loading validity check" className={styles.form}>
          <Skeleton width={360} height={28} />
        </div>
        <SkeletonText lines={8} lineHeight={16} />
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        {header('Validity check')}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const c = q.data;
  const blocker = decisionBlocker(c, perm.allowed, perm.reason, identity?.id ?? null);
  // Approving runs the check, which needs a checker; rejecting does not.
  const approveBlocker = blocker || (unavailable?.detail ?? '');
  const open = (d: Decision) => {
    op.reset();
    setComment('');
    setDecision(d);
  };
  const commentError = op.fieldErrors.find((e) => e.field === 'comment')?.message;
  const submit = () => {
    if (!decision || comment.length > MAX_COMMENT) return;
    const text = comment.trim() || null;
    const fn = decision === 'approve' ? () => approve.run(c, text) : () => reject.run(c, text);
    void op
      .run(
        fn,
        decision === 'approve'
          ? { title: 'Check approved', description: 'The API ran the check once.' }
          : { title: 'Request rejected', description: 'Nothing was checked.' },
      )
      .then((ok) => {
        if (ok) setDecision(null);
        // A refused approval is recorded by the API (state refused): show it.
        else void q.refetch();
      });
  };

  return (
    <Page>
      <PageHeader
        breadcrumbs={[...crumbs, { label: c.id }]}
        title={
          <span>
            Validity check for <span className={styles.mono}>{c.username}</span>
          </span>
        }
        meta={
          <span className={styles.meta}>
            <Badge tone={STATUS_TONE[c.effective_status]}>{STATUS_LABEL[c.effective_status]}</Badge>
            <Badge tone="neutral">{c.service}</Badge>
          </span>
        }
        description={`Requested by ${c.requested_by} on ${formatTimestamp(c.requested_at)}`}
        actions={
          <>
            <Button
              size="sm"
              variant="primary"
              icon={<Check size={14} aria-hidden="true" />}
              disabled={!!approveBlocker}
              title={approveBlocker || undefined}
              onClick={() => open('approve')}
            >
              Approve and check…
            </Button>
            <Button
              size="sm"
              variant="danger"
              icon={<X size={14} aria-hidden="true" />}
              disabled={!!blocker}
              title={blocker || undefined}
              onClick={() => open('reject')}
            >
              Reject…
            </Button>
          </>
        }
      />
      <CredentialsNav />
      <div className={styles.grid2}>
        <Card title="Request">
          <dl className={styles.dl}>
            <dt>User name</dt>
            <dd className={styles.mono}>{c.username}</dd>
            <dt>Domain</dt>
            <dd>{c.domain ?? '—'}</dd>
            <dt>Service</dt>
            <dd>{c.service}</dd>
            <dt>Attempt</dt>
            <dd>
              <Link to={to(paths.credentialAttempt(c.attempt_id))}>{c.attempt_id}</Link>
            </dd>
            <dt>Session</dt>
            <dd>
              <EntityLink kind="session" id={c.session_id} />
            </dd>
            <dt>Requested by</dt>
            <dd>{c.requested_by}</dd>
            <dt>Reason</dt>
            <dd>{c.reason}</dd>
            <dt>Expires (UTC)</dt>
            <dd className="num">{formatTimestamp(c.expires_at)}</dd>
          </dl>
        </Card>
        <Card title="Decision and result">
          <dl className={styles.dl}>
            <dt>State</dt>
            <dd>{STATUS_LABEL[c.effective_status]}</dd>
            <dt>Decided by</dt>
            <dd>{c.decided_by ?? '—'}</dd>
            <dt>Decided (UTC)</dt>
            <dd className="num">{c.decided_at ? formatTimestamp(c.decided_at) : '—'}</dd>
            <dt>Comment</dt>
            <dd>{c.decision_comment ?? '—'}</dd>
            <dt>Checked (UTC)</dt>
            <dd className="num">{c.executed_at ? formatTimestamp(c.executed_at) : '—'}</dd>
            <dt>Result</dt>
            <dd>
              <ResultText check={c} />
            </dd>
          </dl>
          {c.refusal && (
            <p className={`${styles.banner} ${styles.bannerWarning}`} role="note">
              {REFUSAL_LABEL[c.refusal]}: the checker refused and nothing was checked.
            </p>
          )}
          {c.effective_status === 'pending' && (
            <NotConfiguredNotice
              operation="approveValidityCheck"
              consequence="Nothing can be checked; the request can still be rejected."
            />
          )}
          {c.effective_status === 'pending' && (
            <p className={styles.muted} role="note">
              A second person holding the grant approves or rejects before the request expires.
              Approving runs the check once; the API refuses if this deployment has no checker or
              checks are off (decision D7).
            </p>
          )}
        </Card>
      </div>
      {decision && (
        <Dialog
          open
          onClose={() => setDecision(null)}
          title={decision === 'approve' ? 'Approve and run the check?' : 'Reject the request?'}
          description={
            decision === 'approve'
              ? `The check of ${c.username} runs once, through the checker this deployment configured. If there is none, or checks are off, the API refuses and nothing is checked.`
              : 'The request closes and nothing is checked.'
          }
          footer={
            <>
              <Button variant="ghost" onClick={() => setDecision(null)}>
                Cancel
              </Button>
              <Button
                variant={decision === 'approve' ? 'primary' : 'danger'}
                disabled={comment.length > MAX_COMMENT || (decision === 'approve' && !!unavailable)}
                loading={op.busy}
                onClick={submit}
              >
                {decision === 'approve' ? 'Approve and check' : 'Reject'}
              </Button>
            </>
          }
        >
          {decision === 'approve' && (
            <NotConfiguredNotice
              operation="approveValidityCheck"
              consequence="Nothing was checked; the request is still waiting."
            />
          )}
          <form
            className={styles.form}
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <Field
              label="Comment (optional, recorded with the decision)"
              hint={`At most ${MAX_COMMENT} characters`}
              error={commentError}
            >
              <Textarea
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                rows={3}
                maxLength={MAX_COMMENT}
              />
            </Field>
            {op.error && (
              <p role="alert" className={`${styles.banner} ${styles.bannerWarning}`}>
                {op.error}
              </p>
            )}
          </form>
        </Dialog>
      )}
    </Page>
  );
}
