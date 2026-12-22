import { Link, useParams } from 'react-router';
import type * as S from '@/api/schemas';
import { useAuth, useOperationAccess } from '@/auth';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { useNowTicking } from '@/app/time';
import { FORWARDING_LABEL, changeTitle } from './changes';
import {
  useAdminChange,
  useAdminChangeDecisions,
  useCaseOfChange,
  useIntegration,
  useRetention,
  useSsoSettings,
} from './data';
import { TwoPersonPanel } from './TwoPersonPanel';
import { RetentionCount, SHORTER_PERIOD_NOTE, useRetentionCount } from './RetentionCount';
import { shortened } from './RetentionPage';
import { AdminNav, ApprovalStatusBadge, Mono, SettingsDiff, styles } from './ui';
import { useNotConfigured } from '@/api';
import { paths } from '@/app/paths';
import { formatTimestamp } from '@/lib/format';
import { Gate } from '@/components/access';

/** The current revision and value of what a change touches. */
function useCurrent(change: S.AdminChange | undefined) {
  const retention = useRetention(change?.kind === 'retention');
  const sso = useSsoSettings(change?.kind === 'sso_settings');
  const integration = useIntegration(change?.kind === 'audit_forwarding' ? change.integration : '');
  const held = useCaseOfChange(change?.kind === 'legal_hold_release' ? change.case_id : '');
  switch (change?.kind) {
    case 'legal_hold_release':
      // A release is bound to one hold, named by the millisecond it was set.
      return {
        revision: held.data?.legal_hold ? Date.parse(held.data.legal_hold.set_at) : undefined,
        value: held.data,
        error: held.error,
        refetch: () => void held.refetch(),
      };
    case 'retention':
      return {
        revision: retention.data?.revision,
        value: retention.data?.settings,
        error: retention.error,
      };
    case 'sso_settings':
      return { revision: sso.data?.revision, value: sso.data?.settings ?? null, error: sso.error };
    case 'audit_forwarding':
      return {
        revision: integration.data?.revision,
        value: integration.data,
        error: integration.error,
      };
    default:
      return { revision: undefined, value: undefined, error: null };
  }
}

/** A release of a legal hold: the case as it reads now, and what lifting does. */
function ReleaseDiff({
  caseId,
  held,
  unreadable,
}: {
  caseId: string;
  held: S.CaseView | undefined;
  unreadable: boolean;
}) {
  const hold = held?.legal_hold;
  return (
    <div className={styles.stack}>
      <KeyValues
        items={[
          [
            'Case',
            <Link key="c" to={paths.case(caseId)}>
              {held?.title ?? caseId}
            </Link>,
          ],
          [
            'Now',
            !held
              ? unreadable
                ? 'Unavailable (not readable)'
                : '…'
              : hold
                ? `On legal hold since ${formatTimestamp(hold.set_at)}, set by ${hold.set_by}`
                : 'Not on legal hold',
          ],
          ...(hold ? [['Hold reason', hold.reason] as const] : []),
          ['Requested', 'Lift the legal hold'],
        ]}
      />
      <p className={styles.muted} role="note">
        Until the release is executed the case stays on hold, and it stays on hold if the release
        fails. Afterwards its events are kept for it only as its state says: while it is open, and
        once closed until its legal period ends. Files attached to it are still kept.
      </p>
    </div>
  );
}

/**
 * What the requested periods would delete, for whoever decides or executes them: the server's
 * count, and that a shorter period is counted before anything is deleted.
 */
function RequestedRetention({
  requested,
  inForce,
}: {
  requested: S.RetentionSettings;
  inForce: S.RetentionSettings | undefined;
}) {
  const count = useRetentionCount(requested);
  const short = inForce ? shortened(inForce, requested) : [];
  return (
    <div className={styles.stack}>
      {short.length > 0 && (
        <p className={styles.warning} style={{ margin: 0 }}>
          Getting shorter: {short.join(', ')}. {SHORTER_PERIOD_NOTE}
        </p>
      )}
      <RetentionCount count={count} settings={requested} inForce={inForce} />
    </div>
  );
}

/**
 * One administrative change: current value against requested value, the state, and the
 * two-person controls (a second administrator decides; any administrator executes).
 */
export function AdminChangePage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getAdminChange">
        <ChangeBody id={id} />
      </Gate>
    </Page>
  );
}

function ChangeBody({ id }: { id: string }) {
  const { identity } = useAuth();
  const now = useNowTicking();
  const q = useAdminChange(id);
  const actions = useAdminChangeDecisions(id);
  const refused = useNotConfigured('executeAdminChange', id);
  const permission = useOperationAccess('approveAdminChange');
  const c = q.data;
  const current = useCurrent(c?.change);
  // What the server's capability list says it cannot execute, by the kind of change.
  const listed = useNotConfigured('executeAdminChange', c?.change.kind);
  const unavailable = refused ?? listed;

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!c)
    return (
      <div aria-busy="true" aria-label="Loading change">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );

  const title = changeTitle(c.change);
  const open = c.status === 'pending' || c.status === 'approved';
  const release = c.change.kind === 'legal_hold_release';
  const moved =
    open && !release && current.revision !== undefined && current.revision !== c.base_revision;
  // The request lifts one hold: none now, or a later one, and executing it fails.
  const heldCase = release ? (current.value as S.CaseView | undefined) : undefined;
  const otherHold =
    open &&
    heldCase !== undefined &&
    (!heldCase.legal_hold || Date.parse(heldCase.legal_hold.set_at) !== c.base_revision);

  return (
    <>
      <PageHeader
        title={title}
        meta={<ApprovalStatusBadge status={c.status} />}
        description={c.reason}
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'Admin changes', to: paths.adminChanges },
          { label: c.id },
        ]}
      />
      <AdminNav />
      <Card title="Decision">
        <div className={styles.stack}>
          {moved && (
            <p className={styles.warning} role="status">
              The object changed since the request (revision {current.revision}, request bound to{' '}
              {c.base_revision}). Executing it will fail; request the change again.
            </p>
          )}
          {otherHold && (
            <p className={styles.warning} role="status">
              {heldCase?.legal_hold
                ? 'The case is on another hold than the one this request is for.'
                : 'The case is not on legal hold now.'}{' '}
              Executing this request will fail.
            </p>
          )}
          <TwoPersonPanel
            request={{
              requested_by: c.requested_by,
              decided_by: c.decided_by ?? null,
              status: c.status,
            }}
            me={identity?.id ?? null}
            permission={permission}
            rule="any"
            actions={actions}
            unavailable={unavailable}
            what={
              c.change.kind === 'legal_hold_release'
                ? `lift the legal hold of case ${c.change.case_id}`
                : title.toLowerCase()
            }
            {...(release
              ? { executedNote: 'What only the hold kept may be deleted by a later expiry pass.' }
              : {})}
            onChanged={() => {
              void q.refetch();
              current.refetch?.();
            }}
          />
        </div>
      </Card>
      <Card title={release ? 'The hold' : 'Current and requested value'}>
        {c.change.kind === 'legal_hold_release' ? (
          <ReleaseDiff caseId={c.change.case_id} held={heldCase} unreadable={!!current.error} />
        ) : c.change.kind === 'audit_forwarding' ? (
          <KeyValues
            items={[
              [
                'Integration',
                current.value && 'name' in current.value ? (
                  <Link to={paths.integration(c.change.integration)}>{current.value.name}</Link>
                ) : (
                  <Mono>{c.change.integration}</Mono>
                ),
              ],
              [
                'Now',
                current.value && 'forward_audit' in current.value
                  ? `${current.value.enabled ? 'Enabled' : 'Disabled'}, ${current.value.forward_audit ? 'forwards the audit log' : 'does not forward the audit log'}`
                  : current.error
                    ? 'Unavailable (deleted, or not readable)'
                    : '…',
              ],
              ['Requested', FORWARDING_LABEL[c.change.operation]],
            ]}
          />
        ) : (
          <div className={styles.stack}>
            <SettingsDiff
              label="Current and requested settings"
              current={current.value}
              requested={c.change.settings}
            />
            {open && c.change.kind === 'retention' && (
              <RequestedRetention
                requested={c.change.settings}
                inForce={current.value as S.RetentionSettings | undefined}
              />
            )}
          </div>
        )}
      </Card>
      <Card title="Request">
        <KeyValues
          items={[
            ['Requested by', c.requested_by],
            ['Requested', <When key="r" at={c.requested_at} now={now} />],
            ['Expires', <When key="e" at={c.expires_at} now={now} />],
            ['Why', c.reason],
            ...(release
              ? [
                  [
                    'Lifts the hold set',
                    formatTimestamp(new Date(c.base_revision).toISOString()),
                  ] as const,
                ]
              : [
                  ['Bound to revision', String(c.base_revision)] as const,
                  [
                    'Current revision',
                    current.revision === undefined ? '—' : String(current.revision),
                  ] as const,
                ]),
            ['Decided by', c.decided_by ?? '—'],
            ['Decided', <When key="d" at={c.decided_at} now={now} />],
            ['Comment', c.comment ?? '—'],
            ['Executed by', c.executed_by ?? '—'],
            ['Executed', <When key="x" at={c.executed_at} now={now} />],
            ['Failure', c.failure ?? '—'],
            ['Identifier', <Mono key="i">{c.id}</Mono>],
          ]}
        />
      </Card>
    </>
  );
}
