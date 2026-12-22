import { Link, useParams } from 'react-router';
import type { AdminChange } from '@/api/schemas';
import { useAuth, useOperationAccess } from '@/auth';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { useTimeRange } from '@/app/time';
import { FORWARDING_LABEL, changeTitle } from './changes';
import {
  useAdminChange,
  useAdminChangeDecisions,
  useIntegration,
  useRetention,
  useSsoSettings,
} from './data';
import { TwoPersonPanel } from './TwoPersonPanel';
import { AdminNav, ApprovalStatusBadge, Mono, SettingsDiff, styles } from './ui';
import { useNotConfigured } from '@/api';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

/** The current revision and value of what a change touches. */
function useCurrent(change: AdminChange | undefined) {
  const retention = useRetention(change?.kind === 'retention');
  const sso = useSsoSettings(change?.kind === 'sso_settings');
  const integration = useIntegration(change?.kind === 'audit_forwarding' ? change.integration : '');
  switch (change?.kind) {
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
  const { now } = useTimeRange();
  const q = useAdminChange(id);
  const actions = useAdminChangeDecisions(id);
  const unavailable = useNotConfigured('executeAdminChange', id);
  const permission = useOperationAccess('approveAdminChange');
  const c = q.data;
  const current = useCurrent(c?.change);

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!c)
    return (
      <div aria-busy="true" aria-label="Loading change">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );

  const title = changeTitle(c.change);
  const open = c.status === 'pending' || c.status === 'approved';
  const moved = open && current.revision !== undefined && current.revision !== c.base_revision;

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
            what={title.toLowerCase()}
            onChanged={() => void q.refetch()}
          />
        </div>
      </Card>
      <Card title="Current and requested value">
        {c.change.kind === 'audit_forwarding' ? (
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
          <SettingsDiff
            label="Current and requested settings"
            current={current.value}
            requested={c.change.settings}
          />
        )}
      </Card>
      <Card title="Request">
        <KeyValues
          items={[
            ['Requested by', c.requested_by],
            ['Requested', <When key="r" at={c.requested_at} now={now} />],
            ['Expires', <When key="e" at={c.expires_at} now={now} />],
            ['Why', c.reason],
            ['Bound to revision', String(c.base_revision)],
            ['Current revision', current.revision === undefined ? '—' : String(current.revision)],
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
