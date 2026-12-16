import { Link, useParams } from 'react-router';
import { useAuth, usePermission } from '@/auth';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { JsonTree } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { quoteValue } from '@/lib/query';
import { useApproval, useApprovalDecisions } from './data';
import { TwoPersonPanel } from './TwoPersonPanel';
import { AdminNav, ApprovalStatusBadge, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';
import { APPROVAL_KIND_PERMISSION, approvalKindLabel } from '@/components/approval';

/**
 * One two-person request: what will change, who asked and why, until when, the decision and
 * the execution, with the controls the caller may use.
 */
export function ApprovalPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getApproval">
        <ApprovalBody id={id} />
      </Gate>
    </Page>
  );
}

function ApprovalBody({ id }: { id: string }) {
  const { identity } = useAuth();
  const { now } = useTimeRange();
  const q = useApproval(id);
  const actions = useApprovalDecisions(id);
  const a = q.data;
  const permission = usePermission(a ? APPROVAL_KIND_PERMISSION[a.kind] : 'policy.change');
  const audit = usePermission('audit.read');

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!a)
    return (
      <div aria-busy="true" aria-label="Loading request">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );

  return (
    <>
      <PageHeader
        title={approvalKindLabel(a.kind)}
        meta={<ApprovalStatusBadge status={a.effective_status} />}
        description={a.summary}
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'Approvals', to: paths.approvals() },
          { label: a.id },
        ]}
      />
      <AdminNav />
      <Card title="Decision">
        <TwoPersonPanel
          request={{
            requested_by: a.requested_by,
            decided_by: a.decided_by ?? null,
            status: a.effective_status,
          }}
          me={identity?.id ?? null}
          permission={permission}
          rule="requester_or_approver"
          actions={actions}
          what={a.summary}
          onChanged={() => void q.refetch()}
        />
      </Card>
      <Card title="Request">
        <KeyValues
          items={[
            ['Requested by', a.requested_by],
            ['Requested', <When key="r" at={a.requested_at} now={now} />],
            ['Expires', <When key="e" at={a.expires_at} now={now} />],
            ['Why', a.reason],
            ['Object', <Mono key="o">{a.object_id}</Mono>],
            ['Bound to object revision', String(a.object_revision)],
            ['Change digest (SHA-256)', <Mono key="d">{a.change_digest}</Mono>],
            ['Identifier', <Mono key="i">{a.id}</Mono>],
          ]}
        />
      </Card>
      <Card title="What will change">
        <div className={styles.stack}>
          <p className={styles.muted}>{a.summary}</p>
          <JsonTree value={a.change} label="Requested change" defaultExpandDepth={3} />
        </div>
      </Card>
      {(a.decided_by || a.executed_by || a.failure) && (
        <Card title="Outcome">
          <KeyValues
            items={[
              ...(a.decided_by
                ? ([
                    ['Decided by', a.decided_by],
                    ['Decided', <When key="d" at={a.decided_at} now={now} />],
                    ['Comment', a.decision_comment ?? '—'],
                  ] as const)
                : []),
              ...(a.executed_by
                ? ([
                    ['Executed by', a.executed_by],
                    ['Executed', <When key="x" at={a.executed_at} now={now} />],
                  ] as const)
                : []),
              ...(a.failure ? ([['Failure', <Mono key="f">{a.failure}</Mono>]] as const) : []),
            ]}
          />
        </Card>
      )}
      {audit.allowed && (
        <p className={styles.muted}>
          <Link to={paths.auditQuery(`approval:${quoteValue(a.id)}`)}>
            Audit records of this request
          </Link>
        </p>
      )}
    </>
  );
}
