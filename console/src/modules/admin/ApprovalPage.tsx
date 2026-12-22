import { Link, useParams } from 'react-router';
import { useApiQuery, useInvalidateModules } from '@/api';
import type { ApprovalView } from '@/api/schemas';
import { useAuth, usePermission } from '@/auth';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { FidelityGate, JsonTree } from '@/investigation';
import { useNowTicking } from '@/app/time';
import { quoteValue } from '@/lib/query';
import { useApproval, useApprovalDecisions } from './data';
import { ReleaseOutcome } from './ReleaseOutcome';
import { TwoPersonPanel } from './TwoPersonPanel';
import { AdminNav, ApprovalStatusBadge, Mono, styles } from './ui';
import { useNotConfigured } from '@/api';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';
import { APPROVAL_KIND_PERMISSION, approvalKindLabel } from '@/components/approval';

/** The profile a gate-override request names (`change.profile`, or the object itself). */
function overriddenProfile(a: ApprovalView): string {
  const p = a.change.profile;
  return typeof p === 'string' && p.length > 0 && p.length <= 200 ? p : a.object_id;
}

/**
 * The fidelity gate an approver sees before granting an exposure or a gate override (docs/05
 * W4): for an exposure, the gate of every profile the decoy serves (read with `getDecoy`).
 */
function GateCard({ a }: { a: ApprovalView }) {
  // The internal ranges are changed by the same kind of request: there is no decoy to show.
  const exposure = a.kind === 'decoy.exposure';
  const decoy = useApiQuery('getDecoy', exposure ? { path: { id: a.object_id } } : null);
  const profiles = exposure
    ? (decoy.data?.spec.profiles ?? []).map((p) => p.profile)
    : [overriddenProfile(a)];
  return (
    <Card
      title="Fidelity gate"
      subtitle={
        exposure
          ? 'How close to the real system the decoy answers, profile by profile, before it faces the internet'
          : 'The gate this request would let the profile past'
      }
    >
      {exposure && decoy.isError ? (
        <ErrorState error={decoy.error} onRetry={() => void decoy.refetch()} />
      ) : exposure && decoy.isPending ? (
        <SkeletonText lines={3} lineHeight={14} />
      ) : profiles.length === 0 ? (
        <p className={styles.muted}>The decoy serves no profile.</p>
      ) : (
        <div className={styles.stack}>
          {profiles.map((p) => (
            <div key={p} className={styles.stack}>
              <Mono>{p}</Mono>
              <FidelityGate profile={p} />
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

/**
 * One two-person request: what will change, who asked and why, until when, the decision and
 * the execution, with the controls the caller may use. Exposure and gate-override requests show
 * the fidelity gate before the decision (W4).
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
  const now = useNowTicking();
  const q = useApproval(id);
  const actions = useApprovalDecisions(id);
  const refused = useNotConfigured('executeApproval', id);
  const a = q.data;
  // What the server's capability list says it cannot execute, by the kind of request.
  const listed = useNotConfigured('executeApproval', a?.kind);
  const unavailable = refused ?? listed;
  const permission = usePermission(a ? APPROVAL_KIND_PERMISSION[a.kind] : 'policy.change');
  const audit = usePermission('audit.read');
  const invalidate = useInvalidateModules();
  const release = a?.kind === 'killswitch.release';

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
      {((a.kind === 'decoy.exposure' && a.object_id !== 'internal_ranges') ||
        a.kind === 'profile.gate_override') && <GateCard a={a} />}
      {release && <ReleaseOutcome a={a} />}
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
          unavailable={unavailable}
          what={a.summary}
          {...(release
            ? {
                executedNote: 'Whether the nodes apply the release is shown on this page.',
                conflictMayFollow: true,
              }
            : {})}
          onChanged={() => {
            void q.refetch();
            // Whatever the answer, a release may have changed the switch and the fleet.
            if (release) void invalidate(['fleet']);
          }}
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
