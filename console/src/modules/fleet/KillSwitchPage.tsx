import { Link, useLocation, useParams } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Card, ErrorState, KeyValues, Page, PageHeader, Skeleton } from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useApprovalsFor, useKillSwitch } from './data';
import { AffectedLink } from './EngageKillSwitchDialog';
import { KillSwitchStateBadge } from './KillSwitchesPage';
import { FleetNav, styles } from './ui';
import { SCOPE_EFFECT, SCOPE_LABEL } from './vocab';
import { ApprovalRequest, ApprovalStatus } from '@/components/approval';

/**
 * One kill switch: scope, target, reason, the objects it stopped and, while engaged, the
 * two-person release request (`killswitch.release`). A session switch is one-shot.
 */
export function KillSwitchPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const k = useKillSwitch(id);
  const approvals = useApprovalsFor(id, !!k.data);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Kill switches', to: link(paths.killSwitches) },
  ];
  if (k.isPending)
    return (
      <Page>
        <PageHeader title="Kill switch" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!k.data)
    return (
      <Page>
        <PageHeader title="Kill switch" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={k.error} onRetry={() => void k.refetch()} />
      </Page>
    );
  const s = k.data;
  const pending = (approvals.data?.items ?? []).filter((a) => a.effective_status === 'pending');
  const title = `${SCOPE_LABEL[s.scope]}${s.target ? `: ${s.target}` : ''}`;
  const target =
    s.scope === 'decoy' && s.target ? (
      <Link to={link(paths.decoy(s.target))}>{s.target}</Link>
    ) : s.scope === 'sensor' && s.target ? (
      <Link to={link(paths.sensor(s.target))}>{s.target}</Link>
    ) : (
      (s.target ?? '—')
    );

  return (
    <Page>
      <PageHeader
        title={title}
        breadcrumbs={[...crumbs, { label: s.id }]}
        meta={<KillSwitchStateBadge state={s.state} />}
      />
      <FleetNav />
      <div className={styles.grid2}>
        <Card title="Switch">
          <KeyValues
            label="Switch"
            items={[
              ['Scope', SCOPE_LABEL[s.scope]],
              ['Effect', SCOPE_EFFECT[s.scope]],
              ['Target', target],
              ['Reason', <span key="r">{s.reason}</span>],
              ['Engaged', `${formatTimestamp(s.engaged_at)} by ${s.engaged_by}`],
              [
                'Released',
                s.released_at
                  ? `${formatTimestamp(s.released_at)} by ${s.released_by ?? 'unknown'}`
                  : 'No',
              ],
              [
                'Release approval',
                s.release_approval ? (
                  <Link to={link(paths.approval(s.release_approval))}>{s.release_approval}</Link>
                ) : (
                  '—'
                ),
              ],
              [
                'Identifier',
                <span key="i" className="mono">
                  {s.id}
                </span>,
              ],
            ]}
          />
        </Card>
        <Card title="Objects stopped" subtitle={`${formatInt(s.affected.length)} when engaged`}>
          {s.affected.length === 0 ? (
            <p className={styles.muted}>Nothing was running in its scope.</p>
          ) : (
            <ul className={styles.list} aria-label="Objects stopped">
              {s.affected.map((a) => (
                <li key={a}>
                  <AffectedLink entry={a} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      {s.state === 'engaged' && s.scope !== 'session' && (
        <Card title="Release">
          {pending.length > 0 ? (
            <div className={styles.stack}>
              {pending.map((a) => (
                <ApprovalStatus key={a.id} approval={a} />
              ))}
            </div>
          ) : (
            <ApprovalRequest
              invalidates={['approvals', 'fleet']}
              kind="killswitch.release"
              objectId={s.id}
              what="Releasing this kill switch"
            />
          )}
        </Card>
      )}
    </Page>
  );
}
