import { Link, useLocation, useParams } from 'react-router';
import type { KillNotification, KillSwitch, NotificationState } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import {
  Badge,
  Banner,
  Card,
  ErrorState,
  KeyValues,
  Page,
  PageHeader,
  Skeleton,
} from '@/components';
import { ApprovalRequest, ApprovalStatus } from '@/components/approval';
import { hasAheadNodes, refreshInterval } from '@/domain/killStanding';
import { StaleWarning, SwitchProblems, useOutOfDate, Verdict } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useApprovalsFor, useKillSwitch } from './data';
import { AffectedLink } from './EngageKillSwitchDialog';
import { NodeTable } from './StandingViews';
import { KillSwitchStateBadge } from './KillSwitchesPage';
import { ReleasePanel } from './ReleasePanel';
import { FleetNav, styles } from './ui';
import { SCOPE_EFFECT, SCOPE_LABEL } from './vocab';

/** Requests of `killswitch.release` that still wait for a decision or for their execution. */
const isOpen = (status: string) => status === 'pending' || status === 'approved';

/**
 * One kill switch: first whether the nodes apply it, then what could not be done, every node,
 * what it stopped and, while engaged, the two-person release. A session switch is one-shot.
 */
export function KillSwitchPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const k = useKillSwitch(id);
  const now = useNowTicking();
  const asOf = useOutOfDate(k, refreshInterval(k.data, now));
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
  const title = `${SCOPE_LABEL[s.scope]}${s.target ? `: ${s.target}` : ''}`;

  return (
    <Page>
      <PageHeader
        title={title}
        breadcrumbs={[...crumbs, { label: s.id }]}
        meta={<KillSwitchStateBadge k={s} />}
      />
      <FleetNav />
      {typeof asOf === 'number' && <StaleWarning at={asOf} reason={k.error?.message} />}
      <Verdict k={s} asOf={asOf} />
      <SwitchProblems k={s} />
      {hasAheadNodes(s) && <Restored />}
      <Card title="Nodes" subtitle="What each node reports, worst first">
        <NodeTable k={s} now={now} outOfDate={asOf !== null} />
      </Card>
      {s.state === 'engaged' && s.scope !== 'session' && <ReleasePanel k={s} />}
      <div className={styles.grid2}>
        <SwitchCard s={s} link={link} />
        <Card title="Objects stopped" subtitle={`${formatInt(s.affected.length)} when engaged`}>
          {s.affected.length === 0 ? (
            <p className={styles.muted}>Nothing was running in its scope.</p>
          ) : (
            <ul className={`${styles.list} linked-text`} aria-label="Objects stopped">
              {s.affected.map((a) => (
                <li key={a}>
                  <AffectedLink entry={a} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </Page>
  );
}

/**
 * The control plane was restored from a backup: nodes report a list newer than the published
 * one, and a two-person request on the object `generation` publishes past what they have.
 */
function Restored() {
  const approvals = useApprovalsFor('generation', true);
  const open = (approvals.data?.items ?? []).filter((a) => isOpen(a.effective_status));
  return (
    <Card title="The control plane was restored" subtitle="Nodes hold a newer list than published">
      <div className={styles.stack}>
        <Banner tone="danger" label="Restore warning">
          <span>
            Publishing past what the nodes hold releases every kill switch engaged after the
            restored backup that was not engaged again. Engage them again first.
          </span>
        </Banner>
        {open.length > 0 ? (
          open.map((a) => <ApprovalStatus key={a.id} approval={a} />)
        ) : (
          <ApprovalRequest
            invalidates={['approvals', 'fleet']}
            kind="killswitch.release"
            objectId="generation"
            what="Publishing past what the nodes hold"
          />
        )}
      </div>
    </Card>
  );
}

const NOTIFICATION = {
  queued: { label: 'Queued: nothing says it arrived yet', tone: 'info' },
  delivered: { label: 'Delivered', tone: 'success' },
  given_up: { label: 'Given up: the receiver never accepted it', tone: 'danger' },
  not_queued: { label: 'Not queued: nobody was told', tone: 'danger' },
} as const satisfies Record<NotificationState, unknown>;

/** Where the notification of the last change is: a queued one is not a delivered one. */
function Notification({ n }: { n: KillNotification }) {
  const { label, tone } = NOTIFICATION[n.state];
  return (
    <span>
      <Badge tone={tone}>{label}</Badge>{' '}
      {n.of === 'engaged' ? 'of the engagement' : 'of the release'}, since {formatTimestamp(n.at)}
      {n.attempts != null && `, ${n.attempts} ${n.attempts === 1 ? 'attempt' : 'attempts'}`}
      {n.detail && `: ${n.detail}`}
    </span>
  );
}

function SwitchCard({ s, link }: { s: KillSwitch; link: (to: string) => string }) {
  const target =
    s.scope === 'decoy' && s.target ? (
      <Link to={link(paths.decoy(s.target))}>{s.target}</Link>
    ) : s.scope === 'sensor' && s.target ? (
      <Link to={link(paths.sensor(s.target))}>{s.target}</Link>
    ) : (
      (s.target ?? '—')
    );
  const keep = s.keep_paused;
  return (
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
            'Stays paused on release',
            keep?.all
              ? 'Every decoy it paused'
              : keep?.decoys?.length
                ? keep.decoys.join(', ')
                : '—',
          ],
          [
            'First kill list carrying it',
            s.kill_list_generation == null ? 'None yet' : String(s.kill_list_generation),
          ],
          ...(s.notification
            ? [['Notification', <Notification key="n" n={s.notification} />] as const]
            : []),
          [
            'Identifier',
            <span key="i" className="mono">
              {s.id}
            </span>,
          ],
        ]}
      />
    </Card>
  );
}
