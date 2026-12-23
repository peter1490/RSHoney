/**
 * The switch a `killswitch.release` request is about, as it is now. An execution answers with the
 * request only: whether the switch is released, whether the nodes apply the release, and what
 * could not be restored or published are on the switch, and are read from it.
 */

import { Link, useLocation } from 'react-router';
import { useApiQuery } from '@/api';
import type { ApprovalView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { Banner, Card, ErrorState, SkeletonText } from '@/components';
import { refreshInterval } from '@/domain/killStanding';
import { StaleWarning, SwitchProblems, useOutOfDate, Verdict } from '@/investigation';
import { useApprovalAgain } from './data';
import { APPROVAL_STATUS_LABEL, styles } from './ui';

/** The object of a release request that publishes past what restored nodes hold. */
const GENERATION = 'generation';

/** The API gives up on a request after this long (its default request timeout). */
const EXECUTION_LIMIT_MS = 30_000;

/**
 * The switch says that request `id` released it, while the request on screen does not say
 * "executed". Usually the request is just old: it was read before someone executed it, or its
 * answer is on the way. So it is read again, and only what that read says is called a stop.
 */
function StoppedExecution({ id }: { id: string }) {
  const now = useNowTicking();
  const q = useApprovalAgain(id);
  const a = q.data;
  if (!q.isFetchedAfterMount || q.isError || !a) return null;
  const stopped =
    a.effective_status === 'failed' ||
    (a.effective_status === 'executing' &&
      now - Date.parse(a.executed_at ?? '') > EXECUTION_LIMIT_MS);
  if (!stopped) return null;
  return (
    <Banner tone="danger" label="Released by this request all the same">
      <span>
        <strong>This request released the switch</strong>, although it is marked{' '}
        {APPROVAL_STATUS_LABEL[a.effective_status].toLowerCase()}: the execution stopped after the
        release was recorded.
      </span>
    </Banner>
  );
}

export function ReleaseOutcome({ a }: { a: ApprovalView }) {
  const location = useLocation();
  const link = (to: string) => withGlobalParams(to, location.search);
  const now = useNowTicking();
  const one = a.object_id !== GENERATION;
  const q = useApiQuery('getKillSwitch', one ? { path: { id: a.object_id } } : null, {
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchInterval: (query) => refreshInterval(query.state.data?.body, now),
  });
  const asOf = useOutOfDate(q, refreshInterval(q.data, now));
  if (!one)
    return (
      <Card title="Kill switches" subtitle="What each one’s nodes report">
        <p className={styles.muted}>
          This publishes past what restored nodes hold. Whether they apply what is published is on{' '}
          <Link to={link(paths.killSwitches)}>each kill switch</Link>.
        </p>
      </Card>
    );
  const k = q.data;
  return (
    <Card
      title="The kill switch"
      subtitle={k?.state === 'released' ? 'Released' : 'What this request would release'}
    >
      {!k ? (
        q.isError ? (
          <ErrorState
            title="The state of the switch is not known"
            error={q.error}
            onRetry={() => void q.refetch()}
            compact
          />
        ) : (
          <SkeletonText lines={3} lineHeight={14} />
        )
      ) : (
        <div className={styles.stack}>
          {typeof asOf === 'number' && <StaleWarning at={asOf} reason={q.error?.message} />}
          {k.release_approval === a.id && a.effective_status !== 'executed' && (
            <StoppedExecution id={a.id} />
          )}
          {k.state === 'engaged' && (
            <p className={styles.muted}>Still engaged: nothing is released.</p>
          )}
          <Verdict k={k} asOf={asOf} />
          <SwitchProblems k={k} />
          <p style={{ margin: 0 }}>
            <Link to={link(paths.killSwitch(k.id))}>Open the kill switch and every node</Link>
          </p>
        </div>
      )}
    </Card>
  );
}
