import { AlertTriangle, TerminalSquare } from 'lucide-react';
import { useParams } from 'react-router';
import { useSession } from '@/api/queries';
import type { SessionDetail } from '@/api/types';
import { paths } from '@/app/paths';
import {
  Badge,
  ErrorState,
  FidelityBadge,
  Page,
  PageHeader,
  ResponseSourceBadge,
  SeverityBadge,
  Skeleton,
  SkeletonText,
  SourceClassBadge,
  StageBadge,
  TabPanel,
  Tabs,
  type TabItem,
} from '@/components';
import { EntityLink, TerminalReplay } from '@/investigation';
import { formatDuration, formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { AttributionTab } from './session/AttributionTab';
import { CredentialsTab } from './session/CredentialsTab';
import { DiffTab } from './session/DiffTab';
import { EventTab } from './session/EventTab';
import { EvidenceTab } from './session/EvidenceTab';
import { FilesTab } from './session/FilesTab';
import { SessionActions } from './session/SessionActions';
import { TimelineTab } from './session/TimelineTab';
import styles from './session/session.module.css';

export type SessionTab =
  'timeline' | 'terminal' | 'credentials' | 'files' | 'attribution' | 'evidence' | 'diff' | 'event';
const TAB_IDS: readonly SessionTab[] = [
  'timeline',
  'terminal',
  'credentials',
  'files',
  'attribution',
  'evidence',
  'diff',
  'event',
];

function tabsFor(d: SessionDetail): TabItem<SessionTab>[] {
  const degraded = d.transactions.filter((t) => t.referenceResponse).length;
  return [
    { id: 'timeline', label: 'Timeline', count: d.transactions.length },
    ...(d.terminal ? [{ id: 'terminal' as const, label: 'Terminal replay' }] : []),
    { id: 'credentials', label: 'Credentials', count: d.credentials.length },
    { id: 'files', label: 'Files', count: d.artifacts.length },
    { id: 'attribution', label: 'Attribution' },
    { id: 'evidence', label: 'Evidence' },
    ...(degraded ? [{ id: 'diff' as const, label: 'Reference diff', count: degraded }] : []),
    { id: 'event', label: 'Raw event' },
  ];
}

function SessionSkeleton() {
  return (
    <Page>
      <div
        style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}
        aria-busy="true"
        aria-label="Loading session"
      >
        <Skeleton width={180} height={12} />
        <Skeleton width={420} height={28} />
        <Skeleton width={640} height={14} />
      </div>
      <Skeleton height={36} block />
      <div className={styles.skeletonBlock}>
        <SkeletonText lines={12} lineHeight={16} />
      </div>
    </Page>
  );
}

/**
 * Session view (docs/05 §2.3): header with severity, stage, response sources and fidelity
 * markers; actions; tabs for the timeline and transactions, terminal replay, credentials, files,
 * attribution, evidence, reference diff and raw events. Tab and transaction are in the URL.
 */
export function SessionPage() {
  const { id = '' } = useParams();
  const q = useSession(id);
  const [tabParam] = useSearchParamState('tab', 'timeline');
  const [txId] = useSearchParamState('tx', '');
  const setParams = useSetSearchParams();

  if (q.isPending) return <SessionSkeleton />;
  if (q.isError) {
    return (
      <Page>
        <PageHeader
          title={`Session ${id}`}
          breadcrumbs={[{ label: 'Sessions', to: paths.sessions }, { label: id }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  }
  const d = q.data;
  const s = d.session;
  const tabs = tabsFor(d);
  const tab: SessionTab =
    (TAB_IDS as readonly string[]).includes(tabParam) && tabs.some((t) => t.id === tabParam)
      ? (tabParam as SessionTab)
      : 'timeline';
  const selectTx = (txid: string) => setParams({ tx: txid });
  const setTab = (t: SessionTab) => setParams({ tab: t === 'timeline' ? null : t }, false);

  return (
    <Page>
      <PageHeader
        breadcrumbs={[{ label: 'Sessions', to: paths.sessions }, { label: s.id }]}
        title={<span className="mono">{s.id}</span>}
        meta={
          <span className={styles.headerMeta}>
            <SeverityBadge severity={s.severity} />
            {s.stage && <StageBadge stage={s.stage} />}
            <SourceClassBadge value={s.sourceClass} />
            {s.responseSources.map((r) => (
              <ResponseSourceBadge key={r} source={r} />
            ))}
            {s.degradedCount > 0 && <FidelityBadge fidelity="degraded" count={s.degradedCount} />}
            {s.syntheticCount > 0 && (
              <FidelityBadge fidelity="synthetic" count={s.syntheticCount} />
            )}
            {s.interactive && (
              <Badge tone="danger" icon={<TerminalSquare size={11} aria-hidden="true" />}>
                interactive
              </Badge>
            )}
          </span>
        }
        description={
          <span className={styles.summaryLine}>
            <span>{s.protocol.toUpperCase()} from</span>
            <EntityLink kind="ip" id={s.source.ip} />
            <span>
              AS{s.source.asn} {s.source.asOrg}, {s.source.country}
              {s.source.hostname ? ` (${s.source.hostname})` : ''} to
            </span>
            <EntityLink kind="decoy" id={s.decoy.id} label={s.decoy.persona} />
            <span>
              {s.decoy.product} · {formatTimestamp(s.startedAt)} · {formatDuration(s.durationMs)} ·{' '}
              {formatInt(s.transactionCount)} transactions
            </span>
            {s.actor && (
              <>
                <span>· actor</span>
                <EntityLink kind="actor" id={s.actor.id} label={s.actor.name} />
              </>
            )}
          </span>
        }
        actions={<SessionActions session={s} />}
      />
      {s.degradedCount > 0 && (
        <div className={`${styles.banner} ${styles.bannerWarning}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            {s.degradedCount} {s.degradedCount === 1 ? 'response was' : 'responses were'} degraded:
            the decoy had no exact answer and the attacker may have noticed.{' '}
            <button type="button" className="linkButton" onClick={() => setTab('diff')}>
              Compare with the reference
            </button>
          </span>
        </div>
      )}
      {s.decoy.exposure === 'internal' && (
        <div className={`${styles.banner} ${styles.bannerDanger}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            Internal decoy: nothing legitimate should ever touch it. Pivot to the EDR for{' '}
            {s.source.hostname ?? s.source.ip}.
          </span>
        </div>
      )}
      <div>
        <Tabs label="Session views" idPrefix="session" tabs={tabs} value={tab} onChange={setTab} />
        <TabPanel idPrefix="session" tabId={tab}>
          {tab === 'timeline' && <TimelineTab detail={d} txId={txId || null} onSelect={selectTx} />}
          {tab === 'terminal' && d.terminal && (
            <div className={styles.panel}>
              <TerminalReplay
                key={s.id}
                events={d.terminal}
                label={`Recorded ${s.protocol.toUpperCase()} stream`}
              />
            </div>
          )}
          {tab === 'credentials' && <CredentialsTab detail={d} />}
          {tab === 'files' && <FilesTab detail={d} />}
          {tab === 'attribution' && <AttributionTab detail={d} />}
          {tab === 'evidence' && <EvidenceTab detail={d} />}
          {tab === 'diff' && <DiffTab detail={d} txId={txId || null} onSelect={selectTx} />}
          {tab === 'event' && <EventTab detail={d} txId={txId || null} onSelect={selectTx} />}
        </TabPanel>
      </div>
    </Page>
  );
}
