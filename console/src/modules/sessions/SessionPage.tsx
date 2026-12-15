import { AlertTriangle } from 'lucide-react';
import { useMemo } from 'react';
import { useParams } from 'react-router';
import type { SessionDetail } from '@/api/schemas';
import { paths } from '@/app/paths';
import {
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
import { EntityLink } from '@/investigation';
import { formatDuration, formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useSession } from './data';
import { AttributionTab } from './session/AttributionTab';
import { CredentialsTab } from './session/CredentialsTab';
import { EventTab } from './session/EventTab';
import { EvidenceTab } from './session/EvidenceTab';
import { FilesTab } from './session/FilesTab';
import { exposureOf, transactionsOf, type TxView } from './session/model';
import { SessionActions } from './session/SessionActions';
import { TerminalTab } from './session/TerminalTab';
import { TimelineTab } from './session/TimelineTab';
import styles from './session/session.module.css';

export type SessionTab =
  'timeline' | 'terminal' | 'credentials' | 'files' | 'attribution' | 'evidence' | 'event';

const TERMINAL_PROTOCOLS = new Set(['ssh', 'telnet']);

function hasTerminal(d: SessionDetail, txs: readonly TxView[]): boolean {
  return (
    TERMINAL_PROTOCOLS.has((d.protocol ?? '').toLowerCase()) ||
    txs.some((t) => t.dataset === 'rshoney.command' || t.dataset === 'rshoney.line')
  );
}

function tabsFor(d: SessionDetail, txs: readonly TxView[]): TabItem<SessionTab>[] {
  return [
    { id: 'timeline', label: 'Timeline', count: d.transaction_count },
    ...(hasTerminal(d, txs) ? [{ id: 'terminal' as const, label: 'Terminal replay' }] : []),
    { id: 'credentials', label: 'Credentials', count: d.credential_count },
    { id: 'files', label: 'Files', count: txs.filter((t) => t.file).length },
    { id: 'attribution', label: 'Attribution' },
    { id: 'evidence', label: 'Evidence', count: d.links.length },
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

function Header({ d, txs }: { d: SessionDetail; txs: readonly TxView[] }) {
  const degraded = txs.filter((t) => t.fidelity === 'degraded').length;
  const synthetic = txs.filter((t) => t.fidelity === 'synthetic').length;
  const end = d.ended_at ? Date.parse(d.ended_at) : null;
  return (
    <PageHeader
      breadcrumbs={[{ label: 'Sessions', to: paths.sessions }, { label: d.id }]}
      title={<span className="mono">{d.id}</span>}
      meta={
        <span className={styles.headerMeta}>
          {d.severity && <SeverityBadge severity={d.severity} />}
          {d.max_stage && <StageBadge stage={d.max_stage} />}
          {d.source_class && <SourceClassBadge value={d.source_class} />}
          {(d.response_sources ?? []).map((r) => (
            <ResponseSourceBadge key={r} source={r} />
          ))}
          {degraded > 0 && <FidelityBadge fidelity="degraded" count={degraded} />}
          {synthetic > 0 && <FidelityBadge fidelity="synthetic" count={synthetic} />}
        </span>
      }
      description={
        <span className={styles.summaryLine}>
          <span>{(d.protocol ?? 'unknown').toUpperCase()} from</span>
          {d.source_ip ? <EntityLink kind="ip" id={d.source_ip} /> : <span>an unknown source</span>}
          <span>to</span>
          {d.decoy_id ? <EntityLink kind="decoy" id={d.decoy_id} /> : <span>a decoy</span>}
          <span>
            {d.destination_port !== null && d.destination_port !== undefined
              ? `port ${d.destination_port} · `
              : ''}
            {formatTimestamp(d.started_at)}
            {end !== null
              ? ` · ${formatDuration(end - Date.parse(d.started_at))}`
              : ' · ongoing'} · {formatInt(d.transaction_count)} transactions
          </span>
          {d.actor_id && (
            <>
              <span>· actor</span>
              <EntityLink kind="actor" id={d.actor_id} />
            </>
          )}
        </span>
      }
      actions={<SessionActions session={d} />}
    />
  );
}

/**
 * Session view (docs/05 §2.3) on `getSession`: header with severity, stage, response sources and
 * fidelity markers; actions (`runSessionAction`); tabs for the timeline and transactions (bytes
 * from `getSessionReplay`), terminal replay, credentials, files, attribution, evidence and raw
 * events. Tab and transaction are in the URL.
 */
export function SessionPage() {
  const { id = '' } = useParams();
  const q = useSession(id);
  const [tabParam] = useSearchParamState('tab', 'timeline');
  const [txId] = useSearchParamState('tx', '');
  const setParams = useSetSearchParams();
  const txs = useMemo(() => (q.data ? transactionsOf(q.data) : []), [q.data]);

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
  const tabs = tabsFor(d, txs);
  const tab: SessionTab = tabs.find((t) => t.id === tabParam)?.id ?? 'timeline';
  const selectTx = (txid: string) => setParams({ tx: txid });
  const setTab = (t: SessionTab) => setParams({ tab: t === 'timeline' ? null : t }, false);
  const degraded = txs.filter((t) => t.fidelity === 'degraded').length;
  const exposure = exposureOf(d);

  return (
    <Page>
      <Header d={d} txs={txs} />
      {degraded > 0 && (
        <div className={`${styles.banner} ${styles.bannerWarning}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            {degraded} {degraded === 1 ? 'response was' : 'responses were'} degraded: the decoy had
            no exact answer and the attacker may have noticed.
          </span>
        </div>
      )}
      {exposure === 'internal' && (
        <div className={`${styles.banner} ${styles.bannerDanger}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            Internal decoy: nothing legitimate should ever touch it. Pivot to the EDR for{' '}
            {d.source_ip ?? 'the source'}.
          </span>
        </div>
      )}
      <div>
        <Tabs label="Session views" idPrefix="session" tabs={tabs} value={tab} onChange={setTab} />
        <TabPanel idPrefix="session" tabId={tab}>
          {tab === 'timeline' && (
            <TimelineTab detail={d} transactions={txs} txId={txId || null} onSelect={selectTx} />
          )}
          {tab === 'terminal' && <TerminalTab detail={d} />}
          {tab === 'credentials' && <CredentialsTab transactions={txs} />}
          {tab === 'files' && <FilesTab transactions={txs} />}
          {tab === 'attribution' && <AttributionTab detail={d} transactions={txs} />}
          {tab === 'evidence' && (
            <EvidenceTab
              detail={d}
              onShowTransaction={(tx) => setParams({ tab: null, tx }, false)}
            />
          )}
          {tab === 'event' && (
            <EventTab transactions={txs} txId={txId || null} onSelect={selectTx} />
          )}
        </TabPanel>
      </div>
    </Page>
  );
}
