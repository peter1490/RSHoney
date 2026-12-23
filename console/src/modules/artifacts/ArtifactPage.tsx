import { Share2 } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import type {
  ArtifactIndicator,
  ArtifactSighting,
  ArtifactWithAnalysis,
  SandboxContact,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { usePermission } from '@/auth';
import {
  ActionLink,
  Badge,
  Card,
  CopyButton,
  EmptyState,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
  TabPanel,
  Tabs,
  type TabItem,
} from '@/components';
import { ApiHuntButton, DataTable, EntityLink, type ColumnDef } from '@/investigation';
import { formatBytes } from '@/lib/bytes';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import {
  destinationIndicatorOf,
  indicatorFromAnalysis,
  uniqueIndicators,
  urlIndicatorOf,
  type Indicator,
} from '@/lib/indicators';
import { quoteValue } from '@/lib/query';
import { ArchivePanel } from './ArchivePanel';
import {
  CHANNEL_LABEL,
  CONFIDENCE_LABEL,
  DETONATION_LABEL,
  VERDICT_LABEL,
  VerdictBadge,
} from './ArtifactsPage';
import { SharePanel } from './SharePanel';
import { useArtifact } from './data';
import styles from './artifacts.module.css';
import { paths } from '@/app/paths';

export type ArtifactTab = 'overview' | 'analysis' | 'indicators' | 'sandbox' | 'sightings';

export { CHANNEL_LABEL };

const METHOD_LABEL = {
  signature: 'Signature rule',
  structural_digest: 'Structural digest',
  similarity_digest: 'Similarity digest (TLSH)',
  structural_similarity: 'Structural similarity',
} as const;

function tabsOf(a: ArtifactWithAnalysis): TabItem<ArtifactTab>[] {
  const indicators = (a.analysis?.indicators?.length ?? 0) + (a.sandbox?.network?.length ?? 0);
  return [
    { id: 'overview', label: 'Overview' },
    { id: 'analysis', label: 'Static analysis' },
    { id: 'indicators', label: 'Indicators', count: indicators },
    { id: 'sandbox', label: 'Sandbox' },
    { id: 'sightings', label: 'Sightings', count: a.recent_sightings.length },
  ];
}

/** Attacker-controlled or extracted text: shown as text, never as a link. */
function Inert({ value }: { value: string | null | undefined }) {
  return <span className={`${styles.mono} ${styles.note}`}>{value || '—'}</span>;
}

function HashRow({ label, value }: { label: string; value: string | null | undefined }) {
  return (
    <>
      <dt>{label}</dt>
      <dd className={styles.hashRow}>
        {value ? (
          <>
            <span className={`${styles.mono} ${styles.note}`}>{value}</span>
            <CopyButton value={value} label={`Copy ${label}`} />
          </>
        ) : (
          '—'
        )}
      </dd>
    </>
  );
}

function Overview({ a }: { a: ArtifactWithAnalysis }) {
  const { search } = useLocation();
  const fam = a.analysis?.family;
  return (
    <div className={styles.grid2}>
      <Card title="Hashes">
        <dl className={styles.dl}>
          <HashRow label="SHA-256" value={a.sha256} />
          <HashRow label="SHA-1" value={a.sha1} />
          <HashRow label="MD5" value={a.md5} />
          <HashRow label="TLSH" value={a.tlsh} />
        </dl>
      </Card>
      <Card title="Identity">
        <dl className={styles.dl}>
          <dt>Type</dt>
          <dd>
            {a.file_type}
            {a.mime ? ` (${a.mime})` : ''}
          </dd>
          <dt>Size</dt>
          <dd>{formatBytes(a.size)}</dd>
          <dt>Names given</dt>
          <dd>
            <ul className={styles.plainList} aria-label="Names given by the attacker">
              {(a.names ?? []).map((n, i) => (
                <li key={i}>
                  <Inert value={n} />
                </li>
              ))}
            </ul>
          </dd>
          <dt>Arrived</dt>
          <dd>{(a.channels ?? []).map((c) => CHANNEL_LABEL[c]).join(', ') || '—'}</dd>
          <dt>Capabilities</dt>
          <dd className={styles.chips}>
            {(a.capabilities ?? []).length === 0
              ? '—'
              : (a.capabilities ?? []).map((c) => (
                  <Badge key={c} tone="neutral">
                    {c}
                  </Badge>
                ))}
          </dd>
          <dt>Tags</dt>
          <dd className={styles.chips}>
            {(a.tags ?? []).length === 0
              ? '—'
              : (a.tags ?? []).map((t, i) => (
                  <Badge key={i} tone="info">
                    {t}
                  </Badge>
                ))}
          </dd>
        </dl>
      </Card>
      <Card title="Family">
        {a.family ? (
          <dl className={styles.dl}>
            <dt>Family</dt>
            <dd>{a.family}</dd>
            <dt>Confidence</dt>
            <dd>{a.family_confidence ? CONFIDENCE_LABEL[a.family_confidence] : '—'}</dd>
            {fam && (
              <>
                <dt>Method</dt>
                <dd>{METHOD_LABEL[fam.method]}</dd>
                <dt>Evidence</dt>
                <dd>{fam.reason}</dd>
                {fam.score !== null && fam.score !== undefined && (
                  <>
                    <dt>Score</dt>
                    <dd className="num">{fam.score}</dd>
                  </>
                )}
              </>
            )}
          </dl>
        ) : (
          <p className={styles.muted}>No family is assigned.</p>
        )}
        <p className={styles.muted}>
          <Link
            to={withGlobalParams(
              paths.artifactsQuery(
                a.family
                  ? `family:${quoteValue(a.family)}`
                  : `file_type:${quoteValue(a.file_type)}`,
              ),
              search,
            )}
          >
            {a.family ? 'Other artifacts of this family' : 'Other artifacts of this type'}
          </Link>
        </p>
      </Card>
      <Card title="Where it came from">
        <dl className={styles.dl}>
          <dt>Decoys</dt>
          <dd className={styles.chips}>
            {(a.decoys ?? []).length === 0
              ? '—'
              : (a.decoys ?? []).map((d) => <EntityLink key={d} kind="decoy" id={d} />)}
          </dd>
          <dt>Sources</dt>
          <dd>
            <ul className={styles.plainList} aria-label="Sources that brought it">
              {(a.source_ips ?? []).map((ip) => (
                <li key={ip}>
                  <EntityLink kind="ip" id={ip} /> ·{' '}
                  <Link to={withGlobalParams(paths.actorsBySource(ip), search)}>
                    actors using it
                  </Link>
                </li>
              ))}
            </ul>
          </dd>
        </dl>
      </Card>
      <ArchivePanel artifact={a} />
    </div>
  );
}

function Section({
  title,
  empty,
  children,
}: {
  title: string;
  empty: boolean;
  children: ReactNode;
}) {
  return <Card title={title}>{empty ? <p className={styles.muted}>None.</p> : children}</Card>;
}

function AnalysisTab({ a }: { a: ArtifactWithAnalysis }) {
  const r = a.analysis;
  if (!r)
    return (
      <EmptyState
        title="No static analysis"
        description={
          a.sample_held
            ? 'The analyser has not reported on this artifact yet.'
            : 'The platform does not hold the bytes, so nothing was analysed.'
        }
      />
    );
  return (
    <div className={styles.grid2}>
      <Card title="Analyser">
        <dl className={styles.dl}>
          <dt>Analyser</dt>
          <dd>{r.analyser}</dd>
          <dt>Rules</dt>
          <dd>{r.rules_version}</dd>
          <dt>Limits reached</dt>
          <dd>{(r.limits_hit ?? []).join(', ') || 'None'}</dd>
        </dl>
      </Card>
      <Section title="Layers" empty={(r.layers ?? []).length === 0}>
        <ol className={styles.plainList} aria-label="Layers">
          {(r.layers ?? []).map((l) => (
            <li key={l.id}>
              {'— '.repeat(l.depth)}#{l.id} {l.file_type} · {l.origin} · {formatBytes(l.size)}
              {l.truncated ? ' · truncated' : ''} ·{' '}
              <span className={styles.mono}>{l.sha256.slice(0, 16)}…</span>
            </li>
          ))}
        </ol>
      </Section>
      <Section title="Signatures" empty={(r.signatures ?? []).length === 0}>
        <ul className={styles.plainList} aria-label="Signatures">
          {(r.signatures ?? []).map((s, i) => (
            <li key={i}>
              <span className={styles.mono}>{s.rule}</span> ({s.engine}, layer {s.layer})
              {s.family ? ` → ${s.family}` : ''}
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Capabilities" empty={(r.capabilities ?? []).length === 0}>
        <ul className={styles.plainList} aria-label="Capability rules">
          {(r.capabilities ?? []).map((c, i) => (
            <li key={i}>
              {c.tag} · <span className={styles.mono}>{c.rule}</span> · {c.confidence} confidence
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Findings" empty={(r.findings ?? []).length === 0}>
        <ul className={styles.plainList} aria-label="Findings">
          {(r.findings ?? []).map((f, i) => (
            <li key={i}>
              <Badge
                tone={
                  f.severity === 'high' ? 'danger' : f.severity === 'medium' ? 'warning' : 'neutral'
                }
              >
                {f.severity}
              </Badge>{' '}
              <span className={styles.mono}>{f.code}</span>: {f.message}
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Fetch-and-run chains" empty={(r.next_stages ?? []).length === 0}>
        <p className={styles.muted}>Addresses are shown as text and never fetched from here.</p>
        <ul className={styles.plainList} aria-label="Fetch-and-run chains">
          {(r.next_stages ?? []).map((n, i) => (
            <li key={i}>
              {n.fetcher} <Inert value={n.url} />
              {n.saved_to ? (
                <>
                  {' '}
                  → <Inert value={n.saved_to} />
                </>
              ) : null}
              {n.made_executable ? ' · made executable' : ''}
              {n.executed ? ' · run' : ''}
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Persistence" empty={(r.persistence ?? []).length === 0}>
        <ul className={styles.plainList} aria-label="Persistence">
          {(r.persistence ?? []).map((p, i) => (
            <li key={i}>
              {p.kind} <Inert value={p.target} /> · <span className={styles.mono}>{p.rule}</span>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Embedded credentials" empty={(r.credentials ?? []).length === 0}>
        <p className={styles.muted}>
          Secrets stay in the analysis store; only their kind is shown.
        </p>
        <ul className={styles.plainList} aria-label="Embedded credentials">
          {(r.credentials ?? []).map((c, i) => (
            <li key={i}>
              {c.context} · {c.secret_kind}
              {c.username ? (
                <>
                  {' '}
                  for <Inert value={c.username} />
                </>
              ) : null}
            </li>
          ))}
        </ul>
      </Section>
    </div>
  );
}

const INDICATOR_COLUMNS: readonly ColumnDef<ArtifactIndicator>[] = [
  { id: 'kind', header: 'Kind', value: (i) => i.kind, width: 90 },
  {
    id: 'value',
    header: 'Value',
    value: (i) => i.value,
    cell: (i) => <Inert value={i.value} />,
    width: 380,
    required: true,
  },
  { id: 'qualifier', header: 'Qualifier', value: (i) => i.qualifier ?? '', width: 100 },
  {
    id: 'count',
    header: 'Occurrences',
    value: (i) => i.count,
    cell: (i) => <span className="num">{formatInt(i.count)}</span>,
    width: 110,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'copy',
    header: 'Copy',
    value: () => '',
    cell: (i) => <CopyButton value={i.value} label="Copy indicator" />,
    width: 60,
    sortable: false,
  },
];

const CONTACT_COLUMNS: readonly ColumnDef<SandboxContact>[] = [
  { id: 'protocol', header: 'Protocol', value: (c) => c.protocol, width: 90 },
  {
    id: 'destination',
    header: 'Destination',
    value: (c) => c.destination,
    cell: (c) => <Inert value={c.destination} />,
    width: 220,
    required: true,
  },
  { id: 'port', header: 'Port', value: (c) => c.port ?? '', width: 70, align: 'end' },
  {
    id: 'url',
    header: 'URL',
    value: (c) => c.url ?? '',
    cell: (c) => <Inert value={c.url} />,
    width: 300,
  },
  {
    id: 'blocked',
    header: 'Blocked',
    value: (c) => (c.blocked ? 'yes' : 'no'),
    width: 90,
  },
];

/**
 * Indicators of an artifact for the feeds and the SIEM (W6): its own hash, what the static
 * analysis extracted, and what the sandbox contacted. Kinds the feeds do not take are left out.
 */
export function artifactIndicators(a: ArtifactWithAnalysis): Indicator[] {
  const list: (Indicator | null)[] = [{ kind: 'file_hash', value: a.sha256.toLowerCase() }];
  for (const i of a.analysis?.indicators ?? []) list.push(indicatorFromAnalysis(i.kind, i.value));
  for (const c of a.sandbox?.network ?? []) {
    list.push(destinationIndicatorOf(c.destination));
    if (c.url) list.push(urlIndicatorOf(c.url));
  }
  return uniqueIndicators(list);
}

function IndicatorsTab({ a }: { a: ArtifactWithAnalysis }) {
  const location = useLocation();
  const publish = usePermission('feeds.publish');
  const indicators = a.analysis?.indicators ?? [];
  const contacts = a.sandbox?.network ?? [];
  const pushed = artifactIndicators(a);
  const sessions = [
    ...new Set(a.recent_sightings.flatMap((s) => (s.session_id ? [s.session_id] : []))),
  ];
  return (
    <div className={styles.form}>
      <p className={styles.muted} role="note">
        Command-and-control and delivery indicators, extracted statically and observed in the
        sandbox. They are text: nothing here is fetched or opened.
      </p>
      <div className={styles.chips}>
        <ActionLink
          to={withGlobalParams(paths.publishIndicators(pushed, sessions), location.search)}
          icon={<Share2 size={14} aria-hidden="true" />}
          disabled={!publish.allowed}
          title={
            publish.allowed
              ? `The hash and ${pushed.length - 1} indicators the feeds accept; choose the feed on the next page`
              : publish.reason
          }
        >
          Push to a feed
        </ActionLink>
        <ApiHuntButton
          subject={{ kind: 'artifact', id: a.sha256 }}
          description="Was the sample, or what it talks to, seen on our own systems? The API writes the queries for the SIEM, from 30 days before the first sighting until now."
        />
      </div>
      <DataTable
        label="Indicators"
        rows={indicators}
        columns={INDICATOR_COLUMNS}
        rowKey={(i) => `${i.kind}:${i.value}`}
        height={260}
        emptyState={<EmptyState title="No indicator" description="The analysis extracted none." />}
      />
      <DataTable
        label="Sandbox contacts"
        rows={contacts}
        columns={CONTACT_COLUMNS}
        rowKey={(c) => `${c.protocol}:${c.destination}:${c.port ?? ''}:${c.url ?? ''}`}
        height={200}
        emptyState={
          <EmptyState title="No contact" description="The sandbox saw no connection attempt." />
        }
      />
    </div>
  );
}

function SandboxTab({ a }: { a: ArtifactWithAnalysis }) {
  const s = a.sandbox;
  if (!s)
    return (
      <EmptyState
        title={DETONATION_LABEL[a.detonation]}
        description="The artifact was not run in a sandbox."
      />
    );
  return (
    <div className={styles.grid2}>
      <Card title="Run">
        <dl className={styles.dl}>
          <dt>State</dt>
          <dd>{DETONATION_LABEL[s.state]}</dd>
          <dt>Verdict</dt>
          <dd>{s.verdict ? VERDICT_LABEL[s.verdict] : '—'}</dd>
          <dt>Score</dt>
          <dd className="num">{s.score ?? '—'}</dd>
          <dt>Sandbox</dt>
          <dd>{s.sandbox ?? '—'}</dd>
          <dt>Duration</dt>
          <dd className="num">
            {s.duration_ms !== null && s.duration_ms !== undefined
              ? `${Math.round(s.duration_ms / 1000)} s`
              : '—'}
          </dd>
          <dt>Processes</dt>
          <dd className="num">{formatInt(s.processes)}</dd>
          <dt>Files touched</dt>
          <dd className="num">{formatInt(s.files)}</dd>
          {s.failure && (
            <>
              <dt>Failure</dt>
              <dd>{s.failure}</dd>
            </>
          )}
        </dl>
      </Card>
      <Section title="Behaviour signatures" empty={(s.signatures ?? []).length === 0}>
        <ul className={styles.chips} aria-label="Behaviour signatures">
          {(s.signatures ?? []).map((g) => (
            <li key={g}>
              <Badge tone="neutral">{g}</Badge>
            </li>
          ))}
        </ul>
      </Section>
    </div>
  );
}

function SightingsTab({ a }: { a: ArtifactWithAnalysis }) {
  const { search } = useLocation();
  const columns: readonly ColumnDef<ArtifactSighting>[] = [
    {
      id: 'observed_at',
      header: 'Observed (UTC)',
      value: (s) => s.observed_at,
      cell: (s) => <span className="num">{formatTimestamp(s.observed_at)}</span>,
      width: 168,
      sortDescFirst: true,
    },
    {
      id: 'channel',
      header: 'Channel',
      value: (s) => CHANNEL_LABEL[s.channel],
      width: 150,
    },
    {
      id: 'detail',
      header: 'Detail',
      value: (s) => s.channel_detail ?? '',
      cell: (s) => <Inert value={s.channel_detail} />,
      width: 280,
    },
    {
      id: 'name',
      header: 'Name given',
      value: (s) => s.original_name ?? '',
      cell: (s) => <Inert value={s.original_name} />,
      width: 160,
    },
    {
      id: 'session',
      header: 'Session',
      value: (s) => s.session_id ?? '',
      cell: (s) => (s.session_id ? <EntityLink kind="session" id={s.session_id} plain /> : '—'),
      width: 150,
    },
    {
      id: 'decoy',
      header: 'Decoy',
      value: (s) => s.decoy_id ?? '',
      cell: (s) => (s.decoy_id ? <EntityLink kind="decoy" id={s.decoy_id} plain /> : '—'),
      width: 150,
    },
    {
      id: 'source',
      header: 'Source',
      value: (s) => s.source_ip ?? '',
      cell: (s) =>
        s.source_ip ? (
          <span>
            <EntityLink kind="ip" id={s.source_ip} plain />{' '}
            <Link
              to={withGlobalParams(paths.actorsBySource(s.source_ip), search)}
              aria-label={`Actors using ${s.source_ip}`}
            >
              actors
            </Link>
          </span>
        ) : (
          '—'
        ),
      width: 190,
    },
    {
      id: 'parent',
      header: 'Derived from',
      value: (s) => s.parent_sha256 ?? '',
      cell: (s) =>
        s.parent_sha256 ? <EntityLink kind="artifact" id={s.parent_sha256} plain /> : '—',
      width: 150,
      defaultHidden: true,
    },
  ];
  return (
    <DataTable
      label="Sightings"
      rows={a.recent_sightings}
      columns={columns}
      rowKey={(s) => `${s.observed_at}:${s.session_id ?? ''}:${s.channel_detail ?? ''}`}
      height={360}
      emptyState={<EmptyState title="No sighting" description="No sighting is recorded." />}
    />
  );
}

function ArtifactSkeleton() {
  return (
    <Page>
      <div aria-busy="true" aria-label="Loading artifact" className={styles.form}>
        <Skeleton width={420} height={28} />
      </div>
      <SkeletonText lines={8} lineHeight={16} />
    </Page>
  );
}

/**
 * One artifact (docs/05 §2.7, W6): hashes, static analysis, sandbox, family, indicators,
 * sightings with links to sessions, decoys, sources and the actors using them, the encrypted
 * archive for safe download and the share with a CTI partner. Captured content is never rendered
 * or opened; attacker-chosen names and extracted addresses are text. The tab is in the URL.
 */
export function ArtifactPage() {
  const { sha256 = '' } = useParams();
  const { search } = useLocation();
  const q = useArtifact(sha256);
  const [tabParam] = useSearchParamState('tab', 'overview');
  const setParams = useSetSearchParams();
  const crumbs = [{ label: 'Artifacts', to: withGlobalParams(paths.artifacts, search) }];

  if (q.isPending) return <ArtifactSkeleton />;
  if (q.isError)
    return (
      <Page>
        <PageHeader
          title="Artifact"
          breadcrumbs={[...crumbs, { label: `${sha256.slice(0, 16)}…` }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const a = q.data;
  const tabs = tabsOf(a);
  const tab: ArtifactTab = tabs.find((t) => t.id === tabParam)?.id ?? 'overview';
  const setTab = (t: ArtifactTab) => setParams({ tab: t === 'overview' ? null : t }, false);

  return (
    <Page>
      <PageHeader
        breadcrumbs={[...crumbs, { label: `${a.sha256.slice(0, 16)}…` }]}
        title={
          <span>
            Artifact <span className={styles.mono}>{a.sha256.slice(0, 16)}…</span>
          </span>
        }
        meta={
          <span className={styles.meta}>
            <VerdictBadge a={a} />
            {a.family && <Badge tone="accent">{a.family}</Badge>}
            <Badge tone="neutral">{a.file_type}</Badge>
            {a.sample_held ? (
              <Badge tone="neutral">Sample held</Badge>
            ) : (
              <Badge tone="warning">Bytes not held</Badge>
            )}
          </span>
        }
        description={`First seen ${formatTimestamp(a.first_seen)} · last seen ${formatTimestamp(a.last_seen)} · ${formatInt(a.sightings)} sightings · ${formatBytes(a.size)}`}
      />
      <div>
        <Tabs
          label="Artifact views"
          idPrefix="artifact"
          tabs={tabs}
          value={tab}
          onChange={setTab}
        />
        <TabPanel idPrefix="artifact" tabId={tab}>
          {tab === 'overview' && (
            <div className={styles.form}>
              <Overview a={a} />
              <SharePanel artifact={a} onStale={() => void q.refetch()} />
            </div>
          )}
          {tab === 'analysis' && <AnalysisTab a={a} />}
          {tab === 'indicators' && <IndicatorsTab a={a} />}
          {tab === 'sandbox' && <SandboxTab a={a} />}
          {tab === 'sightings' && <SightingsTab a={a} />}
        </TabPanel>
      </div>
    </Page>
  );
}
