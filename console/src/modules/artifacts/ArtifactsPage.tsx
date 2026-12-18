import { useLocation, useNavigate } from 'react-router';
import type { ArrivalKind, Artifact, Confidence, DetonationState, Verdict } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { Badge, Page, PageHeader } from '@/components';
import {
  type ColumnDef,
  EntityLink,
  OperationListView,
  type SortState,
  useListUrlState,
} from '@/investigation';
import { formatBytes } from '@/lib/bytes';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useArtifactSearch } from './data';
import styles from './artifacts.module.css';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'last_seen', desc: true };

export const VERDICT_LABEL: Record<Verdict, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  benign: 'Benign',
  unknown: 'Undecided',
};

export const VERDICT_TONE = {
  malicious: 'danger',
  suspicious: 'warning',
  benign: 'success',
  unknown: 'neutral',
} as const;

export const DETONATION_LABEL: Record<DetonationState, string> = {
  not_submitted: 'Not submitted',
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
};

/** How an artifact arrived (`ArrivalKind`). */
export const CHANNEL_LABEL: Record<ArrivalKind, string> = {
  upload: 'Uploaded',
  fetch_attempt: 'Fetched by the proxy',
  command_argument: 'Inline in a command',
  mail_attachment: 'Mail attachment',
  derived: 'Derived by analysis',
  other: 'Other',
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  low: 'low confidence',
  medium: 'medium confidence',
  high: 'high confidence',
};

/** A sandbox verdict, or the state of the run when there is none. */
export function VerdictBadge({ a }: { a: Pick<Artifact, 'verdict' | 'detonation'> }) {
  if (a.verdict) return <Badge tone={VERDICT_TONE[a.verdict]}>{VERDICT_LABEL[a.verdict]}</Badge>;
  return <span className={styles.muted}>{DETONATION_LABEL[a.detonation]}</span>;
}

/** Columns of the artifact list; ids are `listArtifacts` catalog fields (sort goes to the API). */
export const ARTIFACT_COLUMNS: readonly ColumnDef<Artifact>[] = [
  {
    id: 'last_seen',
    header: 'Last seen (UTC)',
    value: (a) => a.last_seen,
    cell: (a) => <span className="num">{formatTimestamp(a.last_seen)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'sha256',
    header: 'SHA-256',
    value: (a) => a.sha256,
    cell: (a) => <EntityLink kind="artifact" id={a.sha256} plain />,
    width: 200,
    sortable: false,
    required: true,
  },
  {
    id: 'name',
    header: 'Names given',
    value: (a) => (a.names ?? []).join(', '),
    // Attacker-chosen names: text only.
    cell: (a) => <span className={styles.mono}>{(a.names ?? []).join(', ') || '—'}</span>,
    width: 200,
    sortable: false,
  },
  { id: 'file_type', header: 'Type', value: (a) => a.file_type, width: 100 },
  {
    id: 'mime',
    header: 'Media type',
    value: (a) => a.mime ?? '',
    cell: (a) => <span className={styles.mono}>{a.mime ?? '—'}</span>,
    width: 160,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'channel',
    header: 'Arrived',
    value: (a) => (a.channels ?? []).map((c) => CHANNEL_LABEL[c]),
    cell: (a) => (a.channels ?? []).map((c) => CHANNEL_LABEL[c]).join(', ') || '—',
    width: 170,
    sortable: false,
  },
  {
    id: 'size',
    header: 'Size',
    value: (a) => a.size,
    cell: (a) => <span className="num">{formatBytes(a.size)}</span>,
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'family',
    header: 'Family',
    value: (a) => a.family ?? '',
    cell: (a) =>
      a.family ? (
        <span title={a.family_confidence ? CONFIDENCE_LABEL[a.family_confidence] : undefined}>
          {a.family}
        </span>
      ) : (
        <span className={styles.muted}>Unassigned</span>
      ),
    width: 190,
  },
  {
    id: 'verdict',
    header: 'Sandbox',
    value: (a) => a.verdict ?? a.detonation,
    cell: (a) => <VerdictBadge a={a} />,
    width: 120,
  },
  {
    id: 'capability',
    header: 'Capabilities',
    value: (a) => (a.capabilities ?? []).join(', '),
    width: 200,
    sortable: false,
  },
  {
    id: 'sightings',
    header: 'Sightings',
    value: (a) => a.sightings,
    cell: (a) => <span className="num">{formatInt(a.sightings)}</span>,
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'sample_held',
    header: 'Sample held',
    value: (a) => (a.sample_held ? 'yes' : 'no'),
    cell: (a) => (a.sample_held ? 'Yes' : <span className={styles.muted}>No</span>),
    width: 100,
    sortable: false,
  },
  {
    id: 'first_seen',
    header: 'First seen (UTC)',
    value: (a) => a.first_seen,
    cell: (a) => <span className="num">{formatTimestamp(a.first_seen)}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
];

/**
 * Artifacts captured on decoys (docs/05 §2.7): hashes, type, family, capabilities and sandbox
 * verdict. Metadata only: the list never carries sample bytes. Query and sort live in the URL.
 */
export function ArtifactsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { query, setQuery, search } = useListUrlState(ARTIFACT_COLUMNS, DEFAULT_SORT);
  const result = useArtifactSearch(search);

  return (
    <Page>
      <PageHeader
        title="Artifacts"
        description="Files, scripts, webshells and payloads captured on decoys, with their static analysis, sandbox verdict and family. Samples never open here: they leave only as an encrypted archive."
      />
      <OperationListView
        operationId="listArtifacts"
        label="Artifacts"
        queryLabel="Artifact query"
        placeholder="e.g. verdict:malicious capability:downloader"
        noun="artifact"
        query={query}
        setQuery={setQuery}
        search={search}
        result={result}
        columns={ARTIFACT_COLUMNS}
        rowKey={(a) => a.sha256}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(a) => navigate(withGlobalParams(paths.artifact(a.sha256), location.search))}
        rowTone={(a) => (a.verdict === 'malicious' ? 'danger' : null)}
        empty={{
          title: 'No artifact',
          description: 'No file or payload was captured in this time range.',
        }}
      />
    </Page>
  );
}
