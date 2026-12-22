import { Download } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Button,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  MenuButton,
  Page,
  PageHeader,
  Select,
  TabPanel,
  Tabs,
  useToast,
  describeError,
} from '@/components';
import {
  DataTable,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { BasisBadge, MissStatusBadge } from './badges';
import {
  allOf,
  useCorpora,
  useDeleteCorpusSet,
  useMissExport,
  useMisses,
  useProfiles,
  useStudioFields,
  type ListArgs,
} from './data';
import { LabJobsView } from './LabJobsView';
import { LabWorkersView } from './LabWorkersView';
import { MissDetail } from './MissDetail';
import styles from './profiles.module.css';
import { paths, type StudioView } from '@/app/paths';

const VIEWS: { id: StudioView; label: string }[] = [
  { id: 'registry', label: 'Registry' },
  { id: 'misses', label: 'Miss queue' },
  { id: 'corpora', label: 'Corpora' },
  { id: 'jobs', label: 'Lab jobs' },
  { id: 'workers', label: 'Lab workers' },
];

function isView(v: string): v is StudioView {
  return VIEWS.some((x) => x.id === v);
}

/** Filter errors the API reported for `q`, with their positions. */
function filterErrors(error: unknown) {
  return isApiError(error) && error.code === 'invalid_filter' ? error.fieldErrors : [];
}

function FilterErrors({ errors, label }: { errors: readonly S.FieldProblem[]; label: string }) {
  if (errors.length === 0) return null;
  return (
    <ul className={styles.errors} role="alert" aria-label={label}>
      {errors.map((e, i) => (
        <li key={i}>{e.message}</li>
      ))}
    </ul>
  );
}

function suffixOf(total: number | null, loaded: number): string | null {
  return total !== null && total > loaded
    ? ` of ${formatInt(total)} (${formatInt(loaded)} loaded)`
    : null;
}

// --- Registry ------------------------------------------------------------------------------

const REGISTRY_SORT: SortState = { id: 'name', desc: false };

export const PROFILE_COLUMNS: readonly ColumnDef<S.ProfileSummary>[] = [
  {
    id: 'name',
    header: 'Profile',
    value: (p) => p.name,
    cell: (p) => (
      <Link to={paths.profile(p.name)} className="mono">
        {p.name}
      </Link>
    ),
    width: 240,
    required: true,
  },
  {
    id: 'fleet',
    header: 'Fleet',
    value: (p) => p.fleet ?? '',
    cell: (p) => <span className="mono">{p.fleet ?? '—'}</span>,
    sortable: false,
    width: 160,
  },
  {
    id: 'canary',
    header: 'Canary',
    value: (p) => p.canary ?? '',
    cell: (p) => <span className="mono">{p.canary ?? '—'}</span>,
    sortable: false,
    width: 170,
  },
  {
    id: 'versions',
    header: 'Versions',
    value: (p) => p.versions.map((v) => `${v.version} (${v.channel ?? 'registry only'})`),
    sortable: false,
    width: 340,
  },
  {
    id: 'attention',
    header: 'Needs attention',
    value: (p) =>
      p.versions
        .filter(
          (v) => v.signature === 'rejected' || v.gate === 'failed' || v.digest_matches === false,
        )
        .map((v) => v.version),
    cell: (p) => {
      const bad = p.versions.filter(
        (v) => v.signature === 'rejected' || v.gate === 'failed' || v.digest_matches === false,
      );
      return bad.length ? (
        <span>{bad.map((v) => v.version).join(', ')}</span>
      ) : (
        <span className={styles.muted}>—</span>
      );
    },
    sortable: false,
    width: 220,
  },
  {
    id: 'decoys',
    header: 'Decoys',
    value: (p) => p.decoys,
    align: 'end',
    sortDescFirst: true,
    width: 100,
  },
  {
    id: 'open_misses',
    header: 'Open misses',
    value: (p) => p.open_misses,
    align: 'end',
    sortDescFirst: true,
    width: 120,
  },
];

function RegistryView() {
  const navigate = useNavigate();
  const location = useLocation();
  const [q, setQ] = useSearchParamState('q', '', { replace: false });
  const { sort } = useTableUrlState('p', PROFILE_COLUMNS, REGISTRY_SORT);
  const fields = useStudioFields('listProfiles');
  const list = useProfiles({ q, sort: formatSortParam(sort) ?? undefined });
  const errors = filterErrors(list.error);
  return (
    <div className={styles.panel}>
      <div className={styles.controls}>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Profile query"
          placeholder="e.g. gate:failed OR signature:rejected"
        />
        <FilterErrors errors={errors} label="Profile query errors" />
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Profiles"
            rows={list.rows}
            columns={PROFILE_COLUMNS}
            rowKey={(p) => p.name}
            stateKey="p"
            defaultSort={REGISTRY_SORT}
            manualSort
            loading={list.isPending}
            onRowActivate={(p) =>
              navigate(withGlobalParams(paths.profile(p.name), location.search))
            }
            rowTone={(p) =>
              p.versions.some((v) => v.signature === 'rejected' || v.digest_matches === false)
                ? 'danger'
                : p.versions.some((v) => v.gate === 'failed')
                  ? 'warning'
                  : null
            }
            height={460}
            exportName="profiles"
            countSuffix={suffixOf(list.total, list.rows.length)}
            emptyState={<EmptyState title="No profile matches" />}
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more profiles
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

// --- Miss queue ----------------------------------------------------------------------------

const MISS_SORT: SortState = { id: 'last_seen', desc: true };

const MISS_STATE_FILTERS = {
  all: null,
  open: 'status:open',
  lab: 'status:replaying OR status:replayed',
  closed: 'status:closed',
} as const;
type MissStateFilter = keyof typeof MISS_STATE_FILTERS;

function isMissStateFilter(v: string): v is MissStateFilter {
  return v in MISS_STATE_FILTERS;
}

export const MISS_COLUMNS: readonly ColumnDef<S.MissView>[] = [
  {
    id: 'last_seen',
    header: 'Last seen (UTC)',
    value: (m) => m.last_seen,
    cell: (m) => <span className="num">{formatTimestamp(m.last_seen)}</span>,
    sortDescFirst: true,
    width: 170,
  },
  {
    id: 'profile',
    header: 'Profile version',
    value: (m) => m.profile,
    cell: (m) => <span className="mono">{m.profile}</span>,
    width: 240,
  },
  {
    id: 'request',
    header: 'Request',
    value: (m) => `${m.request.method ?? ''} ${m.request.target ?? m.request.excerpt ?? ''}`.trim(),
    cell: (m) => (
      <span className="mono">
        {m.request.protocol} {m.request.method ?? ''} {m.request.target ?? ''}
      </span>
    ),
    sortable: false,
    width: 320,
  },
  {
    id: 'status',
    header: 'State',
    value: (m) => m.status,
    cell: (m) => <MissStatusBadge status={m.status} />,
    width: 120,
  },
  {
    id: 'basis',
    header: 'What answered',
    value: (m) => m.basis,
    cell: (m) => <BasisBadge basis={m.basis} />,
    sortable: false,
    width: 150,
  },
  {
    id: 'reason',
    header: 'Why',
    value: (m) => m.reason,
    sortable: false,
    width: 140,
  },
  {
    id: 'count',
    header: 'Sightings',
    value: (m) => m.count,
    align: 'end',
    sortDescFirst: true,
    width: 110,
  },
  {
    id: 'first_seen',
    header: 'First seen (UTC)',
    value: (m) => m.first_seen,
    cell: (m) => <span className="num">{formatTimestamp(m.first_seen)}</span>,
    sortDescFirst: true,
    defaultHidden: true,
    width: 170,
  },
];

function MissQueueView() {
  const toast = useToast();
  const [q, setQ] = useSearchParamState('mq', '', { replace: false });
  const [stateRaw, setState] = useSearchParamState('ms', 'all', { replace: false });
  const stateFilter: MissStateFilter = isMissStateFilter(stateRaw) ? stateRaw : 'all';
  const [selected, setSelected] = useSearchParamState('miss', '', { replace: false });
  const { sort } = useTableUrlState('m', MISS_COLUMNS, MISS_SORT);
  const fields = useStudioFields('listMisses');
  const args: ListArgs = useMemo(
    () => ({
      q: allOf(MISS_STATE_FILTERS[stateFilter], q),
      sort: formatSortParam(sort) ?? undefined,
    }),
    [q, stateFilter, sort],
  );
  const list = useMisses(args);
  const runExport = useMissExport();
  const exportAccess = useOperationAccess('listMisses');
  const errors = filterErrors(list.error);

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(args, format);
    } catch (err) {
      toast.show({ title: 'Export failed', description: describeError(err), tone: 'danger' });
    }
  };

  return (
    <div className={styles.panel}>
      <div className={styles.controls}>
        <div className={styles.row}>
          <Select
            aria-label="Miss state"
            value={stateFilter}
            onChange={(v) => setState(v)}
            options={[
              { value: 'all', label: 'Every state' },
              { value: 'open', label: 'Open' },
              { value: 'lab', label: 'In the lab or replayed' },
              { value: 'closed', label: 'Closed' },
            ]}
          />
        </div>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Miss query"
          placeholder="e.g. profile:fortinet-fortigate@* basis:degraded count:>10"
        />
        <FilterErrors errors={errors} label="Miss query errors" />
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Misses"
            rows={list.rows}
            columns={MISS_COLUMNS}
            rowKey={(m) => m.id}
            stateKey="m"
            defaultSort={MISS_SORT}
            manualSort
            loading={list.isPending}
            currentRowKey={selected || null}
            onRowActivate={(m) => setSelected(m.id)}
            rowTone={(m) => (m.status === 'open' && m.basis !== 'twin' ? 'warning' : null)}
            height={360}
            countSuffix={suffixOf(list.total, list.rows.length)}
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!exportAccess.allowed}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching miss (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title="No miss matches"
                description="Every request in this selection had an exact answer."
              />
            }
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more misses
              </Button>
            </div>
          )}
        </>
      )}
      {selected && <MissDetail id={selected} onClose={() => setSelected('')} />}
    </div>
  );
}

// --- Corpora -------------------------------------------------------------------------------

const CORPUS_SORT: SortState = { id: 'set', desc: false };

export const CORPUS_COLUMNS: readonly ColumnDef<S.CorpusSet>[] = [
  {
    id: 'id',
    header: 'Corpus',
    value: (c) => c.id,
    cell: (c) => <span className="mono">{c.id}</span>,
    width: 220,
    required: true,
  },
  { id: 'set', header: 'Set', value: (c) => c.set, width: 180, defaultHidden: true },
  { id: 'version', header: 'Version', value: (c) => c.version, align: 'end', width: 90 },
  {
    id: 'probes',
    header: 'Probes',
    value: (c) => c.probes,
    align: 'end',
    sortDescFirst: true,
    width: 90,
  },
  {
    id: 'services',
    header: 'Services',
    value: (c) => c.services ?? [],
    sortable: false,
    width: 150,
  },
  { id: 'tags', header: 'Tags', value: (c) => c.tags ?? [], sortable: false, width: 260 },
  { id: 'lint', header: 'Lint', value: (c) => c.lint ?? '', sortable: false, width: 100 },
  {
    id: 'updated_at',
    header: 'Published (UTC)',
    value: (c) => c.updated_at,
    cell: (c) => <span className="num">{formatTimestamp(c.updated_at)}</span>,
    sortDescFirst: true,
    width: 170,
  },
  {
    id: 'description',
    header: 'Description',
    value: (c) => c.description ?? '',
    sortable: false,
    width: 360,
  },
];

/** Deletes one version of a probe set, or the set; refused while a measurement uses it. */
function DeleteCorpus({ set, onClose }: { set: S.CorpusSet; onClose: () => void }) {
  const remove = useDeleteCorpusSet();
  const toast = useToast();
  const [every, setEvery] = useState(false);
  const what = every ? `probe set ${set.set}` : `probe set ${set.id}`;
  return (
    <ConfirmDialog
      title={`Delete ${what}?`}
      description="At most 2000 versions are kept, and a new one is not stored once they are. A lab worker publishes its sets again with its next job. Results already recorded keep the digest of what they used."
      confirmLabel={every ? 'Delete every version' : 'Delete this version'}
      busy={remove.isPending}
      error={remove.error}
      onClose={onClose}
      onConfirm={async () => {
        try {
          await remove.mutateAsync({
            path: { set: set.set },
            query: every ? {} : { version: set.version },
          });
          toast.show({ title: `Deleted ${what}`, tone: 'success' });
          onClose();
        } catch {
          // Shown in the dialog.
        }
      }}
    >
      <label className={styles.row}>
        <input type="checkbox" checked={every} onChange={(e) => setEvery(e.target.checked)} />
        Delete every version of {set.set}
      </label>
    </ConfirmDialog>
  );
}

function CorporaView() {
  const [q, setQ] = useSearchParamState('cq', '', { replace: false });
  const { sort } = useTableUrlState('c', CORPUS_COLUMNS, CORPUS_SORT);
  const fields = useStudioFields('listCorpora');
  const list = useCorpora({ q, sort: formatSortParam(sort) ?? undefined });
  const errors = filterErrors(list.error);
  const manage = usePermission('deception.manage');
  const [deleting, setDeleting] = useState<S.CorpusSet | null>(null);
  const columns: readonly ColumnDef<S.CorpusSet>[] = useMemo(
    () => [
      ...CORPUS_COLUMNS,
      {
        id: 'actions',
        header: 'Actions',
        value: () => '',
        cell: (c) => (
          <Button
            size="sm"
            variant="danger"
            disabled={!manage.allowed}
            title={manage.allowed ? undefined : manage.reason}
            aria-label={`Delete probe set ${c.id}`}
            onClick={(e) => {
              e.stopPropagation();
              setDeleting(c);
            }}
          >
            Delete
          </Button>
        ),
        sortable: false,
        required: true,
        width: 110,
      },
    ],
    [manage.allowed, manage.reason],
  );
  return (
    <div className={styles.panel}>
      <p className={styles.muted}>
        Probe corpora are published by the fidelity lab; a set is listed once a worker has taken a
        job. Each probe set is replayed against the reference and the decoy to compute byte parity.
      </p>
      <div className={styles.controls}>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Corpus query"
          placeholder="e.g. service:ssh lint:errors"
        />
        <FilterErrors errors={errors} label="Corpus query errors" />
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Probe corpora"
            rows={list.rows}
            columns={columns}
            rowKey={(c) => c.id}
            stateKey="c"
            defaultSort={CORPUS_SORT}
            manualSort
            loading={list.isPending}
            rowTone={(c) =>
              c.lint === 'errors' ? 'danger' : c.lint === 'warnings' ? 'warning' : null
            }
            height={360}
            exportName="corpora"
            countSuffix={suffixOf(list.total, list.rows.length)}
            emptyState={<EmptyState title="No corpus matches" />}
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more corpora
              </Button>
            </div>
          )}
        </>
      )}
      {deleting && <DeleteCorpus set={deleting} onClose={() => setDeleting(null)} />}
    </div>
  );
}

/**
 * Profile studio (docs/05 §2.11): the profile registry with versions, channels, signatures and
 * gates; the miss queue (W5) with lab replay and closure; the probe corpora. The view, queries,
 * sorts and the open miss live in the URL.
 */
export function ProfileStudioPage() {
  const [raw] = useSearchParamState('view', 'registry');
  const setParams = useSetSearchParams();
  const view: StudioView = isView(raw) ? raw : 'registry';
  return (
    <Page>
      <PageHeader
        title="Profile studio"
        description="Profiles and their versions, fidelity gate and signature, the requests decoys could not answer exactly, and the fidelity lab: its probe corpora, jobs and workers."
      />
      <Tabs
        label="Profile studio views"
        idPrefix="studio"
        tabs={VIEWS}
        value={view}
        onChange={(v) =>
          setParams({ view: v === 'registry' ? null : v, miss: null, job: null }, false)
        }
      />
      <TabPanel idPrefix="studio" tabId={view}>
        {view === 'registry' && <RegistryView />}
        {view === 'misses' && <MissQueueView />}
        {view === 'corpora' && <CorporaView />}
        {view === 'jobs' && <LabJobsView />}
        {view === 'workers' && <LabWorkersView />}
      </TabPanel>
    </Page>
  );
}
