import { FilePlus2, FlaskConical, Pencil, Trash2, Upload, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { isApiError, useInvalidateModules, useNotConfigured } from '@/api';
import type {
  DraftCondition,
  DraftField,
  DraftFormat,
  DraftOp,
  DraftSpec,
  DraftStatus,
  DraftView,
  JobView,
  Severity,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import {
  Badge,
  type BadgeTone,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  Page,
  PageHeader,
  Select,
  SeverityBadge,
  SkeletonText,
  Textarea,
  TextInput,
  useToast,
  failureTitle,
  NotConfiguredNotice,
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK } from '@/domain/vocab';
import {
  DataTable,
  EntityLink,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import styles from './alerting.module.css';
import { useDraft, useDraftMutations, useDrafts, useListFields } from './data';
import {
  AlertingNav,
  JobStateBadge,
  JobStatus,
  ListQuery,
  TestResultView,
  fieldError,
  listFailed,
  otherErrors,
  splitList,
} from './ui';
import {
  DRAFT_FIELDS,
  DRAFT_FIELD_LABEL,
  DRAFT_FORMATS,
  DRAFT_FORMAT_LABEL,
  DRAFT_OPS,
  DRAFT_OP_LABEL,
  DRAFT_STATUS_LABEL,
} from './vocab';
import { paths } from '@/app/paths';
import { GatedButton } from '@/components/access';

const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };
const MAX_CONDITIONS = 16;
const MAX_CLUSTER = 1000;
/** Cluster members listed on the draft page (the count is always shown). */
const CLUSTER_SHOWN = 20;

export const DRAFT_STATUS_TONE: Record<DraftStatus, BadgeTone> = {
  draft: 'neutral',
  tested: 'success',
  exported: 'accent',
};

/** True when the current definition passed its test (the API exports nothing else). */
export function exportable(d: DraftView): boolean {
  return (
    d.last_test?.definition_revision === d.definition_revision &&
    d.last_test.result?.passed === true
  );
}

function DraftLink({ draft }: { draft: DraftView }) {
  const location = useLocation();
  return (
    <Link to={withGlobalParams(paths.ruleDraft(draft.id), location.search)}>{draft.name}</Link>
  );
}

function draftColumns(): ColumnDef<DraftView>[] {
  return [
    {
      id: 'name',
      header: 'Draft',
      value: (d) => d.name,
      cell: (d) => <DraftLink draft={d} />,
      width: 300,
      required: true,
    },
    {
      id: 'format',
      header: 'Format',
      value: (d) => DRAFT_FORMAT_LABEL[d.format],
      width: 100,
    },
    {
      id: 'status',
      header: 'Status',
      value: (d) => d.status,
      cell: (d) => <Badge tone={DRAFT_STATUS_TONE[d.status]}>{DRAFT_STATUS_LABEL[d.status]}</Badge>,
      width: 110,
    },
    {
      id: 'severity',
      header: 'Severity',
      value: (d) => (d.severity ? SEVERITY_RANK[d.severity] : -1),
      exportValue: (d) => d.severity ?? null,
      cell: (d) => (d.severity ? <SeverityBadge severity={d.severity} /> : '—'),
      width: 118,
      sortDescFirst: true,
    },
    {
      id: 'session',
      header: 'From session',
      value: (d) => d.source?.session ?? null,
      cell: (d) =>
        d.source?.session ? <EntityLink kind="session" id={d.source.session} plain /> : '—',
      width: 200,
      sortable: false,
    },
    {
      id: 'tested',
      header: 'Last test',
      value: (d) =>
        d.last_test?.result
          ? `${d.last_test.result.true_positives} TP / ${d.last_test.result.false_positives} FP`
          : null,
      width: 140,
      sortable: false,
    },
    {
      id: 'created_at',
      header: 'Created (UTC)',
      value: (d) => d.created_at,
      cell: (d) => <span className="num">{formatTimestamp(d.created_at)}</span>,
      width: 168,
      sortDescFirst: true,
    },
    {
      id: 'created_by',
      header: 'Author',
      value: (d) => d.created_by,
      width: 150,
      sortable: false,
      defaultHidden: true,
    },
  ];
}

interface ConditionRow {
  field: DraftField;
  op: DraftOp;
  value: string;
  hex: boolean;
  nocase: boolean;
}

function toRows(conditions: readonly DraftCondition[] | undefined): ConditionRow[] {
  return (conditions ?? []).map((c) => ({
    field: c.field,
    op: c.op ?? 'contains',
    value: c.value_hex ?? c.value ?? '',
    hex: c.value_hex !== undefined && c.value_hex !== null,
    nocase: c.nocase ?? false,
  }));
}

function fromRows(rows: readonly ConditionRow[]): DraftCondition[] {
  return rows.map((r) => ({
    field: r.field,
    op: r.op,
    nocase: r.nocase,
    ...(r.hex ? { value_hex: r.value } : { value: r.value }),
  }));
}

/** Conditions of a draft: field, operator, value (text or hex bytes), case. */
function ConditionsEditor({
  rows,
  onChange,
  error,
}: {
  rows: ConditionRow[];
  onChange: (rows: ConditionRow[]) => void;
  error: unknown;
}) {
  const set = (i: number, patch: Partial<ConditionRow>) =>
    onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  return (
    <fieldset className={styles.conditions}>
      <legend className={styles.muted}>
        Conditions (all must match; at most {MAX_CONDITIONS})
      </legend>
      {rows.map((r, i) => (
        <div key={i} className={styles.condition} role="group" aria-label={`Condition ${i + 1}`}>
          <Field label="Field">
            <Select
              value={r.field}
              onChange={(field) => set(i, { field })}
              options={DRAFT_FIELDS.map((f) => ({ value: f, label: DRAFT_FIELD_LABEL[f] }))}
            />
          </Field>
          <Field label="Operator">
            <Select
              value={r.op}
              onChange={(op) => set(i, { op })}
              options={DRAFT_OPS.map((o) => ({ value: o, label: DRAFT_OP_LABEL[o] }))}
            />
          </Field>
          <Field
            label={r.hex ? 'Bytes (hex)' : 'Value'}
            error={
              fieldError(error, `conditions.${i}.value`) ??
              fieldError(error, `conditions.${i}.value_hex`)
            }
          >
            <TextInput mono value={r.value} onChange={(e) => set(i, { value: e.target.value })} />
          </Field>
          <div className={styles.stack}>
            <Checkbox
              label="Hex"
              checked={r.hex}
              onChange={(e) => set(i, { hex: e.target.checked })}
            />
            <Checkbox
              label="Ignore case"
              checked={r.nocase}
              onChange={(e) => set(i, { nocase: e.target.checked })}
            />
          </div>
          <Button
            variant="ghost"
            size="sm"
            icon={<X size={14} aria-hidden="true" />}
            aria-label={`Remove condition ${i + 1}`}
            onClick={() => onChange(rows.filter((_, j) => j !== i))}
          />
        </div>
      ))}
      <div>
        <Button
          size="sm"
          disabled={rows.length >= MAX_CONDITIONS}
          onClick={() =>
            onChange([
              ...rows,
              { field: 'http.uri', op: 'contains', value: '', hex: false, nocase: false },
            ])
          }
        >
          Add condition
        </Button>
      </div>
    </fieldset>
  );
}

/**
 * Draft a rule (W7) from a session or a cluster of sessions, or edit one. With no condition and
 * a source session, the API derives the conditions from what the session did.
 */
function DraftDialog({
  current,
  fromSession,
  notice,
  onClose,
  onSaved,
  onStale,
}: {
  current: DraftView | null;
  fromSession?: string;
  notice?: string | null;
  onClose: () => void;
  onSaved: (d: DraftView) => void;
  onStale?: () => void;
}) {
  const m = useDraftMutations();
  const toast = useToast();
  const [name, setName] = useState(current?.name ?? '');
  const [format, setFormat] = useState<DraftFormat>(current?.format ?? 'sigma');
  const [severity, setSeverity] = useState<Severity>(current?.severity ?? 'medium');
  const [description, setDescription] = useState(current?.description ?? '');
  const [attack, setAttack] = useState((current?.attack ?? []).join(', '));
  const [session, setSession] = useState(current?.source?.session ?? fromSession ?? '');
  const [cluster, setCluster] = useState((current?.source?.cluster ?? []).join('\n'));
  const [rows, setRows] = useState<ConditionRow[]>(toRows(current?.conditions));
  const err = current ? m.replace.error : m.create.error;
  const clusterIds = splitList(cluster);
  const submit = async () => {
    const spec: DraftSpec = {
      name,
      format,
      severity,
      description: description.trim() || null,
      attack: splitList(attack),
      conditions: fromRows(rows),
      source: { session: session.trim() || null, cluster: clusterIds },
    };
    try {
      const res = current
        ? await m.replaceOne(current.id, spec, current.etag)
        : await m.draft(spec);
      toast.show({ title: current ? 'Draft saved' : 'Draft created', tone: 'success' });
      onSaved(res.body);
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale?.();
    }
  };
  const shown = ['name', 'description', 'conditions', 'source.session', 'source.cluster'];
  const general = isApiError(err) && err.isPreconditionFailed ? null : otherErrors(err, shown);
  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit draft ${current.name}` : 'Draft a detection rule'}
      description="A temporary rule in Sigma, Suricata or YARA, tested against the stored sessions before it can be exported."
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={m.create.isPending || m.replace.isPending}
            disabled={!name.trim() || clusterIds.length > MAX_CLUSTER}
            onClick={() => void submit()}
          >
            {current ? 'Save draft' : 'Create draft'}
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {notice && (
          <p role="alert" className={styles.errors}>
            {notice}
          </p>
        )}
        <Field label="Name" error={fieldError(err, 'name')}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <div className={styles.grid}>
          <Field label="Format">
            <Select
              value={format}
              onChange={setFormat}
              options={DRAFT_FORMATS.map((f) => ({ value: f, label: DRAFT_FORMAT_LABEL[f] }))}
            />
          </Field>
          <Field label="Severity">
            <Select
              value={severity}
              onChange={setSeverity}
              options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))}
            />
          </Field>
          <Field label="ATT&CK techniques" hint="Comma-separated, e.g. T1190">
            <TextInput mono value={attack} onChange={(e) => setAttack(e.target.value)} />
          </Field>
        </div>
        <Field label="Description (optional)" error={fieldError(err, 'description')}>
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} />
        </Field>
        <div className={styles.grid}>
          <Field
            label="Source session"
            hint="ses_…; with no condition, they are derived from it"
            error={fieldError(err, 'source.session')}
          >
            <TextInput mono value={session} onChange={(e) => setSession(e.target.value)} />
          </Field>
          <Field
            label="Payload cluster"
            hint={`Session ids, one per line (true positives of the test; at most ${MAX_CLUSTER})`}
            error={
              clusterIds.length > MAX_CLUSTER
                ? `At most ${MAX_CLUSTER} sessions`
                : fieldError(err, 'source.cluster')
            }
          >
            <Textarea
              className="mono"
              value={cluster}
              onChange={(e) => setCluster(e.target.value)}
              rows={3}
            />
          </Field>
        </div>
        <ConditionsEditor rows={rows} onChange={setRows} error={err} />
        {fieldError(err, 'conditions') && !rows.length && (
          <p className={styles.errors}>{fieldError(err, 'conditions')}</p>
        )}
        {general && (
          <p role="alert" className={styles.errors}>
            {general}
          </p>
        )}
      </form>
    </Dialog>
  );
}

/** The detection-content factory (docs/05 W7): rule drafts, their tests and exports. */
export function DraftsPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [creating] = useSearchParamState('new', '');
  const [from] = useSearchParamState('from', '');
  const setParams = useSetSearchParams();
  const columns = useMemo(() => draftColumns(), []);
  const { sort } = useTableUrlState('drafts', columns, DEFAULT_SORT);
  const fields = useListFields('listRuleDrafts');
  const list = useDrafts(query, formatSortParam(sort) ?? undefined);

  return (
    <Page>
      <PageHeader
        title="Detection content"
        description="Temporary detection rules drafted from what attackers did on the decoys: tested for true and false positives against the stored sessions, then exported to the rules repository."
        actions={
          <GatedButton
            operation="draftRule"
            variant="primary"
            icon={<FilePlus2 size={14} aria-hidden="true" />}
            onClick={() => setParams({ new: '1', from: null }, false)}
          >
            Draft a rule
          </GatedButton>
        }
      />
      <AlertingNav />
      <div className={styles.stack}>
        <ListQuery
          label="Draft query"
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          placeholder="e.g. format:sigma status:tested"
          busy={list.isFetching}
          error={list.error}
        />
        {listFailed(list) ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} />
        ) : (
          <>
            <DataTable
              label="Rule drafts"
              stateKey="drafts"
              rows={list.rows}
              columns={columns}
              rowKey={(d) => d.id}
              defaultSort={DEFAULT_SORT}
              manualSort
              loading={list.isPending}
              onRowActivate={(d) =>
                void navigate(withGlobalParams(paths.ruleDraft(d.id), location.search))
              }
              height={480}
              exportName="rule-drafts"
              countSuffix={
                list.total !== null && list.total > list.rows.length
                  ? ` of ${formatInt(list.total)}`
                  : null
              }
              emptyState={
                <EmptyState
                  title={query ? 'No draft matches' : 'No draft yet'}
                  description="Draft a rule from a session (its page, or an alert) or from a cluster of sessions."
                />
              }
            />
            <LoadMore
              hasNext={list.hasNextPage}
              loading={list.isFetchingNextPage}
              onLoad={() => void list.fetchNextPage()}
              label="Load more drafts"
            />
          </>
        )}
      </div>
      {(creating === '1' || from) && (
        <DraftDialog
          current={null}
          fromSession={from || undefined}
          onClose={() => setParams({ new: null, from: null })}
          onSaved={(d) => void navigate(withGlobalParams(paths.ruleDraft(d.id), location.search))}
        />
      )}
    </Page>
  );
}

type Pending = 'export' | 'delete' | null;

/** One draft: its rendered rule, conditions, source, test (TP/FP) and export. */
export function DraftPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const invalidate = useInvalidateModules();
  const res = useDraft(id);
  const m = useDraftMutations();
  const [editing, setEditing] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const exportRefused = useNotConfigured('exportRuleDraft');
  const [job, setJob] = useState<JobView | null>(null);
  const [stale, setStale] = useState(false);
  const back = withGlobalParams(paths.ruleDrafts, location.search);
  const crumbs = [{ label: 'Detection content', to: back }, { label: id }];

  if (res.isPending)
    return (
      <Page>
        <PageHeader title="Draft" breadcrumbs={crumbs} />
        <SkeletonText lines={8} />
      </Page>
    );
  if (res.isError)
    return (
      <Page>
        <PageHeader title="Draft" breadcrumbs={crumbs} />
        <ErrorState error={res.error} onRetry={() => void res.refetch()} />
      </Page>
    );
  const d: DraftView = { ...res.data.body, etag: res.data.etag ?? res.data.body.etag };
  const onStale = () => {
    setStale(true);
    void res.refetch();
  };
  const run = async (what: 'test' | 'export') => {
    try {
      const r = what === 'test' ? await m.testOne(d.id, d.etag) : await m.exportOne(d.id, d.etag);
      setPending(null);
      setStale(false);
      setJob(r.body);
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale();
      else if (what === 'test')
        toast.show({
          title: failureTitle(e, 'Not tested', 'Test: outcome unknown'),
          description: otherErrors(e, []) ?? undefined,
          tone: 'danger',
        });
    }
  };
  const remove = async () => {
    try {
      await m.deleteOne(d.id, d.etag);
      toast.show({ title: 'Draft deleted', tone: 'success' });
      void navigate(back);
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale();
    }
  };
  const cluster = d.source?.cluster ?? [];
  const outOfDate = d.last_test && d.last_test.definition_revision !== d.definition_revision;

  return (
    <Page>
      <PageHeader
        title={d.name}
        breadcrumbs={crumbs}
        meta={
          <span className={styles.row}>
            <Badge tone="neutral">{DRAFT_FORMAT_LABEL[d.format]}</Badge>
            <Badge tone={DRAFT_STATUS_TONE[d.status]}>{DRAFT_STATUS_LABEL[d.status]}</Badge>
            {d.severity && <SeverityBadge severity={d.severity} />}
            <span className={styles.muted}>
              definition {formatInt(d.definition_revision)}, sid {formatInt(d.sid)}
            </span>
          </span>
        }
        actions={
          <span className={styles.row}>
            <GatedButton
              operation="replaceRuleDraft"
              icon={<Pencil size={14} aria-hidden="true" />}
              onClick={() => setEditing(true)}
            >
              Edit
            </GatedButton>
            <GatedButton
              operation="testRuleDraft"
              icon={<FlaskConical size={14} aria-hidden="true" />}
              loading={m.test.isPending}
              onClick={() => void run('test')}
            >
              Test
            </GatedButton>
            <GatedButton
              operation="exportRuleDraft"
              icon={<Upload size={14} aria-hidden="true" />}
              disabledReason={
                exportable(d)
                  ? null
                  : 'Test the current definition first: only a passing draft is exported'
              }
              onClick={() => setPending('export')}
            >
              Export
            </GatedButton>
            <GatedButton
              operation="deleteRuleDraft"
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              onClick={() => setPending('delete')}
            >
              Delete
            </GatedButton>
          </span>
        }
      />
      <AlertingNav />
      <div className={styles.stack}>
        {stale && (
          <p role="alert" className={styles.errors}>
            This draft changed since it was opened. It was reloaded: check it and try again.
          </p>
        )}
        <NotConfiguredNotice operation="exportRuleDraft" />
        {job && (
          <JobStatus key={job.id} accepted={job} onSettled={() => void invalidate(['detection'])} />
        )}
        <Card title="Rule" actions={<CopyButton value={d.rendered} label="Copy rule" />}>
          <pre className={styles.code} tabIndex={0} role="region" aria-label="Rendered rule">
            {d.rendered}
          </pre>
        </Card>
        <div className={styles.grid}>
          <Card title="Conditions">
            <ul className={styles.list} aria-label="Conditions">
              {(d.conditions ?? []).map((c, i) => (
                <li key={i}>
                  {DRAFT_FIELD_LABEL[c.field]} {DRAFT_OP_LABEL[c.op ?? 'contains']}{' '}
                  <span className="mono">
                    {c.value_hex ? `bytes ${c.value_hex}` : JSON.stringify(c.value ?? '')}
                  </span>
                  {c.nocase ? ' (any case)' : ''}
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Source">
            <dl className={styles.facts}>
              <dt>Session</dt>
              <dd>
                {d.source?.session ? <EntityLink kind="session" id={d.source.session} /> : '—'}
              </dd>
              <dt>Cluster</dt>
              <dd>
                {formatInt(cluster.length)} session{cluster.length === 1 ? '' : 's'}
                {cluster.length > 0 && (
                  <ul className={styles.list} aria-label="Cluster">
                    {cluster.slice(0, CLUSTER_SHOWN).map((s) => (
                      <li key={s}>
                        <EntityLink kind="session" id={s} plain />
                      </li>
                    ))}
                    {cluster.length > CLUSTER_SHOWN && (
                      <li>and {formatInt(cluster.length - CLUSTER_SHOWN)} more</li>
                    )}
                  </ul>
                )}
              </dd>
              <dt>ATT&amp;CK</dt>
              <dd>{(d.attack ?? []).join(', ') || '—'}</dd>
              <dt>Description</dt>
              <dd className={styles.note}>{d.description ?? '—'}</dd>
            </dl>
          </Card>
        </div>
        <div className={styles.grid}>
          <Card title="Last test">
            {d.last_test ? (
              <div className={styles.stack}>
                <div className={styles.row}>
                  <JobStateBadge state={d.last_test.state} />
                  <span className={styles.muted}>
                    definition {formatInt(d.last_test.definition_revision)}
                    {outOfDate ? ': out of date, test again before exporting' : ''}
                  </span>
                </div>
                {d.last_test.result && <TestResultView result={d.last_test.result} />}
              </div>
            ) : (
              <p className={styles.muted}>Not tested yet.</p>
            )}
          </Card>
          <Card title="Export">
            {d.export ? (
              <dl className={styles.facts} aria-label="Last export">
                <dt>Definition</dt>
                <dd className="num">{formatInt(d.export.definition_revision)}</dd>
                <dt>SHA-256</dt>
                <dd className="mono">{d.export.sha256}</dd>
                <dt>Location</dt>
                <dd className="mono">{d.export.receipt?.location ?? 'pending'}</dd>
                <dt>Revision</dt>
                <dd className="mono">{d.export.receipt?.revision ?? 'pending'}</dd>
              </dl>
            ) : (
              <p className={styles.muted}>Not exported.</p>
            )}
          </Card>
        </div>
      </div>
      {editing && (
        <DraftDialog
          key={d.etag}
          current={d}
          notice={
            stale
              ? 'This draft changed since it was opened. It was reloaded: check it and save again.'
              : null
          }
          onClose={() => setEditing(false)}
          onSaved={() => {
            setStale(false);
            setEditing(false);
          }}
          onStale={onStale}
        />
      )}
      {pending === 'export' && (
        <ConfirmDialog
          title="Export this rule?"
          description={
            <>
              Definition {formatInt(d.definition_revision)} is written to the rules repository,
              outside RSHoney, where the detection tools pick it up.
            </>
          }
          confirmLabel="Export rule"
          tone="primary"
          busy={m.exp.isPending}
          error={
            exportRefused || (isApiError(m.exp.error) && m.exp.error.isPreconditionFailed)
              ? null
              : otherErrors(m.exp.error, [])
          }
          disabledReason={exportRefused?.detail}
          onConfirm={() => void run('export')}
          onClose={() => setPending(null)}
        />
      )}
      {pending === 'delete' && (
        <ConfirmDialog
          title="Delete this draft?"
          description="Its tests are kept in the job history; an exported rule stays in the repository."
          confirmLabel="Delete draft"
          busy={m.remove.isPending}
          error={
            isApiError(m.remove.error) && m.remove.error.isPreconditionFailed
              ? null
              : otherErrors(m.remove.error, [])
          }
          onConfirm={() => void remove()}
          onClose={() => setPending(null)}
        />
      )}
    </Page>
  );
}
