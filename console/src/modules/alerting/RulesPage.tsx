import { FlaskConical, Pencil, Plus, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { isApiError } from '@/api';
import type { AlertRule, JobView, Severity, AlertRuleView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useClock } from '@/app/time';
import {
  Badge,
  Banner,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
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
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK } from '@/domain/vocab';
import {
  DataTable,
  JsonTree,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import styles from './alerting.module.css';
import {
  useAlertRule,
  useAlertRules,
  useConfigRefusal,
  useListFields,
  useRuleMutations,
} from './data';
import {
  AlertingNav,
  JobStatus,
  ListQuery,
  RefusedBanner,
  StateBadge,
  fieldError,
  fromLocalInput,
  listFailed,
  otherErrors,
  refusedIn,
  writeToast,
  splitList,
  toLocalInput,
} from './ui';
import { paths } from '@/app/paths';
import { GatedButton } from '@/components/access';

const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };
const DAY = 86_400_000;
/** Largest logic document accepted by the form (the API has its own limits). */
const MAX_LOGIC_BYTES = 64 * 1024;
/** Keys of a rule that carry its logic, edited as one JSON document. */
const LOGIC_KEYS = [
  'when',
  'threshold',
  'sequence',
  'absence',
  'first_seen',
  'dedup',
  'renotify',
  'auto_close',
  'exclusive',
] as const;
type LogicKey = (typeof LOGIC_KEYS)[number];

/** The logic part of a rule, as pretty JSON for the editor. */
export function logicText(rule: AlertRule | null): string {
  if (!rule) return JSON.stringify({ when: {} }, null, 2);
  const out: Record<string, unknown> = {};
  for (const k of LOGIC_KEYS) if (rule[k] !== undefined && rule[k] !== null) out[k] = rule[k];
  return JSON.stringify(out, null, 2);
}

/**
 * Parses the logic editor (JSON only, never evaluated): an object whose keys are rule-logic
 * keys. Returns the fields or the reason it was refused.
 */
export function parseLogic(text: string): { ok: Partial<AlertRule> } | { error: string } {
  if (new TextEncoder().encode(text).length > MAX_LOGIC_BYTES)
    return { error: `At most ${MAX_LOGIC_BYTES / 1024} KiB` };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (e) {
    return { error: `Not valid JSON: ${e instanceof Error ? e.message : 'parse error'}` };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return { error: 'The logic is a JSON object such as {"when": {"vuln": "*"}}' };
  const out: Partial<Record<LogicKey, unknown>> = {};
  for (const [k, v] of Object.entries(value)) {
    if (!(LOGIC_KEYS as readonly string[]).includes(k))
      return { error: `Unknown key "${k}"; allowed: ${LOGIC_KEYS.join(', ')}` };
    out[k as LogicKey] = v;
  }
  return { ok: out as Partial<AlertRule> };
}

function ruleColumns(): ColumnDef<AlertRuleView>[] {
  return [
    {
      id: 'id',
      header: 'Rule',
      value: (r) => r.spec.id,
      cell: (r) => <RuleLink id={r.spec.id} />,
      width: 240,
      required: true,
    },
    {
      id: 'title',
      header: 'Title',
      value: (r) => r.spec.title,
      width: 320,
      sortable: false,
    },
    {
      id: 'version',
      header: 'Version',
      value: (r) => r.spec.version,
      align: 'end',
      width: 90,
    },
    {
      id: 'severity',
      header: 'Severity',
      value: (r) => SEVERITY_RANK[r.spec.severity],
      exportValue: (r) => r.spec.severity,
      cell: (r) => <SeverityBadge severity={r.spec.severity} />,
      width: 118,
      sortDescFirst: true,
    },
    {
      id: 'enabled',
      header: 'State',
      value: (r) => (r.spec.enabled === false ? 'disabled' : 'enabled'),
      cell: (r) => (
        <StateBadge enabled={r.spec.enabled !== false} running={r.enforced} refused={!!r.refused} />
      ),
      width: 170,
      sortable: false,
    },
    {
      id: 'enforced',
      header: 'Engine',
      value: (r) => (r.enforced ? 'runs it' : 'revision not running'),
      cell: (r) => <EnforcedBadge enforced={r.enforced} />,
      width: 130,
      sortable: false,
    },
    {
      id: 'tag',
      header: 'Tags',
      value: (r) => r.spec.tags ?? [],
      width: 160,
      sortable: false,
    },
    {
      id: 'updated_at',
      header: 'Changed (UTC)',
      value: (r) => r.meta.updated_at,
      cell: (r) => <span className="num">{formatTimestamp(r.meta.updated_at)}</span>,
      width: 168,
      sortDescFirst: true,
    },
    {
      id: 'created_at',
      header: 'Created (UTC)',
      value: (r) => r.meta.created_at,
      cell: (r) => <span className="num">{formatTimestamp(r.meta.created_at)}</span>,
      width: 168,
      sortDescFirst: true,
      defaultHidden: true,
    },
  ];
}

/**
 * Whether the alert engine has reported that it runs this revision (`enforced`). Not running says
 * nothing about an earlier revision, which it may still run.
 */
function EnforcedBadge({ enforced }: { enforced: boolean }) {
  return enforced ? (
    <Badge tone="success">Runs it</Badge>
  ) : (
    <Badge tone="warning">Revision not running</Badge>
  );
}

function RuleLink({ id }: { id: string }) {
  const location = useLocation();
  return (
    <Link className="mono" to={withGlobalParams(paths.alertRule(id), location.search)}>
      {id}
    </Link>
  );
}

/** Create or edit a rule. Editing sends the entity tag read; a logic change needs a new version. */
function RuleDialog({
  current,
  onClose,
  onSaved,
}: {
  current: { view: AlertRuleView; etag: string } | null;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const m = useRuleMutations();
  const toast = useToast();
  const refused = useConfigRefusal();
  const spec = current?.view.spec ?? null;
  const [id, setId] = useState(spec?.id ?? '');
  const [version, setVersion] = useState(String(spec?.version ?? 1));
  const [title, setTitle] = useState(spec?.title ?? '');
  const [severity, setSeverity] = useState<Severity>(spec?.severity ?? 'medium');
  const [enabled, setEnabled] = useState(spec?.enabled !== false);
  const [description, setDescription] = useState(spec?.description ?? '');
  const [tags, setTags] = useState((spec?.tags ?? []).join(', '));
  const [logic, setLogic] = useState(logicText(spec));
  const parsed = parseLogic(logic);
  const versionN = Number.parseInt(version, 10);
  const versionOk =
    Number.isInteger(versionN) && versionN >= 1 && String(versionN) === version.trim();
  const mutation = current ? m.replace : m.create;
  const err = mutation.error;

  const submit = async () => {
    if ('error' in parsed || !versionOk) return;
    // The previous logic is dropped (the editor holds all of it); undefined keys are not sent.
    const merged: AlertRule = {
      ...Object.fromEntries(
        Object.entries(spec ?? {}).filter(([k]) => !(LOGIC_KEYS as readonly string[]).includes(k)),
      ),
      ...parsed.ok,
      id: spec?.id ?? id.trim(),
      version: versionN,
      title,
      severity,
      enabled,
      description: description.trim() === '' ? null : description,
      tags: splitList(tags),
    };
    const rule = Object.fromEntries(
      Object.entries(merged).filter(([, v]) => v !== undefined),
    ) as AlertRule;
    try {
      const res = current
        ? await m.replaceRule(current.view.id, rule, current.etag)
        : await m.createRule(rule);
      toast.show(writeToast(current ? 'Rule saved' : 'Rule created', res.body.refused ?? refused));
      onSaved(res.body.id);
    } catch {
      // Shown in the dialog.
    }
  };
  const shown = ['id', 'version', 'title', 'description', 'when', 'threshold', 'sequence'];
  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit rule ${current.view.id}` : 'New alert rule'}
      description="The logic is a JSON document (when, threshold, sequence, absence, first seen, dedup, renotify, auto-close, exclusive group). It is parsed, never run, in the browser."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={mutation.isPending}
            disabled={'error' in parsed || !versionOk || (!current && !id.trim())}
            onClick={() => void submit()}
          >
            {current ? 'Save rule' : 'Create rule'}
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
        <div className={styles.grid}>
          <Field
            label="Rule id"
            hint="a-z 0-9 . _ - ; fixed once created"
            error={fieldError(err, 'id')}
          >
            <TextInput
              mono
              value={id}
              disabled={!!current}
              onChange={(e) => setId(e.target.value)}
            />
          </Field>
          <Field
            label="Version"
            hint={
              current ? `Now ${spec?.version}; a logic change needs a higher version` : 'From 1'
            }
            error={versionOk ? fieldError(err, 'version') : 'A whole number from 1'}
          >
            <TextInput
              type="number"
              min={1}
              value={version}
              onChange={(e) => setVersion(e.target.value)}
            />
          </Field>
          <Field label="Severity">
            <Select
              value={severity}
              onChange={setSeverity}
              options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))}
            />
          </Field>
        </div>
        <Field label="Title" hint="May use {{field}} placeholders" error={fieldError(err, 'title')}>
          <TextInput value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Description (optional)" error={fieldError(err, 'description')}>
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} />
        </Field>
        <Field label="Tags" hint="Comma-separated">
          <TextInput value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <Checkbox
          label="Enabled"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <Field
          label="Logic (JSON)"
          error={
            'error' in parsed
              ? parsed.error
              : (fieldError(err, 'when') ??
                fieldError(err, 'threshold') ??
                fieldError(err, 'sequence'))
          }
        >
          <Textarea
            className="mono"
            value={logic}
            onChange={(e) => setLogic(e.target.value)}
            rows={10}
            spellCheck={false}
          />
        </Field>
        {otherErrors(err, shown) && (
          <p role="alert" className={styles.errors}>
            {otherErrors(err, shown)}
          </p>
        )}
      </form>
    </Dialog>
  );
}

/** The alert rules (docs/05 §2.12): versioned, back-testable, with search and sort in the URL. */
export function RulesPage() {
  const config = useConfigRefusal();
  const location = useLocation();
  const navigate = useNavigate();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [creating] = useSearchParamState('new', '');
  const setParams = useSetSearchParams();
  const columns = useMemo(() => ruleColumns(), []);
  const { sort } = useTableUrlState('alert-rules', columns, DEFAULT_SORT);
  const fields = useListFields('listAlertRules');
  const list = useAlertRules(query, formatSortParam(sort) ?? undefined);

  return (
    <Page>
      <PageHeader
        title="Alert rules"
        description="What raises an alert, at which severity. Rules are versioned: a change of logic needs a new version, and a back-test shows what a rule would have raised."
        actions={
          <GatedButton
            operation="createAlertRule"
            variant="primary"
            icon={<Plus size={14} aria-hidden="true" />}
            onClick={() => setParams({ new: '1' }, false)}
          >
            New rule
          </GatedButton>
        }
      />
      <AlertingNav />
      <div className={styles.stack}>
        <RefusedBanner refused={refusedIn(list.rows) ?? config} />
        <ListQuery
          label="Rule query"
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          placeholder="e.g. severity:critical enabled:true"
          busy={list.isFetching}
          error={list.error}
        />
        {listFailed(list) ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} />
        ) : (
          <>
            <DataTable
              label="Alert rules"
              stateKey="alert-rules"
              rows={list.rows}
              columns={columns}
              rowKey={(r) => r.id}
              defaultSort={DEFAULT_SORT}
              manualSort
              loading={list.isPending}
              onRowActivate={(r) =>
                void navigate(withGlobalParams(paths.alertRule(r.id), location.search))
              }
              height={480}
              exportName="alert-rules"
              countSuffix={
                list.total !== null && list.total > list.rows.length
                  ? ` of ${formatInt(list.total)}`
                  : null
              }
              emptyState={<EmptyState title={query ? 'No rule matches' : 'No rule yet'} />}
            />
            <LoadMore
              hasNext={list.hasNextPage}
              loading={list.isFetchingNextPage}
              onLoad={() => void list.fetchNextPage()}
              label="Load more rules"
            />
          </>
        )}
      </div>
      {creating === '1' && (
        <RuleDialog
          current={null}
          onClose={() => setParams({ new: null })}
          onSaved={(id) => void navigate(withGlobalParams(paths.alertRule(id), location.search))}
        />
      )}
    </Page>
  );
}

/** Back-test over a window of at most 31 days; the job is followed until it ends. */
function BacktestCard({ rule }: { rule: AlertRuleView }) {
  const clock = useClock();
  const m = useRuleMutations();
  const [from, setFrom] = useState(() => toLocalInput(new Date(clock() - 7 * DAY).toISOString()));
  const [to, setTo] = useState(() => toLocalInput(new Date(clock()).toISOString()));
  const [job, setJob] = useState<JobView | null>(null);
  const run = async () => {
    try {
      const res = await m.backtestRule(rule.id, {
        from: fromLocalInput(from),
        to: fromLocalInput(to),
      });
      setJob(res.body);
    } catch {
      // Shown below.
    }
  };
  return (
    <Card title="Back-test">
      <div className={styles.stack}>
        <p className={styles.muted}>
          Replays the stored sessions of a window (at most 31 days) through version{' '}
          {formatInt(rule.spec.version)} of this rule: what would it have raised?
        </p>
        <div className={styles.row}>
          <Field label="From (UTC)" error={fieldError(m.backtest.error, 'from')}>
            <TextInput
              type="datetime-local"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
            />
          </Field>
          <Field label="To (UTC)" error={fieldError(m.backtest.error, 'to')}>
            <TextInput type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
          </Field>
          <GatedButton
            operation="backtestAlertRule"
            icon={<FlaskConical size={14} aria-hidden="true" />}
            loading={m.backtest.isPending}
            onClick={() => void run()}
          >
            Run back-test
          </GatedButton>
        </div>
        {otherErrors(m.backtest.error, ['from', 'to']) && (
          <p role="alert" className={styles.errors}>
            {otherErrors(m.backtest.error, ['from', 'to'])}
          </p>
        )}
        {job && <JobStatus key={job.id} accepted={job} />}
      </div>
    </Card>
  );
}

/** One alert rule: its definition, edit (If-Match), delete (confirmed) and back-test. */
export function RulePage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const res = useAlertRule(id);
  const m = useRuleMutations();
  const config = useConfigRefusal();
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const back = withGlobalParams(paths.alertRules, location.search);
  const crumbs = [{ label: 'Alert rules', to: back }, { label: id }];

  if (res.isPending)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={crumbs} />
        <SkeletonText lines={6} />
      </Page>
    );
  // An alert may name a rule of a file the workers load themselves: the API has no record of it.
  if (res.isError && res.error.isNotFound)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={crumbs} />
        <EmptyState
          title="No rule of this name is managed here"
          description="Only rules made in the console or through the API are listed. An alert can also come from a rule file the workers load themselves, or from a rule deleted since."
          action={<Link to={back}>All alert rules</Link>}
        />
      </Page>
    );
  if (res.isError)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={crumbs} />
        <ErrorState error={res.error} onRetry={() => void res.refetch()} />
      </Page>
    );
  const view = res.data.body;
  const etag = res.data.etag ?? view.meta.etag;
  const r = view.spec;
  const doDelete = async () => {
    try {
      await m.deleteRule(view.id, etag);
      toast.show(writeToast('Rule deleted', view.refused ?? config));
      void navigate(back);
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) void res.refetch();
    }
  };

  return (
    <Page>
      <PageHeader
        title={r.title}
        breadcrumbs={crumbs}
        meta={
          <span className={styles.row}>
            <span className="mono">{r.id}</span>
            <Badge tone="neutral">v{formatInt(r.version)}</Badge>
            <SeverityBadge severity={r.severity} />
            <StateBadge
              enabled={r.enabled !== false}
              running={view.enforced}
              refused={!!view.refused}
            />
            <EnforcedBadge enforced={view.enforced} />
          </span>
        }
        actions={
          <span className={styles.row}>
            <GatedButton
              operation="replaceAlertRule"
              icon={<Pencil size={14} aria-hidden="true" />}
              onClick={() => setEditing(true)}
            >
              Edit
            </GatedButton>
            <GatedButton
              operation="deleteAlertRule"
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              onClick={() => setDeleting(true)}
            >
              Delete
            </GatedButton>
          </span>
        }
      />
      <AlertingNav />
      <div className={styles.stack}>
        <RefusedBanner refused={view.refused} />
        {!view.enforced && (
          <Banner tone="warning" label="Revision not running">
            <span>
              <strong>This revision is not running.</strong> The alert engine has not reported that
              it runs revision {formatInt(view.meta.revision)}: nothing is raised from it. An engine
              that has not picked the change up yet may still run the previous revision, and raise
              alerts from that one.
            </span>
          </Banner>
        )}
        <div className={styles.grid}>
          <Card title="Rule">
            <dl className={styles.facts}>
              <dt>Description</dt>
              <dd className={styles.note}>{r.description ?? '—'}</dd>
              <dt>Tags</dt>
              <dd>{(r.tags ?? []).join(', ') || '—'}</dd>
              <dt>Revision</dt>
              <dd className="num">
                {formatInt(view.meta.revision)}, changed {formatTimestamp(view.meta.updated_at)} UTC
                by {view.meta.updated_by}
              </dd>
              <dt>Alerts</dt>
              <dd>
                <Link
                  to={withGlobalParams(
                    `${paths.alertsQuery(`rule:${r.id}`)}&status=all`,
                    location.search,
                  )}
                >
                  Alerts raised by this rule
                </Link>
              </dd>
            </dl>
          </Card>
          <Card title="Logic">
            <JsonTree value={JSON.parse(logicText(r)) as unknown} label="Rule logic" />
          </Card>
        </div>
        <BacktestCard rule={view} />
      </div>
      {editing && (
        <RuleDialog
          current={{ view, etag }}
          onClose={() => setEditing(false)}
          onSaved={() => setEditing(false)}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Delete this rule?"
          description="It stops raising alerts at once. Alerts it already raised are kept."
          confirmLabel="Delete rule"
          busy={m.remove.isPending}
          error={otherErrors(m.remove.error, [])}
          onConfirm={() => void doDelete()}
          onClose={() => setDeleting(false)}
        />
      )}
    </Page>
  );
}
