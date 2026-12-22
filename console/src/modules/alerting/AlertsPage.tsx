import { CheckCheck } from 'lucide-react';
import { useMemo } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { outcomeUnknown, useApiQuery } from '@/api';
import type { AlertView, ExposureClass, Severity } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import {
  Badge,
  type BadgeTone,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  Page,
  PageHeader,
  Select,
  SeverityBadge,
  useToast,
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK, isOneOf } from '@/domain/vocab';
import {
  DataTable,
  EntityLink,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import styles from './alerting.module.css';
import { useAlertActions, useAlerts, useListFields } from './data';
import { AlertingNav, ListQuery, listFailed } from './ui';
import { ALERT_STATUSES, ALERT_STATUS_LABEL } from './vocab';
import { GatedButton } from '@/components/access';

const DEFAULT_SORT: SortState = { id: 'raised_at', desc: true };
/** Longest list of internal decoys folded into the "internal decoys" preset. */
const MAX_PRESET_DECOYS = 50;

export const STATUS_TONE: Record<AlertView['status'], BadgeTone> = {
  open: 'danger',
  acknowledged: 'warning',
  closed: 'neutral',
};

/** Severity at least `min`, as a query clause. */
export function atLeast(min: Severity): string {
  return SEVERITIES.filter((s) => SEVERITY_RANK[s] >= SEVERITY_RANK[min])
    .map((s) => `severity:${s}`)
    .join(' OR ');
}

/** The filter sent to the API: the query bar, the status and the severity floor, all applied. */
export function alertQuery(q: string, status: string, min: string): string {
  const parts = [
    q.trim(),
    isOneOf(ALERT_STATUSES, status) ? `status:${status}` : '',
    isOneOf(SEVERITIES, min) ? atLeast(min) : '',
  ].filter(Boolean);
  if (parts.length < 2) return parts[0] ?? '';
  return parts.map((p) => `(${p})`).join(' AND ');
}

/**
 * Exposure class of every decoy (fleet `listDecoys`), to mark alerts on internal decoys (W3).
 * Read once; a caller who cannot list decoys simply sees no mark.
 */
export function useDecoyExposure() {
  const q = useApiQuery('listDecoys', { query: { limit: 500 } }, { staleTime: 60_000 });
  return useMemo(() => {
    const map = new Map<string, ExposureClass>();
    for (const d of q.data?.items ?? []) map.set(d.id, d.spec.exposure);
    return map;
  }, [q.data]);
}

function alertColumns(exposure: ReadonlyMap<string, ExposureClass>): ColumnDef<AlertView>[] {
  return [
    {
      id: 'raised_at',
      header: 'Raised (UTC)',
      value: (a) => a.raised_at,
      cell: (a) => <span className="num">{formatTimestamp(a.raised_at)}</span>,
      width: 168,
      required: true,
      sortDescFirst: true,
    },
    {
      id: 'severity',
      header: 'Severity',
      value: (a) => SEVERITY_RANK[a.severity],
      exportValue: (a) => a.severity,
      cell: (a) => <SeverityBadge severity={a.severity} />,
      width: 118,
      sortDescFirst: true,
    },
    {
      id: 'title',
      header: 'Alert',
      value: (a) => a.title,
      cell: (a) => <AlertLink alert={a} />,
      width: 340,
      required: true,
      sortable: false,
    },
    {
      id: 'status',
      header: 'Status',
      value: (a) => a.status,
      cell: (a) => <Badge tone={STATUS_TONE[a.status]}>{ALERT_STATUS_LABEL[a.status]}</Badge>,
      width: 128,
    },
    {
      id: 'decoy',
      header: 'Decoy',
      value: (a) => a.decoy_id ?? null,
      cell: (a) =>
        a.decoy_id ? (
          <span className={styles.row}>
            <EntityLink kind="decoy" id={a.decoy_id} plain />
            {exposure.get(a.decoy_id) === 'internal' && <Badge tone="danger">Internal</Badge>}
          </span>
        ) : (
          '—'
        ),
      width: 200,
      sortable: false,
    },
    {
      id: 'source.ip',
      header: 'Source',
      value: (a) => a.source_ip ?? null,
      cell: (a) => (a.source_ip ? <EntityLink kind="ip" id={a.source_ip} plain /> : '—'),
      width: 150,
      sortable: false,
    },
    {
      id: 'rule',
      header: 'Rule',
      value: (a) => a.rule ?? null,
      cell: (a) => (a.rule ? <span className="mono">{a.rule}</span> : '—'),
      width: 200,
      sortable: false,
    },
    {
      id: 'assignee',
      header: 'Assignee',
      value: (a) => a.assignee ?? null,
      width: 150,
      sortable: false,
    },
    {
      id: 'case',
      header: 'Case',
      value: (a) => a.case_id ?? null,
      cell: (a) => (a.case_id ? <span className="mono">{a.case_id}</span> : '—'),
      width: 150,
      sortable: false,
      defaultHidden: true,
    },
    {
      id: 'suppressed',
      header: 'Suppressed',
      value: (a) => (a.suppressed_by ? 'yes' : 'no'),
      cell: (a) => (a.suppressed_by ? <Badge tone="neutral">Suppressed</Badge> : null),
      width: 110,
      sortable: false,
      defaultHidden: true,
    },
  ];
}

function AlertLink({ alert }: { alert: AlertView }) {
  const location = useLocation();
  return <Link to={withGlobalParams(paths.alert(alert.id), location.search)}>{alert.title}</Link>;
}

/**
 * The alert queue (docs/05 §2.12): newest first, filtered by status, severity floor and the query
 * bar, all in the URL. Opening a row shows the alert with its triage actions.
 */
export function AlertsPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [status, setStatus] = useSearchParamState('status', 'open', { replace: false });
  const [min, setMin] = useSearchParamState('min', '', { replace: false });
  const exposure = useDecoyExposure();
  const columns = useMemo(() => alertColumns(exposure), [exposure]);
  const { sort } = useTableUrlState('alerts', columns, DEFAULT_SORT);
  const fields = useListFields('listAlerts');
  const effective = alertQuery(query, status, min);
  const list = useAlerts(effective, formatSortParam(sort) ?? undefined);
  const actions = useAlertActions();

  const internal = [...exposure.entries()]
    .filter(([, e]) => e === 'internal')
    .map(([id]) => id)
    .slice(0, MAX_PRESET_DECOYS);
  const internalQuery = internal.map((id) => `decoy:${quoteValue(id)}`).join(' OR ');

  const acknowledgeMany = async (rows: AlertView[]) => {
    const open = rows.filter((a) => a.status === 'open');
    const errors: unknown[] = [];
    for (const a of open) {
      try {
        await actions.acknowledge(a);
      } catch (err) {
        errors.push(err);
      }
    }
    if (errors.length) void list.refetch();
    const unknown = errors.filter(outcomeUnknown).length;
    const refused = errors.length - unknown;
    const of = (n: number) => `${formatInt(n)} of ${formatInt(open.length)} alerts`;
    toast.show({
      title: unknown
        ? `${of(unknown)}: outcome unknown`
        : refused
          ? `${of(refused)} could not be acknowledged`
          : `${formatInt(open.length)} alert${open.length === 1 ? '' : 's'} acknowledged`,
      description: unknown
        ? `No answer says whether they were acknowledged: read the queue again before trying again.${
            refused ? ` ${formatInt(refused)} more could not be acknowledged.` : ''
          }`
        : refused
          ? 'They changed meanwhile; the queue was reloaded.'
          : undefined,
      tone: errors.length ? 'warning' : 'success',
    });
  };

  return (
    <Page>
      <PageHeader
        title="Alerts"
        description="Alerts raised by the detection rules, most recent first. Severity follows the published model: critical means an internal decoy, a honeytoken used in production or a confirmed novel exploit."
      />
      <AlertingNav />
      <div className={styles.stack}>
        <div className={styles.row}>
          <Field label="Status">
            <Select
              value={isOneOf(ALERT_STATUSES, status) ? status : 'all'}
              onChange={(v) => setStatus(v)}
              options={[
                ...ALERT_STATUSES.map((s) => ({ value: s, label: ALERT_STATUS_LABEL[s] })),
                { value: 'all', label: 'All' },
              ]}
            />
          </Field>
          <Field label="Severity at least">
            <Select
              value={isOneOf(SEVERITIES, min) ? min : ''}
              onChange={(v) => setMin(v)}
              options={[
                { value: '', label: 'Any' },
                ...SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] })),
              ]}
            />
          </Field>
          {internalQuery && (
            <Link
              className={styles.linkAction}
              to={withGlobalParams(paths.alertsQuery(internalQuery), location.search)}
            >
              Internal decoys only
            </Link>
          )}
        </div>
        <ListQuery
          label="Alert query"
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          placeholder="e.g. rule:internal-decoy-interaction source.ip:203.0.113.0/24"
          busy={list.isFetching}
          error={list.error}
        />
        {listFailed(list) ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} />
        ) : (
          <>
            <DataTable
              label="Alerts"
              stateKey="alerts"
              rows={list.rows}
              columns={columns}
              rowKey={(a) => a.id}
              defaultSort={DEFAULT_SORT}
              manualSort
              selectable
              loading={list.isPending}
              onRowActivate={(a) =>
                void navigate(withGlobalParams(paths.alert(a.id), location.search))
              }
              rowTone={(a) =>
                a.decoy_id && exposure.get(a.decoy_id) === 'internal' ? 'danger' : null
              }
              height={520}
              exportName="alerts"
              countSuffix={
                list.total !== null && list.total > list.rows.length
                  ? ` of ${formatInt(list.total)}`
                  : null
              }
              selectionActions={(rows) => (
                <GatedButton
                  operation="acknowledgeAlert"
                  size="sm"
                  icon={<CheckCheck size={14} aria-hidden="true" />}
                  disabledReason={
                    rows.some((a) => a.status === 'open') ? null : 'None of these alerts is open'
                  }
                  loading={actions.ack.isPending}
                  onClick={() => void acknowledgeMany(rows)}
                >
                  Acknowledge
                </GatedButton>
              )}
              emptyState={
                <EmptyState
                  title={effective ? 'No alert matches' : 'No alert'}
                  description={
                    <>
                      Alerts are raised by the <Link to={paths.alertRules}>rules</Link>. Every
                      session stays searchable in <Link to={paths.sessions}>sessions</Link>.
                    </>
                  }
                />
              }
            />
            <LoadMore
              hasNext={list.hasNextPage}
              loading={list.isFetchingNextPage}
              onLoad={() => void list.fetchNextPage()}
              label="Load more alerts"
            />
          </>
        )}
      </div>
    </Page>
  );
}
