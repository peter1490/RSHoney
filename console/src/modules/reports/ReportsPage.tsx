import { CalendarPlus, FilePlus2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import type { ReportKind, ReportView, ScheduleView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Button,
  ButtonGroup,
  Page,
  PageHeader,
  TabPanel,
  Tabs,
  type TabItem,
  NotConfiguredNotice,
} from '@/components';
import { ListView, type SortState, useTableUrlState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { REPORT_KINDS, parseNewKind, parseSubject } from './catalog';
import { REPORT_COLUMNS, SCHEDULE_COLUMNS } from './columns';
import { useReportFields, useReports, useSchedules } from './data';
import { NewReportDialog } from './NewReportDialog';
import { NewScheduleDialog } from './NewScheduleDialog';
import { KIND_LABEL } from './ui';
import styles from './reports.module.css';
import { paths, type ReportsTab } from '@/app/paths';

const TABS: readonly TabItem<ReportsTab>[] = [
  { id: 'reports', label: 'Reports' },
  { id: 'schedules', label: 'Schedules' },
];
const REPORT_SORT: SortState = { id: 'requested_at', desc: true };
const SCHEDULE_SORT: SortState = { id: 'next_run_at', desc: false };

type KindFilter = ReportKind | 'all';

/** The API filter for a kind filter and the analyst's own query (combined with AND). */
export function reportQuery(kind: KindFilter, q: string): string {
  if (kind === 'all') return q;
  return q.trim() ? `kind:${kind} AND (${q})` : `kind:${kind}`;
}

/**
 * Reports (docs/05 §2.15): the reports produced on demand or by a schedule, with the state of
 * their rendering, and the schedules. Tab, kind filter, query and sort are in the URL. Opened with
 * `new=<kind>` (and `subject`) it starts the "Produce a report" form filled in.
 */
export function ReportsPage() {
  const [tabParam, setTab] = useSearchParamState('tab', 'reports', { replace: false });
  const tab: ReportsTab = TABS.find((t) => t.id === tabParam)?.id ?? 'reports';

  return (
    <Page>
      <PageHeader
        title="Reports"
        description="Weekly SOC digests, monthly management reports, and reports on one vulnerability or one actor, on demand or on a schedule."
      />
      <Tabs label="Report views" idPrefix="reports" tabs={TABS} value={tab} onChange={setTab} />
      <TabPanel idPrefix="reports" tabId={tab}>
        {tab === 'reports' ? <ReportsList /> : <SchedulesList />}
      </TabPanel>
    </Page>
  );
}

function ReportsList() {
  const navigate = useNavigate();
  const location = useLocation();
  const [params, setSearch] = useSearchParams();
  const [query, setQuery] = useSearchParamState('reports.q', '', { replace: false });
  const [kindParam, setKind] = useSearchParamState('kind', 'all');
  const kind: KindFilter = (REPORT_KINDS as readonly string[]).includes(kindParam)
    ? (kindParam as ReportKind)
    : 'all';
  const { sort } = useTableUrlState('reports', REPORT_COLUMNS, REPORT_SORT);
  const search = useMemo(
    () => ({ q: reportQuery(kind, query), sort: formatSortParam(sort) ?? undefined }),
    [kind, query, sort],
  );
  const result = useReports(search);
  const fields = useReportFields('listReports');
  const canCreate = useOperationAccess('createReport');
  const [creating, setCreating] = useState(false);
  const newKind = parseNewKind(params.get('new'));
  const prefill = useMemo(
    () => ({ kind: newKind ?? 'weekly_soc_digest', subject: parseSubject(params.get('subject')) }),
    [newKind, params],
  );
  const open = creating || (newKind !== null && canCreate.allowed);

  const close = () => {
    setCreating(false);
    if (newKind) {
      const p = new URLSearchParams(params);
      p.delete('new');
      p.delete('subject');
      setSearch(p, { replace: true });
    }
  };

  return (
    <>
      <div className={styles.toolbar}>
        <ButtonGroup label="Kind">
          {(['all', ...REPORT_KINDS] as const).map((k) => (
            <Button key={k} size="sm" pressed={kind === k} onClick={() => setKind(k)}>
              {k === 'all' ? 'All' : KIND_LABEL[k]}
            </Button>
          ))}
        </ButtonGroup>
        <Button
          variant="primary"
          size="sm"
          icon={<FilePlus2 size={14} aria-hidden="true" />}
          disabled={!canCreate.allowed}
          title={canCreate.allowed ? undefined : canCreate.reason}
          onClick={() => setCreating(true)}
        >
          Produce a report
        </Button>
      </div>
      <ListView
        label="Reports"
        noun="report"
        stateKey="reports"
        query={query}
        onQuery={setQuery}
        placeholder="e.g. subject:CVE-2024-21762 requested_by:scheduler"
        fields={fields.fields}
        result={result}
        columns={REPORT_COLUMNS}
        defaultSort={REPORT_SORT}
        rowKey={(r) => r.id}
        onRowActivate={(r: ReportView) =>
          navigate(withGlobalParams(paths.report(r.id), location.search))
        }
        rowTone={(r) => (r.status.state === 'failed' ? 'danger' : null)}
        emptyTitle="No report matches"
        emptyDescription={
          query || kind !== 'all' ? 'Change the kind or the query.' : 'No report yet.'
        }
      />
      {open && (
        <NewReportDialog
          prefill={prefill}
          onClose={close}
          onCreated={(id) => {
            setCreating(false);
            navigate(withGlobalParams(paths.report(id), location.search));
          }}
        />
      )}
    </>
  );
}

function SchedulesList() {
  const [query, setQuery] = useSearchParamState('schedules.q', '', { replace: false });
  const { sort } = useTableUrlState('schedules', SCHEDULE_COLUMNS, SCHEDULE_SORT);
  const search = useMemo(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined }),
    [query, sort],
  );
  const result = useSchedules(search);
  const fields = useReportFields('listReportSchedules');
  const canCreate = useOperationAccess('createReportSchedule');
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<ScheduleView | null>(null);

  return (
    <>
      <NotConfiguredNotice operation="createReportSchedule" />
      <div className={styles.toolbar}>
        <span className={styles.muted}>
          Each schedule shows its next run. Open one to change, pause or delete it.
        </span>
        <Button
          variant="primary"
          size="sm"
          icon={<CalendarPlus size={14} aria-hidden="true" />}
          disabled={!canCreate.allowed}
          title={canCreate.allowed ? undefined : canCreate.reason}
          onClick={() => setCreating(true)}
        >
          Schedule a report
        </Button>
      </div>
      <ListView
        label="Schedules"
        noun="schedule"
        stateKey="schedules"
        query={query}
        onQuery={setQuery}
        placeholder="e.g. cadence:weekly enabled:true recipient:group:soc"
        fields={fields.fields}
        result={result}
        columns={SCHEDULE_COLUMNS}
        defaultSort={SCHEDULE_SORT}
        rowKey={(s) => s.id}
        onRowActivate={setOpen}
        emptyTitle="No schedule matches"
        emptyDescription={query ? 'Change the query.' : 'No report is scheduled.'}
      />
      {creating && <NewScheduleDialog onClose={() => setCreating(false)} />}
      {open && <NewScheduleDialog key={open.id} current={open} onClose={() => setOpen(null)} />}
    </>
  );
}
