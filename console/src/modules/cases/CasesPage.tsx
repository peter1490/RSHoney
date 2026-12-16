import { Download, Plus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type { CaseRow, CaseStatus } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Button,
  ButtonGroup,
  EmptyState,
  ErrorState,
  MenuButton,
  Page,
  PageHeader,
  describeError,
  useToast,
} from '@/components';
import { DataTable, QueryBar, useTableUrlState, type SortState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { CASE_STATUSES } from './catalog';
import { CASE_COLUMNS } from './columns';
import { useCaseExport, useCaseFields, useCaseList, type CaseSearch } from './data';
import { NewCaseDialog } from './NewCaseDialog';
import { casePaths, parseAttach } from './paths';
import { Banner, ITEM_KIND_LABEL, STATUS_LABEL } from './ui';
import styles from './cases.module.css';

const DEFAULT_SORT: SortState = { id: 'updated_at', desc: true };
type StatusFilter = CaseStatus | 'all' | 'active';

const STATUS_FILTERS: readonly { id: StatusFilter; label: string }[] = [
  { id: 'active', label: 'Open and investigating' },
  ...CASE_STATUSES.map((s) => ({ id: s, label: STATUS_LABEL[s] })),
  { id: 'all', label: 'All' },
];

/** The API filter for a state filter and the analyst's own query (combined with AND). */
export function caseQuery(status: StatusFilter, q: string): string {
  const s = status === 'all' ? '' : status === 'active' ? 'NOT status:closed' : `status:${status}`;
  if (!s) return q;
  return q.trim() ? `${s} AND (${q})` : s;
}

/**
 * Cases (docs/05 §2.13): every case with its state, severity and assignee, filtered by state and
 * by the API's filter grammar over the `listCases` catalog, sorted by the API, exported through
 * it. Opened with `attach=<kind>:<ref>` (from a session or an alert, W1/W3) it offers to open a
 * new case with that item, or to open an existing case and attach it there.
 */
export function CasesPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [statusParam, setStatus] = useSearchParamState('status', 'active');
  const [attachParam] = useSearchParamState('attach', '');
  const [creating, setCreating] = useState(false);
  const setParams = useSetSearchParams();
  const attach = parseAttach(attachParam);
  const status: StatusFilter = STATUS_FILTERS.some((f) => f.id === statusParam)
    ? (statusParam as StatusFilter)
    : 'active';
  const { sort } = useTableUrlState(undefined, CASE_COLUMNS, DEFAULT_SORT);
  const fields = useCaseFields();
  const canCreate = useOperationAccess('createCase');
  const canExport = useOperationAccess('listCases');
  const runExport = useCaseExport();

  const search = useMemo<CaseSearch>(
    () => ({ q: caseQuery(status, query), sort: formatSortParam(sort) ?? undefined }),
    [status, query, sort],
  );
  const result = useCaseList(search);
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];

  const open = (c: CaseRow) =>
    navigate(
      withGlobalParams(
        attach ? casePaths.caseWithItem(c.id, attach.kind, attach.ref) : casePaths.case(c.id),
        location.search,
      ),
    );

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(search, format);
    } catch (err) {
      toast.show({ title: 'Export failed', description: describeError(err), tone: 'danger' });
    }
  };

  const total = result.total;
  const suffix =
    total !== null && total > result.rows.length
      ? ` of ${formatInt(total)} (${formatInt(result.rows.length)} loaded)`
      : null;

  return (
    <Page>
      <PageHeader
        title="Cases"
        description="Alerts, sessions, artifacts and notes grouped for an investigation, with evidence export and synchronisation with the case tool."
        actions={
          <Button
            variant="primary"
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!canCreate.allowed}
            title={canCreate.allowed ? undefined : canCreate.reason}
            onClick={() => setCreating(true)}
          >
            Open a case
          </Button>
        }
      />
      {attach && (
        <Banner label="Item to attach">
          <span>
            {ITEM_KIND_LABEL[attach.kind]} <span className="mono">{attach.ref}</span>: open a new
            case with it, or open an existing case below to attach it there.
          </span>
          <span className={styles.bannerActions}>
            <Button
              size="sm"
              variant="primary"
              disabled={!canCreate.allowed}
              title={canCreate.allowed ? undefined : canCreate.reason}
              onClick={() => setCreating(true)}
            >
              Open a case with it
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setParams({ attach: null })}>
              Dismiss
            </Button>
          </span>
        </Banner>
      )}
      <div className={styles.controls}>
        <div className={styles.filters}>
          <ButtonGroup label="State">
            {STATUS_FILTERS.map((f) => (
              <Button
                key={f.id}
                size="sm"
                pressed={status === f.id}
                onClick={() => setStatus(f.id)}
              >
                {f.label}
              </Button>
            ))}
          </ButtonGroup>
        </div>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          busy={result.isFetching}
          label="Case query"
          placeholder="e.g. severity:critical assignee:team:network item.kind:token_trip"
        />
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
      </div>
      {result.isError && result.rows.length === 0 && filterErrors.length === 0 ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : (
        <>
          <DataTable
            label="Cases"
            rows={result.rows}
            columns={CASE_COLUMNS}
            rowKey={(c) => c.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            loading={result.isPending}
            onRowActivate={open}
            rowTone={(c) => (c.severity === 'critical' && c.status !== 'closed' ? 'danger' : null)}
            height={520}
            countSuffix={suffix}
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!canExport.allowed}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching case (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title="No case matches"
                description={
                  query || status !== 'all'
                    ? 'Change the state filter or the query.'
                    : 'No case has been opened yet.'
                }
              />
            }
          />
          {result.hasNextPage && (
            <div className={styles.more}>
              <Button
                onClick={() => void result.fetchNextPage()}
                loading={result.isFetchingNextPage}
              >
                Load more cases
              </Button>
            </div>
          )}
        </>
      )}
      {creating && (
        <NewCaseDialog
          attach={attach}
          onClose={() => setCreating(false)}
          onCreated={(id) => {
            setCreating(false);
            navigate(withGlobalParams(casePaths.case(id), location.search));
          }}
        />
      )}
    </Page>
  );
}
