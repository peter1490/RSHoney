import { Download } from 'lucide-react';
import { useMemo } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type { CampaignSummary, ThemeKind } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import { usePermission } from '@/auth';
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  MenuButton,
  Page,
  PageHeader,
  describeError,
  useToast,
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
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { ActorsNav } from './ActorsNav';
import { useCampaignExport, useCampaignSearch, useListFields, type CampaignSearch } from './data';
import styles from './actors.module.css';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'last_seen', desc: true };

export const THEME_LABEL: Record<ThemeKind, string> = {
  vuln: 'Vulnerability',
  payload_family: 'Payload family',
  artifact: 'Artifact',
};

function CampaignLink({ c }: { c: CampaignSummary }) {
  const { search } = useLocation();
  const theme = c.themes[0];
  return (
    <Link to={withGlobalParams(paths.campaign(c.id), search)}>
      {theme ? `${THEME_LABEL[theme.kind]} ${theme.value}` : c.id}
    </Link>
  );
}

/** Columns of the campaign list; ids are the `listCampaigns` catalog fields. */
const COLUMNS: readonly ColumnDef<CampaignSummary>[] = [
  {
    id: 'theme',
    header: 'Campaign',
    value: (c) => c.themes.map((t) => t.value),
    cell: (c) => <CampaignLink c={c} />,
    width: 240,
    sortable: false,
    required: true,
  },
  {
    id: 'ongoing',
    header: 'State',
    value: (c) => (c.ongoing ? 'ongoing' : 'ended'),
    cell: (c) => {
      if (c.merged_into)
        return (
          <Badge tone="info" title="Taken into another campaign: open it to see which">
            Merged
          </Badge>
        );
      return c.ongoing ? <Badge tone="danger">Ongoing</Badge> : <Badge>Ended</Badge>;
    },
    width: 100,
    sortable: false,
  },
  {
    id: 'actors',
    header: 'Actors',
    value: (c) => c.actor_count,
    width: 80,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'sources',
    header: 'Sources',
    value: (c) => c.source_count,
    width: 86,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'product',
    header: 'Products',
    value: (c) => c.products,
    cell: (c) => c.products.join(', ') || '—',
    width: 220,
    sortable: false,
  },
  {
    id: 'start',
    header: 'Start (UTC)',
    value: (c) => c.start,
    cell: (c) => <span className="num">{formatTimestamp(c.start)}</span>,
    width: 168,
  },
  {
    id: 'last_seen',
    header: 'Last activity (UTC)',
    value: (c) => c.last_seen,
    cell: (c) => <span className="num">{formatTimestamp(c.last_seen)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'tool',
    header: 'Tools',
    value: (c) => c.tools,
    cell: (c) => c.tools.join(', ') || '—',
    width: 180,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'id',
    header: 'Campaign id',
    value: (c) => c.id,
    cell: (c) => <span className="mono">{c.id}</span>,
    width: 250,
    sortable: false,
    defaultHidden: true,
  },
];

/**
 * Campaigns (docs/05 §2.4): activity grouped in time around an exploit or a payload family,
 * active in the time range. Query, sort and columns live in the URL.
 */
export function CampaignsPage() {
  const { range } = useTimeRange();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const { sort } = useTableUrlState(undefined, COLUMNS, DEFAULT_SORT);
  const fields = useListFields('listCampaigns');
  const exportAllowed = usePermission('data.read');
  const runExport = useCampaignExport();
  const search = useMemo<CampaignSearch>(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined, range }),
    [query, sort, range],
  );
  const result = useCampaignSearch(search);
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];
  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(search, format);
    } catch (err) {
      toast.show({ title: 'Export failed', description: describeError(err), tone: 'danger' });
    }
  };
  const total = result.total;
  return (
    <Page>
      <PageHeader
        title="Actors & campaigns"
        description="Campaigns group activity in time around an exploit or a payload family."
      />
      <ActorsNav />
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          busy={result.isFetching}
          label="Campaign query"
          placeholder="e.g. ongoing:true vuln:CVE-2024-21762"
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
            label="Campaigns"
            rows={result.rows}
            columns={COLUMNS}
            rowKey={(c) => c.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            loading={result.isPending}
            onRowActivate={(c) => navigate(withGlobalParams(paths.campaign(c.id), location.search))}
            rowTone={(c) => (c.ongoing ? 'danger' : null)}
            height={520}
            countSuffix={
              total !== null && total > result.rows.length
                ? ` of ${formatInt(total)} (${formatInt(result.rows.length)} loaded)`
                : null
            }
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!exportAllowed.allowed}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching campaign (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title="No campaign matches"
                description="Widen the time range or change the query."
              />
            }
          />
          {result.hasNextPage && (
            <div className={styles.loadMore}>
              <Button
                onClick={() => void result.fetchNextPage()}
                loading={result.isFetchingNextPage}
              >
                Load more campaigns
              </Button>
            </div>
          )}
        </>
      )}
    </Page>
  );
}
