import { Download, KeyRound } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  NotConfigured,
  Button,
  EmptyState,
  ErrorState,
  MenuButton,
  Page,
  PageHeader,
  Select,
  TabPanel,
  Tabs,
  describeError,
  useToast,
} from '@/components';
import {
  DataTable,
  EntityLink,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp, truncateMiddle } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { CreateTokenDialog } from './CreateTokenDialog';
import {
  allOf,
  match,
  useHoneytokens,
  useListFields,
  useTripExport,
  useTrips,
  type TripArgs,
  useTokenDescriptors,
} from './data';
import styles from './honeytokens.module.css';
import { KeyStandingBadge, KindBadge, ObservedOnBadge, StateBadge, words } from './ui';
import { paths, type HoneytokenView } from '@/app/paths';

const VIEWS: { id: HoneytokenView; label: string }[] = [
  { id: 'tokens', label: 'Tokens' },
  { id: 'trips', label: 'Trips' },
];

function isView(v: string): v is HoneytokenView {
  return VIEWS.some((x) => x.id === v);
}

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

// --- Tokens --------------------------------------------------------------------------------

const TOKEN_SORT: SortState = { id: 'created_at', desc: true };

export const TOKEN_COLUMNS: readonly ColumnDef<S.HoneytokenView>[] = [
  {
    id: 'name',
    header: 'Name',
    value: (t) => t.name,
    cell: (t) => <Link to={paths.honeytoken(t.id)}>{t.name}</Link>,
    width: 320,
    required: true,
  },
  {
    id: 'kind',
    header: 'Kind',
    value: (t) => t.kind,
    cell: (t) => <KindBadge kind={t.kind} />,
    width: 150,
  },
  {
    id: 'state',
    header: 'State',
    value: (t) => t.state,
    cell: (t) => <StateBadge state={t.state} />,
    sortable: false,
    width: 110,
  },
  {
    id: 'campaign',
    header: 'Campaign',
    value: (t) => t.campaign ?? '',
    sortable: false,
    width: 160,
  },
  {
    id: 'decoys',
    header: 'Decoys',
    value: (t) => (t.decoys ?? []).length,
    align: 'end',
    sortable: false,
    width: 90,
  },
  {
    id: 'created_at',
    header: 'Created (UTC)',
    value: (t) => t.created_at,
    cell: (t) => <span className="num">{formatTimestamp(t.created_at)}</span>,
    sortDescFirst: true,
    width: 170,
  },
  {
    id: 'expires_at',
    header: 'Expires (UTC)',
    value: (t) => t.expires_at ?? '',
    cell: (t) => <span className="num">{t.expires_at ? formatTimestamp(t.expires_at) : '—'}</span>,
    width: 170,
  },
  {
    id: 'descriptor',
    header: 'Descriptor',
    value: (t) => t.descriptor,
    cell: (t) => <span className="mono">{t.descriptor}</span>,
    sortable: false,
    defaultHidden: true,
    width: 170,
  },
  {
    id: 'value_hash',
    header: 'Value hash',
    value: (t) => t.value_hash,
    cell: (t) => <span className="mono">{truncateMiddle(t.value_hash, 20)}</span>,
    sortable: false,
    defaultHidden: true,
    width: 200,
  },
];

function TokensView() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createHoneytoken');
  // The kinds the minter publishes: a server without a minter says so here, before anyone fills
  // a form.
  const descriptors = useTokenDescriptors();
  const noMinter =
    isApiError(descriptors.error) && descriptors.error.isNotConfigured ? descriptors.error : null;
  const [q, setQ] = useSearchParamState('q', '', { replace: false });
  const [kind, setKind] = useSearchParamState('kind', '', { replace: false });
  const [state, setState] = useSearchParamState('state', '', { replace: false });
  const [creating, setCreating] = useState(false);
  const { sort } = useTableUrlState('t', TOKEN_COLUMNS, TOKEN_SORT);
  const fields = useListFields('listHoneytokens');
  const kinds = fields.valuesOf('kind');
  const states = fields.valuesOf('state');
  const list = useHoneytokens({
    q: allOf(kind ? match('kind', kind) : null, state ? match('state', state) : null, q),
    sort: formatSortParam(sort) ?? undefined,
  });
  const errors = filterErrors(list.error);

  return (
    <div className={styles.panel}>
      <div className={styles.controls}>
        <div className={styles.row}>
          <Select
            aria-label="Kind"
            value={kind}
            onChange={(v) => setKind(v)}
            options={[
              { value: '', label: 'Every kind' },
              ...kinds.map((k) => ({ value: k, label: words(k) })),
            ]}
          />
          <Select
            aria-label="State"
            value={state}
            onChange={(v) => setState(v)}
            options={[
              { value: '', label: 'Every state' },
              ...states.map((s) => ({ value: s, label: words(s) })),
            ]}
          />
          <span className={styles.push}>
            <Button
              variant="primary"
              icon={<KeyRound size={14} aria-hidden="true" />}
              disabled={!access.allowed || !!noMinter}
              title={!access.allowed ? access.reason : (noMinter?.detail ?? undefined)}
              onClick={() => setCreating(true)}
            >
              Create honeytoken
            </Button>
          </span>
        </div>
        {noMinter && (
          <NotConfigured
            detail={noMinter.detail ?? noMinter.title}
            capability={noMinter.capability}
            consequence="No new honeytoken can be created. The tokens below still trip."
          />
        )}
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Token query"
          placeholder="e.g. campaign:vpn-lures decoy:dcy_…"
        />
        <FilterErrors errors={errors} label="Token query errors" />
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Honeytokens"
            rows={list.rows}
            columns={TOKEN_COLUMNS}
            rowKey={(t) => t.id}
            stateKey="t"
            defaultSort={TOKEN_SORT}
            manualSort
            loading={list.isPending}
            onRowActivate={(t) =>
              navigate(withGlobalParams(paths.honeytoken(t.id), location.search))
            }
            height={480}
            exportName="honeytokens"
            countSuffix={suffixOf(list.total, list.rows.length)}
            emptyState={<EmptyState title="No honeytoken matches" />}
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more honeytokens
              </Button>
            </div>
          )}
        </>
      )}
      {creating && <CreateTokenDialog onClose={() => setCreating(false)} />}
    </div>
  );
}

// --- Trips ---------------------------------------------------------------------------------

const TRIP_SORT: SortState = { id: 'at', desc: true };

export const TRIP_COLUMNS: readonly ColumnDef<S.TokenTrip>[] = [
  {
    id: 'at',
    header: 'Seen (UTC)',
    value: (t) => t.at,
    cell: (t) => <span className="num">{formatTimestamp(t.at)}</span>,
    sortDescFirst: true,
    width: 170,
    required: true,
  },
  {
    id: 'token',
    header: 'Token',
    value: (t) => t.token_id,
    cell: (t) => (
      <Link to={paths.honeytoken(t.token_id, 'trips')} className="mono">
        {truncateMiddle(t.token_id, 18)}
      </Link>
    ),
    sortable: false,
    width: 170,
  },
  {
    id: 'kind',
    header: 'Kind',
    value: (t) => t.kind,
    cell: (t) => <KindBadge kind={t.kind} />,
    width: 140,
  },
  {
    id: 'observed_on',
    header: 'Seen on',
    value: (t) => t.observed_on,
    cell: (t) => <ObservedOnBadge on={t.observed_on} />,
    width: 110,
  },
  {
    id: 'observed_system',
    header: 'System',
    value: (t) => t.observed_system,
    cell: (t) =>
      t.observed_on === 'decoy' && t.decoy_id ? (
        <EntityLink kind="decoy" id={t.decoy_id} />
      ) : (
        <span className="mono">{t.observed_system}</span>
      ),
    width: 220,
  },
  {
    id: 'trip_source',
    header: 'Reported by',
    value: (t) => t.trip_source,
    cell: (t) => words(t.trip_source),
    sortable: false,
    width: 120,
  },
  {
    id: 'method',
    header: 'Recognised by',
    value: (t) => t.method,
    cell: (t) => words(t.method),
    sortable: false,
    width: 130,
  },
  {
    id: 'key_standing',
    header: 'Key',
    value: (t) => t.key_standing ?? '',
    cell: (t) => <KeyStandingBadge standing={t.key_standing} />,
    sortable: false,
    width: 130,
  },
  {
    id: 'source.ip',
    header: 'Source',
    value: (t) => t.source_ip ?? '',
    cell: (t) => (t.source_ip ? <EntityLink kind="ip" id={t.source_ip} /> : '—'),
    width: 160,
  },
  {
    id: 'session',
    header: 'Session',
    value: (t) => t.session_id ?? '',
    cell: (t) => (t.session_id ? <EntityLink kind="session" id={t.session_id} /> : '—'),
    sortable: false,
    defaultHidden: true,
    width: 180,
  },
];

const SEEN_ON = {
  all: null,
  decoy: 'decoy',
  production: 'production',
} as const;
type SeenOn = keyof typeof SEEN_ON;

function isSeenOn(v: string): v is SeenOn {
  return v in SEEN_ON;
}

function TripsView() {
  const toast = useToast();
  const { range } = useTimeRange();
  const [q, setQ] = useSearchParamState('tq', '', { replace: false });
  const [onRaw, setOn] = useSearchParamState('on', 'all', { replace: false });
  const on: SeenOn = isSeenOn(onRaw) ? onRaw : 'all';
  const { sort } = useTableUrlState('tr', TRIP_COLUMNS, TRIP_SORT);
  const fields = useListFields('listTokenTrips');
  const args: TripArgs = useMemo(
    () => ({
      q: allOf(SEEN_ON[on] ? match('observed_on', SEEN_ON[on]) : null, q),
      sort: formatSortParam(sort) ?? undefined,
      range,
    }),
    [on, q, sort, range],
  );
  const list = useTrips(args);
  const runExport = useTripExport();
  const exportAccess = useOperationAccess('listTokenTrips');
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
            aria-label="Seen on"
            value={on}
            onChange={(v) => setOn(v)}
            options={[
              { value: 'all', label: 'Decoys and production' },
              { value: 'decoy', label: 'Decoys' },
              { value: 'production', label: 'Production (SIEM)' },
            ]}
          />
          <span className={styles.muted}>Trips in the selected time range.</span>
        </div>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Trip query"
          placeholder="e.g. key_standing:revoked OR trip_source:siem"
        />
        <FilterErrors errors={errors} label="Trip query errors" />
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Trips"
            rows={list.rows}
            columns={TRIP_COLUMNS}
            rowKey={(t) => t.id}
            stateKey="tr"
            defaultSort={TRIP_SORT}
            manualSort
            loading={list.isPending}
            rowTone={(t) =>
              t.observed_on === 'production' || t.key_standing === 'revoked' ? 'danger' : null
            }
            height={480}
            countSuffix={suffixOf(list.total, list.rows.length)}
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!exportAccess.allowed}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching trip (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title="No trip matches"
                description="Widen the time range or change the query."
              />
            }
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more trips
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

/**
 * Honeytokens (docs/05 §2.8, W3): every token with where it is planted, and every trip — on a
 * decoy, or in production through the SIEM. Filters, sort and view live in the URL.
 */
export function HoneytokensPage() {
  const [raw] = useSearchParamState('view', 'tokens');
  const setParams = useSetSearchParams();
  const view: HoneytokenView = isView(raw) ? raw : 'tokens';
  return (
    <Page>
      <PageHeader
        title="Honeytokens"
        description="Tokens planted on decoys, and every place one was used again: on a decoy, or in production."
      />
      <Tabs
        label="Honeytoken views"
        idPrefix="honeytokens"
        tabs={VIEWS}
        value={view}
        onChange={(v) => setParams({ view: v === 'tokens' ? null : v }, false)}
      />
      <TabPanel idPrefix="honeytokens" tabId={view}>
        {view === 'tokens' ? <TokensView /> : <TripsView />}
      </TabPanel>
    </Page>
  );
}
