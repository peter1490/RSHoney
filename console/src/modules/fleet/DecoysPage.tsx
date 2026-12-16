import { Plus } from 'lucide-react';
import { useMemo } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type { BurnStatus, DecoyBurnHealth, DecoyView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { isOneOf } from '@/domain/vocab';
import { useOperationAccess } from '@/auth';
import {
  Button,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  type SelectOption,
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
import { allOf, anyOf, useDecoys, useFleetHealth, useListFields } from './data';
import { fleetPaths } from './paths';
import { BurnBadge, ExposureBadge, FleetNav, LifecycleBadge, LoadMore, styles } from './ui';
import {
  BURN_LABEL,
  BURN_STATUSES,
  EXPOSURE_CLASS_LABEL,
  EXPOSURE_CLASSES,
  LIFECYCLE_LABEL,
  LIFECYCLE_STATES,
} from './vocab';

const DEFAULT_SORT: SortState = { id: 'updated_at', desc: true };
/** A burn filter becomes an identifier filter; past this many decoys it is cut (URL length). */
export const BURN_FILTER_MAX = 100;

function decoyColumns(health: ReadonlyMap<string, DecoyBurnHealth>): ColumnDef<DecoyView>[] {
  return [
    {
      id: 'name',
      header: 'Name',
      value: (v) => v.spec.name ?? v.id,
      cell: (v) => <span>{v.spec.name ?? v.id}</span>,
      width: 240,
      required: true,
    },
    {
      id: 'lifecycle',
      header: 'Lifecycle',
      value: (v) => LIFECYCLE_STATES.indexOf(v.spec.lifecycle),
      exportValue: (v) => v.spec.lifecycle,
      cell: (v) => <LifecycleBadge state={v.spec.lifecycle} />,
      width: 140,
    },
    {
      id: 'burn',
      header: 'Burn status',
      value: (v) => health.get(v.id)?.burn ?? null,
      cell: (v) => {
        const h = health.get(v.id);
        return h ? <BurnBadge burn={h.burn} /> : '—';
      },
      width: 120,
      sortable: false,
    },
    {
      id: 'exposure',
      header: 'Exposure',
      value: (v) => EXPOSURE_CLASSES.indexOf(v.spec.exposure),
      exportValue: (v) => v.spec.exposure,
      cell: (v) => <ExposureBadge exposure={v.spec.exposure} />,
      width: 190,
    },
    {
      id: 'sensor_group',
      header: 'Sensor group',
      value: (v) => v.spec.sensor_group,
      width: 130,
    },
    {
      id: 'address',
      header: 'Addresses',
      value: (v) => v.spec.addresses,
      cell: (v) => <span className="mono">{v.spec.addresses.join(', ') || '—'}</span>,
      width: 200,
      sortable: false,
    },
    {
      id: 'profile',
      header: 'Profile',
      value: (v) => v.spec.profiles.map((p) => p.profile),
      cell: (v) => <span className="mono">{v.spec.profiles.map((p) => p.profile).join(', ')}</span>,
      width: 220,
      sortable: false,
    },
    {
      id: 'sessions',
      header: 'Sessions 24 h',
      value: (v) => health.get(v.id)?.telemetry?.sessions_24h ?? null,
      cell: (v) => {
        const n = health.get(v.id)?.telemetry?.sessions_24h;
        return n === undefined ? '—' : formatInt(n);
      },
      width: 110,
      align: 'end',
      sortable: false,
    },
    {
      id: 'updated_at',
      header: 'Changed (UTC)',
      value: (v) => v.meta.updated_at,
      cell: (v) => <span className="num">{formatTimestamp(v.meta.updated_at)}</span>,
      width: 170,
      sortDescFirst: true,
    },
    {
      id: 'id',
      header: 'Decoy id',
      value: (v) => v.id,
      cell: (v) => <span className="mono">{v.id}</span>,
      width: 260,
      defaultHidden: true,
    },
  ];
}

const opts = <V extends string>(all: string, values: readonly V[], label: (v: V) => string) =>
  [
    { value: '', label: all },
    ...values.map((v) => ({ value: v, label: label(v) })),
  ] as SelectOption[];

/**
 * Decoys (docs/05 §2.9): lifecycle, exposure and burn status. The query, the filters and the
 * sort live in the URL. Burn status is not a list field of the API: the filter asks
 * `getFleetHealth` which decoys have it and filters the list by their identifiers.
 */
export function DecoysPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [lifecycleParam, setLifecycle] = useSearchParamState('lifecycle', '');
  const [exposureParam, setExposure] = useSearchParamState('exposure', '');
  const [burnParam, setBurn] = useSearchParamState('burn', '');
  // URL values are untrusted: only known enumeration values become part of the query.
  const lifecycle = isOneOf(LIFECYCLE_STATES, lifecycleParam) ? lifecycleParam : '';
  const exposure = isOneOf(EXPOSURE_CLASSES, exposureParam) ? exposureParam : '';
  const burn = isOneOf(BURN_STATUSES, burnParam) ? burnParam : '';
  const fields = useListFields('listDecoys');
  const health = useFleetHealth();
  const create = useOperationAccess('createDecoy');

  const byDecoy = useMemo(
    () => new Map((health.data?.decoys ?? []).map((d) => [d.id, d])),
    [health.data],
  );
  const columns = useMemo(() => decoyColumns(byDecoy), [byDecoy]);
  const { sort } = useTableUrlState(undefined, columns, DEFAULT_SORT);

  const burnIds = useMemo(() => {
    if (!burn) return null;
    return (health.data?.decoys ?? []).filter((d) => d.burn === burn).map((d) => d.id);
  }, [burn, health.data]);
  const burnCut = burnIds !== null && burnIds.length > BURN_FILTER_MAX;
  const q = allOf([
    query,
    lifecycle ? `lifecycle:${lifecycle}` : '',
    exposure ? `exposure:${exposure}` : '',
    burnIds ? anyOf('id', burnIds.slice(0, BURN_FILTER_MAX)) : '',
  ]);
  const waitingForBurn = !!burn && !health.data;
  const noBurnMatch = burnIds !== null && burnIds.length === 0;
  const result = useDecoys(
    { q, sort: formatSortParam(sort) ?? undefined },
    !waitingForBurn && !noBurnMatch,
  );
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];
  const rows = noBurnMatch ? [] : result.rows;
  const total = noBurnMatch ? 0 : result.total;

  return (
    <Page>
      <PageHeader
        title="Decoys"
        description="Every decoy with its lifecycle, exposure and burn status. Open one to deploy, pause, rotate or retire it."
        actions={
          <Button
            variant="primary"
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!create.allowed}
            title={create.allowed ? undefined : create.reason}
            onClick={() => navigate(withGlobalParams(fleetPaths.newDecoy, location.search))}
          >
            New decoy
          </Button>
        }
      />
      <FleetNav />
      <div className={styles.controls}>
        <div className={styles.filters}>
          <Field label="Lifecycle">
            <Select
              value={lifecycle}
              onChange={setLifecycle}
              options={opts('Any', LIFECYCLE_STATES, (v) => LIFECYCLE_LABEL[v])}
            />
          </Field>
          <Field label="Exposure">
            <Select
              value={exposure}
              onChange={setExposure}
              options={opts('Any', EXPOSURE_CLASSES, (v) => EXPOSURE_CLASS_LABEL[v])}
            />
          </Field>
          <Field label="Burn status">
            <Select
              value={burn}
              onChange={setBurn}
              options={opts('Any', BURN_STATUSES, (v) => BURN_LABEL[v as BurnStatus])}
            />
          </Field>
        </div>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          busy={result.isFetching}
          label="Decoy query"
          placeholder="e.g. sensor_group:eu-west profile:fortinet-fortigate@7.2.4 address:203.0.113.0/24"
        />
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
        {burnCut && (
          <p className={styles.notice} role="status">
            {formatInt(burnIds.length)} decoys are {burn ? BURN_LABEL[burn].toLowerCase() : ''};
            only the first {BURN_FILTER_MAX} are listed.
          </p>
        )}
        {burn && health.isError && <ErrorState error={health.error} compact />}
      </div>
      {result.isError && rows.length === 0 && filterErrors.length === 0 ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : (
        <>
          <DataTable
            label="Decoys"
            rows={rows}
            columns={columns}
            rowKey={(v) => v.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            loading={result.isPending && !noBurnMatch}
            onRowActivate={(v) =>
              navigate(withGlobalParams(fleetPaths.decoy(v.id), location.search))
            }
            rowTone={(v) =>
              byDecoy.get(v.id)?.burn === 'burned'
                ? 'danger'
                : byDecoy.get(v.id)?.burn === 'suspected'
                  ? 'warning'
                  : null
            }
            height={520}
            exportName="decoys"
            countSuffix={
              total !== null && total > rows.length
                ? ` of ${formatInt(total)} (${formatInt(rows.length)} loaded)`
                : null
            }
            emptyState={
              <EmptyState
                title="No decoy matches"
                description={
                  q ? 'Change the filters or the query.' : 'No decoy yet: create the first one.'
                }
              />
            }
          />
          <LoadMore
            hasNext={!!result.hasNextPage && !noBurnMatch}
            loading={result.isFetchingNextPage}
            onLoad={() => void result.fetchNextPage()}
            label="Load more decoys"
          />
        </>
      )}
    </Page>
  );
}
