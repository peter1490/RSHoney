import { Link, useLocation, useNavigate } from 'react-router';
import type { KillSwitch, KillSwitchState } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  Skeleton,
} from '@/components';
import { isOneOf } from '@/domain/vocab';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useEngagedKillSwitches, useKillSwitches } from './data';
import { EngageKillSwitchDialog } from './EngageKillSwitchDialog';
import { FleetListView, useFleetListState } from './FleetList';
import { problems, standing } from './killStanding';
import { StaleWarning, Verdict } from './StandingViews';
import { FleetNav, styles } from './ui';
import { KILL_SWITCH_SCOPES, SCOPE_LABEL } from './vocab';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'engaged_at', desc: true };
const STATES = ['engaged', 'released'] as const satisfies readonly KillSwitchState[];

export function KillSwitchStateBadge({ state }: { state: KillSwitchState }) {
  return (
    <Badge tone={state === 'engaged' ? 'danger' : 'neutral'}>
      {state === 'engaged' ? 'Engaged' : 'Released'}
    </Badge>
  );
}

/** What the server said it could not do (its notes are not failures). */
const failures = (k: KillSwitch) =>
  problems(k)
    .filter((p) => p.tone !== 'info')
    .map((p) => p.title);

const title = (k: KillSwitch) => `${SCOPE_LABEL[k.scope]}${k.target ? `: ${k.target}` : ''}`;

/**
 * Every engaged switch and whether the nodes apply it, read again while the page is open. An
 * empty list is only said when the API answered it.
 */
function InForce() {
  const location = useLocation();
  const q = useEngagedKillSwitches();
  const items = [...(q.data?.items ?? [])].sort((a, b) => b.engaged_at.localeCompare(a.engaged_at));
  return (
    <Card title="In force now" subtitle="Engaged switches and what the nodes report">
      {q.isPending ? (
        <Skeleton height={80} />
      ) : !q.data ? (
        <ErrorState
          title="Which switches are engaged is not known"
          error={q.error}
          onRetry={() => void q.refetch()}
          compact
        />
      ) : (
        <div className={styles.stack}>
          {q.isError && <StaleWarning at={q.dataUpdatedAt} reason={q.error.message} />}
          {items.length === 0 ? (
            <p className={styles.muted}>No kill switch is engaged.</p>
          ) : (
            <ul className={styles.standingList} aria-label="Engaged switches">
              {items.map((k) => (
                <li key={k.id}>
                  <h3>
                    <Link to={withGlobalParams(paths.killSwitch(k.id), location.search)}>
                      {title(k)}
                    </Link>
                  </h3>
                  <Verdict
                    k={k}
                    label={`Node standing of ${title(k)}`}
                    asOf={q.isError ? q.dataUpdatedAt : null}
                  />
                  {failures(k).length > 0 && (
                    <p className={styles.danger}>{failures(k).join('. ')}.</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

const COLUMNS: ColumnDef<KillSwitch>[] = [
  {
    id: 'scope',
    header: 'Scope',
    value: (k) => SCOPE_LABEL[k.scope],
    exportValue: (k) => k.scope,
    width: 170,
    required: true,
  },
  {
    id: 'target',
    header: 'Target',
    value: (k) => k.target ?? '',
    cell: (k) => <span className="mono">{k.target ?? '—'}</span>,
    width: 260,
    sortable: false,
  },
  {
    id: 'state',
    header: 'State',
    value: (k) => k.state,
    cell: (k) => <KillSwitchStateBadge state={k.state} />,
    width: 110,
  },
  {
    id: 'nodes',
    header: 'On the nodes',
    value: (k) => standing(k).short,
    cell: (k) => {
      const s = standing(k);
      return <Badge tone={s.tone}>{s.short}</Badge>;
    },
    width: 170,
    sortable: false,
  },
  {
    id: 'problems',
    header: 'Problems',
    value: (k) => failures(k).join('; '),
    cell: (k) => failures(k).join('; ') || '—',
    width: 220,
    sortable: false,
  },
  { id: 'reason', header: 'Reason', value: (k) => k.reason, width: 320, sortable: false },
  {
    id: 'engaged_by',
    header: 'Engaged by',
    value: (k) => k.engaged_by,
    width: 160,
    sortable: false,
  },
  {
    id: 'engaged_at',
    header: 'Engaged (UTC)',
    value: (k) => k.engaged_at,
    cell: (k) => <span className="num">{formatTimestamp(k.engaged_at)}</span>,
    width: 170,
    sortDescFirst: true,
  },
  {
    id: 'released_at',
    header: 'Released (UTC)',
    value: (k) => k.released_at ?? null,
    cell: (k) =>
      k.released_at ? <span className="num">{formatTimestamp(k.released_at)}</span> : '—',
    width: 170,
    sortable: false,
  },
  {
    id: 'affected',
    header: 'Objects stopped',
    value: (k) => k.affected.length,
    cell: (k) => formatInt(k.affected.length),
    width: 120,
    align: 'end',
    sortable: false,
  },
];

/** Kill switches (docs/05 §4): engaged and released, with the switch to engage a new one. */
export function KillSwitchesPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('engageKillSwitch');
  // `?engage=<scope>&target=<id>` opens the dialog: other pages link to it, and it survives a
  // reload made under stress.
  const [engageParam] = useSearchParamState('engage', '');
  const [targetParam] = useSearchParamState('target', '');
  const setParams = useSetSearchParams();
  const proposed = isOneOf(KILL_SWITCH_SCOPES, engageParam) ? engageParam : null;
  const [stateParam, setState] = useSearchParamState('state', '');
  const [scopeParam, setScope] = useSearchParamState('scope', '');
  const state = isOneOf(STATES, stateParam) ? stateParam : '';
  const scope = isOneOf(KILL_SWITCH_SCOPES, scopeParam) ? scopeParam : '';
  const list = useFleetListState('listKillSwitches', COLUMNS, DEFAULT_SORT, [
    state ? `state:${state}` : '',
    scope ? `scope:${scope}` : '',
  ]);
  const result = useKillSwitches(list.search);

  return (
    <Page>
      <PageHeader
        title="Kill switches"
        description="One person stops a decoy, a sensor, a group, the twin farm or everything at once. Releasing takes two."
        actions={
          <Button
            variant="danger"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setParams({ engage: 'decoy', target: null })}
          >
            Engage a kill switch
          </Button>
        }
      />
      <FleetNav />
      <InForce />
      <FleetListView
        label="Kill switches"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(k) => k.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(k) => navigate(withGlobalParams(paths.killSwitch(k.id), location.search))}
        rowTone={(k) => (k.state === 'engaged' ? 'danger' : null)}
        placeholder="e.g. state:engaged scope:decoy"
        filters={
          <>
            <Field label="State">
              <Select
                value={state}
                onChange={setState}
                options={[
                  { value: '', label: 'Any' },
                  { value: 'engaged', label: 'Engaged' },
                  { value: 'released', label: 'Released' },
                ]}
              />
            </Field>
            <Field label="Scope">
              <Select
                value={scope}
                onChange={setScope}
                options={[
                  { value: '', label: 'Any' },
                  ...KILL_SWITCH_SCOPES.map((s) => ({ value: s, label: SCOPE_LABEL[s] })),
                ]}
              />
            </Field>
          </>
        }
        emptyTitle="No kill switch"
        emptyDescription="No kill switch was ever engaged."
        exportName="kill-switches"
        noun="kill switches"
      />
      {proposed && access.allowed && (
        <EngageKillSwitchDialog
          initial={{ scope: proposed, ...(targetParam ? { target: targetParam } : {}) }}
          onClose={() => setParams({ engage: null, target: null })}
        />
      )}
    </Page>
  );
}
