import { Link, useLocation, useNavigate } from 'react-router';
import type { KillSwitch, KillSwitchState } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  Skeleton,
} from '@/components';
import { isOver, problems } from '@/domain/killStanding';
import { isOneOf } from '@/domain/vocab';
import {
  StaleWarning,
  useOutOfDate,
  Verdict,
  type Age,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import {
  engagedInterval,
  isCut,
  useEngagedKillSwitches,
  useKillSwitches,
  useSessionKillSwitches,
} from './data';
import { EngageKillSwitchDialog } from './EngageKillSwitchDialog';
import { FleetListView, useFleetListState } from './FleetList';
import { FleetNav, styles } from './ui';
import { KILL_SWITCH_SCOPES, SCOPE_LABEL } from './vocab';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';

const DEFAULT_SORT: SortState = { id: 'engaged_at', desc: true };
const STATES = ['engaged', 'released'] as const satisfies readonly KillSwitchState[];

/** The record's state; a session switch the server dropped after 24 hours is shown as over. */
export function KillSwitchStateBadge({ k }: { k: KillSwitch }) {
  const over = isOver(k, useNowTicking());
  if (over) return <Badge tone="neutral">Over</Badge>;
  return (
    <Badge tone={k.state === 'engaged' ? 'danger' : 'neutral'}>
      {k.state === 'engaged' ? 'Engaged' : 'Released'}
    </Badge>
  );
}

/** What the server said it could not do (its notes are not failures). */
const failures = (k: KillSwitch) =>
  problems(k)
    .filter((p) => p.tone !== 'info')
    .map((p) => p.title);

const title = (k: KillSwitch) => `${SCOPE_LABEL[k.scope]}${k.target ? `: ${k.target}` : ''}`;

/** Session switches shown with their standing; the rest are counted, and are in the history. */
const SESSIONS_SHOWN = 10;

/** Switches, each with its standing on the nodes. */
function SwitchList({
  items,
  label,
  asOf,
}: {
  items: readonly KillSwitch[];
  label: string;
  asOf: Age;
}) {
  const location = useLocation();
  return (
    <ul className={styles.standingList} aria-label={label}>
      {items.map((k) => (
        <li key={k.id}>
          <h3>
            <Link to={withGlobalParams(paths.killSwitch(k.id), location.search)}>{title(k)}</Link>
          </h3>
          <Verdict k={k} label={`Node standing of ${title(k)}`} asOf={asOf} />
          {failures(k).length > 0 && <p className={styles.danger}>{failures(k).join('. ')}.</p>}
        </li>
      ))}
    </ul>
  );
}

/**
 * Every engaged switch and whether the nodes apply it, read again while the page is open. An
 * empty list is only said when the API answered it, and a list the API cut says so.
 */
function InForce() {
  const now = useNowTicking();
  const q = useEngagedKillSwitches();
  const sessions = useSessionKillSwitches();
  const items = q.data?.items ?? [];
  // Ended ones stay engaged for ever in the records: only the last day's are in force.
  const recent = (sessions.data?.items ?? []).filter((k) => !isOver(k, now));
  const asOf = useOutOfDate(q, engagedInterval(items, now));
  const sessionsAsOf = useOutOfDate(sessions, engagedInterval(recent, now));
  const staleAt = [asOf, sessionsAsOf].find((a) => typeof a === 'number');
  const failed = q.error ?? sessions.error;
  const sessionsCut =
    sessions.data !== undefined &&
    isCut(sessions.data) &&
    recent.length === sessions.data.items.length;
  return (
    <Card title="Engaged switches" subtitle="What the nodes report of each">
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
          {staleAt !== undefined && <StaleWarning at={staleAt} reason={failed?.message} />}
          {isCut(q.data) && (
            <Banner tone="warning" label="List cut">
              <span>
                Only the newest {formatInt(items.length)} of{' '}
                {formatInt(q.data.total ?? items.length)} engaged switches are read here: find the
                others in the history below.
              </span>
            </Banner>
          )}
          {items.length === 0 ? (
            <p className={styles.muted}>
              No kill switch {asOf ? 'was engaged when last read' : 'is engaged'}
              {sessions.data && recent.length === 0 ? '' : ', session switches aside'}.
            </p>
          ) : (
            <SwitchList items={items} label="Engaged switches" asOf={asOf} />
          )}
          {!sessions.data && sessions.isError && (
            <p className={styles.danger}>Whether session switches are engaged is not known.</p>
          )}
          {recent.length > 0 && (
            <>
              <p className={styles.muted}>
                {formatInt(recent.length)}
                {sessionsCut ? ' or more' : ''} session{' '}
                {recent.length === 1 ? 'switch' : 'switches'} of the last 24 hours
                {recent.length > SESSIONS_SHOWN
                  ? `, the newest ${formatInt(SESSIONS_SHOWN)} shown here`
                  : ''}
                .
              </p>
              <SwitchList
                items={recent.slice(0, SESSIONS_SHOWN)}
                label="Session switches"
                asOf={sessionsAsOf}
              />
            </>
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
    cell: (k) => <KillSwitchStateBadge k={k} />,
    width: 110,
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
