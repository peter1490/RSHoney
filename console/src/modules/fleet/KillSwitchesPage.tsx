import { useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import type { KillSwitch, KillSwitchState } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import { Badge, Button, Field, Page, PageHeader, Select } from '@/components';
import { isOneOf } from '@/domain/vocab';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { useKillSwitches } from './data';
import { EngageKillSwitchDialog } from './EngageKillSwitchDialog';
import { FleetListView, useFleetListState } from './FleetList';
import { fleetPaths } from './paths';
import { FleetNav } from './ui';
import { KILL_SWITCH_SCOPES, SCOPE_LABEL } from './vocab';

const DEFAULT_SORT: SortState = { id: 'engaged_at', desc: true };
const STATES = ['engaged', 'released'] as const satisfies readonly KillSwitchState[];

export function KillSwitchStateBadge({ state }: { state: KillSwitchState }) {
  return (
    <Badge tone={state === 'engaged' ? 'danger' : 'neutral'}>
      {state === 'engaged' ? 'Engaged' : 'Released'}
    </Badge>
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
  const [engaging, setEngaging] = useState(false);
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
            onClick={() => setEngaging(true)}
          >
            Engage a kill switch
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Kill switches"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(k) => k.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(k) =>
          navigate(withGlobalParams(fleetPaths.killSwitch(k.id), location.search))
        }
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
      {engaging && <EngageKillSwitchDialog onClose={() => setEngaging(false)} />}
    </Page>
  );
}
