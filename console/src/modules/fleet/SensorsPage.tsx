import { useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { isApiError, type ApiError } from '@/api';
import type { NodeState, Sensor, SensorView, SensorWritten } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useClock } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  ChangeError,
  ConfirmDialog,
  Dialog,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Select,
  Skeleton,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { isOneOf } from '@/domain/vocab';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import {
  useCreateSensor,
  useDecoyLookup,
  useDeleteSensor,
  useFleetHealth,
  useReplaceSensor,
  useSensor,
  useSensors,
} from './data';
import { CoveringSwitches, useCovering } from './CoveringSwitches';
import { needsAttention, PublicationResult } from './PublicationResult';
import { FleetListView, useFleetListState } from './FleetList';
import { CredentialList, IssueSensorCredential } from './NodeCredentials';
import {
  FleetNav,
  LifecycleBadge,
  NodeHealthBadge,
  NodeStateBadge,
  isStale,
  newTypedId,
  parseList,
  styles,
} from './ui';
import { NODE_STATES, NODE_STATE_LABEL } from './vocab';
import { paths } from '@/app/paths';
import { generationText } from '@/domain/generation';

const DEFAULT_SORT: SortState = { id: 'name', desc: false };

const COLUMNS: ColumnDef<SensorView>[] = [
  { id: 'name', header: 'Name', value: (s) => s.spec.name, width: 200, required: true },
  { id: 'group', header: 'Group', value: (s) => s.spec.group, width: 130 },
  {
    id: 'state',
    header: 'State',
    value: (s) => s.spec.state,
    cell: (s) => <NodeStateBadge state={s.spec.state} />,
    width: 130,
  },
  {
    id: 'region',
    header: 'Region',
    value: (s) => s.spec.region ?? '',
    width: 130,
    sortable: false,
  },
  {
    id: 'provider',
    header: 'Provider',
    value: (s) => s.spec.provider ?? '',
    width: 220,
    sortable: false,
  },
  {
    id: 'addresses',
    header: 'Addresses',
    value: (s) => s.spec.addresses.length,
    cell: (s) => formatInt(s.spec.addresses.length),
    width: 100,
    align: 'end',
    sortable: false,
  },
  {
    id: 'id',
    header: 'Sensor id',
    value: (s) => s.id,
    cell: (s) => <span className="mono">{s.id}</span>,
    width: 260,
  },
];

/** Sensors (docs/02 §3): the edge nodes that own addresses and expose decoys. */
export function SensorsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createSensor');
  const [creating, setCreating] = useState(false);
  const [stateParam, setState] = useSearchParamState('state', '');
  const state = isOneOf(NODE_STATES, stateParam) ? stateParam : '';
  const list = useFleetListState('listSensors', COLUMNS, DEFAULT_SORT, [
    state ? `state:${state}` : '',
  ]);
  const result = useSensors(list.search);
  return (
    <Page>
      <PageHeader
        title="Sensors"
        description="Edge nodes: each owns addresses and exposes the decoys placed on them."
        actions={
          <Button
            variant="primary"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setCreating(true)}
          >
            New sensor
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Sensors"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(s) => s.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(s) => navigate(withGlobalParams(paths.sensor(s.id), location.search))}
        rowTone={(s) => (s.spec.state === 'down' ? 'danger' : null)}
        placeholder="e.g. group:eu-west address:203.0.113.0/24"
        filters={
          <Field label="State">
            <Select
              value={state}
              onChange={setState}
              options={[
                { value: '', label: 'Any' },
                ...NODE_STATES.map((s) => ({ value: s, label: NODE_STATE_LABEL[s] })),
              ]}
            />
          </Field>
        }
        emptyTitle="No sensor"
        emptyDescription="No sensor yet: create the first one."
        exportName="sensors"
        noun="sensors"
      />
      {creating && (
        <SensorDialog
          onClose={() => setCreating(false)}
          onSaved={(s) => navigate(withGlobalParams(paths.sensor(s.id), location.search))}
        />
      )}
    </Page>
  );
}

/** Creates (`createSensor`) or replaces (`replaceSensor`, If-Match) a sensor. */
export function SensorDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: SensorView;
  etag?: string;
  onClose: () => void;
  onSaved?: (s: SensorView) => void;
}) {
  const clock = useClock();
  const create = useCreateSensor();
  const replace = useReplaceSensor();
  const toast = useToast();
  const spec = current?.spec;
  const [name, setName] = useState(spec?.name ?? '');
  const [group, setGroup] = useState(spec?.group ?? '');
  const [region, setRegion] = useState(spec?.region ?? '');
  const [provider, setProvider] = useState(spec?.provider ?? '');
  const [state, setState] = useState<NodeState>(spec?.state ?? 'provisioning');
  const [key, setKey] = useState(spec?.tunnel_public_key ?? '');
  const [addresses, setAddresses] = useState((spec?.addresses ?? []).join('\n'));
  const [written, setWritten] = useState<SensorWritten | null>(null);
  const m = current ? replace : create;
  const ready = name.trim() && group.trim() && key.trim();

  const submit = async () => {
    if (!ready) return;
    const body: Sensor = {
      id: spec?.id ?? newTypedId('sns', clock()),
      name: name.trim(),
      group: group.trim(),
      region: region.trim() || null,
      provider: provider.trim() || null,
      state,
      tunnel_public_key: key.trim(),
      addresses: parseList(addresses),
    };
    try {
      if (current && etag) {
        const res = await replace.mutateAsync({ path: { id: current.id }, body, ifMatch: etag });
        // Kept on screen when the nodes do not have (all of) the change.
        if (needsAttention(res.body)) return setWritten(res.body);
        toast.show({
          title: `${body.name} saved`,
          ...(res.body.publication
            ? { description: `Published as generation ${res.body.publication.generation}.` }
            : {}),
          tone: 'success',
        });
        onClose();
        onSaved?.(res.body);
      } else {
        const res = await create.mutateAsync({ body });
        toast.show({ title: `${body.name} saved`, tone: 'success' });
        onClose();
        onSaved?.(res.body);
      }
    } catch {
      // Shown from the mutation's error.
    }
  };

  if (written)
    return (
      <Dialog
        key="written"
        open
        onClose={onClose}
        title={`${name.trim()} saved`}
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <PublicationResult result={written} recorded="Sensor saved" />
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${spec?.name ?? current.id}` : 'New sensor'}
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ready}
            loading={m.isPending}
            onClick={() => void submit()}
          >
            Save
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
        <div className={styles.formGrid}>
          <Field label="Name">
            <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
          </Field>
          <Field label="Group" hint="Decoys are placed on a group.">
            <TextInput value={group} onChange={(e) => setGroup(e.target.value)} maxLength={64} />
          </Field>
          <Field label="Region">
            <TextInput value={region} onChange={(e) => setRegion(e.target.value)} />
          </Field>
          <Field label="Provider">
            <TextInput value={provider} onChange={(e) => setProvider(e.target.value)} />
          </Field>
          <Field label="State">
            <Select<NodeState>
              value={state}
              onChange={setState}
              options={NODE_STATES.map((s) => ({ value: s, label: NODE_STATE_LABEL[s] }))}
            />
          </Field>
          <Field label="Tunnel public key">
            <TextInput value={key} mono onChange={(e) => setKey(e.target.value)} />
          </Field>
        </div>
        <Field label="Addresses it owns" hint="One per line or separated by commas.">
          <Textarea
            value={addresses}
            onChange={(e) => setAddresses(e.target.value)}
            rows={4}
            className="mono"
          />
        </Field>
        <ChangeError error={m.error} label="Change refused" />
        {isStale(m.error) && (
          <p className={styles.small} style={{ margin: 0 }}>
            Close the dialog: the page reloads the sensor.
          </p>
        )}
      </form>
    </Dialog>
  );
}

/** One sensor: what it owns, the decoys it exposes, its health and its credentials. */
export function SensorPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const resource = useSensor(id);
  const health = useFleetHealth();
  const replaceAccess = useOperationAccess('replaceSensor');
  const deleteAccess = useOperationAccess('deleteSensor');
  const remove = useDeleteSensor();
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const sensor = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? sensor?.meta.etag ?? '';
  const engageAccess = useOperationAccess('engageKillSwitch');
  const covering = useCovering(
    'sensor',
    id,
    {
      decoys: new Map(),
      sensors: new Map(sensor ? [[sensor.id, sensor.spec]] : []),
      allSensors: false,
    },
    !sensor,
  );
  const decoys = useDecoyLookup(sensor ? `sensor_group:${quoteValue(sensor.spec.group)}` : '');
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Sensors', to: link(paths.sensors) },
  ];
  if (resource.isPending)
    return (
      <Page>
        <PageHeader title="Sensor" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!sensor)
    return (
      <Page>
        <PageHeader title="Sensor" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );
  const s = sensor.spec;
  const node = health.data?.nodes.find((n) => n.kind === 'sensor' && n.id === sensor.id);
  const exposed = (decoys.data?.items ?? []).filter((d) =>
    d.spec.addresses.some((a) => s.addresses.includes(a)),
  );
  return (
    <Page>
      <PageHeader
        title={s.name}
        breadcrumbs={[...crumbs, { label: s.name }]}
        meta={
          <>
            <NodeStateBadge state={s.state} />
            {node && <NodeHealthBadge status={node.status} />}
          </>
        }
        actions={
          <div className={styles.row}>
            <Button
              variant="danger"
              disabled={!engageAccess.allowed}
              title={engageAccess.allowed ? undefined : engageAccess.reason}
              onClick={() => navigate(link(paths.engageKillSwitch('sensor', sensor.id)))}
            >
              Kill switch
            </Button>
            <Button
              disabled={!replaceAccess.allowed}
              title={replaceAccess.allowed ? undefined : replaceAccess.reason}
              onClick={() => setOpen('edit')}
            >
              Edit
            </Button>
            <Button
              variant="danger"
              disabled={!deleteAccess.allowed}
              title={deleteAccess.allowed ? undefined : deleteAccess.reason}
              onClick={() => {
                remove.reset();
                setOpen('delete');
              }}
            >
              Delete
            </Button>
          </div>
        }
      />
      <FleetNav />
      {s.state === 'retired' && (
        <div role="status" aria-label="Retired sensor" className={styles.notice}>
          <p style={{ margin: 0 }}>
            <strong>Retired.</strong> The kill list names it and it is served a state with no decoy.
            Its credential is revoked once it has fetched that state and reports having applied it:
            until then it can still be running.
          </p>
        </div>
      )}
      <CoveringSwitches
        state={covering}
        marked={s.killed === true}
        effect="Its record withdraws the sensor’s authorisation; what the nodes apply is said for each switch."
      />
      <div className={styles.grid2}>
        <Card title="Sensor">
          <KeyValues
            label="Sensor"
            items={[
              ['Group', s.group],
              ['Region', s.region ?? '—'],
              ['Provider', s.provider ?? '—'],
              [
                'Tunnel public key',
                <span key="k" className="mono">
                  {s.tunnel_public_key}
                </span>,
              ],
              [
                'Identifier',
                <span key="i" className="mono">
                  {sensor.id}
                </span>,
              ],
              [
                'Changed',
                `${formatTimestamp(sensor.meta.updated_at)} by ${sensor.meta.updated_by}`,
              ],
            ]}
          />
        </Card>
        <Card title="Health">
          {node ? (
            <KeyValues
              label="Health"
              items={[
                ['Health', <NodeHealthBadge key="h" status={node.status} />],
                [
                  'Last report',
                  node.telemetry?.last_report_at
                    ? formatTimestamp(node.telemetry.last_report_at)
                    : 'Never',
                ],
                [
                  'Applied generation',
                  generationText(
                    node.telemetry?.applied_generation,
                    health.data?.published_generation,
                  ) ?? '—',
                ],
                [
                  'Sessions in progress',
                  node.telemetry?.active_sessions != null
                    ? formatInt(node.telemetry.active_sessions)
                    : '—',
                ],
                ['Why', node.reasons.join('; ') || '—'],
              ]}
            />
          ) : (
            <p className={styles.muted}>Not in the health report.</p>
          )}
        </Card>
        <Card title="Addresses" subtitle={`${formatInt(s.addresses.length)} owned`}>
          <ul className={styles.list} aria-label="Owned addresses">
            {s.addresses.map((a) => {
              const d = exposed.find((x) => x.spec.addresses.includes(a));
              return (
                <li key={a}>
                  <span className="mono">{a}</span>
                  {d ? (
                    <>
                      {' — '}
                      <Link to={link(paths.decoy(d.id))}>{d.spec.name ?? d.id}</Link>{' '}
                      <LifecycleBadge state={d.spec.lifecycle} />
                    </>
                  ) : (
                    ' — free'
                  )}
                </li>
              );
            })}
          </ul>
        </Card>
        <Card title="Credentials" subtitle="Bearer tokens the sensor pulls its documents with">
          <div className={styles.stack}>
            <IssueSensorCredential sensorId={sensor.id} />
            <CredentialList q={`sensor_id:${quoteValue(sensor.id)}`} />
          </div>
        </Card>
      </div>
      {open === 'edit' && (
        <SensorDialog
          current={sensor}
          etag={etag}
          onClose={() => {
            setOpen(null);
            void resource.refetch();
          }}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${s.name}`}
          description="Decoys on its addresses lose their sensor: a publication leaves them out (address_not_owned) until they move. A sensor that still holds a credential is told to stop before the credential is revoked."
          confirmLabel="Delete"
          onConfirm={async () => {
            try {
              await remove.mutateAsync({ path: { id: sensor.id }, ifMatch: etag });
              toast.show({ title: `${s.name} deleted`, tone: 'success' });
            } catch (e) {
              // The record is gone and the publication failed: the server says both.
              if (!isDeletedNotPublished(e)) throw e;
              toast.show({
                title: `${s.name} deleted, not published`,
                description: e.detail ?? e.title,
                tone: 'danger',
              });
            }
            navigate(link(paths.sensors));
          }}
          onClose={() => setOpen(null)}
          error={remove.error}
        />
      )}
    </Page>
  );
}

/**
 * `deleteSensor` answers `503` "the sensor is deleted, but nodes do not know it yet" after the
 * record is gone. Another wording is read as an unknown outcome, which is the safe side.
 */
function isDeletedNotPublished(e: unknown): e is ApiError {
  return isApiError(e) && e.status === 503 && !!e.detail?.startsWith('the sensor is deleted');
}
