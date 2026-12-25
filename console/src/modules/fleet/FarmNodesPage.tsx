import { useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router';
import { isApiError } from '@/api';
import type { FarmNode, FarmNodeView, NodeHealth, NodeState } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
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
  useCreateFarmNode,
  useDeleteFarmNode,
  useFarmNode,
  useFarmNodes,
  useFleetHealth,
  useReplaceFarmNode,
} from './data';
import { parseLabels } from './DecoyEditDialog';
import { FleetListView, useFleetListState } from './FleetList';
import { CredentialList, IssueFarmNodeCredential } from './NodeCredentials';
import { KillListBanner, LeavingStanding, NodeContentDetail } from './NodeContent';
import { FleetNav, NodeHealthBadge, NodeStateBadge, styles } from './ui';
import { LEAVING_UNTIL, NODE_STATES, NODE_STATE_LABEL } from './vocab';
import { paths } from '@/app/paths';
import { generationText } from '@/domain/generation';

const DEFAULT_SORT: SortState = { id: 'name', desc: false };

const COLUMNS: ColumnDef<FarmNodeView>[] = [
  { id: 'name', header: 'Name', value: (n) => n.spec.name, width: 200, required: true },
  {
    id: 'state',
    header: 'State',
    value: (n) => n.spec.state,
    cell: (n) => <NodeStateBadge state={n.spec.state} />,
    width: 130,
  },
  {
    id: 'region',
    header: 'Region',
    value: (n) => n.spec.region ?? '',
    width: 140,
    sortable: false,
  },
  {
    id: 'max_sessions',
    header: 'Concurrent sessions',
    value: (n) => n.spec.max_sessions,
    width: 150,
    align: 'end',
    sortable: false,
  },
  {
    id: 'labels',
    header: 'Labels',
    value: (n) =>
      Object.entries(n.spec.labels ?? {})
        .map(([k, v]) => `${k}=${v}`)
        .join(', '),
    width: 240,
    sortable: false,
  },
];

/** Farm nodes (docs/02 §3): the hosts running twins and the replica behind the sensors. */
export function FarmNodesPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createFarmNode');
  const [creating, setCreating] = useState(false);
  const [stateParam, setState] = useSearchParamState('state', '');
  const state = isOneOf(NODE_STATES, stateParam) ? stateParam : '';
  const list = useFleetListState('listFarmNodes', COLUMNS, DEFAULT_SORT, [
    state ? `state:${state}` : '',
  ]);
  const result = useFarmNodes(list.search);
  return (
    <Page>
      <PageHeader
        title="Farm nodes"
        description="Hosts of the twin farm: high-interaction twins and the replica."
        actions={
          <Button
            variant="primary"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setCreating(true)}
          >
            New farm node
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Farm nodes"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(n) => n.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(n) => navigate(withGlobalParams(paths.farmNode(n.id), location.search))}
        rowTone={(n) => (n.spec.state === 'down' ? 'danger' : null)}
        placeholder="e.g. state:active region:eu-west"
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
        emptyTitle="No farm node"
        exportName="farm-nodes"
        noun="farm nodes"
      />
      {creating && (
        <FarmNodeDialog
          onClose={() => setCreating(false)}
          onSaved={(n) => navigate(withGlobalParams(paths.farmNode(n.id), location.search))}
        />
      )}
    </Page>
  );
}

function FarmNodeDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: FarmNodeView;
  etag?: string;
  onClose: () => void;
  onSaved?: (n: FarmNodeView) => void;
}) {
  const create = useCreateFarmNode();
  const replace = useReplaceFarmNode();
  const toast = useToast();
  const spec = current?.spec;
  const [name, setName] = useState(spec?.name ?? '');
  const [region, setRegion] = useState(spec?.region ?? '');
  const [max, setMax] = useState(String(spec?.max_sessions ?? 50));
  const [state, setState] = useState<NodeState>(spec?.state ?? 'provisioning');
  const [labels, setLabels] = useState(
    Object.entries(spec?.labels ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  );
  const parsed = parseLabels(labels);
  const m = current ? replace : create;
  const maxSessions = Number(max);
  const ready =
    name.trim() && Number.isInteger(maxSessions) && maxSessions >= 0 && parsed.bad.length === 0;

  const submit = async () => {
    if (!ready) return;
    const body: FarmNode = {
      name: name.trim(),
      region: region.trim() || null,
      max_sessions: maxSessions,
      state,
      labels: parsed.labels,
    };
    try {
      const res =
        current && etag
          ? await replace.mutateAsync({ path: { id: current.id }, body, ifMatch: etag })
          : await create.mutateAsync({ body });
      if (current && spec && spec.state !== body.state)
        toast.show({
          title: `${body.name} saved`,
          description:
            body.state === 'retired'
              ? `A node that used a credential is told to stop. ${LEAVING_UNTIL}`
              : 'A change of state is published at once, and this answer does not say whether that worked. Fleet health shows what the node applied.',
          tone: 'warning',
          durationMs: 0,
        });
      else toast.show({ title: `${body.name} saved`, tone: 'success' });
      onClose();
      onSaved?.(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${spec?.name ?? current.id}` : 'New farm node'}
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
          <Field
            label="Name"
            hint={current ? 'The name identifies the node: it cannot change.' : undefined}
          >
            <TextInput
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={64}
              readOnly={!!current}
            />
          </Field>
          <Field label="Region">
            <TextInput value={region} onChange={(e) => setRegion(e.target.value)} />
          </Field>
          <Field label="Concurrent sessions">
            <TextInput type="number" min={0} value={max} onChange={(e) => setMax(e.target.value)} />
          </Field>
          <Field label="State">
            <Select<NodeState>
              value={state}
              onChange={setState}
              options={NODE_STATES.map((s) => ({ value: s, label: NODE_STATE_LABEL[s] }))}
            />
          </Field>
        </div>
        <Field
          label="Labels"
          hint="One key=value per line."
          error={parsed.bad.length > 0 ? `Not key=value: ${parsed.bad[0] ?? ''}` : undefined}
        >
          <Textarea value={labels} onChange={(e) => setLabels(e.target.value)} rows={3} />
        </Field>
        <ChangeError error={m.error} label="Change refused" />
      </form>
    </Dialog>
  );
}

/** One farm node: capacity, health and credentials. */
export function FarmNodePage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const resource = useFarmNode(id);
  const health = useFleetHealth();
  const replaceAccess = useOperationAccess('replaceFarmNode');
  const deleteAccess = useOperationAccess('deleteFarmNode');
  const remove = useDeleteFarmNode();
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Farm nodes', to: link(paths.farmNodes) },
  ];
  const node = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? node?.meta.etag ?? '';
  const named = health.data?.nodes.filter((x) => x.kind === 'farm_node' && x.id === id) ?? [];
  const h = named.find((x) => !x.leaving);
  const going = named.filter((x) => x.leaving);
  // A node just deleted is looked for again before anything is said of its machine.
  if (resource.isPending || (!node && going.length === 0 && health.isFetching))
    return (
      <Page>
        <PageHeader title="Farm node" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!node) {
    const deleted = isApiError(resource.error) && resource.error.status === 404;
    if (deleted && going.length > 0)
      return (
        <Page>
          <PageHeader
            title={id}
            breadcrumbs={[...crumbs, { label: id }]}
            meta={<Badge tone="danger">Leaving</Badge>}
          />
          <FleetNav />
          {going.map((g, i) => (
            <LeavingCards key={i} node={g} />
          ))}
          <Card title="Credentials" subtitle="Bearer tokens the machine still holds">
            <CredentialList q={`farm_node:${quoteValue(id)}`} />
          </Card>
        </Page>
      );
    // Without the health report, whether a removed machine still runs is not known.
    if (deleted && (health.isError || !health.data))
      return (
        <Page>
          <PageHeader title={id} breadcrumbs={[...crumbs, { label: id }]} />
          <FleetNav />
          <Banner tone="danger" label="Not known whether it still runs">
            No farm node is registered under this name. The fleet health could not be read, so
            whether a machine removed under it still runs is not known.
          </Banner>
          <ErrorState error={health.error} onRetry={() => void health.refetch()} compact />
          <Card title="Credentials" subtitle="Bearer tokens the machine may still hold">
            <CredentialList q={`farm_node:${quoteValue(id)}`} />
          </Card>
        </Page>
      );
    return (
      <Page>
        <PageHeader title="Farm node" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );
  }
  const n = node.spec;
  return (
    <Page>
      <PageHeader
        title={n.name}
        breadcrumbs={[...crumbs, { label: n.name }]}
        meta={
          <>
            <NodeStateBadge state={n.state} />
            {h && <NodeHealthBadge status={h.status} />}
            {going.length > 0 && <Badge tone="danger">Leaving</Badge>}
          </>
        }
        actions={
          <div className={styles.row}>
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
      <KillListBanner name={n.name} status={h?.kill_list_status} />
      {going.map((g, i) => (
        <LeavingCards key={i} node={g} />
      ))}
      <div className={styles.grid2}>
        <Card title="Farm node">
          <KeyValues
            label="Farm node"
            items={[
              ['Region', n.region ?? '—'],
              ['Concurrent sessions', formatInt(n.max_sessions)],
              [
                'Labels',
                Object.entries(n.labels ?? {})
                  .map(([k, v]) => `${k}=${v}`)
                  .join(', ') || '—',
              ],
              ['Changed', `${formatTimestamp(node.meta.updated_at)} by ${node.meta.updated_by}`],
            ]}
          />
        </Card>
        <Card title="Health">
          {h ? (
            <KeyValues
              label="Health"
              items={[
                ['Health', <NodeHealthBadge key="h" status={h.status} />],
                [
                  'Last report',
                  h.telemetry?.last_report_at
                    ? formatTimestamp(h.telemetry.last_report_at)
                    : 'Never',
                ],
                [
                  'Applied generation',
                  generationText(
                    h.telemetry?.applied_generation,
                    health.data?.published_generation,
                  ) ?? '—',
                ],
                [
                  'Sessions in progress',
                  h.telemetry?.active_sessions != null
                    ? formatInt(h.telemetry.active_sessions)
                    : '—',
                ],
                [
                  'Why',
                  h.reasons.length === 0 ? (
                    '—'
                  ) : (
                    <ul key="why" className={styles.list} aria-label="Why">
                      {h.reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  ),
                ],
              ]}
            />
          ) : health.isError ? (
            <ErrorState error={health.error} onRetry={() => void health.refetch()} compact />
          ) : (
            <p className={styles.muted}>Not in the health report.</p>
          )}
        </Card>
      </div>
      {h && (
        <Card title="What the node says it runs">
          <NodeContentDetail node={h} />
        </Card>
      )}
      <Card title="Credentials" subtitle="Bearer tokens the node pulls its documents with">
        <div className={styles.stack}>
          <IssueFarmNodeCredential name={node.id} />
          <CredentialList q={`farm_node:${quoteValue(node.id)}`} />
        </div>
      </Card>
      {open === 'edit' && (
        <FarmNodeDialog
          current={node}
          etag={etag}
          onClose={() => {
            setOpen(null);
            void resource.refetch();
          }}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${n.name}`}
          description={`A node that used a credential is told to stop first. ${LEAVING_UNTIL} One that never answers keeps its credential until that expires or is revoked. Twins it hosts are lost: retire or drain it first.`}
          confirmLabel="Delete"
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: node.id }, ifMatch: etag });
            toast.show({
              title: `${n.name} deleted`,
              description: `Its machine may still run. ${LEAVING_UNTIL}`,
              tone: 'warning',
              durationMs: 0,
            });
            navigate(link(paths.farmNodes));
          }}
          onClose={() => setOpen(null)}
          error={remove.error}
        />
      )}
    </Page>
  );
}

/** A leaving machine of this name: what it is awaited for, and what it last said it ran. */
function LeavingCards({ node }: { node: NodeHealth }) {
  return (
    <>
      <Card title="Leaving" subtitle="Deleted or retired; its machine may still run">
        <LeavingStanding node={node} />
      </Card>
      <Card title="What the leaving machine last said it ran">
        <NodeContentDetail node={node} />
      </Card>
    </>
  );
}
