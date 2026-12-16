import { useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router';
import type { Hypervisor, TwinPoolSpec, TwinPoolSpecView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  Skeleton,
  TextInput,
  useToast,
} from '@/components';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { ConfirmDialog } from './ConfirmDialog';
import {
  useCreateTwinPool,
  useDeleteTwinPool,
  useReplaceTwinPool,
  useTwinPool,
  useTwinPools,
} from './data';
import { FleetListView, useFleetListState } from './FleetList';
import { fleetPaths } from './paths';
import { ChangeError, FleetNav, KeyValues, styles } from './ui';

const DEFAULT_SORT: SortState = { id: 'name', desc: false };
const SHA256 = /^[0-9a-f]{64}$/;

const COLUMNS: ColumnDef<TwinPoolSpecView>[] = [
  { id: 'name', header: 'Name', value: (p) => p.spec.name, width: 180, required: true },
  {
    id: 'hypervisor',
    header: 'Hypervisor',
    value: (p) => p.spec.hypervisor,
    width: 120,
    sortable: false,
  },
  {
    id: 'image',
    header: 'Image',
    value: (p) => p.spec.image,
    cell: (p) => <span className="mono">{p.spec.image}</span>,
    width: 240,
    sortable: false,
  },
  {
    id: 'profile',
    header: 'Profile',
    value: (p) => p.spec.profile ?? '',
    width: 200,
    sortable: false,
  },
  {
    id: 'size',
    header: 'Warm / largest',
    value: (p) => p.spec.max_size,
    cell: (p) => `${formatInt(p.spec.min_warm)} / ${formatInt(p.spec.max_size)}`,
    width: 130,
    align: 'end',
    sortable: false,
  },
  {
    id: 'dressed',
    header: 'Dressed',
    value: (p) => (p.spec.dressed ? 'yes' : 'no'),
    width: 90,
    sortable: false,
  },
];

/** Twin pools (docs/02 §3): the warm virtual machines a session is promoted into. */
export function TwinPoolsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createTwinPool');
  const [creating, setCreating] = useState(false);
  const list = useFleetListState('listTwinPools', COLUMNS, DEFAULT_SORT);
  const result = useTwinPools(list.search);
  return (
    <Page>
      <PageHeader
        title="Twin pools"
        description="Warm virtual machines a qualified session is promoted into."
        actions={
          <Button
            variant="primary"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setCreating(true)}
          >
            New twin pool
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Twin pools"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(p) => p.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(p) =>
          navigate(withGlobalParams(fleetPaths.twinPool(p.id), location.search))
        }
        placeholder="e.g. hypervisor:firecracker dressed:true"
        emptyTitle="No twin pool"
        exportName="twin-pools"
        noun="twin pools"
      />
      {creating && (
        <TwinPoolDialog
          onClose={() => setCreating(false)}
          onSaved={(p) => navigate(withGlobalParams(fleetPaths.twinPool(p.id), location.search))}
        />
      )}
    </Page>
  );
}

function num(text: string): number {
  const n = Number(text);
  return Number.isInteger(n) && n >= 0 ? n : Number.NaN;
}

function TwinPoolDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: TwinPoolSpecView;
  etag?: string;
  onClose: () => void;
  onSaved?: (p: TwinPoolSpecView) => void;
}) {
  const create = useCreateTwinPool();
  const replace = useReplaceTwinPool();
  const toast = useToast();
  const spec = current?.spec;
  const [f, setF] = useState({
    name: spec?.name ?? '',
    hypervisor: spec?.hypervisor ?? ('firecracker' as Hypervisor),
    image: spec?.image ?? '',
    image_sha256: spec?.image_sha256 ?? '',
    profile: spec?.profile ?? '',
    dressed: spec?.dressed ?? false,
    min_warm: String(spec?.min_warm ?? 1),
    max_size: String(spec?.max_size ?? 4),
    idle: String(spec?.idle_timeout_seconds ?? 900),
    session: String(spec?.max_session_seconds ?? 3600),
    vcpus: String(spec?.limits.vcpus ?? 2),
    memory: String(spec?.limits.memory_mib ?? 2048),
    disk: String(spec?.limits.disk_mib ?? 8192),
    bandwidth: String(spec?.limits.bandwidth_kbps ?? 1024),
  });
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((x) => ({ ...x, [k]: v }));
  const m = current ? replace : create;
  const numbers = [
    f.min_warm,
    f.max_size,
    f.idle,
    f.session,
    f.vcpus,
    f.memory,
    f.disk,
    f.bandwidth,
  ].map(num);
  const ready =
    f.name.trim() &&
    f.image.trim() &&
    SHA256.test(f.image_sha256) &&
    numbers.every((n) => !Number.isNaN(n));

  const submit = async () => {
    if (!ready) return;
    const body: TwinPoolSpec = {
      name: f.name.trim(),
      hypervisor: f.hypervisor,
      image: f.image.trim(),
      image_sha256: f.image_sha256,
      profile: f.profile.trim() || null,
      dressed: f.dressed,
      min_warm: num(f.min_warm),
      max_size: num(f.max_size),
      idle_timeout_seconds: num(f.idle),
      max_session_seconds: num(f.session),
      limits: {
        vcpus: num(f.vcpus),
        memory_mib: num(f.memory),
        disk_mib: num(f.disk),
        bandwidth_kbps: num(f.bandwidth),
      },
    };
    try {
      const res =
        current && etag
          ? await replace.mutateAsync({ path: { id: current.id }, body, ifMatch: etag })
          : await create.mutateAsync({ body });
      toast.show({ title: `${body.name} saved`, tone: 'success' });
      onClose();
      onSaved?.(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  const numberField = (
    label: string,
    k: 'min_warm' | 'max_size' | 'idle' | 'session' | 'vcpus' | 'memory' | 'disk' | 'bandwidth',
  ) => (
    <Field label={label}>
      <TextInput type="number" min={0} value={f[k]} onChange={(e) => set(k, e.target.value)} />
    </Field>
  );

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${spec?.name ?? current.id}` : 'New twin pool'}
      size="lg"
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
            <TextInput
              value={f.name}
              onChange={(e) => set('name', e.target.value)}
              maxLength={64}
              readOnly={!!current}
            />
          </Field>
          <Field label="Hypervisor">
            <Select<Hypervisor>
              value={f.hypervisor}
              onChange={(v) => set('hypervisor', v)}
              options={[
                { value: 'firecracker', label: 'Firecracker' },
                { value: 'qemu', label: 'QEMU' },
              ]}
            />
          </Field>
          <Field label="Image">
            <TextInput value={f.image} mono onChange={(e) => set('image', e.target.value)} />
          </Field>
          <Field
            label="Image SHA-256"
            error={
              f.image_sha256 && !SHA256.test(f.image_sha256)
                ? '64 lower-case hexadecimal characters'
                : undefined
            }
          >
            <TextInput
              value={f.image_sha256}
              mono
              onChange={(e) => set('image_sha256', e.target.value.trim())}
            />
          </Field>
          <Field label="Profile (name@version, optional)">
            <TextInput value={f.profile} mono onChange={(e) => set('profile', e.target.value)} />
          </Field>
          <Checkbox
            label="Dressed with the decoy's persona"
            checked={f.dressed}
            onChange={(e) => set('dressed', e.target.checked)}
          />
          {numberField('Warm machines', 'min_warm')}
          {numberField('Largest size', 'max_size')}
          {numberField('Idle timeout (seconds)', 'idle')}
          {numberField('Longest session (seconds)', 'session')}
          {numberField('vCPUs', 'vcpus')}
          {numberField('Memory (MiB)', 'memory')}
          {numberField('Disk (MiB)', 'disk')}
          {numberField('Bandwidth (kbit/s)', 'bandwidth')}
        </div>
        <ChangeError error={m.error} label="Change refused" />
      </form>
    </Dialog>
  );
}

/** One twin pool. */
export function TwinPoolPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const resource = useTwinPool(id);
  const replaceAccess = useOperationAccess('replaceTwinPool');
  const deleteAccess = useOperationAccess('deleteTwinPool');
  const remove = useDeleteTwinPool();
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(fleetPaths.decoys) },
    { label: 'Twin pools', to: link(fleetPaths.twinPools) },
  ];
  const pool = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? pool?.meta.etag ?? '';
  if (resource.isPending)
    return (
      <Page>
        <PageHeader title="Twin pool" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!pool)
    return (
      <Page>
        <PageHeader title="Twin pool" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );
  const p = pool.spec;
  return (
    <Page>
      <PageHeader
        title={p.name}
        breadcrumbs={[...crumbs, { label: p.name }]}
        meta={p.dressed ? <Badge tone="info">Dressed</Badge> : undefined}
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
      <Card title="Twin pool">
        <KeyValues
          label="Twin pool"
          items={[
            ['Hypervisor', p.hypervisor],
            [
              'Image',
              <span key="i" className="mono">
                {p.image}
              </span>,
            ],
            [
              'Image SHA-256',
              <span key="s" className="mono">
                {p.image_sha256}
              </span>,
            ],
            ['Profile', p.profile ?? '—'],
            ['Warm machines', formatInt(p.min_warm)],
            ['Largest size', formatInt(p.max_size)],
            ['Idle timeout', `${formatInt(p.idle_timeout_seconds)} s`],
            ['Longest session', `${formatInt(p.max_session_seconds)} s`],
            [
              'Limits',
              `${formatInt(p.limits.vcpus)} vCPU, ${formatInt(p.limits.memory_mib)} MiB memory, ${formatInt(p.limits.disk_mib)} MiB disk, ${formatInt(p.limits.bandwidth_kbps)} kbit/s`,
            ],
            ['Changed', `${formatTimestamp(pool.meta.updated_at)} by ${pool.meta.updated_by}`],
          ]}
        />
      </Card>
      {open === 'edit' && (
        <TwinPoolDialog
          current={pool}
          etag={etag}
          onClose={() => {
            setOpen(null);
            void resource.refetch();
          }}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${p.name}`}
          description="Decoys whose twin policy names this pool no longer validate (unknown_twin_pool) until it changes."
          confirmLabel="Delete"
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: pool.id }, ifMatch: etag });
            toast.show({ title: `${p.name} deleted`, tone: 'success' });
            navigate(link(fleetPaths.twinPools));
          }}
          onClose={() => setOpen(null)}
          error={remove.error}
        />
      )}
    </Page>
  );
}
