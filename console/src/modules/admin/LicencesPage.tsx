import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { isApiError } from '@/api';
import type { Licence, LicenceView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  SkeletonText,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import {
  useAddLicence,
  useDeleteLicence,
  useLicence,
  useLicences,
  useReplaceLicence,
} from './data';
import { adminPaths } from './paths';
import {
  AdminNav,
  ConfirmDialog,
  Facts,
  FieldErrors,
  Gate,
  LoadMore,
  Mono,
  When,
  styles,
} from './ui';

const COLUMNS: ColumnDef<LicenceView>[] = [
  { id: 'vendor', header: 'Vendor', value: (l) => l.spec.vendor, width: 200 },
  { id: 'product', header: 'Product', value: (l) => l.spec.product, width: 220 },
  { id: 'versions', header: 'Versions', value: (l) => l.spec.versions ?? null, width: 120 },
  {
    id: 'entitlement_ref',
    header: 'Entitlement',
    value: (l) => l.spec.entitlement_ref,
    width: 160,
  },
  {
    id: 'lab_only',
    header: 'Use',
    value: (l) => (l.spec.lab_only ? 'Lab only' : 'Decoys'),
    width: 100,
  },
  {
    id: 'max_instances',
    header: 'Instances',
    value: (l) => l.spec.max_instances ?? null,
    width: 100,
    align: 'end',
  },
  {
    id: 'expires_at',
    header: 'Ends',
    value: (l) => l.spec.expires_at ?? null,
    cell: (l) => (l.spec.expires_at ? formatTimestamp(l.spec.expires_at) : 'No end'),
    width: 170,
  },
];

/** The licence register of product images (never a licence key). Search text in the URL. */
export function LicencesPage() {
  const navigate = useNavigate();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [draft, setDraft] = useState<string | null>(null);
  const canAdd = useOperationAccess('addLicence');
  const [adding, setAdding] = useState(false);
  const list = useLicences({ q: query });
  const text = draft ?? query.replace(/^"|"$/g, '');

  return (
    <Page>
      <PageHeader
        title="Licences"
        description="The entitlement behind each product image the decoys and the lab run: vendor, product, versions, image digests, instances and end date. Keys are never stored here, only the reference in the contract register."
        breadcrumbs={[{ label: 'Administration', to: adminPaths.home }, { label: 'Licences' }]}
        actions={
          <Button
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!canAdd.allowed}
            title={canAdd.allowed ? undefined : canAdd.reason}
            onClick={() => setAdding(true)}
          >
            Register licence
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listLicences">
        <div className={styles.stack}>
          <form
            role="search"
            className={styles.toolbar}
            onSubmit={(e) => {
              e.preventDefault();
              setQuery(text.trim() ? quoteValue(text.trim()) : '');
              setDraft(null);
            }}
          >
            <Field label="Search licences">
              <TextInput
                value={text}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="vendor or product"
              />
            </Field>
            <Button type="submit" size="sm">
              Search
            </Button>
          </form>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Licences"
                rows={list.rows}
                columns={COLUMNS}
                rowKey={(l) => l.id}
                stateKey="lic"
                defaultSort={{ id: 'vendor', desc: false }}
                loading={list.isPending}
                onRowActivate={(l) => navigate(adminPaths.licence(l.id))}
                height={360}
                exportName="licences"
                emptyState={<EmptyState compact title="No licences" />}
              />
              <LoadMore
                loaded={list.rows.length}
                total={list.total}
                hasNextPage={list.hasNextPage}
                isFetchingNextPage={list.isFetchingNextPage}
                onMore={() => void list.fetchNextPage()}
              />
            </>
          )}
        </div>
      </Gate>
      {adding && (
        <AddLicenceDialog
          onClose={() => setAdding(false)}
          onAdded={(id) => navigate(adminPaths.licence(id))}
        />
      )}
    </Page>
  );
}

function dateOnly(iso: string | null | undefined): string {
  return iso ? iso.slice(0, 10) : '';
}

/** The fields of a licence. */
function LicenceForm({
  initial,
  submitLabel,
  busy,
  onSubmit,
  onCancel,
}: {
  initial: Licence | null;
  submitLabel: string;
  busy?: boolean;
  onSubmit: (l: Licence) => void;
  onCancel: () => void;
}) {
  const [vendor, setVendor] = useState(initial?.vendor ?? '');
  const [product, setProduct] = useState(initial?.product ?? '');
  const [versions, setVersions] = useState(initial?.versions ?? '');
  const [ref, setRef] = useState(initial?.entitlement_ref ?? '');
  const [ends, setEnds] = useState(dateOnly(initial?.expires_at));
  const [instances, setInstances] = useState(
    initial?.max_instances === null || initial?.max_instances === undefined
      ? ''
      : String(initial.max_instances),
  );
  const [labOnly, setLabOnly] = useState(initial?.lab_only ?? false);
  const [images, setImages] = useState((initial?.images ?? []).join('\n'));
  const [note, setNote] = useState(initial?.note ?? '');
  const imageList = images
    .split('\n')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const badImages = imageList.filter((s) => !/^[0-9a-f]{64}$/.test(s));
  const n = instances.trim() === '' ? null : Number(instances);
  const instancesOk = n === null || (Number.isInteger(n) && n >= 1);
  const endsOk = ends === '' || /^\d{4}-\d{2}-\d{2}$/.test(ends);
  const ok =
    vendor.trim() !== '' &&
    product.trim() !== '' &&
    ref.trim() !== '' &&
    badImages.length === 0 &&
    instancesOk &&
    endsOk;

  const submit = () => {
    if (!ok || busy) return;
    onSubmit({
      ...(initial?.id ? { id: initial.id } : {}),
      vendor: vendor.trim(),
      product: product.trim(),
      versions: versions.trim() || null,
      entitlement_ref: ref.trim(),
      expires_at: ends ? `${ends}T00:00:00Z` : null,
      max_instances: n,
      lab_only: labOnly,
      images: imageList,
      note: note.trim() || null,
    });
  };

  return (
    <form
      className={styles.form}
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <div className={styles.formGrid}>
        <Field label="Vendor">
          <TextInput
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            maxLength={100}
            required
          />
        </Field>
        <Field label="Product">
          <TextInput
            value={product}
            onChange={(e) => setProduct(e.target.value)}
            maxLength={100}
            required
          />
        </Field>
        <Field label="Versions">
          <TextInput
            value={versions}
            onChange={(e) => setVersions(e.target.value)}
            maxLength={100}
          />
        </Field>
        <Field label="Entitlement reference" hint="The contract register's reference, never a key.">
          <TextInput
            value={ref}
            onChange={(e) => setRef(e.target.value)}
            maxLength={200}
            required
          />
        </Field>
        <Field label="Ends on (UTC)" error={endsOk ? undefined : 'YYYY-MM-DD'}>
          <TextInput type="date" value={ends} onChange={(e) => setEnds(e.target.value)} />
        </Field>
        <Field label="Maximum instances" error={instancesOk ? undefined : 'At least 1, or empty'}>
          <TextInput
            type="number"
            min={1}
            value={instances}
            onChange={(e) => setInstances(e.target.value)}
          />
        </Field>
      </div>
      <Checkbox label="Lab only" checked={labOnly} onChange={(e) => setLabOnly(e.target.checked)} />
      <Field
        label="Image digests (SHA-256, one per line)"
        error={badImages.length ? `Not a SHA-256: ${badImages.length}` : undefined}
      >
        <Textarea value={images} onChange={(e) => setImages(e.target.value)} rows={3} />
      </Field>
      <Field label="Note">
        <Textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={2}
          maxLength={1000}
        />
      </Field>
      <div className={styles.row}>
        <Button type="submit" variant="primary" disabled={!ok} loading={busy}>
          {submitLabel}
        </Button>
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function AddLicenceDialog({
  onClose,
  onAdded,
}: {
  onClose: () => void;
  onAdded: (id: string) => void;
}) {
  const add = useAddLicence();
  const toast = useToast();
  const errors = isApiError(add.error) ? add.error.fieldErrors : [];
  const submit = async (l: Licence) => {
    try {
      const r = await add.run(l);
      toast.show({ title: 'Licence registered', tone: 'success' });
      onAdded(r.body.id);
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog open onClose={onClose} title="Register a licence" size="lg">
      <div className={styles.stack}>
        <LicenceForm
          initial={null}
          submitLabel="Register"
          busy={add.isPending}
          onSubmit={(l) => void submit(l)}
          onCancel={onClose}
        />
        {add.error && errors.length === 0 && (
          <p className={styles.errors} role="alert">
            {add.error.detail ?? add.error.message}
          </p>
        )}
        <FieldErrors errors={errors} />
      </div>
    </Dialog>
  );
}

/** One licence: replace (If-Match) and delete. */
export function LicencePage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getLicence">
        <LicenceBody id={id} />
      </Gate>
    </Page>
  );
}

function LicenceBody({ id }: { id: string }) {
  const navigate = useNavigate();
  const { now } = useTimeRange();
  const toast = useToast();
  const q = useLicence(id);
  const replace = useReplaceLicence();
  const remove = useDeleteLicence();
  const canReplace = useOperationAccess('replaceLicence');
  const canDelete = useOperationAccess('deleteLicence');
  const [editing, setEditing] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const l = q.data;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!l)
    return (
      <div aria-busy="true" aria-label="Loading licence">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );

  const changed = (err: unknown) => {
    if (isApiError(err) && err.isPreconditionFailed) {
      // Close the form: its values predate the reload, and saving them would overwrite it.
      setEditing(false);
      void q.refetch();
      toast.show({
        title: 'The licence changed',
        description: 'Someone changed it after it was loaded. It was reloaded: check it and retry.',
        tone: 'warning',
      });
      return true;
    }
    return false;
  };

  const save = async (spec: Licence) => {
    try {
      await replace.run(l.id, l.meta.etag, spec);
      setEditing(false);
      toast.show({ title: 'Licence saved', tone: 'success' });
    } catch (err) {
      changed(err);
    }
  };
  const del = async () => {
    setConfirm(false);
    try {
      await remove.run(l.id, l.meta.etag);
      toast.show({ title: 'Licence deleted', tone: 'success' });
      navigate(adminPaths.licences);
    } catch (err) {
      if (!changed(err))
        toast.show({ title: 'Deletion failed', description: describeError(err), tone: 'danger' });
    }
  };
  const s = l.spec;
  const replaceErrors = isApiError(replace.error) ? replace.error.fieldErrors : [];

  return (
    <>
      <PageHeader
        title={`${s.vendor} ${s.product}`}
        meta={s.lab_only ? <Badge>Lab only</Badge> : undefined}
        breadcrumbs={[
          { label: 'Administration', to: adminPaths.home },
          { label: 'Licences', to: adminPaths.licences },
          { label: s.product },
        ]}
        actions={
          <>
            <Button
              disabled={!canReplace.allowed || editing}
              title={canReplace.allowed ? undefined : canReplace.reason}
              onClick={() => setEditing(true)}
            >
              Edit
            </Button>
            <Button
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              disabled={!canDelete.allowed || remove.isPending}
              title={canDelete.allowed ? undefined : canDelete.reason}
              onClick={() => setConfirm(true)}
            >
              Delete
            </Button>
          </>
        }
      />
      <AdminNav />
      {editing ? (
        <Card title="Edit">
          <div className={styles.stack}>
            <LicenceForm
              initial={s}
              submitLabel="Save"
              busy={replace.isPending}
              onSubmit={(x) => void save(x)}
              onCancel={() => setEditing(false)}
            />
            <FieldErrors errors={replaceErrors} />
          </div>
        </Card>
      ) : (
        <Card title="Licence">
          <Facts
            items={[
              ['Vendor', s.vendor],
              ['Product', s.product],
              ['Versions', s.versions ?? '—'],
              ['Entitlement reference', s.entitlement_ref],
              ['Ends', s.expires_at ? <When key="e" at={s.expires_at} now={now} /> : 'No end'],
              [
                'Maximum instances',
                s.max_instances === null || s.max_instances === undefined
                  ? 'Not limited'
                  : String(s.max_instances),
              ],
              ['Lab only', s.lab_only ? 'Yes' : 'No'],
              [
                'Image digests',
                (s.images ?? []).length === 0 ? (
                  '—'
                ) : (
                  <span key="i" className={styles.stack}>
                    {(s.images ?? []).map((d) => (
                      <Mono key={d}>{d}</Mono>
                    ))}
                  </span>
                ),
              ],
              ['Note', s.note ?? '—'],
              ['Registered', <When key="c" at={l.meta.created_at} now={now} />],
              ['Registered by', l.meta.created_by],
              ['Changed', <When key="u" at={l.meta.updated_at} now={now} />],
              ['Changed by', l.meta.updated_by],
            ]}
          />
        </Card>
      )}
      {confirm && (
        <ConfirmDialog
          title="Delete this licence?"
          description="The register loses the record of this entitlement."
          confirmLabel="Delete"
          onClose={() => setConfirm(false)}
          onConfirm={() => void del()}
        />
      )}
    </>
  );
}
