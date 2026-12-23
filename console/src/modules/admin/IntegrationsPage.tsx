import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { ApiError, fieldProblemsOf, isApiError } from '@/api';
import type { ForwardingOperation, IntegrationSpec, IntegrationView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  describeError,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FieldErrors,
  KeyValues,
  LoadMore,
  Page,
  PageHeader,
  Select,
  SkeletonText,
  useToast,
  When,
  failureTitle,
  ChangeError,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useNowTicking } from '@/app/time';
import { formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { FORWARDING_LABEL, RequestChangeDialog } from './changes';
import { INTEGRATION_KINDS } from './catalog';
import {
  useCreateIntegration,
  useDeleteIntegration,
  useIntegration,
  useIntegrations,
  useReplaceIntegration,
} from './data';
import { ForwardingCard, forwardingState } from './ForwardingCard';
import { INTEGRATION_KIND_LABEL, IntegrationForm } from './IntegrationForm';
import { AdminNav, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

const COLUMNS: ColumnDef<IntegrationView>[] = [
  { id: 'name', header: 'Name', value: (i) => i.name, width: 220 },
  { id: 'kind', header: 'Kind', value: (i) => INTEGRATION_KIND_LABEL[i.kind], width: 120 },
  {
    id: 'enabled',
    header: 'State',
    value: (i) => (i.enabled ? 'Enabled' : 'Disabled'),
    cell: (i) => (
      <Badge tone={i.enabled ? 'success' : 'neutral'}>{i.enabled ? 'Enabled' : 'Disabled'}</Badge>
    ),
    width: 100,
  },
  {
    id: 'forward_audit',
    header: 'Audit log',
    value: (i) => forwardingState(i)?.label ?? '',
    cell: (i) => {
      const state = forwardingState(i);
      return state ? <Badge tone={state.tone}>{state.label}</Badge> : '';
    },
    width: 170,
  },
  { id: 'endpoint', header: 'Endpoint', value: (i) => i.endpoint ?? null, width: 300 },
  { id: 'secrets', header: 'Secrets set', value: (i) => Object.keys(i.secrets), width: 180 },
  {
    id: 'updated_at',
    header: 'Changed',
    value: (i) => i.updated_at,
    cell: (i) => formatTimestamp(i.updated_at),
    width: 170,
  },
];

/** Integrations (docs/05 §5): list with a kind filter in the URL, and create. */
export function IntegrationsPage() {
  const navigate = useNavigate();
  const [kind] = useSearchParamState('kind', '');
  const set = useSetSearchParams();
  const canCreate = useOperationAccess('createIntegration');
  const [creating, setCreating] = useState(false);
  const list = useIntegrations({ q: kind ? `kind:${quoteValue(kind)}` : '' });

  return (
    <Page>
      <PageHeader
        title="Integrations"
        description="Where alerts, indicators and the audit log go, and where context comes from. Secrets are write-only: the API shows which are set, never their values."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Integrations' }]}
        actions={
          <Button
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!canCreate.allowed}
            title={canCreate.allowed ? undefined : canCreate.reason}
            onClick={() => setCreating(true)}
          >
            Add integration
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listIntegrations">
        <div className={styles.stack}>
          <div className={styles.toolbar}>
            <Field label="Kind">
              <Select
                value={kind}
                onChange={(v) => set({ kind: v || null })}
                options={[
                  { value: '', label: 'Any kind' },
                  ...INTEGRATION_KINDS.map((k) => ({ value: k, label: INTEGRATION_KIND_LABEL[k] })),
                ]}
              />
            </Field>
          </div>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Integrations"
                rows={list.rows}
                columns={COLUMNS}
                rowKey={(i) => i.id}
                stateKey="int"
                defaultSort={{ id: 'name', desc: false }}
                loading={list.isPending}
                onRowActivate={(i) => navigate(paths.integration(i.id))}
                height={360}
                exportName="integrations"
                emptyState={<EmptyState compact title="No integrations" />}
              />
              <LoadMore
                count={{ loaded: list.rows.length, total: list.total }}
                hasNext={list.hasNextPage}
                loading={list.isFetchingNextPage}
                onLoad={() => void list.fetchNextPage()}
              />
            </>
          )}
        </div>
      </Gate>
      {creating && (
        <CreateIntegrationDialog
          onClose={() => setCreating(false)}
          onCreated={(id) => navigate(paths.integration(id))}
        />
      )}
    </Page>
  );
}

function CreateIntegrationDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const create = useCreateIntegration();
  const toast = useToast();
  const errors = fieldProblemsOf(create.error);
  const submit = async (spec: IntegrationSpec) => {
    try {
      const r = await create.run(spec);
      toast.show({ title: 'Integration added', tone: 'success' });
      onCreated(r.body.id);
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog open onClose={onClose} title="Add an integration" size="lg">
      <div className={styles.stack}>
        <IntegrationForm
          initial={null}
          submitLabel="Add integration"
          busy={create.isPending}
          onSubmit={(s) => void submit(s)}
          onCancel={onClose}
        />
        {errors.length === 0 && <ChangeError error={create.error} />}
        <FieldErrors errors={errors} />
      </div>
    </Dialog>
  );
}

/** The header's word on the audit log: "receives" only where records were taken without fault. */
function AuditBadge({ i }: { i: IntegrationView }) {
  const s = i.audit_forwarding;
  if (s?.stopped) return <Badge tone="danger">Audit forwarding stopped</Badge>;
  if (s && (s.failures > 0 || s.problem))
    return <Badge tone="warning">Audit forwarding failing</Badge>;
  if (s && s.last_seq > 0) return <Badge tone="info">Receives the audit log</Badge>;
  return <Badge tone="neutral">Set to receive the audit log</Badge>;
}

/** One integration: what it is, its secrets by name, replace (If-Match) and delete. */
export function IntegrationPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getIntegration">
        <IntegrationBody id={id} />
      </Gate>
    </Page>
  );
}

function IntegrationBody({ id }: { id: string }) {
  const navigate = useNavigate();
  const now = useNowTicking();
  const toast = useToast();
  const q = useIntegration(id);
  const replace = useReplaceIntegration();
  const remove = useDeleteIntegration();
  const canReplace = useOperationAccess('replaceIntegration');
  const canDelete = useOperationAccess('deleteIntegration');
  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [refused, setRefused] = useState<{
    error: ApiError;
    operation: ForwardingOperation;
  } | null>(null);
  const [requesting, setRequesting] = useState<ForwardingOperation | null>(null);
  const i = q.data;

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!i)
    return (
      <div aria-busy="true" aria-label="Loading integration">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );

  const stale = (err: unknown) => {
    if (isApiError(err) && err.isPreconditionFailed) {
      // Close the form: its values predate the reload, and saving them would overwrite it.
      setEditing(false);
      void q.refetch();
      toast.show({
        title: 'The integration changed',
        description: 'Someone changed it after it was loaded. It was reloaded: check it and retry.',
        tone: 'warning',
      });
      return true;
    }
    return false;
  };

  const save = async (spec: IntegrationSpec) => {
    setRefused(null);
    try {
      await replace.run(i.id, i.etag, spec);
      setEditing(false);
      toast.show({ title: 'Integration saved', tone: 'success' });
    } catch (err) {
      if (stale(err)) return;
      if (isApiError(err) && err.code === 'approval_required')
        setRefused({
          error: err,
          operation: spec.enabled === false ? 'disable_integration' : 'disable_forwarding',
        });
    }
  };

  const del = async () => {
    setConfirmDelete(false);
    setRefused(null);
    try {
      await remove.run(i.id, i.etag);
      toast.show({ title: 'Integration deleted', tone: 'success' });
      navigate(paths.integrations);
    } catch (err) {
      if (stale(err)) return;
      if (isApiError(err) && err.code === 'approval_required')
        setRefused({ error: err, operation: 'delete' });
      else
        toast.show({
          title: failureTitle(err, 'Deletion failed', 'Deletion: outcome unknown'),
          description: describeError(err),
          tone: 'danger',
        });
    }
  };

  const replaceErrors = fieldProblemsOf(replace.error);
  const forwarding = i.enabled && i.forward_audit;

  return (
    <>
      <PageHeader
        title={i.name}
        meta={
          <>
            <Badge>{INTEGRATION_KIND_LABEL[i.kind]}</Badge>
            {forwarding && <AuditBadge i={i} />}
          </>
        }
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'Integrations', to: paths.integrations },
          { label: i.name },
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
              onClick={() => setConfirmDelete(true)}
            >
              Delete
            </Button>
          </>
        }
      />
      <AdminNav />
      {refused && (
        <div className={styles.warning} role="alert">
          <p style={{ margin: 0 }}>
            {refused.error.detail ?? 'This change takes two administrators.'}
          </p>
          <div className={styles.row} style={{ marginTop: 'var(--space-2)' }}>
            <Button size="sm" onClick={() => setRequesting(refused.operation)}>
              Request: {FORWARDING_LABEL[refused.operation]}
            </Button>
          </div>
        </div>
      )}
      {editing ? (
        <Card title="Edit">
          <div className={styles.stack}>
            <IntegrationForm
              initial={i}
              submitLabel="Save"
              busy={replace.isPending}
              onSubmit={(s) => void save(s)}
              onCancel={() => setEditing(false)}
            />
            <FieldErrors errors={replaceErrors} />
          </div>
        </Card>
      ) : (
        <>
          <Card title="Integration">
            <KeyValues
              items={[
                ['Kind', INTEGRATION_KIND_LABEL[i.kind]],
                ['Endpoint', i.endpoint ? <Mono key="e">{i.endpoint}</Mono> : '—'],
                ['Enabled', i.enabled ? 'Yes' : 'No'],
                ['Forwards the audit log', i.forward_audit ? 'Yes' : 'No'],
                ['Created', <When key="c" at={i.created_at} now={now} />],
                ['Created by', i.created_by],
                ['Changed', <When key="u" at={i.updated_at} now={now} />],
                ['Changed by', i.updated_by],
                ['Identifier', <Mono key="i">{i.id}</Mono>],
              ]}
            />
          </Card>
          <ForwardingCard i={i} />
          <Card title="Settings">
            {Object.keys(i.settings).length === 0 ? (
              <p className={styles.muted}>No settings.</p>
            ) : (
              <KeyValues items={Object.entries(i.settings).map(([k, v]) => [k, v] as const)} />
            )}
          </Card>
          <Card title="Secrets">
            <div className={styles.stack}>
              <p className={styles.muted}>
                Write-only: the API says which secrets are set, never their values.
              </p>
              {Object.keys(i.secrets).length === 0 ? (
                <p className={styles.muted}>No secret is set.</p>
              ) : (
                <KeyValues
                  items={Object.entries(i.secrets).map(
                    ([k, s]) =>
                      [
                        k,
                        s.set
                          ? `Set ${formatTimestamp(s.updated_at)} by ${s.updated_by}`
                          : 'Not set',
                      ] as const,
                  )}
                />
              )}
            </div>
          </Card>
        </>
      )}
      {confirmDelete && (
        <ConfirmDialog
          title="Delete this integration?"
          description={
            forwarding
              ? 'It receives the audit log: deleting it takes a second administrator.'
              : 'Nothing more is sent to it or read from it. Its secrets are destroyed.'
          }
          confirmLabel="Delete"
          onClose={() => setConfirmDelete(false)}
          onConfirm={() => void del()}
        />
      )}
      {requesting && (
        <RequestChangeDialog
          change={{ kind: 'audit_forwarding', integration: i.id, operation: requesting }}
          title={`Request: ${FORWARDING_LABEL[requesting]}`}
          onClose={() => setRequesting(null)}
          onFiled={(c) => navigate(paths.adminChange(c.id))}
        />
      )}
    </>
  );
}
