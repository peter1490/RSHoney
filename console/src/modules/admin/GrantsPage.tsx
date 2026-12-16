import { UserPlus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { isApiError } from '@/api';
import { PERMISSION_LABEL } from '@/api/access';
import { ROLE_MATRIX } from '@/api/generated/meta';
import type { GrantView, Permission } from '@/api/schemas';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Button,
  Card,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  SkeletonText,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { useCreateGrant, useGrant, useGrants, useRevokeGrant } from './data';
import { adminPaths } from './paths';
import {
  AdminNav,
  ConfirmDialog,
  CredentialStateBadge,
  Facts,
  FieldErrors,
  Gate,
  LoadMore,
  Mono,
  When,
  styles,
} from './ui';

/** Permissions some role holds only through a named grant (the only ones grants can open). */
export const GRANTABLE: readonly Permission[] = ROLE_MATRIX.filter((row) =>
  Object.values(row.roles).includes('named_grant'),
).map((row) => row.permission);

const MAX_HOURS = 30 * 24;

function columns(now: number): ColumnDef<GrantView>[] {
  return [
    { id: 'principal', header: 'Who', value: (g) => g.principal, width: 200 },
    { id: 'permission', header: 'Permission', value: (g) => g.permission, width: 180 },
    {
      id: 'state',
      header: 'State',
      value: (g) => g.state,
      cell: (g) => <CredentialStateBadge state={g.state} />,
      width: 100,
    },
    {
      id: 'expires_at',
      header: 'Until',
      value: (g) => g.expires_at,
      cell: (g) => `${formatTimestamp(g.expires_at)} (${formatRelative(g.expires_at, now)})`,
      width: 260,
    },
    { id: 'reason', header: 'Reason', value: (g) => g.reason, width: 300 },
    { id: 'created_by', header: 'Granted by', value: (g) => g.created_by, width: 160 },
  ];
}

/**
 * Named grants (docs/05 §4, ○): time-limited access to a permission a role holds only by
 * grant, every use audited. State filter in the URL.
 */
export function GrantsPage() {
  const navigate = useNavigate();
  const { now } = useTimeRange();
  const [state] = useSearchParamState('state', 'active');
  const set = useSetSearchParams();
  const canCreate = useOperationAccess('createGrant');
  const [creating, setCreating] = useState(false);
  const list = useGrants({});
  const cols = useMemo(() => columns(now), [now]);
  // The API's catalog has no state field: the state is filtered on the loaded rows.
  const rows = list.rows.filter((g) => !state || g.state === state);

  return (
    <Page>
      <PageHeader
        title="Named grants"
        description="A grant lets one person use a permission their roles hold only by grant, until it expires. Nobody grants themselves; every use is audited."
        breadcrumbs={[{ label: 'Administration', to: adminPaths.home }, { label: 'Named grants' }]}
        actions={
          <Button
            icon={<UserPlus size={14} aria-hidden="true" />}
            disabled={!canCreate.allowed}
            title={canCreate.allowed ? undefined : canCreate.reason}
            onClick={() => setCreating(true)}
          >
            Grant access
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listGrants">
        <div className={styles.stack}>
          <div className={styles.toolbar}>
            <Field label="State">
              <Select
                value={state}
                onChange={(v) => set({ state: v === 'active' ? null : v || 'any' })}
                options={[
                  { value: 'active', label: 'Active' },
                  { value: 'expired', label: 'Expired' },
                  { value: 'revoked', label: 'Revoked' },
                  { value: 'any', label: 'Any state' },
                ]}
              />
            </Field>
          </div>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Named grants"
                rows={state === 'any' ? list.rows : rows}
                columns={cols}
                rowKey={(g) => g.id}
                stateKey="grants"
                defaultSort={{ id: 'expires_at', desc: true }}
                loading={list.isPending}
                onRowActivate={(g) => navigate(adminPaths.grant(g.id))}
                height={360}
                exportName="named-grants"
                emptyState={<EmptyState compact title="No grants" />}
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
      {creating && (
        <CreateGrantDialog
          onClose={() => setCreating(false)}
          onCreated={(id) => navigate(adminPaths.grant(id))}
        />
      )}
    </Page>
  );
}

function CreateGrantDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const create = useCreateGrant();
  const toast = useToast();
  const { now } = useTimeRange();
  const [principal, setPrincipal] = useState('user:');
  const [permission, setPermission] = useState<Permission>(GRANTABLE[0] ?? 'credentials.cleartext');
  const [hours, setHours] = useState('8');
  const [reason, setReason] = useState('');
  const h = Number.parseInt(hours, 10);
  const hoursOk = Number.isInteger(h) && h >= 1 && h <= MAX_HOURS;
  const ok = /^user:\S+$/.test(principal.trim()) && [...reason.trim()].length >= 3 && hoursOk;
  const errors =
    isApiError(create.error) && create.error.fieldErrors.length > 0 ? create.error.fieldErrors : [];

  const submit = async () => {
    if (!ok) return;
    try {
      const r = await create.run({
        principal: principal.trim(),
        permission,
        reason: reason.trim(),
        expires_at: new Date(now + h * 3_600_000).toISOString(),
      });
      toast.show({ title: 'Access granted', tone: 'success' });
      onCreated(r.body.id);
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Grant access"
      description="Who, which permission, until when, and why. The grant ends by itself at expiry."
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ok}
            loading={create.isPending}
            onClick={() => void submit()}
          >
            Grant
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
        <Field label="Who" hint="user:<subject>, as single sign-on names the person.">
          <TextInput
            value={principal}
            onChange={(e) => setPrincipal(e.target.value)}
            mono
            required
          />
        </Field>
        <Field label="Permission">
          <Select
            value={permission}
            onChange={setPermission}
            options={GRANTABLE.map((p) => ({ value: p, label: `${p}: ${PERMISSION_LABEL[p]}` }))}
          />
        </Field>
        <Field
          label="Until (hours from now)"
          hint={`1 to ${MAX_HOURS} hours (30 days).`}
          error={hoursOk ? undefined : `Between 1 and ${MAX_HOURS}`}
        >
          <TextInput
            type="number"
            min={1}
            max={MAX_HOURS}
            value={hours}
            onChange={(e) => setHours(e.target.value)}
          />
        </Field>
        <Field
          label="Reason"
          hint="3 to 1000 characters; a case or ticket reference helps the audit."
        >
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            maxLength={1000}
            required
          />
        </Field>
        {create.error && errors.length === 0 && (
          <p className={styles.errors} role="alert">
            {create.error.detail ?? create.error.message}
          </p>
        )}
        <FieldErrors errors={errors} />
      </form>
    </Dialog>
  );
}

/** One grant and its revocation. */
export function GrantPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getGrant">
        <GrantBody id={id} />
      </Gate>
    </Page>
  );
}

function GrantBody({ id }: { id: string }) {
  const { now } = useTimeRange();
  const q = useGrant(id);
  const revoke = useRevokeGrant();
  const canRevoke = useOperationAccess('revokeGrant');
  const audit = usePermission('audit.read');
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const g = q.data;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!g)
    return (
      <div aria-busy="true" aria-label="Loading grant">
        <SkeletonText lines={6} lineHeight={16} />
      </div>
    );
  const reason = !canRevoke.allowed
    ? canRevoke.reason
    : g.state === 'revoked'
      ? 'Already revoked'
      : g.state === 'expired'
        ? 'Already expired'
        : '';

  const run = async () => {
    setConfirm(false);
    try {
      await revoke.run(g.id, g.etag);
      toast.show({ title: 'Grant revoked', tone: 'success' });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) {
        void q.refetch();
        toast.show({
          title: 'The grant changed',
          description:
            'Someone changed it after it was loaded. It was reloaded: check it and retry.',
          tone: 'warning',
        });
      } else
        toast.show({ title: 'Revocation failed', description: describeError(err), tone: 'danger' });
    }
  };

  return (
    <>
      <PageHeader
        title={`${g.permission} for ${g.principal}`}
        meta={<CredentialStateBadge state={g.state} />}
        description={g.reason}
        breadcrumbs={[
          { label: 'Administration', to: adminPaths.home },
          { label: 'Named grants', to: adminPaths.grants },
          { label: g.id },
        ]}
        actions={
          <Button
            variant="danger"
            disabled={!!reason || revoke.isPending}
            title={reason || undefined}
            onClick={() => setConfirm(true)}
          >
            Revoke
          </Button>
        }
      />
      <AdminNav />
      <Card title="Grant">
        <Facts
          items={[
            ['Who', g.principal],
            ['Permission', `${g.permission}: ${PERMISSION_LABEL[g.permission]}`],
            ['Why', g.reason],
            ['Granted by', g.created_by],
            ['Granted', <When key="c" at={g.created_at} now={now} />],
            ['Until', <When key="e" at={g.expires_at} now={now} />],
            ['Revoked', <When key="r" at={g.revoked_at} now={now} />],
            ['Revoked by', g.revoked_by ?? '—'],
            ['Identifier', <Mono key="i">{g.id}</Mono>],
          ]}
        />
      </Card>
      {audit.allowed && (
        <p className={styles.muted}>
          <Link to={adminPaths.auditQuery(`grant:${quoteValue(g.id)}`)}>Uses of this grant</Link>
        </p>
      )}
      {confirm && (
        <ConfirmDialog
          title="Revoke this grant?"
          description={`${g.principal} loses ${g.permission} at once.`}
          confirmLabel="Revoke grant"
          onClose={() => setConfirm(false)}
          onConfirm={() => void run()}
        />
      )}
    </>
  );
}
