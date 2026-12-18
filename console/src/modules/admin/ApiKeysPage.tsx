import { KeyRound } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router';
import { isApiError } from '@/api';
import { ROLE_TITLES, ROLES } from '@/api/generated/meta';
import type { ApiKeyView, Role } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Checkbox,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FieldErrors,
  LoadMore,
  Page,
  PageHeader,
  Textarea,
  TextInput,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { useApiKeys, useCreateApiKey } from './data';
import { AdminNav, CredentialStateBadge, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

const MAX_DAYS = 365;

function columns(now: number): ColumnDef<ApiKeyView>[] {
  return [
    { id: 'name', header: 'Name', value: (k) => k.name, width: 220 },
    {
      id: 'state',
      header: 'State',
      value: (k) => k.state,
      cell: (k) => <CredentialStateBadge state={k.state} />,
      width: 100,
    },
    { id: 'roles', header: 'Roles', value: (k) => k.roles, width: 160 },
    { id: 'owner', header: 'Owner', value: (k) => k.owner, width: 160 },
    {
      id: 'expires_at',
      header: 'Expires',
      value: (k) => k.expires_at,
      cell: (k) => formatTimestamp(k.expires_at),
      width: 170,
    },
    {
      id: 'last_used_at',
      header: 'Last used',
      value: (k) => k.last_used_at ?? null,
      cell: (k) => (k.last_used_at ? formatRelative(k.last_used_at, now) : 'Never'),
      width: 120,
      sortDescFirst: true,
    },
    { id: 'description', header: 'Description', value: (k) => k.description ?? '', width: 260 },
  ];
}

/** API keys for automation (docs/05 §5): list, create (token shown once), open one to revoke. */
export function ApiKeysPage() {
  const navigate = useNavigate();
  const { now } = useTimeRange();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [draft, setDraft] = useState<string | null>(null);
  const canCreate = useOperationAccess('createApiKey');
  const [creating, setCreating] = useState(false);
  const list = useApiKeys({ q: query });
  const cols = useMemo(() => columns(now), [now]);
  const text = draft ?? unquote(query);

  return (
    <Page>
      <PageHeader
        title="API keys"
        description="Keys let pipelines and tools call the API with roles no stronger than their creator's. A key never holds a named grant and never approves a two-person change. The token is shown once."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'API keys' }]}
        actions={
          <Button
            icon={<KeyRound size={14} aria-hidden="true" />}
            disabled={!canCreate.allowed}
            title={canCreate.allowed ? undefined : canCreate.reason}
            onClick={() => setCreating(true)}
          >
            Create key
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listApiKeys">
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
            <Field label="Search keys">
              <TextInput
                value={draft ?? unquote(query)}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="name or description"
              />
            </Field>
            <Button type="submit" size="sm">
              Filter
            </Button>
          </form>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="API keys"
                rows={list.rows}
                columns={cols}
                rowKey={(k) => k.id}
                stateKey="keys"
                defaultSort={{ id: 'name', desc: false }}
                loading={list.isPending}
                onRowActivate={(k) => navigate(paths.apiKey(k.id))}
                rowTone={(k) => (k.state === 'revoked' ? 'danger' : null)}
                height={380}
                exportName="api-keys"
                emptyState={<EmptyState compact title="No API keys" />}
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
      {creating && <CreateKeyDialog onClose={() => setCreating(false)} />}
    </Page>
  );
}

function unquote(v: string): string {
  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2)
    return v.slice(1, -1).replace(/\\(["\\])/g, '$1');
  return v;
}

/**
 * Creates a key and shows its token once. The token lives in this dialog's memory only
 * (`useSecretMutation`): closing the dialog or navigating drops it.
 */
function CreateKeyDialog({ onClose }: { onClose: () => void }) {
  const create = useCreateApiKey();
  const { now } = useTimeRange();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [roles, setRoles] = useState<Role[]>(['viewer']);
  const [days, setDays] = useState('90');
  const d = Number.parseInt(days, 10);
  const daysOk = Number.isInteger(d) && d >= 1 && d <= MAX_DAYS;
  const ok = name.trim() !== '' && roles.length > 0 && daysOk;
  const created = create.result?.body ?? null;
  const errors =
    isApiError(create.error) && create.error.fieldErrors.length > 0 ? create.error.fieldErrors : [];

  const submit = async () => {
    if (!ok) return;
    try {
      await create.create({
        name: name.trim(),
        description: description.trim() || null,
        roles,
        expires_at: new Date(now + d * 86_400_000).toISOString(),
      });
    } catch {
      // Shown in the dialog.
    }
  };

  const close = () => {
    create.clear();
    onClose();
  };

  if (created)
    return (
      <Dialog
        open
        onClose={close}
        title="Copy the token now"
        description="This is the only time the token is shown. Store it in the tool's secret store; the console does not keep it."
        size="md"
        footer={
          <Button variant="primary" onClick={close}>
            I have stored it
          </Button>
        }
      >
        <div className={styles.stack}>
          <p className={styles.muted}>
            Key “{created.name}”, roles {created.roles.join(', ')}, expires{' '}
            {formatTimestamp(created.expires_at)}.
          </p>
          <div className={styles.secret} aria-label="API key token">
            <span>{created.token}</span>
            <CopyButton value={created.token} label="Copy token" />
          </div>
        </div>
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={close}
      title="Create an API key"
      description="Roles cannot give a permission you do not hold at least as strongly. The expiry is mandatory."
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ok}
            loading={create.isPending}
            onClick={() => void submit()}
          >
            Create key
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
        <Field label="Name" hint="1 to 100 characters.">
          <TextInput
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={100}
            required
          />
        </Field>
        <Field label="Description">
          <Textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            maxLength={1000}
          />
        </Field>
        <fieldset className={styles.form}>
          <legend>Roles</legend>
          {ROLES.map((r) => (
            <Checkbox
              key={r}
              label={`${r}: ${ROLE_TITLES[r]}`}
              checked={roles.includes(r)}
              onChange={(e) =>
                setRoles((cur) => (e.target.checked ? [...cur, r] : cur.filter((x) => x !== r)))
              }
            />
          ))}
        </fieldset>
        <Field
          label="Expires in (days)"
          hint={`1 to ${MAX_DAYS} days.`}
          error={daysOk ? undefined : `Between 1 and ${MAX_DAYS}`}
        >
          <TextInput
            type="number"
            min={1}
            max={MAX_DAYS}
            value={days}
            onChange={(e) => setDays(e.target.value)}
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
