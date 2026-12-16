import { Plus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router';
import type { AdminChangeView, ApprovalStatus, SsoSettings } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  Page,
  PageHeader,
  Select,
  Textarea,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { APPROVAL_STATUSES } from './catalog';
import { CHANGE_KIND_LABEL, RequestChangeDialog, changeTitle } from './changes';
import { useAdminChanges, useSsoSettings } from './data';
import { AdminNav, APPROVAL_STATUS_LABEL, ApprovalStatusBadge, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

function columns(now: number): ColumnDef<AdminChangeView>[] {
  return [
    {
      id: 'status',
      header: 'Status',
      value: (c) => c.status,
      cell: (c) => <ApprovalStatusBadge status={c.status} />,
      width: 110,
    },
    { id: 'kind', header: 'Change', value: (c) => changeTitle(c.change), width: 300 },
    { id: 'reason', header: 'Reason', value: (c) => c.reason, width: 300 },
    { id: 'requested_by', header: 'Requested by', value: (c) => c.requested_by, width: 160 },
    {
      id: 'requested_at',
      header: 'Requested',
      value: (c) => c.requested_at,
      cell: (c) => formatTimestamp(c.requested_at),
      width: 170,
      sortDescFirst: true,
    },
    {
      id: 'expires_at',
      header: 'Expires',
      value: (c) => c.expires_at,
      cell: (c) => formatRelative(c.expires_at, now),
      width: 130,
    },
  ];
}

/**
 * Two-person changes of administration itself: single sign-on, retention below its floor and
 * audit forwarding. Status and kind filters live in the URL.
 */
export function AdminChangesPage() {
  const navigate = useNavigate();
  const { now } = useTimeRange();
  const [status] = useSearchParamState('status', '');
  const [kind] = useSearchParamState('kind', '');
  const set = useSetSearchParams();
  const canRequest = useOperationAccess('requestAdminChange');
  const [ssoOpen, setSsoOpen] = useState(false);
  const q = [status && `status:${quoteValue(status)}`, kind && `kind:${quoteValue(kind)}`]
    .filter(Boolean)
    .join(' AND ');
  const list = useAdminChanges({ q }, useOperationAccess('listAdminChanges').allowed);
  const cols = useMemo(() => columns(now), [now]);

  return (
    <Page>
      <PageHeader
        title="Admin changes"
        description="Changes to administration that take two administrators: single sign-on, retention below its documented floor, and turning off audit forwarding. Egress and twin policy of a decoy are requested from the decoy and decided in Approvals."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Admin changes' }]}
        actions={
          <Button
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!canRequest.allowed}
            title={canRequest.allowed ? undefined : canRequest.reason}
            onClick={() => setSsoOpen(true)}
          >
            Request a sign-on change
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listAdminChanges">
        <div className={styles.stack}>
          <div className={styles.toolbar}>
            <Field label="Status">
              <Select
                value={status}
                onChange={(v) => set({ status: v || null })}
                options={[
                  { value: '', label: 'Any status' },
                  ...APPROVAL_STATUSES.map((s) => ({
                    value: s,
                    label: APPROVAL_STATUS_LABEL[s as ApprovalStatus],
                  })),
                ]}
              />
            </Field>
            <Field label="Kind">
              <Select
                value={kind}
                onChange={(v) => set({ kind: v || null })}
                options={[
                  { value: '', label: 'Any kind' },
                  ...Object.entries(CHANGE_KIND_LABEL).map(([value, label]) => ({ value, label })),
                ]}
              />
            </Field>
          </div>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Administrative changes"
                rows={list.rows}
                columns={cols}
                rowKey={(c) => c.id}
                stateKey="ch"
                defaultSort={{ id: 'requested_at', desc: true }}
                loading={list.isPending}
                onRowActivate={(c) => navigate(paths.adminChange(c.id))}
                height={420}
                exportName="admin-changes"
                emptyState={<EmptyState compact title="No changes match" />}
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
      {ssoOpen && (
        <SsoChangeDialog
          onClose={() => setSsoOpen(false)}
          onFiled={(id) => navigate(paths.adminChange(id))}
        />
      )}
    </Page>
  );
}

/** Edits the single sign-on settings as JSON, then files them for a second administrator. */
function SsoChangeDialog({
  onClose,
  onFiled,
}: {
  onClose: () => void;
  onFiled: (id: string) => void;
}) {
  const sso = useSsoSettings();
  const [text, setText] = useState<string | null>(null);
  const [ready, setReady] = useState<SsoSettings | null>(null);
  const initial = sso.data?.settings ? JSON.stringify(sso.data.settings, null, 2) : '';
  const value = text ?? initial;
  let parsed: SsoSettings | null = null;
  let error = '';
  try {
    const v: unknown = JSON.parse(value);
    if (typeof v === 'object' && v !== null && !Array.isArray(v)) parsed = v as SsoSettings;
    else error = 'A JSON object';
  } catch {
    error = value ? 'Not valid JSON' : 'Settings are required';
  }

  if (ready)
    return (
      <RequestChangeDialog
        change={{ kind: 'sso_settings', settings: ready }}
        title="Request a single sign-on change"
        onClose={onClose}
        onFiled={(c) => onFiled(c.id)}
      />
    );

  return (
    <Dialog
      open
      onClose={onClose}
      title="New single sign-on settings"
      description="The settings the API will apply after a second administrator approves. Client secrets are never part of them."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!parsed} onClick={() => setReady(parsed)}>
            Next
          </Button>
        </>
      }
    >
      {sso.isError ? (
        <ErrorState error={sso.error} compact />
      ) : (
        <Field label="Settings (JSON)" error={error || undefined}>
          <Textarea value={value} onChange={(e) => setText(e.target.value)} rows={14} />
        </Field>
      )}
    </Dialog>
  );
}
