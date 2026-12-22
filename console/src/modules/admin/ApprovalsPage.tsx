import { Plus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type { ApprovalStatus, ApprovalView } from '@/api/schemas';
import { useAuth, useOperationAccess } from '@/auth';
import {
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FieldErrors,
  LoadMore,
  Page,
  PageHeader,
  Select,
  type TabItem,
  TabPanel,
  Tabs,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { APPROVAL_KINDS, APPROVAL_STATUSES, HAND_FILED_KINDS } from './catalog';
import { useApprovals, useCreateApproval } from './data';
import { AdminNav, ApprovalStatusBadge, APPROVAL_STATUS_LABEL, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';
import { approvalKindLabel } from '@/components/approval';

export type InboxView = 'awaiting' | 'mine' | 'all';
const VIEWS: readonly InboxView[] = ['awaiting', 'mine', 'all'];

/** The filter of an inbox view, built with the grammar's quoting (never by concatenation). */
export function inboxQuery(
  view: InboxView,
  me: string | null,
  status: string,
  kind: string,
): string {
  const parts: string[] = [];
  const who = me ? quoteValue(me) : null;
  if (view === 'awaiting') {
    parts.push('status:pending');
    if (who) parts.push(`NOT requested_by:${who}`);
  }
  if (view === 'mine' && who) parts.push(`requested_by:${who}`);
  if (status && view !== 'awaiting') parts.push(`status:${quoteValue(status)}`);
  if (kind) parts.push(`kind:${quoteValue(kind)}`);
  return parts.join(' AND ');
}

function columns(now: number): ColumnDef<ApprovalView>[] {
  return [
    {
      id: 'status',
      header: 'Status',
      value: (a) => a.effective_status,
      cell: (a) => <ApprovalStatusBadge status={a.effective_status} />,
      width: 110,
    },
    {
      id: 'kind',
      header: 'Change',
      value: (a) => approvalKindLabel(a.kind),
      width: 220,
    },
    { id: 'summary', header: 'Summary', value: (a) => a.summary, width: 320 },
    { id: 'reason', header: 'Reason', value: (a) => a.reason, width: 260 },
    { id: 'requested_by', header: 'Requested by', value: (a) => a.requested_by, width: 160 },
    {
      id: 'requested_at',
      header: 'Requested',
      value: (a) => a.requested_at,
      cell: (a) => formatTimestamp(a.requested_at),
      width: 170,
      sortDescFirst: true,
    },
    {
      id: 'expires_at',
      header: 'Expires',
      value: (a) => a.expires_at,
      cell: (a) => formatRelative(a.expires_at, now),
      width: 130,
    },
    {
      id: 'object_id',
      header: 'Object',
      value: (a) => a.object_id,
      cell: (a) => <Mono>{a.object_id}</Mono>,
      width: 260,
      defaultHidden: true,
    },
  ];
}

const VIEW_LABEL: Record<InboxView, string> = {
  awaiting: 'Awaiting my decision',
  mine: 'My requests',
  all: 'All requests',
};

/**
 * The approvals inbox (docs/05 §4: making the platform more exposed takes two people): requests
 * awaiting the caller's decision, the caller's own requests, and every request. View, status and
 * kind live in the URL.
 */
export function ApprovalsPage() {
  const { identity } = useAuth();
  const me = identity?.id ?? null;
  const { now } = useTimeRange();
  const navigate = useNavigate();
  const [viewRaw, setView] = useSearchParamState('view', 'awaiting', { replace: false });
  const view: InboxView = (VIEWS as readonly string[]).includes(viewRaw)
    ? (viewRaw as InboxView)
    : 'awaiting';
  const [status] = useSearchParamState('status', '');
  const [kind] = useSearchParamState('kind', '');
  const set = useSetSearchParams();
  const canList = useOperationAccess('listApprovals');
  const canCreate = useOperationAccess('createApproval');
  const [creating, setCreating] = useState(false);

  const q = inboxQuery(view, me, status, kind);
  const list = useApprovals({ q }, canList.allowed);
  const cols = useMemo(() => columns(now), [now]);

  const tabs: TabItem<InboxView>[] = VIEWS.map((v) => ({ id: v, label: VIEW_LABEL[v] }));

  return (
    <Page>
      <PageHeader
        title="Approvals"
        description="Changes that take two people. One person requests, a different person approves, then the requester or the approver executes it once, before it expires."
        breadcrumbs={[{ label: 'Administration', to: '/admin' }, { label: 'Approvals' }]}
        actions={
          <Button
            icon={<Plus size={14} aria-hidden="true" />}
            disabled={!canCreate.allowed}
            title={canCreate.allowed ? undefined : canCreate.reason}
            onClick={() => setCreating(true)}
          >
            New request
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listApprovals">
        <Tabs
          label="Approval views"
          idPrefix="approvals"
          tabs={tabs}
          value={view}
          onChange={setView}
        />
        <TabPanel idPrefix="approvals" tabId={view}>
          <div className={styles.stack}>
            <div className={styles.toolbar}>
              {view !== 'awaiting' && (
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
              )}
              <Field label="Kind">
                <Select
                  value={kind}
                  onChange={(v) => set({ kind: v || null })}
                  options={[
                    { value: '', label: 'Any kind' },
                    ...APPROVAL_KINDS.map((k) => ({ value: k, label: approvalKindLabel(k) })),
                  ]}
                />
              </Field>
            </div>
            {view === 'awaiting' && (
              <p className={styles.muted}>
                Pending requests filed by someone else. Requests past their expiry read “Expired”
                and can no longer be approved.
              </p>
            )}
            {list.isError && list.rows.length === 0 ? (
              <ErrorState error={list.error} onRetry={() => void list.refetch()} />
            ) : (
              <>
                <DataTable
                  label={VIEW_LABEL[view]}
                  rows={list.rows}
                  columns={cols}
                  rowKey={(a) => a.id}
                  stateKey="ap"
                  defaultSort={{ id: 'requested_at', desc: true }}
                  loading={list.isPending}
                  onRowActivate={(a) => navigate(paths.approval(a.id))}
                  rowTone={(a) => (a.effective_status === 'failed' ? 'danger' : null)}
                  height={420}
                  exportName="approvals"
                  emptyState={
                    <EmptyState
                      compact
                      title={view === 'awaiting' ? 'Nothing awaits your decision' : 'No requests'}
                      description="Requests appear here when someone asks for a two-person change."
                    />
                  }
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
        </TabPanel>
      </Gate>
      {creating && (
        <NewApprovalDialog
          onClose={() => setCreating(false)}
          onCreated={(id) => navigate(paths.approval(id))}
        />
      )}
    </Page>
  );
}

const TTL_HOURS_MAX = 168;

/**
 * Files a request by hand (the module pages that need one file it themselves): kind, object,
 * the change as JSON, reason and lifetime.
 */
function NewApprovalDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const create = useCreateApproval();
  const toast = useToast();
  const [kind, setKind] = useState<(typeof HAND_FILED_KINDS)[number]>('decoy.exposure');
  const [objectId, setObjectId] = useState('');
  const [change, setChange] = useState('{\n  "exposure": "external_unattributed"\n}');
  const [reason, setReason] = useState('');
  const [ttl, setTtl] = useState('24');

  let parsed: Record<string, unknown> | null = null;
  let jsonError = '';
  try {
    const v: unknown = JSON.parse(change || '{}');
    if (typeof v === 'object' && v !== null && !Array.isArray(v))
      parsed = v as Record<string, unknown>;
    else jsonError = 'A JSON object';
  } catch {
    jsonError = 'Not valid JSON';
  }
  const hours = Number.parseInt(ttl, 10);
  const ttlOk = Number.isInteger(hours) && hours >= 1 && hours <= TTL_HOURS_MAX;
  const ok = !!parsed && objectId.trim() !== '' && reason.trim() !== '' && ttlOk;
  const fieldErrors =
    isApiError(create.error) && create.error.fieldErrors.length > 0 ? create.error.fieldErrors : [];

  const submit = async () => {
    if (!ok || !parsed) return;
    try {
      const r = await create.run({
        kind,
        object_id: objectId.trim(),
        change: parsed,
        reason: reason.trim(),
        ttl_seconds: hours * 3600,
      });
      toast.show({
        title: 'Request filed',
        description: 'A second person must approve it.',
        tone: 'success',
      });
      onCreated(r.body.id);
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Request a two-person change"
      description="The change is validated against the object now and bound to its current revision. If the object changes before execution, the request fails and nothing is applied."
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
            File request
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
        <Field label="Kind">
          <Select
            value={kind}
            onChange={(v) => setKind(v)}
            options={HAND_FILED_KINDS.map((k) => ({ value: k, label: approvalKindLabel(k) }))}
          />
        </Field>
        <Field label="Object identifier" hint="A decoy (dcy_…) or a kill switch (ksw_…).">
          <TextInput value={objectId} onChange={(e) => setObjectId(e.target.value)} mono required />
        </Field>
        <Field label="Change (JSON)" error={jsonError || undefined}>
          <Textarea value={change} onChange={(e) => setChange(e.target.value)} rows={4} />
        </Field>
        <Field label="Reason" hint="1 to 1000 characters, recorded in the audit log.">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            maxLength={1000}
            required
          />
        </Field>
        <Field
          label="Lifetime (hours)"
          hint={`1 to ${TTL_HOURS_MAX} hours; approval and execution must happen before.`}
          error={ttlOk ? undefined : `Between 1 and ${TTL_HOURS_MAX}`}
        >
          <TextInput
            type="number"
            min={1}
            max={TTL_HOURS_MAX}
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
          />
        </Field>
        {create.error && fieldErrors.length === 0 && (
          <p className={styles.errors} role="alert">
            {create.error.detail ?? create.error.message}
          </p>
        )}
        <FieldErrors errors={fieldErrors} />
      </form>
    </Dialog>
  );
}
