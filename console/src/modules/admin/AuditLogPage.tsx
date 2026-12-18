import { Download } from 'lucide-react';
import { useMemo } from 'react';
import { useNavigate } from 'react-router';
import { isApiError, useApiQuery } from '@/api';
import type { AuditOutcome, AuditRecord } from '@/api/schemas';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  type BadgeTone,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  MenuButton,
  Page,
  PageHeader,
  Select,
  useToast,
} from '@/components';
import { DataTable, QueryBar, type ColumnDef } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import type { FieldDescriptor } from '@/lib/query';
import { AUDIT_OUTCOMES } from './catalog';
import { useAuditExport, useAuditRecords, type ListArgs } from './data';
import { AdminNav, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

const OUTCOME_TONE: Record<AuditOutcome, BadgeTone> = {
  success: 'success',
  denied: 'warning',
  failed: 'danger',
};

export function OutcomeBadge({ outcome }: { outcome: AuditOutcome }) {
  return <Badge tone={OUTCOME_TONE[outcome]}>{outcome}</Badge>;
}

const COLUMNS: ColumnDef<AuditRecord>[] = [
  { id: 'seq', header: 'Seq', value: (r) => r.seq, width: 80, align: 'end', sortDescFirst: true },
  {
    id: 'at',
    header: 'Time (UTC)',
    value: (r) => r.at,
    cell: (r) => formatTimestamp(r.at),
    width: 170,
    sortDescFirst: true,
  },
  {
    id: 'actor',
    header: 'Actor',
    value: (r) => r.actor.name ?? r.actor.id,
    cell: (r) => (
      <span title={r.actor.id}>
        {r.actor.name ?? r.actor.id}
        {r.actor.kind !== 'user' && <span className={styles.muted}> ({r.actor.kind})</span>}
      </span>
    ),
    width: 180,
  },
  { id: 'action', header: 'Action', value: (r) => r.action, width: 180 },
  {
    id: 'outcome',
    header: 'Outcome',
    value: (r) => r.outcome,
    cell: (r) => <OutcomeBadge outcome={r.outcome} />,
    width: 100,
  },
  {
    id: 'permission',
    header: 'Permission',
    value: (r) => (r.permission ? `${r.permission}${r.mode ? ` (${r.mode})` : ''}` : null),
    width: 220,
  },
  {
    id: 'object',
    header: 'Object',
    value: (r) => (r.object ? `${r.object.kind} ${r.object.id}` : null),
    cell: (r) => (r.object ? <Mono>{`${r.object.kind} ${r.object.id}`}</Mono> : '—'),
    width: 280,
  },
  { id: 'status', header: 'Status', value: (r) => r.status ?? null, width: 80, align: 'end' },
  { id: 'route', header: 'Route', value: (r) => r.route, width: 260, defaultHidden: true },
  {
    id: 'source',
    header: 'Source',
    value: (r) => r.source ?? null,
    width: 140,
    defaultHidden: true,
  },
  {
    id: 'hash',
    header: 'Hash',
    value: (r) => r.hash,
    cell: (r) => <Mono>{r.hash}</Mono>,
    width: 200,
    defaultHidden: true,
  },
];

/**
 * The audit log: every action with its actor, permission, mode and outcome. The filter, the
 * outcome and the time range live in the URL; exports of every matching record go through the
 * API (and are themselves audited).
 */
export function AuditLogPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const { range } = useTimeRange();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [outcome] = useSearchParamState('outcome', '');
  const set = useSetSearchParams();
  const access = useOperationAccess('listAuditRecords');
  const catalog = useApiQuery(
    'getListFields',
    { path: { operation_id: 'listAuditRecords' } },
    { staleTime: Infinity, enabled: access.allowed },
  );
  const fields = useMemo<FieldDescriptor[]>(
    () =>
      (catalog.data?.fields ?? []).map((f) => ({
        name: f.name,
        type: f.type,
        description: f.description,
        ...(f.values ? { values: f.values } : {}),
      })),
    [catalog.data],
  );
  const args = useMemo<ListArgs>(() => {
    const parts = [query && (outcome ? `(${query})` : query), outcome && `outcome:${outcome}`];
    return { q: parts.filter(Boolean).join(' AND '), range };
  }, [query, outcome, range]);
  const list = useAuditRecords(args, access.allowed);
  const runExport = useAuditExport();
  const filterErrors =
    isApiError(list.error) && list.error.code === 'invalid_filter' ? list.error.fieldErrors : [];

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(args, format);
    } catch (err) {
      toast.show({
        title: 'Export failed',
        description: err instanceof Error ? err.message : undefined,
        tone: 'danger',
      });
    }
  };

  return (
    <Page>
      <PageHeader
        title="Audit log"
        description="Every action of every person, key and node: the permission used and how it was held, the object, the outcome. Records are chained by hash."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Audit log' }]}
      />
      <AdminNav />
      <Gate operation="listAuditRecords">
        <div className={styles.stack}>
          <QueryBar
            value={query}
            onSubmit={setQuery}
            fields={fields}
            busy={list.isFetching}
            label="Audit query"
            placeholder="e.g. actor_kind:api_key outcome:denied action:createApiKey"
          />
          {filterErrors.length > 0 && (
            <ul className={styles.errors} role="alert" aria-label="Query errors">
              {filterErrors.map((e, i) => (
                <li key={i}>{e.message}</li>
              ))}
            </ul>
          )}
          <div className={styles.toolbar}>
            <Field label="Outcome">
              <Select
                value={outcome}
                onChange={(v) => set({ outcome: v || null }, false)}
                options={[
                  { value: '', label: 'Any outcome' },
                  ...AUDIT_OUTCOMES.map((o) => ({ value: o, label: o })),
                ]}
              />
            </Field>
          </div>
          {list.isError && list.rows.length === 0 && filterErrors.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Audit records"
                rows={list.rows}
                columns={COLUMNS}
                rowKey={(r) => r.id}
                stateKey="audit"
                defaultSort={{ id: 'seq', desc: true }}
                loading={list.isPending}
                onRowActivate={(r) => navigate(paths.auditRecord(r.id))}
                rowTone={(r) =>
                  r.outcome === 'failed' ? 'danger' : r.outcome === 'denied' ? 'warning' : null
                }
                height={520}
                exportMenu={
                  <MenuButton
                    label="Export"
                    icon={<Download size={14} aria-hidden="true" />}
                    size="sm"
                    align="end"
                    items={[
                      {
                        type: 'heading',
                        id: 'h',
                        label: 'Every matching record (through the API)',
                      },
                      { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                      { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                    ]}
                  />
                }
                emptyState={<EmptyState compact title="No records match" />}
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
    </Page>
  );
}
