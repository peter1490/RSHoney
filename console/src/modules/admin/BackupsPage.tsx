import { DatabaseBackup } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { isAccepted, useNotConfigured } from '@/api';
import type { BackupScope, BackupView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  NotConfiguredNotice,
  Button,
  Card,
  describeError,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  KeyValues,
  LoadMore,
  Page,
  PageHeader,
  Select,
  SkeletonText,
  TextInput,
  useToast,
  When,
  failureTitle,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { useNowTicking } from '@/app/time';
import { formatCompact, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { BACKUP_SCOPES } from './catalog';
import { useBackup, useBackups, useStartBackup } from './data';
import { AdminNav, BackupStateBadge, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

export const SCOPE_LABEL: Record<BackupScope, string> = {
  full: 'Everything',
  state_store: 'State store',
  configuration: 'Configuration',
  audit_log: 'Audit log',
};

const COLUMNS: ColumnDef<BackupView>[] = [
  {
    id: 'requested_at',
    header: 'Requested',
    value: (b) => b.requested_at,
    cell: (b) => formatTimestamp(b.requested_at),
    width: 170,
    sortDescFirst: true,
  },
  { id: 'scope', header: 'Scope', value: (b) => SCOPE_LABEL[b.scope], width: 130 },
  {
    id: 'state',
    header: 'State',
    value: (b) => b.progress.state,
    cell: (b) => <BackupStateBadge state={b.progress.state} />,
    width: 110,
  },
  {
    id: 'size',
    header: 'Size',
    value: (b) => b.progress.size_bytes ?? null,
    cell: (b) => (b.progress.size_bytes ? `${formatCompact(b.progress.size_bytes)}B` : '—'),
    width: 90,
    align: 'end',
  },
  { id: 'requested_by', header: 'Requested by', value: (b) => b.requested_by, width: 160 },
  { id: 'note', header: 'Note', value: (b) => b.note ?? '', width: 260 },
];

/** Backups: the list (state filter in the URL), start one (202), open one. */
export function BackupsPage() {
  const navigate = useNavigate();
  const [state] = useSearchParamState('state', '');
  const set = useSetSearchParams();
  const canStart = useOperationAccess('startBackup');
  const [starting, setStarting] = useState(false);
  const list = useBackups({ q: state ? `state:${quoteValue(state)}` : '' });

  return (
    <Page>
      <PageHeader
        title="Backups"
        description="Backups run in the background, one at a time. Starting one answers at once with its record; open it later to see how it ended."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Backups' }]}
        actions={
          <Button
            icon={<DatabaseBackup size={14} aria-hidden="true" />}
            disabled={!canStart.allowed}
            title={canStart.allowed ? undefined : canStart.reason}
            onClick={() => setStarting(true)}
          >
            Start backup
          </Button>
        }
      />
      <AdminNav />
      <Gate operation="listBackups">
        <div className={styles.stack}>
          <NotConfiguredNotice operation="startBackup" />
          <div className={styles.toolbar}>
            <Field label="State">
              <Select
                value={state}
                onChange={(v) => set({ state: v || null })}
                options={[
                  { value: '', label: 'Any state' },
                  { value: 'queued', label: 'Queued' },
                  { value: 'running', label: 'Running' },
                  { value: 'succeeded', label: 'Succeeded' },
                  { value: 'failed', label: 'Failed' },
                ]}
              />
            </Field>
          </div>
          {list.isError && list.rows.length === 0 ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} />
          ) : (
            <>
              <DataTable
                label="Backups"
                rows={list.rows}
                columns={COLUMNS}
                rowKey={(b) => b.id}
                stateKey="bak"
                defaultSort={{ id: 'requested_at', desc: true }}
                loading={list.isPending}
                onRowActivate={(b) => navigate(paths.backup(b.id))}
                rowTone={(b) => (b.progress.state === 'failed' ? 'danger' : null)}
                height={320}
                exportName="backups"
                emptyState={<EmptyState compact title="No backups" />}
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
      {starting && (
        <StartBackupDialog
          onClose={() => setStarting(false)}
          onStarted={(id) => navigate(paths.backup(id))}
        />
      )}
    </Page>
  );
}

function StartBackupDialog({
  onClose,
  onStarted,
}: {
  onClose: () => void;
  onStarted: (id: string) => void;
}) {
  const start = useStartBackup();
  const missing = useNotConfigured('startBackup');
  const toast = useToast();
  const [scope, setScope] = useState<BackupScope>('full');
  const [note, setNote] = useState('');
  const submit = async () => {
    try {
      const r = await start.run({ scope, note: note.trim() || null });
      toast.show({
        title: isAccepted(r) ? 'Backup queued' : 'Backup started',
        description: `It runs in the background (${r.body.progress.state}). Open it later to see how it ended.`,
        tone: 'info',
      });
      onStarted(r.body.id);
    } catch (err) {
      toast.show({
        title: failureTitle(err, 'Backup not started', 'Backup: outcome unknown'),
        description: describeError(err),
        tone: 'danger',
      });
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title="Start a backup"
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!!missing}
            title={missing?.detail}
            loading={start.isPending}
            onClick={() => void submit()}
          >
            Start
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
        <Field label="Scope">
          <Select
            value={scope}
            onChange={setScope}
            options={BACKUP_SCOPES.map((s) => ({ value: s, label: SCOPE_LABEL[s] }))}
          />
        </Field>
        <Field label="Note">
          <TextInput value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
        </Field>
        <NotConfiguredNotice operation="startBackup" />
      </form>
    </Dialog>
  );
}

/** One backup: scope, state, where it was written and its digest, as the API reports them. */
export function BackupPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getBackup">
        <BackupBody id={id} />
      </Gate>
    </Page>
  );
}

function BackupBody({ id }: { id: string }) {
  const now = useNowTicking();
  const q = useBackup(id);
  const b = q.data;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!b)
    return (
      <div aria-busy="true" aria-label="Loading backup">
        <SkeletonText lines={6} lineHeight={16} />
      </div>
    );
  const p = b.progress;
  return (
    <>
      <PageHeader
        title={`Backup: ${SCOPE_LABEL[b.scope]}`}
        meta={<BackupStateBadge state={p.state} />}
        description={b.note ?? undefined}
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'Backups', to: paths.backups },
          { label: b.id },
        ]}
        actions={
          <Button size="sm" onClick={() => void q.refetch()} loading={q.isFetching}>
            Refresh
          </Button>
        }
      />
      <AdminNav />
      <Card title="Backup">
        <KeyValues
          items={[
            ['Scope', SCOPE_LABEL[b.scope]],
            ['State', p.state],
            ['Requested', <When key="r" at={b.requested_at} now={now} />],
            ['Requested by', b.requested_by],
            ['Last update', <When key="u" at={b.updated_at} now={now} />],
            ['Location', p.location ? <Mono key="l">{p.location}</Mono> : '—'],
            ['SHA-256', p.sha256 ? <Mono key="s">{p.sha256}</Mono> : '—'],
            [
              'Size',
              p.size_bytes ? `${formatCompact(p.size_bytes)}B (${p.size_bytes} bytes)` : '—',
            ],
            ['Failure', p.failure ?? '—'],
            ['Identifier', <Mono key="i">{b.id}</Mono>],
          ]}
        />
      </Card>
    </>
  );
}
