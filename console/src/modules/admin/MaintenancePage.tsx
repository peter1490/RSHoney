import { useState, type FormEvent } from 'react';
import type { QuarantineView, ResealReport, RollupRebuild } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  SkeletonText,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';
import { formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { QUARANTINE_SHOWN, useQuarantines, useRebuildRollups, useResealSecrets } from './data';
import { AdminNav, Mono, styles } from './ui';

/** Widest roll-up rebuild the API accepts, in days. */
const MAX_REBUILD_DAYS = 31;
const DAY = 86_400_000;

const COLUMNS: ColumnDef<QuarantineView>[] = [
  {
    id: 'quarantined_at',
    header: 'Quarantined',
    value: (q) => q.quarantined_at,
    cell: (q) => formatTimestamp(q.quarantined_at),
    width: 170,
    sortDescFirst: true,
  },
  { id: 'code', header: 'Reason code', value: (q) => q.code, width: 170 },
  { id: 'stage', header: 'Stage', value: (q) => q.stage, width: 110 },
  { id: 'detail', header: 'Detail', value: (q) => q.detail, width: 320 },
  { id: 'producer', header: 'Producer', value: (q) => q.producer ?? '', width: 150 },
  { id: 'subject', header: 'Subject', value: (q) => q.subject ?? '', width: 180 },
  {
    id: 'position',
    header: 'Position',
    value: (q) =>
      q.stream ? `${q.stream}${q.stream_sequence == null ? '' : ` #${q.stream_sequence}`}` : '',
    width: 150,
  },
  { id: 'size', header: 'Bytes', value: (q) => q.payload_len, width: 80, align: 'end' },
  {
    id: 'sha256',
    header: 'Payload SHA-256',
    value: (q) => q.payload_sha256,
    cell: (q) => <Mono>{q.payload_sha256}</Mono>,
    width: 300,
  },
];

/**
 * Pipeline and key maintenance (`admin.manage`): what the pipeline set aside, recomputing the
 * roll-ups and sealing stored secrets under the current key.
 */
export function MaintenancePage() {
  return (
    <Page>
      <PageHeader
        title="Maintenance"
        description="Events the pipeline set aside, a rebuild of the events store’s roll-ups, and stored secrets after a key rotation. Rebuilds and re-sealing are written to the audit log."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Maintenance' }]}
      />
      <AdminNav />
      <Gate operation="listQuarantines">
        <div className={styles.stack}>
          <Quarantines />
          <Rebuild />
          <Reseal />
        </div>
      </Gate>
    </Page>
  );
}

function Quarantines() {
  const [code, setCode] = useSearchParamState('code', '');
  const report = useQuarantines(code);
  const codes = report.data?.codes ?? [];
  const items = report.data?.items ?? [];
  return (
    <Card title="Quarantined events">
      {report.isError ? (
        <ErrorState compact error={report.error} onRetry={() => void report.refetch()} />
      ) : report.isPending ? (
        <SkeletonText lines={4} />
      ) : codes.length === 0 ? (
        <EmptyState compact title="Nothing is in quarantine" />
      ) : (
        <div className={styles.stack}>
          <div role="group" aria-label="Reason codes" className={styles.row}>
            <Button
              size="sm"
              variant={code ? 'ghost' : 'secondary'}
              aria-pressed={!code}
              onClick={() => setCode('')}
            >
              All reasons
            </Button>
            {codes.map((c) => (
              <Button
                key={c.code}
                size="sm"
                variant={code === c.code ? 'secondary' : 'ghost'}
                aria-pressed={code === c.code}
                onClick={() => setCode(c.code)}
              >
                {c.code} ({c.count})
              </Button>
            ))}
          </div>
          <DataTable
            label="Quarantined events"
            rows={items}
            columns={COLUMNS}
            rowKey={(q) => `${q.payload_sha256} ${q.quarantined_at} ${q.stream_sequence ?? ''}`}
            stateKey="qua"
            defaultSort={{ id: 'quarantined_at', desc: true }}
            height={320}
            exportName="quarantine"
            emptyState={<EmptyState compact title="No event with this reason" />}
          />
          {items.length >= QUARANTINE_SHOWN && (
            <p className={styles.muted}>
              The newest {QUARANTINE_SHOWN} are shown; the counts above cover all of them.
            </p>
          )}
          <p className={styles.muted}>
            The payload stays in the dead-letter stream and is never served.
          </p>
        </div>
      )}
    </Card>
  );
}

/** Whole days covered by `from` (included) to `to` (excluded), or why they cannot be rebuilt. */
function span(from: string, to: string): { days: number } | { problem: string } | null {
  if (!from || !to) return null;
  const days = Math.round((Date.parse(to) - Date.parse(from)) / DAY);
  if (!Number.isFinite(days)) return { problem: 'Give two dates.' };
  if (days < 1) return { problem: 'The end must be after the first day.' };
  if (days > MAX_REBUILD_DAYS)
    return { problem: `At most ${MAX_REBUILD_DAYS} days per rebuild; this is ${days}.` };
  return { days };
}

function Rebuild() {
  const rebuild = useRebuildRollups();
  const access = useOperationAccess('rebuildRollups');
  const toast = useToast();
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [reason, setReason] = useState('');
  const [asking, setAsking] = useState(false);
  const [done, setDone] = useState<RollupRebuild | null>(null);
  const range = span(from, to);
  const ready = !!range && 'days' in range && reason.trim().length >= 3 && access.allowed;

  const ask = (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    rebuild.reset();
    setDone(null);
    setAsking(true);
  };
  const run = async () => {
    const r = await rebuild.run({
      from: `${from}T00:00:00Z`,
      to: `${to}T00:00:00Z`,
      reason: reason.trim(),
    });
    setDone(r.body);
    setAsking(false);
    toast.show({ title: 'Roll-ups rebuilt', tone: 'success' });
  };

  return (
    <Card title="Rebuild roll-ups">
      <div className={styles.stack}>
        <p className={styles.muted}>
          Recomputes the overview and the per-source, per-credential, per-user-name,
          per-vulnerability and per-session totals over whole UTC days. Use it after events were
          delivered again (they count twice until then) or when a roll-up was added later.
        </p>
        <form className={styles.form} onSubmit={ask} aria-label="Rebuild roll-ups">
          <div className={styles.formGrid}>
            <Field label="First day (UTC)">
              <TextInput type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
            </Field>
            <Field label="Until (day excluded)">
              <TextInput type="date" value={to} onChange={(e) => setTo(e.target.value)} />
            </Field>
          </div>
          <Field label="Reason" hint="3 to 1000 characters; written to the audit log">
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              maxLength={1000}
            />
          </Field>
          {range && 'problem' in range && (
            <p role="alert" className={styles.reason}>
              {range.problem}
            </p>
          )}
          <div className={styles.row}>
            <Button
              type="submit"
              disabled={!ready}
              title={access.allowed ? undefined : access.reason}
            >
              Rebuild…
            </Button>
          </div>
        </form>
        {done && (
          <div role="status" aria-label="Last rebuild">
            Rebuilt {done.days} {done.days === 1 ? 'day' : 'days'}, from{' '}
            {formatTimestamp(done.from)} to {formatTimestamp(done.to)} (excluded). Asked by{' '}
            {done.requested_by}, finished {formatTimestamp(done.completed_at)}.
          </div>
        )}
      </div>
      {asking && range && 'days' in range && (
        <ConfirmDialog
          title={`Rebuild ${range.days} ${range.days === 1 ? 'day' : 'days'} of roll-ups?`}
          description="The events themselves are not changed."
          confirmLabel="Rebuild"
          tone="primary"
          error={rebuild.error}
          busy={rebuild.isPending}
          onConfirm={run}
          onClose={() => setAsking(false)}
        />
      )}
    </Card>
  );
}

function Reseal() {
  const reseal = useResealSecrets();
  const access = useOperationAccess('resealSecrets');
  const toast = useToast();
  const [asking, setAsking] = useState(false);
  const [report, setReport] = useState<ResealReport | null>(null);
  const run = async () => {
    const r = await reseal.run();
    setReport(r.body);
    setAsking(false);
    const complete = r.body.conflicts === 0 && r.body.unreadable_count === 0;
    toast.show({
      title: complete ? 'Secrets re-sealed' : 'Re-sealing is not complete',
      tone: complete ? 'success' : 'danger',
    });
  };
  return (
    <Card title="Secrets after a key rotation">
      <div className={styles.stack}>
        <p className={styles.muted}>
          Seals honeytoken values, webhook signing secrets and integration secrets under the first
          key of the key file. No value is shown.
        </p>
        <div className={styles.row}>
          <Button
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => {
              reseal.reset();
              setReport(null);
              setAsking(true);
            }}
          >
            Re-seal secrets…
          </Button>
        </div>
        {report && <ResealResult report={report} />}
      </div>
      {asking && (
        <ConfirmDialog
          title="Seal stored secrets again?"
          description="Values sealed with an older key are sealed with the current one."
          confirmLabel="Re-seal"
          tone="primary"
          error={reseal.error}
          busy={reseal.isPending}
          onConfirm={run}
          onClose={() => setAsking(false)}
        />
      )}
    </Card>
  );
}

function ResealResult({ report }: { report: ResealReport }) {
  return (
    <div className={styles.stack} role="group" aria-label="Re-sealing result">
      <KeyValues
        items={[
          ['Sealing key', <Mono key="k">{report.sealing_key_id}</Mono>],
          ['Sealed again', report.resealed],
          ['Already current', report.current],
          ['Changed meanwhile', report.conflicts],
          ['Unreadable', report.unreadable_count],
        ]}
      />
      {report.conflicts > 0 && (
        <Banner tone="warning">
          Some values changed while they were being sealed ({report.conflicts}). Run it again.
        </Banner>
      )}
      {report.unreadable_count > 0 && (
        <Banner tone="danger">
          Some values did not open ({report.unreadable_count}): their key is not in the key file, or
          they are damaged. Keep their keys in the key file, or replace the secrets.
        </Banner>
      )}
      {report.unreadable.length > 0 && (
        <table className={styles.table} aria-label="Unreadable secrets">
          <thead>
            <tr>
              <th scope="col">Kind</th>
              <th scope="col">Identifier</th>
              <th scope="col">Key it names</th>
            </tr>
          </thead>
          <tbody>
            {report.unreadable.map((u) => (
              <tr key={`${u.kind} ${u.id}`}>
                <td>{u.kind}</td>
                <td>
                  <Mono>{u.id}</Mono>
                </td>
                <td>
                  <Mono>{u.key_id}</Mono>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {report.unreadable_count > report.unreadable.length && (
        <p className={styles.muted}>The first {report.unreadable.length} are listed.</p>
      )}
    </div>
  );
}
