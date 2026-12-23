import { Ban, X } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { usePermission } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  IconButton,
  KeyValues,
  SkeletonText,
  useToast,
} from '@/components';
import { LAB_KIND_LABEL, labJobStanding, labPresenceText } from '@/domain/lab';
import {
  DataTable,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { useCancelLabJob, useLabJob, useLabJobs, useStudioFields } from './data';
import styles from './profiles.module.css';

const JOB_SORT: SortState = { id: 'queued_at', desc: true };

function nameOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(0, at);
}

function versionOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(at + 1);
}

/** What a job is about, in one line. */
export function jobSubject(spec: S.LabJobSpec): string {
  switch (spec.kind) {
    case 'miss_replay':
      return `${spec.profile} · miss ${spec.miss}`;
    case 'session_replay':
      return `session ${spec.session}`;
    case 'score':
      return spec.profile;
    case 'drift':
      return `${spec.profile}${spec.reference ? ` against ${spec.reference}` : ''}`;
  }
}

function jobColumns(now: number): readonly ColumnDef<S.LabJobView>[] {
  return [
    {
      id: 'queued_at',
      header: 'Queued (UTC)',
      value: (j) => j.queued_at,
      cell: (j) => <span className="num">{formatTimestamp(j.queued_at)}</span>,
      sortDescFirst: true,
      width: 170,
    },
    {
      id: 'kind',
      header: 'Job',
      value: (j) => LAB_KIND_LABEL[j.kind],
      sortable: false,
      width: 150,
    },
    {
      id: 'about',
      header: 'About',
      value: (j) => jobSubject(j.spec),
      cell: (j) => <span className="mono">{jobSubject(j.spec)}</span>,
      sortable: false,
      width: 340,
    },
    {
      id: 'state',
      header: 'State',
      value: (j) => labJobStanding(j, now).label,
      cell: (j) => {
        const s = labJobStanding(j, now);
        return <Badge tone={s.tone}>{s.label}</Badge>;
      },
      width: 170,
    },
    {
      id: 'attempts',
      header: 'Tries',
      value: (j) => j.attempts,
      align: 'end',
      width: 80,
      sortable: false,
    },
    { id: 'queued_by', header: 'Asked by', value: (j) => j.queued_by, sortable: false },
    {
      id: 'worker',
      header: 'Worker',
      value: (j) => j.worker?.name ?? '—',
      sortable: false,
      width: 160,
    },
  ];
}

/** Where what a job reported is read. */
function ResultLink({ job }: { job: S.LabJobView }) {
  const spec = job.spec;
  switch (spec.kind) {
    case 'miss_replay':
      return (
        <Link to={paths.profileMisses(undefined, spec.miss)}>
          The miss and how its replay ended
        </Link>
      );
    case 'session_replay':
      return (
        <Link to={paths.session(spec.session, 'lab')}>The session and how its replay ended</Link>
      );
    case 'score':
      return (
        <Link to={paths.profile(nameOf(spec.profile), 'scorecard', versionOf(spec.profile))}>
          The scorecard of {spec.profile}
        </Link>
      );
    case 'drift':
      return (
        <Link to={paths.profile(nameOf(spec.profile), 'scorecard', versionOf(spec.profile))}>
          The drift check of {spec.profile}
        </Link>
      );
  }
}

/** Ends a waiting or held job, when the signed-in person may ask for that kind of job. */
function CancelJob({ job, onStale }: { job: S.LabJobView; onStale: () => void }) {
  const manage = usePermission('deception.manage');
  const cases = usePermission('cases.write');
  const cancel = useCancelLabJob();
  const toast = useToast();
  const [asking, setAsking] = useState(false);
  const allowed = manage.allowed || (job.kind === 'session_replay' && cases.allowed);
  return (
    <>
      <Button
        variant="danger"
        icon={<Ban size={14} aria-hidden="true" />}
        disabled={!allowed}
        title={allowed ? undefined : manage.reason}
        onClick={() => {
          cancel.reset();
          setAsking(true);
        }}
      >
        Cancel job
      </Button>
      {asking && (
        <ConfirmDialog
          title={`Cancel lab job ${job.id}?`}
          description="It ends as failed, and what waits for it says it was cancelled. A worker holding it loses its lease."
          confirmLabel="Cancel the job"
          busy={cancel.isPending}
          error={cancel.error}
          onClose={() => setAsking(false)}
          onConfirm={async () => {
            try {
              await cancel.mutateAsync({ path: { id: job.id } });
              setAsking(false);
              toast.show({ title: `Lab job ${job.id} cancelled`, tone: 'success' });
            } catch (e) {
              // A job that ended or reported meanwhile is read again, so the page shows it;
              // other failures stay in the dialog.
              if (!isApiError(e) || e.status !== 409) return;
              setAsking(false);
              toast.show({
                title: `Lab job ${job.id} not cancelled`,
                description: e.detail ?? e.title,
                tone: 'danger',
              });
              onStale();
            }
          }}
        />
      )}
    </>
  );
}

/** One job: who holds it, why it waits or failed, what it was measured against. */
function LabJobDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useLabJob(id);
  const now = useNowTicking();
  const job = q.job;
  const title = `Lab job ${id}`;
  const close = (
    <IconButton
      label="Close the job panel"
      icon={<X size={14} aria-hidden="true" />}
      onClick={onClose}
      size="sm"
    />
  );
  if (q.isPending)
    return (
      <Card title={title} actions={close}>
        <SkeletonText lines={5} />
      </Card>
    );
  if (q.isError)
    return (
      <Card title={title} actions={close}>
        <ErrorState error={q.error} onRetry={() => void q.refetch()} compact />
      </Card>
    );
  if (!job)
    return (
      <Card title={title} actions={close}>
        <p className={styles.muted}>No lab job with this identifier.</p>
      </Card>
    );
  const standing = labJobStanding(job, now);
  const pending = job.state === 'queued' || job.state === 'leased';
  const presence = pending ? labPresenceText(job.lab, now) : null;
  const provenance = job.provenance;
  const notStored = job.sets_not_stored ?? [];
  return (
    <Card
      title={title}
      subtitle={
        <span className={styles.row}>
          <Badge tone={standing.tone}>{standing.label}</Badge>
          <span>{LAB_KIND_LABEL[job.kind]}</span>
        </span>
      }
      actions={close}
    >
      <div className={styles.panel}>
        {presence && <p className={styles.notice}>{presence}</p>}
        {notStored.length > 0 && (
          <Banner tone="warning" label="Probe sets not stored">
            The worker published {notStored.join(', ')} and the server did not store{' '}
            {notStored.length === 1 ? 'it' : 'them'}: there is no room (delete some probe sets), or
            the version already holds other content (the set needs a new version).
          </Banner>
        )}
        <KeyValues
          label="Lab job"
          items={[
            ['About', <span className="mono">{jobSubject(job.spec)}</span>],
            ['Asked', `${formatTimestamp(job.queued_at)} by ${job.queued_by}`],
            ['Tries', formatInt(job.attempts)],
            ...(standing.detail ? [['Now', standing.detail] as const] : []),
            ...(job.worker
              ? [
                  [
                    'Worker',
                    <span>
                      {job.worker.name} <span className="mono">({job.worker.id})</span>
                    </span>,
                  ] as const,
                ]
              : []),
            ...(job.started_at ? [['Started', formatTimestamp(job.started_at)] as const] : []),
            ...(job.finished_at ? [['Ended', formatTimestamp(job.finished_at)] as const] : []),
            ...(job.detail
              ? [[job.state === 'failed' ? 'Why it failed' : 'Lab note', job.detail] as const]
              : []),
            ...(provenance
              ? [
                  [
                    'Measured against',
                    <span>
                      <span className="mono">{provenance.reference}</span>, image{' '}
                      <span className="mono">{provenance.image}</span>{' '}
                      <span className="mono">{provenance.image_digest}</span>
                    </span>,
                  ] as const,
                  [
                    'Probe sets',
                    provenance.corpora.length === 0 ? (
                      'None'
                    ) : (
                      <span className="mono">
                        {provenance.corpora.map((c) => `${c.set}@${c.version}`).join(', ')}
                      </span>
                    ),
                  ] as const,
                ]
              : []),
          ]}
        />
        {job.state === 'done' && (
          <p>
            <ResultLink job={job} />
          </p>
        )}
        {pending && (
          <div className={styles.row}>
            <CancelJob job={job} onStale={() => void q.refetch()} />
          </div>
        )}
      </div>
    </Card>
  );
}

/**
 * The fidelity lab's queue (docs/02): every job asked for, waiting, held, done or failed. The
 * lab worker connects out to the server and takes jobs; the server never connects to the lab,
 * so a job nobody has taken is waiting, not running.
 */
export function LabJobsView() {
  const [q, setQ] = useSearchParamState('jq', '', { replace: false });
  const [selected, setSelected] = useSearchParamState('job', '', { replace: false });
  const now = useNowTicking();
  const columns = jobColumns(now);
  const { sort } = useTableUrlState('j', columns, JOB_SORT);
  const fields = useStudioFields('listLabJobs');
  const list = useLabJobs({ q, sort: formatSortParam(sort) ?? undefined });
  const errors =
    isApiError(list.error) && list.error.code === 'invalid_filter' ? list.error.fieldErrors : [];
  const open = list.rows.filter((j) => j.state === 'queued' || j.state === 'leased');
  const presence = labPresenceText(list.rows[0]?.lab, now);

  return (
    <div className={styles.panel}>
      <p className={styles.muted}>
        Replays of misses and sessions, fidelity scores and drift checks asked of the lab. A lab
        worker takes one job at a time; a job nobody finishes within 7 days fails.
      </p>
      {presence && (
        <Banner
          tone={!list.rows[0]?.lab.worker_last_seen && open.length > 0 ? 'warning' : 'info'}
          label="Lab worker"
        >
          {presence}
        </Banner>
      )}
      <div className={styles.controls}>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="Job query"
          placeholder="e.g. state:queued kind:score"
        />
        {errors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Job query errors">
            {errors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
      </div>
      {list.isError && list.rows.length === 0 && errors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Lab jobs"
            rows={list.rows}
            columns={columns}
            rowKey={(j) => j.id}
            stateKey="j"
            defaultSort={JOB_SORT}
            manualSort
            loading={list.isPending}
            currentRowKey={selected || null}
            onRowActivate={(j) => setSelected(j.id)}
            rowTone={(j) => (j.state === 'failed' ? 'danger' : null)}
            height={360}
            countSuffix={
              list.total !== null && list.total > list.rows.length
                ? ` of ${formatInt(list.total)}`
                : null
            }
            emptyState={<EmptyState title="No lab job matches" />}
          />
          {list.hasNextPage && (
            <div className={styles.rowEnd}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more jobs
              </Button>
            </div>
          )}
        </>
      )}
      {selected && <LabJobDetail id={selected} onClose={() => setSelected('')} />}
    </div>
  );
}
