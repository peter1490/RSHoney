import { FlaskConical, X, CheckCircle2 } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  Dialog,
  ErrorState,
  Field,
  IconButton,
  Select,
  SkeletonText,
  Textarea,
  TextInput,
  describeError,
  failureTitle,
  NotConfiguredNotice,
} from '@/components';
import { labPresenceText } from '@/domain/lab';
import { EntityLink } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { BasisBadge, MissStatusBadge, RESOLUTION_LABEL } from './badges';
import { MISS_RESOLUTIONS } from './catalog';
import { useCloseMiss, useMiss, useProfileSummary, useReplayMiss } from './data';
import styles from './profiles.module.css';
import { paths } from '@/app/paths';

const REFERENCE = /^[a-z0-9._-]{1,64}$/;

function nameOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(0, at);
}

function fieldError(err: unknown, field: string): string | undefined {
  if (!isApiError(err)) return undefined;
  return err.fieldErrors.find((f) => f.field === field)?.message;
}

const NOT_REPLAYABLE: Record<S.NotReplayable, string> = {
  rebuilt: 'The kept request was rebuilt (HTTP/2), not the client’s bytes: it cannot be replayed',
  cut: 'The kept request was cut: it cannot be replayed',
  not_kept: 'No complete request was kept: it cannot be replayed',
};

/** The 202 record of a replay, as the API returned it. */
function ReplayRecord({ result }: { result: S.ReplayAccepted }) {
  const now = useNowTicking();
  return (
    <p className={styles.notice} role="status" aria-label="Queued replay">
      Replay queued: <Link to={paths.labJobs(result.job.id)}>job {result.job.id}</Link> (
      {result.job.state})
      {result.job.reference ? ` against the ${result.job.reference} reference` : ''}. Nothing is
      replayed yet; how the replay ended appears here when the lab reports.{' '}
      {labPresenceText(result.lab, now)}
    </p>
  );
}

function CloseDialog({
  miss,
  onClose,
  onStale,
}: {
  miss: S.MissView;
  onClose: () => void;
  /** The miss changed since it was read (412): reload it so a retry sends the new tag. */
  onStale: () => void;
}) {
  const close = useCloseMiss();
  const summary = useProfileSummary(nameOf(miss.profile));
  const [resolution, setResolution] = useState<S.MissResolution>('fixed');
  const [fixedIn, setFixedIn] = useState('');
  const [duplicateOf, setDuplicateOf] = useState('');
  const [note, setNote] = useState('');
  const versions = (summary.profile?.versions ?? []).filter((v) => v.profile !== miss.profile);
  const err = close.error;
  const ready =
    (resolution !== 'fixed' || fixedIn !== '') &&
    (resolution !== 'duplicate' || duplicateOf.trim() !== '');

  const submit = async () => {
    if (!ready) return;
    try {
      await close.mutateAsync({
        path: { id: miss.id },
        ifMatch: miss.etag,
        body: {
          resolution,
          fixed_in: resolution === 'fixed' ? fixedIn : null,
          duplicate_of: resolution === 'duplicate' ? duplicateOf.trim() : null,
          note: note.trim() || null,
        },
      });
      onClose();
    } catch (e) {
      // Shown in the dialog; a stale tag reloads the miss so the user can retry.
      if (isApiError(e) && e.isPreconditionFailed) onStale();
    }
  };

  const general =
    err && !(isApiError(err) && err.fieldErrors.length > 0 && err.code === 'validation_failed');
  return (
    <Dialog
      open
      onClose={onClose}
      title="Close this miss?"
      description="Closing records how the request is answered from now on. The decision is audited."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ready}
            loading={close.isPending}
            onClick={() => void submit()}
          >
            Close miss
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
        <Field label="Resolution" error={fieldError(err, 'resolution')}>
          <Select
            value={resolution}
            onChange={(v) => setResolution(v)}
            options={MISS_RESOLUTIONS.map((r) => ({ value: r, label: RESOLUTION_LABEL[r] }))}
          />
        </Field>
        {resolution === 'fixed' && (
          <Field
            label="Version that answers it"
            hint="A version of the same profile, other than the one that missed."
            error={fieldError(err, 'fixed_in')}
          >
            <Select
              value={fixedIn}
              onChange={(v) => setFixedIn(v)}
              options={[
                { value: '', label: 'Choose a version' },
                ...versions.map((v) => ({
                  value: v.profile,
                  label: `${v.profile}${v.channel ? ` (${v.channel})` : ' (registry only)'}`,
                })),
              ]}
            />
          </Field>
        )}
        {resolution === 'duplicate' && (
          <Field label="Miss it duplicates" error={fieldError(err, 'duplicate_of')}>
            <TextInput
              mono
              value={duplicateOf}
              onChange={(e) => setDuplicateOf(e.target.value)}
              placeholder="mis_…"
              maxLength={40}
            />
          </Field>
        )}
        <Field label="Note (optional)" error={fieldError(err, 'note')}>
          <Textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={3}
            maxLength={2000}
          />
        </Field>
        {general && (
          <p className={styles.danger} role="alert">
            {isApiError(err) && err.isPreconditionFailed
              ? 'This miss changed since it was loaded (a replay finished or someone closed it). It was reloaded: check it and try again.'
              : describeError(err)}
          </p>
        )}
      </form>
    </Dialog>
  );
}

/**
 * One miss of the queue (W5): the request that had no exact answer, what answered instead, the
 * decoys and sessions that saw it (raw bytes are one click away in the session), lab replays and
 * the route the compiler proposes. Replay queues a lab job (202); closing sends the miss's tag.
 */
export function MissDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useMiss(id);
  const replay = useReplayMiss();
  const replayAccess = useOperationAccess('replayMiss');
  const closeAccess = useOperationAccess('closeMiss');
  const [reference, setReference] = useState('unpatched');
  const [closing, setClosing] = useState(false);
  const [record, setRecord] = useState<S.ReplayAccepted | null>(null);
  const miss = q.miss;
  const referenceValid = reference === '' || REFERENCE.test(reference);

  const runReplay = async () => {
    if (!miss || !referenceValid) return;
    setRecord(null);
    try {
      const r = await replay.mutateAsync({
        path: { id: miss.id },
        body: { reference: reference || null },
      });
      setRecord(r.body);
    } catch {
      // Shown below.
    }
  };

  const title = `Miss ${id}`;
  const closeButton = (
    <IconButton
      label="Close the miss panel"
      icon={<X size={14} aria-hidden="true" />}
      onClick={onClose}
      size="sm"
    />
  );
  if (q.isPending)
    return (
      <Card title={title} actions={closeButton}>
        <SkeletonText lines={6} />
      </Card>
    );
  if (q.isError)
    return (
      <Card title={title} actions={closeButton}>
        <ErrorState error={q.error} onRetry={() => void q.refetch()} compact />
      </Card>
    );
  if (!miss)
    return (
      <Card title={title} actions={closeButton}>
        <p className={styles.muted}>No miss with this identifier.</p>
      </Card>
    );

  const closed = miss.status === 'closed';
  const inLab = (miss.replays ?? []).some((j) => j.state === 'queued' || j.state === 'running');
  const notReplayable = miss.not_replayable ? NOT_REPLAYABLE[miss.not_replayable] : null;
  const replayDisabled =
    !replayAccess.allowed || closed || inLab || !!notReplayable || !miss.request.request_sha256;
  const replayReason = !replayAccess.allowed
    ? replayAccess.reason
    : closed
      ? 'The miss is closed'
      : inLab
        ? 'A replay is already queued or running'
        : (notReplayable ??
          (!miss.request.request_sha256
            ? 'The raw request was not kept: it cannot be replayed'
            : undefined));
  const closeReason = !closeAccess.allowed
    ? closeAccess.reason
    : closed
      ? 'The miss is already closed'
      : undefined;

  return (
    <Card
      title={title}
      subtitle={
        <span className={styles.row}>
          <MissStatusBadge status={miss.status} /> <BasisBadge basis={miss.basis} />
        </span>
      }
      actions={closeButton}
    >
      <div className={styles.panel}>
        <NotConfiguredNotice operation="replayMiss" />
        <div className={styles.grid2}>
          <dl className={styles.facts}>
            <dt>Profile version</dt>
            <dd>
              <Link to={paths.profile(nameOf(miss.profile), 'diff')} className="mono">
                {miss.profile}
              </Link>
            </dd>
            <dt>Why</dt>
            <dd className="mono">{miss.reason}</dd>
            <dt>Sightings</dt>
            <dd>{formatInt(miss.count)}</dd>
            <dt>First seen</dt>
            <dd>{formatTimestamp(miss.first_seen)}</dd>
            <dt>Last seen</dt>
            <dd>{formatTimestamp(miss.last_seen)}</dd>
            <dt>Nearest route</dt>
            <dd className="mono">{miss.near_route ?? '—'}</dd>
          </dl>
          <dl className={styles.facts}>
            <dt>Decoys</dt>
            <dd>
              {(miss.decoys ?? []).length === 0
                ? '—'
                : (miss.decoys ?? []).map((d) => <EntityLink key={d} kind="decoy" id={d} />)}
            </dd>
            <dt>Sessions</dt>
            <dd>
              {(miss.sessions ?? []).length === 0
                ? '—'
                : (miss.sessions ?? []).map((s) => <EntityLink key={s} kind="session" id={s} />)}
            </dd>
          </dl>
        </div>
        <section aria-label="Request">
          <h3 className={styles.versionTitle}>
            Request ({miss.request.protocol}
            {miss.request.method ? ` ${miss.request.method}` : ''})
          </h3>
          {miss.request.target && (
            <p className="mono">
              Target: <span>{miss.request.target}</span>
            </p>
          )}
          <pre
            className={styles.pre}
            tabIndex={0}
            role="region"
            aria-label="Request excerpt (escaped)"
          >
            {miss.request.excerpt ?? '(no excerpt)'}
          </pre>
          <p className={styles.muted}>
            {miss.request.form === 'rebuilt'
              ? 'Escaped excerpt of a request rebuilt from its parsed form (HTTP/2): these are not the client’s bytes.'
              : 'Escaped excerpt as the API stores it. The exact bytes are in the sessions above.'}
            {miss.request.truncated && ' The example was cut.'}
          </p>
          {notReplayable && <p className={styles.notice}>{notReplayable}</p>}
        </section>
        {miss.proposed && (
          <section aria-label="Proposed route" className={styles.notice}>
            Proposed route <span className="mono">{miss.proposed.route_id}</span> (tier{' '}
            {miss.proposed.tier}){miss.proposed.job ? `, from replay ${miss.proposed.job}` : ''}
            {miss.proposed.worker ? ` by ${miss.proposed.worker.name}` : ''}.
            {miss.proposed.approved
              ? ''
              : ' Not approved: it takes effect only in a released bundle that holds it.'}
            {miss.proposed.detail ? ` ${miss.proposed.detail}` : ''}
          </section>
        )}
        {(miss.replays ?? []).length > 0 && (
          <table className={styles.table} aria-label="Lab replays">
            <thead>
              <tr>
                <th scope="col">Job</th>
                <th scope="col">State</th>
                <th scope="col">Reference</th>
                <th scope="col">Queued</th>
                <th scope="col">By</th>
                <th scope="col">Worker</th>
                <th scope="col">Note</th>
              </tr>
            </thead>
            <tbody>
              {(miss.replays ?? []).map((j) => (
                <tr key={j.id}>
                  <td className="mono">{j.id}</td>
                  <td>{j.state}</td>
                  <td>{j.reference ?? '—'}</td>
                  <td>{formatTimestamp(j.queued_at)}</td>
                  <td>{j.queued_by}</td>
                  <td>{j.worker?.name ?? '—'}</td>
                  <td>{j.detail ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {miss.closure && (
          <p className={styles.notice}>
            Closed {formatTimestamp(miss.closure.closed_at)} by {miss.closure.closed_by}:{' '}
            {RESOLUTION_LABEL[miss.closure.resolution]}
            {miss.closure.fixed_in ? ` (${miss.closure.fixed_in})` : ''}
            {miss.closure.duplicate_of ? ` (of ${miss.closure.duplicate_of})` : ''}.
            {miss.closure.note ? ` ${miss.closure.note}` : ''}
          </p>
        )}
        <div className={styles.row}>
          <Field label="Reference instance" hint="patched, unpatched… (a-z, 0-9, . _ -)">
            <TextInput
              size="sm"
              value={reference}
              onChange={(e) => setReference(e.target.value)}
              maxLength={64}
              aria-invalid={!referenceValid}
            />
          </Field>
          <Button
            icon={<FlaskConical size={14} aria-hidden="true" />}
            disabled={replayDisabled || !referenceValid}
            title={replayReason}
            loading={replay.isPending}
            onClick={() => void runReplay()}
          >
            Replay in lab
          </Button>
          <Button
            icon={<CheckCircle2 size={14} aria-hidden="true" />}
            disabled={!!closeReason}
            title={closeReason}
            onClick={() => setClosing(true)}
          >
            Close miss
          </Button>
        </div>
        {record && <ReplayRecord result={record} />}
        {replay.error && (
          <p className={styles.danger} role="alert">
            {failureTitle(replay.error, 'Replay refused. ', '')}
            {describeError(replay.error)}
          </p>
        )}
      </div>
      {closing && (
        <CloseDialog
          miss={miss}
          onStale={() => void q.refetch()}
          onClose={() => {
            setClosing(false);
            void q.refetch();
          }}
        />
      )}
    </Card>
  );
}
