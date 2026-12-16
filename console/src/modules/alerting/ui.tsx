/**
 * Building blocks of the alerting pages that the shared component library does not have yet
 * (candidates for `src/components`): a confirmation dialog, a button gated by the caller's
 * access with its reason, the module's section navigation, a list shell (query bar, query
 * errors, table, "load more") and the status of a detection job.
 */

import { useEffect, useEffectEvent, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router';
import { isApiError } from '@/api';
import type { OperationId } from '@/api/contract';
import type * as S from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Dialog,
  ErrorState,
  describeError,
  type BadgeTone,
  type ButtonProps,
} from '@/components';
import { EntityLink, QueryBar } from '@/investigation';
import type { FieldDescriptor } from '@/lib/query';
import { formatInt, formatTimestamp } from '@/lib/format';
import styles from './alerting.module.css';
import { useDetectionJob } from './data';
import { alertingPaths } from './paths';
import { JOB_KIND_LABEL, JOB_STATE_LABEL } from './vocab';

/** The API's message for one body field, if it refused it. */
export function fieldError(error: unknown, field: string): string | undefined {
  if (!isApiError(error)) return undefined;
  return error.fieldErrors.find((f) => f.field === field || f.field.startsWith(`${field}.`))
    ?.message;
}

/** Field errors the form does not show next to a field, joined in one sentence. */
export function otherErrors(error: unknown, shown: readonly string[]): string | null {
  if (!error) return null;
  if (!isApiError(error)) return describeError(error);
  if (error.isPreconditionFailed)
    return 'This object changed since it was opened. It was reloaded: check it and save again.';
  if (error.isNotFound) return 'This object no longer exists.';
  const rest = error.fieldErrors.filter(
    (f) => !shown.some((s) => f.field === s || f.field.startsWith(`${s}.`)),
  );
  if (error.fieldErrors.length && !rest.length) return null;
  if (rest.length) return rest.map((f) => `${f.field}: ${f.message}`).join(' · ');
  if (error.code === 'already_exists') return `Already exists: ${error.detail ?? error.message}`;
  return describeError(error);
}

/** A button the caller's access may refuse: disabled, with the reason as its description. */
export function GatedButton({
  operation,
  disabledReason,
  disabled,
  ...props
}: ButtonProps & { operation: OperationId; disabledReason?: string | null }) {
  const access = useOperationAccess(operation);
  const reason = !access.allowed ? access.reason : (disabledReason ?? null);
  return (
    <Button
      {...props}
      disabled={disabled || !access.allowed || !!disabledReason}
      title={reason ?? props.title}
    />
  );
}

/** Asks before something destructive or outward-facing; the confirm button names the action. */
export function ConfirmDialog({
  title,
  description,
  confirm,
  tone = 'danger',
  busy,
  error,
  onConfirm,
  onClose,
  children,
}: {
  title: string;
  description?: ReactNode;
  confirm: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onClose: () => void;
  children?: ReactNode;
}) {
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={description}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant={tone} loading={busy} onClick={onConfirm}>
            {confirm}
          </Button>
        </>
      }
    >
      {children}
      {error && (
        <p role="alert" className={styles.errors}>
          {error}
        </p>
      )}
    </Dialog>
  );
}

const SECTIONS = [
  { to: alertingPaths.alerts, label: 'Alerts', end: true },
  { to: alertingPaths.rules, label: 'Rules', end: false },
  { to: alertingPaths.routing(), label: 'Routing', end: false },
  { to: alertingPaths.drafts, label: 'Detection content', end: false },
] as const;

/** Sections of the module. */
export function AlertingNav() {
  const location = useLocation();
  return (
    <nav aria-label="Detection & alerting sections" className={styles.nav}>
      {SECTIONS.map((s) => (
        <NavLink
          key={s.label}
          to={withGlobalParams(s.to, location.search)}
          end={s.end}
          className={styles.navLink}
        >
          {s.label}
        </NavLink>
      ))}
    </nav>
  );
}

/** A query bar and the query errors the API reported for it (`invalid_filter`). */
export function ListQuery({
  label,
  value,
  onSubmit,
  fields,
  placeholder,
  busy,
  error,
}: {
  label: string;
  value: string;
  onSubmit: (q: string) => void;
  fields: FieldDescriptor[];
  placeholder?: string;
  busy?: boolean;
  error: unknown;
}) {
  const errors = isApiError(error) && error.code === 'invalid_filter' ? error.fieldErrors : [];
  return (
    <div className={styles.stack}>
      <QueryBar
        value={value}
        onSubmit={onSubmit}
        fields={fields}
        label={label}
        placeholder={placeholder}
        busy={busy}
      />
      {errors.length > 0 && (
        <ul className={styles.errors} role="alert" aria-label="Query errors">
          {errors.map((e, i) => (
            <li key={i}>{e.message}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** True when a list failed for another reason than its query (shown as a failure state). */
export function listFailed(list: { isError: boolean; error: unknown; rows: readonly unknown[] }) {
  return (
    list.isError &&
    list.rows.length === 0 &&
    !(isApiError(list.error) && list.error.code === 'invalid_filter')
  );
}

export function LoadMore({
  list,
  label,
}: {
  list: { hasNextPage: boolean; fetchNextPage: () => unknown; isFetchingNextPage: boolean };
  label: string;
}) {
  if (!list.hasNextPage) return null;
  return (
    <div className={styles.row} style={{ justifyContent: 'center' }}>
      <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
        {label}
      </Button>
    </div>
  );
}

const JOB_TONE: Record<S.JobState, BadgeTone> = {
  queued: 'neutral',
  running: 'info',
  succeeded: 'success',
  failed: 'danger',
};

export function JobStateBadge({ state }: { state: S.JobState }) {
  return <Badge tone={JOB_TONE[state]}>{JOB_STATE_LABEL[state]}</Badge>;
}

/** The result of a draft test: true and false positives against the session corpus. */
export function TestResultView({ result }: { result: S.DraftTestResult }) {
  return (
    <div className={styles.stack}>
      <dl className={styles.facts} aria-label="Test result">
        <dt>Verdict</dt>
        <dd>
          {result.passed ? (
            <Badge tone="success">Passed</Badge>
          ) : (
            <Badge tone="danger">Did not pass</Badge>
          )}
        </dd>
        <dt>True positives</dt>
        <dd>
          {formatInt(result.true_positives)} of {formatInt(result.cluster_size)} sessions in the
          cluster
        </dd>
        <dt>False positives</dt>
        <dd>{formatInt(result.false_positives)} other sessions matched</dd>
        <dt>Sessions scanned</dt>
        <dd>
          {formatInt(result.sessions_scanned)}
          {result.truncated ? ' (corpus truncated: counts are a lower bound)' : ''}
        </dd>
      </dl>
      {(result.false_positive_samples ?? []).length > 0 && (
        <div>
          <p className={styles.muted}>False-positive samples</p>
          <ul className={styles.list}>
            {(result.false_positive_samples ?? []).map((id) => (
              <li key={id}>
                <EntityLink kind="session" id={id} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** What a finished job produced. */
function JobOutcome({ job }: { job: S.JobView }) {
  if (job.state === 'failed')
    return (
      <p role="alert" className={styles.errors}>
        {job.failure ?? 'The job failed without a reason.'}
      </p>
    );
  if (job.backtest)
    return (
      <dl className={styles.facts} aria-label="Back-test result">
        <dt>Sessions matched</dt>
        <dd>{formatInt(job.backtest.sessions_matched)}</dd>
        <dt>Matching events</dt>
        <dd>
          {formatInt(job.backtest.matches)} of {formatInt(job.backtest.events_scanned)} scanned
        </dd>
        <dt>Precision</dt>
        <dd>
          {job.backtest.approximate
            ? 'Approximate: stateful logic (threshold, sequence, absence, first seen) is not replayed exactly.'
            : 'Exact for this window.'}
          {job.backtest.truncated ? ' The window was truncated.' : ''}
        </dd>
        {(job.backtest.samples ?? []).length > 0 && (
          <>
            <dt>Samples</dt>
            <dd>
              <ul className={styles.list}>
                {(job.backtest.samples ?? []).map((id) => (
                  <li key={id}>
                    <EntityLink kind="session" id={id} />
                  </li>
                ))}
              </ul>
            </dd>
          </>
        )}
      </dl>
    );
  if (job.test) return <TestResultView result={job.test} />;
  if (job.export)
    return (
      <dl className={styles.facts} aria-label="Export receipt">
        <dt>Location</dt>
        <dd className="mono">{job.export.location}</dd>
        <dt>Revision</dt>
        <dd className="mono">{job.export.revision}</dd>
        <dt>SHA-256</dt>
        <dd className="mono">{job.export.sha256}</dd>
      </dl>
    );
  return null;
}

/**
 * A detection job from its 202 record, read again until it ends. Announced politely to
 * assistive technology.
 */
export function JobStatus({
  accepted,
  onSettled,
}: {
  accepted: S.JobView;
  /** Called once the job has ended (to refresh the object it worked on). */
  onSettled?: (job: S.JobView) => void;
}) {
  const job = useDetectionJob(accepted.id);
  const view = job.data ?? accepted;
  const ended = view.state === 'succeeded' || view.state === 'failed';
  const settle = useEffectEvent(() => onSettled?.(view));
  useEffect(() => {
    if (ended) settle();
  }, [ended]);
  return (
    <section className={styles.stack} aria-label={`${JOB_KIND_LABEL[view.kind]} job`}>
      <div className={styles.row} role="status">
        <JobStateBadge state={view.state} />
        <span className={styles.muted}>
          {JOB_KIND_LABEL[view.kind]} <span className="mono">{view.id}</span>, submitted{' '}
          {formatTimestamp(view.submitted_at)} UTC
          {view.finished_at ? `, finished ${formatTimestamp(view.finished_at)} UTC` : ''}
        </span>
      </div>
      {job.isError && <ErrorState error={job.error} onRetry={() => void job.refetch()} compact />}
      <JobOutcome job={view} />
    </section>
  );
}

/** Today in milliseconds, frozen for the life of a dialog (for default dates). */
export function useFrozenNow(now: number): number {
  const [at] = useState(now);
  return at;
}

/** Closes a dialog when the object it edits disappears (404 after a delete elsewhere). */
export function useCloseOnGone(error: unknown, onClose: () => void) {
  const gone = isApiError(error) && error.isNotFound;
  useEffect(() => {
    if (gone) onClose();
  }, [gone, onClose]);
}

/** `datetime-local` value (UTC) for a timestamp. */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '';
  return new Date(t).toISOString().slice(0, 16);
}

/** Timestamp from a `datetime-local` value read as UTC (null when empty or invalid). */
export function fromLocalInput(value: string): string | null {
  if (!value) return null;
  const t = Date.parse(`${value}:00Z`);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/** Comma- or line-separated list. */
export function splitList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}
