import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { fieldErrorsOf, isApiError } from '@/api';
import type {
  Candidate,
  EvidenceRef,
  FeedDetail,
  FeedSourceClass,
  HashAlgorithm,
  IndicatorKind,
  SessionSummary,
  SubmitReport,
} from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
  failureTitle,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useAddFeedEntries, useEvidenceSessions } from './data';
import { KIND_LABEL, REJECTION_LABEL, SOURCE_CLASS_LABEL } from './ui';
import styles from './sharing.module.css';
import { paths, INDICATOR_KINDS, isSessionId, type PushedIndicator } from '@/app/paths';
import { useClock } from '@/app/time';

/** Most candidates in one submission (the API's limit). */
export const MAX_LINES = 1000;
const DAY_MS = 86_400_000;
const STAGE_ORDER = ['check', 'trigger', 'payload_delivery', 'execution', 'interactive'] as const;
const SOURCE_CLASSES = Object.keys(SOURCE_CLASS_LABEL) as FeedSourceClass[];
const ALGORITHMS: readonly HashAlgorithm[] = ['sha256', 'sha1', 'md5', 'sha512'];

export interface ParsedLine {
  kind: IndicatorKind;
  value: string;
}

/**
 * One indicator per line: `<value>` (of the default kind) or `<kind>:<value>` with a kind of the
 * contract (`address:192.0.2.7`, `url:http://…`). URLs and IPv6 addresses stay whole because
 * `http` and `2001` are not kinds. Values are sent as typed; the API canonicalises them.
 */
export function parseLines(text: string, fallback: IndicatorKind): ParsedLine[] {
  const out: ParsedLine[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const i = line.indexOf(':');
    const prefix = i > 0 ? line.slice(0, i) : '';
    if ((INDICATOR_KINDS as readonly string[]).includes(prefix)) {
      const value = line.slice(i + 1).trim();
      if (value) out.push({ kind: prefix as IndicatorKind, value });
    } else {
      out.push({ kind: fallback, value: line });
    }
  }
  return out;
}

/** Session identifiers typed in a free field (spaces, commas or lines between them). */
export function parseSessionList(text: string): { ids: string[]; invalid: string[] } {
  const tokens = text.split(/[\s,]+/).filter(Boolean);
  const ids = [...new Set(tokens.filter(isSessionId))];
  const invalid = tokens.filter((t) => !isSessionId(t));
  return { ids, invalid };
}

/** Evidence and sighting window of a set of sessions (what the guard rails read). */
export function evidenceOf(sessions: readonly SessionSummary[]) {
  const evidence: EvidenceRef[] = sessions.map((s) => ({
    session_id: s.id,
    observed_at: s.started_at,
    stage: s.max_stage ?? null,
    vulns: s.vulns ?? [],
  }));
  const starts = sessions.map((s) => s.started_at).sort();
  const ends = sessions.map((s) => s.ended_at ?? s.started_at).sort();
  const stage = sessions
    .flatMap((s) => (s.max_stage ? [s.max_stage] : []))
    .sort((a, b) => STAGE_ORDER.indexOf(b) - STAGE_ORDER.indexOf(a))[0];
  const classes = new Set(sessions.map((s) => s.source_class ?? 'unknown'));
  const sourceClass: FeedSourceClass =
    classes.size === 1 ? ([...classes][0] as FeedSourceClass) : 'unknown';
  return {
    evidence,
    firstSeen: starts[0] ?? null,
    lastSeen: ends[ends.length - 1] ?? null,
    stage: stage ?? null,
    sourceClass,
  };
}

const iso = (ms: number) => new Date(ms).toISOString();

/**
 * Adds indicators to a feed (W1, W6): the lines, the sessions that justify them (read through the
 * sessions search to fill sighting times, stage and vulnerabilities), confidence, source class,
 * expiry and tags. The API applies every guard rail (protected ranges, allow-list, evidence,
 * confidence, breadth, cap) and answers per line; the answer is shown as it came.
 */
export function AddEntriesDialog({
  feed,
  initial,
  sessions: initialSessions,
  onClose,
}: {
  feed: FeedDetail;
  initial: readonly PushedIndicator[];
  sessions: readonly string[];
  onClose: () => void;
}) {
  const clock = useClock();
  const toast = useToast();
  const access = useOperationAccess('addFeedEntries');
  const { submit, isPending } = useAddFeedEntries();
  const [text, setText] = useState(() => initial.map((i) => `${i.kind}:${i.value}`).join('\n'));
  const [fallback, setFallback] = useState<IndicatorKind>(feed.kinds[0] ?? 'address');
  const [method, setMethod] = useState('ja3');
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>('sha256');
  const [confidence, setConfidence] = useState(String(Math.max(80, feed.min_confidence)));
  const [sourceClass, setSourceClass] = useState<FeedSourceClass | null>(null);
  const [days, setDays] = useState(
    String(Math.max(1, Math.min(30, Math.floor(feed.max_ttl_secs / 86_400)))),
  );
  const [tags, setTags] = useState('');
  const [sessionText, setSessionText] = useState(initialSessions.join('\n'));
  const [error, setError] = useState<unknown>(null);
  const [report, setReport] = useState<{ report: SubmitReport; lines: ParsedLine[] } | null>(null);

  const lines = useMemo(() => parseLines(text, fallback), [text, fallback]);
  const { ids, invalid } = useMemo(() => parseSessionList(sessionText), [sessionText]);
  const found = useEvidenceSessions(ids);
  const summaries = useMemo(() => found.data?.items ?? [], [found.data]);
  const missing = ids.filter((id) => !summaries.some((s) => s.id === id));
  const ev = useMemo(() => evidenceOf(summaries), [summaries]);
  const effectiveClass = sourceClass ?? ev.sourceClass;
  const kindsInUse = new Set(lines.map((l) => l.kind));
  const errors = fieldErrorsOf(error);

  const conf = Number(confidence);
  const dayCount = Number(days);
  const local: Record<string, string> = {};
  if (lines.length > MAX_LINES) local.text = `At most ${formatInt(MAX_LINES)} lines per submission`;
  if (!Number.isInteger(conf) || conf < 0 || conf > 100) local.confidence = 'A whole number, 0–100';
  if (!Number.isInteger(dayCount) || dayCount < 1) local.days = 'At least one day';
  if (invalid.length > 0)
    local.sessions = `Not a session identifier: ${invalid.slice(0, 3).join(', ')}`;

  const blocked = !access.allowed
    ? access.reason
    : lines.length === 0
      ? 'Write at least one indicator'
      : Object.keys(local).length > 0
        ? 'Correct the marked fields'
        : ids.length > 0 && found.isPending
          ? 'Reading the sessions'
          : null;

  const send = async () => {
    if (blocked) return;
    setError(null);
    const now = clock();
    const first = ev.firstSeen ?? iso(now);
    const last = ev.lastSeen ?? first;
    const tagList = tags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    const entries: Candidate[] = lines.map((l) => ({
      indicator: {
        kind: l.kind,
        value: l.value,
        ...(l.kind === 'file_hash' ? { algorithm } : {}),
        ...(l.kind === 'client_fingerprint' ? { method: method.trim() } : {}),
      },
      confidence: conf,
      first_seen: first,
      last_seen: last,
      expires: iso(now + dayCount * DAY_MS),
      source_class: effectiveClass,
      tags: tagList,
      evidence: ev.evidence,
    }));
    try {
      const r = await submit(feed.id, entries);
      setReport({ report: r.body, lines });
      toast.show({
        title: 'Submission answered',
        description: `${formatInt(r.body.accepted.length)} accepted, ${formatInt(r.body.rejected.length)} refused.`,
        tone: r.body.rejected.length === 0 ? 'success' : 'info',
      });
    } catch (err) {
      setError(err);
    }
  };

  if (report) {
    return (
      <Dialog
        open
        onClose={onClose}
        title={`Entries submitted to ${feed.name}`}
        size="lg"
        footer={
          <>
            <Button variant="ghost" onClick={() => setReport(null)}>
              Add others
            </Button>
            <Button variant="primary" onClick={onClose}>
              Done
            </Button>
          </>
        }
      >
        <SubmitOutcome report={report.report} lines={report.lines} />
      </Dialog>
    );
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Add entries to ${feed.name}`}
      description="The API checks every line against protected ranges, the allow-list and the feed's rules, and answers line by line."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={isPending}
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => void send()}
          >
            {lines.length === 1
              ? 'Submit 1 indicator'
              : `Submit ${formatInt(lines.length)} indicators`}
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        aria-label="Indicators to add"
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
      >
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger" label={failureTitle(error, 'Submission refused')}>
            {isApiError(error) && error.code === 'conflict'
              ? `${describeError(error)}: this feed takes no more entries.`
              : describeError(error)}
          </Banner>
        )}
        <Field
          label="Indicators"
          hint="One per line: a value of the default kind, or kind:value (address, network, url, domain, file_hash, client_fingerprint)."
          error={local.text ?? errors.entries}
        >
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={6}
            spellCheck={false}
            className="mono"
          />
        </Field>
        <div className={styles.row}>
          <Field label="Default kind" hint="For lines without a kind.">
            <Select<IndicatorKind>
              value={fallback}
              onChange={setFallback}
              options={INDICATOR_KINDS.map((k) => ({
                value: k,
                label: feed.kinds.includes(k) ? KIND_LABEL[k] : `${KIND_LABEL[k]} (not carried)`,
              }))}
            />
          </Field>
          {kindsInUse.has('client_fingerprint') && (
            <Field label="Fingerprint method" hint="e.g. ja3, ja4, hassh.">
              <TextInput value={method} onChange={(e) => setMethod(e.target.value)} mono />
            </Field>
          )}
          {kindsInUse.has('file_hash') && (
            <Field label="Hash algorithm">
              <Select<HashAlgorithm>
                value={algorithm}
                onChange={setAlgorithm}
                options={ALGORITHMS.map((a) => ({ value: a, label: a.toUpperCase() }))}
              />
            </Field>
          )}
        </div>
        <Field
          label="Sessions behind them"
          hint="The sessions that justify these indicators; their times, stage and vulnerabilities become the evidence."
          error={local.sessions}
        >
          <Textarea
            value={sessionText}
            onChange={(e) => setSessionText(e.target.value)}
            rows={2}
            spellCheck={false}
            className="mono"
          />
        </Field>
        <EvidenceSummary
          ids={ids}
          missing={missing}
          loading={ids.length > 0 && found.isPending}
          error={found.isError ? found.error : null}
          ev={ev}
          count={summaries.length}
        />
        <div className={styles.row}>
          <Field
            label="Confidence"
            hint={`This feed takes ${formatInt(feed.min_confidence)} or more.`}
            error={local.confidence}
          >
            <TextInput
              value={confidence}
              onChange={(e) => setConfidence(e.target.value)}
              inputMode="numeric"
            />
          </Field>
          <Field label="Source class" hint="Taken from the sessions when they agree.">
            <Select<FeedSourceClass>
              value={effectiveClass}
              onChange={setSourceClass}
              options={SOURCE_CLASSES.map((c) => ({ value: c, label: SOURCE_CLASS_LABEL[c] }))}
            />
          </Field>
          <Field
            label="Expires in (days)"
            hint={`At most ${formatInt(Math.floor(feed.max_ttl_secs / 86_400))} days; the API shortens longer ones.`}
            error={local.days}
          >
            <TextInput value={days} onChange={(e) => setDays(e.target.value)} inputMode="numeric" />
          </Field>
        </div>
        <Field label="Tags" hint="Separated by commas.">
          <TextInput value={tags} onChange={(e) => setTags(e.target.value)} mono />
        </Field>
      </form>
    </Dialog>
  );
}

function EvidenceSummary({
  ids,
  missing,
  loading,
  error,
  ev,
  count,
}: {
  ids: readonly string[];
  missing: readonly string[];
  loading: boolean;
  error: unknown;
  ev: ReturnType<typeof evidenceOf>;
  count: number;
}) {
  if (ids.length === 0)
    return (
      <p className={styles.muted} role="note" aria-label="Evidence">
        No session named: the API refuses indicators that no session justifies.
      </p>
    );
  if (loading)
    return (
      <p className={styles.muted} role="status" aria-label="Evidence">
        Reading the sessions…
      </p>
    );
  if (error)
    return (
      <Banner tone="danger" label="Evidence">
        The sessions could not be read: {describeError(error)}
      </Banner>
    );
  return (
    <div className={styles.summary} role="note" aria-label="Evidence">
      <span>
        {formatInt(count)} of {formatInt(ids.length)} sessions found
        {ev.firstSeen && ev.lastSeen
          ? `; seen from ${formatTimestamp(ev.firstSeen)} to ${formatTimestamp(ev.lastSeen)}`
          : ''}
        {ev.stage ? `; furthest stage: ${ev.stage.replace('_', ' ')}` : '; no exploitation stage'}.
      </span>
      {missing.length > 0 && (
        <span>
          Not found: <span className="mono">{missing.join(', ')}</span>
        </span>
      )}
    </div>
  );
}

/** The API's answer to a submission, line by line. */
export function SubmitOutcome({
  report,
  lines,
}: {
  report: SubmitReport;
  lines: readonly ParsedLine[];
}) {
  const merged = report.accepted.filter((a) => a.merged).length;
  const rows = [
    ...report.accepted.map((a) => ({
      index: a.index,
      outcome: a.merged ? 'Merged into an existing entry' : 'Added',
      refused: false,
      detail: a.key,
      allowListed: false,
    })),
    ...report.rejected.map((r) => ({
      index: r.index,
      outcome: `Refused: ${REJECTION_LABEL[r.reason]}`,
      refused: true,
      detail: r.detail,
      allowListed: r.reason === 'allow_listed',
    })),
  ].sort((a, b) => a.index - b.index);
  const anyAllowListed = rows.some((r) => r.allowListed);

  return (
    <div className={styles.outcome}>
      <p role="status" aria-label="Submission summary">
        {formatInt(report.accepted.length - merged)} added, {formatInt(merged)} merged,{' '}
        {formatInt(report.rejected.length)} refused. The feed now holds{' '}
        {formatInt(report.entry_count)} entries.
      </p>
      <table className={styles.table} aria-label="Submission result">
        <thead>
          <tr>
            <th scope="col">Line</th>
            <th scope="col">Indicator</th>
            <th scope="col">Outcome</th>
            <th scope="col">Detail</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const l = lines[r.index];
            return (
              <tr key={r.index}>
                <td className="num">{r.index + 1}</td>
                <td className={styles.mono}>{l ? `${l.kind}:${l.value}` : '—'}</td>
                <td>{r.outcome}</td>
                <td className={r.refused ? undefined : styles.mono}>{r.detail}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {anyAllowListed && (
        <p className={styles.muted}>
          Allow-listed values are refused by every feed:{' '}
          <Link to={paths.sharingTab('allow')} className={styles.refLink}>
            see the allow-list
          </Link>
          .
        </p>
      )}
      {report.warnings.length > 0 && (
        <ul className={styles.timeline} aria-label="Warnings">
          {report.warnings.map((w, i) => (
            <li key={i}>
              Line {w.index + 1}: {w.detail}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
