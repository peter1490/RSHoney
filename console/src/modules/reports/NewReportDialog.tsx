import { useState } from 'react';
import type { NewReport, ReportFormat, ReportKind } from '@/api/schemas';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Banner,
  Button,
  Checkbox,
  describeError,
  Dialog,
  Field,
  Select,
  TextInput,
  useToast,
  failureTitle,
} from '@/components';
import { REPORT_FORMATS, REPORT_KINDS } from './catalog';
import { useCreateReport } from './data';
import { FORMAT_LABEL, KIND_LABEL, SUBJECT_OF } from './ui';
import styles from './reports.module.css';
import { fieldErrorsOf } from '@/api';
import { useClock } from '@/app/time';

const DAY_MS = 86_400_000;
const SPAN_DAYS: Record<ReportKind, number> = {
  weekly_soc_digest: 7,
  monthly_management: 30,
  vulnerability: 90,
  actor: 90,
};

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
/** A `YYYY-MM-DD` day as the start of that day in UTC, or null. */
const parseDay = (s: string): number | null => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s.trim())) return null;
  const ms = Date.parse(`${s.trim()}T00:00:00Z`);
  return Number.isFinite(ms) ? ms : null;
};

export interface ReportPrefill {
  kind: ReportKind;
  subject: string | null;
}

/**
 * Produces a report on demand (`createReport`): kind, subject for vulnerability and actor
 * reports, period (by default the kind's usual span ending now), format, title. The API answers
 * 202 with the report and its queued rendering job; the page then follows the rendering.
 */
export function NewReportDialog({
  prefill,
  onClose,
  onCreated,
}: {
  prefill: ReportPrefill;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const toast = useToast();
  const create = useCreateReport();
  const access = useOperationAccess('createReport');
  const clock = useClock();
  const internalsAllowed = usePermission('deception.manage');
  const [kind, setKind] = useState<ReportKind>(prefill.kind);
  const [subject, setSubject] = useState(prefill.subject ?? '');
  const [title, setTitle] = useState('');
  const [format, setFormat] = useState<ReportFormat>('html');
  const [to, setTo] = useState(() => day(clock()));
  const [from, setFrom] = useState(() => day(clock() - SPAN_DAYS[prefill.kind] * DAY_MS));
  const [internals, setInternals] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const needsSubject = SUBJECT_OF[kind];
  const fromMs = parseDay(from);
  const toMs = parseDay(to);
  const local: Record<string, string> = {};
  if (fromMs === null) local.from = 'A day, YYYY-MM-DD';
  if (toMs === null) local.to = 'A day, YYYY-MM-DD';

  const changeKind = (k: ReportKind) => {
    setKind(k);
    if (!SUBJECT_OF[k]) setSubject('');
    if (toMs !== null) setFrom(day(toMs - SPAN_DAYS[k] * DAY_MS));
  };

  const blocked = !access.allowed
    ? access.reason
    : needsSubject && subject.trim() === ''
      ? `Name the ${needsSubject.label.toLowerCase()}`
      : Object.keys(local).length > 0
        ? 'Correct the marked fields'
        : null;

  const submit = async () => {
    if (blocked || fromMs === null || toMs === null) return;
    setError(null);
    // The period ends at the end of the "to" day, or now when that is today.
    const end = Math.min(toMs + DAY_MS, clock());
    const body: NewReport = {
      kind,
      format,
      from: new Date(fromMs).toISOString(),
      to: new Date(end).toISOString(),
      include_internals: internals,
      subject: needsSubject ? subject.trim() : null,
      title: title.trim() || null,
    };
    try {
      const { body: r } = await create.create(body);
      toast.show({
        title: 'Report requested',
        description: 'The rendering job is queued; the page follows it.',
        tone: 'info',
      });
      onCreated(r.id);
    } catch (err) {
      setError(err);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Produce a report"
      description="Titles and subjects are scrubbed of decoy addresses, sensor identities and internal names unless internals are kept."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending}
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => void submit()}
          >
            Request the report
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        aria-label="Report request"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger" label={failureTitle(error, 'Request refused')}>
            {describeError(error)}
          </Banner>
        )}
        <div className={styles.row}>
          <Field label="Kind" error={errors.kind}>
            <Select<ReportKind>
              value={kind}
              onChange={changeKind}
              options={REPORT_KINDS.map((k) => ({ value: k, label: KIND_LABEL[k] }))}
            />
          </Field>
          <Field label="Format" error={errors.format}>
            <Select<ReportFormat>
              value={format}
              onChange={setFormat}
              options={REPORT_FORMATS.map((f) => ({ value: f, label: FORMAT_LABEL[f] }))}
            />
          </Field>
        </div>
        {needsSubject && (
          <Field label="Subject" hint={needsSubject.hint} error={errors.subject}>
            <TextInput value={subject} onChange={(e) => setSubject(e.target.value)} mono />
          </Field>
        )}
        <Field
          label="Title (optional)"
          hint="The kind's usual title when empty."
          error={errors.title}
        >
          <TextInput value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} />
        </Field>
        <div className={styles.row}>
          <Field label="From (UTC day)" error={local.from ?? errors.from}>
            <TextInput value={from} onChange={(e) => setFrom(e.target.value)} mono />
          </Field>
          <Field label="To (UTC day, included)" error={local.to ?? errors.to}>
            <TextInput value={to} onChange={(e) => setTo(e.target.value)} mono />
          </Field>
        </div>
        <Checkbox
          label="Keep decoy addresses, sensor identities and internal host names"
          checked={internals}
          onChange={(e) => setInternals(e.target.checked)}
          disabled={!internalsAllowed.allowed}
          title={internalsAllowed.allowed ? undefined : internalsAllowed.reason}
        />
      </form>
    </Dialog>
  );
}
