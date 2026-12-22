import { useState } from 'react';
import type { Cadence, NewReportSchedule, ReportFormat, ReportKind, Weekday } from '@/api/schemas';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Banner,
  Button,
  Checkbox,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { CADENCES, REPORT_FORMATS, REPORT_KINDS, WEEKDAYS } from './catalog';
import { useCreateSchedule } from './data';
import { CADENCE_LABEL, FORMAT_LABEL, KIND_LABEL, SUBJECT_OF, WEEKDAY_LABEL } from './ui';
import styles from './reports.module.css';
import { fieldErrorsOf, useNotConfigured } from '@/api';

const HOURS = Array.from({ length: 24 }, (_, h) => h);

/**
 * Schedules a report (`createReportSchedule`): kind and subject, cadence (weekday for weekly, day
 * 1–28 for monthly), hour in UTC, format, and recipients, who are principals of the organisation
 * only (`user:…`, `group:…`); the API refuses outside addresses.
 */
export function NewScheduleDialog({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const create = useCreateSchedule();
  const access = useOperationAccess('createReportSchedule');
  const internalsAllowed = usePermission('deception.manage');
  const [name, setName] = useState('');
  const [kind, setKind] = useState<ReportKind>('weekly_soc_digest');
  const [subject, setSubject] = useState('');
  const [cadence, setCadence] = useState<Cadence>('weekly');
  const [weekday, setWeekday] = useState<Weekday>('monday');
  const [dayOfMonth, setDayOfMonth] = useState('1');
  const [hour, setHour] = useState('7');
  const [format, setFormat] = useState<ReportFormat>('html');
  const [recipients, setRecipients] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [internals, setInternals] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const needsSubject = SUBJECT_OF[kind];
  // A server without a notifier refuses a schedule with recipients, and takes one without.
  const noDelivery = useNotConfigured(
    'createReportSchedule',
    /[^\s,]/.test(recipients) ? 'recipients' : undefined,
  );

  const blocked = !access.allowed
    ? access.reason
    : noDelivery
      ? noDelivery.detail
      : name.trim() === ''
        ? 'Name the schedule'
        : needsSubject && subject.trim() === ''
          ? `Name the ${needsSubject.label.toLowerCase()}`
          : null;

  const submit = async () => {
    if (blocked) return;
    setError(null);
    const body: NewReportSchedule = {
      name: name.trim(),
      kind,
      subject: needsSubject ? subject.trim() : null,
      cadence,
      weekday: cadence === 'weekly' ? weekday : null,
      day_of_month: cadence === 'monthly' ? Number.parseInt(dayOfMonth, 10) || 0 : null,
      hour_utc: Number.parseInt(hour, 10),
      format,
      recipients: recipients
        .split(/[\n,]+/)
        .map((r) => r.trim())
        .filter(Boolean),
      enabled,
      include_internals: internals,
    };
    try {
      await create.create(body);
      toast.show({ title: 'Report scheduled', tone: 'success' });
      onClose();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Schedule a report"
      description="Scheduled reports go to principals of the organisation only."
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
            Schedule
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        aria-label="Report schedule"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger" label="Schedule refused">
            {describeError(error)}
          </Banner>
        )}
        <Field label="Name" error={errors.name}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <div className={styles.row}>
          <Field label="Kind" error={errors.kind}>
            <Select<ReportKind>
              value={kind}
              onChange={setKind}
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
        <div className={styles.row}>
          <Field label="Cadence" error={errors.cadence}>
            <Select<Cadence>
              value={cadence}
              onChange={setCadence}
              options={CADENCES.map((c) => ({ value: c, label: CADENCE_LABEL[c] }))}
            />
          </Field>
          {cadence === 'weekly' && (
            <Field label="Weekday" error={errors.weekday}>
              <Select<Weekday>
                value={weekday}
                onChange={setWeekday}
                options={WEEKDAYS.map((w) => ({ value: w, label: WEEKDAY_LABEL[w] }))}
              />
            </Field>
          )}
          {cadence === 'monthly' && (
            <Field label="Day of the month" hint="1 to 28" error={errors.day_of_month}>
              <TextInput
                value={dayOfMonth}
                onChange={(e) => setDayOfMonth(e.target.value)}
                inputMode="numeric"
              />
            </Field>
          )}
          <Field label="Hour (UTC)" error={errors.hour_utc}>
            <Select<string>
              value={hour}
              onChange={setHour}
              options={HOURS.map((h) => ({
                value: String(h),
                label: `${String(h).padStart(2, '0')}:00`,
              }))}
            />
          </Field>
        </div>
        <Field
          label="Recipients"
          hint="One per line: user:<subject> or group:<name>."
          error={errors.recipients}
        >
          <Textarea
            value={recipients}
            onChange={(e) => setRecipients(e.target.value)}
            rows={3}
            spellCheck={false}
          />
        </Field>
        <Checkbox
          label="Enabled"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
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
