import { useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { ApiError, fieldProblemsOf, isApiError } from '@/api';
import type { RetentionSettings, RetentionView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  ConfirmDialog,
  describeError,
  ErrorState,
  Field,
  FieldErrors,
  KeyValues,
  NotConfigured,
  NotConfiguredNotice,
  Page,
  PageHeader,
  SkeletonText,
  TextInput,
  useToast,
  When,
  failureTitle,
} from '@/components';
import { useTimeRange } from '@/app/time';
import { RequestChangeDialog } from './changes';
import { useReplaceRetention, useRetention } from './data';
import { AdminNav, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

type NumKey =
  | 'events_hot_days'
  | 'events_total_days'
  | 'credentials_days'
  | 'captures_days'
  | 'source_rollup_days'
  | 'audit_min_days'
  | 'staging_days'
  | 'downsample_lag_hours';
type OptKey = 'aggregates_days' | 'internal_events_days';

const FIELDS: readonly { key: NumKey | OptKey; label: string; unit: string; optional?: boolean }[] =
  [
    { key: 'events_hot_days', label: 'Events, fast storage', unit: 'days' },
    { key: 'events_total_days', label: 'Events, in all', unit: 'days' },
    {
      key: 'internal_events_days',
      label: 'Events from internal decoys',
      unit: 'days',
      optional: true,
    },
    { key: 'credentials_days', label: 'Captured credentials', unit: 'days' },
    { key: 'captures_days', label: 'Packet captures and payloads', unit: 'days' },
    { key: 'source_rollup_days', label: 'Per-source roll-ups', unit: 'days' },
    { key: 'aggregates_days', label: 'Aggregates', unit: 'days', optional: true },
    { key: 'audit_min_days', label: 'Audit log (at least 395)', unit: 'days' },
    { key: 'staging_days', label: 'Staging', unit: 'days' },
    { key: 'downsample_lag_hours', label: 'Down-sampling lag', unit: 'hours' },
  ];

type Draft = Record<NumKey | OptKey, string>;

function toDraft(s: RetentionSettings): Draft {
  const d = {} as Draft;
  for (const f of FIELDS) {
    const v = s[f.key];
    d[f.key] = v === null || v === undefined ? '' : String(v);
  }
  return d;
}

/** Fields whose new value is shorter than the current one: data older than it is deleted. */
export function shortened(cur: RetentionSettings, next: RetentionSettings): string[] {
  return FIELDS.filter((f) => {
    const a = cur[f.key];
    const b = next[f.key];
    if (f.key === 'downsample_lag_hours' || f.key === 'staging_days') return false;
    if (a === null || a === undefined) return b !== null && b !== undefined;
    return b !== null && b !== undefined && b < a;
  }).map((f) => f.label);
}

/** Retention and privacy settings (docs/06 §8): read, change with If-Match and a confirmation. */
export function RetentionPage() {
  return (
    <Page>
      <PageHeader
        title="Retention"
        description="How long each kind of data is kept. Lowering a period below its documented floor takes a second administrator; the audit log is always kept at least 13 months."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Retention' }]}
      />
      <AdminNav />
      <Gate operation="getRetention">
        <RetentionBody />
      </Gate>
    </Page>
  );
}

function RetentionBody() {
  const q = useRetention();
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data)
    return (
      <div aria-busy="true" aria-label="Loading retention">
        <SkeletonText lines={10} lineHeight={16} />
      </div>
    );
  // Keyed by revision: a new revision (after a save or a reload) starts a fresh draft.
  return <RetentionForm key={q.data.etag} view={q.data} refetch={() => void q.refetch()} />;
}

function RetentionForm({ view, refetch }: { view: RetentionView; refetch: () => void }) {
  const { now } = useTimeRange();
  const navigate = useNavigate();
  const toast = useToast();
  const replace = useReplaceRetention();
  const access = useOperationAccess('replaceRetention');
  // A server that cannot apply retention says so on the view, before anything is tried.
  const canChange = view.enforced
    ? access
    : { allowed: false, reason: 'This server does not apply retention to the stores' };
  const [draft, setDraft] = useState<Draft>(() => toDraft(view.settings));
  const [confirm, setConfirm] = useState<RetentionSettings | null>(null);
  const [refused, setRefused] = useState<{ error: ApiError; settings: RetentionSettings } | null>(
    null,
  );
  const [requesting, setRequesting] = useState<RetentionSettings | null>(null);

  const parsed = (() => {
    const next: RetentionSettings = { ...view.settings };
    const bad: string[] = [];
    for (const f of FIELDS) {
      const raw = draft[f.key].trim();
      if (raw === '' && f.optional) {
        (next as Record<string, unknown>)[f.key] = null;
        continue;
      }
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) bad.push(f.label);
      else (next as Record<string, unknown>)[f.key] = n;
    }
    return { next, bad };
  })();

  const floors = view.floors as Partial<Record<string, number>>;
  const below = FIELDS.filter((f) => {
    const floor = floors[f.key];
    const v = parsed.next[f.key];
    return floor !== undefined && typeof v === 'number' && v < floor;
  }).map((f) => f.label);
  const short = shortened(view.settings, parsed.next);

  const save = async (settings: RetentionSettings) => {
    setConfirm(null);
    setRefused(null);
    try {
      await replace.run(view.etag, settings);
      toast.show({ title: 'Retention saved', tone: 'success' });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) {
        refetch();
        toast.show({
          title: 'Retention changed meanwhile',
          description:
            'Someone saved other settings after they were loaded. They were reloaded: review and retry.',
          tone: 'warning',
        });
      } else if (isApiError(err) && err.code === 'approval_required') {
        setRefused({ error: err, settings });
      } else if (!(isApiError(err) && err.fieldErrors.length > 0)) {
        toast.show({
          title: failureTitle(err, 'Saving failed', 'Saving: outcome unknown'),
          description: describeError(err),
          tone: 'danger',
        });
      }
    }
  };

  const fieldErrors = fieldProblemsOf(replace.error);

  return (
    <div className={styles.stack}>
      {!view.enforced && (
        <NotConfigured
          detail="This server does not apply these settings to the stores"
          capability="retention"
          consequence="The stores keep what their own configuration says. The periods below are only what is recorded here, and they cannot be changed."
        />
      )}
      <NotConfiguredNotice operation="replaceRetention" />
      <Card title="Last change">
        <KeyValues
          items={[
            ['Revision', String(view.revision)],
            [
              'Changed',
              view.updated_at ? (
                <When key="u" at={view.updated_at} now={now} />
              ) : (
                'Never (defaults)'
              ),
            ],
            ['Changed by', view.updated_by ?? '—'],
            [
              'Approved change',
              view.approval ? (
                <Link key="a" to={paths.adminChange(view.approval)}>
                  {view.approval}
                </Link>
              ) : (
                '—'
              ),
            ],
          ]}
        />
      </Card>
      {refused && (
        <div className={styles.warning} role="alert">
          <p style={{ margin: 0 }}>
            {refused.error.detail ?? 'This change takes two administrators.'}
          </p>
          <div className={styles.row} style={{ marginTop: 'var(--space-2)' }}>
            <Button size="sm" onClick={() => setRequesting(refused.settings)}>
              Request from a second administrator
            </Button>
          </div>
        </div>
      )}
      <Card title="Periods">
        <form
          className={styles.form}
          onSubmit={(e) => {
            e.preventDefault();
            if (parsed.bad.length === 0) setConfirm(parsed.next);
          }}
        >
          <div className={styles.formGrid}>
            {FIELDS.map((f) => {
              const floor = floors[f.key];
              return (
                <Field
                  key={f.key}
                  label={`${f.label} (${f.unit})`}
                  hint={
                    [
                      floor !== undefined ? `Floor ${floor}` : null,
                      f.optional ? 'Empty: not set' : null,
                    ]
                      .filter(Boolean)
                      .join('. ') || undefined
                  }
                >
                  <TextInput
                    type="number"
                    min={0}
                    value={draft[f.key]}
                    disabled={!canChange.allowed}
                    onChange={(e) => setDraft((d) => ({ ...d, [f.key]: e.target.value }))}
                  />
                </Field>
              );
            })}
          </div>
          {below.length > 0 && (
            <p className={styles.warning}>
              Below the documented floor: {below.join(', ')}. Saving will ask for a second
              administrator.
            </p>
          )}
          <FieldErrors errors={fieldErrors} />
          <div className={styles.row}>
            <Button
              type="submit"
              variant="primary"
              disabled={!canChange.allowed || parsed.bad.length > 0 || replace.isPending}
              title={canChange.allowed ? undefined : canChange.reason}
              loading={replace.isPending}
            >
              Save retention
            </Button>
            <Button variant="ghost" onClick={() => setDraft(toDraft(view.settings))}>
              Reset
            </Button>
          </div>
        </form>
      </Card>
      {confirm && (
        <ConfirmDialog
          title={short.length > 0 ? 'Shorten retention?' : 'Save retention?'}
          description={
            short.length > 0
              ? `Data older than the new periods is deleted and cannot be recovered: ${short.join(', ')}.`
              : 'The new periods apply from the next retention run.'
          }
          confirmLabel={short.length > 0 ? 'Shorten and delete' : 'Save'}
          tone={short.length > 0 ? 'danger' : 'primary'}
          onClose={() => setConfirm(null)}
          onConfirm={() => void save(confirm)}
        />
      )}
      {requesting && (
        <RequestChangeDialog
          change={{ kind: 'retention', settings: requesting }}
          title="Request a retention change"
          onClose={() => setRequesting(null)}
          onFiled={(c) => navigate(paths.adminChange(c.id))}
        />
      )}
    </div>
  );
}
