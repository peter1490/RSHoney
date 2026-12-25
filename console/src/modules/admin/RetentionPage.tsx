import { useState, type ReactNode } from 'react';
import { Link, useNavigate } from 'react-router';
import { ApiError, fieldProblemsOf, isApiError, useNotConfigured } from '@/api';
import type { RetentionSettings, RetentionView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  describeError,
  ErrorState,
  Field,
  FieldErrors,
  KeyValues,
  NotConfiguredNotice,
  Page,
  PageHeader,
  SkeletonText,
  TextInput,
  useToast,
  When,
  failureTitle,
} from '@/components';
import { useNowTicking } from '@/app/time';
import { formatBytes } from '@/lib/bytes';
import { formatInt } from '@/lib/format';
import { RequestChangeDialog } from './changes';
import { useReplaceRetention, useRetention } from './data';
import {
  NotCoveredNote,
  RetentionCount,
  SHORTER_PERIOD_NOTE,
  useRetentionCount,
} from './RetentionCount';
import { AdminNav, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

type NumKey =
  | 'events_hot_days'
  | 'events_total_days'
  | 'credentials_days'
  | 'captures_days'
  | 'source_rollup_days'
  | 'case_legal_days'
  | 'audit_min_days'
  | 'staging_days'
  | 'downsample_lag_hours';
type OptKey = 'aggregates_days' | 'internal_events_days';

interface FieldDef {
  key: NumKey | OptKey;
  label: string;
  unit: string;
  optional?: boolean;
  /** A shorter period makes a later pass delete more. */
  deletes?: boolean;
  note?: string;
}

const FIELDS: readonly FieldDef[] = [
  { key: 'events_hot_days', label: 'Events, fast storage', unit: 'days' },
  { key: 'events_total_days', label: 'Events, in all', unit: 'days', deletes: true },
  {
    key: 'internal_events_days',
    label: 'Events from internal decoys',
    unit: 'days',
    optional: true,
    deletes: true,
  },
  { key: 'credentials_days', label: 'Captured credentials', unit: 'days', deletes: true },
  {
    key: 'captures_days',
    label: 'Packet captures and payloads',
    unit: 'days',
    deletes: true,
    note: 'Deletes nothing yet: recordings do not expire',
  },
  { key: 'source_rollup_days', label: 'Per-source roll-ups', unit: 'days', deletes: true },
  { key: 'aggregates_days', label: 'Aggregates', unit: 'days', optional: true, deletes: true },
  {
    key: 'case_legal_days',
    label: 'Cases, legal period after closing',
    unit: 'days',
    deletes: true,
    note: 'Written on a case when it is closed',
  },
  { key: 'audit_min_days', label: 'Audit log (at least 395)', unit: 'days' },
  { key: 'staging_days', label: 'Staging', unit: 'days' },
  { key: 'downsample_lag_hours', label: 'Down-sampling lag', unit: 'hours' },
];

type Draft = Record<NumKey | OptKey, string>;

/** What the fast-storage period does: it only moves events, and only where a volume is set. */
const coldNote = (volume: string | null | undefined) =>
  volume
    ? `Older events move to the volume ${volume}`
    : 'No cold volume is set: events are not moved';

function toDraft(s: RetentionSettings): Draft {
  const d = {} as Draft;
  for (const f of FIELDS) {
    const v = s[f.key];
    d[f.key] = v === null || v === undefined ? '' : String(v);
  }
  return d;
}

/**
 * Periods that get shorter and so make a later pass delete more (the server's own list: an
 * optional period that appears counts, fast storage only moves data).
 */
export function shortened(cur: RetentionSettings, next: RetentionSettings): string[] {
  return FIELDS.filter((f) => {
    if (!f.deletes) return false;
    const a = cur[f.key];
    const b = next[f.key];
    if (b === null || b === undefined) return false;
    return a === null || a === undefined || b < a;
  }).map((f) => f.label);
}

/** What an answer shows of why its settings are not carried out. */
export function enforcementReasons(view: RetentionView, refused: boolean): string[] {
  if (refused) return ['The server says it cannot apply retention settings to the stores.'];
  const pass = view.last_pass;
  if (!pass) return ['No expiry pass is recorded.'];
  const reasons: string[] = [];
  if (view.updated_at && Date.parse(pass.finished_at) < Date.parse(view.updated_at))
    reasons.push('The last pass finished before the last change: none has run with it yet.');
  if (pass.counted_only) reasons.push('The last pass only counted: it deleted nothing.');
  else if (pass.counts.more) reasons.push('The last pass left some for a later one.');
  if (pass.problems.length > 0) reasons.push('The last pass reported problems.');
  return reasons.length > 0 ? reasons : ['Nothing in this answer says why.'];
}

/** Retention and privacy settings (docs/06 §8): read, change with If-Match and a confirmation. */
export function RetentionPage() {
  return (
    <Page>
      <PageHeader
        title="Retention"
        description="How long each kind of data is kept. A period below its documented floor takes a second administrator; the audit log is always kept at least 13 months."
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
  return (
    <div className={styles.stack}>
      <Enforcement view={q.data} />
      <LastPass view={q.data} />
      {/* Keyed by revision: a new revision (after a save or a reload) starts a fresh draft. */}
      <RetentionForm key={q.data.etag} view={q.data} refetch={() => void q.refetch()} />
    </div>
  );
}

/** Whether the stores are made to follow the settings, as far as the answer tells. */
function Enforcement({ view }: { view: RetentionView }) {
  const refused = useNotConfigured('replaceRetention') !== null;
  // The server's own reasons, when the answer carries them.
  const said = view.not_enforced ?? [];
  return (
    <Card title="Applied to the stores">
      <div className={styles.stack}>
        <div>
          <Badge tone={view.enforced ? 'success' : 'warning'}>
            {view.enforced ? 'Enforced' : 'Not enforced'}
          </Badge>
        </div>
        {view.enforced ? (
          <p style={{ margin: 0 }}>
            The server reports these settings as carried out: the last expiry pass deleted under
            them, recently, with nothing left over and no problem.
          </p>
        ) : (
          <>
            <p style={{ margin: 0 }}>
              The server does not report these settings as carried out: do not count on the stores
              following them.
            </p>
            {said.length > 0 ? (
              <ul aria-label="What the server says" style={{ margin: 0 }}>
                {said.map((r, i) => (
                  <li key={i}>
                    {r.detail}
                    <span className={styles.muted}> ({r.reason})</span>
                  </li>
                ))}
              </ul>
            ) : (
              <>
                <ul aria-label="What this answer shows" style={{ margin: 0 }}>
                  {enforcementReasons(view, refused).map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
                <p className={styles.muted} style={{ margin: 0 }}>
                  This answer names no reason; the server writes its reasons to its log.
                </p>
              </>
            )}
          </>
        )}
        <NotConfiguredNotice
          operation="replaceRetention"
          consequence="The periods below are what is recorded here; they cannot be changed."
        />
      </div>
    </Card>
  );
}

/**
 * What kind of pass it was. A pass that ran to delete may have failed before deleting anything,
 * so "deleted" is said of the counts only.
 */
function passResult(pass: NonNullable<RetentionView['last_pass']>): string {
  if (pass.counted_only) return 'Only counted: nothing was deleted';
  return pass.problems.length > 0 ? 'Ran to delete, and reported problems' : 'Ran to delete';
}

/** What no pass removes of the session recordings, when the server says it. */
function recordingRows(
  pass: NonNullable<RetentionView['last_pass']>,
  now: number,
): [string, ReactNode][] {
  const r = pass.recordings;
  if (!r) return [];
  return [
    [
      'Recordings that cannot be read',
      r.unreadable === 0 ? 'None' : `${formatInt(r.unreadable)}: what they name is kept`,
    ],
    [
      'Stored files no record names',
      r.unnamed ? (
        <span key="n">
          {formatInt(r.unnamed.objects)} ({formatBytes(r.unnamed.bytes)}), never deleted; counted{' '}
          <When at={r.unnamed.counted_at} now={now} />
        </span>
      ) : (
        'Not counted yet'
      ),
    ],
  ];
}

/** `last_pass`: what the last expiry pass deleted, or only counted. */
function LastPass({ view }: { view: RetentionView }) {
  const now = useNowTicking();
  const pass = view.last_pass;
  if (!pass)
    return (
      <Card title="Last expiry pass">
        <p style={{ margin: 0 }}>No expiry pass is recorded.</p>
      </Card>
    );
  const said = pass.counted_only ? 'it would delete' : 'deleted';
  return (
    <Card title="Last expiry pass">
      <div className={styles.stack}>
        <KeyValues
          label="Last expiry pass"
          items={[
            ['Finished', <When key="f" at={pass.finished_at} now={now} />],
            ['Result', passResult(pass)],
            [`Events ${said}`, formatInt(pass.counts.events)],
            [`Attempted-credential records ${said}`, formatInt(pass.counts.credential_records)],
            [`Session recordings ${said}`, formatInt(pass.counts.captures)],
            // `more`: a per-run limit, but also a pass that failed or was overtaken.
            ['Left some for a later pass', pass.counts.more ? 'Yes' : 'No'],
            ['What cases keep', pass.held ? 'Left out' : 'No case was keeping anything'],
            ...recordingRows(pass, now),
            [
              'Problems',
              pass.problems.length === 0 ? (
                'None reported'
              ) : (
                <ul key="p" style={{ margin: 0 }}>
                  {pass.problems.map((p, i) => (
                    <li key={`${i}:${p}`}>{p}</li>
                  ))}
                </ul>
              ),
            ],
          ]}
        />
        {pass.counted_only && (
          <p style={{ margin: 0 }}>Deletion starts one interval after a count.</p>
        )}
        {view.updated_at && Date.parse(pass.finished_at) < Date.parse(view.updated_at) && (
          <p style={{ margin: 0 }}>This pass ran before the last change of the settings.</p>
        )}
      </div>
    </Card>
  );
}

function RetentionForm({ view, refetch }: { view: RetentionView; refetch: () => void }) {
  const now = useNowTicking();
  const navigate = useNavigate();
  const toast = useToast();
  const replace = useReplaceRetention();
  const access = useOperationAccess('replaceRetention');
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
      if (raw === '' || !Number.isInteger(n) || n < 0) bad.push(f.label);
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
          <p className={styles.muted} style={{ margin: 0 }}>
            {SHORTER_PERIOD_NOTE} Events, credentials and files that a case keeps stay.
          </p>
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
                      f.key === 'events_hot_days'
                        ? coldNote(view.settings.events_cold_volume)
                        : (f.note ?? null),
                    ]
                      .filter(Boolean)
                      .join('. ') || undefined
                  }
                >
                  <TextInput
                    type="number"
                    min={0}
                    value={draft[f.key]}
                    disabled={!access.allowed}
                    onChange={(e) => setDraft((d) => ({ ...d, [f.key]: e.target.value }))}
                  />
                </Field>
              );
            })}
          </div>
          <NotCoveredNote items={view.not_covered} />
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
              disabled={!access.allowed || parsed.bad.length > 0 || replace.isPending}
              title={access.allowed ? undefined : access.reason}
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
        <ConfirmSave
          current={view.settings}
          next={confirm}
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

/** The confirmation of a change: what it does, and what the server counts for it. */
function ConfirmSave({
  current,
  next,
  onClose,
  onConfirm,
}: {
  current: RetentionSettings;
  next: RetentionSettings;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const count = useRetentionCount(next);
  const short = shortened(current, next);
  const legal =
    next.case_legal_days === current.case_legal_days
      ? ''
      : ' The legal period is written on a case when it is closed: this changes it for cases closed from now on, and for closed cases without a date.';
  return (
    <ConfirmDialog
      title={short.length > 0 ? 'Shorten retention?' : 'Save retention?'}
      description={
        (short.length > 0
          ? `Getting shorter: ${short.join(', ')}. ${SHORTER_PERIOD_NOTE}`
          : 'No period gets shorter. The new periods apply from the next expiry pass.') + legal
      }
      confirmLabel={short.length > 0 ? 'Shorten retention' : 'Save'}
      tone={short.length > 0 ? 'danger' : 'primary'}
      // Not before the count is on screen, or known to be unavailable.
      busy={count.counting}
      onClose={onClose}
      onConfirm={onConfirm}
    >
      <RetentionCount count={count} settings={next} inForce={current} />
    </ConfirmDialog>
  );
}
