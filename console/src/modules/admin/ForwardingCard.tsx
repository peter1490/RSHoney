import { useState } from 'react';
import { useNotConfigured } from '@/api';
import type { AuditRecord, ForwardingStatus, IntegrationView } from '@/api/schemas';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  type BadgeTone,
  Button,
  Card,
  ChangeError,
  Checkbox,
  Dialog,
  Field,
  KeyValues,
  NotConfiguredNotice,
  Textarea,
  useToast,
  When,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useBreakRecords, useResetAuditForwarding } from './data';
import { styles } from './ui';

/** Whether the server forwards to this destination at all (`forwarding()`). */
export const forwards = (i: IntegrationView) => i.enabled && i.forward_audit;

/**
 * Where forwarding stands in one word. A state that was not reported is never a good one, and
 * "stopped" and "failing" come before what was once taken.
 */
export function forwardingState(i: IntegrationView): { label: string; tone: BadgeTone } | null {
  if (!i.forward_audit) return null;
  if (!i.enabled) return { label: 'Disabled: nothing is sent', tone: 'neutral' };
  const s = i.audit_forwarding;
  if (!s) return { label: 'No status reported', tone: 'neutral' };
  if (s.stopped) return { label: 'Stopped', tone: 'danger' };
  if (s.failures > 0 || s.problem) return { label: 'Failing', tone: 'warning' };
  if (s.last_seq === 0) return { label: 'Nothing taken yet', tone: 'neutral' };
  return { label: 'No failure reported', tone: 'success' };
}

/** What stopping means, by what the server says of where it stopped. */
function stopExplanation(s: ForwardingStatus): string {
  return typeof s.broken_at === 'number'
    ? `The stored log does not continue at record ${s.broken_at}: it was cut or changed there. A reset stops there again unless the break is accepted.`
    : 'Nothing more is sent. A reset sends the log again from its first record.';
}

/** Who accepted the break at `seq`, when and why, from the audit records of the resets. */
function acceptanceOf(records: readonly AuditRecord[], seq: number): AuditRecord | undefined {
  return records
    .filter((r) => r.outcome === 'success' && r.detail?.accept_break_at === seq)
    .sort((a, b) => b.seq - a.seq)[0];
}

function AcceptedBreaks({ id, breaks }: { id: string; breaks: readonly number[] }) {
  const audit = useOperationAccess('listAuditRecords');
  const records = useBreakRecords(id, audit.allowed);
  const missing = !audit.allowed
    ? 'Who accepted it and why is in the audit log, which your roles cannot read.'
    : records.isError
      ? 'Who accepted it and why could not be read from the audit log.'
      : !records.data
        ? 'Reading the audit log…'
        : 'Who accepted it and why is in the audit log.';
  return (
    <div>
      <h3 style={{ margin: 0 }}>Accepted breaks</h3>
      <p className={styles.muted} style={{ margin: 0 }}>
        The log sent does not continue at these records: it was cut or changed there, and an
        administrator accepted it.
      </p>
      <ul aria-label="Accepted breaks">
        {breaks.map((seq) => {
          const r = acceptanceOf(records.data?.items ?? [], seq);
          const reason = typeof r?.detail?.reason === 'string' ? r.detail.reason : null;
          return (
            <li key={seq}>
              Record {formatInt(seq)}:{' '}
              {r ? (
                <>
                  accepted by {r.actor.name ?? r.actor.id} on {formatTimestamp(r.at)}
                  {reason !== null && <span className={styles.note}>: {reason}</span>}
                </>
              ) : (
                missing
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** `resetAuditForwarding`: the log again from its first record, and a break if one is named. */
function ResetDialog({ i, onClose }: { i: IntegrationView; onClose: () => void }) {
  const reset = useResetAuditForwarding();
  const toast = useToast();
  const missing = useNotConfigured('resetAuditForwarding');
  const [reason, setReason] = useState('');
  const [accept, setAccept] = useState(false);
  const brokenAt = i.audit_forwarding?.broken_at;
  const named = typeof brokenAt === 'number' ? brokenAt : null;
  const ready = reason.trim() !== '' && !missing && !reset.isPending;
  const submit = async () => {
    if (!ready) return;
    try {
      await reset.run(i.id, reason.trim(), accept ? named : null);
      toast.show({
        title: 'Forwarding reset',
        description: 'It starts again at the first record of the log.',
        tone: 'success',
      });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title="Reset audit forwarding"
      description="The audit log is sent again from its first record, whatever was sent before: the receiver tells records apart by their sequence number and hash. The reset and its reason are recorded."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="danger"
            loading={reset.isPending}
            disabled={!ready}
            title={missing?.detail}
            onClick={() => void submit()}
          >
            {accept ? 'Accept the break and reset' : 'Reset'}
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
        <NotConfiguredNotice operation="resetAuditForwarding" consequence="Nothing was reset." />
        {named !== null && (
          <>
            <Checkbox
              label={`Accept that the audit log was cut or changed at record ${named}`}
              checked={accept}
              onChange={(e) => setAccept(e.target.checked)}
            />
            <p className={styles.muted} style={{ margin: 0 }}>
              {accept
                ? 'That record and what follows are sent; that record is marked with who accepted the break, when and why.'
                : `Without this, forwarding stops at record ${named} again.`}
            </p>
          </>
        )}
        <Field label="Reason" hint="1 to 500 characters, recorded in the audit log.">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={500}
          />
        </Field>
        <ChangeError error={reset.error} />
      </form>
    </Dialog>
  );
}

/** Where the audit log stands with one destination (`audit_forwarding`), and its reset. */
export function ForwardingCard({ i }: { i: IntegrationView }) {
  const now = useNowTicking();
  const access = useOperationAccess('resetAuditForwarding');
  const [resetting, setResetting] = useState(false);
  const state = forwardingState(i);
  if (!state) return null;
  const s = i.audit_forwarding;
  const off = !forwards(i)
    ? 'The integration is disabled: it does not forward the audit log'
    : access.allowed
      ? null
      : access.reason;
  return (
    <Card title="Audit forwarding">
      <div className={styles.stack}>
        <div>
          <Badge tone={state.tone}>{state.label}</Badge>
        </div>
        {s ? (
          <>
            <KeyValues
              label="Forwarding status"
              items={[
                [
                  'Last record taken',
                  s.last_seq === 0 ? 'None yet' : `Record ${formatInt(s.last_seq)}`,
                ],
                ['Taken', s.sent_at ? <When key="s" at={s.sent_at} now={now} /> : '—'],
                ['Failures since the last success', formatInt(s.failures)],
                ['Problem', s.problem ?? 'None reported'],
                ['Stopped', s.stopped ? 'Yes: nothing more is sent until it is reset' : 'No'],
              ]}
            />
            {s.stopped && (
              <p className={styles.warning} role="alert" style={{ margin: 0 }}>
                {stopExplanation(s)}
              </p>
            )}
            {(s.accepted_breaks ?? []).length > 0 && (
              <AcceptedBreaks id={i.id} breaks={s.accepted_breaks ?? []} />
            )}
          </>
        ) : (
          <p className={styles.muted} style={{ margin: 0 }}>
            The server reports nothing of this destination: either nothing was tried yet, or this
            server does not forward.
          </p>
        )}
        <NotConfiguredNotice
          operation="resetAuditForwarding"
          consequence="The audit log is not being sent from this server."
        />
        <div>
          <Button
            size="sm"
            disabled={off !== null}
            title={off ?? undefined}
            onClick={() => setResetting(true)}
          >
            Reset forwarding…
          </Button>
        </div>
      </div>
      {resetting && <ResetDialog i={i} onClose={() => setResetting(false)} />}
    </Card>
  );
}
