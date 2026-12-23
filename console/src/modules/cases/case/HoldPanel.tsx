import { Lock } from 'lucide-react';
import { useState } from 'react';
import { useNavigate } from 'react-router';
import { errorSentence, isApiError, mayHaveBeenDone, useNotConfigured } from '@/api';
import type { CaseView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  Card,
  ChangeError,
  Dialog,
  Field,
  NotConfiguredNotice,
  Textarea,
  useToast,
} from '@/components';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useHoldCase, useRequestHoldRelease } from '../data';
import styles from '../cases.module.css';

/** What the server keeps of the case from expiry, as far as the case itself says. */
export function keptSentence(c: CaseView, now: number): string {
  if (c.legal_hold) return 'Kept while the hold stands.';
  if (c.status !== 'closed') return 'Kept while the case is open.';
  if (!c.retain_until)
    return 'Closed before a date was written on it: kept for the legal period of the retention settings, counted from the closure.';
  const until = `${formatTimestamp(c.retain_until)} (${formatRelative(c.retain_until, now)})`;
  return Date.parse(c.retain_until) > now
    ? `Kept until ${until}: the legal period after closing.`
    : `The legal period ended ${until}: its events and credential records may expire. Files attached to it are still kept.`;
}

/** What a hold covers, from the server's own rule. */
const COVERS =
  'While the case is on hold, expiry deletes nothing it refers to: the events, credential ' +
  'records and stored files of its items, and the sessions of the alerts linked to it. An alert ' +
  'with more sessions than it lists keeps them all only when it is grouped by source address or ' +
  'decoy. A note keeps nothing. Where the object store has object lock, the stored files are ' +
  'locked too.';

/** The answer came from the API, so it is over; a request with no answer may still be running. */
const answered = (error: unknown) =>
  isApiError(error) &&
  !['network', 'unexpected_response', 'contract_violation'].includes(error.code);

/** What the case says after a `holdCase` that did not confirm: only a fresh read counts. */
export function holdOutcome(wasHeld: boolean, now: boolean | null, error: unknown): string {
  if (now === null)
    return 'The case could not be read again: whether it is on hold is not known. Read it again before you try again.';
  if (now)
    return wasHeld
      ? 'Read again: the case is still on legal hold. Its stored files may not be marked: do it again.'
      : 'Read again: the case is on legal hold. Its stored files may not be marked: mark them again.';
  return answered(error)
    ? 'Read again: the case is not on legal hold. Nothing was stored; you can try again.'
    : 'Read again: the case does not show a hold. The request may still be under way: read it again before you try again.';
}

interface Failure {
  error: unknown;
  wasHeld: boolean;
  /** Whether the fresh read shows a hold; null when it failed. */
  now: boolean | null;
}

/** `holdCase`: puts the case on hold, or marks the stored files of a held case again. */
function HoldDialog({
  c,
  reread,
  onClose,
}: {
  c: CaseView;
  reread: () => Promise<CaseView | null>;
  onClose: () => void;
}) {
  const hold = useHoldCase();
  const toast = useToast();
  const missing = useNotConfigured('holdCase');
  const [reason, setReason] = useState('');
  const [failed, setFailed] = useState<Failure | null>(null);
  const [reading, setReading] = useState(false);
  const held = !!c.legal_hold;
  const busy = hold.isPending || reading;
  const ready = reason.trim() !== '' && !missing && !busy;

  const submit = async () => {
    if (!ready) return;
    setFailed(null);
    const wasHeld = held;
    try {
      await hold.hold(c.id, reason.trim());
      toast.show({
        title: wasHeld ? 'Stored files marked again' : 'Case on legal hold',
        tone: 'success',
      });
      onClose();
    } catch (error) {
      setReading(true);
      const fresh = await reread();
      setReading(false);
      setFailed({ error, wasHeld, now: fresh ? !!fresh.legal_hold : null });
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={held ? 'Mark stored files again' : 'Put on legal hold'}
      description={
        held
          ? 'The hold stays as it is; its stored files are marked again. The reason is recorded in the audit log.'
          : `${COVERS} Lifting a hold takes two administrators.`
      }
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!ready}
            title={missing?.detail}
            onClick={() => void submit()}
          >
            {held ? 'Mark again' : 'Put on hold'}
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
        <NotConfiguredNotice operation="holdCase" consequence="Nothing was changed." />
        <Field label="Reason" hint="Why the evidence must be kept (1 to 1000 characters).">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
          />
        </Field>
        {failed &&
          (mayHaveBeenDone(failed.error) ? (
            <Banner tone="danger" label="Hold not confirmed">
              <p style={{ margin: 0 }}>{errorSentence(failed.error)}</p>
              <p style={{ margin: 0 }}>{holdOutcome(failed.wasHeld, failed.now, failed.error)}</p>
            </Banner>
          ) : (
            <ChangeError error={failed.error} />
          ))}
      </form>
    </Dialog>
  );
}

/** Files the admin change `legal_hold_release`: a second administrator decides it. */
function ReleaseDialog({ c, onClose }: { c: CaseView; onClose: () => void }) {
  const request = useRequestHoldRelease();
  const navigate = useNavigate();
  const toast = useToast();
  const missing = useNotConfigured('requestAdminChange', 'legal_hold_release');
  const [reason, setReason] = useState('');
  const ok = [...reason.trim()].length >= 3 && !missing;
  const submit = async () => {
    if (!ok) return;
    try {
      const r = await request.run(c.id, reason.trim());
      toast.show({
        title: 'Release requested',
        description:
          'The case stays on hold until a second administrator approves and it is executed.',
        tone: 'success',
      });
      navigate(paths.adminChange(r.body.id));
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title="Request to lift the legal hold"
      description="A second administrator approves it; then an administrator executes it. The case stays on hold until then, and stays on hold if the release fails."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={request.isPending}
            disabled={!ok}
            title={missing?.detail}
            onClick={() => void submit()}
          >
            Request release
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
        <NotConfiguredNotice operation="requestAdminChange" variant="legal_hold_release" />
        <Field label="Reason" hint="3 to 1000 characters, recorded in the audit log.">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
          />
        </Field>
        <ChangeError error={request.error} />
      </form>
    </Dialog>
  );
}

/**
 * The evidence of a case: its legal hold and how long it is kept. A hold shows only once the
 * server says so, and stays shown until a release has been executed.
 */
export function HoldPanel({ c, reread }: { c: CaseView; reread: () => Promise<CaseView | null> }) {
  const now = useNowTicking();
  const hold = useOperationAccess('holdCase');
  const release = useOperationAccess('requestAdminChange', 'legal_hold_release');
  const [dialog, setDialog] = useState<'hold' | 'release' | null>(null);
  const h = c.legal_hold;
  return (
    <Card title="Evidence and legal hold">
      <dl className={styles.kv}>
        <dt>Legal hold</dt>
        <dd>
          {h ? `On hold since ${formatTimestamp(h.set_at)}, set by ${h.set_by}` : 'Not on hold'}
        </dd>
        {h && (
          <>
            <dt>Why</dt>
            <dd className={styles.note}>{h.reason}</dd>
          </>
        )}
        <dt>Evidence</dt>
        <dd>{keptSentence(c, now)}</dd>
      </dl>
      {h && (
        <p className={styles.muted}>
          Lifting takes two administrators. The case stays on hold until the release is executed.
        </p>
      )}
      <NotConfiguredNotice operation="holdCase" consequence="No hold can be set from here." />
      <div className={styles.actions}>
        <Button
          size="sm"
          icon={<Lock size={14} aria-hidden="true" />}
          disabled={!hold.allowed}
          title={hold.allowed ? undefined : hold.reason}
          onClick={() => setDialog('hold')}
        >
          {h ? 'Mark stored files again…' : 'Put on legal hold…'}
        </Button>
        {h && (
          <Button
            size="sm"
            disabled={!release.allowed}
            title={release.allowed ? undefined : release.reason}
            onClick={() => setDialog('release')}
          >
            Request to lift the hold…
          </Button>
        )}
      </div>
      {dialog === 'hold' && <HoldDialog c={c} reread={reread} onClose={() => setDialog(null)} />}
      {dialog === 'release' && <ReleaseDialog c={c} onClose={() => setDialog(null)} />}
    </Card>
  );
}
