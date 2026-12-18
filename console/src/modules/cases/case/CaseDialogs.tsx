import { useState } from 'react';
import type { SyncResult } from '@/api/schemas';
import {
  Banner,
  Button,
  Checkbox,
  CopyButton,
  describeError,
  Dialog,
  Field,
  Textarea,
  useToast,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useExportCaseEvidence, useSyncCase } from '../data';
import { STATUS_LABEL } from '../ui';
import styles from '../cases.module.css';
import { fieldErrorsOf } from '@/api';

/**
 * Starts an evidence export (`exportCaseEvidence`, 202): a reason for the custody record and the
 * choice to scrub internals from the documents. The record says the job is queued; the page then
 * shows the export, whose manifest appears once packaged.
 */
export function ExportDialog({
  caseId,
  onClose,
  onStarted,
}: {
  caseId: string;
  onClose: () => void;
  onStarted: (exportId: string) => void;
}) {
  const run = useExportCaseEvidence();
  const toast = useToast();
  const [reason, setReason] = useState('');
  const [redact, setRedact] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const submit = async () => {
    setError(null);
    try {
      const { body } = await run.start(caseId, { reason: reason.trim(), redact_internals: redact });
      const state = body.status?.state ?? 'queued';
      toast.show({
        title: 'Evidence export accepted',
        description:
          state === 'ready'
            ? 'Packaged: the manifest is ready.'
            : 'Queued: it is packaged in the background.',
        tone: state === 'ready' ? 'success' : 'info',
      });
      onStarted(body.id);
    } catch (err) {
      setError(err);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title="Export evidence"
      description="Packages the case and what it references with a SHA-256 manifest and a custody record. The export is audited."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={run.isPending}
            disabled={reason.trim() === ''}
            onClick={() => void submit()}
          >
            Export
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
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(error)}</Banner>
        )}
        <Field label="Reason (recorded in the custody record)" error={errors.reason}>
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
          />
        </Field>
        <Checkbox
          label="Scrub decoy addresses, sensor identities and internal host names from the documents"
          checked={redact}
          onChange={(e) => setRedact(e.target.checked)}
        />
      </form>
    </Dialog>
  );
}

function SyncOutcome({ r }: { r: SyncResult }) {
  return (
    <div className={styles.form} aria-label="Synchronisation result">
      <Banner tone={r.applied.length > 0 ? 'warning' : 'info'}>
        {r.applied.length > 0
          ? `Taken from the case tool, where it changed last: ${r.applied.join(', ')}.`
          : 'Nothing was taken from the case tool: the case was pushed to it.'}
      </Banner>
      <dl className={styles.kv}>
        <dt>Key there</dt>
        <dd className="mono">{r.remote.key}</dd>
        <dt>State there</dt>
        <dd>{r.remote.status ? STATUS_LABEL[r.remote.status] : 'Not mapped'}</dd>
        <dt>Assignee there</dt>
        <dd className="mono">{r.remote.assignee ?? 'Unassigned'}</dd>
        <dt>Last change there</dt>
        <dd>{formatTimestamp(r.remote.updated_at)}</dd>
        {r.remote.url && (
          <>
            <dt>Address there</dt>
            <dd>
              <span className={styles.mono}>{r.remote.url}</span>{' '}
              <CopyButton value={r.remote.url} label="Copy the address in the case tool" />
            </dd>
          </>
        )}
      </dl>
    </div>
  );
}

/**
 * Two-way synchronisation with the external case tool (`syncCase`, 202). It writes outside the
 * platform, so it asks first; the answer shows the state the API reports on both sides.
 */
export function SyncDialog({
  caseId,
  system,
  onClose,
}: {
  caseId: string;
  system: string | null;
  onClose: () => void;
}) {
  const sync = useSyncCase();
  const toast = useToast();
  const [result, setResult] = useState<SyncResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setError(null);
    try {
      const { body } = await sync.sync(caseId);
      setResult(body);
      toast.show({ title: 'Synchronised with the case tool', tone: 'success' });
    } catch (err) {
      setError(err);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={result ? 'Synchronised' : 'Synchronise with the case tool?'}
      description={
        result
          ? undefined
          : `The case is written to ${system ?? 'the external case tool'}, outside the platform. When the case changed last there, its state and assignee are taken from there first.`
      }
      size="sm"
      footer={
        result ? (
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button variant="primary" loading={sync.isPending} onClick={() => void submit()}>
              Synchronise
            </Button>
          </>
        )
      }
    >
      {error !== null && <Banner tone="danger">{describeError(error)}</Banner>}
      {result && <SyncOutcome r={result} />}
    </Dialog>
  );
}
