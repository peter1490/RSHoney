/**
 * What the lab says about one version beside its score: the last drift check, and asking for a
 * new measurement. Asking queues a job (202): it waits for a lab worker, and nothing is scored
 * until one reports.
 */

import { FlaskConical } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import { Button, ChangeError, Field, TextInput, NotConfiguredNotice } from '@/components';
import { labPresenceText } from '@/domain/lab';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useCreateMeasurement } from './data';
import { LabSource } from './LabSource';
import styles from './profiles.module.css';

const REFERENCE = /^[a-z0-9._-]{1,64}$/;

export function DriftCheck({ drift }: { drift: S.DriftSummary | null | undefined }) {
  if (!drift) return <p className={styles.muted}>No drift check of this version.</p>;
  const listed = drift.changed_probes ?? [];
  return (
    <div className={styles.panel}>
      <p className={drift.changed > 0 ? styles.warning : styles.notice}>
        Drift check of {formatTimestamp(drift.checked_at)}: {formatInt(drift.changed)} of{' '}
        {formatInt(drift.compared)} compared probes differ from{' '}
        <span className="mono">{drift.provenance.reference}</span>.
        {drift.alert && (
          <>
            {' '}
            <Link to={paths.alert(drift.alert)}>Its alert</Link>
          </>
        )}
      </p>
      {listed.length > 0 && (
        <ul className={styles.list} aria-label="Probes that drifted">
          {listed.map((p) => (
            <li key={p} className="mono">
              {p}
            </li>
          ))}
        </ul>
      )}
      {(drift.not_reported ?? 0) > 0 && (
        <p className={styles.muted}>
          The lab left {formatInt(drift.not_reported ?? 0)} probes out of its report.
        </p>
      )}
      {drift.detail && <p className={styles.muted}>Lab note: {drift.detail}</p>}
      <LabSource provenance={drift.provenance} worker={drift.worker} job={drift.job} />
    </div>
  );
}

/** Asks the lab to score a version, or to check it against a reference build for drift. */
export function MeasureRequest({ name, version }: { name: string; version: string }) {
  const access = useOperationAccess('createProfileLabJob');
  const measure = useCreateMeasurement();
  const now = useNowTicking();
  const [reference, setReference] = useState('');
  const [queued, setQueued] = useState<S.LabJobView | null>(null);
  const referenceOk = REFERENCE.test(reference);
  const ref = `${name}@${version}`;

  const ask = async (kind: 'score' | 'drift') => {
    setQueued(null);
    try {
      const r = await measure.mutateAsync({
        path: { name },
        body: { version, kind, ...(kind === 'drift' ? { reference } : {}) },
      });
      setQueued(r.body.job);
    } catch {
      // Shown below.
    }
  };

  return (
    <section className={styles.panel} aria-label={`Ask the lab about ${ref}`}>
      <p className={styles.muted}>
        The lab compares bytes only: it measures no timing and no fingerprints, so its verdict is
        never a pass, and it moves no channel. The promotion gate is the registry’s.
      </p>
      <NotConfiguredNotice operation="createProfileLabJob" />
      <div className={styles.row}>
        <Button
          icon={<FlaskConical size={14} aria-hidden="true" />}
          disabled={!access.allowed}
          title={access.allowed ? undefined : access.reason}
          loading={measure.isPending}
          onClick={() => void ask('score')}
        >
          Ask the lab to score it
        </Button>
        <Field label="Lab reference" hint="The build to check it against (a-z, 0-9, . _ -)">
          <TextInput
            size="sm"
            value={reference}
            onChange={(e) => setReference(e.target.value)}
            maxLength={64}
            aria-invalid={reference !== '' && !referenceOk}
          />
        </Field>
        <Button
          disabled={!access.allowed || !referenceOk}
          title={
            !access.allowed
              ? access.reason
              : !referenceOk
                ? 'Name the lab reference to check the version against'
                : undefined
          }
          loading={measure.isPending}
          onClick={() => void ask('drift')}
        >
          Check for drift
        </Button>
      </div>
      {queued && (
        <p className={styles.notice} role="status" aria-label="Queued measurement">
          Queued as <Link to={paths.labJobs(queued.id)}>lab job {queued.id}</Link>: nothing is
          measured yet. {labPresenceText(queued.lab, now)}
        </p>
      )}
      <ChangeError error={measure.error} label="Nothing was queued" />
    </section>
  );
}
