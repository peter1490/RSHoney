import { Link } from 'react-router';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import styles from './profiles.module.css';

export interface LabSourceProps {
  provenance?: S.LabProvenance | null;
  worker?: S.LabWorkerRef | null;
  job?: S.LabReplayId | null;
}

/**
 * What a lab result rests on: the reference it was measured against, the worker that reported
 * it and the job. A result is only as trustworthy as that machine.
 */
export function LabSource({ provenance, worker, job }: LabSourceProps) {
  if (!provenance && !worker && !job) return null;
  return (
    <p className={styles.muted}>
      {provenance && (
        <>
          Measured against <span className="mono">{provenance.reference}</span> (image{' '}
          <span className="mono">{provenance.image_digest}</span>).{' '}
        </>
      )}
      {worker && <>Reported by {worker.name}. </>}
      {job && <Link to={paths.labJobs(job)}>Lab job {job}</Link>}
    </p>
  );
}
