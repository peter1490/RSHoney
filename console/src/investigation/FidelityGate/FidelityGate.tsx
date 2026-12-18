import { isApiError, useApiQuery } from '@/api';
import type { GateStatus, LabVerdict, LayerState } from '@/api/schemas';
import { Badge, ErrorState, Skeleton, type BadgeTone } from '@/components';
import { formatTimestamp } from '@/lib/format';
import styles from './FidelityGate.module.css';

/** The scorecard of a profile reference (`name@version`, or a bare name for every version). */
export function useFidelityScorecard(ref: string | null) {
  const [name, version] = (ref ?? '').split('@');
  return useApiQuery(
    'getFidelityScorecard',
    ref && name ? { path: { name }, query: { version: version || undefined } } : null,
    { retry: false },
  );
}

const GATE_LABEL: Record<GateStatus, string> = {
  passed: 'Gate passed',
  failed: 'Gate failed',
  not_measured: 'Not measured',
};
const GATE_TONE: Record<GateStatus, BadgeTone> = {
  passed: 'success',
  failed: 'danger',
  not_measured: 'warning',
};
const VERDICT_LABEL: Record<LabVerdict, string> = {
  pass: 'Lab verdict: pass',
  fail: 'Lab verdict: fail',
  incomplete: 'Lab verdict: incomplete',
};
const LAYER_LABEL: Record<LayerState, string> = {
  passed: 'passed',
  failed: 'failed',
  'not-measured': 'not measured',
  waived: 'waived',
};

/**
 * The fidelity gate of a profile version (docs/03 §10, W4), read from the profiles module's
 * `getFidelityScorecard`: shown before a decoy or an exposure request is filed, and before an
 * approver grants it, so both see how close to the real system the decoy will answer.
 * Informational: the API decides.
 */
export function FidelityGate({ profile }: { profile: string }) {
  const score = useFidelityScorecard(profile || null);
  const version = score.data?.versions.find((v) => v.profile === profile) ?? null;
  const gate = version?.gate?.status ?? 'not_measured';
  return (
    <section aria-label={`Fidelity gate of ${profile}`} className={styles.stack}>
      {score.isPending ? (
        <Skeleton height={60} />
      ) : score.isError ? (
        isApiError(score.error) && (score.error.isUnavailable || score.error.isNotFound) ? (
          <p className={styles.notice} style={{ margin: 0 }}>
            No fidelity scorecard for {profile}: the lab has not measured it, or the scorecard is
            not available yet. Deploy it to the lab first.
          </p>
        ) : (
          <ErrorState error={score.error} compact />
        )
      ) : !version ? (
        <p className={styles.notice} style={{ margin: 0 }}>
          No scorecard for {profile}.
        </p>
      ) : (
        <>
          <p className={styles.row} style={{ margin: 0 }}>
            <Badge tone={GATE_TONE[gate]}>{GATE_LABEL[gate]}</Badge>
            {version.scorecard && (
              <Badge tone={version.scorecard.verdict === 'pass' ? 'success' : 'warning'}>
                {VERDICT_LABEL[version.scorecard.verdict]}
              </Badge>
            )}
            {version.signature && (
              <Badge tone={version.signature.status === 'verified' ? 'success' : 'warning'}>
                Signature {version.signature.status}
              </Badge>
            )}
            {version.gate?.measured_at && (
              <span className={styles.small}>
                measured {formatTimestamp(version.gate.measured_at)}
              </span>
            )}
          </p>
          {gate !== 'passed' && (
            <p className={styles.notice} style={{ margin: 0 }}>
              This version has not passed the fidelity gate: an attacker may tell it from the real
              system. Keep it in the lab or on a canary until it passes.
            </p>
          )}
          {(version.gate?.reasons ?? []).length > 0 && (
            <ul className={styles.list} aria-label="Gate reasons">
              {(version.gate?.reasons ?? []).map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          )}
          {version.scorecard && version.scorecard.layers.length > 0 && (
            <ul className={styles.list} aria-label="Layers">
              {version.scorecard.layers.map((l) => (
                <li key={l.name}>
                  {l.name}: {LAYER_LABEL[l.state]}
                  {l.detail ? ` — ${l.detail}` : ''}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}

/** Whether the gate of `profile` passed (undefined while unknown). */
export function useGatePassed(profile: string): boolean | undefined {
  const score = useFidelityScorecard(profile || null);
  if (!score.data) return undefined;
  const v = score.data.versions.find((x) => x.profile === profile);
  return v?.gate?.status === 'passed';
}
