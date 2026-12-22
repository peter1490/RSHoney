import type { AlertSessionCoverage } from '@/api/schemas';
import { formatInt } from '@/lib/format';
import { Banner } from './Banner';

/**
 * What a case keeps of an alert with more sessions than its list (`evidence_sessions`). The
 * server's total is a lower bound.
 */
export function coverageSentence(c: AlertSessionCoverage): string {
  return c.complete
    ? `The case keeps all ${formatInt(c.sessions_kept)} sessions of this alert.`
    : `The case keeps ${formatInt(c.sessions_kept)} of at least ${formatInt(c.sessions_total)} sessions of this alert; the others may not be kept. Attach them to the case as session items.`;
}

export function SessionCoverageNote({ coverage }: { coverage: AlertSessionCoverage }) {
  return (
    <Banner tone={coverage.complete ? 'info' : 'warning'} label="Sessions kept as evidence">
      <span>{coverageSentence(coverage)}</span>
    </Banner>
  );
}

/** The rule of the server for an alert whose list was cut. */
export const CUT_ALERT_RULE =
  'A case keeps them all only when the alert is grouped by source address or decoy; otherwise ' +
  'only the listed ones.';
