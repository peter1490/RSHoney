/**
 * Small pieces the cases pages share: labels, field errors of a refused change, a note banner and
 * the link of an attached item. Candidates for `src/components/` (Banner, fieldErrorsOf).
 */

import { Link } from 'react-router';
import type { CaseItemKind, CaseStatus } from '@/api/schemas';
import { paths } from '@/app/paths';
import { Badge, type BadgeTone } from '@/components';
import { EntityLink } from '@/investigation';
import { truncateMiddle } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import styles from './cases.module.css';

export const STATUS_LABEL: Record<CaseStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  closed: 'Closed',
};

const STATUS_TONE: Record<CaseStatus, BadgeTone> = {
  open: 'info',
  investigating: 'warning',
  closed: 'neutral',
};

export function StatusBadge({ status }: { status: CaseStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{STATUS_LABEL[status]}</Badge>;
}

export const ITEM_KIND_LABEL: Record<CaseItemKind, string> = {
  alert: 'Alert',
  session: 'Session',
  artifact: 'Artifact',
  token_trip: 'Token trip',
  note: 'Note',
};

/** Timeline actions the API records (crates/rsh-api cases model), in words. */
export const TIMELINE_ACTION_LABEL: Record<string, string> = {
  opened: 'Opened',
  item_added: 'Item attached',
  assigned: 'Assigned',
  status: 'State changed',
  retitled: 'Retitled',
  described: 'Description changed',
  severity: 'Severity changed',
  tagged: 'Tags changed',
  resolution: 'Resolution changed',
  synced: 'Synchronised with the case tool',
  evidence_exported: 'Evidence exported',
};

const SHA256 = /^[0-9a-f]{64}$/;

/**
 * Where an attached object leads: sessions and artifacts (by digest) to their pages, alerts to
 * the alert page, token trips to the trip list filtered on that trip (trips have no page of their
 * own). References are shown as text and only ever placed in a URL through `paths`.
 */
export function ItemRef({ kind, refId }: { kind: CaseItemKind; refId: string }) {
  if (kind === 'session') return <EntityLink kind="session" id={refId} />;
  if (kind === 'artifact' && SHA256.test(refId)) return <EntityLink kind="artifact" id={refId} />;
  const to =
    kind === 'alert'
      ? paths.alert(refId)
      : kind === 'token_trip'
        ? paths.honeytokenList('trips', `id:${quoteValue(refId)}`)
        : paths.artifacts;
  const where =
    kind === 'alert'
      ? 'Detection & alerting'
      : kind === 'token_trip'
        ? 'Honeytokens'
        : 'Artifacts & malware';
  return (
    <Link
      to={to}
      className={styles.refLink}
      title={`${ITEM_KIND_LABEL[kind]} ${refId}, in ${where}`}
    >
      <span className="mono">{truncateMiddle(refId, 24)}</span>
      {/* The name keeps what is shown, and says what it is and where it leads. */}
      <span className="visually-hidden">
        {' '}
        ({ITEM_KIND_LABEL[kind]} {refId}, opens {where})
      </span>
    </Link>
  );
}
