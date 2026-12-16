/**
 * Small pieces the cases pages share: labels, field errors of a refused change, a note banner and
 * the link of an attached item. Candidates for `src/components/` (Banner, fieldErrorsOf).
 */

import { AlertTriangle, Info } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { isApiError } from '@/api';
import type { CaseItemKind, CaseStatus } from '@/api/schemas';
import { paths } from '@/app/paths';
import { Badge, cx, type BadgeTone } from '@/components';
import { EntityLink } from '@/investigation';
import { truncateMiddle } from '@/lib/format';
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

/** Field errors of a refused change (422), by field name; `_` holds the problem's detail. */
export function fieldErrorsOf(error: unknown): Record<string, string> {
  if (!isApiError(error) || error.fieldErrors.length === 0) return {};
  const out: Record<string, string> = {};
  for (const f of error.fieldErrors) out[f.field] ??= f.message;
  return out;
}

export function Banner({
  tone = 'info',
  children,
  label,
}: {
  tone?: 'info' | 'warning' | 'danger';
  children: ReactNode;
  label?: string;
}) {
  const Icon = tone === 'info' ? Info : AlertTriangle;
  return (
    <div
      className={cx(styles.banner, styles[`banner_${tone}`])}
      role={tone === 'info' ? 'note' : 'alert'}
      aria-label={label}
    >
      <Icon size={16} aria-hidden="true" />
      <div className={styles.bannerBody}>{children}</div>
    </div>
  );
}

const SHA256 = /^[0-9a-f]{64}$/;

/**
 * Where an attached object leads: sessions and artifacts (by digest) to their pages; alerts and
 * token trips to the module that owns them (no per-object console page yet). References are
 * shown as text and only ever placed in a URL through `paths`.
 */
export function ItemRef({ kind, refId }: { kind: CaseItemKind; refId: string }) {
  if (kind === 'session') return <EntityLink kind="session" id={refId} />;
  if (kind === 'artifact' && SHA256.test(refId)) return <EntityLink kind="artifact" id={refId} />;
  const to =
    kind === 'alert' ? paths.alerting : kind === 'token_trip' ? paths.honeytokens : paths.artifacts;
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
      aria-label={`${ITEM_KIND_LABEL[kind]} ${refId} (opens ${where})`}
    >
      <span className="mono">{truncateMiddle(refId, 24)}</span>
    </Link>
  );
}
