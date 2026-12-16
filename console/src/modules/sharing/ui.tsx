/**
 * Labels and small pieces the sharing pages share. `Banner` and `fieldErrorsOf` are candidates for
 * `src/components/` (the cases and reports modules carry the same ones).
 */

import { AlertTriangle, Info } from 'lucide-react';
import type { ReactNode } from 'react';
import { isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { Badge, cx, type BadgeTone } from '@/components';
import styles from './sharing.module.css';

export const KIND_LABEL: Record<S.IndicatorKind, string> = {
  address: 'Address',
  network: 'Network',
  url: 'URL',
  domain: 'Domain',
  file_hash: 'File hash',
  client_fingerprint: 'Client fingerprint',
};

export const PURPOSE_LABEL: Record<S.FeedPurpose, string> = {
  blocking: 'Blocking',
  indicator_set: 'Indicator set',
};

export const FORMAT_LABEL: Record<S.FeedFormat, string> = {
  plain: 'Plain list',
  csv: 'CSV',
  jsonl: 'JSON lines',
  stix: 'STIX over TAXII',
  misp: 'MISP',
};

export const AUDIENCE_LABEL: Record<S.Audience, string> = {
  internal: 'Internal',
  external: 'External',
};

export const PUBLICATION_LABEL: Record<S.PublicationState, string> = {
  active: 'Active',
  pending_approval: 'Pending approval',
  rejected: 'Rejected',
  expired: 'Expired',
};

const PUBLICATION_TONE: Record<S.PublicationState, BadgeTone> = {
  active: 'success',
  pending_approval: 'warning',
  rejected: 'danger',
  expired: 'neutral',
};

export function PublicationBadge({ state }: { state: S.PublicationState }) {
  return <Badge tone={PUBLICATION_TONE[state]}>{PUBLICATION_LABEL[state]}</Badge>;
}

export const DISCLOSURE_STATE_LABEL: Record<S.DisclosureState, string> = {
  pending_approval: 'Pending approval',
  approved: 'Approved',
  rejected: 'Rejected',
  expired: 'Expired',
};

export function DisclosureStateBadge({ state }: { state: S.DisclosureState }) {
  return (
    <Badge tone={PUBLICATION_TONE[state === 'approved' ? 'active' : state]}>
      {DISCLOSURE_STATE_LABEL[state]}
    </Badge>
  );
}

export const DELIVERY_LABEL: Record<S.DeliveryState, string> = {
  not_sent: 'Not sent',
  held: 'Held inside the organisation',
  sent: 'Sent',
  failed: 'Failed',
};

export const RECIPIENT_KIND_LABEL: Record<S.RecipientKind, string> = {
  vendor: 'Vendor',
  cert: 'CERT or CSIRT',
  other: 'Other',
};

export const ALLOW_CATEGORY_LABEL: Record<S.AllowCategory, string> = {
  research_scanner: 'Research scanner',
  content_delivery: 'Content-delivery network',
  shared_egress: 'Shared egress',
  own_organisation: 'Our organisation',
  partner: 'Partner',
  operator: 'Declared by an operator',
};

export const ALLOW_KIND_LABEL: Record<S.AllowKind, string> = {
  network: 'Network or address',
  domain: 'Domain',
  hash: 'File hash',
  fingerprint: 'Client fingerprint',
};

export const SOURCE_CLASS_LABEL: Record<S.FeedSourceClass, string> = {
  unknown: 'Unknown',
  research_scanner: 'Research scanner',
  own_tooling: 'Our own tooling',
  commodity_bot: 'Commodity bot',
  exploit_sprayer: 'Exploit sprayer',
  hands_on_operator: 'Hands-on operator',
  targeted: 'Targeted',
};

/** Guard-rail refusals (`RejectionCode`), in words. */
export const REJECTION_LABEL: Record<S.RejectionCode, string> = {
  invalid_value: 'Malformed value',
  protected: 'Protected range or name',
  allow_listed: 'On the allow-list',
  kind_not_accepted: 'Kind not carried by this feed',
  no_justification: 'No session justifies it',
  invalid_evidence: 'Malformed session reference',
  source_class_excluded: 'Source class excluded from this feed',
  below_confidence: "Below the feed's minimum confidence",
  invalid_times: 'Inconsistent sighting times',
  missing_expiry: 'No expiry',
  expired: 'Already expired',
  network_too_broad: 'Network too broad',
  insufficient_evidence: 'Not enough evidence for a blocking feed',
  cap_exceeded: 'Feed full',
};

/** Field errors of a refused change (422), by field name. */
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
