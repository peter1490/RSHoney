/**
 * Vocabulary of the alerting pages: the contract's enumerations with their labels. Each list is
 * checked against the generated types (`Record<Enum, …>`), so a value added to the contract is a
 * type error here until it has a label.
 */

import type * as S from '@/api/schemas';

function keys<T extends string>(labels: Record<T, string>): readonly T[] {
  return Object.keys(labels) as T[];
}

export const ALERT_STATUS_LABEL: Record<S.AlertStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  closed: 'Closed',
};
export const ALERT_STATUSES = keys(ALERT_STATUS_LABEL);

export const CLOSE_REASON_LABEL: Record<S.CloseReason, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  authorised: 'Authorised activity',
  duplicate: 'Duplicate',
  benign: 'Benign',
};
export const CLOSE_REASONS = keys(CLOSE_REASON_LABEL);

export const ROUTE_CHANNEL_LABEL: Record<S.RouteChannel, string> = {
  siem: 'SIEM',
  syslog: 'Syslog',
  chat: 'Chat',
  email: 'E-mail',
  paging: 'Paging',
  webhook: 'Webhook',
};
export const ROUTE_CHANNELS = keys(ROUTE_CHANNEL_LABEL);

export const NOTIFY_REASON_LABEL: Record<S.NotifyReason, string> = {
  opened: 'Opened',
  renotified: 'Renotified',
  updated: 'Updated',
  closed: 'Closed',
};
export const NOTIFY_REASONS = keys(NOTIFY_REASON_LABEL);

export const SUPPRESSION_KIND_LABEL: Record<S.SuppressionKind, string> = {
  suppress: 'Suppress (no alert)',
  mute: 'Mute (alert, no notification)',
};
export const SUPPRESSION_KINDS = keys(SUPPRESSION_KIND_LABEL);

export const WEBHOOK_EVENT_LABEL: Record<S.WebhookEvent, string> = {
  'alert.raised': 'Alert raised',
  'alert.updated': 'Alert updated',
  'honeytoken.tripped': 'Honeytoken tripped',
  'artifact.captured': 'Artifact captured',
  'fidelity.event': 'Fidelity event',
  'report.ready': 'Scheduled report ready',
  ping: 'Ping (tests)',
};
export const WEBHOOK_EVENTS = keys(WEBHOOK_EVENT_LABEL);

/** Why a delivery was given up (`DeliveryView.dead`). */
export const DEAD_REASON_LABEL: Record<S.DeadReason, string> = {
  permanent: 'Refused by the receiver, or not allowed to be sent there',
  retries_exhausted: 'Every attempt failed',
  queue_full: 'The queue was full',
  shutdown: 'The server stopped before it went out',
};

export const DRAFT_FORMAT_LABEL: Record<S.DraftFormat, string> = {
  sigma: 'Sigma',
  suricata: 'Suricata',
  yara: 'YARA',
};
export const DRAFT_FORMATS = keys(DRAFT_FORMAT_LABEL);

export const DRAFT_STATUS_LABEL: Record<S.DraftStatus, string> = {
  draft: 'Draft',
  tested: 'Tested',
  exported: 'Exported',
};
export const DRAFT_STATUSES = keys(DRAFT_STATUS_LABEL);

export const DRAFT_FIELD_LABEL: Record<S.DraftField, string> = {
  'http.uri': 'HTTP request target',
  'http.method': 'HTTP method',
  'http.user_agent': 'HTTP user agent',
  'http.host': 'HTTP host',
  'http.request_body': 'HTTP request body',
  'source.ip': 'Source address',
  'destination.port': 'Destination port',
  'ssh.command': 'SSH command',
  'file.content': 'File content',
};
export const DRAFT_FIELDS = keys(DRAFT_FIELD_LABEL);

export const DRAFT_OP_LABEL: Record<S.DraftOp, string> = {
  contains: 'contains',
  equals: 'equals',
  starts_with: 'starts with',
  ends_with: 'ends with',
};
export const DRAFT_OPS = keys(DRAFT_OP_LABEL);

export const JOB_KIND_LABEL: Record<S.JobKind, string> = {
  draft_test: 'Draft test',
  draft_export: 'Export',
  rule_backtest: 'Back-test',
};

export const JOB_STATE_LABEL: Record<S.JobState, string> = {
  queued: 'Queued',
  running: 'Running',
  succeeded: 'Succeeded',
  failed: 'Failed',
};

/** When each severity is raised (docs/05 §6), shown next to an alert's severity. */
export const SEVERITY_MEANING: Record<S.Severity, string> = {
  critical:
    'Interaction with an internal decoy that is not a declared scanner, a honeytoken used on a production system, an attempted credential confirmed valid, a confirmed novel exploit or a containment breach.',
  high: 'Targeted activity on a branded decoy, an exploit that reached code execution followed by manual activity, a previously unseen malware family, or exploitation of a flaw for which we have exposed assets.',
  medium:
    'Known exploit attempts against products we run, credential attacks using real user names, or a new novel candidate awaiting triage.',
  low: 'Known exploits against products we do not run, or brute force with generic word lists.',
  informational: 'Commodity scanning or known research scanners.',
};

export const RATE_OVERFLOW_LABEL: Record<S.RateOverflow, string> = {
  digest: 'Fold into a digest',
  drop: 'Drop (counted)',
};
export const RATE_OVERFLOWS = keys(RATE_OVERFLOW_LABEL);

export const WEEKDAY_LABEL: Record<S.Weekday, string> = {
  monday: 'Mon',
  tuesday: 'Tue',
  wednesday: 'Wed',
  thursday: 'Thu',
  friday: 'Fri',
  saturday: 'Sat',
  sunday: 'Sun',
};
export const WEEKDAYS = keys(WEEKDAY_LABEL);
