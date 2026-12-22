/**
 * What the mock answers `not_configured` for, when a test or a developer says a capability is
 * missing (`createMockTransportFrom({ unconfigured })`), and what its `listCapabilities` says.
 * The names, the texts and the operations are the API's own (`crates/rsh-api/src/inventory.rs`,
 * `CAPABILITIES` and `REFUSALS`), in its order; `capabilities.test.ts` compares the two. By
 * default the mock has every capability.
 */

import type { OperationId } from '../contract';
import { listedVariant, notConfiguredKey, notConfiguredKeyOf } from '../notConfigured';
import type { CapabilityList, DependentOperation } from '../schemas';

const all = (operation_id: OperationId): DependentOperation => ({ operation_id });
const only = (operation_id: OperationId, field: string, value: string): DependentOperation => ({
  operation_id,
  variant: { field, value },
});

export const MOCK_CAPABILITIES = {
  backups: {
    detail: 'no backup system is configured on this server; nothing was started',
    operations: [all('startBackup')],
  },
  case_sync: {
    detail: 'no case or ticketing tool is configured on this server; nothing was synchronised',
    operations: [all('syncCase')],
  },
  session_control: {
    detail:
      'no control channel to the decoys is configured on this server; the session was not touched',
    operations: [only('runSessionAction', 'action', 'hand_over_to_twin')],
  },
  lab_replay: {
    detail: 'no lab replay queue is configured on this server; nothing was queued',
    operations: [only('runSessionAction', 'action', 'replay_in_lab')],
  },
  fidelity_lab: {
    detail: 'no fidelity lab is configured on this server; nothing was queued or scored',
    operations: [
      all('getFidelityScorecard'),
      all('getProfileDiff'),
      all('replayMiss'),
      all('createProfileLabJob'),
    ],
  },
  retention: {
    detail: 'this server cannot apply retention settings to the stores; nothing was changed',
    operations: [
      all('replaceRetention'),
      only('requestAdminChange', 'change.kind', 'retention'),
      only('executeAdminChange', 'change.kind', 'retention'),
      only('createApproval', 'kind', 'admin.retention_below_floor'),
      only('executeApproval', 'kind', 'admin.retention_below_floor'),
    ],
  },
  evidence_holds: {
    detail:
      'this server has no store in which evidence could be held or counted; nothing was changed',
    operations: [
      all('holdCase'),
      all('previewRetention'),
      only('requestAdminChange', 'change.kind', 'legal_hold_release'),
      only('executeAdminChange', 'change.kind', 'legal_hold_release'),
      only('createApproval', 'kind', 'admin.legal_hold_release'),
      only('executeApproval', 'kind', 'admin.legal_hold_release'),
    ],
  },
  single_sign_on: {
    detail:
      "single sign-on is set in the server's own configuration file and cannot be changed " +
      'here; nothing was changed',
    operations: [
      only('requestAdminChange', 'change.kind', 'sso_settings'),
      only('executeAdminChange', 'change.kind', 'sso_settings'),
      only('createApproval', 'kind', 'admin.sso_change'),
      only('executeApproval', 'kind', 'admin.sso_change'),
    ],
  },
  audit_forwarding: {
    detail: 'no audit forwarder is configured on this server; the audit log would not be sent',
    operations: [
      only('createIntegration', 'forward_audit', 'true'),
      only('replaceIntegration', 'forward_audit', 'true'),
      all('resetAuditForwarding'),
    ],
  },
  live_alert_config: {
    detail:
      'this server has no documents shared with the workers, so nothing says the alert engine ' +
      'would apply this; nothing was stored',
    operations: [
      all('createNotificationRoute'),
      all('replaceNotificationRoute'),
      all('createMaintenanceWindow'),
      all('replaceMaintenanceWindow'),
      all('createSuppression'),
      all('replaceSuppression'),
    ],
  },
  webhooks: {
    detail: 'webhook delivery is not configured on this server; nothing would be sent',
    operations: [
      all('createWebhook'),
      all('replaceWebhook'),
      all('testWebhook'),
      all('retryDelivery'),
    ],
  },
  notifications: {
    detail: 'no notification channel is configured on this server; nobody would be notified',
    operations: [
      only('runSessionAction', 'action', 'watch'),
      all('pinForNotification'),
      all('replacePin'),
    ],
  },
  // Engaging a switch is never refused for it: the switch records that nobody was told.
  kill_switch_notification: {
    detail: 'no notification channel is configured for kill switches',
    operations: [],
  },
  rule_export: {
    detail: 'no rule repository is configured on this server; nothing was exported',
    operations: [all('exportRuleDraft')],
  },
  honeytoken_minting: {
    detail: 'no honeytoken keyring is configured on this server; no value was minted',
    operations: [all('listTokenDescriptors'), all('createHoneytoken')],
  },
  world_content: {
    detail: 'no world content builder is configured on this server; nothing was queued',
    operations: [all('generateWorldContent')],
  },
  exposure_correlation: {
    detail:
      'no asset inventory or scanner findings are connected to this server; exposure is not known',
    operations: [all('getExposure')],
  },
  cti_sharing: {
    detail: 'no CTI platform is configured on this server; nothing was sent',
    operations: [
      all('shareArtifact'),
      only('createApproval', 'kind', 'artifact.sharing'),
      only('executeApproval', 'kind', 'artifact.sharing'),
    ],
  },
  credential_validity: {
    detail: 'no credential validity checker is configured on this server; nothing was checked',
    operations: [
      all('checkCredentialValidity'),
      all('approveValidityCheck'),
      only('executeApproval', 'kind', 'credentials.validity_check'),
    ],
  },
  report_schedules: {
    detail: 'nothing on this server runs report schedules; the schedule was not stored',
    operations: [all('createReportSchedule'), all('replaceReportSchedule')],
  },
  report_delivery: {
    detail:
      'no notification channel is configured on this server; the recipients of a report would ' +
      'not be told',
    operations: [
      only('createReportSchedule', 'recipients', 'non_empty'),
      only('replaceReportSchedule', 'recipients', 'non_empty'),
    ],
  },
} as const satisfies Record<string, { detail: string; operations: DependentOperation[] }>;

export type MockCapability = keyof typeof MOCK_CAPABILITIES;

const keyOf = (o: DependentOperation) =>
  notConfiguredKey(o.operation_id as OperationId, o.variant ? listedVariant(o.variant) : undefined);

/** What the mock's `listCapabilities` answers. */
export function capabilityList(unconfigured: ReadonlySet<MockCapability>): CapabilityList {
  return {
    capabilities: (Object.keys(MOCK_CAPABILITIES) as MockCapability[]).map((id) => ({
      id,
      configured: !unconfigured.has(id),
      detail: MOCK_CAPABILITIES[id].detail,
      operations: [...MOCK_CAPABILITIES[id].operations],
    })),
  };
}

/** The missing capability this call needs, if any. */
export function missingCapability(
  unconfigured: ReadonlySet<MockCapability>,
  id: OperationId,
  args: unknown,
): { capability: MockCapability; detail: string } | null {
  if (unconfigured.size === 0) return null;
  const key = notConfiguredKeyOf(id, args);
  for (const capability of unconfigured) {
    const c = MOCK_CAPABILITIES[capability];
    if (c.operations.some((o) => keyOf(o) === key || keyOf(o) === id))
      return { capability, detail: c.detail };
  }
  return null;
}

/**
 * The same for a part of a request only the handler can read: the kind of the approval or
 * administrative change being executed.
 */
export function missingFor(
  unconfigured: ReadonlySet<MockCapability>,
  id: OperationId,
  variant: string,
): { capability: MockCapability; detail: string } | null {
  const key = notConfiguredKey(id, variant);
  for (const capability of unconfigured) {
    const c = MOCK_CAPABILITIES[capability];
    if (c.operations.some((o) => keyOf(o) === key)) return { capability, detail: c.detail };
  }
  return null;
}
