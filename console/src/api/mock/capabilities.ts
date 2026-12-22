/**
 * What the mock answers `not_configured` for, when a test or a developer says a capability is
 * missing (`createMockTransportFrom({ unconfigured })`). The names and the wording are the
 * API's own (`crates/rsh-api/src/inventory.rs`); which calls need which capability follows its
 * handlers. By default the mock has every capability.
 */

import type { OperationId } from '../contract';
import { notConfiguredKeyOf } from '../notConfigured';

export const MOCK_CAPABILITIES = {
  backups: {
    detail: 'no backup system is configured on this server; nothing was started',
    calls: ['startBackup'],
  },
  case_sync: {
    detail: 'no case or ticketing tool is configured on this server; nothing was synchronised',
    calls: ['syncCase'],
  },
  session_control: {
    detail:
      'no control channel to the decoys is configured on this server; the session was not touched',
    calls: ['runSessionAction:hand_over_to_twin'],
  },
  lab_replay: {
    detail: 'no lab replay queue is configured on this server; nothing was queued',
    calls: ['runSessionAction:replay_in_lab'],
  },
  fidelity_lab: {
    detail: 'no fidelity lab is configured on this server; nothing was queued or scored',
    calls: ['getFidelityScorecard', 'getProfileDiff', 'replayMiss', 'createProfileLabJob'],
  },
  retention: {
    detail: 'this server cannot apply retention settings to the stores; nothing was changed',
    calls: ['replaceRetention', 'requestAdminChange:retention'],
  },
  single_sign_on: {
    detail:
      "single sign-on is set in the server's own configuration file and cannot be changed here; " +
      'nothing was changed',
    calls: ['requestAdminChange:sso_settings'],
  },
  audit_forwarding: {
    detail: 'no audit forwarder is configured on this server; the audit log would not be sent',
    calls: [
      'createIntegration:forward_audit',
      'replaceIntegration:forward_audit',
      'requestAdminChange:audit_forwarding',
    ],
  },
  live_alert_config: {
    detail:
      "nothing on this server applies the console's alert configuration to the alert engine, " +
      'which reads its own files; nothing was stored',
    calls: [
      'createSuppression',
      'replaceSuppression',
      'createNotificationRoute',
      'replaceNotificationRoute',
      'createMaintenanceWindow',
      'replaceMaintenanceWindow',
    ],
  },
  webhooks: {
    detail: 'webhook delivery is not configured on this server; nothing would be sent',
    calls: ['createWebhook', 'replaceWebhook', 'testWebhook', 'retryDelivery'],
  },
  notifications: {
    detail: 'no notification channel is configured on this server; nobody would be notified',
    calls: ['runSessionAction:watch', 'pinForNotification', 'replacePin'],
  },
  rule_export: {
    detail: 'no rule repository is configured on this server; nothing was exported',
    calls: ['exportRuleDraft'],
  },
  honeytoken_minting: {
    detail: 'no honeytoken keyring is configured on this server; no value was minted',
    calls: ['createHoneytoken', 'listTokenDescriptors'],
  },
  world_content: {
    detail: 'no world content builder is configured on this server; nothing was queued',
    calls: ['generateWorldContent'],
  },
  exposure_correlation: {
    detail:
      'no asset inventory or scanner findings are connected to this server; exposure is not known',
    calls: ['getExposure'],
  },
  cti_sharing: {
    detail: 'no CTI platform is configured on this server; nothing was sent',
    calls: ['shareArtifact', 'createApproval:artifact.sharing'],
  },
  credential_validity: {
    detail: 'no credential validity checker is configured on this server; nothing was checked',
    calls: ['checkCredentialValidity', 'approveValidityCheck'],
  },
  report_schedules: {
    detail: 'nothing on this server runs report schedules; the schedule was not stored',
    calls: [
      'createReportSchedule',
      'createReportSchedule:recipients',
      'replaceReportSchedule',
      'replaceReportSchedule:recipients',
    ],
  },
  report_delivery: {
    detail:
      'no notification channel is configured on this server; the recipients of a report would ' +
      'not be told',
    calls: ['createReportSchedule:recipients', 'replaceReportSchedule:recipients'],
  },
} as const satisfies Record<string, { detail: string; calls: readonly string[] }>;

export type MockCapability = keyof typeof MOCK_CAPABILITIES;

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
    if ((c.calls as readonly string[]).includes(key)) return { capability, detail: c.detail };
  }
  return null;
}
