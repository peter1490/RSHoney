/**
 * Fleet vocabulary: labels of the contract's enumerations and the decoy state machine as the API
 * enforces it (crates/rsh-api/src/modules/fleet: `set_lifecycle`, `rotatable`, `delete_decoy`).
 * The console uses the rules only to explain why a control is disabled; the API decides.
 */

import type {
  BurnStatus,
  ExposureClass,
  KillSwitchScope,
  LifecycleState,
  NodeHealthStatus,
  NodeState,
  ReleaseChannel,
} from '@/api/schemas';
import type { BadgeTone } from '@/components';

export { EXPOSURE_CLASS_LABEL } from '@/domain/vocab';

export const LIFECYCLE_STATES = [
  'draft',
  'pending_approval',
  'approved',
  'deploying',
  'active',
  'paused',
  'burned',
  'rotating',
  'retiring',
  'retired',
] as const satisfies readonly LifecycleState[];

export const LIFECYCLE_LABEL: Record<LifecycleState, string> = {
  draft: 'Draft',
  pending_approval: 'Pending approval',
  approved: 'Approved',
  deploying: 'Deploying',
  active: 'Active',
  paused: 'Paused',
  burned: 'Burned',
  rotating: 'Rotating',
  retiring: 'Retiring',
  retired: 'Retired',
};

export const LIFECYCLE_TONE: Record<LifecycleState, BadgeTone> = {
  draft: 'neutral',
  pending_approval: 'info',
  approved: 'info',
  deploying: 'info',
  active: 'success',
  paused: 'warning',
  burned: 'danger',
  rotating: 'accent',
  retiring: 'neutral',
  retired: 'neutral',
};

export const EXPOSURE_CLASSES = [
  'lab',
  'internal',
  'external_unattributed',
  'external_branded',
] as const satisfies readonly ExposureClass[];

/** Internet-facing classes: widening to one needs a second approver (`decoy.exposure`). */
export function isInternetFacing(e: ExposureClass): boolean {
  return e === 'external_unattributed' || e === 'external_branded';
}

export const BURN_STATUSES = [
  'burned',
  'suspected',
  'quiet',
  'ok',
  'not_exposed',
] as const satisfies readonly BurnStatus[];

export const BURN_LABEL: Record<BurnStatus, string> = {
  burned: 'Burned',
  suspected: 'Suspected',
  quiet: 'Quiet',
  ok: 'OK',
  not_exposed: 'Not exposed',
};

export const BURN_TONE: Record<BurnStatus, BadgeTone> = {
  burned: 'danger',
  suspected: 'warning',
  quiet: 'info',
  ok: 'success',
  not_exposed: 'neutral',
};

export const NODE_STATES = [
  'provisioning',
  'active',
  'draining',
  'down',
  'retired',
] as const satisfies readonly NodeState[];

export const NODE_STATE_LABEL: Record<NodeState, string> = {
  provisioning: 'Provisioning',
  active: 'Active',
  draining: 'Draining',
  down: 'Down',
  retired: 'Retired',
};

export const NODE_HEALTH_LABEL: Record<NodeHealthStatus, string> = {
  down: 'Down',
  stale: 'Stale',
  lagging: 'Lagging',
  unknown: 'Unknown',
  ok: 'OK',
};

export const NODE_HEALTH_TONE: Record<NodeHealthStatus, BadgeTone> = {
  down: 'danger',
  stale: 'warning',
  lagging: 'warning',
  unknown: 'neutral',
  ok: 'success',
};

export const RELEASE_CHANNELS = [
  'development',
  'canary',
  'fleet',
  'withdrawn',
] as const satisfies readonly ReleaseChannel[];

export const CHANNEL_LABEL: Record<ReleaseChannel, string> = {
  development: 'Development',
  canary: 'Canary',
  fleet: 'Fleet',
  withdrawn: 'Withdrawn',
};

export const CHANNEL_TONE: Record<ReleaseChannel, BadgeTone> = {
  development: 'neutral',
  canary: 'info',
  fleet: 'success',
  withdrawn: 'danger',
};

export const KILL_SWITCH_SCOPES = [
  'session',
  'decoy',
  'sensor',
  'sensor_group',
  'twin_farm',
  'global',
] as const satisfies readonly KillSwitchScope[];

export const SCOPE_LABEL: Record<KillSwitchScope, string> = {
  session: 'One session',
  decoy: 'One decoy',
  sensor: 'One sensor',
  sensor_group: 'A sensor group',
  twin_farm: 'The twin farm',
  global: 'Everything (global)',
};

/** What engaging a switch of this scope does, as `engageKillSwitch` describes it. */
export const SCOPE_EFFECT: Record<KillSwitchScope, string> = {
  session: 'The session is cut off. Nothing else changes, and there is nothing to release.',
  decoy: 'The decoy is paused and withdrawn from the signed desired state.',
  sensor:
    'The sensor is marked down and its authorisation withdrawn: the decoys it carries stop answering.',
  sensor_group:
    'Every decoy of the group is paused, and the authorisation of its sensors is withdrawn.',
  twin_farm:
    'No session is handed to a twin any more. Replicas keep answering and farm nodes keep serving.',
  global:
    'Every decoy is paused, every farm node marked down and the authorisation of every sensor withdrawn.',
};

/**
 * How long a removed farm node stays listed (`fleet/leaving.rs`): the server also drops one it
 * can no longer tell anything and has not heard for a day.
 */
export const LEAVING_UNTIL =
  'Fleet health lists it as leaving until it says it stopped, or until a day after it was last heard once its credential is revoked or expired. A row that went is not a machine that stopped.';

/** Scopes whose switch names a target. */
export function scopeNeedsTarget(s: KillSwitchScope): boolean {
  return s !== 'twin_farm' && s !== 'global';
}

/** States the API exposes to attackers (`LifecycleState::is_exposed`). */
export function isExposedState(l: LifecycleState): boolean {
  return l === 'deploying' || l === 'active' || l === 'burned' || l === 'rotating';
}

/** States carried by the desired state (`exposure::deployed`). */
export function isDeployedState(l: LifecycleState): boolean {
  return l !== 'draft' && l !== 'retired';
}

export type LifecycleTarget = 'active' | 'paused' | 'retired';

/** Whether the API accepts `setDecoyLifecycle` from `from` to `to`. */
export function canTransition(from: LifecycleState, to: LifecycleTarget): boolean {
  switch (to) {
    case 'active':
      return from === 'draft' || from === 'approved' || from === 'paused' || from === 'rotating';
    case 'paused':
      return isExposedState(from);
    case 'retired':
      return from !== 'retired';
  }
}

/** Why a transition is refused, in the words of a disabled control's title. */
export function transitionReason(from: LifecycleState, to: LifecycleTarget): string {
  if (canTransition(from, to)) return '';
  const state = LIFECYCLE_LABEL[from].toLowerCase();
  switch (to) {
    case 'active':
      return `A ${state} decoy cannot be activated (draft, approved, paused or rotating only)`;
    case 'paused':
      return `Only an exposed decoy can be paused; this one is ${state}`;
    case 'retired':
      return 'The decoy is already retired';
  }
}

/** Label of the activation for the current state (deploy, resume, end rotation). */
export function activateLabel(from: LifecycleState): string {
  if (from === 'paused') return 'Resume';
  if (from === 'rotating') return 'End rotation';
  return 'Deploy';
}

/** `rotateDecoy` accepts active, burned, paused and rotating decoys. */
export function canRotate(l: LifecycleState): boolean {
  return l === 'active' || l === 'burned' || l === 'paused' || l === 'rotating';
}

/** `deleteDecoy` accepts draft and retired decoys only. */
export function canDelete(l: LifecycleState): boolean {
  return l === 'draft' || l === 'retired';
}

/**
 * Overlap of a rotated node credential with its replacement, in seconds: the API default and
 * maximum (`DEFAULT_ROTATION_OVERLAP`, `MAX_ROTATION_OVERLAP`, rsh-api fleet/mod.rs; also in the
 * `RotateNodeCredential` description). 0 revokes the old credential at once.
 */
export const ROTATION_OVERLAP_SECONDS = 3600;
export const MAX_ROTATION_OVERLAP_SECONDS = 7 * 86_400;
