/**
 * Small building blocks of the fleet pages: the section navigation, key–value lists, state
 * badges, field errors, the permission line, a wizard stepper and the list section (query bar,
 * table, "Load more"). Candidates for `src/components/`: `Stepper`, `KeyValues`, `FieldErrors`.
 */

import { Link, useLocation } from 'react-router';
import { isApiError, type ApiError } from '@/api';
import type {
  BurnStatus,
  ExposureClass,
  LifecycleState,
  NodeHealthStatus,
  NodeState,
  ReleaseChannel,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { type Decision } from '@/auth';
import { PERMISSION_LABEL } from '@/auth';
import { Badge } from '@/components';
import {
  BURN_LABEL,
  BURN_TONE,
  CHANNEL_LABEL,
  CHANNEL_TONE,
  EXPOSURE_CLASS_LABEL,
  LIFECYCLE_LABEL,
  LIFECYCLE_TONE,
  NODE_HEALTH_LABEL,
  NODE_HEALTH_TONE,
  NODE_STATE_LABEL,
  isInternetFacing,
} from './vocab';
import styles from './fleet.module.css';
import { paths } from '@/app/paths';

export { styles };

const SECTIONS: { to: string; label: string; match: (p: string) => boolean }[] = [
  {
    to: paths.fleet,
    label: 'Decoys',
    match: (p) => p === paths.fleet || p.startsWith(`${paths.fleet}/decoys`),
  },
  { to: paths.fleetHealth, label: 'Health', match: (p) => p.startsWith(paths.fleetHealth) },
  {
    to: paths.desiredState,
    label: 'Desired state',
    match: (p) => p.startsWith(paths.desiredState),
  },
  {
    to: paths.killSwitches,
    label: 'Kill switches',
    match: (p) => p.startsWith(paths.killSwitches),
  },
  { to: paths.sensors, label: 'Sensors', match: (p) => p.startsWith(paths.sensors) },
  {
    to: paths.internalRanges,
    label: 'Internal ranges',
    match: (p) => p.startsWith(paths.internalRanges),
  },
  {
    to: paths.honeypotTags(),
    label: 'Honeypot tags',
    match: (p) => p.startsWith(paths.honeypotTags()),
  },
  {
    to: paths.farmNodes,
    label: 'Farm nodes',
    match: (p) => p.startsWith(paths.farmNodes),
  },
  {
    to: paths.twinPools,
    label: 'Twin pools',
    match: (p) => p.startsWith(paths.twinPools),
  },
  {
    to: paths.nodeCredentials,
    label: 'Node credentials',
    match: (p) => p.startsWith(paths.nodeCredentials),
  },
  { to: paths.personas, label: 'Personas', match: (p) => p.startsWith(paths.personas) },
  {
    to: paths.profileVersions,
    label: 'Profile versions',
    match: (p) => p.startsWith(paths.profileVersions),
  },
  {
    to: paths.campaignTemplates,
    label: 'Campaign templates',
    match: (p) => p.startsWith(paths.campaignTemplates),
  },
];

/** Navigation between the fleet's pages; links keep the global time range. */
export function FleetNav() {
  const location = useLocation();
  return (
    <nav aria-label="Fleet sections" className={styles.nav}>
      <ul>
        {SECTIONS.map((s) => (
          <li key={s.to}>
            <Link
              to={withGlobalParams(s.to, location.search)}
              className={styles.navLink}
              aria-current={s.match(location.pathname) ? 'page' : undefined}
            >
              {s.label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

export function LifecycleBadge({ state }: { state: LifecycleState }) {
  return (
    <Badge tone={LIFECYCLE_TONE[state]} title={`Lifecycle: ${LIFECYCLE_LABEL[state]}`}>
      {LIFECYCLE_LABEL[state]}
    </Badge>
  );
}

export function ExposureBadge({ exposure }: { exposure: ExposureClass }) {
  return (
    <Badge
      tone={isInternetFacing(exposure) ? 'accent' : 'neutral'}
      title={`Exposure: ${EXPOSURE_CLASS_LABEL[exposure]}`}
    >
      {EXPOSURE_CLASS_LABEL[exposure]}
    </Badge>
  );
}

export function BurnBadge({ burn }: { burn: BurnStatus }) {
  return (
    <Badge tone={BURN_TONE[burn]} title={`Burn status: ${BURN_LABEL[burn]}`}>
      {BURN_LABEL[burn]}
    </Badge>
  );
}

export function NodeStateBadge({ state }: { state: NodeState }) {
  const tone = state === 'active' ? 'success' : state === 'down' ? 'danger' : 'neutral';
  return <Badge tone={tone}>{NODE_STATE_LABEL[state]}</Badge>;
}

export function NodeHealthBadge({ status }: { status: NodeHealthStatus }) {
  return (
    <Badge tone={NODE_HEALTH_TONE[status]} title={`Node health: ${NODE_HEALTH_LABEL[status]}`}>
      {NODE_HEALTH_LABEL[status]}
    </Badge>
  );
}

export function ChannelBadge({ channel }: { channel: ReleaseChannel }) {
  return (
    <Badge tone={CHANNEL_TONE[channel]} title={`Release channel: ${CHANNEL_LABEL[channel]}`}>
      {CHANNEL_LABEL[channel]}
    </Badge>
  );
}

/** Whether an error says the object changed since it was read (412). */
export function isStale(error: unknown): error is ApiError {
  return isApiError(error) && error.isPreconditionFailed;
}

/** "You hold …": the caller's permission for an action, as the API reports it. */
export function PermissionLine({ decision }: { decision: Decision }) {
  const label = decision.permission ? PERMISSION_LABEL[decision.permission] : 'this action';
  if (!decision.allowed)
    return (
      <p className={styles.muted} data-permission="refused">
        You cannot do this: {decision.reason}.
      </p>
    );
  const mode =
    decision.mode === 'two_person'
      ? 'a second person must approve'
      : decision.mode === 'named_grant'
        ? 'through a named grant, audited'
        : 'directly';
  return (
    <p className={styles.muted} data-permission="held">
      Your permission: {label} ({mode}).
    </p>
  );
}

/** Splits a free-form list of addresses (lines, commas or spaces). */
export function parseList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** A new typed identifier (`dcy_`, `sns_`): UUIDv7-shaped, 26 Crockford base32 characters. */
export function newTypedId(prefix: string, nowMs: number): string {
  const B32 = '0123456789abcdefghjkmnpqrstvwxyz';
  const random = new Uint8Array(16);
  crypto.getRandomValues(random);
  // 48-bit millisecond time first (as UUIDv7), then randomness; the first character is 0–7.
  let bits = BigInt(Math.max(0, Math.floor(nowMs))) & ((1n << 48n) - 1n);
  for (const b of random.slice(0, 10)) bits = (bits << 8n) | BigInt(b);
  let s = '';
  for (let i = 0; i < 26; i++) s += B32[Number((bits >> BigInt(125 - i * 5)) & 31n)] ?? '0';
  return `${prefix}_${s}`;
}
