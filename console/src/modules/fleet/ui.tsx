/**
 * Small building blocks of the fleet pages: the section navigation, key–value lists, state
 * badges, field errors, the permission line, a wizard stepper and the list section (query bar,
 * table, "Load more"). Candidates for `src/components/`: `Stepper`, `KeyValues`, `FieldErrors`.
 */

import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import { isApiError, type ApiError } from '@/api';
import type {
  BurnStatus,
  ExposureClass,
  FieldProblem,
  LifecycleState,
  NodeHealthStatus,
  NodeState,
  ReleaseChannel,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { type Decision } from '@/auth';
import { PERMISSION_LABEL } from '@/auth';
import { Badge, Button, cx } from '@/components';
import { fleetPaths } from './paths';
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

export { styles };

const SECTIONS: { to: string; label: string; match: (p: string) => boolean }[] = [
  {
    to: fleetPaths.decoys,
    label: 'Decoys',
    match: (p) => p === fleetPaths.decoys || p.startsWith(`${fleetPaths.decoys}/decoys`),
  },
  { to: fleetPaths.health, label: 'Health', match: (p) => p.startsWith(fleetPaths.health) },
  {
    to: fleetPaths.desiredState,
    label: 'Desired state',
    match: (p) => p.startsWith(fleetPaths.desiredState),
  },
  {
    to: fleetPaths.killSwitches,
    label: 'Kill switches',
    match: (p) => p.startsWith(fleetPaths.killSwitches),
  },
  { to: fleetPaths.sensors, label: 'Sensors', match: (p) => p.startsWith(fleetPaths.sensors) },
  {
    to: fleetPaths.farmNodes,
    label: 'Farm nodes',
    match: (p) => p.startsWith(fleetPaths.farmNodes),
  },
  {
    to: fleetPaths.twinPools,
    label: 'Twin pools',
    match: (p) => p.startsWith(fleetPaths.twinPools),
  },
  {
    to: fleetPaths.credentials,
    label: 'Node credentials',
    match: (p) => p.startsWith(fleetPaths.credentials),
  },
  { to: fleetPaths.personas, label: 'Personas', match: (p) => p.startsWith(fleetPaths.personas) },
  {
    to: fleetPaths.profileVersions,
    label: 'Profile versions',
    match: (p) => p.startsWith(fleetPaths.profileVersions),
  },
  {
    to: fleetPaths.templates,
    label: 'Campaign templates',
    match: (p) => p.startsWith(fleetPaths.templates),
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

/** A definition list of labelled values. */
export function KeyValues({ items, label }: { items: [string, ReactNode][]; label?: string }) {
  return (
    <dl className={styles.kv} aria-label={label}>
      {items.map(([k, v]) => (
        <div key={k} style={{ display: 'contents' }}>
          <dt>{k}</dt>
          <dd>{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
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

/** The field errors of a refused change (`validation_failed`, `policy_violation`). */
export function fieldErrorsOf(error: unknown): readonly FieldProblem[] {
  return isApiError(error) ? error.fieldErrors : [];
}

/** The API's detail and field errors of a refused change, as an alert. */
export function ChangeError({ error, label }: { error: unknown; label?: string }) {
  if (!error) return null;
  const e = isApiError(error) ? error : null;
  const fields = fieldErrorsOf(error);
  const title = e
    ? e.isPreconditionFailed
      ? 'It changed since you loaded it. Reload it, check the new version, and try again.'
      : e.isUnavailable
        ? `Not available yet: ${e.detail ?? e.title}`
        : (e.detail ?? e.title)
    : error instanceof Error
      ? error.message
      : String(error);
  return (
    <div role="alert" aria-label={label ?? 'Refused'} className={styles.errors}>
      <p style={{ margin: 0 }}>{title}</p>
      {fields.length > 0 && (
        <ul className={styles.list}>
          {fields.map((f, i) => (
            <li key={`${f.field}-${i}`}>
              <span className="mono">{f.field}</span>: {f.message}
            </li>
          ))}
        </ul>
      )}
    </div>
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

/** Steps of a wizard; the current one is marked for assistive technology. */
export function Stepper({
  steps,
  current,
  label,
}: {
  steps: readonly string[];
  current: number;
  label: string;
}) {
  return (
    <ol className={styles.steps} aria-label={label}>
      {steps.map((s, i) => (
        <li
          key={s}
          className={cx(styles.step, i < current && styles.stepDone)}
          aria-current={i === current ? 'step' : undefined}
        >
          <span className={styles.stepNumber} aria-hidden="true">
            {i + 1}
          </span>
          {s}
          {i < current && <span className="visually-hidden"> (done)</span>}
        </li>
      ))}
    </ol>
  );
}

/** A "Load more" button under a paged list. */
export function LoadMore({
  hasNext,
  loading,
  onLoad,
  label,
}: {
  hasNext: boolean;
  loading: boolean;
  onLoad: () => void;
  label: string;
}) {
  if (!hasNext) return null;
  return (
    <div className={styles.loadMore}>
      <Button onClick={onLoad} loading={loading}>
        {label}
      </Button>
    </div>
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
