/**
 * Who may call what, decided from the API's own data: the caller's `whoAmI` (permissions with
 * their mode, active named grants, principal kind) and each operation's declared access
 * (`x-rsh-access` in the contract). The console uses this only to avoid dead ends (hide or
 * disable a control, explain why); the API is the authority and refuses on its own.
 */

import { OPERATIONS, type OperationId, type OperationMeta } from './contract';
import { ROLE_MATRIX } from './generated/meta';
import type { Mode, Permission, PermissionMode, Role, WhoAmI } from './schemas';

export interface Decision {
  allowed: boolean;
  /** How the caller holds it: `direct`, through a `named_grant`, or `two_person` (approval). */
  mode: Mode | null;
  /** Short reason, shown next to a disabled control (empty when allowed directly). */
  reason: string;
  /** The permission that decided (the missing one when refused). */
  permission: Permission | null;
  /** Refused only for lack of an active named grant (the API answers `grant_required`). */
  needsGrant: boolean;
  /** Refused because the server said it has nothing configured to do it (`reason` is its words). */
  notConfigured?: boolean;
}

/** What each permission lets one do, as the API's role matrix words it. */
export const PERMISSION_LABEL = Object.fromEntries(
  ROLE_MATRIX.map((row) => [row.permission, row.capability.replace(/\.$/, '')]),
) as Record<Permission, string>;

const MODE_RANK: Record<Mode, number> = { direct: 3, two_person: 2, named_grant: 1 };

/**
 * Strongest mode per permission across roles, from the published role matrix: what `whoAmI`
 * reports for a person with these roles (used by the mock to build its identity).
 */
export function permissionModes(roles: readonly Role[]): PermissionMode[] {
  const out: PermissionMode[] = [];
  for (const row of ROLE_MATRIX) {
    let best: Mode | null = null;
    for (const role of roles) {
      const mode = row.roles[role];
      if (mode && (best === null || MODE_RANK[mode] > MODE_RANK[best])) best = mode;
    }
    if (best) out.push({ permission: row.permission, mode: best });
  }
  return out;
}

const refuse = (permission: Permission | null, reason: string, needsGrant = false): Decision => ({
  allowed: false,
  mode: null,
  reason,
  permission,
  needsGrant,
});

/** Decides one permission for the caller at time `now` (grant expiry). */
export function decidePermission(
  who: WhoAmI | null,
  permission: Permission,
  now: number,
): Decision {
  if (!who || who.kind === 'anonymous') return refuse(permission, 'Sign in first');
  const label = PERMISSION_LABEL[permission];
  const held = who.permissions.find((p) => p.permission === permission);
  if (!held) return refuse(permission, `Your roles do not include: ${label}`);
  if (held.mode === 'direct')
    return { allowed: true, mode: 'direct', reason: '', permission, needsGrant: false };
  if (who.kind !== 'user')
    return refuse(permission, 'Named grants and approvals are for people, not API keys or nodes');
  if (held.mode === 'two_person')
    return {
      allowed: true,
      mode: 'two_person',
      reason: 'A second person must approve',
      permission,
      needsGrant: false,
    };
  const active = who.grants.some(
    (g) => g.permission === permission && !g.revoked_at && Date.parse(g.expires_at) > now,
  );
  return active
    ? {
        allowed: true,
        mode: 'named_grant',
        reason: 'Named grant: this access is audited',
        permission,
        needsGrant: false,
      }
    : refuse(permission, `Needs a named grant: ${label}`, true);
}

/**
 * Decides an operation's declared access (`public`, `authenticated`, `node`, `feed_key`,
 * `permission`, `any_of`). A kind the console does not know is refused: never granted by default.
 */
export function decideAccess(
  who: WhoAmI | null,
  access: OperationMeta['access'],
  now: number,
): Decision {
  const ok: Decision = {
    allowed: true,
    mode: 'direct',
    reason: '',
    permission: null,
    needsGrant: false,
  };
  switch (access.kind) {
    case 'public':
      return ok;
    case 'authenticated':
      return who && who.kind !== 'anonymous' ? ok : refuse(null, 'Sign in first');
    case 'node':
      return who?.kind === 'node' ? ok : refuse(null, 'Only farm nodes and sensors call this');
    case 'feed_key':
      return refuse(null, 'Only a consumer of the feed calls this, with a feed key');
    case 'lab_worker':
      return refuse(null, 'Only a lab worker calls this, with its worker key');
    case 'any_of': {
      const decisions = access.permissions.map((p) => decidePermission(who, p, now));
      return (
        decisions.find((d) => d.allowed) ??
        decisions.find((d) => d.needsGrant) ??
        decisions[0] ??
        refuse(null, 'Not allowed')
      );
    }
    case 'permission': {
      let result = ok;
      for (const p of access.permissions) {
        const d = decidePermission(who, p, now);
        if (!d.allowed) return d;
        if (MODE_RANK[d.mode ?? 'direct'] < MODE_RANK[result.mode ?? 'direct']) result = d;
      }
      return result;
    }
    default: {
      const unknown: never = access.kind;
      return refuse(null, `Not allowed: unknown access kind ${String(unknown)}`);
    }
  }
}

/** Decides whether the caller may call an operation (from the contract's declared access). */
export function decideOperation(who: WhoAmI | null, id: OperationId, now: number): Decision {
  return decideAccess(who, (OPERATIONS[id] as OperationMeta).access, now);
}
