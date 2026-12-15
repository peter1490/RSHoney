/**
 * Roles and permissions as the API reports them: names and the role matrix come from the
 * generated contract (`x-rsh-role-matrix`), decisions from `whoAmI` (see `@/api/access`).
 */

import { ROLE_MATRIX, ROLE_TITLES, ROLES } from '@/api/generated/meta';
import type { Mode, Permission, Role } from '@/api/schemas';

export { decideAccess, decideOperation, decidePermission, PERMISSION_LABEL } from '@/api/access';
export type { Decision } from '@/api/access';
export { PERMISSIONS, ROLES } from '@/api/generated/meta';

export const ROLE_LABEL: Record<Role, string> = {
  viewer: 'Viewer',
  analyst: 'Analyst',
  intel: 'Intel',
  detection: 'Detection',
  deception: 'Deception',
  admin: 'Admin',
  auditor: 'Auditor',
};

/** What each role is for, as the contract describes it. */
export const ROLE_DESCRIPTION: Record<Role, string> = ROLE_TITLES;

/** How a role holds a permission (`undefined`: not at all). */
export function roleMode(role: Role, permission: Permission): Mode | undefined {
  return ROLE_MATRIX.find((r) => r.permission === permission)?.roles[role];
}

/** Roles that can hold a permission at all (any mode). */
export function rolesFor(permission: Permission): Role[] {
  return ROLES.filter((r) => roleMode(r, permission) !== undefined);
}
