/** Sign-in and permissions. Import from '@/auth'. */
export { AuthProvider, useAuth, useCan, useOperationAccess, usePermission } from './AuthProvider';
export type { AuthContextValue, AuthStatus } from './AuthProvider';
export { createOidcAdapter } from './oidcAdapter';
export {
  decideAccess,
  decideOperation,
  decidePermission,
  PERMISSION_LABEL,
  PERMISSIONS,
  ROLE_DESCRIPTION,
  ROLE_LABEL,
  ROLES,
  roleMode,
  rolesFor,
} from './permissions';
export type { Decision } from './permissions';
export { RequireAuth } from './RequireAuth';
export type { AuthAdapter, DevIdentity, SignInRequest } from './types';
