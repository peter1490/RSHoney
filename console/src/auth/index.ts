/** Authentication and permissions. Import from '@/auth'. */
export { AuthProvider, useAuth, useCan, usePermission } from './AuthProvider';
export type { AuthContextValue, AuthStatus } from './AuthProvider';
export { createDevAdapter, devUser } from './devAdapter';
export { createOidcAdapter } from './oidcAdapter';
export {
  CAPABILITIES,
  CAPABILITY_LABEL,
  decide,
  PERMISSIONS,
  ROLE_DESCRIPTION,
  ROLE_LABEL,
  ROLES,
  rolesFor,
} from './permissions';
export type { Capability, Decision, PermissionMode, Principal, Role } from './permissions';
export { RequireAuth } from './RequireAuth';
export type { AuthAdapter, SignInRequest, User } from './types';
export { createAuthAdapter } from './adapter';
