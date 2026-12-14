import type { Capability, Role } from './permissions';

export interface User {
  id: string;
  name: string;
  email: string;
  roles: Role[];
  /** Named grants (docs/05 §4 ○), e.g. clear-text passwords. */
  grants: Capability[];
}

export interface SignInRequest {
  /** Dev adapter only: the identity to assume. */
  user?: User;
  /** Path to return to after sign-in. */
  returnTo?: string;
}

/**
 * The authentication seam. The console talks to an adapter, never to an identity provider
 * directly: `dev` signs in locally with a chosen role set; `oidc` delegates to the backend's
 * single sign-on (backend-for-frontend), so no token is ever stored in the browser.
 */
export interface AuthAdapter {
  readonly kind: 'dev' | 'oidc';
  /** The signed-in user, or null. */
  currentUser(): Promise<User | null>;
  /** Dev: resolves with the user. OIDC: navigates away to the identity provider. */
  signIn(request: SignInRequest): Promise<User | null>;
  signOut(): Promise<void>;
}
