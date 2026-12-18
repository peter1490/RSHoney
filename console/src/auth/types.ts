import type { Permission, Role } from '@/api/schemas';

/** A development identity: a name, roles and named grants. Holds no secret. */
export interface DevIdentity {
  name: string;
  roles: Role[];
  /** Permissions held through a named grant (only honoured where a role offers the grant). */
  grants: Permission[];
}

export interface SignInRequest {
  /** Development adapter only: the identity to assume. */
  identity?: DevIdentity;
}

/**
 * The sign-in seam. The console never talks to an identity provider directly:
 *
 * - `oidc`: authorization code with PKCE against the provider `getAuthConfig` names, as a public
 *   client; the access token lives in memory only and goes to the API as a bearer token.
 * - `dev`: development and tests only, never in a production build; picks an identity that the
 *   mock API serves as `whoAmI`.
 *
 * Who the caller is and what they may do always comes from the API (`whoAmI`), never from here.
 */
export interface AuthAdapter {
  readonly kind: 'dev' | 'oidc';
  /** Whether a sign-in is held (a chosen identity, or a token in memory). */
  isSignedIn(): boolean;
  /** The bearer token for API calls, refreshed when due (null for `dev`). */
  getAccessToken(): Promise<string | null>;
  signIn(request: SignInRequest): Promise<void>;
  signOut(): Promise<void>;
  /** Drops the held sign-in after the API answered 401 (expired or revoked). */
  expire(): void;
  /**
   * Whether a silent sign-in is worth trying when nothing is held (after a reload, or after the
   * API refused an expired token): the provider may still hold a session. Optional.
   */
  canRestore?(): boolean;
  /**
   * Signs in again without any interaction (no window, no prompt), from the provider's own
   * session. Resolves true when a sign-in is held afterwards; never throws.
   */
  restore?(): Promise<boolean>;
}
