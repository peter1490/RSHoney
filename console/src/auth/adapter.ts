import { config } from '@/app/config';
import { createDevAdapter } from './devAdapter';
import { createOidcAdapter } from './oidcAdapter';
import type { AuthAdapter } from './types';

/**
 * The adapter the app uses. Production builds always use single sign-on, whatever
 * `VITE_RSH_AUTH` says: dev sign-in must never ship.
 */
export function createAuthAdapter(): AuthAdapter {
  if (config.auth === 'oidc' || config.environment === 'production')
    return createOidcAdapter({ apiBase: config.apiBase });
  return createDevAdapter();
}
