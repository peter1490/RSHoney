/**
 * Session-expiry signal. The transport reports every 401 to it; the auth provider listens, drops
 * the sign-in and sends the user to the sign-in page once, with the current URL to return to.
 */

import type { ApiError } from './errors';

export interface SessionSignal {
  report(error: ApiError): void;
  subscribe(listener: (error: ApiError) => void): () => void;
}

export function createSessionSignal(): SessionSignal {
  const listeners = new Set<(error: ApiError) => void>();
  return {
    report(error) {
      for (const l of [...listeners]) l(error);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
