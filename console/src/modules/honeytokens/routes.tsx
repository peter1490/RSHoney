import type { ModuleRoutes } from '../types';

/** Honeytokens routes (relative to `/honeytokens`): tokens and trips, and one token. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./HoneytokensPage')).HoneytokensPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./TokenPage')).TokenPage }),
    },
  ],
};

export default routes;
