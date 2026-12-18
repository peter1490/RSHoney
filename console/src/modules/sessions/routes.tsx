import type { ModuleRoutes } from '../types';

/** Sessions routes (relative to `/sessions`): the search, and one session. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./SessionsSearchPage')).SessionsSearchPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./SessionPage')).SessionPage }),
    },
  ],
};

export default routes;
