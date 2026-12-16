import type { ModuleRoutes } from '../types';

/**
 * Profile studio routes (relative to `/profiles`): the studio (registry, miss queue and corpora
 * as `?view=`), and one profile.
 */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({
        Component: (await import('./ProfileStudioPage')).ProfileStudioPage,
      }),
    },
    {
      path: ':name',
      lazy: async () => ({ Component: (await import('./ProfilePage')).ProfilePage }),
    },
  ],
};

export default routes;
