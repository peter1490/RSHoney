import type { ModuleRoutes } from '../types';

/** Overview routes (relative to `/overview`). The page is its own chunk. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./OverviewPage')).OverviewPage }),
    },
  ],
};

export default routes;
