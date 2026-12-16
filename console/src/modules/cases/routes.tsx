import type { ModuleRoutes } from '../types';

/** Cases routes (relative to `/cases`): the list, and one case. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./CasesPage')).CasesPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./CasePage')).CasePage }),
    },
  ],
};

export default routes;
