import type { ModuleRoutes } from '../types';

/**
 * World builder routes (relative to `/world`): the organisations, one organisation, and the fact
 * sheet of a persona (`personas/:id`; world identifiers are `wrl_…`, so they never collide).
 */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./WorldsPage')).WorldsPage }),
    },
    {
      path: 'personas/:id',
      lazy: async () => ({ Component: (await import('./FactSheetPage')).FactSheetPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./WorldPage')).WorldPage }),
    },
  ],
};

export default routes;
