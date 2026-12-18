import type { ModuleRoutes } from '../types';

const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./AttemptsPage')).AttemptsPage }),
    },
    {
      path: 'attempts/:id',
      lazy: async () => ({ Component: (await import('./AttemptPage')).AttemptPage }),
    },
    {
      path: 'patterns',
      lazy: async () => ({ Component: (await import('./PatternsPage')).PatternsPage }),
    },
    {
      path: 'directory',
      lazy: async () => ({ Component: (await import('./DirectoryPage')).DirectoryPage }),
    },
    {
      path: 'honey',
      lazy: async () => ({ Component: (await import('./HoneyPage')).HoneyPage }),
    },
    {
      path: 'validity',
      lazy: async () => ({ Component: (await import('./ValidityPage')).ValidityPage }),
    },
    {
      path: 'validity/:id',
      lazy: async () => ({
        Component: (await import('./ValidityCheckPage')).ValidityCheckPage,
      }),
    },
  ],
};
export default routes;
