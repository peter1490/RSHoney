import type { ModuleRoutes } from '../types';

/** Live routes (relative to `/live`): the feed and the caller's pins. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./LivePage')).LivePage }),
    },
    {
      path: 'pins',
      lazy: async () => ({ Component: (await import('./PinsPage')).PinsPage }),
    },
  ],
};

export default routes;
