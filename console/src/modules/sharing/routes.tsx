import type { ModuleRoutes } from '../types';

/** Sharing routes (relative to `/sharing`): the tabs, one feed, one disclosure. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./SharingPage')).SharingPage }),
    },
    {
      path: 'feeds/:id',
      lazy: async () => ({ Component: (await import('./FeedPage')).FeedPage }),
    },
    {
      path: 'disclosures/:id',
      lazy: async () => ({ Component: (await import('./DisclosurePage')).DisclosurePage }),
    },
  ],
};

export default routes;
