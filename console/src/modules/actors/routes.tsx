import type { ModuleRoutes } from '../types';

/**
 * Actors routes (relative to `/actors`): the actor list, campaigns, a campaign and an actor.
 * `campaigns` is a static segment, so it wins over `:id`.
 */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./ActorsPage')).ActorsPage }),
    },
    {
      path: 'campaigns',
      lazy: async () => ({ Component: (await import('./CampaignsPage')).CampaignsPage }),
    },
    {
      path: 'campaigns/:id',
      lazy: async () => ({ Component: (await import('./CampaignPage')).CampaignPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./ActorPage')).ActorPage }),
    },
  ],
};

export default routes;
