import type { ModuleRoutes } from '../types';

const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./ArtifactsPage')).ArtifactsPage }),
    },
    {
      path: ':sha256',
      lazy: async () => ({ Component: (await import('./ArtifactPage')).ArtifactPage }),
    },
  ],
};
export default routes;
