import type { ModuleRoutes } from '../types';

/** Fleet routes (relative to `/fleet`). Links are built with `fleetPaths` (./paths.ts). */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./DecoysPage')).DecoysPage }),
    },
    {
      path: 'decoys/new',
      lazy: async () => ({ Component: (await import('./DecoyCreatePage')).DecoyCreatePage }),
    },
    {
      path: 'decoys/:id',
      lazy: async () => ({ Component: (await import('./DecoyPage')).DecoyPage }),
    },
    {
      path: 'health',
      lazy: async () => ({ Component: (await import('./HealthPage')).HealthPage }),
    },
    {
      path: 'desired-state',
      lazy: async () => ({ Component: (await import('./DesiredStatePage')).DesiredStatePage }),
    },
    {
      path: 'kill-switches',
      lazy: async () => ({ Component: (await import('./KillSwitchesPage')).KillSwitchesPage }),
    },
    {
      path: 'kill-switches/:id',
      lazy: async () => ({ Component: (await import('./KillSwitchPage')).KillSwitchPage }),
    },
    {
      path: 'sensors',
      lazy: async () => ({ Component: (await import('./SensorsPage')).SensorsPage }),
    },
    {
      path: 'sensors/:id',
      lazy: async () => ({ Component: (await import('./SensorsPage')).SensorPage }),
    },
    {
      path: 'farm-nodes',
      lazy: async () => ({ Component: (await import('./FarmNodesPage')).FarmNodesPage }),
    },
    {
      path: 'farm-nodes/:id',
      lazy: async () => ({ Component: (await import('./FarmNodesPage')).FarmNodePage }),
    },
    {
      path: 'twin-pools',
      lazy: async () => ({ Component: (await import('./TwinPoolsPage')).TwinPoolsPage }),
    },
    {
      path: 'twin-pools/:id',
      lazy: async () => ({ Component: (await import('./TwinPoolsPage')).TwinPoolPage }),
    },
    {
      path: 'credentials',
      lazy: async () => ({ Component: (await import('./CredentialsPage')).CredentialsPage }),
    },
    {
      path: 'personas',
      lazy: async () => ({ Component: (await import('./PersonasPage')).PersonasPage }),
    },
    {
      path: 'personas/:id',
      lazy: async () => ({ Component: (await import('./PersonasPage')).PersonaPage }),
    },
    {
      path: 'profile-versions',
      lazy: async () => ({
        Component: (await import('./ProfileVersionsPage')).ProfileVersionsPage,
      }),
    },
    {
      path: 'profile-versions/:id',
      lazy: async () => ({
        Component: (await import('./ProfileVersionsPage')).ProfileVersionPage,
      }),
    },
    {
      path: 'internal-ranges',
      lazy: async () => ({
        Component: (await import('./InternalRangesPage')).InternalRangesPage,
      }),
    },
    {
      path: 'honeypot-tags',
      lazy: async () => ({
        Component: (await import('./HoneypotTagsPage')).HoneypotTagsPage,
      }),
    },
    {
      path: 'templates',
      lazy: async () => ({ Component: (await import('./TemplatesPage')).TemplatesPage }),
    },
    {
      path: 'templates/:id',
      lazy: async () => ({ Component: (await import('./TemplatesPage')).TemplatePage }),
    },
  ],
};

export default routes;
