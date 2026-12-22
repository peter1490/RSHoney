import type { ModuleRoutes } from '../types';

/**
 * Detection & alerting routes (relative to `/alerting`): the alert queue and one alert, alert
 * rules, routing (routes, webhooks, suppressions, known scanners, maintenance windows), the
 * outbound delivery queue and the detection-content drafts.
 */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./AlertsPage')).AlertsPage }),
    },
    {
      path: 'alerts/:id',
      lazy: async () => ({ Component: (await import('./AlertPage')).AlertPage }),
    },
    {
      path: 'rules',
      lazy: async () => ({ Component: (await import('./RulesPage')).RulesPage }),
    },
    {
      path: 'rules/:id',
      lazy: async () => ({ Component: (await import('./RulesPage')).RulePage }),
    },
    {
      path: 'routing',
      lazy: async () => ({ Component: (await import('./RoutingPage')).RoutingPage }),
    },
    {
      path: 'deliveries',
      lazy: async () => ({ Component: (await import('./DeliveriesPage')).DeliveriesPage }),
    },
    {
      path: 'drafts',
      lazy: async () => ({ Component: (await import('./DraftsPage')).DraftsPage }),
    },
    {
      path: 'drafts/:id',
      lazy: async () => ({ Component: (await import('./DraftsPage')).DraftPage }),
    },
  ],
};

export default routes;
