import type { ModuleRoutes } from '../types';

/** Reports routes (relative to `/reports`): reports and schedules, and one report. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./ReportsPage')).ReportsPage }),
    },
    {
      path: ':id',
      lazy: async () => ({ Component: (await import('./ReportPage')).ReportPage }),
    },
  ],
};

export default routes;
