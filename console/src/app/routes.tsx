import { Navigate, type RouteObject } from 'react-router';
import { PlaceholderPage } from '@/modules/PlaceholderPage';
import { RequireModule } from '@/modules/RequireModule';
import type { ModuleId } from '@/modules/types';
import { NotFoundPage, RouteErrorPage } from './pages/StatusPages';
import { SignInPage } from './pages/SignInPage';
import { AppShell } from './shell';

const gated = (id: ModuleId, element: React.ReactNode) => (
  <RequireModule id={id}>{element}</RequireModule>
);
const placeholder = (id: ModuleId, path: string): RouteObject => ({
  path,
  element: gated(id, <PlaceholderPage moduleId={id} />),
});

/**
 * The route table. Ready pages are lazy routes (own chunks: charts and investigation views stay
 * out of the first load); placeholders are tiny and eager. Every module of docs/05 §2 has a
 * route; entity detail routes exist for every
 * kind an EntityLink can point to, so no link dead-ends. Paths must match `paths` in paths.ts.
 */
export function buildRoutes(): RouteObject[] {
  return [
    { path: '/sign-in', element: <SignInPage />, errorElement: <RouteErrorPage /> },
    {
      path: '/',
      element: <AppShell />,
      errorElement: <RouteErrorPage />,
      // Shown while the first lazily loaded page arrives: the page background only, no shift.
      hydrateFallbackElement: <div style={{ minHeight: '100vh', background: 'var(--color-bg)' }} />,
      children: [
        {
          // Pathless layout: a page that throws shows the error inside the shell.
          errorElement: <RouteErrorPage />,
          children: [
            { index: true, element: <Navigate to="/overview" replace /> },
            {
              path: 'overview',
              lazy: async () => ({
                Component: (await import('@/modules/overview/OverviewPage')).OverviewPage,
              }),
            },
            placeholder('live', 'live'),
            placeholder('alerting', 'alerting'),
            {
              path: 'sessions',
              lazy: async () => ({
                Component: (await import('@/modules/sessions/SessionsSearchPage'))
                  .SessionsSearchPage,
              }),
            },
            {
              path: 'sessions/:id',
              lazy: async () => ({
                Component: (await import('@/modules/sessions/SessionPage')).SessionPage,
              }),
            },
            placeholder('actors', 'actors'),
            { path: 'actors/:id', element: <PlaceholderPage moduleId="actors" entity="actor" /> },
            placeholder('artifacts', 'artifacts'),
            {
              path: 'artifacts/:id',
              element: <PlaceholderPage moduleId="artifacts" entity="artifact" />,
            },
            placeholder('cases', 'cases'),
            placeholder('exploits', 'exploits'),
            {
              path: 'exploits/:id',
              element: <PlaceholderPage moduleId="exploits" entity="vulnerability" />,
            },
            placeholder('credentials', 'credentials'),
            placeholder('sharing', 'sharing'),
            placeholder('reports', 'reports'),
            placeholder('honeytokens', 'honeytokens'),
            placeholder('fleet', 'fleet'),
            {
              path: 'fleet/decoys/:id',
              element: <PlaceholderPage moduleId="fleet" entity="decoy" />,
            },
            placeholder('world', 'world'),
            placeholder('profiles', 'profiles'),
            placeholder('admin', 'admin'),
            { path: '*', element: <NotFoundPage /> },
          ],
        },
      ],
    },
  ];
}
