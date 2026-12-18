import { Navigate, Outlet, type RouteObject } from 'react-router';
import { MODULE_ROUTES } from '@/modules/discovery';
import { MODULES } from '@/modules/registry';
import { RequireModule } from '@/modules/RequireModule';
import type { ModuleDef } from '@/modules/types';
import { NotFoundPage, RouteErrorPage } from './pages/StatusPages';
import { SignInPage } from './pages/SignInPage';
import { AppShell } from './shell';

function moduleRoute(m: ModuleDef): RouteObject {
  const live = MODULE_ROUTES[m.id];
  // Every module of the registry has its pages (`discovery.ts` refuses to start otherwise).
  if (!live) throw new Error(`modules/${m.id}/routes.tsx is missing`);
  return {
    path: m.path.replace(/^\//, ''),
    element: (
      <RequireModule id={m.id}>
        <Outlet />
      </RequireModule>
    ),
    children: live.routes,
  };
}

/**
 * The route table, built from the registry and the modules found in `src/modules/<id>/routes.tsx`
 * (`discovery.ts`): no module is named here. Module pages are lazy routes (own chunks). Paths
 * must match `paths` in paths.ts.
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
            ...MODULES.map(moduleRoute),
            { path: '*', element: <NotFoundPage /> },
          ],
        },
      ],
    },
  ];
}
