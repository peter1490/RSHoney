import { Navigate, Outlet, type RouteObject } from 'react-router';
import type { EntityKind } from '@/domain/vocab';
import { MODULE_ROUTES } from '@/modules/discovery';
import { PlaceholderPage } from '@/modules/PlaceholderPage';
import { MODULES } from '@/modules/registry';
import { RequireModule } from '@/modules/RequireModule';
import type { ModuleDef, ModuleId } from '@/modules/types';
import { NotFoundPage, RouteErrorPage } from './pages/StatusPages';
import { SignInPage } from './pages/SignInPage';
import { AppShell } from './shell';

/**
 * Detail routes kept alive while their module is a placeholder, so entity links never dead-end.
 * A live module provides its own detail routes in its `routes.tsx`.
 */
const PLACEHOLDER_DETAILS: readonly { module: ModuleId; path: string; entity: EntityKind }[] = [
  { module: 'actors', path: ':id', entity: 'actor' },
  { module: 'artifacts', path: ':id', entity: 'artifact' },
  { module: 'exploits', path: ':id', entity: 'vulnerability' },
  { module: 'fleet', path: 'decoys/:id', entity: 'decoy' },
];

function moduleRoute(m: ModuleDef): RouteObject {
  const live = MODULE_ROUTES[m.id];
  return {
    path: m.path.replace(/^\//, ''),
    element: (
      <RequireModule id={m.id}>
        <Outlet />
      </RequireModule>
    ),
    children: live
      ? live.routes
      : [
          { index: true, element: <PlaceholderPage moduleId={m.id} /> },
          ...PLACEHOLDER_DETAILS.filter((d) => d.module === m.id).map((d) => ({
            path: d.path,
            element: <PlaceholderPage moduleId={m.id} entity={d.entity} />,
          })),
        ],
  };
}

/**
 * The route table, built from the registry and the modules found in `src/modules/<id>/routes.tsx`
 * (`discovery.ts`): no module is named here. Live module pages are lazy routes (own chunks);
 * placeholders are tiny and eager. Paths must match `paths` in paths.ts.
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
