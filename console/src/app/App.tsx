import { useState } from 'react';
import { createBrowserRouter, RouterProvider } from 'react-router';
import { AppProviders } from './AppProviders';
import { buildRoutes } from './routes';
import type { Runtime } from './runtime';

/** The application: providers around a browser router. */
export function App({ runtime }: { runtime: Runtime }) {
  const [router] = useState(() => createBrowserRouter(buildRoutes()));
  return (
    <AppProviders runtime={runtime}>
      <RouterProvider router={router} />
    </AppProviders>
  );
}
