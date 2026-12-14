import { useState } from 'react';
import { createBrowserRouter, RouterProvider } from 'react-router';
import { api } from '@/api';
import { createAuthAdapter } from '@/auth';
import { AppProviders } from './AppProviders';
import { buildRoutes } from './routes';

/** The application: providers around a browser router. */
export function App() {
  const [router] = useState(() => createBrowserRouter(buildRoutes()));
  const [auth] = useState(createAuthAdapter);
  return (
    <AppProviders api={api} auth={auth}>
      <RouterProvider router={router} />
    </AppProviders>
  );
}
