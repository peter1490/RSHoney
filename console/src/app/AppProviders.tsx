import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { ApiProvider } from '@/api/ApiProvider';
import type { ApiClient } from '@/api/client';
import { AuthProvider, type AuthAdapter } from '@/auth';
import { ToastProvider } from '@/components';
import { ThemeProvider } from '@/design/ThemeProvider';
import { ClockContext } from './time';

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        refetchOnWindowFocus: false,
        retry: (count, err) =>
          count < 2 &&
          !(err instanceof Error && 'status' in err && (err as { status: number }).status < 500),
      },
    },
  });
}

/** Everything outside the router: theme, toasts, data client, API client and authentication. */
export function AppProviders({
  api,
  auth,
  queryClient,
  clock,
  children,
}: {
  api: ApiClient;
  auth: AuthAdapter;
  queryClient?: QueryClient;
  clock?: () => number;
  children: ReactNode;
}) {
  const [client] = useState(() => queryClient ?? createQueryClient());
  const [now] = useState(() => clock ?? (() => Date.now()));
  return (
    <ClockContext.Provider value={now}>
      <ThemeProvider>
        <ToastProvider>
          <QueryClientProvider client={client}>
            <ApiProvider client={api}>
              <AuthProvider adapter={auth}>{children}</AuthProvider>
            </ApiProvider>
          </QueryClientProvider>
        </ToastProvider>
      </ThemeProvider>
    </ClockContext.Provider>
  );
}
