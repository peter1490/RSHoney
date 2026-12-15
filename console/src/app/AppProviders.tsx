import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { queryRetryDelay, shouldRetryQuery } from '@/api/hooks';
import { TransportProvider } from '@/api/TransportProvider';
import { AuthProvider } from '@/auth';
import { ToastProvider } from '@/components';
import { ThemeProvider } from '@/design/ThemeProvider';
import type { Runtime } from './runtime';
import { ClockContext } from './time';

/**
 * The query client. Reads retry transient failures (network, 429 with its `Retry-After`, 502–504)
 * at most twice; mutations are never retried (`useApiMutation` forces it).
 */
export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        refetchOnWindowFocus: false,
        retry: shouldRetryQuery,
        retryDelay: queryRetryDelay,
      },
      mutations: { retry: false },
    },
  });
}

/** Everything outside the router: theme, toasts, data client, transport and sign-in. */
export function AppProviders({
  runtime,
  queryClient,
  clock,
  children,
}: {
  runtime: Runtime;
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
            <TransportProvider transport={runtime.transport}>
              <AuthProvider adapter={runtime.auth} session={runtime.session}>
                {children}
              </AuthProvider>
            </TransportProvider>
          </QueryClientProvider>
        </ToastProvider>
      </ThemeProvider>
    </ClockContext.Provider>
  );
}
