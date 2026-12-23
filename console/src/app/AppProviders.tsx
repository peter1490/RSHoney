import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { queryRetryDelay, shouldRetryQuery } from '@/api/hooks';
import { TransportProvider } from '@/api/TransportProvider';
import { AuthProvider } from '@/auth';
import { ToastProvider } from '@/components';
import { LateAnswers } from '@/components/OverdueNotice';
import { ThemeProvider } from '@/design/ThemeProvider';
import type { Runtime } from './runtime';
import { ClockContext } from './time';

/**
 * The query client. Reads retry transient failures (network, 429 with its `Retry-After`, 502–504)
 * at most twice; mutations are never retried (`useApiMutation` forces it).
 *
 * Every request is made when it is asked for, whatever the browser says about being online
 * (`networkMode: 'always'`). The default holds requests back and sends them on reconnection: a
 * click on "Engage", given up and cancelled, would be carried out later, and a page that polls
 * would fall silent without saying so.
 */
export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        refetchOnWindowFocus: false,
        retry: shouldRetryQuery,
        retryDelay: queryRetryDelay,
        networkMode: 'always',
        refetchOnReconnect: true,
      },
      mutations: { retry: false, networkMode: 'always' },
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
              <LateAnswers />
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
