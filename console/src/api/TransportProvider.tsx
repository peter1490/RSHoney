import { createContext, useContext, useMemo, useState, type ReactNode } from 'react';
import { isChange } from './errors';
import { NotConfiguredContext, NotConfiguredStore } from './notConfigured';
import { OverdueContext, OverdueStore } from './overdue';
import type { Transport } from './transport';

const TransportContext = createContext<Transport | null>(null);

/**
 * The same transport, remembering what the server says it has nothing configured for, and timing
 * every change so that one without an answer is said to be of unknown outcome.
 */
function remembering(
  transport: Transport,
  store: NotConfiguredStore,
  overdue: OverdueStore,
): Transport {
  const stream = transport.stream?.bind(transport);
  return {
    kind: transport.kind,
    call: async (id, ...rest) => {
      const answered = isChange(id) ? overdue.begin(id, rest[0]) : null;
      try {
        const result = await transport.call(id, ...rest);
        answered?.(true);
        return result;
      } catch (error) {
        store.record(id, rest[0], error);
        answered?.(false, error);
        throw error;
      }
    },
    fetchFile: (id, args, accept) => transport.fetchFile(id, args, accept),
    ...(stream ? { stream } : {}),
  };
}

/** Makes a transport (HTTP or mock) available to the data hooks. Tests pass a seeded mock. */
export function TransportProvider({
  transport,
  children,
}: {
  transport: Transport;
  children: ReactNode;
}) {
  const [store] = useState(() => new NotConfiguredStore());
  const [overdue] = useState(() => new OverdueStore());
  const value = useMemo(() => remembering(transport, store, overdue), [transport, store, overdue]);
  return (
    <NotConfiguredContext.Provider value={store}>
      <OverdueContext.Provider value={overdue}>
        <TransportContext.Provider value={value}>{children}</TransportContext.Provider>
      </OverdueContext.Provider>
    </NotConfiguredContext.Provider>
  );
}

export function useTransport(): Transport {
  const transport = useContext(TransportContext);
  if (!transport) throw new Error('useTransport must be used inside <TransportProvider>');
  return transport;
}
