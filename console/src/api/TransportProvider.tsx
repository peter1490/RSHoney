import { createContext, useContext, useMemo, useState, type ReactNode } from 'react';
import { NotConfiguredContext, NotConfiguredStore } from './notConfigured';
import type { Transport } from './transport';

const TransportContext = createContext<Transport | null>(null);

/** The same transport, remembering what the server says it has nothing configured for. */
function remembering(transport: Transport, store: NotConfiguredStore): Transport {
  const stream = transport.stream?.bind(transport);
  return {
    kind: transport.kind,
    call: async (id, ...rest) => {
      try {
        return await transport.call(id, ...rest);
      } catch (error) {
        store.record(id, rest[0], error);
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
  const value = useMemo(() => remembering(transport, store), [transport, store]);
  return (
    <NotConfiguredContext.Provider value={store}>
      <TransportContext.Provider value={value}>{children}</TransportContext.Provider>
    </NotConfiguredContext.Provider>
  );
}

export function useTransport(): Transport {
  const transport = useContext(TransportContext);
  if (!transport) throw new Error('useTransport must be used inside <TransportProvider>');
  return transport;
}
