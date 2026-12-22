/**
 * The server's capability list (`listCapabilities`): read once per sign-in, and again after a
 * `501` or after a change that may have lifted one. It fills the refusal store, so the actions it
 * names are disabled before the first try. When it cannot be read nothing changes: the first
 * `501` of each action tells.
 */

import { useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { apiQueryKey, useApiQuery, useNotConfiguredStore } from '@/api';

export function useCapabilityList(): void {
  const store = useNotConfiguredStore();
  const client = useQueryClient();
  const list = useApiQuery('listCapabilities', undefined, {
    staleTime: Infinity,
    gcTime: Infinity,
  });

  useEffect(() => {
    store?.setList(list.data ?? null);
  }, [store, list.data]);

  // Signed out: the next session reads its own list.
  useEffect(() => () => store?.setList(null), [store]);

  useEffect(
    () =>
      store?.onReread(
        () => void client.invalidateQueries({ queryKey: apiQueryKey('listCapabilities') }),
      ),
    [store, client],
  );
}
