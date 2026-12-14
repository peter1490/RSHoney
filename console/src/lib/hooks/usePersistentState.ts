import { useCallback, useState } from 'react';

/** State mirrored in localStorage (per-browser preferences only; never data). */
export function usePersistentState<T extends string>(
  key: string,
  initial: T,
  isValid: (value: string) => value is T,
): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const stored = window.localStorage.getItem(key);
      return stored !== null && isValid(stored) ? stored : initial;
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (next: T) => {
      setValue(next);
      try {
        window.localStorage.setItem(key, next);
      } catch {
        // storage unavailable: keep in memory only
      }
    },
    [key],
  );
  return [value, set];
}
