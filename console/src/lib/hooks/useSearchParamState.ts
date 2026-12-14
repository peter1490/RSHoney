import { useCallback } from 'react';
import { useSearchParams } from 'react-router';

/**
 * A piece of view state kept in the URL query string, so that it survives reloads and can be
 * shared. The parameter is removed when the value equals the default, to keep URLs short.
 */
export function useSearchParamState(
  key: string,
  defaultValue = '',
  options: { replace?: boolean } = {},
): [string, (value: string) => void] {
  const [params, setParams] = useSearchParams();
  const value = params.get(key) ?? defaultValue;
  const replace = options.replace ?? true;
  const set = useCallback(
    (next: string) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          if (next === defaultValue || next === '') p.delete(key);
          else p.set(key, next);
          return p;
        },
        { replace },
      );
    },
    [key, defaultValue, replace, setParams],
  );
  return [value, set];
}

/** Updates several parameters at once (null deletes). */
export function useSetSearchParams(): (
  changes: Record<string, string | null>,
  replace?: boolean,
) => void {
  const [, setParams] = useSearchParams();
  return useCallback(
    (changes, replace = true) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            if (v === null || v === '') p.delete(k);
            else p.set(k, v);
          }
          return p;
        },
        { replace },
      );
    },
    [setParams],
  );
}
