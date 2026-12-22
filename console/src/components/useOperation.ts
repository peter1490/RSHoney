import { useState } from 'react';
import { isApiError } from '@/api/errors';
import type { FieldProblem } from '@/api/schemas';
import { describeApiError } from './EmptyState';
import { useToast } from './Toast';

/**
 * State of one change made from a dialog (`ReasonDialog`): busy flag, the API's field errors (422),
 * what the server said it has not configured, and the refusal text (403, 409, 412…). A 412 asks the caller to reload (`onStale`), so the analyst sees
 * the new version before retrying; nothing is resent automatically.
 */
export function useOperation(onStale?: () => void) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<readonly FieldProblem[]>([]);
  const [notConfigured, setNotConfigured] = useState<string | null>(null);

  const reset = () => {
    setError(null);
    setFieldErrors([]);
    setNotConfigured(null);
  };

  /**
   * Runs `fn` once; on success shows `success` (or what it returns for the result, e.g. "queued"
   * for a 202) and resolves true.
   */
  const run = async <T>(
    fn: () => Promise<T>,
    success:
      | { title: string; description?: string }
      | ((result: T) => { title: string; description?: string }),
  ): Promise<boolean> => {
    setBusy(true);
    reset();
    try {
      const result = await fn();
      toast.show({
        ...(typeof success === 'function' ? success(result) : success),
        tone: 'success',
      });
      return true;
    } catch (err) {
      const d = describeApiError(err);
      if (isApiError(err)) {
        if (err.isPreconditionFailed) onStale?.();
        if (err.fieldErrors.length > 0) setFieldErrors(err.fieldErrors);
        if (err.isNotConfigured) setNotConfigured(err.detail ?? err.title);
      }
      setError(`${d.title}. ${d.message}`);
      return false;
    } finally {
      setBusy(false);
    }
  };

  return { busy, error, fieldErrors, notConfigured, run, reset };
}
