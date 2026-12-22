import { useEffect, useState } from 'react';

/** Whether something sent has now waited longer than `ms` for its answer. */
export function useOverdue(pending: boolean, ms: number): boolean {
  const [overdue, setOverdue] = useState(false);
  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(() => setOverdue(true), ms);
    return () => {
      clearTimeout(timer);
      setOverdue(false);
    };
  }, [pending, ms]);
  return pending && overdue;
}
