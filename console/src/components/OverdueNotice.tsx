/**
 * Says which changes have had no answer in time (`src/api/overdue.ts`): the outcome of each is
 * unknown. Shown above the page, or inside the modal dialog on top; when an answer comes after
 * all, a toast says what it was.
 */

import { useCallback } from 'react';
import { ANSWER_TIMEOUT_MS } from '@/api/errors';
import { useLateAnswers, useOverdueState, type LateAnswer } from '@/api/overdue';
import { changeText } from '@/api/changeText';
import { Banner } from './Banner';
import { describeError } from './EmptyState';
import { useToast } from './Toast';
import styles from './Notice.module.css';

export const NO_ANSWER_LABEL = 'No answer: outcome unknown';

export function OverdueNotice({ className }: { className?: string }) {
  const { changes } = useOverdueState();
  if (changes.length === 0) return null;
  return (
    <div className={className}>
      <Banner tone="warning" label={NO_ANSWER_LABEL}>
        <ul className={styles.overdue}>
          {changes.map((c) => {
            const { name, advice } = changeText(c.operation, c.action);
            return (
              <li key={c.key}>
                <strong>Outcome unknown.</strong> No answer after {ANSWER_TIMEOUT_MS / 1000} seconds
                to “{name}”. It may have been done, or may still be done. {advice}
              </li>
            );
          })}
        </ul>
      </Banner>
    </div>
  );
}

/** Toasts the answer of a change that had been said to be overdue. */
export function LateAnswers() {
  const toast = useToast();
  const tell = useCallback(
    (a: LateAnswer) => {
      const { name } = changeText(a.operation, a.action);
      toast.show({
        title: `“${name}” was answered`,
        description: a.ok ? 'The server accepted it.' : describeError(a.error),
        tone: a.ok ? 'success' : 'danger',
      });
    },
    [toast],
  );
  useLateAnswers(tell);
  return null;
}
