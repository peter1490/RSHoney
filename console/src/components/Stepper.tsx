import { cx } from './Button';
import styles from './Shared.module.css';

export interface StepperProps {
  steps: readonly string[];
  /** Index of the current step; earlier steps are done. */
  current: number;
  /** Accessible name of the list of steps. */
  label: string;
}

/** Steps of a wizard; the current one is marked for assistive technology, done ones say so. */
export function Stepper({ steps, current, label }: StepperProps) {
  return (
    <ol className={styles.steps} aria-label={label}>
      {steps.map((s, i) => (
        <li
          key={s}
          className={cx(styles.step, i < current && styles.stepDone)}
          aria-current={i === current ? 'step' : undefined}
        >
          <span className={styles.stepNumber} aria-hidden="true">
            {i + 1}
          </span>
          {s}
          {i < current && <span className="visually-hidden"> (done)</span>}
        </li>
      ))}
    </ol>
  );
}
