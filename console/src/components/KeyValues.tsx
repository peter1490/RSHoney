import type { ReactNode } from 'react';
import styles from './Shared.module.css';

export interface KeyValuesProps {
  /** Label and value pairs; a missing value shows "—". Values are rendered as given (text). */
  items: readonly (readonly [string, ReactNode])[];
  /** Accessible name of the list. */
  label?: string;
}

/** A definition list of labelled values. */
export function KeyValues({ items, label }: KeyValuesProps) {
  return (
    <dl className={styles.kv} aria-label={label}>
      {items.map(([k, v]) => (
        <div key={k} style={{ display: 'contents' }}>
          <dt>{k}</dt>
          <dd>{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}
