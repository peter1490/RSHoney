import { formatRelative, formatTimestamp } from '@/lib/format';
import styles from './Shared.module.css';

/** A timestamp in UTC with its distance from `now`; "—" without one. */
export function When({ at, now }: { at: string | null | undefined; now: number }) {
  if (!at) return <>—</>;
  return (
    <time dateTime={at} title={formatRelative(at, now)}>
      {formatTimestamp(at)} <span className={styles.muted}>({formatRelative(at, now)})</span>
    </time>
  );
}
