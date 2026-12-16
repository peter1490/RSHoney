import { formatInt } from '@/lib/format';
import { Button } from './Button';
import styles from './Shared.module.css';

export interface LoadMoreProps {
  /** Whether the API has another page. */
  hasNext: boolean;
  loading: boolean;
  onLoad: () => void;
  /** Names what is loaded ("Load more alerts"); default "Load more". */
  label?: string;
  /** Rows loaded and the API's total: shown beside the button, which is then small. */
  count?: { loaded: number; total: number | null };
}

/**
 * "Load more" under a cursor-paged list. Without `count` it shows nothing once every page is
 * loaded; with `count` the count stays.
 */
export function LoadMore({ hasNext, loading, onLoad, label = 'Load more', count }: LoadMoreProps) {
  if (count)
    return (
      <div className={styles.row}>
        <span className={styles.muted}>
          {formatInt(count.loaded)} loaded
          {count.total !== null ? ` of ${formatInt(count.total)}` : ''}
        </span>
        {hasNext && (
          <Button size="sm" onClick={onLoad} loading={loading}>
            {label}
          </Button>
        )}
      </div>
    );
  if (!hasNext) return null;
  return (
    <div className={styles.loadMore}>
      <Button onClick={onLoad} loading={loading}>
        {label}
      </Button>
    </div>
  );
}
