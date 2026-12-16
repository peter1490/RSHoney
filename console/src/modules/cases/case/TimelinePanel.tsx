import type { CaseView } from '@/api/schemas';
import { Banner, EmptyState } from '@/components';
import { formatTimestamp } from '@/lib/format';
import { TIMELINE_ACTION_LABEL } from '../ui';
import styles from '../cases.module.css';

/** What happened to the case, oldest first, as the API records it. */
export function TimelinePanel({ c }: { c: CaseView }) {
  const entries = c.timeline ?? [];
  return (
    <div className={styles.panel}>
      {c.timeline_truncated && (
        <Banner>The oldest entries were dropped: the audit log keeps every change.</Banner>
      )}
      {entries.length === 0 ? (
        <EmptyState compact title="No entry yet" />
      ) : (
        <ol className={styles.timeline} aria-label="Case timeline">
          {entries.map((e, i) => (
            <li key={`${e.at}-${i}`}>
              <span className={styles.time}>{formatTimestamp(e.at)}</span>
              <strong>{TIMELINE_ACTION_LABEL[e.action] ?? e.action}</strong>{' '}
              <span className={styles.muted}>by {e.by}</span>
              {e.detail && <div className={styles.mono}>{e.detail}</div>}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
