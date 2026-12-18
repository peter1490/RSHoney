import type { SessionDetail } from '@/api/schemas';
import { SessionTimeline } from '@/investigation';
import type { TxView } from './model';
import { TransactionDetail } from './TransactionDetail';
import styles from './session.module.css';

export function TimelineTab({
  detail,
  transactions,
  txId,
  onSelect,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
  txId: string | null;
  onSelect: (id: string) => void;
}) {
  const tx = transactions.find((t) => t.id === txId) ?? transactions[0];
  const start = Date.parse(detail.started_at);
  const end = detail.ended_at ? Date.parse(detail.ended_at) : undefined;
  return (
    <div className={styles.panel}>
      {detail.transactions_truncated && (
        <div className={`${styles.banner} ${styles.bannerInfo}`} role="note">
          Showing the first {transactions.length} of {detail.transaction_count} transactions. Search
          the session&apos;s events in Sessions to reach the others.
        </div>
      )}
      <SessionTimeline
        transactions={transactions}
        start={start}
        {...(end !== undefined ? { end } : {})}
        selectedId={tx?.id ?? null}
        onSelect={onSelect}
        listHeight={Math.min(320, 34 * Math.max(3, transactions.length) + 2)}
      />
      {tx ? <TransactionDetail detail={detail} tx={tx} /> : <p>No transaction recorded.</p>}
    </div>
  );
}
