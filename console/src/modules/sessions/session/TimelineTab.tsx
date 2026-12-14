import type { SessionDetail } from '@/api/types';
import { SessionTimeline } from '@/investigation';
import { TransactionDetail } from './TransactionDetail';
import styles from './session.module.css';

export function TimelineTab({
  detail,
  txId,
  onSelect,
}: {
  detail: SessionDetail;
  txId: string | null;
  onSelect: (id: string) => void;
}) {
  const tx = detail.transactions.find((t) => t.id === txId) ?? detail.transactions[0];
  return (
    <div className={styles.panel}>
      <SessionTimeline
        transactions={detail.transactions}
        start={Date.parse(detail.session.startedAt)}
        end={Date.parse(detail.session.endedAt)}
        selectedId={tx?.id ?? null}
        onSelect={onSelect}
        listHeight={Math.min(320, 34 * Math.max(3, detail.transactions.length) + 2)}
      />
      {tx ? <TransactionDetail detail={detail} tx={tx} /> : <p>No transaction recorded.</p>}
    </div>
  );
}
