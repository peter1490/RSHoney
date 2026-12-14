import type { SessionDetail } from '@/api/types';
import { Select } from '@/components';
import { JsonTree } from '@/investigation';
import styles from './session.module.css';

/** The stored event documents (docs/06 §2), as JSON. */
export function EventTab({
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
      {tx && (
        <>
          <div className={styles.toolbar}>
            <Select
              aria-label="Transaction"
              value={tx.id}
              onChange={onSelect}
              options={detail.transactions
                .slice(0, 2000)
                .map((t) => ({ value: t.id, label: `#${t.seq} ${t.summary}` }))}
            />
          </div>
          <JsonTree
            value={tx.event}
            label={`Event of transaction ${tx.seq}`}
            defaultExpandDepth={2}
          />
        </>
      )}
    </div>
  );
}
