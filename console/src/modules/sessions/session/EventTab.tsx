import { Select } from '@/components';
import { JsonTree } from '@/investigation';
import type { TxView } from './model';
import styles from './session.module.css';

/** The stored event documents (docs/06 §2), as JSON. */
export function EventTab({
  transactions,
  txId,
  onSelect,
}: {
  transactions: readonly TxView[];
  txId: string | null;
  onSelect: (id: string) => void;
}) {
  const tx = transactions.find((t) => t.id === txId) ?? transactions[0];
  if (!tx) return <p className={styles.txMeta}>No event recorded.</p>;
  return (
    <div className={styles.panel}>
      <div className={styles.toolbar}>
        <Select
          aria-label="Transaction"
          value={tx.id}
          onChange={onSelect}
          options={transactions
            .slice(0, 2000)
            .map((t) => ({ value: t.id, label: `#${t.seq} ${t.summary}` }))}
        />
      </div>
      <JsonTree
        value={tx.record.event}
        label={`Event of transaction ${tx.seq}`}
        defaultExpandDepth={2}
      />
    </div>
  );
}
