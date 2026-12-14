import { useObject } from '@/api/queries';
import type { SessionDetail } from '@/api/types';
import { EmptyState, Select, Skeleton } from '@/components';
import { ByteDiffViewer } from '@/investigation';
import styles from './session.module.css';

/** Reference bytes beside decoy bytes for each degraded answer (what the real product would say). */
export function DiffTab({
  detail,
  txId,
  onSelect,
}: {
  detail: SessionDetail;
  txId: string | null;
  onSelect: (id: string) => void;
}) {
  const degraded = detail.transactions.filter((t) => t.referenceResponse && t.response);
  const tx = degraded.find((t) => t.id === txId) ?? degraded[0];
  const ref = useObject(tx?.referenceResponse?.sha256);
  const dec = useObject(tx?.response?.sha256);
  if (!tx)
    return (
      <EmptyState
        title="No degraded answer in this session"
        description="Every response was exact, real or synthetic; there is no reference to compare with."
      />
    );
  return (
    <div className={styles.panel}>
      <div className={styles.toolbar}>
        <Select
          aria-label="Degraded transaction"
          value={tx.id}
          onChange={onSelect}
          options={degraded.map((t) => ({ value: t.id, label: `#${t.seq} ${t.summary}` }))}
        />
      </div>
      {ref.isPending || dec.isPending ? (
        <Skeleton height={460} block />
      ) : ref.data && dec.data ? (
        <ByteDiffViewer
          reference={ref.data}
          decoy={dec.data}
          referenceLabel="Reference system"
          decoyLabel="Decoy"
        />
      ) : (
        <p role="alert">Could not load the bytes to compare.</p>
      )}
    </div>
  );
}
