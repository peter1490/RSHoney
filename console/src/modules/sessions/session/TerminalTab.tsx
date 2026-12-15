import { useMemo } from 'react';
import type { SessionDetail } from '@/api/schemas';
import { EmptyState, ErrorState, Skeleton } from '@/components';
import { TerminalReplay } from '@/investigation';
import { useSessionReplay } from '../data';
import { terminalEventsOf } from './model';
import styles from './session.module.css';

/** The interactive stream of the session, replayed from `getSessionReplay` (kind `terminal`). */
export function TerminalTab({ detail }: { detail: SessionDetail }) {
  const replay = useSessionReplay(detail.id, 'terminal');
  const events = useMemo(() => terminalEventsOf(replay.data?.frames ?? []), [replay.data]);
  if (replay.isPending) return <Skeleton height={420} block />;
  if (replay.isError)
    return <ErrorState error={replay.error} onRetry={() => void replay.refetch()} />;
  if (events.length === 0) return <EmptyState title="No terminal stream in this session" />;
  return (
    <div className={styles.panel}>
      {replay.data.next_from !== null && replay.data.next_from !== undefined && (
        <p className={styles.txMeta} role="note">
          Replaying the first {replay.data.frames.length} frames.
        </p>
      )}
      <TerminalReplay
        key={detail.id}
        events={events}
        label={`Recorded ${(detail.protocol ?? 'terminal').toUpperCase()} stream`}
      />
    </div>
  );
}
