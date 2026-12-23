import { useNotConfigured } from '@/api';
import type { NotCovered, RetentionSettings } from '@/api/schemas';
import { describeError, KeyValues, NotConfiguredNotice } from '@/components';
import { formatInt } from '@/lib/format';
import { useRetentionPreview } from './data';
import { styles } from './ui';

/**
 * What the server's expiry does with a shorter period, in its own order: whoever changes a
 * period has to know that the change deletes nothing by itself and that the count comes first.
 */
export const SHORTER_PERIOD_NOTE =
  'The change itself deletes nothing. A pass under a period shorter than the last pass used ' +
  'only counts; deletion starts one interval later, and what it deletes cannot be recovered.';

/**
 * What the server says its periods, legal holds and erasure do not reach. An answer without the
 * member says that they reach everything, so nothing is shown then.
 */
export function NotCoveredNote({ items }: { items: readonly NotCovered[] | undefined }) {
  if (!items || items.length === 0) return null;
  return (
    <div>
      <p className={styles.muted} style={{ margin: 0 }}>
        Not covered by these settings, legal holds or erasure:
      </p>
      <ul aria-label="Not covered" className={styles.muted} style={{ margin: 0 }}>
        {items.map((i) => (
          <li key={i.what}>
            {i.what === 'captures' ? 'Session recordings' : i.what}: {i.reason}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Whether the count can be asked for, and the refusal to show when it cannot. */
export function useRetentionCount(settings: RetentionSettings | null) {
  const missing = useNotConfigured('previewRetention');
  const q = useRetentionPreview(missing ? null : settings);
  return { q, missing, counting: q.isFetching };
}

/**
 * `previewRetention`: what a pass under `settings` would delete now. The server takes five
 * periods; the others delete nothing that it counts.
 */
export function RetentionCount({
  count,
  settings,
  inForce,
}: {
  count: ReturnType<typeof useRetentionCount>;
  settings: RetentionSettings;
  inForce: RetentionSettings | undefined;
}) {
  const { q, missing } = count;
  if (missing)
    return (
      <NotConfiguredNotice
        operation="previewRetention"
        consequence="What these periods would delete is not known."
      />
    );
  const keptInternal = inForce?.internal_events_days;
  const unset =
    (settings.internal_events_days === null || settings.internal_events_days === undefined) &&
    keptInternal !== null &&
    keptInternal !== undefined;
  return (
    <section aria-label="What these periods would delete" className={styles.stack}>
      {q.isError ? (
        <p role="alert" className={styles.warning}>
          What these periods would delete is not known: {describeError(q.error)}
        </p>
      ) : !q.data || q.isFetching ? (
        <p role="status">Counting what these periods would delete…</p>
      ) : (
        <>
          <p style={{ margin: 0 }}>A pass under these periods would delete now:</p>
          <KeyValues
            label="Counted for these periods"
            items={[
              ['Events', formatInt(q.data.would_delete.events)],
              ['Attempted-credential records', formatInt(q.data.would_delete.credential_records)],
              ['Session recordings', formatInt(q.data.would_delete.captures)],
            ]}
          />
          {q.data.would_delete.more && (
            <p style={{ margin: 0 }}>At least these: a per-run limit stopped the count.</p>
          )}
        </>
      )}
      <p className={styles.muted} style={{ margin: 0 }}>
        What cases keep is left out. Per-source roll-ups and aggregates are not counted, though a
        pass deletes them past their periods.
      </p>
      <NotCoveredNote items={q.data?.not_covered} />
      {unset && (
        <p className={styles.muted} style={{ margin: 0 }}>
          The count keeps the {keptInternal}-day period in force for internal decoys: the server
          cannot count “not set”.
        </p>
      )}
    </section>
  );
}
